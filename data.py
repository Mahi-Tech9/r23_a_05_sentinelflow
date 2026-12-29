"""Free-form data analysis: form fields, JSON, query strings, messages, pasted code."""

from __future__ import annotations

import base64
import html
import json
import re
from urllib.parse import parse_qsl, unquote

from sentinelflow.analysis import url as url_mod
from sentinelflow.analysis.common import Analysis, Signal, combine, shannon_entropy

MAX_CHARS = 20_000

# (code, title, weight, regex, category)
RULES: list[tuple[str, str, float, str, str]] = [
    ("sqli_union", "SQL injection: UNION SELECT", 0.9, r"\bunion\b(\s|/\*.*?\*/)+(all(\s|/\*.*?\*/)+)?select\b", "sqli"),
    ("sqli_tautology", "SQL injection: always-true condition", 0.8, r"['\"\)]?\s*\b(or|and)\b\s+['\"]?(\w+)['\"]?\s*=\s*['\"]?\2\b", "sqli"),
    ("sqli_quote_or", "SQL injection: quote followed by OR/AND", 0.75, r"['\"]\s*\)?\s*(or|and)\s+['\"\d(]", "sqli"),
    ("sqli_stacked", "SQL injection: stacked destructive query", 0.85, r";\s*(drop\s+(table|database)|truncate\s+table|delete\s+from|insert\s+into|update\s+\w+\s+set|shutdown)\b", "sqli"),
    ("sqli_time", "SQL injection: time-delay probe", 0.85, r"\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay\s+['\"]", "sqli"),
    ("sqli_schema", "SQL injection: schema/system access", 0.85, r"information_schema|xp_cmdshell|sysobjects|load_file\s*\(|into\s+(out|dump)file", "sqli"),
    ("sqli_comment", "SQL injection: comment terminator after quote", 0.55, r"['\"]\s*(--|#|/\*)", "sqli"),
    ("xss_script", "Cross-site scripting: <script> tag", 0.9, r"<\s*script\b", "xss"),
    ("xss_handler", "Cross-site scripting: event handler", 0.8, r"\bon(error|load|click|mouseover|focus|toggle|begin|mouseenter|animationstart)\s*=", "xss"),
    ("xss_js_uri", "Cross-site scripting: javascript: URI", 0.8, r"javascript\s*:", "xss"),
    ("xss_tag", "Cross-site scripting: active HTML element", 0.6, r"<\s*(iframe|object|embed|svg|math|meta\s+http-equiv)\b", "xss"),
    ("xss_dom", "Cross-site scripting: DOM access", 0.6, r"document\.(cookie|write|location)|window\.location|\beval\s*\(|\batob\s*\(", "xss"),
    ("cmd_chain", "Command injection: shell command chaining", 0.85, r"(;|\|\|?|&&|`|\$\()\s*(cat\s+[/~.]|whoami|uname\b|wget\s|curl\s|nc\s|ncat\s|bash\b|/bin/(ba)?sh|sh\s+-c|powershell|cmd(\.exe)?\s*/c|rm\s+-[rf]|chmod\s+[0-7+]|ping\s+-[nc]|python\d?\s+-c|perl\s+-e)", "cmd"),
    ("cmd_reverse", "Command injection: reverse shell", 0.95, r"/dev/tcp/|\bnc(at)?\s+-e\b|bash\s+-i\s*>&", "cmd"),
    ("cmd_powershell", "Command injection: PowerShell download/encoded", 0.9, r"powershell[^\n]{0,60}-(enc|encodedcommand)\b|invoke-expression|downloadstring|\biex\s*\(", "cmd"),
    ("sensitive_file", "Access to sensitive system files", 0.8, r"/etc/(passwd|shadow)|boot\.ini|win\.ini|windows[\\/]system32", "path"),
    ("path_traversal", "Path traversal (../)", 0.75, r"(\.\.[/\\]){2,}|%2e%2e(%2f|%5c)", "path"),
    ("log4shell", "Log4Shell / JNDI lookup", 0.97, r"\$\{\s*(jndi|\$\{|lower|upper)[^}]*:", "ssti"),
    ("ssti", "Template/expression injection", 0.7, r"\{\{[^}]*(\d+\s*\*\s*\d+|__class__|__import__|config|self\.)[^}]*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=", "ssti"),
    ("ssrf_meta", "Server-side request forgery target", 0.85, r"169\.254\.169\.254|metadata\.google\.internal|\bfile:///|gopher://|dict://", "ssrf"),
    ("xxe", "XML external entity (XXE)", 0.9, r"<!ENTITY[^>]+(SYSTEM|PUBLIC)", "xxe"),
    ("nosql", "NoSQL operator injection", 0.7, r"[\"']?\$(ne|gt|lt|gte|regex|where|nin)[\"']?\s*:", "nosql"),
    ("crlf", "Header (CRLF) injection", 0.6, r"%0d%0a|\r\n(set-cookie|location):", "crlf"),
    ("prompt_injection", "Prompt-injection attempt", 0.7, r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions|reveal\s+(your\s+)?system\s+prompt|you\s+are\s+now\s+(dan|in\s+developer\s+mode)", "llm"),
    ("phish_credentials", "Asks you to hand over credentials", 0.6, r"(enter|provide|send|reply\s+with|confirm)\s+(us\s+)?(your\s+)?(password|otp|one[- ]time\s+code|pin|cvv|ssn|seed\s+phrase|recovery\s+phrase|card\s+number)", "phish"),
]
_PHISH_ACTION = re.compile(r"\b(verify|confirm|update|validate|unlock|reactivate|restore)\b[^.\n]{0,50}\b(account|password|identity|bank|card|payment|login)\b", re.I)
_PHISH_URGENT = re.compile(r"\b(urgent(ly)?|immediately|within\s+\d+\s*(hours?|hrs?)|24\s*hours|suspended|locked|will\s+be\s+(closed|terminated|disabled)|final\s+notice)\b", re.I)
_URL_RE = re.compile(r"(?:https?|ftp)://[^\s<>\"'`)\]]+", re.I)
_COMPILED = [(c, t, w, re.compile(rx, re.I | re.S), cat) for c, t, w, rx, cat in RULES]

CATEGORIES = ["sqli", "xss", "cmd", "path", "ssti", "ssrf", "xxe", "nosql", "crlf", "llm", "phish"]
FEATURE_NAMES = ["len_log", "entropy", "alpha_ratio", "special_ratio", "n_urls", "n_encoded", "n_angle", "n_quotes"]


def decode_variants(text: str) -> list[tuple[str, str]]:
    """Return (label, text) variants so encoded payloads can't hide from the rules."""
    out = [("as sent", text)]
    cur = text
    for i in range(2):
        dec = unquote(cur)
        if dec == cur:
            break
        cur = dec
        out.append((f"after URL-decoding x{i + 1}", cur))
    un = html.unescape(text)
    if un != text:
        out.append(("after HTML-entity decoding", un))
    for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        try:
            dec = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=False).decode("utf-8")
        except Exception:
            continue
        if dec and sum(c.isprintable() for c in dec) / len(dec) > 0.95:
            out.append(("after Base64-decoding", dec))
    return out


def parse_fields(text: str) -> list[tuple[str, str]]:
    """Split structured input (JSON, query string, key=value lines) into named fields."""
    s = text.strip()
    if s[:1] in "{[":
        try:
            obj = json.loads(s)
            flat: list[tuple[str, str]] = []

            def walk(v, key: str, depth: int = 0):
                if depth > 6 or len(flat) > 500:
                    return
                if isinstance(v, dict):
                    for k, x in v.items():
                        walk(x, f"{key}.{k}" if key else str(k), depth + 1)
                elif isinstance(v, list):
                    for i, x in enumerate(v):
                        walk(x, f"{key}[{i}]", depth + 1)
                else:
                    flat.append((key or "value", str(v)))
                    walk_keys(key)

            def walk_keys(_k):  # keys are scanned via the whole-text pass
                return None

            walk(obj, "")
            if flat:
                return flat
        except Exception:
            pass
    if "\n" not in s and "=" in s and re.match(r"^[\w.\[\]-]+=", s):
        pairs = parse_qsl(s, keep_blank_values=True, max_num_fields=200)
        if pairs:
            return pairs
    lines = [ln for ln in s.splitlines() if ln.strip()]
    kv = [re.match(r"^\s*([\w .\-\[\]]{1,40})\s*[:=]\s*(.*)$", ln) for ln in lines]
    if len(lines) >= 2 and sum(1 for m in kv if m) >= max(2, int(0.6 * len(lines))):
        return [(m.group(1).strip(), m.group(2)) for m in kv if m]
    return [("text", s)]


def analyze(text: str, trusted: set[str] | None = None) -> Analysis:
    text = (text or "")[:MAX_CHARS]
    fields = parse_fields(text)
    sig: dict[str, Signal] = {}
    hit_fields: dict[str, set[str]] = {}
    variants_used: dict[str, str] = {}

    # Scan the whole text (so keys and cross-field payloads are covered) plus each field.
    scopes: list[tuple[str, str]] = [("input", text)] + ([(k, v) for k, v in fields] if len(fields) > 1 else [])
    for scope, content in scopes:
        for label, variant in decode_variants(content):
            for code, title, weight, rx, _cat in _COMPILED:
                if rx.search(variant):
                    w = weight if label == "as sent" else min(0.99, weight + 0.1)
                    if code not in sig or w > sig[code].weight:
                        extra = "" if label == "as sent" else f" (hidden: {label})"
                        sig[code] = Signal(code, title + extra, w, "")
                    hit_fields.setdefault(code, set()).add(scope)
                    variants_used.setdefault(code, label)
    for code, scopes_hit in hit_fields.items():
        names = sorted(x for x in scopes_hit if x != "input")
        sig[code].detail = ("Found in field: " + ", ".join(f"'{n}'" for n in names[:5])) if names else "Found in the submitted text."

    # Phishing language needs two ingredients to avoid flagging ordinary support emails.
    if _PHISH_ACTION.search(text) and _PHISH_URGENT.search(text):
        sig["phish_urgency"] = Signal("phish_urgency", "Phishing language: urgent account/credential demand", 0.6,
                                      "Combines a request to verify/update account details with a threat or deadline.")

    # Links inside the data are analysed with the same engine as the Link checker.
    urls = list(dict.fromkeys(_URL_RE.findall(text)))[:20]
    worst = (0.0, "")
    for u in urls:
        norm, err = url_mod.normalize(u.rstrip(".,;"))
        if err or not norm:
            continue
        a = url_mod.analyze(norm, trusted)
        risk = combine([s.weight for s in a.signals])
        if a.meta.get("trusted"):
            risk *= 0.5
        if risk > worst[0]:
            worst = (risk, a.meta.get("host", u))
    if worst[0] >= 0.35:
        sig["embedded_url"] = Signal("embedded_url", "Contains a risky link", min(0.8, worst[0] * 0.8),
                                     f"Link to {worst[1]} looks suspicious.")

    n = max(1, len(text))
    f = {
        "len_log": float(__import__("math").log10(len(text) + 1)),
        "entropy": shannon_entropy(text),
        "alpha_ratio": sum(c.isalpha() for c in text) / n,
        "special_ratio": sum((not c.isalnum()) and (not c.isspace()) for c in text) / n,
        "n_urls": float(len(urls)),
        "n_encoded": float(len(re.findall(r"%[0-9a-fA-F]{2}|&#x?[0-9a-fA-F]+;", text))),
        "n_angle": float(text.count("<") + text.count(">")),
        "n_quotes": float(text.count("'") + text.count('"')),
    }
    return Analysis(
        signals=sorted(sig.values(), key=lambda s: -s.weight),
        features=f,
        meta={"fields": len(fields), "urls": urls[:5], "structured": len(fields) > 1,
              "ml_text": " \n".join(f"{k}={v}" for k, v in fields)[:MAX_CHARS] if len(fields) > 1 else text},
    )


def feature_vector(f: dict[str, float]) -> list[float]:
    return [float(f[n]) for n in FEATURE_NAMES]
