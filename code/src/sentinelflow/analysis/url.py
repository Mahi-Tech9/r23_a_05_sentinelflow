"""Link analysis. The URL is NEVER fetched: everything is judged from its text, offline."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from sentinelflow.analysis.common import Analysis, Signal, shannon_entropy

MAX_URL_LEN = 2048
SUSPICIOUS_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "support", "icu",
    "loan", "country", "kim", "men", "gdn", "bid", "stream", "download", "cam", "rest", "monster",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"}
PHISH_WORDS = (
    "login", "signin", "verify", "secure", "account", "update", "confirm", "password", "banking",
    "wallet", "billing", "suspend", "unlock", "recover", "validate", "authenticate",
)
BRANDS = (
    "paypal", "apple", "google", "microsoft", "amazon", "netflix", "facebook", "instagram",
    "whatsapp", "linkedin", "dropbox", "adobe", "binance", "coinbase", "sbi", "hdfc", "icici",
    "paytm", "phonepe", "flipkart", "outlook", "office365", "steam", "dhl", "fedex",
)
EXEC_EXT = (".exe", ".scr", ".bat", ".cmd", ".msi", ".apk", ".jar", ".ps1", ".vbs", ".js", ".hta", ".lnk", ".dll", ".iso")
MULTI_SUFFIX = {"co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "org.in", "gov.in", "ac.in", "net.in",
                "com.au", "net.au", "co.jp", "co.nz", "com.br", "co.za", "com.cn", "com.sg"}

FEATURE_NAMES = [
    "len", "host_len", "path_len", "query_len", "dots", "hyphens", "digits", "digit_ratio",
    "special", "has_ip", "has_at", "is_https", "odd_port", "subdomains", "bad_tld",
    "host_entropy", "phish_words", "brand_misuse", "punycode", "exec_ext", "params",
    "pct_encoded", "double_slash", "long_label", "shortener", "scheme_bad",
]

_IPV4_OBF = re.compile(r"^(0x[0-9a-f]+|\d{8,10})$", re.I)


def normalize(raw: str) -> tuple[str | None, str | None]:
    """Return (normalized_url, error)."""
    raw = (raw or "").strip()
    if not raw:
        return None, "Enter a link to check."
    if len(raw) > MAX_URL_LEN:
        return None, f"Link is longer than {MAX_URL_LEN} characters."
    if re.search(r"[\s\x00-\x1f\x7f]", raw):
        return None, "Links cannot contain spaces or control characters."
    if "://" not in raw and not re.match(r"^(javascript|data|file|vbscript|mailto):", raw, re.I):
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
    except ValueError:
        return None, "That doesn't look like a valid link."
    scheme = parts.scheme.lower()
    host = (parts.hostname or "") if parts.netloc else ""
    if scheme in {"http", "https", "ftp"} and not host:
        return None, "That doesn't look like a valid link."
    netloc = parts.netloc.lower() if scheme in {"http", "https", "ftp"} else parts.netloc
    norm = parts._replace(scheme=scheme, netloc=netloc, fragment="").geturl()
    return norm, None


def registered_domain(host: str) -> str:
    labels = host.lower().strip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in MULTI_SUFFIX:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _private_target(host: str) -> bool:
    if host in {"localhost", "metadata.google.internal"} or host.endswith((".local", ".internal")):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def _brand_misuse(host: str, reg: str) -> str | None:
    """A brand name is a whole token of the host but is not the real registered domain."""
    reg_name = reg.split(".")[0]
    tokens = [t for t in re.split(r"[.\-_]", host) if t]
    for b in BRANDS:
        if b == reg_name:
            continue
        if any(t == b or (len(b) >= 6 and t.startswith(b)) for t in tokens):
            return b
    return None


def analyze(url: str, trusted: set[str] | None = None) -> Analysis:
    """`url` should already be normalized."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    path = unquote(parts.path or "")
    query = parts.query or ""
    reg = registered_domain(host) if host else ""
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    labels = host.split(".") if host else []
    has_ip = _is_ip(host)
    obf_ip = bool(_IPV4_OBF.match(host)) if host else False
    sub_count = max(0, len(labels) - (len(reg.split(".")) if reg else 2))
    port = parts.port if parts.netloc else None
    brand = _brand_misuse(host, reg) if host and not has_ip else None
    text_for_words = (host + " " + path).lower()
    phish_hits = sum(1 for w in PHISH_WORDS if w in text_for_words)
    exec_ext = path.lower().endswith(EXEC_EXT)
    digits = sum(c.isdigit() for c in url)
    special = sum(not c.isalnum() for c in url)
    longest_label = max((len(x) for x in labels), default=0)
    host_ent = shannon_entropy(host.replace(".", "")) if host else 0.0
    n_pct = len(re.findall(r"%[0-9a-fA-F]{2}", url))
    scheme_bad = scheme in {"javascript", "data", "vbscript", "file"}

    f = {
        "len": len(url), "host_len": len(host), "path_len": len(parts.path), "query_len": len(query),
        "dots": host.count("."), "hyphens": host.count("-"), "digits": digits,
        "digit_ratio": digits / max(1, len(url)), "special": special, "has_ip": float(has_ip or obf_ip),
        "has_at": float("@" in parts.netloc), "is_https": float(scheme == "https"),
        "odd_port": float(port not in (None, 80, 443)), "subdomains": sub_count,
        "bad_tld": float(tld in SUSPICIOUS_TLDS), "host_entropy": host_ent, "phish_words": phish_hits,
        "brand_misuse": float(brand is not None), "punycode": float("xn--" in host), "exec_ext": float(exec_ext),
        "params": len(parse_qsl(query, keep_blank_values=True)), "pct_encoded": n_pct,
        "double_slash": float("//" in parts.path or bool(re.search(r"(=|%3d)https?(://|%3a%2f%2f)", query, re.I))),
        "long_label": float(longest_label >= 20), "shortener": float(reg in SHORTENERS),
        "scheme_bad": float(scheme_bad),
    }

    s: list[Signal] = []
    if scheme_bad:
        s.append(Signal("bad_scheme", f"'{scheme}:' link", 0.9, "These link types run code or read local files instead of opening a website."))
    if obf_ip:
        s.append(Signal("obfuscated_ip", "Hidden IP address", 0.7, "The host is a number written in decimal/hex form to disguise an IP address."))
    elif has_ip:
        s.append(Signal("ip_host", "Raw IP address instead of a domain", 0.55, f"Host is {host}. Legitimate sites rarely ask you to log in on a bare IP."))
    if "@" in parts.netloc:
        s.append(Signal("at_symbol", "'@' inside the address", 0.5, "Everything before '@' is ignored by the browser; attackers use it to fake a trusted name."))
    if "xn--" in host:
        s.append(Signal("punycode", "Look-alike (punycode) domain", 0.35, "Internationalised characters can imitate well-known sites."))
    if tld in SUSPICIOUS_TLDS and not has_ip:
        s.append(Signal("bad_tld", f"Uncommon top-level domain '.{tld}'", 0.25, "This TLD is heavily abused for phishing and malware."))
    if brand:
        s.append(Signal("brand_misuse", f"Impersonates '{brand}'", 0.55, f"'{brand}' appears in the host but the real domain is {reg}."))
    if phish_hits >= 2:
        s.append(Signal("phish_words", "Several credential-related words", 0.35, "Words like login/verify/secure/account combined in the address."))
    if sub_count >= 4:
        s.append(Signal("many_subdomains", f"{sub_count} nested subdomains", 0.2, "Deep subdomain chains hide the real domain."))
    if host.count("-") >= 3:
        s.append(Signal("many_hyphens", "Many hyphens in the domain", 0.2, "Typical of throw-away phishing domains."))
    if longest_label >= 12 and host_ent > 3.4 and not has_ip:
        s.append(Signal("random_host", "Random-looking domain name", 0.25, "High-entropy names are common in generated (DGA) malware domains."))
    if exec_ext:
        s.append(Signal("exec_download", "Link points at an executable/script file", 0.45, "Opening it would download a program."))
    if f["double_slash"]:
        s.append(Signal("redirect", "Embedded redirect to another site", 0.2, "The address contains another URL, often used to bounce through a trusted site."))
    if port not in (None, 80, 443):
        s.append(Signal("odd_port", f"Unusual port {port}", 0.15, "Legitimate sites almost always use the default ports."))
    if scheme == "http" and host:
        s.append(Signal("no_https", "Not encrypted (http)", 0.1, "Anything you type could be read or changed in transit."))
    if len(url) > 200:
        s.append(Signal("very_long", "Very long address", 0.2, f"{len(url)} characters."))
    elif len(url) > 100:
        s.append(Signal("long", "Long address", 0.08, f"{len(url)} characters."))
    if n_pct >= 8:
        s.append(Signal("heavy_encoding", "Heavily percent-encoded", 0.15, "Encoding can hide the real destination or payload."))
    if reg in SHORTENERS:
        s.append(Signal("shortener", "Link shortener", 0.2, "The real destination is hidden."))
    if host and _private_target(host):
        s.append(Signal("internal_target", "Points at an internal/private address", 0.35, "Such links can be abused to reach internal services (SSRF)."))

    is_trusted = bool(trusted and reg in trusted and not has_ip and "@" not in parts.netloc)
    if is_trusted:  # well-known site: purely cosmetic URL oddities matter much less
        soft = {"phish_words", "many_hyphens", "long", "very_long", "no_https", "heavy_encoding", "redirect", "many_subdomains"}
        for sig in s:
            if sig.code in soft:
                sig.weight *= 0.3
    return Analysis(
        signals=s,
        features=f,
        meta={"host": host, "registered_domain": reg, "trusted": is_trusted, "scheme": scheme},
    )


def feature_vector(f: dict[str, float]) -> list[float]:
    return [float(f[n]) for n in FEATURE_NAMES]
