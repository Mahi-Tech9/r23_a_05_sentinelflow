"""File analysis: static inspection only. Files are never opened, executed or rendered."""

from __future__ import annotations

import io
import math
import re
import zipfile
from pathlib import PurePath

from sentinelflow.analysis.common import Analysis, Signal, shannon_entropy

EICAR_MARKER = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
SCAN_WINDOW = 2 * 1024 * 1024  # bytes of content inspected for patterns

EXEC_EXT = {".exe", ".scr", ".com", ".pif", ".msi", ".dll", ".sys", ".bat", ".cmd"}
SCRIPT_EXT = {".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".hta", ".ps1", ".psm1", ".jar", ".lnk",
              ".reg", ".iso", ".img", ".chm", ".cpl", ".msc", ".sh", ".py", ".php", ".jsp", ".asp", ".aspx"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".xlam", ".dotm"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".csv", ".jpg",
           ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".zip", ".odt", ".ods"}
EXPECTED_KIND = {
    ".pdf": {"pdf"}, ".png": {"png"}, ".jpg": {"jpeg"}, ".jpeg": {"jpeg"}, ".gif": {"gif"},
    ".docx": {"zip", "office"}, ".xlsx": {"zip", "office"}, ".pptx": {"zip", "office"},
    ".zip": {"zip", "office"}, ".doc": {"ole", "text", "rtf"}, ".xls": {"ole", "text"},
    ".txt": {"text"}, ".csv": {"text"}, ".rtf": {"rtf", "text"}, ".svg": {"svg", "text"},
}
COMPRESSED_KINDS = {"zip", "office", "gzip", "png", "jpeg", "gif", "rar", "7z", "media"}

SUSPICIOUS_APIS = [
    b"VirtualAlloc", b"VirtualProtect", b"WriteProcessMemory", b"CreateRemoteThread", b"URLDownloadToFile",
    b"WinExec", b"ShellExecute", b"SetWindowsHookEx", b"IsDebuggerPresent", b"CryptEncrypt",
    b"GetAsyncKeyState", b"keybd_event", b"InternetOpen", b"RegSetValue", b"AdjustTokenPrivileges",
]
SCRIPT_PATTERNS: list[tuple[str, str, float, str, int]] = [
    # code, title, weight, regex, flags
    ("ps_encoded", "Obfuscated PowerShell", 0.85, r"powershell[^\n]{0,80}-(enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{20,}", re.I),
    ("ps_download", "Downloads and runs code", 0.85, r"(DownloadString|DownloadFile|Invoke-WebRequest|IEX\s*\(|Invoke-Expression|Net\.WebClient)", re.I),
    ("lolbin", "Abuses built-in Windows tools", 0.8, r"(certutil\s+-urlcache|bitsadmin\s+/transfer|regsvr32\s+/s|mshta\s+(http|vbscript)|rundll32\s+\w+\.dll,)", re.I),
    ("wscript_shell", "Script launches programs", 0.7, r"(WScript\.Shell|CreateObject\s*\(\s*[\"'](WScript|Scripting\.FileSystem|ADODB\.Stream|MSXML2))", re.I),
    ("js_obfuscation", "Obfuscated JavaScript", 0.65, r"(eval\s*\(\s*(atob|unescape|String\.fromCharCode)|(fromCharCode\s*\([^)]*\)[^;]{0,40}){3,})", re.I),
    ("macro_autorun", "Macro that runs automatically", 0.6, r"(Auto_?Open|Document_Open|Workbook_Open|AutoExec)\b", re.I),
    ("reverse_shell", "Reverse shell pattern", 0.95, r"(/dev/tcp/|nc(at)?\s+-e\s|bash\s+-i\s+>&|socket\.socket\([^)]*\)[^\n]{0,200}(subprocess|os\.dup2))", re.I),
    ("ransom_note", "Ransomware-style message", 0.7, r"(your\s+files\s+(have\s+been|are)\s+encrypted|decrypt(ion)?\s+key[^\n]{0,60}(bitcoin|btc|monero))", re.I),
    ("php_shell", "Web-shell code", 0.85, r"(<\?php[^?]{0,200}(eval|assert|system|passthru|shell_exec)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE))", re.I),
    ("html_smuggling", "HTML smuggling (file assembled in the browser)", 0.55, r"new\s+Blob\s*\(.{0,400}(msSaveOrOpenBlob|createObjectURL|\.download\s*=)", re.I | re.S),
    ("long_b64", "Large embedded encoded blob", 0.3, r"[A-Za-z0-9+/]{400,}={0,2}", 0),
]
TOKEN_GROUPS = [b"powershell", b"cmd.exe", b"eval(", b"base64", b"CreateObject", b"WScript", b"DownloadString",
                b"Invoke-Expression", b"http://", b"https://", b".onion", b"bitcoin", b"payload", b"shellcode"]

FEATURE_NAMES = [
    "log_size", "entropy", "entropy_head", "printable", "nulls", "highbyte",
    "is_pe", "is_elf", "is_pdf", "is_zip", "is_ole", "is_img", "is_text",
    "exec_ext", "script_ext", "macro_ext", "ext_mismatch", "tokens", "apis", "macro_marker",
    "pdf_js", "long_b64", "urls", "zip_exec_inside",
]


def sniff(data: bytes) -> str:
    h = data[:16]
    if h[:2] == b"MZ":
        return "pe"
    if h[:4] == b"\x7fELF":
        return "elf"
    if h[:4] == b"%PDF":
        return "pdf"
    if h[:4] == b"PK\x03\x04" or h[:4] == b"PK\x05\x06":
        return "zip"
    if h[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if h[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if h[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if h[:4] in (b"GIF8",) or h[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if h[:4] == b"Rar!":
        return "rar"
    if h[:4] == b"7z\xbc\xaf":
        return "7z"
    if h[:2] == b"\x1f\x8b":
        return "gzip"
    if h[:4] in (b"RIFF", b"\x00\x00\x00\x18", b"ID3\x03", b"ID3\x04") or h[4:8] == b"ftyp":
        return "media"
    sample = data[:4096]
    if sample.lstrip()[:5] == b"{\\rtf":
        return "rtf"
    if sample and b"<svg" in sample.lower() and b"\x00" not in sample:
        return "svg"
    if sample:
        printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13)) / len(sample)
        if printable > 0.93 and b"\x00" not in sample:
            return "script" if sample.startswith(b"#!") else "text"
    return "binary"



_SOF = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}


def _jpeg_parse(data: bytes) -> tuple[int | None, tuple[int, int] | None]:
    """-> (offset just after the EOI marker, (width, height)); walks the marker segments properly."""
    n, i, dims = len(data), 2, None
    try:
        while i + 4 <= n:
            if data[i] != 0xFF:
                i += 1
                continue
            m = data[i + 1]
            if m == 0xFF:
                i += 1
                continue
            if m == 0xD9:
                return i + 2, dims
            if m in (0xD8, 0x01) or 0xD0 <= m <= 0xD7:
                i += 2
                continue
            seg = int.from_bytes(data[i + 2:i + 4], "big")
            if m in _SOF and i + 9 <= n:
                dims = (int.from_bytes(data[i + 7:i + 9], "big"), int.from_bytes(data[i + 5:i + 7], "big"))
            i += 2 + max(seg, 2)
            if m == 0xDA:  # entropy-coded data until the next real marker
                while True:
                    j = data.find(b"\xff", i)
                    if j < 0 or j + 1 >= n:
                        return None, dims
                    nxt = data[j + 1]
                    if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
                        i = j + 2 if nxt != 0xFF else j + 1
                        continue
                    i = j
                    break
    except Exception:
        pass
    return None, dims


def _png_parse(data: bytes) -> tuple[int | None, tuple[int, int] | None]:
    valid = len(data) >= 33 and data[12:16] == b"IHDR" and int.from_bytes(data[8:12], "big") == 13  # only trust a well-formed header
    dims = (int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")) if valid else None
    pos, n = 8, len(data)
    while pos + 8 <= n:
        length = int.from_bytes(data[pos:pos + 4], "big")
        typ = data[pos + 4:pos + 8]
        pos += 12 + length
        if typ == b"IEND":
            return min(pos, n), dims
        if length > n:
            break
    return None, dims


def _gif_parse(data: bytes) -> tuple[int | None, tuple[int, int] | None]:
    n = len(data)
    if n < 13:
        return None, None
    dims = (int.from_bytes(data[6:8], "little"), int.from_bytes(data[8:10], "little"))
    i = 13 + (3 * 2 ** ((data[10] & 7) + 1) if data[10] & 0x80 else 0)

    def sub(i):
        while i < n:
            sz = data[i]
            i += 1
            if sz == 0:
                return i
            i += sz
        return None

    try:
        while i is not None and i < n:
            b = data[i]
            if b == 0x3B:
                return i + 1, dims
            if b == 0x21:
                i = sub(i + 2)
            elif b == 0x2C:
                f = data[i + 9]
                i += 10 + (3 * 2 ** ((f & 7) + 1) if f & 0x80 else 0) + 1
                i = sub(i)
            else:
                break
    except Exception:
        pass
    return None, dims


def image_structure(kind: str, data: bytes) -> dict:
    """Locate the logical end of an image and any dimensions, so hidden appended payloads can be spotted."""
    end, dims = {"jpeg": _jpeg_parse, "png": _png_parse, "gif": _gif_parse}[kind](data)
    trailing = data[end:].rstrip(b"\x00\r\n \x1a") if end is not None else b""
    return {"end": end, "dims": dims, "trailing": trailing}


def _zip_info(data: bytes) -> dict:
    out = {"names": [], "ok": False, "encrypted": False, "ratio": 0.0, "total": 0, "slip": False,
           "macro": False, "exec_inside": [], "ext_template": False, "dde": False, "many": False,
           "embedded": [], "equation": False}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return out
    out["ok"] = True
    infos = zf.infolist()
    out["many"] = len(infos) > 5000
    comp = sum(i.compress_size for i in infos) or 1
    total = sum(i.file_size for i in infos)
    out["total"], out["ratio"] = total, total / comp
    for i in infos[:5000]:
        n = i.filename
        out["names"].append(n)
        if i.flag_bits & 0x1:
            out["encrypted"] = True
        if n.startswith("/") or ".." in PurePath(n).parts:
            out["slip"] = True
        low = n.lower()
        if low.endswith("vbaproject.bin"):
            out["macro"] = True
        if "/embeddings/" in low:
            out["embedded"].append(n)
        if low.endswith((".exe", ".dll", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".jar", ".lnk", ".hta", ".msi")):
            out["exec_inside"].append(n)
    if out["ok"] and not out["slip"] and total < 200 * 1024 * 1024:
        for i in infos[:300]:
            low = i.filename.lower()
            try:
                if low.endswith(".rels") and i.file_size < 65536:
                    body = zf.read(i)
                    if re.search(rb'TargetMode="External"', body) and re.search(rb'Target="https?://', body) and b"attachedTemplate" in body:
                        out["ext_template"] = True
                elif "/embeddings/" in low and i.file_size < 1_000_000:
                    body = zf.read(i)
                    if b"Equation.3" in body or b"Microsoft Equation" in body or b"E\x00q\x00u\x00a\x00t\x00i\x00o\x00n\x00" in body:
                        out["equation"] = True
                elif low.startswith("xl/externallinks/") and low.endswith(".xml") and i.file_size < 1_000_000:
                    if re.search(rb"<(ddeLink|oleLink)\b", zf.read(i)):
                        out["dde"] = True
                elif low.startswith("word/") and low.endswith(".xml") and i.file_size < 2_000_000:
                    body = zf.read(i)
                    if b"DDEAUTO" in body or re.search(rb"<w:instrText[^>]*>\s*DDE\b", body):
                        out["dde"] = True
            except Exception:
                continue
    return out


def analyze(filename: str, data: bytes) -> Analysis:
    name = PurePath(filename or "file").name
    low = name.lower()
    ext = PurePath(low).suffix
    kind = sniff(data)
    window = data[:SCAN_WINDOW]
    ent = shannon_entropy(window[:1_000_000])
    ent_head = shannon_entropy(data[:4096])
    n = max(1, len(window))
    printable = sum(1 for b in window[:200_000] if 32 <= b < 127 or b in (9, 10, 13)) / max(1, min(n, 200_000))
    nulls = window[:200_000].count(0) / max(1, min(n, 200_000))
    highb = sum(1 for b in window[:200_000] if b >= 128) / max(1, min(n, 200_000))
    text = window.decode("latin-1") if kind not in COMPRESSED_KINDS else ""

    s: list[Signal] = []
    zinfo = _zip_info(data) if kind in {"zip", "office"} else {}
    office = bool(zinfo.get("ok") and any(n_.startswith(("word/", "xl/", "ppt/")) for n_ in zinfo["names"]))
    if office:
        kind = "office"

    # ---- identity / disguise -----------------------------------------------------------------
    if EICAR_MARKER in window:
        s.append(Signal("eicar", "EICAR antivirus test file", 1.0, "Industry-standard harmless test string that every antivirus must flag."))
    if "\u202e" in name:
        s.append(Signal("rtlo", "Filename uses a right-to-left override character", 0.85, "Used to make an .exe look like a different file type."))
    if re.search(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|csv|zip)\.(exe|scr|bat|cmd|js|vbs|ps1|com|lnk|hta|jar)$", low):
        s.append(Signal("double_ext", "Double file extension", 0.85, f"'{name}' pretends to be a document but is a program/script."))
    if ext in EXEC_EXT:
        s.append(Signal("exec_ext", f"Executable file type ({ext})", 0.4, "Programs can do anything on your computer when run."))
    elif ext in SCRIPT_EXT:
        s.append(Signal("script_ext", f"Script/launcher file type ({ext})", 0.35, "Scripts are a common malware delivery format."))
    elif ext in MACRO_EXT:
        s.append(Signal("macro_ext", f"Macro-enabled Office file ({ext})", 0.3, "Macros are a classic way to run malware."))

    ext_mismatch = False
    if kind in {"pe", "elf"} and ext not in EXEC_EXT | SCRIPT_EXT:
        ext_mismatch = True
        s.append(Signal("disguised_exe", "Program disguised as another file type", 0.85,
                        f"Content is a {'Windows' if kind == 'pe' else 'Linux'} executable but the name says '{ext or 'no extension'}'."))
    elif ext in EXPECTED_KIND and kind not in EXPECTED_KIND[ext] and kind not in {"binary"}:
        ext_mismatch = True
        s.append(Signal("ext_mismatch", "File type doesn't match its extension", 0.3, f"Name says '{ext}', content looks like '{kind}'."))
    if kind == "pe":
        s.append(Signal("pe_header", "Windows executable content", 0.15, "File begins with the 'MZ' program header."))
    if kind == "elf":
        s.append(Signal("elf_header", "Linux executable content", 0.15, "File begins with the ELF program header."))

    # ---- structure-specific ------------------------------------------------------------------
    if kind == "pe":
        found = [a.decode() for a in SUSPICIOUS_APIS if a in window]
        if len(found) >= 3:
            s.append(Signal("suspicious_apis", f"Uses {len(found)} process-injection / surveillance APIs", min(0.65, 0.2 * len(found)), ", ".join(found[:8])))
        if ent > 7.0:
            s.append(Signal("packed", "Packed or encrypted program", 0.5, f"Entropy {ent:.2f}/8: code is likely hidden to evade scanners."))
    elif ent > 7.5 and kind not in COMPRESSED_KINDS and kind != "pdf" and len(data) > 2048:
        s.append(Signal("high_entropy", "Looks encrypted/obfuscated", 0.4, f"Entropy {ent:.2f}/8 for an unrecognised file type."))

    if kind == "pdf":
        pdf_js = bool(re.search(rb"/(JavaScript|JS)\b", window))
        # Names can be hidden with #xx escapes (e.g. /J#61vaScript); decode and compare.
        hidden = set()
        for m_ in list(re.finditer(rb"/([A-Za-z0-9#]{2,40})", window))[:6000]:
            nm = m_.group(1)
            if b"#" in nm:
                dec = re.sub(rb"#([0-9A-Fa-f]{2})", lambda x: bytes([int(x.group(1), 16)]), nm).lower()
                if dec in {b"javascript", b"js", b"launch", b"openaction", b"embeddedfile", b"richmedia"}:
                    hidden.add(dec.decode())
        if hidden:
            pdf_js = pdf_js or bool(hidden & {"javascript", "js"})
            s.append(Signal("pdf_obfuscated", "PDF hides action keywords with escapes", 0.7, "Obfuscated names: " + ", ".join(sorted(hidden)) + ". A classic evasion trick."))
        if pdf_js:
            s.append(Signal("pdf_js", "PDF contains JavaScript", 0.6, "Rare in legitimate documents; used in exploit PDFs."))
        if re.search(rb"/Launch\b", window):
            s.append(Signal("pdf_launch", "PDF can launch programs", 0.7, "Contains a /Launch action."))
        if re.search(rb"/(OpenAction|AA)\b", window):
            s.append(Signal("pdf_auto", "PDF runs an action automatically on open", 0.3 if pdf_js else 0.12, "OpenAction / additional-action present" + (" together with JavaScript." if pdf_js else ".")))
        if re.search(rb"/EmbeddedFile\b", window):
            s.append(Signal("pdf_embed", "PDF has embedded files", 0.3, "Attachments hidden inside the PDF."))
        if re.search(rb"/URI\s*\([^)]{0,300}\.(exe|scr|bat|cmd|ps1|vbs|jar|msi)\b", window, re.I):
            s.append(Signal("pdf_uri_exec", "PDF link points at a program", 0.5, "A clickable link downloads an executable/script."))
        if re.search(rb"/RichMedia\b", window):
            s.append(Signal("pdf_richmedia", "PDF embeds rich media (Flash/3D)", 0.45, "Historically a rich source of exploits."))
        if re.search(rb"/SubmitForm\b|/ImportData\b", window):
            s.append(Signal("pdf_submit", "PDF form sends data to a server", 0.25, "SubmitForm/ImportData action present."))
        if re.search(rb"/XFA\b", window):
            s.append(Signal("pdf_xfa", "PDF uses XFA forms", 0.2, "XML Forms Architecture has a long exploit history."))
        if re.search(rb"/Encrypt\b", window):
            s.append(Signal("pdf_encrypted", "Encrypted PDF (content not inspectable)", 0.2, "Hidden content cannot be checked."))

    if zinfo.get("ok"):
        if zinfo["macro"]:
            s.append(Signal("macro", "Contains VBA macros", 0.6, "vbaProject.bin found inside the document."))
        if zinfo["exec_inside"]:
            s.append(Signal("exec_inside", "Archive contains programs/scripts", 0.55, ", ".join(zinfo["exec_inside"][:5])))
        if zinfo["encrypted"]:
            s.append(Signal("zip_encrypted", "Password-protected archive", 0.3, "Contents can't be inspected, a common way to evade scanners."))
        if zinfo["slip"]:
            s.append(Signal("zip_slip", "Archive tries to write outside its folder", 0.8, "Entries contain '..' or absolute paths (zip-slip)."))
        if zinfo["ratio"] > 100 and zinfo["total"] > 50 * 1024 * 1024 or zinfo["total"] > 500 * 1024 * 1024:
            s.append(Signal("zip_bomb", "Possible decompression bomb", 0.8, f"Expands {zinfo['ratio']:.0f}x to {zinfo['total'] // (1024 * 1024)} MB."))
        if zinfo["many"]:
            s.append(Signal("zip_many", "Archive has an unusual number of entries", 0.4, "More than 5,000 files."))
        if zinfo["equation"]:
            s.append(Signal("equation_exploit", "Embedded Equation Editor object", 0.85, "Matches the pattern used by the CVE-2017-11882 family of exploits."))
        elif zinfo["embedded"]:
            s.append(Signal("ooxml_embedded", "Document embeds other objects", 0.35, ", ".join(zinfo["embedded"][:4])))
        if zinfo["ext_template"]:
            s.append(Signal("remote_template", "Document loads a remote template", 0.45, "Template injection: fetches content from the internet when opened."))
        if zinfo["dde"]:
            s.append(Signal("dde", "Document uses DDE command fields", 0.8, "Can execute commands without macros."))
    if kind == "ole" and (b"_VBA_PROJECT" in window or b"V\x00B\x00A\x00" in window):
        s.append(Signal("macro", "Contains VBA macros", 0.55, "Legacy Office file with a VBA project."))
    if kind == "ole":
        if b"Equation.3" in window or b"E\x00q\x00u\x00a\x00t\x00i\x00o\x00n\x00" in window:
            s.append(Signal("equation_exploit", "Embedded Equation Editor object", 0.85, "Matches the pattern used by the CVE-2017-11882 family of exploits."))
        if b"Ole10Native" in window or b"O\x00l\x00e\x001\x000\x00N\x00a\x00t\x00i\x00v\x00e" in window:
            s.append(Signal("ole_embedded", "Document embeds a packaged file", 0.4, "An Ole10Native stream can carry an executable."))
    if kind == "rtf" and re.search(r"\\(objdata|objupdate|objemb|objautlink)", text):
        s.append(Signal("rtf_object", "RTF with embedded/auto-updating objects", 0.6, "Used to smuggle exploit objects into Word."))

    # ---- content patterns (script-like text, also inside binaries) ---------------------------
    n_b64 = 0
    if text:
        for code, title, weight, rx, flags in SCRIPT_PATTERNS:
            m = re.search(rx, text, flags)
            if m:
                if code == "long_b64":
                    n_b64 = len(re.findall(rx, text))
                snippet = m.group(0)[:80].replace("\n", " ")
                s.append(Signal(code, title, weight, f"Matched: {snippet}" if code != "long_b64" else "Base64-like string of 400+ characters."))
    img = None
    if kind in {"jpeg", "png", "gif"}:
        img = image_structure(kind, data)
        tr = img["trailing"]
        if tr:
            head = tr[:8]
            if head[:2] == b"MZ" or head[:4] == b"\x7fELF":
                s.append(Signal("img_hidden_exe", "Executable hidden after the image", 0.92, f"{len(tr):,} bytes of program code follow the end of the picture."))
            elif head[:2] == b"PK" or head[:4] in (b"Rar!", b"7z\xbc\xaf", b"%PDF") or head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
                s.append(Signal("img_hidden_archive", "Archive or document hidden after the image", 0.75, f"{len(tr):,} bytes appended after the picture ends."))
            elif len(tr) > 256:
                s.append(Signal("img_trailing_data", "Extra data appended after the image", 0.4, f"{len(tr):,} unexplained bytes follow the end of the picture."))
        if img["dims"] and img["dims"][0] * img["dims"][1] > 100_000_000:
            s.append(Signal("img_pixel_bomb", "Extreme image dimensions", 0.45, f"{img['dims'][0]}x{img['dims'][1]} pixels can exhaust memory (decompression bomb)."))
        if re.search(rb"(<\?php|<script\b|eval\s*\(|powershell|cmd\.exe|document\.write|onerror\s*=|/bin/sh)", window):
            s.append(Signal("polyglot", "Image with hidden code", 0.7, "Script/shell markers found inside an image file (often in metadata)."))
    if kind == "svg":
        svg_rules = [("svg_script", "SVG contains a <script>", 0.8, r"<\s*script\b"), ("svg_handler", "SVG has event-handler code", 0.7, r"\son(load|error|click|mouseover|begin)\s*="),
                     ("svg_js_uri", "SVG uses a javascript: link", 0.75, r"javascript\s*:"), ("svg_foreign", "SVG embeds HTML (foreignObject)", 0.5, r"<\s*foreignObject\b"),
                     ("svg_external", "SVG loads external content", 0.35, r"(xlink:)?href\s*=\s*[\"']https?://"), ("svg_entity", "SVG declares XML entities", 0.7, r"<!ENTITY")]
        for code, title, w_, rx in svg_rules:
            if re.search(rx, text, re.I):
                s.append(Signal(code, title, w_, "Pictures should be pure graphics, not programs."))

    api_count = sum(1 for a in SUSPICIOUS_APIS if a in window) if kind in {"pe", "binary", "elf"} else 0
    tokens = sum(1 for t in TOKEN_GROUPS if t.lower() in window.lower()) if kind not in COMPRESSED_KINDS else 0
    urls = len(re.findall(rb"https?://", window[:500_000]))

    f = {
        "log_size": math.log10(len(data) + 1), "entropy": ent, "entropy_head": ent_head, "printable": printable,
        "nulls": nulls, "highbyte": highb, "is_pe": float(kind == "pe"), "is_elf": float(kind == "elf"),
        "is_pdf": float(kind == "pdf"), "is_zip": float(kind in {"zip", "office"}), "is_ole": float(kind == "ole"),
        "is_img": float(kind in {"png", "jpeg", "gif"}), "is_text": float(kind in {"text", "script", "svg", "rtf"}),
        "exec_ext": float(ext in EXEC_EXT), "script_ext": float(ext in SCRIPT_EXT), "macro_ext": float(ext in MACRO_EXT),
        "ext_mismatch": float(ext_mismatch), "tokens": tokens, "apis": api_count,
        "macro_marker": float(bool(zinfo.get("macro")) or (kind == "ole" and b"_VBA_PROJECT" in window)),
        "pdf_js": float(kind == "pdf" and bool(re.search(rb"/(JavaScript|JS)\b", window))),
        "long_b64": n_b64, "urls": min(urls, 50), "zip_exec_inside": float(bool(zinfo.get("exec_inside"))),
    }
    return Analysis(signals=s, features=f, meta={"kind": kind, "ext": ext, "entropy": round(ent, 2), "name": name, "size": len(data)})


def feature_vector(f: dict[str, float]) -> list[float]:
    return [float(f[n]) for n in FEATURE_NAMES]
