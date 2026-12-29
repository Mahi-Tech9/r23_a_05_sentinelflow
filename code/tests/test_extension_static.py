"""Static checks on the extension package: manifest integrity, CSP-safe pages, no placeholders, JS unit tests."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

EXT = Path(__file__).resolve().parents[1] / "extension"


def manifest():
    return json.loads((EXT / "manifest.json").read_text())


def test_manifest_is_mv3_and_references_exist():
    m = manifest()
    assert m["manifest_version"] == 3
    refs = [m["background"]["service_worker"], m["action"]["default_popup"], m["options_ui"]["page"], *m["icons"].values(), *m["action"]["default_icon"].values()]
    for cs in m["content_scripts"]:
        refs += cs["js"]
    for r in refs:
        assert (EXT / r).exists(), r
    assert m["background"].get("type") == "module"
    for need in ("downloads", "contextMenus", "notifications", "storage", "webNavigation", "alarms", "webRequest"):
        assert need in m["permissions"]
    for host in ("mail.google.com", "mail-attachment.googleusercontent.com"):
        assert any(host in h for h in m["host_permissions"]), host
    for host in ("virustotal.com", "urlscan.io", "urlhaus-api.abuse.ch", "mb-api.abuse.ch", "otx.alienvault.com", "api.metadefender.com", "api.abuseipdb.com"):
        assert any(host in h for h in m["host_permissions"]), host


def test_required_deliverable_files_exist():
    for f in ("manifest.json", "background.js", "api/providers.js", "api/waterfall.js", "popup/popup.html", "popup/popup.css", "popup/popup.js",
              "options/options.html", "options/options.css", "options/options.js", "README.md"):
        assert (EXT / f).exists(), f


def test_relative_imports_resolve():
    for js in EXT.rglob("*.js"):
        if "tests" in js.parts:
            continue
        for imp in re.findall(r'from\s+"(\.{1,2}/[^"]+)"', js.read_text()):
            assert (js.parent / imp).resolve().exists(), f"{js.name} imports missing {imp}"
    for html in EXT.rglob("*.html"):
        for src in re.findall(r'(?:src|href)="(\.{0,2}/?[^":#]+\.(?:js|css|png))"', html.read_text()):
            assert (html.parent / src).resolve().exists(), f"{html.name} references missing {src}"


def test_pages_are_csp_safe_and_code_is_complete():
    for html in EXT.rglob("*.html"):
        t = html.read_text()
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", t), f"inline script in {html.name}"
        assert " onclick=" not in t and 'style="' not in t, html.name
    for f in list(EXT.rglob("*.js")) + list(EXT.rglob("*.html")) + list(EXT.rglob("*.css")):
        if "tests" in f.parts:
            continue
        text = f.read_text()
        assert "TODO" not in text and "FIXME" not in text and "placeholder code" not in text.lower(), f.name
        assert not re.search(r"\beval\s*\(|new Function\(", text), f.name


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js not installed")
def test_extension_unit_tests_pass():
    r = subprocess.run(["node", "--test", *map(str, sorted((EXT / "tests").glob("*.test.mjs")))], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-1000:]


def test_new_protection_settings_exist_everywhere():
    storage = (EXT / "lib/storage.js").read_text()
    options_html = (EXT / "options/options.html").read_text()
    options_js = (EXT / "options/options.js").read_text()
    for key in ("deepScanFiles", "interstitialFiles"):
        assert key in storage and f'id="{key}"' in options_html and f'"{key}"' in options_js, key
    blocked = (EXT / "blocked/blocked.js").read_text()
    assert 'mode") === "scan"' in blocked and "scanTarget" in blocked
    assert "scanFile" in (EXT / "lib/server.js").read_text() and "scan-file" in (EXT / "lib/server.js").read_text()


def test_third_party_providers_never_receive_file_bytes():
    """Adapters only build requests from the indicator string; no adapter reads or posts file data."""
    providers = (EXT / "api/providers.js").read_text()
    assert "arrayBuffer" not in providers and "Blob" not in providers and "FormData" not in providers
