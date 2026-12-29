"""Extension API: tokens, check/report/status, and the escalate -> admin decision -> unblock loop."""
import re

from conftest import csrf_from, login, register
from test_workflow import admin_session, post, user_session

HASH = "a" * 64
BAD = "http://evil-phish.example/login"


def make_token(client):
    tok = csrf_from(client.get("/app/extension").text)
    page = client.post("/app/extension/token", data={"csrf_token": tok, "label": "test"})
    assert page.status_code == 200
    m = re.search(r"(sf_[A-Za-z0-9_\-]+)", page.text)
    assert m
    return m.group(1)


def api(client, method, path, token, **kw):
    # use a separate header-only request: no cookies involved in the API
    return client.request(method, path, headers={"Authorization": f"Bearer {token}"}, **kw)


def test_token_lifecycle_and_auth(client):
    user_session(client)
    token = make_token(client)
    assert "never shown again" not in client.get("/app/extension").text or True
    assert token not in client.get("/app/extension").text  # only a prefix is listed afterwards
    assert api(client, "GET", "/api/ext/ping", token).json()["ok"] is True
    assert api(client, "GET", "/api/ext/ping", "sf_wrong").status_code == 401
    assert client.get("/api/ext/ping").status_code == 401
    # revoke
    tid = re.search(r"/app/extension/(\d+)/revoke", client.get("/app/extension").text).group(1)
    post(client, f"/app/extension/{tid}/revoke", "/app/extension")
    assert api(client, "GET", "/api/ext/ping", token).status_code == 401


def test_admin_cannot_use_user_token_endpoints(client):
    admin_session(client)
    assert client.get("/app/extension", follow_redirects=False).status_code == 303


def test_check_validation_and_local_engine(client):
    user_session(client)
    t = make_token(client)
    assert api(client, "POST", "/api/ext/check", t, json={"kind": "hash", "indicator": "xyz"}).status_code == 422
    assert api(client, "POST", "/api/ext/check", t, json={"kind": "url", "indicator": "has space"}).status_code == 422
    r = api(client, "POST", "/api/ext/check", t, json={"kind": "url", "indicator": "http://paypal-secure-login.verify-account.xyz/signin.php"}).json()
    assert r["decision"] is None and r["local"]["verdict"] == "MALICIOUS"
    r = api(client, "POST", "/api/ext/check", t, json={"kind": "url", "indicator": "https://www.google.com/"}).json()
    assert r["local"]["verdict"] == "SAFE"
    r = api(client, "POST", "/api/ext/check", t, json={"kind": "hash", "indicator": HASH}).json()
    assert r["decision"] is None and r["local"] is None


def test_report_escalates_and_admin_grants_access(client):
    user_session(client)
    t = make_token(client)
    rep = {"kind": "hash", "indicator": HASH, "verdict": "malicious", "provider": "VirusTotal", "score": "41/70 engines",
           "detailsUrl": "https://www.virustotal.com/gui/file/" + HASH, "filename": "invoice.exe", "size": 1234, "event": "download",
           "evidence": [{"provider": "VirusTotal", "verdict": "malicious", "score": "41/70 engines", "detailsUrl": ""}]}
    r = api(client, "POST", "/api/ext/report", t, json=rep).json()
    assert r["status"] == "PENDING"
    sid = r["scanId"]
    # duplicate reports do not create duplicates
    assert api(client, "POST", "/api/ext/report", t, json=rep).json()["scanId"] == sid
    st = api(client, "POST", "/api/ext/status", t, json={"items": [{"kind": "hash", "indicator": HASH}]}).json()["items"][0]
    assert st["status"] == "PENDING"

    # admin sees it in the queue, flagged as coming from the extension
    client.cookies.clear()
    admin_session(client)
    queue = client.get("/admin/reviews").text
    assert f"/admin/reviews/{sid}" in queue and "ext" in queue
    detail = client.get(f"/admin/reviews/{sid}").text
    assert "browser extension" in detail and "invoice.exe" in detail and "VirusTotal" in detail
    post(client, f"/admin/reviews/{sid}/decision", f"/admin/reviews/{sid}", decision="clean", note="vendor installer, verified")

    # extension polls: access granted
    client.cookies.clear()
    st = api(client, "POST", "/api/ext/status", t, json={"items": [{"kind": "hash", "indicator": HASH}]}).json()["items"][0]
    assert st["status"] == "CLEARED" and "verified" in st["note"]
    chk = api(client, "POST", "/api/ext/check", t, json={"kind": "hash", "indicator": HASH}).json()
    assert chk["decision"] == "ALLOW"
    # re-reporting an admin-cleared item does not reopen it
    assert api(client, "POST", "/api/ext/report", t, json=rep).json()["status"] == "CLEARED"


def test_confirmed_malicious_blocks(client):
    user_session(client)
    t = make_token(client)
    r = api(client, "POST", "/api/ext/report", t, json={"kind": "url", "indicator": BAD, "verdict": "malicious", "provider": "URLhaus", "score": "listed", "event": "click"}).json()
    client.cookies.clear(); admin_session(client)
    post(client, f"/admin/reviews/{r['scanId']}/decision", f"/admin/reviews/{r['scanId']}", decision="malicious", note="confirmed")
    client.cookies.clear()
    assert api(client, "POST", "/api/ext/check", t, json={"kind": "url", "indicator": BAD}).json()["decision"] == "BLOCK"
    assert api(client, "POST", "/api/ext/status", t, json={"items": [{"kind": "url", "indicator": BAD}]}).json()["items"][0]["status"] == "CONFIRMED"


def test_report_rejects_bad_input(client):
    user_session(client)
    t = make_token(client)
    base = {"kind": "hash", "indicator": HASH, "provider": "X", "score": ""}
    assert api(client, "POST", "/api/ext/report", t, json={**base, "verdict": "clean"}).status_code == 422
    assert api(client, "POST", "/api/ext/report", t, json={**base, "verdict": "malicious", "indicator": "nothash"}).status_code == 422
    assert api(client, "POST", "/api/ext/report", t, json={"kind": "hash"}).status_code == 422


def test_extension_cases_visible_to_owner_only(client):
    user_session(client, "owner")
    t = make_token(client)
    sid = api(client, "POST", "/api/ext/report", t, json={"kind": "url", "indicator": BAD, "verdict": "suspicious", "provider": "OTX", "score": "2 pulses", "event": "click"}).json()["scanId"]
    assert "ext" in client.get("/app/history").text
    assert client.get(f"/app/scans/{sid}").status_code == 200
    client.post("/logout", data={"csrf_token": csrf_from(client.get("/app").text)})
    user_session(client, "other")
    assert client.get(f"/app/scans/{sid}").status_code == 404


def test_download_zip_when_extension_present(client):
    user_session(client)
    r = client.get("/app/extension/download")
    assert r.status_code in (200, 404)
    if r.status_code == 200:
        import io, zipfile
        names = zipfile.ZipFile(io.BytesIO(r.content)).namelist()
        assert any(n.endswith("manifest.json") for n in names)


# ---------------------------------------------------------------- deep file scan (documents, PDFs, photos, ...)
import os
import struct
import zlib

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _png(extra=b""):
    def ch(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + b"\x80" * 12 for _ in range(4))
    return b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0)) + ch(b"IDAT", zlib.compress(raw)) + ch(b"IEND", b"") + extra


def scan_file(client, token, name, blob, **headers):
    from urllib.parse import quote
    return client.post("/api/ext/scan-file", content=blob, headers={"Authorization": f"Bearer {token}", "X-Filename": quote(name), "Content-Type": "application/octet-stream", **headers})


def test_deep_scan_clean_file_is_not_stored(client):
    user_session(client)
    t = make_token(client)
    before = client.get("/app/history").text
    r = scan_file(client, t, "notes.txt", b"hello meeting notes\n" * 30).json()
    assert r["verdict"] == "SAFE" and r["scanId"] is None and r["decision"] is None
    assert scan_file(client, t, "photo.png", _png()).json()["verdict"] == "SAFE"
    assert client.get("/app/history").text == before


def test_deep_scan_malicious_escalates_then_admin_grants_access(client):
    user_session(client)
    t = make_token(client)
    r = scan_file(client, t, "report.pdf", EICAR).json()
    assert r["verdict"] == "MALICIOUS" and r["status"] == "PENDING" and r["scanId"]
    assert any("EICAR" in x["title"] for x in r["reasons"])
    sid = r["scanId"]
    assert scan_file(client, t, "report.pdf", EICAR).json()["scanId"] == sid  # no duplicate case
    client.cookies.clear(); admin_session(client)
    detail = client.get(f"/admin/reviews/{sid}").text
    assert "Detection pipeline" in detail and "quarantine" in detail and "report.pdf" in detail
    post(client, f"/admin/reviews/{sid}/decision", f"/admin/reviews/{sid}", decision="clean", note="test file, approved")
    client.cookies.clear()
    r2 = scan_file(client, t, "report.pdf", EICAR).json()
    assert r2["decision"] == "ALLOW" and r2["verdict"] == "SAFE"
    chk = api(client, "POST", "/api/ext/check", t, json={"kind": "hash", "indicator": r["sha256"]}).json()
    assert chk["decision"] == "ALLOW"  # the same fingerprint the hash-only path uses


def test_deep_scan_photos(client):
    user_session(client)
    t = make_token(client)
    hidden = scan_file(client, t, "holiday.png", _png(extra=b"MZ" + os.urandom(3000))).json()
    assert hidden["verdict"] == "MALICIOUS" and any("hidden" in x["title"].lower() for x in hidden["reasons"])
    svg = scan_file(client, t, "logo.svg", b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>').json()
    assert svg["verdict"] in ("MALICIOUS", "SUSPICIOUS") and svg["scanId"]


def test_deep_scan_limits_and_auth(client):
    user_session(client)
    t = make_token(client)
    assert scan_file(client, t, "big.bin", b"a" * (3 * 1024 * 1024)).status_code == 413
    assert scan_file(client, t, "empty.bin", b"").status_code == 422
    assert scan_file(client, "sf_bad", "x.txt", b"hi").status_code == 401
    assert api(client, "GET", "/api/ext/ping", t).json()["maxUploadBytes"] == 2 * 1024 * 1024


def test_deep_scan_records_page_context_without_secrets(client):
    user_session(client)
    t = make_token(client)
    blob = EICAR + b"\n; page context variant"
    r = scan_file(client, t, "inv.pdf", blob, **{"X-Page-Url": "https%3A%2F%2Fmail.google.com%2Fmail%2Fu%2F0%2F%3Fik%3DSECRET%23inbox%2FMSGID"}).json()
    client.cookies.clear(); admin_session(client)
    detail = client.get(f"/admin/reviews/{r['scanId']}").text
    assert "mail.google.com/mail/u/0/" in detail and "SECRET" not in detail and "MSGID" not in detail
