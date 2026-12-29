"""End-to-end tests of the two portals and the flag -> review -> clear workflow."""
import re
from pathlib import Path

import pytest
from conftest import csrf_from, login, register

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
BAD_URL = "http://paypal-secure-login.verify-account.xyz/signin.php"


def post(client, path, page, **data):
    tok = csrf_from(client.get(page).text)
    return client.post(path, data={**data, "csrf_token": tok}, follow_redirects=False)


def scan_id(resp):
    m = re.search(r"/app/scans/(\d+)", resp.headers["location"])
    assert m, resp.headers
    return int(m.group(1))


def user_session(client, name="alice"):
    assert register(client, name).status_code == 303
    assert login(client, name, "Passw0rd-ok").status_code == 303


def admin_session(client):
    r = login(client, "admin", "Admin-Pass-123", admin=True)
    assert r.status_code == 303 and r.headers["location"] == "/admin"


def test_portal_separation(client):
    register(client, "bob")
    # user creds do not work on admin portal; admin creds do not work on user portal
    assert login(client, "bob", "Passw0rd-ok", admin=True).status_code == 401
    assert login(client, "admin", "Admin-Pass-123").status_code == 401
    admin_session(client)
    assert client.get("/app", follow_redirects=False).headers["location"] == "/login"
    assert client.get("/admin").status_code == 200


def test_register_validation(client):
    r = register(client, "x")  # too short
    assert r.status_code == 400
    assert register(client, "carol", "weakpass").status_code == 400
    assert register(client, "dave").status_code == 303
    assert register(client, "Dave").status_code == 400  # case-insensitive duplicate


def test_csrf_enforced(client):
    r = client.post("/login", data={"username": "a", "password": "b"})
    assert r.status_code == 403
    user_session(client)
    assert client.post("/app/scan/url", data={"url": "https://x.com"}, follow_redirects=False).status_code == 403


def test_login_throttle(client):
    register(client, "erin")
    for _ in range(5):
        assert login(client, "erin", "wrong").status_code == 401
    assert login(client, "erin", "Passw0rd-ok").status_code == 429


def test_user_can_scan_all_three_kinds(client):
    user_session(client)
    r = post(client, "/app/scan/url", "/app?tab=url", url=BAD_URL)
    page = client.get(f"/app/scans/{scan_id(r)}").text
    assert "MALICIOUS" in page and "Escalate to SOC lead" in page
    r = post(client, "/app/scan/data", "/app?tab=data", data="' OR 1=1 --")
    assert "MALICIOUS" in client.get(f"/app/scans/{scan_id(r)}").text
    tok = csrf_from(client.get("/app").text)
    r = client.post("/app/scan/file", data={"csrf_token": tok}, files={"upload": ("eicar.txt", EICAR)}, follow_redirects=False)
    assert "MALICIOUS" in client.get(f"/app/scans/{scan_id(r)}").text


def test_bad_inputs_rejected_gracefully(client):
    user_session(client)
    r = post(client, "/app/scan/url", "/app?tab=url", url="   ")
    assert r.headers["location"].startswith("/app?tab=url")
    r = post(client, "/app/scan/data", "/app?tab=data", data="")
    assert r.headers["location"].startswith("/app?tab=data")
    tok = csrf_from(client.get("/app").text)
    big = client.post("/app/scan/file", data={"csrf_token": tok}, files={"upload": ("big.bin", b"a" * (3 * 1024 * 1024))}, follow_redirects=False)
    assert big.status_code in (303, 413)
    if big.status_code == 303:
        assert "tab=file" in big.headers["location"]  # rejected as too large


def test_safe_item_cannot_be_flagged_and_unflagged_cannot_be_reviewed(client):
    user_session(client)
    r = post(client, "/app/scan/url", "/app?tab=url", url="https://www.google.com/search?q=cats")
    sid = scan_id(r)
    assert "SAFE" in client.get(f"/app/scans/{sid}").text
    post(client, f"/app/scans/{sid}/flag", f"/app/scans/{sid}", reason="x")
    # scan an unflagged malicious one; admin must NOT be able to open it
    r2 = post(client, "/app/scan/url", "/app?tab=url", url=BAD_URL)
    bad_id = scan_id(r2)
    client.post("/logout", data={"csrf_token": csrf_from(client.get("/app").text)})
    admin_session(client)
    assert client.get(f"/admin/reviews/{sid}").status_code == 404
    assert client.get(f"/admin/reviews/{bad_id}").status_code == 404
    tok = csrf_from(client.get("/admin/reviews").text)
    client.post(f"/admin/reviews/{bad_id}/decision", data={"decision": "clean", "csrf_token": tok}, follow_redirects=False)
    # still not cleared: decision on a non-pending item is refused
    assert "False positives (0)" in client.get("/admin/reviews").text


def test_flag_review_clear_and_future_scans(client):
    user_session(client)
    sid = scan_id(post(client, "/app/scan/url", "/app?tab=url", url=BAD_URL))
    post(client, f"/app/scans/{sid}/flag", f"/app/scans/{sid}", reason="It is my own company site")
    assert "awaiting triage" in client.get(f"/app/scans/{sid}").text
    # flag twice is refused gracefully
    post(client, f"/app/scans/{sid}/flag", f"/app/scans/{sid}", reason="again")
    client.post("/logout", data={"csrf_token": csrf_from(client.get("/app").text)})

    admin_session(client)
    q = client.get("/admin/reviews").text
    assert f"/admin/reviews/{sid}" in q
    detail = client.get(f"/admin/reviews/{sid}").text
    assert "It is my own company site" in detail and "Close as false positive" in detail
    r = post(client, f"/admin/reviews/{sid}/decision", f"/admin/reviews/{sid}", decision="clean", note="Verified owner")
    assert r.status_code == 303
    assert "Verified owner" in client.get("/admin/intel").text or "Clean" in client.get("/admin/intel").text
    client.post("/logout", data={"csrf_token": csrf_from(client.get("/admin").text)})

    login(client, "alice", "Passw0rd-ok")
    page = client.get(f"/app/scans/{sid}").text
    assert "cleared it as safe" in page and "Verified owner" in page
    # the same link scanned again is now approved automatically
    sid2 = scan_id(post(client, "/app/scan/url", "/app?tab=url", url=BAD_URL))
    page2 = client.get(f"/app/scans/{sid2}").text
    assert "previously reviewed this exact item" in page2
    # a *different* bad link is still flagged
    sid3 = scan_id(post(client, "/app/scan/url", "/app?tab=url", url="http://apple-verify-account.paypal-login.tk/x.php"))
    assert "MALICIOUS" in client.get(f"/app/scans/{sid3}").text


def test_confirm_malicious_blocks_and_revoke(client):
    user_session(client)
    text = "Please verify details: harmless looking text but flagged by user"
    sid = scan_id(post(client, "/app/scan/data", "/app?tab=data", data="<script>alert(1)</script>"))
    post(client, f"/app/scans/{sid}/flag", f"/app/scans/{sid}", reason="harmless")
    client.post("/logout", data={"csrf_token": csrf_from(client.get("/app").text)})
    admin_session(client)
    post(client, f"/admin/reviews/{sid}/decision", f"/admin/reviews/{sid}", decision="malicious", note="really bad")
    assert "Confirmed malicious" in client.get("/admin/reviews?status=CONFIRMED").text or "really bad" in client.get(f"/admin/reviews/{sid}").text
    entries = client.get("/admin/intel").text
    eid = re.search(r"/admin/intel/(\d+)/revoke", entries).group(1)
    post(client, f"/admin/intel/{eid}/revoke", "/admin/intel")
    assert "No decisions yet" in client.get("/admin/intel").text


def test_users_cannot_see_each_others_results(client):
    user_session(client, "frank")
    sid = scan_id(post(client, "/app/scan/data", "/app?tab=data", data="' OR 1=1 --"))
    client.post("/logout", data={"csrf_token": csrf_from(client.get("/app").text)})
    user_session(client, "grace")
    assert client.get(f"/app/scans/{sid}").status_code == 404
    r = post(client, f"/app/scans/{sid}/flag", "/app", reason="hijack")
    assert r.status_code == 404


def test_admin_pages_render_with_data_and_escape_content(client):
    user_session(client)
    payload = "<script>alert('xss')</script>"
    sid = scan_id(post(client, "/app/scan/data", "/app?tab=data", data=payload))
    post(client, f"/app/scans/{sid}/flag", f"/app/scans/{sid}", reason="<b>bold</b>")
    client.post("/logout", data={"csrf_token": csrf_from(client.get("/app").text)})
    admin_session(client)
    for path in ("/admin", "/admin/reviews", "/admin/performance", "/admin/intel"):
        assert client.get(path).status_code == 200, path
    detail = client.get(f"/admin/reviews/{sid}").text
    assert payload not in detail and "&lt;script&gt;" in detail
    assert "<b>bold</b>" not in detail
    perf = client.get("/admin/performance").text
    for word in ("Intel Agent", "Signature Agent", "ML Agent", "Verdict Agent", "Link model", "File model", "Confusion matrix"):
        assert word in perf


def test_quarantine_file_lifecycle(client):
    user_session(client)
    tok = csrf_from(client.get("/app").text)
    safe = client.post("/app/scan/file", data={"csrf_token": tok}, files={"upload": ("n.txt", b"hello\n" * 20)}, follow_redirects=False)
    bad = client.post("/app/scan/file", data={"csrf_token": tok}, files={"upload": ("e.txt", EICAR)}, follow_redirects=False)
    from sentinelflow.db import Scan, session_scope
    with session_scope() as db:
        assert db.get(Scan, scan_id(safe)).stored_path is None
        path = db.get(Scan, scan_id(bad)).stored_path
    assert path and Path(path).exists() and not Path(path).suffix == ".txt"
    sid = scan_id(bad)
    post(client, f"/app/scans/{sid}/flag", f"/app/scans/{sid}", reason="test file")
    client.post("/logout", data={"csrf_token": csrf_from(client.get("/app").text)})
    admin_session(client)
    assert "quarantine" in client.get(f"/admin/reviews/{sid}").text
    post(client, f"/admin/reviews/{sid}/decision", f"/admin/reviews/{sid}", decision="clean", note="eicar is a test file")
    assert not Path(path).exists()  # quarantined copy removed once cleared


def test_security_headers(client):
    r = client.get("/login")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert client.get("/docs").status_code == 404


def test_login_is_case_insensitive_and_trims(client):
    """Regression: registering 'Suraj' then typing 'suraj' (or a phone auto-capitalising) must work."""
    assert register(client, "Suraj").status_code == 303
    for typed in ("Suraj", "suraj", "SURAJ", " suraj "):
        client.cookies.clear()
        r = login(client, typed, "Passw0rd-ok")
        assert r.status_code == 303 and r.headers["location"] == "/app", typed
    client.cookies.clear()
    assert login(client, "suraj", "passw0rd-ok").status_code == 401  # passwords stay case-sensitive


def test_analyst_terminology_and_threat_briefing(client):
    landing = client.get("/").text
    for word in ("Analyst Console", "SOC Lead Console", "threatcap", "/static/fx.js", "/static/logo.svg", "IOC"):
        assert word in landing, word
    for banned in ("Player", "mission", "Mission", "Quest", "game"):
        assert banned not in landing, banned
    assert "Sign in" in client.get("/login").text and "SOC lead console" in client.get("/admin/login").text
    assert "Create your account" in client.get("/register").text


def test_login_pages_are_simple_and_still_work(client):
    """Sign-in/sign-up are plain pages: no animated canvas, no threat-briefing panel, no scripts of their own."""
    for path in ("/login", "/admin/login", "/register"):
        html = client.get(path).text
        assert 'id="fx"' not in html and "threatcap" not in html and "glitch" not in html, path
        assert "auth-card" in html and "/static/logo.svg" in html, path
    assert "Sign in" in client.get("/login").text
    register(client, "simple1")
    assert login(client, "simple1", "Passw0rd-ok").status_code == 303
