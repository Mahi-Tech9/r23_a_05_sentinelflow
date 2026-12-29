"""End-to-end: the real extension background.js (mocked browser APIs) against a live SentinelFlow server."""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from conftest import _TMP, ROOT

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js not installed (only needed to test the extension)")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def live(registry):
    port = free_port()
    work = Path(_TMP) / "e2e"
    work.mkdir(exist_ok=True)
    env = {**os.environ, "DB_PATH": str(work / "e2e.db"), "MODEL_DIR": str(_TMP / "models"), "DATA_DIR": str(ROOT / "data"), "ADMIN_PASSWORD": "Admin-Pass-123",
           "SECRET_KEY": "e2e", "QUARANTINE_OVERRIDE": str(work / "q"), "PYTHONPATH": str(ROOT / "src")}
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "sentinelflow.web.app:app", "--port", str(port), "--log-level", "warning"], env=env, cwd=ROOT / "src")
    base = f"http://127.0.0.1:{port}"
    for _ in range(80):
        try:
            if httpx.get(base + "/healthz", timeout=1).status_code == 200:
                break
        except Exception:
            time.sleep(0.25)
    else:
        proc.kill()
        pytest.fail("server did not start")
    yield base
    proc.terminate()
    proc.wait(timeout=10)


def tok(html):
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def node(phase, state, base, token):
    r = subprocess.run([NODE, str(ROOT / "extension/tests/e2e_harness.mjs"), phase, str(state)], env={**os.environ, "SF_URL": base, "SF_TOKEN": token},
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr + r.stdout
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_malicious_escalates_admin_grants_access_extension_unblocks(live, tmp_path):
    base = live
    state = tmp_path / "state.json"
    # --- analyst registers and creates an extension token
    user = httpx.Client(base_url=base, follow_redirects=True)
    user.post("/register", data={"username": "analyst1", "password": "Passw0rd-ok", "confirm": "Passw0rd-ok", "csrf_token": tok(user.get("/register").text)})
    user.post("/login", data={"username": "analyst1", "password": "Passw0rd-ok", "csrf_token": tok(user.get("/login").text)})
    page = user.post("/app/extension/token", data={"csrf_token": tok(user.get("/app/extension").text), "label": "e2e"}).text
    token = re.search(r"(sf_[A-Za-z0-9_\-]+)", page).group(1)

    node("setup", state, base, token)
    out = node("scan", state, base, token)
    # malicious hash from VirusTotal: escalated automatically, cached for the second call, only ONE provider call spent
    assert out["hash"]["verdict"] == "malicious" and out["hash"]["provider"] == "VirusTotal"
    assert out["hash"]["escalation"]["status"] == "PENDING"
    assert out["hash"]["cachedSecondTime"] is True and out["hash"]["vtCalls"] == 1
    # clicked link: domain looked up, query string (token=SECRET) never part of the indicator
    assert out["link"]["verdict"] == "malicious" and out["link"]["indicator"] == "evil-example.test"
    assert out["pending"] == [f"hash:{'b' * 64}", "domain:evil-example.test"]

    # --- admin sees both cases and grants access to the file, blocks the domain
    admin = httpx.Client(base_url=base, follow_redirects=False)
    admin.post("/admin/login", data={"username": "admin", "password": "Admin-Pass-123", "csrf_token": tok(admin.get("/admin/login").text)})
    queue = admin.get("/admin/reviews").text
    ids = re.findall(r"/admin/reviews/(\d+)", queue)
    assert len(set(ids)) == 2 and "ext" in queue
    for sid in sorted(set(ids), key=int):
        detail = admin.get(f"/admin/reviews/{sid}").text
        decision = "clean" if "invoice.exe" in detail else "malicious"
        assert "VirusTotal" in detail
        admin.post(f"/admin/reviews/{sid}/decision", data={"decision": decision, "note": "verified by SOC", "csrf_token": tok(admin.get(f"/admin/reviews/{sid}").text)})

    # --- extension polls: file unblocked automatically, domain stays blocked
    out2 = node("after-decision", state, base, token)
    assert out2["status"] == "CLEARED" and "verified" in out2["note"]
    assert out2["hash"]["verdict"] == "clean" and out2["hash"]["provider"].startswith("SentinelFlow (admin")
    assert out2["linkStatus"] == "CONFIRMED"
    assert any("Access granted" in n for n in out2["notifications"])
    assert out2["pendingAfterFile"] == ["domain:evil-example.test"]  # file decision consumed, domain still tracked until polled
    assert out2["pendingLeft"] == []
    out3 = node("after-block", state, base, token)
    assert out3["link"]["verdict"] == "malicious" and out3["link"]["provider"].startswith("SentinelFlow (admin")


def test_deep_scan_pdf_before_opening_then_admin_grants_access(live, tmp_path):
    """A PDF the providers have never seen is caught by the content scan, escalated, then admin-cleared."""
    base = live
    state = tmp_path / "state.json"
    user = httpx.Client(base_url=base, follow_redirects=True)
    user.post("/register", data={"username": "analyst2", "password": "Passw0rd-ok", "confirm": "Passw0rd-ok", "csrf_token": tok(user.get("/register").text)})
    user.post("/login", data={"username": "analyst2", "password": "Passw0rd-ok", "csrf_token": tok(user.get("/login").text)})
    page = user.post("/app/extension/token", data={"csrf_token": tok(user.get("/app/extension").text), "label": "deep"}).text
    token = re.search(r"(sf_[A-Za-z0-9_\-]+)", page).group(1)
    node("setup", state, base, token)

    out = node("deep", state, base, token)
    assert out["deep"]["verdict"] == "malicious" and out["deep"]["provider"] == "SentinelFlow file engine"
    assert out["deep"]["escalation"]["status"] == "PENDING" and "EICAR" in out["deep"]["message"]
    assert out["externalBodies"] == 0, "file contents must never go to a third party"
    assert out["pending"] == [f"hash:{out['deep']['sha']}"]

    admin = httpx.Client(base_url=base, follow_redirects=False)
    admin.post("/admin/login", data={"username": "admin", "password": "Admin-Pass-123", "csrf_token": tok(admin.get("/admin/login").text)})
    ids = [i for i in re.findall(r"/admin/reviews/(\d+)", admin.get("/admin/reviews").text)]
    sid = None
    for i in sorted(set(ids), key=int):
        d = admin.get(f"/admin/reviews/{i}").text
        if "report.pdf" in d:
            sid = i
            assert "quarantine" in d and "EICAR" in d
    assert sid, "deep-scan case not in the admin queue"
    admin.post(f"/admin/reviews/{sid}/decision", data={"decision": "clean", "note": "test file", "csrf_token": tok(admin.get(f"/admin/reviews/{sid}").text)})

    out2 = node("deep-after", state, base, token)
    assert out2["status"] == "CLEARED"
    assert out2["deep"]["verdict"] == "clean" and out2["deep"]["provider"].startswith("SentinelFlow (admin")
    assert out2["externalBodies"] == 0


def test_gmail_preview_scanned_malicious_escalated_clean_photo_ok(live, tmp_path):
    """Gmail loads an attachment preview: the extension scans it, alerts the tab and escalates the bad one."""
    base = live
    state = tmp_path / "state.json"
    user = httpx.Client(base_url=base, follow_redirects=True)
    user.post("/register", data={"username": "analyst3", "password": "Passw0rd-ok", "confirm": "Passw0rd-ok", "csrf_token": tok(user.get("/register").text)})
    user.post("/login", data={"username": "analyst3", "password": "Passw0rd-ok", "csrf_token": tok(user.get("/login").text)})
    page = user.post("/app/extension/token", data={"csrf_token": tok(user.get("/app/extension").text), "label": "mail"}).text
    token = re.search(r"(sf_[A-Za-z0-9_\-]+)", page).group(1)
    node("setup", state, base, token)

    out = node("mail", state, base, token)
    by_name = {m["name"]: m for m in out["messages"]}
    assert len(out["messages"]) == 2, out  # other Gmail traffic, our own fetch and the repeat were all ignored
    assert by_name["invoice.pdf"]["verdict"] == "malicious" and by_name["invoice.pdf"]["escalation"] == "PENDING"
    assert by_name["holiday.png"]["verdict"] == "clean"
    assert any("Malicious attachment" in t for t in out["titles"])
    assert out["externalBodies"] == 0

    admin = httpx.Client(base_url=base, follow_redirects=False)
    admin.post("/admin/login", data={"username": "admin", "password": "Admin-Pass-123", "csrf_token": tok(admin.get("/admin/login").text)})
    found = None
    for i in sorted(set(re.findall(r"/admin/reviews/(\d+)", admin.get("/admin/reviews").text)), key=int):
        d = admin.get(f"/admin/reviews/{i}").text
        if "invoice.pdf" in d:
            found = d
    assert found, "mail attachment case missing from the admin queue"
    assert "mail.google.com/mail/u/0/" in found and "FMfcgz" not in found and "SECRETID" not in found  # message ids never leave the browser
    assert "holiday.png" not in admin.get("/admin/reviews").text  # clean photo created no case
