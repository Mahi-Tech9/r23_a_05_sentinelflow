import os
import shutil
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_TMP = Path(tempfile.mkdtemp(prefix="sf_test_"))
os.environ.update(
    DB_PATH=str(_TMP / "t.db"), MODEL_DIR=str(_TMP / "models"), DATA_DIR=str(ROOT / "data"),
    SECRET_KEY="test-secret", ADMIN_USERNAME="admin", ADMIN_PASSWORD="Admin-Pass-123", MAX_UPLOAD_MB="2",
)
# Quarantine must not pollute the repo during tests.
os.environ["QUARANTINE_OVERRIDE"] = str(_TMP / "q")


@pytest.fixture(scope="session")
def registry():
    from sentinelflow.ml.registry import ModelRegistry

    reg = ModelRegistry(_TMP / "models")
    reg.load()
    return reg


@pytest.fixture()
def client(registry):
    from fastapi.testclient import TestClient

    from sentinelflow import auth, config, db
    from sentinelflow.web.app import create_app

    config.reset_settings_cache()
    db.reset_engine()
    auth.reset_throttle()
    p = Path(os.environ["DB_PATH"])
    for f in p.parent.glob("t.db*"):
        f.unlink()
    app = create_app()
    app.state.registry = registry  # reuse models trained once per session
    with TestClient(app, base_url="http://testserver") as c:
        yield c


def csrf_from(html: str) -> str:
    import re

    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert m, "no csrf token in page"
    return m.group(1)


def login(client, username, password, admin=False):
    path = "/admin/login" if admin else "/login"
    tok = csrf_from(client.get(path).text)
    return client.post(path, data={"username": username, "password": password, "csrf_token": tok}, follow_redirects=False)


def register(client, username, password="Passw0rd-ok"):
    tok = csrf_from(client.get("/register").text)
    return client.post("/register", data={"username": username, "password": password, "confirm": password, "csrf_token": tok}, follow_redirects=False)
