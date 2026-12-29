"""Start SentinelFlow:  python run.py

First run: creates .env with fresh secrets and an admin password (shown once), initialises the
database and trains the models (~20 s). Nothing else needs to be installed or running.
"""
from __future__ import annotations

import re
import secrets
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))


def _set_env(text: str, key: str, value: str) -> str:
    if re.search(rf"^{key}=.*$", text, re.M):
        return re.sub(rf"^{key}=.*$", f"{key}={value}", text, flags=re.M)
    return text + f"\n{key}={value}\n"


def prepare_env() -> str | None:
    """Create/complete .env. Returns the generated admin password if one was created."""
    env = ROOT / ".env"
    if not env.exists():
        shutil.copy(ROOT / ".env.example", env)
    text = env.read_text(encoding="utf-8")
    new_pw = None
    if not re.search(r"^SECRET_KEY=\S+", text, re.M):
        text = _set_env(text, "SECRET_KEY", secrets.token_urlsafe(48))
    if not re.search(r"^ADMIN_PASSWORD=\S+", text, re.M):
        new_pw = "Adm-" + secrets.token_urlsafe(9) + "7"
        text = _set_env(text, "ADMIN_PASSWORD", new_pw)
    env.write_text(text, encoding="utf-8")
    return new_pw


def main() -> None:
    try:
        import fastapi, sklearn, uvicorn  # noqa: F401, E401
    except ImportError as e:
        sys.exit(f"Missing package ({e.name}). Run:  pip install -r requirements.txt")
    pw = prepare_env()
    from sentinelflow.config import get_settings

    cfg = get_settings()
    if pw:
        print("\n" + "=" * 62)
        print(" First-run setup complete. ADMIN LOGIN (shown once, also in .env):")
        print(f"   username: {cfg.admin_username}")
        print(f"   password: {pw}")
        print("=" * 62 + "\n")
    print(f" User portal : http://{cfg.host}:{cfg.port}/login")
    print(f" Admin portal: http://{cfg.host}:{cfg.port}/admin/login\n")
    import uvicorn

    uvicorn.run("sentinelflow.web.app:app", host=cfg.host, port=cfg.port, log_level="info")


if __name__ == "__main__":
    main()
