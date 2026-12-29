"""Set a new admin password:  python scripts/reset_admin_password.py"""
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sqlalchemy import select  # noqa: E402

from sentinelflow.auth import hash_password, password_problem  # noqa: E402
from sentinelflow.config import get_settings  # noqa: E402
from sentinelflow.db import User, init_db, session_scope  # noqa: E402

pw = getpass.getpass("New admin password: ")
if (p := password_problem(pw)):
    sys.exit(p)
init_db()
with session_scope() as db:
    name = get_settings().admin_username
    u = db.scalar(select(User).where(User.username == name))
    if u is None:
        u = User(username=name, password_hash=hash_password(pw), role="admin"); db.add(u)
    else:
        u.password_hash = hash_password(pw)
print(f"Password updated for '{name}'.")
