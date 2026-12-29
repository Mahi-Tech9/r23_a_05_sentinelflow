"""Password hashing, login throttling, CSRF tokens and role guards (stdlib only)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from collections import defaultdict

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelflow.db import User, get_db

_SCRYPT = dict(n=2**14, r=8, p=1, dklen=32)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_b64, dk_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt, expected = base64.b64decode(salt_b64), base64.b64decode(dk_b64)
        got = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
        return hmac.compare_digest(got, expected)
    except Exception:
        return False


def password_problem(password: str) -> str | None:
    if len(password) < 8:
        return "Password must be at least 8 characters."
    if password.lower() == password or not any(c.isdigit() for c in password):
        return "Use upper and lower case letters and at least one digit."
    return None


# ---- brute-force throttle (in memory; resets on restart, fine for a local app) -------------
_FAILS: dict[str, list[float]] = defaultdict(list)
_WINDOW, _MAX_FAILS = 300, 5


def _key(username: str, ip: str) -> str:
    return f"{username.lower()}|{ip}"


def is_locked(username: str, ip: str) -> bool:
    now = time.time()
    k = _key(username, ip)
    _FAILS[k] = [t for t in _FAILS[k] if now - t < _WINDOW]
    return len(_FAILS[k]) >= _MAX_FAILS


def record_failure(username: str, ip: str) -> None:
    _FAILS[_key(username, ip)].append(time.time())


def clear_failures(username: str, ip: str) -> None:
    _FAILS.pop(_key(username, ip), None)


def reset_throttle() -> None:
    _FAILS.clear()


# ---- CSRF --------------------------------------------------------------------------------
def csrf_token(request: Request) -> str:
    tok = request.session.get("csrf")
    if not tok:
        tok = secrets.token_urlsafe(24)
        request.session["csrf"] = tok
    return tok


async def verify_csrf(request: Request) -> None:
    expected = request.session.get("csrf")
    form = await request.form()
    supplied = form.get("csrf_token")
    if not expected or not isinstance(supplied, str) or not hmac.compare_digest(expected, supplied):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token. Reload the page.")


# ---- role guards -------------------------------------------------------------------------
class RedirectTo(Exception):
    def __init__(self, url: str):
        self.url = url


def _current(request: Request, db: Session) -> User | None:
    uid = request.session.get("uid")
    if not uid:
        return None
    u = db.get(User, uid)
    if u is None or not u.is_active:
        request.session.clear()
        return None
    # The session role must still match the DB role (e.g. after demotion).
    if request.session.get("role") != u.role:
        request.session.clear()
        return None
    return u


def require_user(request: Request, db: Session = Depends(get_db)) -> User:
    u = _current(request, db)
    if u is None or u.role != "user":
        raise RedirectTo("/login")
    return u


def require_admin(request: Request, db: Session = Depends(get_db)) -> User:
    u = _current(request, db)
    if u is None or u.role != "admin":
        raise RedirectTo("/admin/login")
    return u


def ensure_admin(db: Session, username: str, password: str) -> tuple[User, bool]:
    """Create the admin account if missing. Returns (user, created)."""
    existing = db.scalar(select(User).where(User.username == username))
    if existing:
        return existing, False
    u = User(username=username, password_hash=hash_password(password), role="admin")
    db.add(u)
    db.commit()
    return u, True
