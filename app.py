"""FastAPI application: public landing, User portal (/app) and Admin portal (/admin)."""

from __future__ import annotations

import io
import secrets
import zipfile
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from sentinelflow import __version__, metrics
from sentinelflow.agents import pipeline
from sentinelflow.agents.core import IntelData
from sentinelflow.agents.pipeline import AGENT_TITLES, InputError
from sentinelflow.auth import (
    USERNAME_RE, RedirectTo, clear_failures, csrf_token, ensure_admin, hash_password, is_locked,
    password_problem, record_failure, require_admin, require_user, verify_csrf, verify_password,
)
from sentinelflow.config import ROOT, get_settings
from sentinelflow.db import ApiToken, AuditLog, IntelEntry, Scan, User, get_db, init_db, session_scope, utcnow, write_audit
from sentinelflow.ml.registry import ModelRegistry
from sentinelflow.web import charts
from sentinelflow.web.api_ext import hash_token
from sentinelflow.web.api_ext import router as ext_router

HERE = Path(__file__).parent
templates = Jinja2Templates(directory=str(HERE / "templates"))
_DUMMY_HASH = hash_password("dummy-password-for-timing")
SCANS_PER_MINUTE = 30


def _dt(v: datetime | None) -> str:
    return v.astimezone(timezone.utc).strftime("%d %b %Y, %H:%M UTC") if v else "-"


templates.env.filters["dt"] = _dt
templates.env.globals.update(charts=charts, AGENT_TITLES=AGENT_TITLES, version=__version__)


def render(request: Request, name: str, status_code: int = 200, **ctx):
    flashes = request.session.pop("flash", [])
    ctx.update(csrf=csrf_token(request), flashes=flashes, role=request.session.get("role"), username=request.session.get("username"))
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)


def flash(request: Request, msg: str, kind: str = "info") -> None:
    request.session["flash"] = request.session.get("flash", []) + [{"kind": kind, "msg": msg}]


def audit(db: Session, actor: str, action: str, target: str = "", detail: str = "") -> None:
    write_audit(db, actor, action, target, detail)


RANKS = [(0, "Tier 1 Analyst"), (5, "Tier 2 Analyst"), (15, "Threat Hunter"), (40, "Incident Responder"), (100, "Principal Analyst")]


def _hud(total: int, threats: int) -> dict:
    """Playful rank/XP derived from how many checks the user has run."""
    idx = max(i for i, (need, _) in enumerate(RANKS) if total >= need)
    rank = RANKS[idx][1]
    if idx + 1 < len(RANKS):
        lo, hi = RANKS[idx][0], RANKS[idx + 1][0]
        pct = round(100 * (total - lo) / (hi - lo))
        text = f"{hi - total} more case{'s' if hi - total != 1 else ''} to reach {RANKS[idx + 1][1]}"
    else:
        pct, text = 100, "Top tier reached"
    return {"rank": rank, "pct": pct, "xp_text": text, "total": total, "threats": threats}


def create_app() -> FastAPI:
    cfg = get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        init_db()
        cfg.quarantine_dir.mkdir(parents=True, exist_ok=True)
        if cfg.admin_password:
            with session_scope() as db:
                _, created = ensure_admin(db, cfg.admin_username, cfg.admin_password)
                if created:
                    print(f"[sentinelflow] Admin account '{cfg.admin_username}' created.")
        else:
            print("[sentinelflow] WARNING: ADMIN_PASSWORD is not set in .env, so no admin account exists. Run `python run.py` to set one up.")
        if getattr(app.state, "registry", None) is None:
            app.state.registry = ModelRegistry()
            app.state.registry.load()
        app.state.intel = IntelData()
        yield

    app = FastAPI(title="SentinelFlow", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(SessionMiddleware, secret_key=cfg.secret_key, same_site="lax", https_only=cfg.cookie_secure, max_age=8 * 3600, session_cookie="sf_session")
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > cfg.max_upload_bytes + 1_000_000:
            return PlainTextResponse("Upload too large.", status_code=413)
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    app.include_router(ext_router)

    @app.exception_handler(RedirectTo)
    async def _redirect(_: Request, exc: RedirectTo):
        return RedirectResponse(exc.url, status_code=303)

    @app.exception_handler(HTTPException)
    async def _http_exc(request: Request, exc: HTTPException):
        if request.headers.get("accept", "").startswith("text/html") or exc.status_code in (403, 404):
            return render(request, "error.html", status_code=exc.status_code, code=exc.status_code, message=exc.detail)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok", "models": {k: app.state.registry.has(k) for k in ("url", "file", "data")}}

    # ------------------------------------------------------------------ public
    @app.get("/", response_class=HTMLResponse)
    def landing(request: Request):
        role = request.session.get("role")
        if role == "user":
            return RedirectResponse("/app", 303)
        if role == "admin":
            return RedirectResponse("/admin", 303)
        return render(request, "landing.html")

    def _login(request: Request, db: Session, role: str, username: str, password: str, ok_url: str, portal: str):
        template = "login.html"
        ip = request.client.host if request.client else "?"
        username = username.strip()
        if is_locked(username, ip):
            return render(request, template, portal=portal, status_code=429, error="Too many failed attempts. Access is paused for 5 minutes (restarting the app also clears it).", username_value=username)
        user = db.scalar(select(User).where(func.lower(User.username) == username.lower()))
        good = verify_password(password, user.password_hash if user else _DUMMY_HASH)
        if not (user and good and user.is_active and user.role == role):
            record_failure(username, ip)
            with session_scope() as s2:
                audit(s2, username[:40] or "?", f"login_failed_{role}", detail=f"ip={ip}")
            return render(request, template, portal=portal, status_code=401, error="Invalid username or password. (Usernames are not case-sensitive; passwords are.)", username_value=username)
        clear_failures(username, ip)
        request.session.clear()  # new session on login (prevents session fixation)
        request.session.update(uid=user.id, role=user.role, username=user.username)
        audit(db, user.username, f"login_{role}")
        db.commit()
        return RedirectResponse(ok_url, 303)

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request):
        return render(request, "login.html", portal="user", error=None, username_value="")

    @app.post("/login", dependencies=[Depends(verify_csrf)])
    def login_post(request: Request, username: str = Form(""), password: str = Form(""), db: Session = Depends(get_db)):
        return _login(request, db, "user", username, password, "/app", "user")

    @app.get("/admin/login", response_class=HTMLResponse)
    def admin_login_page(request: Request):
        return render(request, "login.html", portal="admin", error=None, username_value="")

    @app.post("/admin/login", dependencies=[Depends(verify_csrf)])
    def admin_login_post(request: Request, username: str = Form(""), password: str = Form(""), db: Session = Depends(get_db)):
        return _login(request, db, "admin", username, password, "/admin", "admin")

    @app.get("/register", response_class=HTMLResponse)
    def register_page(request: Request):
        return render(request, "register.html", error=None, username_value="")

    @app.post("/register", dependencies=[Depends(verify_csrf)])
    def register_post(request: Request, username: str = Form(""), password: str = Form(""), confirm: str = Form(""), db: Session = Depends(get_db)):
        username = username.strip()
        err = None
        if not USERNAME_RE.match(username):
            err = "Username must be 3-32 characters: letters, numbers, dot, dash or underscore."
        elif password != confirm:
            err = "Passwords do not match."
        else:
            err = password_problem(password)
        if not err and db.scalar(select(User).where(func.lower(User.username) == username.lower())):
            err = "That username is taken."
        if err:
            return render(request, "register.html", status_code=400, error=err, username_value=username)
        db.add(User(username=username, password_hash=hash_password(password), role="user"))
        audit(db, username, "register")
        db.commit()
        flash(request, "Analyst account created. Please authenticate.", "ok")
        return RedirectResponse("/login", 303)

    @app.post("/logout", dependencies=[Depends(verify_csrf)])
    def logout(request: Request):
        role = request.session.get("role")
        request.session.clear()
        return RedirectResponse("/admin/login" if role == "admin" else "/login", 303)

    # ------------------------------------------------------------------ user portal
    def _check_rate(db: Session, user: User) -> None:
        since = utcnow() - timedelta(minutes=1)
        n = db.scalar(select(func.count(Scan.id)).where(Scan.user_id == user.id, Scan.created_at >= since)) or 0
        if n >= SCANS_PER_MINUTE:
            raise InputError("You're scanning very quickly. Please wait a minute and try again.")

    def _finish(request: Request, db: Session, user: User, subject):
        _check_rate(db, user)
        scan = pipeline.scan_and_store(db, user, subject, request.app.state.registry, request.app.state.intel)
        return RedirectResponse(f"/app/scans/{scan.id}", 303)

    def _back(request: Request, msg: str, tab: str):
        flash(request, msg, "error")
        return RedirectResponse(f"/app?tab={tab}", 303)

    @app.get("/app", response_class=HTMLResponse)
    def dashboard(request: Request, tab: str = "file", user: User = Depends(require_user), db: Session = Depends(get_db)):
        recent = db.scalars(select(Scan).where(Scan.user_id == user.id).order_by(Scan.id.desc()).limit(6)).all()
        total = db.scalar(select(func.count(Scan.id)).where(Scan.user_id == user.id)) or 0
        threats = db.scalar(select(func.count(Scan.id)).where(Scan.user_id == user.id, Scan.verdict != "SAFE")) or 0
        return render(request, "user/dashboard.html", hud=_hud(total, threats), tab=tab if tab in {"file", "url", "data"} else "file", recent=recent, max_mb=cfg.max_upload_bytes // (1024 * 1024))

    @app.post("/app/scan/url", dependencies=[Depends(verify_csrf)])
    def scan_url(request: Request, url: str = Form(""), user: User = Depends(require_user), db: Session = Depends(get_db)):
        try:
            return _finish(request, db, user, pipeline.subject_for_url(url))
        except InputError as e:
            return _back(request, str(e), "url")

    @app.post("/app/scan/data", dependencies=[Depends(verify_csrf)])
    def scan_data(request: Request, data: str = Form(""), user: User = Depends(require_user), db: Session = Depends(get_db)):
        try:
            return _finish(request, db, user, pipeline.subject_for_data(data))
        except InputError as e:
            return _back(request, str(e), "data")

    @app.post("/app/scan/file", dependencies=[Depends(verify_csrf)])
    async def scan_file(request: Request, upload: UploadFile = File(...), user: User = Depends(require_user), db: Session = Depends(get_db)):
        blob = await upload.read(cfg.max_upload_bytes + 1)
        try:
            return _finish(request, db, user, pipeline.subject_for_file(upload.filename or "file", blob))
        except InputError as e:
            return _back(request, str(e), "file")

    def _own_scan(db: Session, user: User, scan_id: int) -> Scan:
        scan = db.get(Scan, scan_id)
        if scan is None or scan.user_id != user.id:
            raise HTTPException(404, "Result not found.")
        return scan

    @app.get("/app/history", response_class=HTMLResponse)
    def history(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
        scans = db.scalars(select(Scan).where(Scan.user_id == user.id).order_by(Scan.id.desc()).limit(200)).all()
        return render(request, "user/history.html", scans=scans)

    @app.get("/app/scans/{scan_id}", response_class=HTMLResponse)
    def result(request: Request, scan_id: int, user: User = Depends(require_user), db: Session = Depends(get_db)):
        return render(request, "user/result.html", scan=_own_scan(db, user, scan_id))

    @app.post("/app/scans/{scan_id}/flag", dependencies=[Depends(verify_csrf)])
    def flag(request: Request, scan_id: int, reason: str = Form(""), user: User = Depends(require_user), db: Session = Depends(get_db)):
        scan = _own_scan(db, user, scan_id)
        if scan.verdict == "SAFE":
            flash(request, "Only suspicious or malicious detections can be escalated.", "error")
        elif scan.review_status != "NONE":
            flash(request, "This detection has already been escalated.", "error")
        else:
            scan.review_status, scan.flagged_at, scan.flag_reason = "PENDING", utcnow(), reason.strip()[:1000]
            audit(db, user.username, "flag", f"scan:{scan.id}", scan.flag_reason)
            db.commit()
            flash(request, "Escalated to the SOC lead. You'll see the outcome on this page.", "ok")
        return RedirectResponse(f"/app/scans/{scan_id}", 303)

    # ---- browser extension: token management + download -------------------------------------
    def _ext_page(request: Request, db: Session, user: User, new_token: str | None = None, status_code: int = 200):
        tokens = db.scalars(select(ApiToken).where(ApiToken.user_id == user.id, ApiToken.revoked.is_(False)).order_by(ApiToken.id.desc())).all()
        return render(request, "user/extension.html", status_code=status_code, tokens=tokens, new_token=new_token,
                      server_url=str(request.base_url).rstrip("/"), has_pkg=(ROOT / "extension" / "manifest.json").exists())

    @app.get("/app/extension", response_class=HTMLResponse)
    def extension_page(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
        return _ext_page(request, db, user)

    @app.post("/app/extension/token", dependencies=[Depends(verify_csrf)])
    def extension_token(request: Request, label: str = Form(""), user: User = Depends(require_user), db: Session = Depends(get_db)):
        active = db.scalar(select(func.count(ApiToken.id)).where(ApiToken.user_id == user.id, ApiToken.revoked.is_(False))) or 0
        if active >= 5:
            flash(request, "You already have 5 active tokens. Revoke one first.", "error")
            return RedirectResponse("/app/extension", 303)
        token = "sf_" + secrets.token_urlsafe(32)
        db.add(ApiToken(user_id=user.id, token_hash=hash_token(token), prefix=token[:8], label=label.strip()[:60] or "Browser extension"))
        audit(db, user.username, "ext_token_created")
        db.commit()
        return _ext_page(request, db, user, new_token=token)  # shown once, never stored in clear

    @app.post("/app/extension/{token_id}/revoke", dependencies=[Depends(verify_csrf)])
    def extension_revoke(request: Request, token_id: int, user: User = Depends(require_user), db: Session = Depends(get_db)):
        t = db.get(ApiToken, token_id)
        if t and t.user_id == user.id:
            t.revoked = True
            audit(db, user.username, "ext_token_revoked", f"token:{t.id}")
            db.commit()
            flash(request, "Token revoked. The extension using it will stop working.", "ok")
        return RedirectResponse("/app/extension", 303)

    @app.get("/app/extension/download")
    def extension_download(user: User = Depends(require_user)):
        root = ROOT / "extension"
        if not (root / "manifest.json").exists():
            raise HTTPException(404, "The extension folder is not present in this install.")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for p in sorted(root.rglob("*")):
                if p.is_file() and "tests" not in p.parts and "__pycache__" not in p.parts:
                    z.write(p, "sentinelflow-extension/" + p.relative_to(root).as_posix())
        return Response(buf.getvalue(), media_type="application/zip", headers={"Content-Disposition": "attachment; filename=sentinelflow-extension.zip"})

    # ------------------------------------------------------------------ admin portal
    @app.get("/admin", response_class=HTMLResponse)
    def admin_home(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
        ov = metrics.overview(db)
        audit_rows = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(12)).all()
        pending = db.scalars(select(Scan).where(Scan.review_status == "PENDING").order_by(Scan.flagged_at).limit(5)).all()
        return render(request, "admin/overview.html", ov=ov, audit_rows=audit_rows, pending=pending)

    @app.get("/admin/reviews", response_class=HTMLResponse)
    def reviews(request: Request, status: str = "PENDING", admin: User = Depends(require_admin), db: Session = Depends(get_db)):
        status = status.upper() if status.upper() in {"PENDING", "CLEARED", "CONFIRMED"} else "PENDING"
        rows = db.scalars(select(Scan).where(Scan.review_status == status).order_by(Scan.flagged_at.desc()).limit(200)).all()
        counts = dict(db.execute(select(Scan.review_status, func.count()).where(Scan.review_status != "NONE").group_by(Scan.review_status)).all())
        return render(request, "admin/reviews.html", rows=rows, status=status, counts=counts)

    @app.get("/admin/reviews/{scan_id}", response_class=HTMLResponse)
    def review_detail(request: Request, scan_id: int, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
        scan = db.get(Scan, scan_id)
        if scan is None or scan.review_status == "NONE":
            raise HTTPException(404, "That item has not been escalated by an analyst, so it is not open for triage.")
        preview = None
        if scan.stored_path and Path(scan.stored_path).exists():
            raw = Path(scan.stored_path).read_bytes()[:640]
            preview = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
        return render(request, "admin/review_detail.html", scan=scan, preview=preview)

    @app.post("/admin/reviews/{scan_id}/decision", dependencies=[Depends(verify_csrf)])
    def decide(request: Request, scan_id: int, decision: str = Form(""), note: str = Form(""), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
        scan = db.get(Scan, scan_id)
        if scan is None or scan.review_status != "PENDING" or decision not in {"clean", "malicious"}:
            flash(request, "That item is not awaiting triage.", "error")
            return RedirectResponse("/admin/reviews", 303)
        clean = decision == "clean"
        status, intel_status = ("CLEARED", "CLEAN") if clean else ("CONFIRMED", "MALICIOUS")
        note = note.strip()[:1000]
        # Apply to every pending flag for the identical item (same fingerprint).
        same = db.scalars(select(Scan).where(Scan.fingerprint == scan.fingerprint, Scan.review_status == "PENDING")).all()
        for s in same:
            s.review_status, s.reviewed_by, s.reviewed_at, s.admin_note = status, admin.username, utcnow(), note
        entry = db.scalar(select(IntelEntry).where(IntelEntry.fingerprint == scan.fingerprint))
        if entry is None:
            entry = IntelEntry(fingerprint=scan.fingerprint, kind=scan.kind, label=scan.label[:600], scan_id=scan.id, decided_by=admin.username, status=intel_status, note=note)
            db.add(entry)
        else:
            entry.status, entry.decided_by, entry.note, entry.scan_id = intel_status, admin.username, note, scan.id
        audit(db, admin.username, "mark_clean" if clean else "confirm_malicious", f"scan:{scan.id}", f"{len(same)} flag(s); {note}")
        if clean and scan.stored_path:  # no longer needed once cleared
            Path(scan.stored_path).unlink(missing_ok=True)
        db.commit()
        flash(request, ("Closed as false positive. Future submissions of this exact item will be approved." if clean else "Confirmed as true positive. Future submissions of this exact item will be blocked.") + (f" ({len(same)} escalations resolved.)" if len(same) > 1 else ""), "ok")
        return RedirectResponse("/admin/reviews", 303)

    @app.get("/admin/performance", response_class=HTMLResponse)
    def performance(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
        agents = metrics.agent_performance(db)
        latency_rows = [(a["title"], a["avg_ms"], "brand") for a in agents]
        return render(request, "admin/performance.html", agents=agents, latency_rows=latency_rows, live=metrics.model_live(db), trained=request.app.state.registry.training_metrics(), ov=metrics.overview(db))

    @app.get("/admin/intel", response_class=HTMLResponse)
    def intel_page(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
        rows = db.scalars(select(IntelEntry).order_by(IntelEntry.id.desc()).limit(300)).all()
        return render(request, "admin/intel.html", rows=rows)

    @app.post("/admin/intel/{entry_id}/revoke", dependencies=[Depends(verify_csrf)])
    def revoke(request: Request, entry_id: int, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
        e = db.get(IntelEntry, entry_id)
        if e:
            audit(db, admin.username, "revoke_decision", f"intel:{e.id}", f"{e.status} {e.label[:80]}")
            db.delete(e)
            db.commit()
            flash(request, "Decision revoked. This item will be analysed from scratch next time.", "ok")
        return RedirectResponse("/admin/intel", 303)

    return app


app = create_app()
