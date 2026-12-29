"""JSON API used by the SentinelFlow browser extension (bearer-token auth, no cookies/CSRF)."""

from __future__ import annotations

import hashlib
import re
from datetime import timedelta
from typing import Literal

from urllib.parse import unquote

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinelflow import __version__
from sentinelflow.agents import pipeline
from sentinelflow.agents.base import safe_label, sha256
from sentinelflow.analysis import url as url_mod
from sentinelflow.config import get_settings
from sentinelflow.db import ApiToken, IntelEntry, Scan, User, get_db, utcnow, write_audit

router = APIRouter(prefix="/api/ext", tags=["extension"])
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
REPORTS_PER_MINUTE = 60

Kind = Literal["url", "domain", "ip", "hash"]


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def token_user(request: Request, db: Session = Depends(get_db)) -> User:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(401, "Missing bearer token.")
    tok = db.scalar(select(ApiToken).where(ApiToken.token_hash == hash_token(auth[7:].strip()), ApiToken.revoked.is_(False)))
    user = db.get(User, tok.user_id) if tok else None
    if not tok or not user or not user.is_active or user.role != "user":
        raise HTTPException(401, "Invalid or revoked token.")
    tok.last_used_at = utcnow()
    db.commit()
    return user


def resolve(kind: str, indicator: str) -> tuple[str, str, str]:
    """-> (fingerprint, label, scan_kind). Fingerprints match the web portal's, so decisions are shared."""
    indicator = indicator.strip()
    if kind == "hash":
        h = indicator.lower()
        if not HASH_RE.match(h):
            raise HTTPException(422, "hash must be a SHA-256 (64 hex characters).")
        return h, h, "file"
    if kind == "url":
        norm, err = url_mod.normalize(indicator)
        if err or not norm:
            raise HTTPException(422, err or "Invalid URL.")
        return sha256(norm), norm[:600], "url"
    label = indicator.lower()[:253]
    if not label or re.search(r"\s", label):
        raise HTTPException(422, "Invalid indicator.")
    return sha256(label), label, "url"


class CheckIn(BaseModel):
    kind: Kind
    indicator: str = Field(min_length=1, max_length=2048)


class Evidence(BaseModel):
    provider: str = Field(max_length=60)
    verdict: Literal["clean", "suspicious", "malicious", "unknown"]
    score: str = Field(default="", max_length=80)
    detailsUrl: str = Field(default="", max_length=600)


class ReportIn(BaseModel):
    kind: Kind
    indicator: str = Field(min_length=1, max_length=2048)
    verdict: Literal["suspicious", "malicious"]
    provider: str = Field(max_length=60)
    score: str = Field(default="", max_length=80)
    detailsUrl: str = Field(default="", max_length=600)
    filename: str | None = Field(default=None, max_length=300)
    size: int | None = Field(default=None, ge=0)
    pageUrl: str | None = Field(default=None, max_length=600)
    event: str = Field(default="manual", max_length=20)
    evidence: list[Evidence] = Field(default_factory=list, max_length=12)


class StatusIn(BaseModel):
    items: list[CheckIn] = Field(max_length=100)


def _decision(db: Session, fp: str) -> IntelEntry | None:
    return db.scalar(select(IntelEntry).where(IntelEntry.fingerprint == fp))


@router.get("/ping")
def ping(request: Request, user: User = Depends(token_user)):
    return {"ok": True, "username": user.username, "server": "SentinelFlow", "version": __version__, "maxUploadBytes": get_settings().max_upload_bytes}


@router.post("/check")
def check(body: CheckIn, request: Request, user: User = Depends(token_user), db: Session = Depends(get_db)):
    """Admin decisions first; plus SentinelFlow's own offline engine verdict for URLs/domains."""
    fp, _label, _k = resolve(body.kind, body.indicator)
    out: dict = {"decision": None, "note": "", "decidedBy": None, "local": None}
    entry = _decision(db, fp)
    intel = request.app.state.intel
    if entry:
        out.update(decision="ALLOW" if entry.status == "CLEAN" else "BLOCK", note=entry.note, decidedBy=entry.decided_by)
    elif body.kind == "hash" and fp in intel.bad_hashes:
        out.update(decision="BLOCK", note="Hash is on the local malware hash list.", decidedBy="threat feed")
    elif body.kind in ("url", "domain"):
        subject = pipeline.subject_for_url(body.indicator)
        outs = pipeline.run_agents(db, subject, request.app.state.registry, intel)
        v = outs["verdict"]
        out["local"] = {"verdict": v.detail["verdict"], "risk": v.risk, "reasons": [s.title for s in v.signals[:5]]}
    return out


@router.post("/report")
def report(body: ReportIn, user: User = Depends(token_user), db: Session = Depends(get_db)):
    """The extension found a threat: open an escalation for the SOC lead (admin) automatically."""
    fp, label, scan_kind = resolve(body.kind, body.indicator)
    entry = _decision(db, fp)
    if entry:  # an admin already decided about this exact item
        return {"status": "CLEARED" if entry.status == "CLEAN" else "CONFIRMED", "note": entry.note, "scanId": entry.scan_id, "decidedBy": entry.decided_by}
    existing = db.scalar(select(Scan).where(Scan.user_id == user.id, Scan.fingerprint == fp, Scan.review_status != "NONE").order_by(Scan.id.desc()))
    if existing:
        return {"status": existing.review_status, "note": existing.admin_note, "scanId": existing.id}
    since = utcnow() - timedelta(minutes=1)
    recent = db.scalar(select(func.count(Scan.id)).where(Scan.user_id == user.id, Scan.source == "extension", Scan.created_at >= since)) or 0
    if recent >= REPORTS_PER_MINUTE:
        raise HTTPException(429, "Too many reports; slow down.")

    mal = body.verdict == "malicious"
    reasons = [{"code": "ext_" + re.sub(r"\W+", "_", e.provider.lower()), "title": f"{e.provider}: {e.verdict}" + (f" ({e.score})" if e.score else ""),
                "weight": 0.9 if e.verdict == "malicious" else 0.5 if e.verdict == "suspicious" else 0.0, "detail": e.detailsUrl} for e in body.evidence]
    if not reasons:
        reasons = [{"code": "ext_provider", "title": f"{body.provider}: {body.verdict} ({body.score})", "weight": 0.9 if mal else 0.5, "detail": body.detailsUrl}]
    if body.pageUrl:
        reasons.append({"code": "ext_context", "title": "Seen while browsing", "weight": 0.0, "detail": body.pageUrl})
    excerpt = label if scan_kind == "url" else f"SHA-256: {fp}\nFile: {body.filename or 'unknown'}\nSize: {body.size if body.size is not None else 'unknown'} bytes"
    scan = Scan(
        user_id=user.id, kind=scan_kind, label=safe_label(body.filename or label, 600) if scan_kind == "file" else label,
        fingerprint=fp, size=body.size or len(label), verdict=body.verdict.upper(), risk=0.95 if mal else 0.55,
        summary=f"Detected by the browser extension via {body.provider}" + (f" ({body.score})." if body.score else "."),
        reasons=reasons, excerpt=excerpt, source="extension", review_status="PENDING", flagged_at=utcnow(),
        flag_reason=f"Auto-escalated by the browser extension ({body.event}). {body.provider}: {body.verdict} {body.score}".strip(),
    )
    db.add(scan)
    db.flush()
    write_audit(db, user.username, "ext_escalate", f"scan:{scan.id}", f"{body.kind} {body.provider} {body.verdict}")
    db.commit()
    return {"status": "PENDING", "scanId": scan.id, "note": ""}


@router.post("/status")
def status(body: StatusIn, user: User = Depends(token_user), db: Session = Depends(get_db)):
    """Poll the outcome of escalations. An admin decision applies to everyone (same fingerprint)."""
    results = []
    for item in body.items:
        try:
            fp, _l, _k = resolve(item.kind, item.indicator)
        except HTTPException:
            results.append({"kind": item.kind, "indicator": item.indicator, "status": "INVALID"})
            continue
        entry = _decision(db, fp)
        if entry:
            st, note, by = ("CLEARED" if entry.status == "CLEAN" else "CONFIRMED"), entry.note, entry.decided_by
        else:
            sc = db.scalar(select(Scan).where(Scan.user_id == user.id, Scan.fingerprint == fp, Scan.review_status != "NONE").order_by(Scan.id.desc()))
            st, note, by = (sc.review_status, sc.admin_note, sc.reviewed_by) if sc else ("NONE", "", None)
        results.append({"kind": item.kind, "indicator": item.indicator, "status": st, "note": note, "decidedBy": by})
    return {"items": results}


@router.post("/scan-file")
async def scan_file(request: Request, user: User = Depends(token_user), db: Session = Depends(get_db)):
    """Deep static analysis of a file the browser is about to open. Body = raw bytes.

    The file is analysed by YOUR server only (never sent to third parties). SAFE results are not stored.
    Suspicious/malicious files are kept in quarantine; malicious ones open an admin escalation automatically.
    """
    limit = get_settings().max_upload_bytes
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise HTTPException(413, f"File is larger than {limit // (1024 * 1024)} MB.")
    blob = await request.body()
    if len(blob) > limit:
        raise HTTPException(413, f"File is larger than {limit // (1024 * 1024)} MB.")
    name = unquote(request.headers.get("x-filename", "file"))[:200]
    escalate_suspicious = request.headers.get("x-escalate-suspicious") == "1"
    try:
        subject = pipeline.subject_for_file(name, blob)
    except pipeline.InputError as e:
        raise HTTPException(422, str(e)) from e
    fp = subject.fingerprint

    entry = _decision(db, fp)
    if entry:  # an admin already ruled on this exact file
        return {"sha256": fp, "decision": "ALLOW" if entry.status == "CLEAN" else "BLOCK", "verdict": "SAFE" if entry.status == "CLEAN" else "MALICIOUS",
                "risk": 0.0 if entry.status == "CLEAN" else 1.0, "reasons": [], "note": entry.note, "decidedBy": entry.decided_by, "scanId": entry.scan_id, "status": "CLEARED" if entry.status == "CLEAN" else "CONFIRMED"}

    outs = pipeline.run_agents(db, subject, request.app.state.registry, request.app.state.intel)
    v = outs["verdict"]
    verdict = v.detail["verdict"]
    out = {"sha256": fp, "decision": None, "verdict": verdict, "risk": v.risk, "reasons": [{"title": x.title, "detail": x.detail} for x in v.signals[:8]], "scanId": None, "status": "NONE"}
    if verdict == "SAFE":
        return out
    scan = pipeline.store_scan(db, user, subject, outs, source="extension")
    page = unquote(request.headers.get("x-page-url", ""))[:600]
    if re.match(r"^https?://[^\s]+$", page):  # context only: origin + path, never a query string or fragment
        page = page.split("?")[0].split("#")[0]
        scan.reasons = [*scan.reasons, {"code": "ext_context", "title": "Seen while browsing", "weight": 0.0, "detail": page}]
        db.commit()
    if verdict == "MALICIOUS" or (verdict == "SUSPICIOUS" and escalate_suspicious):
        existing = db.scalar(select(Scan).where(Scan.user_id == user.id, Scan.fingerprint == fp, Scan.review_status != "NONE", Scan.id != scan.id).order_by(Scan.id.desc()))
        if existing:  # already escalated earlier: don't open a duplicate case
            db.delete(scan)
            db.commit()
            return {**out, "scanId": existing.id, "status": existing.review_status}
        scan.review_status, scan.flagged_at = "PENDING", utcnow()
        scan.flag_reason = f"Auto-escalated by the browser extension (deep file scan of '{name}'): {verdict.lower()}."
        write_audit(db, user.username, "ext_escalate", f"scan:{scan.id}", f"file {name} {verdict}")
        db.commit()
        out["status"] = "PENDING"
    out["scanId"] = scan.id
    return out
