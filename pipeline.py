"""Orchestrator: builds a Subject, runs the agents in order, persists scan + agent runs."""

from __future__ import annotations

import secrets
from pathlib import PurePath

from sqlalchemy.orm import Session

from sentinelflow.agents.base import AgentOutput, Subject, safe_label, sha256
from sentinelflow.agents.core import IntelAgent, IntelData, MLAgent, SignatureAgent, VerdictAgent
from sentinelflow.analysis import data as data_mod
from sentinelflow.analysis import url as url_mod
from sentinelflow.config import get_settings
from sentinelflow.db import AgentRun, Scan, User
from sentinelflow.ml.registry import ModelRegistry

AGENTS = [IntelAgent(), SignatureAgent(), MLAgent(), VerdictAgent()]
AGENT_TITLES = {a.name: a.title for a in AGENTS}


class InputError(ValueError):
    """User-correctable problem with the submitted input."""


def subject_for_url(raw: str) -> Subject:
    norm, err = url_mod.normalize(raw)
    if err or not norm:
        raise InputError(err or "Invalid link.")
    return Subject(kind="url", label=safe_label(norm, 600), fingerprint=sha256(norm), size=len(norm), text=norm)


def subject_for_data(raw: str) -> Subject:
    text = (raw or "").replace("\x00", "")
    if not text.strip():
        raise InputError("Paste some data to check.")
    if len(text) > data_mod.MAX_CHARS:
        raise InputError(f"Data is longer than {data_mod.MAX_CHARS:,} characters. Split it into parts.")
    label = safe_label(text.replace("\n", " "), 80)
    return Subject(kind="data", label=label, fingerprint=sha256(text.strip()), size=len(text.encode()), text=text)


def subject_for_file(filename: str, blob: bytes) -> Subject:
    if not blob:
        raise InputError("That file is empty.")
    limit = get_settings().max_upload_bytes
    if len(blob) > limit:
        raise InputError(f"File is larger than {limit // (1024 * 1024)} MB.")
    name = safe_label(PurePath((filename or "file").replace("\\", "/")).name, 200) or "file"
    return Subject(kind="file", label=name, fingerprint=sha256(blob), size=len(blob), filename=name, raw=blob)


def run_agents(db: Session, subject: Subject, registry: ModelRegistry, intel: IntelData) -> dict[str, AgentOutput]:
    ctx: dict = {"db": db, "registry": registry, "intel": intel, "outputs": {}}
    for agent in AGENTS:
        ctx["outputs"][agent.name] = agent.run(subject, ctx)
    return ctx["outputs"]


def scan_and_store(db: Session, user: User, subject: Subject, registry: ModelRegistry, intel: IntelData) -> Scan:
    return store_scan(db, user, subject, run_agents(db, subject, registry, intel))


def store_scan(db: Session, user: User, subject: Subject, outs: dict[str, AgentOutput], source: str = "web") -> Scan:
    v = outs["verdict"]
    verdict = v.detail["verdict"]
    scan = Scan(
        user_id=user.id, kind=subject.kind, label=subject.label, fingerprint=subject.fingerprint, size=subject.size,
        verdict=verdict, risk=v.risk, summary=v.detail["summary"],
        reasons=[s.as_dict() for s in v.signals],
        excerpt=(subject.text[:2000] if subject.kind in {"url", "data"} else ""),
        intel_override=v.detail.get("override"), source=source,
        total_latency_ms=round(sum(o.latency_ms for o in outs.values()), 2),
    )
    if subject.kind == "file" and verdict != "SAFE":
        qdir = get_settings().quarantine_dir
        qdir.mkdir(parents=True, exist_ok=True)
        stored = qdir / (secrets.token_hex(16) + ".quarantine")  # random name, no real extension: can't be launched by accident
        stored.write_bytes(subject.raw)
        scan.stored_path = str(stored)
    for o in outs.values():
        scan.runs.append(AgentRun(agent=o.agent, risk=o.risk, flagged=o.flagged, latency_ms=o.latency_ms, error=o.error,
                                  detail={**o.detail, "signals": [s.as_dict() for s in o.signals][:12]}))
    db.add(scan)
    db.commit()
    return scan
