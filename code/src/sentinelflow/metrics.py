"""Aggregations for the admin dashboard: usage, review outcomes, agent and model performance."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinelflow.agents.pipeline import AGENT_TITLES
from sentinelflow.db import AgentRun, Scan, User


def _pct(num: float, den: float) -> float | None:
    return round(100.0 * num / den, 1) if den else None


def overview(db: Session, days: int = 14) -> dict:
    total = db.scalar(select(func.count(Scan.id))) or 0
    by_verdict = Counter(dict(db.execute(select(Scan.verdict, func.count()).group_by(Scan.verdict)).all()))
    by_kind = Counter(dict(db.execute(select(Scan.kind, func.count()).group_by(Scan.kind)).all()))
    by_review = Counter(dict(db.execute(select(Scan.review_status, func.count()).group_by(Scan.review_status)).all()))
    reviewed = by_review["CLEARED"] + by_review["CONFIRMED"]
    start = (datetime.now(timezone.utc) - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    rows = db.execute(select(Scan.created_at, Scan.verdict).where(Scan.created_at >= start)).all()
    per_day: dict[str, list[int]] = {(start + timedelta(days=i)).strftime("%d %b"): [0, 0] for i in range(days)}
    for ts, verdict in rows:
        key = ts.astimezone(timezone.utc).strftime("%d %b")
        if key in per_day:
            per_day[key][0] += 1
            per_day[key][1] += verdict != "SAFE"
    avg_lat = db.scalar(select(func.avg(Scan.total_latency_ms))) or 0.0
    from_ext = db.scalar(select(func.count(Scan.id)).where(Scan.source == "extension")) or 0
    return {
        "total": total,
        "users": db.scalar(select(func.count(User.id)).where(User.role == "user")) or 0,
        "by_verdict": {v: by_verdict[v] for v in ("SAFE", "SUSPICIOUS", "MALICIOUS")},
        "by_kind": {k: by_kind[k] for k in ("file", "url", "data")},
        "pending": by_review["PENDING"],
        "cleared": by_review["CLEARED"],
        "confirmed": by_review["CONFIRMED"],
        "reviewed": reviewed,
        "false_alarm_rate": _pct(by_review["CLEARED"], reviewed),
        "precision_on_reviewed": _pct(by_review["CONFIRMED"], reviewed),
        "flag_rate": _pct(sum(by_review[k] for k in ("PENDING", "CLEARED", "CONFIRMED")), by_verdict["SUSPICIOUS"] + by_verdict["MALICIOUS"]),
        "avg_latency_ms": round(avg_lat, 1),
        "from_extension": from_ext,
        "per_day": per_day,
    }


def _p95(xs: list[float]) -> float:
    if not xs:
        return 0.0
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(0.95 * len(xs)))]


def agent_performance(db: Session, kind: str | None = None) -> list[dict]:
    """Per-agent operational stats, plus accuracy against admin decisions where available.

    Ground truth = admin review (CONFIRMED => malicious, CLEARED => benign). Only scans a user
    flagged get reviewed, so these numbers measure *precision on disputed items* and how often
    each agent caught what turned out to be real. They are not a full-population recall.
    """
    q = select(AgentRun, Scan.kind, Scan.review_status).join(Scan, Scan.id == AgentRun.scan_id)
    if kind:
        q = q.where(Scan.kind == kind)
    stats: dict[str, dict] = defaultdict(lambda: {"lat": [], "risk": [], "flagged": 0, "errors": 0, "tp": 0, "fp": 0, "fn": 0, "tn": 0, "runs": 0})
    for run, _k, review in db.execute(q).all():
        st = stats[run.agent]
        st["runs"] += 1
        st["lat"].append(run.latency_ms)
        st["risk"].append(run.risk)
        st["flagged"] += run.flagged
        st["errors"] += run.error is not None
        if review in ("CLEARED", "CONFIRMED") and run.error is None:
            truth = review == "CONFIRMED"
            st["tp" if truth and run.flagged else "fn" if truth else "fp" if run.flagged else "tn"] += 1
    out = []
    for name in AGENT_TITLES:
        st = stats.get(name)
        if not st:
            out.append({"agent": name, "title": AGENT_TITLES[name], "runs": 0, "errors": 0, "avg_ms": 0, "p95_ms": 0, "avg_risk": 0, "flag_rate": None, "reviewed": 0, "precision": None, "recall": None, "tp": 0, "fp": 0, "fn": 0, "tn": 0})
            continue
        reviewed = st["tp"] + st["fp"] + st["fn"] + st["tn"]
        out.append({
            "agent": name, "title": AGENT_TITLES[name], "runs": st["runs"], "errors": st["errors"],
            "avg_ms": round(sum(st["lat"]) / st["runs"], 2), "p95_ms": round(_p95(st["lat"]), 2),
            "avg_risk": round(sum(st["risk"]) / st["runs"], 3), "flag_rate": _pct(st["flagged"], st["runs"]),
            "reviewed": reviewed, "precision": _pct(st["tp"], st["tp"] + st["fp"]), "recall": _pct(st["tp"], st["tp"] + st["fn"]),
            "tp": st["tp"], "fp": st["fp"], "fn": st["fn"], "tn": st["tn"],
        })
    return out


def model_live(db: Session) -> dict[str, dict]:
    """Live performance of the ML Agent per input type, compared with admin review outcomes."""
    res = {}
    for k in ("url", "file", "data"):
        row = next((a for a in agent_performance(db, k) if a["agent"] == "ml"), None)
        res[k] = row or {}
    return res
