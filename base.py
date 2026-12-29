from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from sentinelflow.analysis.common import Signal


@dataclass
class Subject:
    kind: str  # file | url | data
    label: str
    fingerprint: str
    size: int
    text: str = ""  # normalized URL or submitted data
    filename: str = ""
    raw: bytes = b""


@dataclass
class AgentOutput:
    agent: str
    risk: float = 0.0
    flagged: bool = False
    signals: list[Signal] = field(default_factory=list)
    detail: dict = field(default_factory=dict)
    latency_ms: float = 0.0
    error: str | None = None


def sha256(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    return hashlib.sha256(data).hexdigest()


def timed(fn):
    """Decorator: measures latency and converts crashes into a recorded (non-fatal) agent error."""

    def wrapper(self, subject: Subject, ctx: dict) -> AgentOutput:
        t0 = time.perf_counter()
        try:
            out = fn(self, subject, ctx)
        except Exception as exc:  # an agent failing must never take the whole scan down
            out = AgentOutput(agent=self.name, error=f"{type(exc).__name__}: {exc}")
        out.latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        return out

    return wrapper


def load_lines(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {ln.strip().lower() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")}


def safe_label(text: str, limit: int) -> str:
    return re.sub(r"[\x00-\x1f\x7f\u202e]", " ", text).strip()[:limit]
