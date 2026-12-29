from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field


@dataclass
class Signal:
    """A single piece of evidence. `weight` is the risk this signal alone suggests (0..1)."""

    code: str
    title: str
    weight: float
    detail: str = ""

    def as_dict(self) -> dict:
        return {"code": self.code, "title": self.title, "weight": round(self.weight, 3), "detail": self.detail}


def combine(weights: list[float]) -> float:
    """Noisy-OR: independent pieces of evidence reinforce each other but never exceed 1."""
    p = 1.0
    for w in weights:
        p *= 1.0 - max(0.0, min(1.0, w))
    return min(0.99, 1.0 - p)


def shannon_entropy(data: bytes | str) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def dedupe(signals: list[Signal]) -> list[Signal]:
    best: dict[str, Signal] = {}
    for s in signals:
        if s.code not in best or s.weight > best[s.code].weight:
            best[s.code] = s
    return sorted(best.values(), key=lambda s: -s.weight)


@dataclass
class Analysis:
    signals: list[Signal] = field(default_factory=list)
    features: dict[str, float] = field(default_factory=dict)
    meta: dict = field(default_factory=dict)
