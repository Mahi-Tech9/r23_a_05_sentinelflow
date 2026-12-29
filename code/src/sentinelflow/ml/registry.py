"""Loads trained models; trains them automatically on first run or after a library upgrade."""

from __future__ import annotations

import json
import warnings
from pathlib import Path
from threading import Lock

import joblib
from sklearn.exceptions import InconsistentVersionWarning

from sentinelflow.config import get_settings
from sentinelflow.ml.train import KINDS, train_all


class ModelRegistry:
    def __init__(self, model_dir: Path | None = None) -> None:
        self.dir = model_dir or get_settings().model_dir
        self._models: dict[str, dict] = {}
        self._lock = Lock()

    def load(self, auto_train: bool = True) -> None:
        with self._lock:
            missing = []
            for k in KINDS:
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter("error", InconsistentVersionWarning)  # old pickle => retrain
                        self._models[k] = joblib.load(self.dir / f"{k}_model.joblib")
                except Exception:
                    missing.append(k)
            if missing and auto_train:
                print(f"[sentinelflow] Training models for: {', '.join(missing)} (one-time, ~20s)...")
                train_all(kinds=tuple(missing), out_dir=self.dir)
                for k in missing:
                    self._models[k] = joblib.load(self.dir / f"{k}_model.joblib")

    def has(self, kind: str) -> bool:
        return kind in self._models

    def name(self, kind: str) -> str:
        return self._models[kind]["name"]

    def predict_proba(self, kind: str, x) -> float:
        """Probability that the input is malicious. `x` is a feature list (url/file) or text (data)."""
        model = self._models[kind]["model"]
        arg = [x]
        return float(model.predict_proba(arg)[0][1])

    def training_metrics(self) -> dict:
        p = self.dir / "metrics.json"
        return json.loads(p.read_text()) if p.exists() else {}
