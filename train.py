"""Train, compare and persist the three detection models (URL, file, data)."""

from __future__ import annotations

import csv
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import warnings

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from sentinelflow.analysis import data as data_mod
from sentinelflow.analysis import file as file_mod
from sentinelflow.analysis import url as url_mod
from sentinelflow.config import get_settings
from sentinelflow.ml import synthetic

KINDS = ("url", "file", "data")


def _candidates(kind: str) -> dict[str, object]:
    if kind == "url":
        return {
            "RandomForest": RandomForestClassifier(n_estimators=200, min_samples_leaf=2, random_state=1, n_jobs=-1),
            "LogisticRegression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, C=1.0)),
        }
    if kind == "file":
        return {
            "RandomForest": RandomForestClassifier(n_estimators=200, min_samples_leaf=2, random_state=1, n_jobs=-1),
            "GradientBoosting": GradientBoostingClassifier(n_estimators=150, max_depth=3, random_state=1),
        }
    tfidf = lambda: TfidfVectorizer(analyzer="char", ngram_range=(2, 4), max_features=40000, sublinear_tf=True, lowercase=True)  # noqa: E731
    return {
        "TFIDF+LogisticRegression": make_pipeline(tfidf(), LogisticRegression(max_iter=2000, C=5.0)),
        "TFIDF+NaiveBayes": make_pipeline(tfidf(), MultinomialNB(alpha=0.1)),
    }


def _metrics(y_true, y_pred, y_prob) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4) if len(set(y_true)) > 1 else None,
        "false_positive_rate": round(float(fp / max(1, fp + tn)), 4),
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def _read_csv(path: str) -> tuple[list[str], list[int]]:
    xs, ys = [], []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            keys = {k.lower(): k for k in row}
            text = row[keys.get("url") or keys.get("text") or list(row)[0]]
            lab = str(row[keys.get("label") or list(row)[-1]]).strip().lower()
            ys.append(1 if lab in {"1", "bad", "malicious", "phishing", "malware", "defacement", "true", "yes"} else 0)
            xs.append(text)
    return xs, ys


def _read_file_dirs(benign: str, malicious: str, limit: int = 3000) -> tuple[list[tuple[str, bytes]], list[int]]:
    items, ys = [], []
    for label, d in ((0, benign), (1, malicious)):
        for p in sorted(Path(d).rglob("*"))[:limit]:
            if p.is_file() and p.stat().st_size < 5_000_000:
                items.append((p.name, p.read_bytes()))
                ys.append(label)
    return items, ys


def _build(kind: str, n: int, source: dict) -> tuple[object, list[int], str]:
    if kind == "url":
        urls, y = _read_csv(source["url_csv"]) if source.get("url_csv") else synthetic.make_urls(n)
        rows = []
        for u in urls:
            norm, err = url_mod.normalize(u)
            rows.append(url_mod.feature_vector(url_mod.analyze(norm).features) if norm else None)
        keep = [i for i, r in enumerate(rows) if r is not None]
        return np.array([rows[i] for i in keep]), [y[i] for i in keep], ("custom CSV" if source.get("url_csv") else "synthetic bootstrap")
    if kind == "file":
        if source.get("file_dirs"):
            items, y = _read_file_dirs(*source["file_dirs"])
            src = "custom folders"
        else:
            items, y = synthetic.make_files(n)
            src = "synthetic bootstrap"
        X = [file_mod.feature_vector(file_mod.analyze(name, blob).features) for name, blob in items]
        return np.array(X), y, src
    texts, y = _read_csv(source["data_csv"]) if source.get("data_csv") else synthetic.make_texts(n)
    prepared = [data_mod.analyze(t).meta["ml_text"] for t in texts]
    return prepared, y, ("custom CSV" if source.get("data_csv") else "synthetic bootstrap")


def train_kind(kind: str, n: int = 4000, source: dict | None = None, out_dir: Path | None = None) -> dict:
    source = source or {}
    X, y, src = _build(kind, n, source)
    idx = np.arange(len(y))
    tr, te = train_test_split(idx, test_size=0.2, random_state=42, stratify=y)
    pick = (lambda a, ix: a[ix]) if isinstance(X, np.ndarray) else (lambda a, ix: [a[i] for i in ix])
    Xtr, Xte = pick(X, tr), pick(X, te)
    ytr, yte = [y[i] for i in tr], [y[i] for i in te]

    results, fitted = {}, {}
    for name, model in _candidates(kind).items():
        t0 = time.perf_counter()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)  # sklearn renames LogisticRegression(C=...) in 1.10
            model.fit(Xtr, ytr)
        fit_s = time.perf_counter() - t0
        t1 = time.perf_counter()
        prob = model.predict_proba(Xte)[:, 1]
        pred_ms = (time.perf_counter() - t1) * 1000 / max(1, len(yte))
        m = _metrics(yte, (prob >= 0.5).astype(int), prob)
        m.update({"fit_seconds": round(fit_s, 2), "predict_ms_per_sample": round(pred_ms, 3)})
        results[name], fitted[name] = m, model
    best = max(results, key=lambda k: (results[k]["f1"], results[k]["roc_auc"] or 0))
    out_dir = out_dir or get_settings().model_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump({"name": best, "model": fitted[best], "sklearn": sklearn.__version__}, out_dir / f"{kind}_model.joblib")
    return {
        "kind": kind, "selected": best, "candidates": results, "train_samples": len(tr), "test_samples": len(te),
        "data_source": src, "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sklearn": sklearn.__version__,
        "note": ("Trained on generated data: metrics are optimistic. Retrain with real datasets for production use."
                 if src == "synthetic bootstrap" else "Trained on user-supplied data."),
    }


def train_all(n: int = 4000, source: dict | None = None, kinds: tuple[str, ...] = KINDS, out_dir: Path | None = None) -> dict:
    out_dir = out_dir or get_settings().model_dir
    path = out_dir / "metrics.json"
    report = json.loads(path.read_text()) if path.exists() else {}
    for k in kinds:
        report[k] = train_kind(k, n=n, source=source, out_dir=out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2))
    return report
