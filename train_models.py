"""Retrain the detection models.

  python scripts/train_models.py                       # synthetic bootstrap data
  python scripts/train_models.py --url-csv urls.csv    # real URLs: columns url,label (label 1/bad/phishing/malware = bad)
  python scripts/train_models.py --data-csv forms.csv  # real payloads: columns text,label
  python scripts/train_models.py --benign-dir b/ --malicious-dir m/   # real files, one folder per class
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sentinelflow.ml.train import KINDS, train_all  # noqa: E402

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--kinds", nargs="+", choices=KINDS, default=list(KINDS))
ap.add_argument("--samples", type=int, default=4000, help="synthetic samples per model")
ap.add_argument("--url-csv"); ap.add_argument("--data-csv")
ap.add_argument("--benign-dir"); ap.add_argument("--malicious-dir")
a = ap.parse_args()
src = {"url_csv": a.url_csv, "data_csv": a.data_csv}
if a.benign_dir and a.malicious_dir:
    src["file_dirs"] = (a.benign_dir, a.malicious_dir)
report = train_all(n=a.samples, source=src, kinds=tuple(a.kinds))
for k, v in report.items():
    best = v["candidates"][v["selected"]]
    print(f"{k:5} selected={v['selected']:26} acc={best['accuracy']:.3f} f1={best['f1']:.3f} fpr={best['false_positive_rate']:.3f}  [{v['data_source']}]")
