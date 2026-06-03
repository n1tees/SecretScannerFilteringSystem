from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from catboost import CatBoostClassifier


ROOT = Path(__file__).resolve().parent
MODELS_DIR = ROOT / "models"
DATA_DIR = ROOT / "data"


def load_model(model_path: Path) -> CatBoostClassifier:
    m = CatBoostClassifier()
    m.load_model(str(model_path))
    return m


def confusion(y: np.ndarray, pred: np.ndarray) -> Dict[str, int]:
    tp = int(((pred == 1) & (y == 1)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn}


def metrics(cm: Dict[str, int]) -> Dict[str, float]:
    tp, fn, fp, tn = cm["tp"], cm["fn"], cm["fp"], cm["tn"]
    recall = tp / max(tp + fn, 1)
    precision = tp / max(tp + fp, 1)
    fpr = fp / max(fp + tn, 1)
    acc = (tp + tn) / max(tp + tn + fp + fn, 1)
    return {"recall": float(recall), "precision": float(precision), "fpr": float(fpr), "accuracy": float(acc)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", default=str(DATA_DIR / "legacy_dataset_v1_test_5000.csv"))
    ap.add_argument("--model", default=str(MODELS_DIR / "catboost_v1.cbm"))
    ap.add_argument("--meta", default=str(MODELS_DIR / "catboost_v1.meta.json"))
    ap.add_argument("--grid", default="0.05,0.95,0.05", help="start,end,step")
    args = ap.parse_args()

    test_path = Path(args.test)
    model_path = Path(args.model)
    meta_path = Path(args.meta)

    meta: dict[str, Any] = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    feature_cols: List[str] = list(meta.get("feature_cols") or [])
    cat_cols: List[str] = list(meta.get("cat_cols") or [])
    if not feature_cols:
        raise SystemExit("meta missing feature_cols")

    df = pd.read_csv(test_path)
    y = df["label_tp"].astype(int).to_numpy()
    X = df[feature_cols].copy()
    for c in cat_cols:
        if c in X.columns:
            X[c] = X[c].fillna("").astype(str)
    num_cols = [c for c in feature_cols if c not in cat_cols]
    X[num_cols] = X[num_cols].replace([np.inf, -np.inf], np.nan).fillna(0)

    m = load_model(model_path)
    proba = m.predict_proba(X)[:, 1].astype(float)

    start_s, end_s, step_s = (args.grid or "0.05,0.95,0.05").split(",")
    start, end, step = float(start_s), float(end_s), float(step_s)

    rows = []
    best = None
    for thr in np.arange(start, end + 1e-9, step):
        pred = (proba >= thr).astype(int)
        cm = confusion(y, pred)
        mt = metrics(cm)
        row = {"thr": float(thr), **cm, **mt}
        # security-first score: maximize recall, then keep FPR low, then precision
        score = 1000.0 * row["recall"] - 20.0 * row["fpr"] + 10.0 * row["precision"]
        row["score"] = float(score)
        rows.append(row)
        if best is None or row["score"] > best["score"]:
            best = row

    rows.sort(key=lambda r: (-r["recall"], r["fpr"], -r["precision"]))
    print("[TOP 10 thresholds] (sorted: recall desc, fpr asc, precision desc)")
    for r in rows[:10]:
        print(
            f"thr={r['thr']:.2f} recall={r['recall']:.4f} fn={r['fn']} fp={r['fp']} "
            f"precision={r['precision']:.4f} fpr={r['fpr']:.4f} acc={r['accuracy']:.4f}"
        )
    print("[BEST]", json.dumps(best, ensure_ascii=False))


if __name__ == "__main__":
    main()

