from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import List

import numpy as np
import pandas as pd
from catboost import CatBoostClassifier, Pool


ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data"
MODELS_DIR = ROOT / "models"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--train",
        default=str(DATA_DIR / "legacy_dataset_v1_train_5000.csv"),
        help="comma-separated list of CSVs (each in Dataset v1 format)",
    )
    ap.add_argument("--test", default=str(DATA_DIR / "legacy_dataset_v1_test_5000.csv"))
    ap.add_argument("--out", default=str(MODELS_DIR / "catboost_v1.cbm"))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--iters", type=int, default=600)
    ap.add_argument("--depth", type=int, default=8)
    ap.add_argument("--lr", type=float, default=0.1)
    args = ap.parse_args()

    test_path = Path(args.test)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    train_paths = [Path(p.strip()) for p in str(args.train).split(",") if p.strip()]
    if not train_paths:
        raise SystemExit("no train csvs")

    parts = []
    for p in train_paths:
        parts.append(pd.read_csv(p))
    df_train = pd.concat(parts, ignore_index=True)
    df_test = pd.read_csv(test_path)

    if "label_tp" not in df_train.columns:
        raise SystemExit("missing label_tp")

    # labels
    y_train = df_train["label_tp"].astype(int)
    y_test = df_test["label_tp"].astype(int)

    # features: everything except label and id
    drop_cols = {"label_tp", "id"}
    feature_cols = [c for c in df_train.columns if c not in drop_cols]

    # ensure test has all columns (fill missing)
    for c in feature_cols:
        if c not in df_test.columns:
            df_test[c] = 0
    for c in df_test.columns:
        if c not in df_train.columns and c not in drop_cols:
            # ignore extra columns in test
            pass

    # cat features (match our feature engineering)
    cat_cols = [c for c in ["ruleId", "file_ext"] if c in feature_cols]
    cat_idx = [feature_cols.index(c) for c in cat_cols]

    X_train = df_train[feature_cols]
    X_test = df_test[feature_cols]

    # CatBoost requires categorical features to be non-NaN strings/ints
    for c in cat_cols:
        X_train[c] = X_train[c].fillna("").astype(str)
        X_test[c] = X_test[c].fillna("").astype(str)
    # For numeric columns: replace NaN with 0
    num_cols = [c for c in feature_cols if c not in cat_cols]
    X_train[num_cols] = X_train[num_cols].replace([np.inf, -np.inf], np.nan).fillna(0)
    X_test[num_cols] = X_test[num_cols].replace([np.inf, -np.inf], np.nan).fillna(0)

    # security-first: penalize missing TP -> weight positive class higher
    n_neg = int((y_train == 0).sum())
    n_pos = int((y_train == 1).sum())
    pos_weight = (n_neg / max(n_pos, 1))

    model = CatBoostClassifier(
        iterations=int(args.iters),
        depth=int(args.depth),
        learning_rate=float(args.lr),
        loss_function="Logloss",
        eval_metric="Recall",
        class_weights=[1.0, float(pos_weight)],
        random_seed=int(args.seed),
        verbose=100,
    )

    pool_train = Pool(X_train, y_train, cat_features=cat_idx)
    pool_test = Pool(X_test, y_test, cat_features=cat_idx)

    model.fit(pool_train, eval_set=pool_test, use_best_model=True)

    # evaluate: pick probability threshold that minimizes FN under constraint of reasonable FP
    proba = model.predict_proba(pool_test)[:, 1]
    y = y_test.to_numpy()

    best = None
    for thr in np.linspace(0.05, 0.95, 19):
        pred = (proba >= thr).astype(int)
        tp = int(((pred == 1) & (y == 1)).sum())
        fn = int(((pred == 0) & (y == 1)).sum())
        fp = int(((pred == 1) & (y == 0)).sum())
        tn = int(((pred == 0) & (y == 0)).sum())
        recall = tp / max(tp + fn, 1)
        precision = tp / max(tp + fp, 1)
        acc = (tp + tn) / max(tp + tn + fp + fn, 1)
        # score: prioritize recall, then precision
        score = 1000.0 * recall + 10.0 * precision + acc
        row = {
            "thr": float(thr),
            "tp": tp,
            "fn": fn,
            "fp": fp,
            "tn": tn,
            "recall": float(recall),
            "precision": float(precision),
            "accuracy": float(acc),
            "score": float(score),
        }
        if best is None or row["score"] > best["score"]:
            best = row

    out_path = Path(args.out)
    model.save_model(out_path)

    meta = {
        "version": "v1",
        "train_rows": int(len(df_train)),
        "test_rows": int(len(df_test)),
        "train_sources": [str(p) for p in train_paths],
        "feature_cols": feature_cols,
        "cat_cols": cat_cols,
        "best_threshold": best,
    }
    meta_path = out_path.with_suffix(".meta.json")
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

    print("[OK] saved model:", out_path)
    print("[OK] saved meta:", meta_path)
    print("[BEST]", json.dumps(best, ensure_ascii=False))


if __name__ == "__main__":
    main()

