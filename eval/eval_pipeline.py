from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

import requests


def load_ground_truth(sarif_path: Path) -> Dict[str, str]:
    doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    out: Dict[str, str] = {}
    for run in doc.get("runs") or []:
        for r in run.get("results") or []:
            props = r.get("properties") or {}
            gt = str(props.get("groundTruth") or "").upper().strip()
            if gt not in ("TP", "FP"):
                continue
            fp = str(props.get("Fingerprint") or props.get("fingerprint") or "").strip()
            if not fp:
                continue
            out[fp] = gt
    return out


def call_server(server_url: str, sarif_path: Path) -> Dict[str, Any]:
    body = sarif_path.read_text(encoding="utf-8")
    r = requests.post(
        server_url.rstrip("/") + "/api/analyze?mode=test",
        data=body.encode("utf-8"),
        headers={"Content-Type": "application/json"},
        timeout=600,
    )
    r.raise_for_status()
    return r.json()


def metrics(gt: Dict[str, str], pred: Dict[str, str]) -> Dict[str, Any]:
    rows: List[Tuple[str, str, str]] = []
    missing = []
    for fp, g in gt.items():
        p = pred.get(fp)
        if p is None:
            missing.append(fp)
            continue
        rows.append((fp, g, p))

    tp_total = sum(1 for _, g, _ in rows if g == "TP")
    fp_total = sum(1 for _, g, _ in rows if g == "FP")
    fn = [r for r in rows if r[1] == "TP" and r[2] != "TP"]
    fp_as_tp = [r for r in rows if r[1] == "FP" and r[2] == "TP"]
    tp_ok = sum(1 for _, g, p in rows if g == "TP" and p == "TP")

    tp_recall = tp_ok / tp_total if tp_total else None
    return {
        "cases_gt": len(gt),
        "cases_pred": len(pred),
        "matched": len(rows),
        "missing": len(missing),
        "tp_total": tp_total,
        "fp_total": fp_total,
        "fn_total": len(fn),
        "fp_as_tp": len(fp_as_tp),
        "tp_recall": tp_recall,
        "fn_fingerprints": [x[0] for x in fn][:50],
        "fp_as_tp_fingerprints": [x[0] for x in fp_as_tp][:50],
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sarif", required=True)
    ap.add_argument("--server", default="http://127.0.0.1:9000")
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    sarif_path = Path(args.sarif)
    gt = load_ground_truth(sarif_path)
    resp = call_server(args.server, sarif_path)

    pred: Dict[str, str] = {}
    for it in resp.get("results") or []:
        fp = str(it.get("Fingerprint") or "").strip()
        v = str(((it.get("final") or {}).get("final_verdict")) or "").upper().strip()
        if fp and v:
            pred[fp] = v

    m = metrics(gt, pred)
    print(json.dumps(m, ensure_ascii=False, indent=2))

    if args.out:
        Path(args.out).write_text(json.dumps({"metrics": m, "response": resp}, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()

