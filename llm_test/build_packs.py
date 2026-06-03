import json
import os
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent  # dev/
ANNOTATED_DIR = ROOT / "dataset" / "annotated"
EMULATION_PATH = ROOT / "dataset" / "source_code_emulation.json"
FINAL_EVAL_SARIF = ROOT / "dataset" / "final_eval" / "final_eval_200.sarif.json"
FINAL_EVAL_EMULATION = ROOT / "dataset" / "final_eval" / "final_eval_emulation.json"
OUT_DIR = Path(__file__).resolve().parent / "packs"


def load_emulation_map() -> dict[str, list[str]]:
    doc = json.loads(EMULATION_PATH.read_text(encoding="utf-8"))
    out: dict[str, list[str]] = {}
    for it in doc.get("items", []):
        fp = it.get("Fingerprint")
        if not fp:
            continue
        lines = [x.get("text", "") for x in (it.get("lines") or [])]
        out[fp] = lines
    return out


def iter_annotated_results():
    for p in sorted(ANNOTATED_DIR.glob("*.sarif.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        runs = doc.get("runs") or []
        for run in runs:
            for r in run.get("results") or []:
                props = r.get("properties") or {}
                gt = (props.get("groundTruth") or "").upper().strip()
                if gt not in ("TP", "FP"):
                    continue
                yield r


def iter_final_eval_results():
    if not FINAL_EVAL_SARIF.exists():
        return
    doc = json.loads(FINAL_EVAL_SARIF.read_text(encoding="utf-8"))
    runs = doc.get("runs") or []
    for run in runs:
        for r in run.get("results") or []:
            props = r.get("properties") or {}
            gt = (props.get("groundTruth") or "").upper().strip()
            if gt not in ("TP", "FP"):
                continue
            yield r


def make_pack(n: int, emu: dict[str, list[str]]) -> dict:
    results = []
    seen = set()
    use_final = (os.getenv("PACK_SOURCE") or "").strip().lower() == "final_eval"
    it = iter_final_eval_results() if use_final else iter_annotated_results()
    for r in it:
        props = r.get("properties") or {}
        fp = props.get("Fingerprint") or props.get("fingerprint") or ""
        if not fp or fp in seen:
            continue
        seen.add(fp)

        # attach 5 lines context if available
        ctx_lines = (emu.get(fp) or [])[:5]
        props = dict(props)
        props["code_context"] = {"lines": ctx_lines}
        r = dict(r)
        r["properties"] = props

        results.append(r)
        if len(results) >= n:
            break

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "gitleaks-unified", "version": "1.0.0"}},
                "results": results,
            }
        ],
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    use_final = (os.getenv("PACK_SOURCE") or "").strip().lower() == "final_eval"
    if use_final:
        doc = json.loads(FINAL_EVAL_EMULATION.read_text(encoding="utf-8"))
        emu = {}
        for it in doc.get("items", []):
            fp = it.get("Fingerprint")
            if not fp:
                continue
            lines = [x.get("text", "") for x in (it.get("lines") or [])]
            emu[fp] = lines
    else:
        emu = load_emulation_map()

    for n in (1, 5, 10, 25, 100):
        pack = make_pack(n, emu)
        out_path = OUT_DIR / f"pack_{n}.sarif.json"
        out_path.write_text(json.dumps(pack, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[OK] wrote {out_path} (results={len(pack['runs'][0]['results'])})")


if __name__ == "__main__":
    main()

