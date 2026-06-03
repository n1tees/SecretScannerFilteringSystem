from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


ROOT = Path(__file__).resolve().parent.parent  # dev/
ANNOTATED_DIR = ROOT / "dataset" / "annotated"
OUT_DIR = Path(__file__).resolve().parent / "data"


# ---------- minimal heuristic port (same logic as dev/heuristic/app/logic.py) ----------

_TEST_PATH_RE = re.compile(r"(^|/)(test|tests|mock|mocks|example|examples|demo|fixture|fixtures)(/|$)", re.I)
_KEY_LIKE_RE = re.compile(
    r"(?i)\b("
    r"api[_-]?key|secret|token|passwd|password|pwd|private[_-]?key|access[_-]?key|aws[_-]?secret"
    r")\b"
)
_REPEATED_RE = re.compile(r"(.)\1{6,}")  # 7+ same chars


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    ent = 0.0
    for c in freq.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def looks_like_placeholder(s: str) -> bool:
    low = s.lower().strip()
    if low in {"changeme", "change_me", "your_token_here", "your-secret-here", "placeholder"}:
        return True
    if "example" in low and len(low) < 40:
        return True
    return False


def compute_heuristic(
    *,
    match: str,
    file_path: str,
    secret: str,
    entropy: Optional[float],
) -> Dict[str, Any]:
    file_path = (file_path or "").replace("\\", "/")
    match = (match or "").strip()
    secret = (secret or "").strip()
    effective_value = secret if secret else match
    length = len(effective_value)

    if entropy is None:
        entropy = shannon_entropy(effective_value) if effective_value else 0.0

    signals: Dict[str, float] = {}
    # same signal names as heuristic service
    if file_path and _TEST_PATH_RE.search(file_path):
        signals["path_test_demo"] = 1.0
    if length > 0 and length < 12:
        signals["too_short"] = min(1.0, (12 - length) / 12)
    if length >= 16:
        e_norm = min(max(entropy / 6.0, 0.0), 1.0)
        if e_norm >= 0.75:
            signals["high_entropy"] = e_norm
        elif e_norm <= 0.25:
            signals["low_entropy"] = (1.0 - e_norm)
    if _KEY_LIKE_RE.search(match) or (secret and _KEY_LIKE_RE.search(secret)):
        signals["key_like"] = 0.6
    if effective_value and (_REPEATED_RE.search(effective_value) or looks_like_placeholder(effective_value)):
        signals["repeated_patterns"] = 0.8

    # weights must match dev/heuristic/app/logic.py
    weights = {
        "path_test_demo": 0.25,
        "low_entropy": 0.25,
        "too_short": 0.20,
        "high_entropy": 0.35,
        "key_like": 0.20,
        "repeated_patterns": 0.25,
    }

    pos = 0.0
    neg = 0.0
    pos_max = 0.0
    neg_max = 0.0
    for name, intensity in signals.items():
        w = weights.get(name, 0.0)
        v = max(0.0, float(intensity)) * w
        if name in ("high_entropy", "key_like"):
            pos += v
            pos_max += w
        else:
            neg += v
            neg_max += w
    denom = max(pos_max + neg_max, 1e-9)
    raw = (pos - neg) / denom
    score = 0.5 + 0.5 * raw
    score = float(min(max(score, 0.0), 1.0))

    return {
        "heuristic_score": score,
        "sig_path_test_demo": float(signals.get("path_test_demo", 0.0)),
        "sig_too_short": float(signals.get("too_short", 0.0)),
        "sig_high_entropy": float(signals.get("high_entropy", 0.0)),
        "sig_low_entropy": float(signals.get("low_entropy", 0.0)),
        "sig_key_like": float(signals.get("key_like", 0.0)),
        "sig_repeated_patterns": float(signals.get("repeated_patterns", 0.0)),
    }


# ---------- feature engineering (inspired by old code/ml/K2_secret_detect/service.py) ----------

SPECIAL = set("!@#$%^&*()-_=+[]{}|;:',.<>?/~`\"\\")
BASE64_ALPH = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


def _file_extension(path: str) -> str:
    p = (path or "").replace("\\", "/")
    name = p.rsplit("/", 1)[-1]
    if "." not in name:
        return ""
    return name.rsplit(".", 1)[-1].lower()


def _count_special(s: str) -> int:
    return sum(1 for c in (s or "") if c in SPECIAL)


def _has_url(s: str) -> int:
    low = (s or "").lower()
    return int("http://" in low or "https://" in low)


def _char_ratios(s: str) -> Tuple[float, float, float, float]:
    t = s or ""
    if not t:
        return 0.0, 0.0, 0.0, 0.0
    n = len(t)
    letters = sum(c.isalpha() for c in t)
    digits = sum(c.isdigit() for c in t)
    uppers = sum(c.isupper() for c in t)
    specials = sum(c in SPECIAL for c in t)
    return letters / n, digits / n, uppers / n, specials / n


def _base64_ratio(s: str) -> float:
    t = s or ""
    if not t:
        return 0.0
    cnt = sum(1 for c in t if c in BASE64_ALPH)
    return cnt / len(t)


def _prefix_flags(secret: str) -> Dict[str, int]:
    s = secret or ""
    low = s.lower()
    return {
        "has_prefix_aws_akid": int(s.startswith("AKIA") or s.startswith("ASIA")),
        "has_prefix_github": int(s.startswith("ghp_") or s.startswith("gho_") or s.startswith("ghs_")),
        "has_prefix_slack": int(low.startswith("xoxb-") or low.startswith("xoxp-")),
    }


def _path_flags(file_path: str) -> Dict[str, int]:
    p = (file_path or "").replace("\\", "/").lower()
    return {
        "path_has_env": int("/.env" in p or p.endswith(".env")),
        "path_has_test": int(any(x in p for x in ["/test", "/tests", "mock", "mocks"])),
        "path_has_example": int(any(x in p for x in ["example", "examples", "demo", "sample", "fixture", "fixtures"])),
        "path_has_ci": int(any(x in p for x in [".github", "gitlab", "ci/"])),
        "path_has_docs": int(any(x in p for x in ["docs/", "readme"])),
    }


def _ctx_flags(rule_id: str, file_path: str, match: str) -> Dict[str, int]:
    ctx = f"{rule_id} {file_path} {match}".lower()
    return {
        "ctx_has_pass": int(any(k in ctx for k in ["pass", "passwd", "password", "pwd"])),
        "ctx_has_token": int("token" in ctx),
        "ctx_has_key": int("key" in ctx),
        "ctx_has_secret": int("secret" in ctx),
    }


# ---------- SARIF parsing ----------

def iter_annotated_findings() -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for p in sorted(ANNOTATED_DIR.glob("*.sarif.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        for run in doc.get("runs", []) or []:
            for r in run.get("results", []) or []:
                props = r.get("properties") or {}
                gt = str(props.get("groundTruth") or "").upper().strip()
                if gt not in ("TP", "FP"):
                    continue
                locs = r.get("locations") or []
                if not locs:
                    continue
                pl = (locs[0].get("physicalLocation") or {})
                region = (pl.get("region") or {})
                artifact = (pl.get("artifactLocation") or {})

                rule_id = str(r.get("ruleId") or "")
                file_path = str(artifact.get("uri") or "")
                start_line = int(region.get("startLine") or 0)
                match = str(props.get("Match") or (r.get("message") or {}).get("text") or "")
                secret = props.get("Secret")
                entropy = props.get("Entropy")
                try:
                    entropy_f = float(entropy) if entropy is not None else None
                except Exception:
                    entropy_f = None

                rows.append(
                    {
                        "id": str(props.get("id") or props.get("Fingerprint") or ""),
                        "label_tp": 1 if gt == "TP" else 0,
                        "ruleId": rule_id,
                        "file_path": file_path,
                        "file_ext": _file_extension(file_path),
                        "startLine": start_line,
                        "match": match,
                        "secret": str(secret or ""),
                        "entropy": entropy_f,
                    }
                )
    return rows


def build_dataset_rows() -> List[Dict[str, Any]]:
    findings = iter_annotated_findings()
    out: List[Dict[str, Any]] = []
    for f in findings:
        secret = f["secret"] or ""
        match = f["match"] or ""
        file_path = f["file_path"] or ""
        rule_id = f["ruleId"] or ""
        entropy = f["entropy"]
        if entropy is None:
            entropy = shannon_entropy(secret if secret else match)

        # finding-derived features
        sec_len = len(secret) if secret else len(match)
        letters, digits, uppers, specials = _char_ratios(secret if secret else match)
        base64_ratio = _base64_ratio(secret if secret else match)

        row = {
            "id": f["id"],
            "label_tp": f["label_tp"],
            "ruleId": rule_id,
            "file_ext": f["file_ext"],
            "startLine": int(f["startLine"] or 0),
            "match_len": len(match),
            "secret_len": sec_len,
            "secret_special_chars": _count_special(secret if secret else match),
            "secret_has_url": _has_url(secret if secret else match),
            "entropy": float(entropy),
            "secret_letter_ratio": float(letters),
            "secret_digit_ratio": float(digits),
            "secret_upper_ratio": float(uppers),
            "secret_special_ratio": float(specials),
            "secret_base64_ratio": float(base64_ratio),
        }
        row.update(_prefix_flags(secret))
        row.update(_path_flags(file_path))
        row.update(_ctx_flags(rule_id, file_path, match))
        row.update(
            compute_heuristic(match=match, file_path=file_path, secret=secret, entropy=float(entropy))
        )
        out.append(row)
    return out


def write_csv(rows: List[Dict[str, Any]], path: Path) -> None:
    # stable column order
    cols = sorted({k for r in rows for k in r.keys()})
    lines = []
    lines.append(",".join(cols))
    for r in rows:
        vals = []
        for c in cols:
            v = r.get(c, "")
            s = "" if v is None else str(v)
            # csv-escape
            if any(ch in s for ch in [",", "\"", "\n", "\r"]):
                s = "\"" + s.replace("\"", "\"\"") + "\""
            vals.append(s)
        lines.append(",".join(vals))
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rows = build_dataset_rows()
    if not rows:
        raise SystemExit("no annotated findings found in dev/dataset/annotated/*.sarif.json")

    # simple split: deterministic by id hash (80/20)
    train: List[Dict[str, Any]] = []
    test: List[Dict[str, Any]] = []
    for r in rows:
        h = sum(ord(ch) for ch in (r.get("id") or "")) % 10
        if h < 8:
            train.append(r)
        else:
            test.append(r)

    write_csv(train, OUT_DIR / "dataset_v1_train.csv")
    write_csv(test, OUT_DIR / "dataset_v1_test.csv")
    write_csv(rows, OUT_DIR / "dataset_v1_all.csv")
    print(f"[OK] rows={len(rows)} train={len(train)} test={len(test)} -> {OUT_DIR}")


if __name__ == "__main__":
    main()

