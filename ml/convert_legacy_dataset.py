from __future__ import annotations

import argparse
import csv
import math
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


ROOT = Path(__file__).resolve().parent.parent  # dev/
OUT_DIR = Path(__file__).resolve().parent / "data"

# legacy (hackathon/old) dataset
LEGACY_CSV = ROOT.parent / "код" / "ml" / "K2_secret_detect" / "data" / "gitleaks_detection_dataset.csv"


# ---------- same feature logic as build_dataset.py (copy to keep scripts independent) ----------

_TEST_PATH_RE = re.compile(r"(^|/)(test|tests|mock|mocks|example|examples|demo|fixture|fixtures)(/|$)", re.I)
_KEY_LIKE_RE = re.compile(
    r"(?i)\b("
    r"api[_-]?key|secret|token|passwd|password|pwd|private[_-]?key|access[_-]?key|aws[_-]?secret"
    r")\b"
)
_REPEATED_RE = re.compile(r"(.)\1{6,}")  # 7+ same chars

SPECIAL = set("!@#$%^&*()-_=+[]{}|;:',.<>?/~`\"\\")
BASE64_ALPH = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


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


def compute_heuristic(*, match: str, file_path: str, secret: str, entropy: Optional[float]) -> Dict[str, Any]:
    file_path = (file_path or "").replace("\\", "/")
    match = (match or "").strip()
    secret = (secret or "").strip()
    effective_value = secret if secret else match
    length = len(effective_value)

    if entropy is None:
        entropy = shannon_entropy(effective_value) if effective_value else 0.0

    signals: Dict[str, float] = {}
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

    weights = {
        "path_test_demo": 0.25,
        "low_entropy": 0.25,
        "too_short": 0.20,
        "high_entropy": 0.35,
        "key_like": 0.20,
        "repeated_patterns": 0.25,
    }
    pos = neg = pos_max = neg_max = 0.0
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


def iter_legacy_rows(path: Path) -> Iterable[Dict[str, str]]:
    # allow multi-line CSV fields (Secret may contain newlines)
    with open(path, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            yield row


def build_rows(*, max_rows: int = 0) -> List[Dict[str, Any]]:
    if not LEGACY_CSV.exists():
        raise SystemExit(f"legacy csv not found: {LEGACY_CSV}")

    out: List[Dict[str, Any]] = []
    for r in iter_legacy_rows(LEGACY_CSV):
        rule_id = (r.get("RuleID") or "").strip()
        file_path = (r.get("File") or "").strip()
        match = (r.get("Match") or "").strip()
        secret = (r.get("Secret") or "").strip()
        start_line = 0
        try:
            start_line = int((r.get("StartLine") or "0").strip() or 0)
        except Exception:
            start_line = 0

        is_real = (r.get("IsRealLeak") or "").strip().lower()
        label_tp = 1 if is_real in ("true", "1", "yes", "y") else 0

        effective = secret if secret else match
        ent = shannon_entropy(effective)
        sec_len = len(effective)
        letters, digits, uppers, specials = _char_ratios(effective)
        base64_ratio = _base64_ratio(effective)

        row: Dict[str, Any] = {
            # Use legacy Fingerprint as stable id
            "id": (r.get("Fingerprint") or r.get("ID") or "").strip(),
            "label_tp": label_tp,
            "ruleId": rule_id,
            "file_ext": _file_extension(file_path),
            "startLine": start_line,
            "match_len": len(match),
            "secret_len": sec_len,
            "secret_special_chars": _count_special(effective),
            "secret_has_url": _has_url(effective),
            "entropy": float(ent),
            "secret_letter_ratio": float(letters),
            "secret_digit_ratio": float(digits),
            "secret_upper_ratio": float(uppers),
            "secret_special_ratio": float(specials),
            "secret_base64_ratio": float(base64_ratio),
        }
        row.update(_prefix_flags(effective))
        row.update(_path_flags(file_path))
        row.update(_ctx_flags(rule_id, file_path, match))
        row.update(compute_heuristic(match=match, file_path=file_path, secret=secret, entropy=ent))
        out.append(row)
        if max_rows and len(out) >= max_rows:
            break
    return out


def write_csv(rows: List[Dict[str, Any]], path: Path) -> None:
    cols = sorted({k for r in rows for k in r.keys()})
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for r in rows:
            w.writerow([r.get(c, "") for c in cols])


def balance_rows(rows: List[Dict[str, Any]], *, target_total: int) -> List[Dict[str, Any]]:
    """
    Deterministic balanced sampling: take up to target_total rows with ~50/50 labels.
    Preserves original order.
    """
    if target_total <= 0:
        return rows
    tp = [r for r in rows if int(r.get("label_tp") or 0) == 1]
    fp = [r for r in rows if int(r.get("label_tp") or 0) == 0]
    half = target_total // 2
    n_tp = min(len(tp), half)
    n_fp = min(len(fp), target_total - n_tp)
    # if one class is short, fill from the other
    if n_tp + n_fp < target_total:
        remain = target_total - (n_tp + n_fp)
        if len(tp) - n_tp > 0:
            n_tp = min(len(tp), n_tp + remain)
        else:
            n_fp = min(len(fp), n_fp + remain)
    out = tp[:n_tp] + fp[:n_fp]
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-rows", type=int, default=0, help="limit number of rows read from legacy csv")
    ap.add_argument("--target-total", type=int, default=0, help="after reading, sample to this total size")
    ap.add_argument("--balance", action="store_true", help="when sampling, aim for ~50/50 TP/FP")
    args = ap.parse_args()

    rows = build_rows(max_rows=int(args.max_rows or 0))
    if args.target_total:
        if args.balance:
            rows = balance_rows(rows, target_total=int(args.target_total))
        else:
            rows = rows[: int(args.target_total)]
    # deterministic split 80/20 by id hash-ish
    train: List[Dict[str, Any]] = []
    test: List[Dict[str, Any]] = []
    for r in rows:
        key = str(r.get("id") or "")
        h = sum(ord(ch) for ch in key) % 10
        (train if h < 8 else test).append(r)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    suffix = ""
    if args.target_total:
        suffix = f"_{int(args.target_total)}"
    write_csv(rows, OUT_DIR / f"legacy_dataset_v1_all{suffix}.csv")
    write_csv(train, OUT_DIR / f"legacy_dataset_v1_train{suffix}.csv")
    write_csv(test, OUT_DIR / f"legacy_dataset_v1_test{suffix}.csv")
    print(f"[OK] legacy rows={len(rows)} train={len(train)} test={len(test)} -> {OUT_DIR}")


if __name__ == "__main__":
    main()

