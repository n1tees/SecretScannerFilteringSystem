from __future__ import annotations

import argparse
import json
import math
import random
import re
import string
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd


ROOT = Path(__file__).resolve().parent
OUT_DIR = ROOT / "data"


# ---- heuristic-like signals (must match contract names) ----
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
    if low in {"changeme", "change_me", "your_token_here", "your-secret-here", "placeholder", "password"}:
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


# ---- feature engineering ----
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


def _rand_alnum(n: int) -> str:
    return "".join(random.choice(string.ascii_letters + string.digits) for _ in range(n))


def _rand_hex(n: int) -> str:
    return "".join(random.choice("0123456789abcdef") for _ in range(n))


def _rand_b64(n: int) -> str:
    alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
    return "".join(random.choice(alph) for _ in range(n))


def make_tp_secret(kind: str) -> Tuple[str, str, str]:
    """
    Returns (ruleId, match, secret).
    match is the line-like string that scanners often surface; secret is extracted value when present.
    """
    if kind == "aws_access_key":
        akid = "AKIA" + _rand_alnum(16)
        sec = _rand_alnum(40)
        return "aws-access-key-id", f"AWS_ACCESS_KEY_ID={akid}", akid
    if kind == "aws_secret":
        sec = _rand_alnum(40)
        return "aws-secret-access-key", f"AWS_SECRET_ACCESS_KEY={sec}", sec
    if kind == "github_pat":
        tok = "ghp_" + _rand_alnum(36)
        return "github-pat", f"GITHUB_TOKEN={tok}", tok
    if kind == "slack_token":
        tok = "xoxb-" + "".join([str(random.randint(10**8, 10**10 - 1)) for _ in range(3)]) + "-" + _rand_alnum(24)
        return "slack-bot-token", f"SLACK_BOT_TOKEN={tok}", tok
    if kind == "jwt":
        header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        payload = "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvbiBEb2UiLCJpYXQiOjE1MTYyMzkwMjJ9"
        sig = _rand_b64(43).rstrip("=")
        tok = f"{header}.{payload}.{sig}"
        return "jwt", f"Authorization: Bearer {tok}", tok
    if kind == "db_conn":
        pwd = "P@" + _rand_alnum(10) + "!"
        conn = f"postgresql://app:{pwd}@db.prod.local:5432/appdb"
        return "db-connection-string", f"DATABASE_URL={conn}", conn
    if kind == "private_key":
        # keep it short-ish to avoid huge payloads
        body = "\n".join(_rand_b64(64) for _ in range(6))
        pk = f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----"
        return "private-key", pk, pk
    # default: human password
    pwd = random.choice(
        [
            "Qwerty123!",
            "Summer2026!",
            "Nikita_12345",
            "P@ssw0rd!",
            "ilovehacking2026",
            "S3cur3P@ss!",
        ]
    )
    return "password", f"PASSWORD={pwd}", pwd


def make_fp_string(kind: str) -> Tuple[str, str, str]:
    # FP: things that look random but are not secrets in context
    if kind == "uuid":
        u = f"{_rand_hex(8)}-{_rand_hex(4)}-{_rand_hex(4)}-{_rand_hex(4)}-{_rand_hex(12)}"
        return "uuid", f"id: {u}", u
    if kind == "sha1":
        h = _rand_hex(40)
        return "hash", f"checksum: {h}", h
    if kind == "base64_blob":
        b = _rand_b64(44)
        return "base64", f"blob: {b}", b
    if kind == "placeholder":
        p = random.choice(["changeme", "your_token_here", "example_secret", "placeholder"])
        return "placeholder", f"API_KEY={p}", p
    if kind == "version":
        v = f"{random.randint(0,5)}.{random.randint(0,20)}.{random.randint(0,50)}"
        return "version", f"version: {v}", v
    # default: short "password" in tests
    p = random.choice(["test", "password", "admin", "123456", "qwerty"])
    return "password", f"password = '{p}'", p


@dataclass(frozen=True)
class Sample:
    id: str
    label_tp: int
    ruleId: str
    file_path: str
    startLine: int
    match: str
    secret: str


def pick_path(label_tp: int, rule_id: str) -> str:
    # Make distribution realistic: TP more often in configs/env/infra; FP more often in tests/examples/docs
    if label_tp == 1:
        candidates = [
            "services/api/.env",
            "infra/terraform/prod.tfvars",
            "k8s/prod/secret.yaml",
            "config/prod.yaml",
            "backend/settings.py",
            "docker-compose.prod.yml",
            ".github/workflows/deploy.yml",
        ]
    else:
        candidates = [
            "tests/test_config.py",
            "examples/demo.env",
            "docs/README.md",
            "ci/example.yml",
            "fixtures/sample.json",
            "mock/secrets.txt",
            "frontend/src/constants.ts",
        ]
    # tweak by rule
    if rule_id in {"private-key"} and label_tp == 1:
        candidates += ["keys/id_rsa", "certs/private_key.pem"]
    if rule_id in {"db-connection-string"} and label_tp == 1:
        candidates += ["config/database.yml", "charts/app/values-prod.yaml"]
    return random.choice(candidates)


def build_row(s: Sample) -> Dict[str, Any]:
    secret = s.secret or ""
    match = s.match or ""
    effective = secret if secret else match
    entropy = shannon_entropy(effective)

    sec_len = len(secret) if secret else len(match)
    letters, digits, uppers, specials = _char_ratios(effective)
    base64_ratio = _base64_ratio(effective)

    row = {
        "id": s.id,
        "label_tp": int(s.label_tp),
        "ruleId": s.ruleId,
        "file_ext": _file_extension(s.file_path),
        "startLine": int(s.startLine),
        "match_len": len(match),
        "secret_len": int(sec_len),
        "secret_special_chars": int(_count_special(effective)),
        "secret_has_url": int(_has_url(effective)),
        "entropy": float(entropy),
        "secret_letter_ratio": float(letters),
        "secret_digit_ratio": float(digits),
        "secret_upper_ratio": float(uppers),
        "secret_special_ratio": float(specials),
        "secret_base64_ratio": float(base64_ratio),
    }
    row.update(_prefix_flags(secret))
    row.update(_path_flags(s.file_path))
    row.update(_ctx_flags(s.ruleId, s.file_path, match))
    row.update(compute_heuristic(match=match, file_path=s.file_path, secret=secret, entropy=entropy))
    return row


def make_samples(n: int, *, tp_ratio: float, seed: int) -> List[Sample]:
    random.seed(seed)
    kinds_tp = [
        "aws_access_key",
        "aws_secret",
        "github_pat",
        "slack_token",
        "jwt",
        "db_conn",
        "private_key",
        "password",
    ]
    kinds_fp = ["uuid", "sha1", "base64_blob", "placeholder", "version", "password"]

    out: List[Sample] = []
    for i in range(n):
        label_tp = 1 if random.random() < tp_ratio else 0
        if label_tp == 1:
            kind = random.choice(kinds_tp)
            rule_id, match, secret = make_tp_secret(kind)
        else:
            kind = random.choice(kinds_fp)
            rule_id, match, secret = make_fp_string(kind)

        fp = f"syn_{seed}_{i:06d}"
        file_path = pick_path(label_tp, rule_id)
        start_line = random.randint(1, 400)
        out.append(Sample(id=fp, label_tp=label_tp, ruleId=rule_id, file_path=file_path, startLine=start_line, match=match, secret=secret))
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=2000)
    ap.add_argument("--tp-ratio", type=float, default=0.5)
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--out", default=str(OUT_DIR / "synthetic_dataset_v1.csv"))
    ap.add_argument("--also-write-splits", action="store_true")
    args = ap.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)

    samples = make_samples(int(args.n), tp_ratio=float(args.tp_ratio), seed=int(args.seed))
    rows = [build_row(s) for s in samples]
    df = pd.DataFrame(rows)

    out_path = Path(args.out)
    df.to_csv(out_path, index=False, encoding="utf-8")

    meta = {
        "n": int(args.n),
        "tp_ratio": float(args.tp_ratio),
        "seed": int(args.seed),
        "out": str(out_path),
        "columns": list(df.columns),
    }
    (out_path.parent / (out_path.stem + ".meta.json")).write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[OK] wrote {out_path} rows={len(df)}")

    if args.also_write_splits:
        # deterministic split by hash-like id suffix
        ids = df["id"].astype(str)
        mask = ids.apply(lambda x: (sum(ord(c) for c in x) % 10) < 8)
        df_train = df[mask].reset_index(drop=True)
        df_test = df[~mask].reset_index(drop=True)
        df_train.to_csv(out_path.parent / (out_path.stem + "_train.csv"), index=False, encoding="utf-8")
        df_test.to_csv(out_path.parent / (out_path.stem + "_test.csv"), index=False, encoding="utf-8")
        print(f"[OK] wrote splits train={len(df_train)} test={len(df_test)}")


if __name__ == "__main__":
    main()

