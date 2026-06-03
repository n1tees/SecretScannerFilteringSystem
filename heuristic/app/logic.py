from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass

from .models import HeuristicResultDTO, HeuristicSignalDTO, FindingDTO


@dataclass(frozen=True)
class Thresholds:
    fp_stop: float
    tp_stop: float


def load_thresholds() -> Thresholds:
    fp = float(os.getenv("HEURISTIC_FP_STOP_THRESHOLD", "0.20"))
    tp = float(os.getenv("HEURISTIC_TP_STOP_THRESHOLD", "0.95"))
    fp = min(max(fp, 0.0), 1.0)
    tp = min(max(tp, 0.0), 1.0)
    return Thresholds(fp_stop=fp, tp_stop=tp)


_TEST_PATH_RE = re.compile(r"(^|/)(test|tests|mock|mocks|example|examples|demo|fixture|fixtures)(/|$)", re.I)
_KEY_LIKE_RE = re.compile(
    r"(?i)\b("
    r"api[_-]?key|secret|token|passwd|password|pwd|private[_-]?key|access[_-]?key|aws[_-]?secret"
    r")\b"
)
_REPEATED_RE = re.compile(r"(.)\1{6,}")  # 7+ same chars
_UUID_RE = re.compile(r"(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b")
_HEX_HASH_RE = re.compile(r"(?i)\\b[0-9a-f]{32}\\b|\\b[0-9a-f]{40}\\b|\\b[0-9a-f]{64}\\b")
_SEMVER_RE = re.compile(r"(?<!\\d)(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})(?!\\d)")
_CHECKSUM_CTX_RE = re.compile(r"(?i)\\b(checksum|sha1|sha256|md5|digest|hash)\\b")
_WEAK_TEST_PASS_RE = re.compile(r"(?i)\\b(test|password|admin|qwerty|123456|letmein)\\b")
_BLOB_OR_ID_PREFIX_RE = re.compile(r"(?i)^\\s*(blob|id)\\s*:")
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN\\s+PRIVATE\\s+KEY-----", re.I)
_PRIVATE_KEY_FOOTER_RE = re.compile(r"-----END\\s+PRIVATE\\s+KEY-----", re.I)


def analyze_one(f: FindingDTO, t: Thresholds) -> HeuristicResultDTO:
    signals: list[HeuristicSignalDTO] = []

    # Helpers
    match = (f.Match or "").strip()
    file_path = (f.file_path or "").replace("\\", "/")
    secret = (f.Secret or "").strip() if f.Secret else ""

    effective_value = secret if secret else match
    length = len(effective_value)

    entropy = f.Entropy
    if entropy is None:
        entropy = shannon_entropy(effective_value) if effective_value else 0.0

    # ---- signals ----
    # w1: test/demo path -> negative
    if file_path and _TEST_PATH_RE.search(file_path):
        signals.append(sig("path_test_demo", "negative", intensity=1.0, weight_id="w1"))

    # w3: too short -> negative
    if length > 0:
        # intensity ramps up as it gets shorter than 12
        if length < 12:
            intensity = min(1.0, (12 - length) / 12)
            signals.append(sig("too_short", "negative", intensity=intensity, weight_id="w3"))

    # w2/w4: entropy low/high
    # rough heuristic: for length>=16 treat high entropy as likely TP
    if length >= 16:
        # normalize entropy to 0..1 by dividing by log2(|alphabet|)
        # use 6 as "good enough" cap for typical secrets in base64-ish space
        e_norm = min(max(entropy / 6.0, 0.0), 1.0)
        if e_norm >= 0.75:
            signals.append(sig("high_entropy", "positive", intensity=e_norm, weight_id="w4"))
        elif e_norm <= 0.25:
            signals.append(sig("low_entropy", "negative", intensity=(1.0 - e_norm), weight_id="w2"))

    # w5: key-like context from match/secret string itself
    if _KEY_LIKE_RE.search(match) or (secret and _KEY_LIKE_RE.search(secret)):
        signals.append(sig("key_like", "positive", intensity=0.6, weight_id="w5"))

    # w6: repeated patterns -> negative
    if effective_value:
        # strong non-secret patterns (safe FP signals): UUIDs, checksums/hashes, obvious placeholders
        if _UUID_RE.search(effective_value) or _HEX_HASH_RE.search(effective_value) or _SEMVER_RE.search(effective_value):
            signals.append(sig("repeated_patterns", "negative", intensity=1.0, weight_id="w6"))
        elif _REPEATED_RE.search(effective_value) or looks_like_placeholder(effective_value):
            signals.append(sig("repeated_patterns", "negative", intensity=0.8, weight_id="w6"))

    # checksum-ish context keywords in match are a strong FP hint
    if _CHECKSUM_CTX_RE.search(match):
        signals.append(sig("repeated_patterns", "negative", intensity=0.9, weight_id="w6"))

    # very weak passwords in explicit test/demo paths lean FP (still allow downstream to override)
    if file_path and _TEST_PATH_RE.search(file_path) and _WEAK_TEST_PASS_RE.search(effective_value):
        signals.append(sig("repeated_patterns", "negative", intensity=0.9, weight_id="w6"))

    # "blob:" / "id:" prefixes in docs/examples/ci/mock are strong non-secret hints
    low_path = file_path.lower() if file_path else ""
    if _BLOB_OR_ID_PREFIX_RE.search(match) and any(x in low_path for x in ("docs", "readme", "example", "examples", "demo", "ci", "mock", "mocks", "fixture", "fixtures", "tests", "__tests__")):
        signals.append(sig("repeated_patterns", "negative", intensity=1.0, weight_id="w6"))

    # Private key header without footer (common placeholder) -> strong FP hint
    if _PRIVATE_KEY_HEADER_RE.search(match) and not _PRIVATE_KEY_FOOTER_RE.search(match):
        signals.append(sig("repeated_patterns", "negative", intensity=1.0, weight_id="w6"))

    score = compute_score(signals)

    if score <= t.fp_stop:
        verdict = "FP"
        level = "high_fp"
    elif score >= t.tp_stop:
        verdict = "TP"
        level = "high_tp"
    else:
        verdict = "UNKNOWN"
        level = "uncertain"

    explanation = build_explanation(signals, score, verdict, t)

    return HeuristicResultDTO(
        id=f.id,
        signals=signals,
        heuristic_score=score,
        confidence_level=level,
        heuristic_verdict=verdict,
        explanation=explanation,
    )


def sig(name, direction, intensity, weight_id) -> HeuristicSignalDTO:
    return HeuristicSignalDTO(
        name=name,
        direction=direction,
        intensity=float(max(0.0, intensity)),
        weight_id=weight_id,
        score=None,
    )


def compute_score(signals: list[HeuristicSignalDTO]) -> float:
    # Public contract returns only weight_id, so the numbers are internal here.
    # These values can be tuned later without breaking integration.
    weights = {
        "w1": 0.25,
        "w2": 0.25,
        "w3": 0.20,
        "w4": 0.35,
        "w5": 0.20,
        "w6": 0.25,
    }

    pos = 0.0
    neg = 0.0
    pos_max = 0.0
    neg_max = 0.0

    for s in signals:
        w = weights.get(s.weight_id, 0.0)
        v = max(0.0, float(s.intensity)) * w
        if s.direction == "positive":
            pos += v
            pos_max += w
        else:
            neg += v
            neg_max += w

    # Normalize to 0..1: start from 0.5 and push by normalized (pos-neg)
    denom = max(pos_max + neg_max, 1e-9)
    raw = (pos - neg) / denom  # [-1..1]
    score = 0.5 + 0.5 * raw
    return float(min(max(score, 0.0), 1.0))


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


def build_explanation(signals: list[HeuristicSignalDTO], score: float, verdict: str, t: Thresholds) -> str:
    if not signals:
        return f"no signals; score={score:.3f}; verdict={verdict}; thresholds(fp={t.fp_stop:.2f}, tp={t.tp_stop:.2f})"
    parts = [f"{s.name}:{s.direction}:{s.intensity:.2f}:{s.weight_id}" for s in signals]
    return f"signals=[{', '.join(parts)}]; score={score:.3f}; verdict={verdict}; thresholds(fp={t.fp_stop:.2f}, tp={t.tp_stop:.2f})"

