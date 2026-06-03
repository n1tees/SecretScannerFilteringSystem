from __future__ import annotations

import json
import math
import os
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI
from pydantic import BaseModel, Field

from catboost import CatBoostClassifier
import numpy as np


_TAGS = [
    {"name": "Служебное", "description": "Статус сервиса и загрузка модели."},
    {
        "name": "ML",
        "description": "Вторая стадия каскада: признаки + CatBoost, вердикт и переход `stop` или `llm`.",
    },
]

app = FastAPI(
    title="ML-модуль классификации",
    version="1.0.0",
    description=(
        "Классификация находок моделью CatBoost по признакам строки, пути и блока эвристики. "
        "Пороги задаются переменными окружения `ML_FP_STOP_THRESHOLD`, `ML_TP_STOP_THRESHOLD`. "
        "Документация API: **`/docs`**, схема: **`/openapi.json`**."
    ),
    openapi_tags=_TAGS,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "models"


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, "").strip() or default)
    except Exception:
        return default


def _clamp01(x: float) -> float:
    return float(min(max(float(x), 0.0), 1.0))


def _load_model_and_meta() -> tuple[Optional[CatBoostClassifier], dict[str, Any]]:
    # default to "mixed" model (legacy + synthetic) which generalizes better
    model_path = Path(os.getenv("ML_MODEL_PATH", str(MODELS_DIR / "catboost_v1_mix.cbm"))).resolve()
    meta_path = Path(os.getenv("ML_META_PATH", str(MODELS_DIR / "catboost_v1_mix.meta.json"))).resolve()

    meta: dict[str, Any] = {}
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            meta = {}

    if not model_path.exists():
        return None, meta

    try:
        m = CatBoostClassifier()
        m.load_model(str(model_path))
        return m, meta
    except Exception:
        return None, meta


MODEL, META = _load_model_and_meta()


@app.get("/health", tags=["Служебное"], summary="Health check и статус модели")
def health():
    return {
        "status": "ok",
        "model_loaded": bool(MODEL is not None),
        "model_path": os.getenv("ML_MODEL_PATH", str(MODELS_DIR / "catboost_v1.cbm")),
    }


class HeuristicBlock(BaseModel):
    signals: list[dict[str, Any]] = Field(default_factory=list)
    heuristic_score: Optional[float] = None
    confidence_level: str


class MLPredictItem(BaseModel):
    id: str
    ruleId: str
    file_path: str
    startLine: int
    Secret: Optional[str] = None
    Match: str
    Entropy: Optional[float] = None
    heuristic: HeuristicBlock


class MLResult(BaseModel):
    id: str
    ml_verdict: str
    ml_confidence: float = Field(ge=0.0, le=1.0)
    next_stage: str


class PredictResponse(BaseModel):
    results: list[MLResult]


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


def _char_ratios(s: str) -> tuple[float, float, float, float]:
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


def _prefix_flags(secret: str) -> dict[str, int]:
    s = secret or ""
    low = s.lower()
    return {
        "has_prefix_aws_akid": int(s.startswith("AKIA") or s.startswith("ASIA")),
        "has_prefix_github": int(s.startswith("ghp_") or s.startswith("gho_") or s.startswith("ghs_")),
        "has_prefix_slack": int(low.startswith("xoxb-") or low.startswith("xoxp-")),
    }


def _path_flags(file_path: str) -> dict[str, int]:
    p = (file_path or "").replace("\\", "/").lower()
    return {
        "path_has_env": int("/.env" in p or p.endswith(".env")),
        "path_has_test": int(any(x in p for x in ["/test", "/tests", "mock", "mocks"])),
        "path_has_example": int(any(x in p for x in ["example", "examples", "demo", "sample", "fixture", "fixtures"])),
        "path_has_ci": int(any(x in p for x in [".github", "gitlab", "ci/"])),
        "path_has_docs": int(any(x in p for x in ["docs/", "readme"])),
    }


def _ctx_flags(rule_id: str, file_path: str, match: str) -> dict[str, int]:
    ctx = f"{rule_id} {file_path} {match}".lower()
    return {
        "ctx_has_pass": int(any(k in ctx for k in ["pass", "passwd", "password", "pwd"])),
        "ctx_has_token": int("token" in ctx),
        "ctx_has_key": int("key" in ctx),
        "ctx_has_secret": int("secret" in ctx),
    }


def _heuristic_sig_flags(signals: list[dict[str, Any]]) -> dict[str, float]:
    # Map heuristic service signal names -> dataset_v1 "sig_*" columns
    out = {
        "sig_path_test_demo": 0.0,
        "sig_too_short": 0.0,
        "sig_high_entropy": 0.0,
        "sig_low_entropy": 0.0,
        "sig_key_like": 0.0,
        "sig_repeated_patterns": 0.0,
    }
    for s in signals or []:
        name = str(s.get("name") or "").strip()
        try:
            intensity = float(s.get("intensity") or 0.0)
        except Exception:
            intensity = 0.0
        if name == "path_test_demo":
            out["sig_path_test_demo"] = max(out["sig_path_test_demo"], intensity)
        elif name == "too_short":
            out["sig_too_short"] = max(out["sig_too_short"], intensity)
        elif name == "high_entropy":
            out["sig_high_entropy"] = max(out["sig_high_entropy"], intensity)
        elif name == "low_entropy":
            out["sig_low_entropy"] = max(out["sig_low_entropy"], intensity)
        elif name == "key_like":
            out["sig_key_like"] = max(out["sig_key_like"], intensity)
        elif name == "repeated_patterns":
            out["sig_repeated_patterns"] = max(out["sig_repeated_patterns"], intensity)
    return out


def _build_feature_row(i: MLPredictItem, feature_cols: list[str]) -> dict[str, Any]:
    secret = (i.Secret or "").strip()
    match = (i.Match or "").strip()
    effective = secret if secret else match

    entropy = i.Entropy
    if entropy is None:
        entropy = shannon_entropy(effective)
    try:
        entropy_f = float(entropy)
    except Exception:
        entropy_f = shannon_entropy(effective)

    sec_len = len(secret) if secret else len(match)
    letters, digits, uppers, specials = _char_ratios(effective)
    base64_ratio = _base64_ratio(effective)

    heuristic_score = i.heuristic.heuristic_score
    if heuristic_score is None:
        heuristic_score = 0.5
    try:
        heuristic_score_f = float(heuristic_score)
    except Exception:
        heuristic_score_f = 0.5

    row: dict[str, Any] = {
        "ruleId": i.ruleId,
        "file_ext": _file_extension(i.file_path),
        "startLine": int(i.startLine or 0),
        "match_len": len(match),
        "secret_len": int(sec_len),
        "secret_special_chars": int(_count_special(effective)),
        "secret_has_url": int(_has_url(effective)),
        "entropy": float(entropy_f),
        "secret_letter_ratio": float(letters),
        "secret_digit_ratio": float(digits),
        "secret_upper_ratio": float(uppers),
        "secret_special_ratio": float(specials),
        "secret_base64_ratio": float(base64_ratio),
        "heuristic_score": _clamp01(heuristic_score_f),
    }
    row.update(_prefix_flags(secret))
    row.update(_path_flags(i.file_path))
    row.update(_ctx_flags(i.ruleId, i.file_path, match))
    row.update(_heuristic_sig_flags(i.heuristic.signals))

    # Ensure all expected features exist
    for c in feature_cols:
        if c not in row:
            row[c] = 0
    return row


def _decide(prob_tp: float, *, fp_stop: float, tp_stop: float) -> tuple[str, float, str]:
    p = _clamp01(prob_tp)
    if p >= tp_stop:
        return "TP", p, "stop"
    if p <= fp_stop:
        return "FP", 1.0 - p, "stop"
    conf = abs(p - 0.5) * 2.0
    return "UNKNOWN", _clamp01(conf), "llm"


@app.post(
    "/predict",
    response_model=PredictResponse,
    tags=["ML"],
    summary="Предсказание по батчу находок",
    response_description="Вердикт ML, уверенность и следующая стадия (`stop` или `llm`).",
)
def predict(items: list[MLPredictItem]):
    # thresholds: security-first defaults (tunable)
    fp_stop = _clamp01(_env_float("ML_FP_STOP_THRESHOLD", 0.20))
    tp_stop = _clamp01(_env_float("ML_TP_STOP_THRESHOLD", float((META.get("best_threshold") or {}).get("thr") or 0.55)))

    feature_cols = list(META.get("feature_cols") or [])
    if not feature_cols:
        # fallback: minimal set (should not happen if meta is present)
        feature_cols = ["ruleId", "file_ext", "startLine", "match_len", "entropy", "heuristic_score"]

    if MODEL is None:
        return PredictResponse(
            results=[MLResult(id=i.id, ml_verdict="UNKNOWN", ml_confidence=0.0, next_stage="llm") for i in items]
        )

    rows = [_build_feature_row(i, feature_cols) for i in items]
    # order columns exactly as in meta
    X = np.array([[r.get(c) for c in feature_cols] for r in rows], dtype=object)
    # CatBoost expects strings for categorical columns; meta contains names
    cat_cols = list(META.get("cat_cols") or [])
    if cat_cols:
        for j, c in enumerate(feature_cols):
            if c in cat_cols:
                for k in range(len(X)):
                    v = X[k, j]
                    X[k, j] = "" if v is None or (isinstance(v, float) and math.isnan(v)) else str(v)
            else:
                for k in range(len(X)):
                    v = X[k, j]
                    if v is None or (isinstance(v, float) and math.isnan(v)):
                        X[k, j] = 0.0

    proba = MODEL.predict_proba(X)[:, 1].astype(float)

    results: list[MLResult] = []
    for item, p in zip(items, proba):
        verdict, conf, next_stage = _decide(float(p), fp_stop=fp_stop, tp_stop=tp_stop)
        results.append(MLResult(id=item.id, ml_verdict=verdict, ml_confidence=_clamp01(conf), next_stage=next_stage))
    return PredictResponse(results=results)

