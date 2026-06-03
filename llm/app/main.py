from __future__ import annotations

import asyncio
import json
import os
import random
import re
import time
from pathlib import Path
from typing import Any, Optional, Tuple

from fastapi import FastAPI
from pydantic import BaseModel, Field
import httpx
from dotenv import load_dotenv


_TAGS = [
    {"name": "Служебное", "description": "Статус сервиса и конфигурация провайдера LLM."},
    {
        "name": "LLM",
        "description": "Заключительная стадия: контекстная верификация через LLM (строгий JSON).",
    },
]

app = FastAPI(
    title="LLM-модуль контекстной верификации",
    version="1.0.0",
    description=(
        "Классификация неоднозначных находок по фрагменту кода и метаданным; вызов внешнего API "
        "(AITUNNEL / OpenAI-совместимый). Документация: **`/docs`**, схема: **`/openapi.json`**."
    ),
    openapi_tags=_TAGS,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# Local-dev convenience: allow running without compose by reading dev/compose/.env.
# If environment variables are already set, they take precedence.
try:
    repo_root = Path(__file__).resolve().parents[2]  # .../dev/llm/
    # 1) when running inside dev/llm container layout: <repo>/dev/compose/.env
    load_dotenv(repo_root / "compose" / ".env", override=False)
    # 2) when running from repo root: <cwd>/dev/compose/.env
    load_dotenv(Path.cwd() / "dev" / "compose" / ".env", override=False)
except Exception:
    pass

SYSTEM_PROMPT = (
    "You are a DevSecOps / AppSec security engineer reviewing secret-scanner findings. "
    "Given a potential secret and its context, decide if it is a true leak (TP) or a false positive (FP). "
    "Security-first policy: it is worse to miss a real secret than to raise a false alarm. "
    "Do NOT assume that test/demo/example files are safe; secrets there can still be real leaks. "
    "Return FP only if you have strong evidence it is a placeholder/non-secret. "
    "Strong FP indicators include: obvious placeholders (changeme/your_token_here), UUIDs, checksums/hashes/digests, semantic versions, "
    "and very weak test passwords (test/admin/123456/qwerty) especially in tests/examples. "
    "Also treat lines like 'blob: ...' or 'id: ...' in docs/examples/ci/mocks as non-secret metadata unless there is clear evidence it's an actual credential. "
    "If you see '-----BEGIN PRIVATE KEY-----' without a full key block (missing footer), prefer FP as a placeholder. "
    "Return STRICT JSON only (no markdown, no extra text) in this format: "
    '{"verdict":"TP|FP","confidence":0.0,"explanation":"comment; signals=[...]"}. '
    "Use confidence in [0..1]. In explanation: write a short comment + a list of GENERAL signals like "
    "[uuid_like, hash_like, checksum_like, semver_like, placeholder_like, metadata_blob_like, weak_test_password_like, private_key_placeholder_like]. "
    "Do not include the exact secret value in the explanation."
)


@app.get("/health", tags=["Служебное"], summary="Health check и настройки LLM")
def health():
    api_key = os.getenv("AITUNNEL_API_KEY", "").strip()
    return {
        "status": "ok",
        "aitunnel_config": {
            "has_api_key": bool(api_key),
            "base_url": os.getenv("AITUNNEL_BASE_URL", "https://api.aitunnel.ru/v1").strip(),
            "model": os.getenv("AITUNNEL_MODEL", "gpt-4.1").strip(),
        },
    }


class CodeContext(BaseModel):
    snippet_start_line: int
    snippet_end_line: int
    lines: list[str] = Field(default_factory=list)


class MLBlock(BaseModel):
    ml_verdict: str
    ml_confidence: float


class FindingIn(BaseModel):
    id: str
    ruleId: str
    file_path: str
    startLine: int
    Secret: Optional[str] = None
    Match: str
    Entropy: Optional[float] = None
    code_context: CodeContext
    heuristic: dict[str, Any]
    ml: MLBlock


class LLMResult(BaseModel):
    id: str
    llm_verdict: str
    llm_confidence: float = Field(ge=0.0, le=1.0)
    llm_explanation: Optional[str] = None
    next_stage: str


class ClassifyRequest(BaseModel):
    findings: list[FindingIn]


class ClassifyResponse(BaseModel):
    results: list[LLMResult]


def _strip_code_fences(s: str) -> str:
    t = (s or "").strip()
    if not t:
        return ""
    if t.startswith("```"):
        lines = t.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        t = "\n".join(lines).strip()
    return t


def _parse_json_object_loose(text: str) -> Tuple[Optional[dict[str, Any]], str]:
    t = _strip_code_fences(text)
    if not t:
        return None, "empty model content"
    if t.lower().startswith("json"):
        t = t[4:].strip()
    try:
        obj = json.loads(t)
        if isinstance(obj, dict):
            return obj, ""
        return None, "json is not an object"
    except Exception:
        pass
    start = t.find("{")
    end = t.rfind("}")
    if start >= 0 and end > start:
        candidate = t[start : end + 1].strip()
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                return obj, ""
            return None, "extracted json is not an object"
        except Exception as ex:
            return None, f"cannot parse extracted json: {ex}"
    return None, f"non-json model content: {t[:200]}"


def _normalize_verdict(v: Any) -> Optional[str]:
    s = str(v or "").strip().lower()
    if s == "tp":
        return "TP"
    if s == "fp":
        return "FP"
    if s in ("true_positive", "true", "leak", "secret"):
        return "TP"
    if s in ("false_positive", "false", "not_secret", "non_secret"):
        return "FP"
    return None


def _extract_pred(parsed: dict[str, Any]) -> Tuple[Optional[str], Optional[float], Optional[str]]:
    verdict = _normalize_verdict(parsed.get("verdict"))
    conf = parsed.get("confidence")
    try:
        conf_f = float(conf) if conf is not None else None
    except Exception:
        conf_f = None
    expl = parsed.get("explanation")
    if expl is not None:
        expl = str(expl)
    return verdict, conf_f, expl


def _build_user_prompt(f: FindingIn) -> str:
    ctx = "\n".join(f.code_context.lines or [])
    return (
        f"ruleId: {f.ruleId}\n"
        f"file_path: {f.file_path}\n"
        f"start_line: {f.startLine}\n"
        f"match: {f.Match}\n"
        f"secret: {f.Secret or ''}\n"
        f"entropy: {f.Entropy if f.Entropy is not None else ''}\n"
        f"context_5_lines:\n{ctx}\n"
    )


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "").strip() or default)
    except Exception:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, "").strip() or default)
    except Exception:
        return default


async def _call_aitunnel_chat(
    client: httpx.AsyncClient,
    *,
    base_url: str,
    api_key: str,
    model: str,
    user_prompt: str,
    timeout_s: float,
) -> Tuple[Optional[dict[str, Any]], str]:
    url = base_url.rstrip("/") + "/chat/completions"
    payload = {
        "model": model,
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    try:
        r = await client.post(url, headers=headers, json=payload, timeout=timeout_s)
    except Exception as ex:
        return None, str(ex)
    if r.status_code != 200:
        body = (r.text or "")[:400]
        return None, f"http {r.status_code}: {body}"
    try:
        doc = r.json()
        text = doc["choices"][0]["message"]["content"]
    except Exception as ex:
        return None, f"bad response shape: {ex}"
    parsed, perr = _parse_json_object_loose(text)
    if parsed is None:
        return None, perr
    return parsed, ""


async def _classify_one(f: FindingIn) -> LLMResult:
    api_key = os.getenv("AITUNNEL_API_KEY", "").strip()
    base_url = os.getenv("AITUNNEL_BASE_URL", "https://api.aitunnel.ru/v1").strip()
    model = os.getenv("AITUNNEL_MODEL", "gpt-4.1").strip()
    timeout_s = _env_float("AITUNNEL_TIMEOUT_S", 30.0)
    retries = _env_int("AITUNNEL_RETRIES", 2)  # extra attempts
    min_delay_s = _env_float("AITUNNEL_MIN_DELAY_S", 0.0)

    if not api_key:
        return LLMResult(
            id=f.id,
            llm_verdict="UNKNOWN",
            llm_confidence=0.0,
            llm_explanation="missing AITUNNEL_API_KEY",
            next_stage="review",
        )

    user_prompt = _build_user_prompt(f)

    async with httpx.AsyncClient() as client:
        last_err = ""
        for attempt in range(1, retries + 2):
            parsed, err = await _call_aitunnel_chat(
                client,
                base_url=base_url,
                api_key=api_key,
                model=model,
                user_prompt=user_prompt,
                timeout_s=timeout_s,
            )
            if parsed is not None and not err:
                verdict, conf, expl = _extract_pred(parsed)
                if verdict in ("TP", "FP") and conf is not None:
                    return LLMResult(
                        id=f.id,
                        llm_verdict=verdict,
                        llm_confidence=max(0.0, min(1.0, float(conf))),
                        llm_explanation=expl,
                        next_stage="stop",
                    )
                last_err = "invalid verdict/confidence in parsed json"
            else:
                last_err = err or "unknown error"

            # retry only if attempts remain
            if attempt <= retries:
                # backoff with jitter
                sleep_s = (0.6 * (2 ** (attempt - 1))) * (0.7 + 0.6 * random.random())
                await asyncio.sleep(sleep_s)

        # if we get here: treat as UNKNOWN -> review (production-safe)
        return LLMResult(
            id=f.id,
            llm_verdict="UNKNOWN",
            llm_confidence=0.0,
            llm_explanation=f"llm_call_failed: {last_err}",
            next_stage="review",
        )


@app.post(
    "/classify-findings",
    response_model=ClassifyResponse,
    tags=["LLM"],
    summary="Классификация находок",
    response_description="Вердикт TP/FP/UNKNOWN, уверенность и пояснение; `next_stage` — stop или review.",
)
async def classify(req: ClassifyRequest):
    started = time.perf_counter()
    # Speed up large batches with bounded concurrency (security-first eval sets can be 100+).
    # Keep it conservative to avoid gateway rate-limits.
    conc = int(_env_int("AITUNNEL_CONCURRENCY", 3))
    if conc < 1:
        conc = 1
    if conc > 10:
        conc = 10

    sem = asyncio.Semaphore(conc)

    async def run_one(idx: int, f: FindingIn) -> tuple[int, LLMResult]:
        async with sem:
            r = await _classify_one(f)
            # optional throttling (helps with gateways/rate limits)
            min_delay_s = _env_float("AITUNNEL_MIN_DELAY_S", 0.0)
            if min_delay_s > 0:
                await asyncio.sleep(min_delay_s)
            return idx, r

    tasks = [run_one(i, f) for i, f in enumerate(req.findings)]
    done = await asyncio.gather(*tasks)
    done.sort(key=lambda x: x[0])
    results = [r for _i, r in done]
    _ = (time.perf_counter() - started) * 1000.0
    return ClassifyResponse(results=results)

