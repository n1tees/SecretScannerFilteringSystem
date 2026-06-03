import argparse
import json
import os
import statistics
import time
import re
import sys
import random
import re
import hashlib
from datetime import datetime, timezone
import urllib.request
import urllib.error
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_INVALID_FILENAME_CHARS_RE = re.compile(r'[<>:"/\\\\|?*]+')


def safe_filename(name: str) -> str:
    """
    Make a string safe to use as a filename on Windows/macOS/Linux.
    """
    s = (name or "").strip()
    if not s:
        return "provider"
    s = _INVALID_FILENAME_CHARS_RE.sub("_", s)
    s = re.sub(r"\s+", "_", s)
    return s[:180]


# Windows console often defaults to a non-UTF8 code page; this keeps Russian UI readable.
try:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass


def _strip_code_fences(s: str) -> str:
    t = (s or "").strip()
    if not t:
        return ""
    if t.startswith("```"):
        # remove ```lang ... ``` wrappers
        lines = t.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        t = "\n".join(lines).strip()
    return t


def parse_json_object_loose(text: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """
    Best-effort JSON object parser for LLM outputs.
    Accepts:
    - pure JSON: {"verdict":"TP",...}
    - fenced JSON: ```json ... ```
    - prefixed outputs like: "json\\n{...}"
    - extra text around JSON (we extract first {...} block)
    """
    t = _strip_code_fences(text)
    if not t:
        return None, "empty model content"

    # common Gemini quirk: leading "json" label
    if t.lower().startswith("json"):
        t = t[4:].strip()

    try:
        obj = json.loads(t)
        if isinstance(obj, dict):
            return obj, ""
        return None, "json is not an object"
    except Exception:
        pass

    # extract first plausible JSON object span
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


def with_retries(fn, *, attempts: int, base_sleep_s: float = 0.6) -> Tuple[Optional[Dict[str, Any]], str]:
    def _parse_retry_delay_seconds(msg: str) -> Optional[float]:
        """
        Tries to extract server-suggested retry delay from common Gemini errors, e.g.:
        - "Please retry in 9.676781687s."
        - "retryDelay': '9s'"
        """
        if not msg:
            return None
        m = re.search(r"Please retry in\s+([0-9]+(?:\.[0-9]+)?)s", msg)
        if m:
            try:
                return float(m.group(1))
            except Exception:
                return None
        m = re.search(r"retryDelay'\s*:\s*'([0-9]+)s'", msg)
        if m:
            try:
                return float(m.group(1))
            except Exception:
                return None
        return None

    def _is_daily_quota_exhausted(msg: str) -> bool:
        m = (msg or "").lower()
        # Gemini often includes both "quota exceeded" and a quotaId containing "PerDay"
        if "quota exceeded" in m and "perday" in m:
            return True
        if "resource_exhausted" in m and "perday" in m:
            return True
        return False

    last_err = ""
    for i in range(attempts):
        parsed, err = fn()
        if parsed is not None and not err:
            return parsed, ""
        last_err = err or "unknown error"
        # Daily quota exhaustion won't recover with retries; stop immediately.
        if _is_daily_quota_exhausted(last_err):
            return None, last_err
        if i == attempts - 1:
            break
        # If provider tells us a retry delay (typical for Gemini 429), obey it.
        retry_after = _parse_retry_delay_seconds(last_err)
        if retry_after is not None:
            sleep_s = retry_after + (0.2 + 0.4 * random.random())
        else:
            # exponential backoff with jitter
            sleep_s = base_sleep_s * (2 ** i) * (0.7 + 0.6 * random.random())
        time.sleep(sleep_s)
    return None, last_err


SYSTEM_PROMPT = (
    "You are a DevSecOps / AppSec security engineer reviewing secret-scanner findings. "
    "Given a potential secret and its context, decide if it is a true leak (TP) or a false positive (FP). "
    "Rules: return STRICT JSON only, no markdown, no extra keys. "
    "Format: {\"verdict\":\"TP|FP\",\"confidence\":0.0,\"explanation\":\"short reason\"}. "
    "Use confidence in [0..1]."
)

def load_dotenv(path: str, override: bool = True) -> None:
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and (override or k not in os.environ):
                os.environ[k] = v


@dataclass
class Case:
    case_id: str
    rule_id: str
    file_path: str
    start_line: int
    match: str
    secret: Optional[str]
    entropy: Optional[float]
    ground_truth: str  # TP / FP
    context_lines: List[str]


def load_cases(sarif_path: str) -> List[Case]:
    p = Path(sarif_path)
    if not p.is_absolute():
        # Prefer path relative to current working directory if it exists,
        # otherwise fall back to path relative to this script.
        if not p.exists():
            p = Path(__file__).resolve().parent / p
    with open(p, "r", encoding="utf-8") as f:
        doc = json.load(f)

    cases: List[Case] = []
    for run in doc.get("runs", []):
        for r in run.get("results", []):
            props = r.get("properties") or {}
            locs = r.get("locations") or []
            if not locs:
                continue
            pl = locs[0].get("physicalLocation") or {}
            region = pl.get("region") or {}
            artifact = pl.get("artifactLocation") or {}

            gt = (props.get("groundTruth") or "").upper().strip()
            if gt not in ("TP", "FP"):
                continue

            case_id = str(props.get("id") or props.get("Fingerprint") or "")
            if not case_id:
                continue

            cases.append(
                Case(
                    case_id=case_id,
                    rule_id=str(r.get("ruleId") or ""),
                    file_path=str(artifact.get("uri") or ""),
                    start_line=int(region.get("startLine") or 0),
                    match=str(props.get("Match") or r.get("message", {}).get("text", "")),
                    secret=props.get("Secret"),
                    entropy=props.get("Entropy"),
                    ground_truth=gt,
                    context_lines=list((props.get("code_context") or {}).get("lines") or [])[:5],
                )
            )
    return cases


def print_overall_stats(summaries: List[Dict[str, Any]]) -> None:
    if not summaries:
        return
    print("\n=== Общая статистика по всем моделям ===")
    ranked = sorted(
        summaries,
        key=lambda s: (
            # Security-first: prioritize not missing true secrets (TP)
            float(s.get("tp_recall_strict") or 0.0),
            -float(s.get("fn_total") or 10**9),
            float(s.get("f1") or 0.0),
            float(s.get("valid_json_rate") or 0.0),
            -float(s.get("avg_latency_ms") or 10**9),
        ),
        reverse=True,
    )
    for i, s in enumerate(ranked, start=1):
        print(
            f"{i}. {s.get('provider')}: "
            f"tp_recall_strict={s.get('tp_recall_strict')}, fn={s.get('fn_total')}, "
            f"f1={s.get('f1')}, acc={s.get('accuracy')}, "
            f"valid_json={s.get('valid_json_rate')}, "
            f"avg_latency_ms={s.get('avg_latency_ms')}"
        )


def http_post_json(url: str, payload: Dict[str, Any], headers: Dict[str, str], timeout: int = 60) -> Dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "llm-eval/1.0 (+https://aitunnel.ru)")
    for k, v in headers.items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def call_openai_compatible(provider: Dict[str, Any], user_prompt: str) -> Tuple[Optional[Dict[str, Any]], str]:
    # Backward compatibility:
    # - preferred: api_key_env="ENV_VAR_NAME"
    # - tolerated: api_key="direct-secret" (not recommended)
    key = ""
    env_name = provider.get("api_key_env", "")
    if env_name:
        key = os.getenv(env_name, "")
    if not key:
        key = provider.get("api_key", "")
    if not key:
        missing = provider.get("api_key_env", "api_key")
        return None, f"missing credential: {missing}"
    url = provider["base_url"].rstrip("/") + "/chat/completions"
    payload = {
        "model": provider["model"],
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    headers = {"Authorization": f"Bearer {key}"}
    data = http_post_json(url, payload, headers=headers)
    text = data["choices"][0]["message"]["content"]
    return parse_json_object_loose(text)


def call_ollama(provider: Dict[str, Any], user_prompt: str) -> Tuple[Optional[Dict[str, Any]], str]:
    url = provider["base_url"].rstrip("/") + "/api/chat"
    payload = {
        "model": provider["model"],
        "stream": False,
        "format": "json",
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        "options": {"temperature": 0},
    }
    data = http_post_json(url, payload, headers={})
    text = data.get("message", {}).get("content", "")
    return parse_json_object_loose(text)


def call_gemini_genai(provider: Dict[str, Any], user_prompt: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """
    Gemini via google-genai SDK.
    Expects GEMINI_API_KEY or provider['api_key_env'] to be set.
    """
    try:
        from google import genai  # type: ignore
    except Exception:
        return None, "missing dependency: pip install -U google-genai"

    key = ""
    env_name = provider.get("api_key_env", "") or "GEMINI_API_KEY"
    if env_name:
        key = os.getenv(env_name, "")
    if not key:
        key = os.getenv("GEMINI_API_KEY", "")
    if not key:
        return None, f"missing credential: {env_name}"

    model = provider.get("model") or "gemini-3-flash-preview"
    attempts = int(provider.get("retries", 2)) + 1  # retries=2 => total 3 attempts

    def _once() -> Tuple[Optional[Dict[str, Any]], str]:
        try:
            client = genai.Client(api_key=key)
            contents = f"{SYSTEM_PROMPT}\n\n{user_prompt}"
            resp = client.models.generate_content(model=model, contents=contents)
            text = getattr(resp, "text", "") or ""
            return parse_json_object_loose(text)
        except Exception as ex:
            return None, str(ex)

    return with_retries(_once, attempts=attempts)


def call_gigachat_sdk(provider: Dict[str, Any], user_prompt: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """
    GigaChat via official Python SDK (pip install gigachat).
    Credentials: GIGACHAT_CREDENTIALS (authorization key) by default.
    """
    try:
        from gigachat import GigaChat  # type: ignore
    except Exception:
        return None, "missing dependency: pip install gigachat"

    env_name = provider.get("api_key_env", "") or "GIGACHAT_CREDENTIALS"
    credentials = os.getenv(env_name, "") or os.getenv("GIGACHAT_CREDENTIALS", "")
    if not credentials:
        return None, f"missing credential: {env_name}"

    verify_ssl_certs = provider.get("verify_ssl_certs", None)
    if verify_ssl_certs is None:
        # allow env override but keep SDK default behavior otherwise
        verify_env = os.getenv("GIGACHAT_VERIFY_SSL_CERTS", "").strip().lower()
        if verify_env in ("0", "false", "no"):
            verify_ssl_certs = False

    try:
        prompt = f"{SYSTEM_PROMPT}\n\n{user_prompt}"
        if verify_ssl_certs is None:
            with GigaChat(credentials=credentials) as client:
                resp = client.chat(prompt)
        else:
            with GigaChat(credentials=credentials, verify_ssl_certs=bool(verify_ssl_certs)) as client:
                resp = client.chat(prompt)

        # SDK returns a chat completion-like object
        content = ""
        try:
            content = resp.choices[0].message.content
        except Exception:
            content = str(resp)

        text = (content or "").strip()
        return parse_json_object_loose(text)
    except Exception as ex:
        return None, str(ex)


def build_prompt(c: Case) -> str:
    context_text = "\n".join(c.context_lines) if c.context_lines else ""
    return (
        f"ruleId: {c.rule_id}\n"
        f"file_path: {c.file_path}\n"
        f"start_line: {c.start_line}\n"
        f"match: {c.match}\n"
        f"secret: {c.secret or ''}\n"
        f"entropy: {c.entropy if c.entropy is not None else ''}\n"
        f"context_5_lines:\n{context_text}\n"
    )


def normalize_verdict(v: str) -> Optional[str]:
    s = (v or "").strip().lower()
    if s == "tp":
        return "TP"
    if s == "fp":
        return "FP"
    if s in ("true_positive", "tp", "true"):
        return "TP"
    if s in ("false_positive", "fp", "false"):
        return "FP"
    return None


def extract_prediction_fields(parsed: Dict[str, Any]) -> Tuple[Optional[str], Optional[float], Optional[str]]:
    # support both compact and service-style keys
    verdict_raw = (
        parsed.get("verdict")
        or parsed.get("llm_verdict")
        or parsed.get("final_verdict")
    )
    pred = normalize_verdict(str(verdict_raw or ""))

    conf_raw = parsed.get("confidence")
    if conf_raw is None:
        conf_raw = parsed.get("llm_confidence")
    conf = None
    try:
        if conf_raw is not None:
            conf = float(conf_raw)
    except Exception:
        conf = None

    reason = parsed.get("explanation")
    if reason is None:
        reason = parsed.get("llm_explanation")
    if reason is not None:
        reason = str(reason)

    return pred, conf, reason


def evaluate_provider(provider: Dict[str, Any], cases: List[Case], out_dir: str) -> Dict[str, Any]:
    raw_rows: List[Dict[str, Any]] = []
    latencies: List[float] = []
    y_true: List[str] = []
    y_pred: List[str] = []
    valid_json = 0

    total = len(cases)
    min_delay_s = float(provider.get("min_delay_s", 0.0) or 0.0)
    stop_on_daily_quota = bool(provider.get("stop_on_daily_quota", False))
    if provider.get("type") == "gemini_genai_sdk" and "stop_on_daily_quota" not in provider:
        stop_on_daily_quota = True

    for idx, c in enumerate(cases, start=1):
        prompt = build_prompt(c)

        # Case-level retries: if response is invalid JSON OR JSON has no TP/FP verdict,
        # we resend the same finding again. This is especially useful for Gemini quota jitter
        # and occasional schema drift.
        case_attempts = int(provider.get("case_retries", 0)) + 1
        if provider.get("type") == "gemini_genai_sdk" and "case_retries" not in provider:
            case_attempts = 2  # default for Gemini: 1 extra attempt on bad format/verdict

        parsed = None
        err = ""
        pred = None
        conf = None
        reason = None
        elapsed = 0.0
        attempts_used = 0

        for attempt in range(1, case_attempts + 1):
            attempts_used = attempt
            start = time.perf_counter()
            parsed = None
            err = ""
            try:
                if provider["type"] == "openai_compatible":
                    parsed, err = call_openai_compatible(provider, prompt)
                elif provider["type"] == "ollama":
                    parsed, err = call_ollama(provider, prompt)
                elif provider["type"] == "gemini_genai_sdk":
                    parsed, err = call_gemini_genai(provider, prompt)
                elif provider["type"] == "gigachat_sdk":
                    parsed, err = call_gigachat_sdk(provider, prompt)
                else:
                    err = f"unsupported provider type: {provider['type']}"
            except Exception as ex:
                err = str(ex)

            elapsed = (time.perf_counter() - start) * 1000.0

            pred = None
            conf = None
            reason = None
            if parsed is not None:
                pred, conf, reason = extract_prediction_fields(parsed)

            ok_enough = (parsed is not None) and (not err) and (pred in ("TP", "FP"))
            if ok_enough:
                break

            # If we hit daily quota exhaustion, don't keep retrying this case.
            if stop_on_daily_quota and err and ("quota exceeded" in err.lower()) and ("perday" in err.lower()):
                break

            if attempt < case_attempts:
                # small pause; Gemini has its own internal retries too
                time.sleep(0.25 + 0.25 * random.random())

        latencies.append(elapsed)
        if parsed is not None:
            valid_json += 1

        if pred in ("TP", "FP"):
            y_true.append(c.ground_truth)
            y_pred.append(pred)

        raw_rows.append(
            {
                "case_id": c.case_id,
                "ground_truth": c.ground_truth,
                "predicted": pred,
                "confidence": conf,
                "reason": reason,
                "latency_ms": round(elapsed, 2),
                "error": err,
                "attempts_used": attempts_used,
            }
        )
        status = "ok" if not err else "err"
        extra = ""
        if attempts_used > 1:
            extra = f" attempts={attempts_used}"
        if pred not in ("TP", "FP") and not err:
            extra += " verdict=INVALID"
        print(f"[{provider['name']}] [{idx}/{total}] case={c.case_id} {status} {elapsed:.1f}ms{extra}")

        # If Gemini daily quota is exhausted, abort the rest of the run to avoid wasting minutes.
        if stop_on_daily_quota and err and ("quota exceeded" in err.lower()) and ("perday" in err.lower()):
            print(f"[{provider['name']}] [ABORT] daily quota exhausted; stopping further cases.")
            break

        if min_delay_s > 0:
            time.sleep(min_delay_s)

    metrics = classification_metrics(y_true, y_pred)
    metrics["valid_json_rate"] = round(valid_json / max(len(cases), 1), 4)
    metrics["avg_latency_ms"] = round(statistics.mean(latencies), 2) if latencies else None
    metrics["p95_latency_ms"] = percentile(latencies, 95)
    metrics["total_cases"] = len(cases)
    metrics["provider"] = provider["name"]
    metrics.update(security_risk_metrics(raw_rows))

    os.makedirs(out_dir, exist_ok=True)
    pname = safe_filename(str(provider.get("name") or "provider"))
    with open(os.path.join(out_dir, f"{pname}_raw.jsonl"), "w", encoding="utf-8") as f:
        for row in raw_rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    with open(os.path.join(out_dir, f"{pname}_summary.json"), "w", encoding="utf-8") as f:
        json.dump(metrics, f, ensure_ascii=False, indent=2)

    return metrics


def print_summary_to_console(summary: Dict[str, Any], out_dir: str) -> None:
    provider = summary.get("provider")
    dataset = summary.get("dataset", "n/a")
    print("\n=== Итог прогона ===")
    print(f"provider: {provider}")
    print(f"dataset: {dataset}")
    print("\n-- security-first --")
    print(f"tp_recall_strict: {summary.get('tp_recall_strict')} (tp_ok={summary.get('tp_ok')}/{summary.get('tp_total')})")
    print(f"fn_total: {summary.get('fn_total')} (fn_pred_fp={summary.get('fn_pred_fp')}, fn_no_answer={summary.get('fn_no_answer')})")
    print(f"answer_rate: {summary.get('answer_rate')}")
    missed = summary.get("missed_tp_case_ids") or []
    if missed:
        print(f"missed_tp_case_ids (up to 25): {missed}")
    print("\n-- classic metrics (answered-only) --")
    print(f"precision: {summary.get('precision')}")
    print(f"recall: {summary.get('recall')}")
    print(f"f1: {summary.get('f1')}")
    print(f"accuracy: {summary.get('accuracy')}")
    print(f"valid_json_rate: {summary.get('valid_json_rate')}")
    print(f"avg_latency_ms: {summary.get('avg_latency_ms')}")
    print(f"p95_latency_ms: {summary.get('p95_latency_ms')}")
    print("saved files:")
    pname = safe_filename(str(provider or "provider"))
    print(f"  - {os.path.join(out_dir, f'{pname}_raw.jsonl')}")
    print(f"  - {os.path.join(out_dir, f'{pname}_summary.json')}")


def check_connection(provider: Dict[str, Any]) -> Tuple[bool, str, Optional[float]]:
    probe_case = Case(
        case_id="probe",
        rule_id="probe",
        file_path="probe.txt",
        start_line=1,
        match="API_KEY=fake-key-123",
        secret="fake-key-123",
        entropy=2.0,
        ground_truth="FP",
        context_lines=[],
    )
    prompt = build_prompt(probe_case)
    started = time.perf_counter()
    parsed = None
    err = ""
    try:
        if provider["type"] == "openai_compatible":
            parsed, err = call_openai_compatible(provider, prompt)
        elif provider["type"] == "ollama":
            parsed, err = call_ollama(provider, prompt)
        elif provider["type"] == "gemini_genai_sdk":
            parsed, err = call_gemini_genai(provider, prompt)
        elif provider["type"] == "gigachat_sdk":
            parsed, err = call_gigachat_sdk(provider, prompt)
        else:
            err = f"unsupported provider type: {provider['type']}"
    except Exception as ex:
        err = str(ex)

    latency = round((time.perf_counter() - started) * 1000.0, 2)
    if parsed is None:
        return False, err or "empty response", latency
    verdict = normalize_verdict(str(parsed.get("verdict", "")))
    if verdict not in ("TP", "FP"):
        return False, "invalid verdict format", latency
    return True, "ok", latency


def _read_http_error_body(err: urllib.error.HTTPError) -> str:
    try:
        body = err.read().decode("utf-8", errors="replace")
        return body[:800]
    except Exception:
        return ""


def diagnose_openai_compatible(provider: Dict[str, Any]) -> Dict[str, Any]:
    key = ""
    env_name = provider.get("api_key_env", "")
    if env_name:
        key = os.getenv(env_name, "")
    if not key:
        key = provider.get("api_key", "")
    if not key:
        return {"ok": False, "layer": "credentials", "message": "missing API key"}

    base = provider["base_url"].rstrip("/")
    headers = {"Authorization": f"Bearer {key}"}
    out: Dict[str, Any] = {"provider": provider["name"], "type": provider["type"], "base_url": base}

    # 1) models (optional: some gateways block /models)
    skip_models = bool(provider.get("skip_models_endpoint", False))
    if not skip_models:
        models_url = base + "/models"
        req = urllib.request.Request(models_url, method="GET")
        req.add_header("Authorization", headers["Authorization"])
        req.add_header("User-Agent", "llm-eval/1.0 (+https://aitunnel.ru)")
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                out["models_status"] = resp.status
                out["models_latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                models_doc = json.loads(resp.read().decode("utf-8"))
                ids = [m.get("id") for m in models_doc.get("data", []) if isinstance(m, dict)]
                out["models_count"] = len(ids)
                out["model_in_list"] = provider.get("model") in ids
        except urllib.error.HTTPError as e:
            out["models_status"] = e.code
            out["models_latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            out["models_error_body"] = _read_http_error_body(e)
            # proceed to chat completion test anyway
        except Exception as e:
            out["models_error"] = str(e)
            # proceed to chat completion test anyway

    # 2) chat completion
    chat_url = base + "/chat/completions"
    payload = {
        "model": provider["model"],
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "match: API_KEY=fake-key-123"},
        ],
    }
    body = json.dumps(payload).encode("utf-8")
    req2 = urllib.request.Request(chat_url, data=body, method="POST")
    req2.add_header("Content-Type", "application/json")
    req2.add_header("Authorization", headers["Authorization"])
    req2.add_header("User-Agent", "llm-eval/1.0 (+https://aitunnel.ru)")
    t1 = time.perf_counter()
    try:
        with urllib.request.urlopen(req2, timeout=30) as resp:
            out["chat_status"] = resp.status
            out["chat_latency_ms"] = round((time.perf_counter() - t1) * 1000.0, 2)
            doc = json.loads(resp.read().decode("utf-8"))
            content = ""
            try:
                content = doc["choices"][0]["message"]["content"]
            except Exception:
                pass
            out["chat_has_content"] = bool(content)
            out["ok"] = True
            out["layer"] = "chat_completions"
            out["message"] = "chat completed"
            return out
    except urllib.error.HTTPError as e:
        out["chat_status"] = e.code
        out["chat_latency_ms"] = round((time.perf_counter() - t1) * 1000.0, 2)
        out["ok"] = False
        out["layer"] = "chat_completions"
        out["message"] = f"HTTP {e.code}"
        out["error_body"] = _read_http_error_body(e)
        return out
    except Exception as e:
        out["ok"] = False
        out["layer"] = "network"
        out["message"] = str(e)
        return out


def diagnose_provider(provider: Dict[str, Any]) -> Dict[str, Any]:
    if provider["type"] == "openai_compatible":
        return diagnose_openai_compatible(provider)
    if provider["type"] == "gemini_genai_sdk":
        ok, msg, latency = check_connection(provider)
        return {
            "provider": provider["name"],
            "type": "gemini_genai_sdk",
            "ok": ok,
            "layer": "ok" if ok else "gemini_sdk",
            "message": msg,
            "chat_latency_ms": latency,
        }
    if provider["type"] == "gigachat_sdk":
        ok, msg, latency = check_connection(provider)
        return {
            "provider": provider["name"],
            "type": "gigachat_sdk",
            "ok": ok,
            "layer": "ok" if ok else "gigachat_sdk",
            "message": msg,
            "chat_latency_ms": latency,
        }
    if provider["type"] == "ollama":
        ok, msg, latency = check_connection(provider)
        return {
            "provider": provider["name"],
            "type": "ollama",
            "ok": ok,
            "layer": "ok" if ok else "ollama_chat",
            "message": msg,
            "chat_latency_ms": latency,
        }
    return {"provider": provider["name"], "ok": False, "layer": "unsupported", "message": "unsupported provider type"}


def classification_metrics(y_true: List[str], y_pred: List[str]) -> Dict[str, Any]:
    if not y_true:
        return {"precision": None, "recall": None, "f1": None, "support": 0}
    tp = fp = fn = 0
    for t, p in zip(y_true, y_pred):
        if p == "TP" and t == "TP":
            tp += 1
        elif p == "TP" and t == "FP":
            fp += 1
        elif p == "FP" and t == "TP":
            fn += 1
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    acc = sum(1 for t, p in zip(y_true, y_pred) if t == p) / len(y_true)
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(acc, 4),
        "support": len(y_true),
    }


def security_risk_metrics(raw_rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Security-first view of quality.
    Treat non-answers / errors as a risk of missing a true secret.
    """
    tp_total = 0
    tp_ok = 0
    fn_pred_fp = 0
    fn_no_answer = 0
    missed_tp_case_ids: List[str] = []

    for r in raw_rows:
        gt = r.get("ground_truth")
        pred = r.get("predicted")
        err = (r.get("error") or "").strip()
        if gt != "TP":
            continue
        tp_total += 1
        if pred == "TP" and not err:
            tp_ok += 1
            continue
        if pred == "FP" and not err:
            fn_pred_fp += 1
        else:
            fn_no_answer += 1
        missed_tp_case_ids.append(str(r.get("case_id") or ""))

    fn_total = fn_pred_fp + fn_no_answer
    tp_recall_strict = (tp_ok / tp_total) if tp_total else None

    total = len(raw_rows)
    answered_ok = sum(
        1
        for r in raw_rows
        if (r.get("predicted") in ("TP", "FP")) and not (r.get("error") or "").strip()
    )
    answer_rate = (answered_ok / total) if total else None

    return {
        "tp_total": tp_total,
        "tp_ok": tp_ok,
        "tp_recall_strict": round(tp_recall_strict, 4) if tp_recall_strict is not None else None,
        "fn_total": fn_total,
        "fn_pred_fp": fn_pred_fp,
        "fn_no_answer": fn_no_answer,
        "answer_rate": round(answer_rate, 4) if answer_rate is not None else None,
        "missed_tp_case_ids": [x for x in missed_tp_case_ids if x][:25],
    }


def percentile(values: List[float], p: float) -> Optional[float]:
    if not values:
        return None
    xs = sorted(values)
    k = int(round((p / 100.0) * (len(xs) - 1)))
    return round(xs[k], 2)


def choose_provider(providers: List[Dict[str, Any]]) -> Dict[str, Any]:
    print("\nДоступные модели:")
    for i, p in enumerate(providers, start=1):
        print(f"  {i}) {p['name']} ({p['type']})")
    while True:
        raw = input("Выбери модель (номер): ").strip()
        if not raw.isdigit():
            print("Нужно число.")
            continue
        idx = int(raw)
        if idx < 1 or idx > len(providers):
            print("Неверный номер.")
            continue
        return providers[idx - 1]


def choose_case_pack(cases: List[Case]) -> Tuple[str, List[Case]]:
    # Packs are prebuilt files in ./packs
    packs = [
        ("packs/pack_1.sarif.json", 1),
        ("packs/pack_5.sarif.json", 5),
        ("packs/pack_10.sarif.json", 10),
        ("packs/pack_25.sarif.json", 25),
        ("packs/pack_100.sarif.json", 100),
    ]
    print("\nНаборы для теста (размеченные SARIF):")
    for i, (path, n) in enumerate(packs, start=1):
        print(f"  {i}) {path} ({n} findings)")
    while True:
        raw = input("Выбери набор (номер): ").strip()
        if not raw.isdigit():
            print("Нужно число.")
            continue
        idx = int(raw)
        if idx < 1 or idx > len(packs):
            print("Неверный номер.")
            continue
        path, _n = packs[idx - 1]
        selected = load_cases(path)
        return path, selected


def print_case_results(raw_rows: List[Dict[str, Any]], provider_name: str) -> None:
    print("\n=== Результаты по кейсам ===")
    correct = 0
    total = 0
    for r in raw_rows:
        gt = r.get("ground_truth")
        pred = r.get("predicted")
        expl = r.get("reason")
        if gt in ("TP", "FP") and pred in ("TP", "FP"):
            total += 1
            ok = (gt == pred)
            if ok:
                correct += 1
            expl_short = (expl or "").replace("\n", " ").strip()
            if len(expl_short) > 140:
                expl_short = expl_short[:140] + "..."
            print(f'{total}. правильный ответ: "{gt}", ответ модели: "{pred}"  ({ "OK" if ok else "WRONG" })')
            if expl_short:
                print(f"   explanation: {expl_short}")
    print(f"\nИтого {correct}/{total}\n")


def snapshot_from_raw(raw_rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Compact, comparable snapshot for a run:
    - per_case: {case_id: {gt,pred,err}}
    - digest: sha256 over stable representation (case_id|gt|pred|err)
    """
    items = []
    per_case: Dict[str, Any] = {}
    for r in raw_rows:
        cid = str(r.get("case_id") or "")
        gt = str(r.get("ground_truth") or "")
        pred = r.get("predicted")
        err = str(r.get("error") or "")
        per_case[cid] = {"gt": gt, "pred": pred, "err": err}
        items.append(f"{cid}|{gt}|{pred}|{err}")
    items.sort()
    digest = hashlib.sha256(("\n".join(items)).encode("utf-8")).hexdigest()
    return {"digest": digest, "per_case": per_case, "total": len(items)}


def read_raw_jsonl(path: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return rows


def save_run_snapshot(
    *,
    out_dir: str,
    dataset: str,
    provider_name: str,
    summary: Dict[str, Any],
) -> str:
    snap_dir = os.path.join(out_dir, "snapshots")
    os.makedirs(snap_dir, exist_ok=True)
    pname = safe_filename(provider_name)
    raw_path = os.path.join(out_dir, f"{pname}_raw.jsonl")
    raw_rows = read_raw_jsonl(raw_path)
    snap = {
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "provider": provider_name,
        "dataset": dataset,
        "summary": summary,
        "raw": snapshot_from_raw(raw_rows),
    }
    fname = f"{pname}__{dataset.replace('/','_')}__{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.snapshot.json"
    out_path = os.path.join(snap_dir, fname)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(snap, f, ensure_ascii=False, indent=2)
    return out_path


def diff_snapshots(path_a: str, path_b: str) -> Dict[str, Any]:
    a = json.loads(Path(path_a).read_text(encoding="utf-8"))
    b = json.loads(Path(path_b).read_text(encoding="utf-8"))
    pa = a.get("raw", {}).get("per_case", {}) or {}
    pb = b.get("raw", {}).get("per_case", {}) or {}
    changed = []
    for cid in sorted(set(pa.keys()) | set(pb.keys())):
        ra = pa.get(cid)
        rb = pb.get(cid)
        if ra != rb:
            changed.append({"case_id": cid, "a": ra, "b": rb})
    return {
        "provider_a": a.get("provider"),
        "provider_b": b.get("provider"),
        "dataset_a": a.get("dataset"),
        "dataset_b": b.get("dataset"),
        "digest_a": a.get("raw", {}).get("digest"),
        "digest_b": b.get("raw", {}).get("digest"),
        "changed_count": len(changed),
        "changed": changed[:50],
    }


def append_history(history_path: str, entry: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(history_path) or ".", exist_ok=True)
    with open(history_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def read_history(history_path: str) -> List[Dict[str, Any]]:
    if not os.path.exists(history_path):
        return []
    rows: List[Dict[str, Any]] = []
    with open(history_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
    return rows


def score_summary(s: Dict[str, Any]) -> float:
    # Priority: F1 > JSON validity > latency
    f1 = s.get("f1")
    if f1 is None:
        f1 = 0.0
    valid = s.get("valid_json_rate")
    if valid is None:
        valid = 0.0
    lat = s.get("avg_latency_ms")
    if not lat:
        lat_term = 0.0
    else:
        lat_term = 1.0 / (1.0 + float(lat) / 1000.0)  # [0..1], faster is better
    return 0.70 * float(f1) + 0.20 * float(valid) + 0.10 * lat_term


def compare_from_history(history_rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    # Use latest test per provider
    latest: Dict[str, Dict[str, Any]] = {}
    for r in history_rows:
        if r.get("action") != "test":
            continue
        provider = r.get("provider")
        if not provider:
            continue
        latest[provider] = r
    if not latest:
        raise RuntimeError("Нет результатов тестов в history.")

    ranked = []
    for provider, row in latest.items():
        summary = row.get("summary", {})
        ranked.append(
            {
                "provider": provider,
                "score": round(score_summary(summary), 4),
                "summary": summary,
                "tested_at": row.get("timestamp"),
            }
        )
    ranked.sort(key=lambda x: x["score"], reverse=True)
    best = ranked[0]
    return {"best": best, "ranked": ranked}


def interactive_loop(
    providers: List[Dict[str, Any]],
    cases: List[Case],
    out_dir: str,
    history_path: str,
) -> None:
    def is_aitunnel_provider(p: Dict[str, Any]) -> bool:
        if not (
            p.get("type") == "openai_compatible"
            and str(p.get("base_url", "")).startswith("https://api.aitunnel.ru")
            and str(p.get("name", "")).startswith("aitunnel_")
        ):
            return False
        # Allow explicit control of which models participate in batch comparisons.
        if "include_in_batch5" in p:
            return bool(p.get("include_in_batch5"))
        return True

    def is_new3_provider(p: Dict[str, Any]) -> bool:
        return bool(p.get("include_in_batch_new3"))

    while True:
        print("\n=== LLM Test Menu ===")
        print("1) Проверка связи")
        print("2) Тест модели")
        print("3) Сравнение результатов")
        print("4) Диагностика API")
        print("5) Тест AITUNNEL (все модели, pack_25)")
        print("6) Тест AITUNNEL (новые 3 модели, pack_25)")
        print("0) Выход")
        action = input("Выбери действие: ").strip()

        if action == "0":
            print("Выход.")
            return
        if action not in ("1", "2", "3", "4", "5", "6"):
            print("Неизвестный пункт.")
            continue

        if action in ("1", "2", "4"):
            provider = choose_provider(providers)

            if action == "1":
                ok, msg, latency = check_connection(provider)
                row = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "action": "connectivity_check",
                    "provider": provider["name"],
                    "ok": ok,
                    "message": msg,
                    "latency_ms": latency,
                }
                append_history(history_path, row)
                status = "OK" if ok else "FAIL"
                print(f"[{status}] {provider['name']} latency={latency}ms msg={msg}")
                continue

            if action == "2":
                pack_name, selected_cases = choose_case_pack(cases)
                print(f"[INFO] testing provider: {provider['name']}")
                print(f"[INFO] dataset: {pack_name}, cases={len(selected_cases)}")
                summary = evaluate_provider(provider, selected_cases, out_dir)
                summary["dataset"] = pack_name
                row = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "action": "test",
                    "provider": provider["name"],
                    "dataset": pack_name,
                    "summary": summary,
                }
                append_history(history_path, row)
                print(json.dumps(summary, ensure_ascii=False, indent=2))
                print_summary_to_console(summary, out_dir)
                # print case-level results from raw file
                raw_path = os.path.join(out_dir, f"{provider['name']}_raw.jsonl")
                try:
                    rr = []
                    with open(raw_path, "r", encoding="utf-8") as f:
                        for line in f:
                            line = line.strip()
                            if not line:
                                continue
                            rr.append(json.loads(line))
                    print_case_results(rr, provider["name"])
                except Exception as ex:
                    print(f"[WARN] cannot read raw results for console printing: {ex}")
                print(f"[OK] summary saved; history appended: {history_path}")
                continue

            if action == "4":
                print(f"[INFO] diagnosing provider: {provider['name']}")
                diag = diagnose_provider(provider)
                append_history(
                    history_path,
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "action": "diagnostics",
                        "provider": provider["name"],
                        "diagnostics": diag,
                    },
                )
                print(json.dumps(diag, ensure_ascii=False, indent=2))
                if not diag.get("ok"):
                    print(f"[FAIL] layer={diag.get('layer')} msg={diag.get('message')}")
                    eb = diag.get("error_body")
                    if eb:
                        print(f"error_body: {eb}")
                else:
                    print("[OK] diagnostics passed")
                continue

        if action == "5":
            pack_path = "packs/pack_25.sarif.json"
            selected_cases = load_cases(pack_path)
            if not selected_cases:
                print(f"[FAIL] no cases found in {pack_path}")
                continue

            aits = [p for p in providers if is_aitunnel_provider(p)]
            if not aits:
                print("[FAIL] no AITUNNEL providers found (name must start with 'aitunnel_').")
                continue

            print(f"[INFO] AITUNNEL batch test: dataset={pack_path}, cases={len(selected_cases)}, models={len(aits)}")
            summaries: List[Dict[str, Any]] = []
            for p in aits:
                print(f"\n[INFO] evaluating provider: {p['name']}")
                s = evaluate_provider(p, selected_cases, out_dir)
                s["dataset"] = pack_path
                summaries.append(s)
                print_summary_to_console(s, out_dir)
                snap_path = save_run_snapshot(out_dir=out_dir, dataset=pack_path, provider_name=p["name"], summary=s)
                print(f"[OK] snapshot saved: {snap_path}")
                append_history(
                    history_path,
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "action": "aitunnel_pack25",
                        "provider": p["name"],
                        "dataset": pack_path,
                        "summary": s,
                    },
                )

            print_overall_stats(summaries)
            out_path = os.path.join(out_dir, "aitunnel_pack25_summaries.json")
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(summaries, f, ensure_ascii=False, indent=2)
            print(f"[OK] saved: {out_path}")
            continue

        if action == "6":
            pack_path = "packs/pack_25.sarif.json"
            selected_cases = load_cases(pack_path)
            if not selected_cases:
                print(f"[FAIL] no cases found in {pack_path}")
                continue

            aits = [p for p in providers if is_aitunnel_provider(p) and is_new3_provider(p)]
            if not aits:
                print("[FAIL] no providers with include_in_batch_new3=true found.")
                continue

            print(f"[INFO] AITUNNEL NEW3 batch test: dataset={pack_path}, cases={len(selected_cases)}, models={len(aits)}")
            summaries: List[Dict[str, Any]] = []
            for p in aits:
                print(f"\n[INFO] evaluating provider: {p['name']}")
                s = evaluate_provider(p, selected_cases, out_dir)
                s["dataset"] = pack_path
                summaries.append(s)
                print_summary_to_console(s, out_dir)
                snap_path = save_run_snapshot(out_dir=out_dir, dataset=pack_path, provider_name=p["name"], summary=s)
                print(f"[OK] snapshot saved: {snap_path}")
                append_history(
                    history_path,
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "action": "aitunnel_new3_pack25",
                        "provider": p["name"],
                        "dataset": pack_path,
                        "summary": s,
                    },
                )

            print_overall_stats(summaries)
            out_path = os.path.join(out_dir, "aitunnel_new3_pack25_summaries.json")
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(summaries, f, ensure_ascii=False, indent=2)
            print(f"[OK] saved: {out_path}")
            continue

        if action == "3":
            rows = read_history(history_path)
            cmp = compare_from_history(rows)
            best = cmp["best"]
            print("\n=== Сравнение (последние тесты по провайдерам) ===")
            for i, r in enumerate(cmp["ranked"], start=1):
                s = r["summary"]
                print(
                    f"{i}) {r['provider']}: score={r['score']}, "
                    f"f1={s.get('f1')}, json={s.get('valid_json_rate')}, avg_ms={s.get('avg_latency_ms')}"
                )
            print(
                f"\nЛУЧШИЙ СЕЙЧАС: {best['provider']} "
                f"(score={best['score']}, f1={best['summary'].get('f1')}, "
                f"json={best['summary'].get('valid_json_rate')}, avg_ms={best['summary'].get('avg_latency_ms')})"
            )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sarif", default="sample_annotated.sarif.json")
    parser.add_argument("--providers", default="providers.json")
    parser.add_argument("--out", default="results")
    parser.add_argument("--history", default="results/history.jsonl")
    parser.add_argument("--env-file", default=".env")
    parser.add_argument("--interactive", action="store_true")
    parser.add_argument("--mode", choices=["all", "interactive"], default="all")
    args = parser.parse_args()

    load_dotenv(args.env_file)

    with open(args.providers, "r", encoding="utf-8") as f:
        providers_doc = json.load(f)
    providers = providers_doc.get("providers", [])
    if not providers:
        raise RuntimeError("providers list is empty")

    cases = load_cases(args.sarif)
    if not cases:
        raise RuntimeError("no valid annotated cases found in SARIF")

    if args.interactive or args.mode == "interactive":
        interactive_loop(providers, cases, args.out, args.history)
        return

    summaries = []
    for p in providers:
        print(f"[INFO] evaluating provider: {p['name']}")
        s = evaluate_provider(p, cases, args.out)
        summaries.append(s)
        print(json.dumps(s, ensure_ascii=False, indent=2))
        print_summary_to_console(s, args.out)
        append_history(
            args.history,
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "action": "test",
                "provider": p["name"],
                "summary": s,
            },
        )

    print_overall_stats(summaries)

    with open(os.path.join(args.out, "all_summaries.json"), "w", encoding="utf-8") as f:
        json.dump(summaries, f, ensure_ascii=False, indent=2)
    print(f"[OK] done. summaries: {os.path.join(args.out, 'all_summaries.json')}")


if __name__ == "__main__":
    main()

