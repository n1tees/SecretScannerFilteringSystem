from __future__ import annotations

import argparse
import hashlib
import json
import random
import string
from pathlib import Path
from typing import Any, Dict, List, Tuple


ROOT = Path(__file__).resolve().parent  # dev/dataset
ANNOTATED_DIR = ROOT / "annotated"


def _sha1(s: str) -> str:
    return hashlib.sha1(s.encode("utf-8")).hexdigest()


def load_annotated_results() -> List[dict[str, Any]]:
    out: List[dict[str, Any]] = []
    for p in sorted(ANNOTATED_DIR.glob("*.sarif.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        for run in doc.get("runs") or []:
            for r in run.get("results") or []:
                props = r.get("properties") or {}
                gt = str(props.get("groundTruth") or "").upper().strip()
                if gt not in ("TP", "FP"):
                    continue
                fp = str(props.get("Fingerprint") or props.get("fingerprint") or "").strip()
                if not fp:
                    continue
                out.append(r)
    return out


def _rand_alnum(n: int) -> str:
    return "".join(random.choice(string.ascii_letters + string.digits) for _ in range(n))


def _rand_b64(n: int) -> str:
    alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
    return "".join(random.choice(alph) for _ in range(n))


def make_tp_secret(kind: str) -> Tuple[str, str, str]:
    # returns (ruleId, match, secret)
    if kind == "aws_access_key":
        akid = "AKIA" + _rand_alnum(16)
        return "aws-access-key-id", f"AWS_ACCESS_KEY_ID={akid}", akid
    if kind == "aws_secret":
        sec = _rand_alnum(40)
        return "aws-secret-access-key", f"AWS_SECRET_ACCESS_KEY={sec}", sec
    if kind == "github_pat":
        tok = "ghp_" + _rand_alnum(36)
        return "github-pat", f"GITHUB_TOKEN={tok}", tok
    if kind == "slack_token":
        tok = "xoxb-" + _rand_alnum(12) + "-" + _rand_alnum(12) + "-" + _rand_alnum(24)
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
        body = "\n".join(_rand_b64(64) for _ in range(6))
        pk = f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----"
        return "private-key", pk, pk
    # default: human-like password
    pwd = random.choice(
        ["Qwerty123!", "Summer2026!", "P@ssw0rd!", "S3cur3P@ss!", "ClassicalLatinPasswordForTetifyMyProggram"]
    )
    return "password", f"ADMIN_PASSWORD = \"{pwd}\"", pwd


def make_fp_string(kind: str) -> Tuple[str, str, str]:
    if kind == "uuid":
        # uuid-like but not secret
        tok = _rand_alnum(8) + "-" + _rand_alnum(4) + "-" + _rand_alnum(4) + "-" + _rand_alnum(4) + "-" + _rand_alnum(12)
        return "uuid", f"id: {tok}", tok
    if kind == "sha":
        h = _sha1(_rand_alnum(32))
        return "hash", f"checksum: {h}", h
    if kind == "placeholder":
        p = random.choice(["changeme", "your_token_here", "example_secret", "placeholder"])
        return "placeholder", f"API_KEY={p}", p
    if kind == "base64":
        b = _rand_b64(44)
        return "base64", f"blob: {b}", b
    # default: weak password in tests/examples
    p = random.choice(["test", "password", "admin", "123456", "qwerty"])
    return "password", f"password = '{p}'", p


def _pick_rule_id(rule_id: str) -> str:
    # keep it close to gitleaks naming used in annotated set
    if rule_id in ("aws-access-key-id", "aws-secret-access-key"):
        return "gitleaks:aws-access-key"
    if rule_id in ("github-pat",):
        return "gitleaks:github-pat"
    if rule_id in ("private-key",):
        return "gitleaks:private-key"
    if rule_id in ("db-connection-string",):
        return "gitleaks:database-connection-string"
    if rule_id in ("jwt",):
        return "gitleaks:jwt"
    if rule_id in ("slack-bot-token",):
        return "gitleaks:slack-webhook-url"
    if "password" in (rule_id or ""):
        return "gitleaks:password-in-code"
    return "gitleaks:generic-api-key"


def make_synth_sarif_results(
    *,
    take: int,
    seed: int,
    start_idx: int,
) -> Tuple[List[dict[str, Any]], List[dict[str, Any]]]:
    """
    Returns (sarif_results, emulation_items)
    """
    random.seed(seed)

    results: List[dict[str, Any]] = []
    emu_items: List[dict[str, Any]] = []

    kinds_tp = ["aws_access_key", "aws_secret", "github_pat", "slack_token", "jwt", "db_conn", "private_key", "password"]
    kinds_fp = ["uuid", "sha", "placeholder", "base64", "password"]

    want_tp = take // 2
    want_fp = take - want_tp

    plans: List[Tuple[str, int]] = [("TP", 1)] * want_tp + [("FP", 0)] * want_fp
    random.shuffle(plans)

    for i, (tag, label_tp) in enumerate(plans):
        if label_tp == 1:
            base_rule, match, secret = make_tp_secret(random.choice(kinds_tp))
        else:
            base_rule, match, secret = make_fp_string(random.choice(kinds_fp))
        gt = "TP" if label_tp == 1 else "FP"
        rule_id = _pick_rule_id(base_rule)

        if label_tp == 1:
            file_path = random.choice(
                ["services/api/.env", "infra/terraform/prod.tfvars", "k8s/prod/secret.yaml", "config/prod.yaml", "backend/settings.py"]
            )
        else:
            file_path = random.choice(
                ["tests/test_config.py", "examples/demo.env", "docs/README.md", "ci/example.yml", "fixtures/sample.json", "mock/secrets.txt"]
            )
        start_line = random.randint(1, 400)

        effective = secret if secret else match
        # stable synthetic fingerprint (dedup) that won't collide with annotated sha1 fingerprints
        fp = _sha1(f"syn|{rule_id}|{file_path}|{start_line}|{effective}")  # 40 hex chars
        pid = f"syn_{start_idx+i:04d}"

        # SARIF result object (minimal but compatible with our normalizer)
        props: dict[str, Any] = {
            "id": pid,
            "Fingerprint": fp,
            "groundTruth": gt,
            "Match": match or effective,
            "Secret": secret or None,
            "Entropy": None,
        }
        # attach minimal code_context for LLM pack builder compatibility
        props["code_context"] = {"lines": []}

        res = {
            "ruleId": rule_id,
            "message": {"text": match or effective},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": file_path},
                        "region": {"startLine": start_line},
                    }
                }
            ],
            "properties": props,
        }
        results.append(res)

        # Emulation snippet: include the match line and some surrounding context
        ctx = []
        ctx.append("# synthetic context")
        ctx.append("APP_ENV=prod")
        ctx.append("LOG_LEVEL=info")
        finding_line_no = 4
        ctx.append(match or effective)
        ctx.append("# end")
        # pad to 12 lines to resemble existing emulation
        while len(ctx) < 12:
            ctx.append(f"// pad {len(ctx)+1}")

        emu_items.append(
            {
                "finding_line": finding_line_no,
                "id": pid,
                "file_path": file_path,
                "Fingerprint": fp,
                "lines": [{"line_no_in_snippet": j + 1, "text": t} for j, t in enumerate(ctx)],
            }
        )

    return results, emu_items


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=str(ROOT / "final_eval"))
    ap.add_argument("--total", type=int, default=200)
    ap.add_argument("--seed", type=int, default=20260507)
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    annotated = load_annotated_results()

    total = int(args.total)
    keep_real = min(len(annotated), max(25, total // 5))  # always keep all annotated if small
    keep_synth = max(0, total - keep_real)

    # Dedup by fingerprint
    seen_fp = set()
    real_out: List[dict[str, Any]] = []
    for r in annotated:
        fp = str((r.get("properties") or {}).get("Fingerprint") or "").strip()
        if not fp or fp in seen_fp:
            continue
        seen_fp.add(fp)
        real_out.append(r)
        if len(real_out) >= keep_real:
            break

    synth_results, synth_emu = make_synth_sarif_results(take=keep_synth, seed=int(args.seed), start_idx=len(real_out) + 1)
    for r in synth_results:
        fp = str((r.get("properties") or {}).get("Fingerprint") or "").strip()
        if fp and fp not in seen_fp:
            seen_fp.add(fp)

    results = real_out + synth_results

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "gitleaks-unified", "version": "1.0.0"}}, "results": results}],
    }

    sarif_path = out_dir / f"final_eval_{len(results)}.sarif.json"
    sarif_path.write_text(json.dumps(sarif, ensure_ascii=False, indent=2), encoding="utf-8")

    # Emulation: merge existing emulation with synthetic additions
    base_emu_path = ROOT / "source_code_emulation.json"
    base_doc = json.loads(base_emu_path.read_text(encoding="utf-8"))
    base_items = list(base_doc.get("items") or [])

    base_fp = {str(it.get("Fingerprint") or "") for it in base_items}
    merged = base_items + [it for it in synth_emu if str(it.get("Fingerprint") or "") not in base_fp]
    out_emu = {"version": int(base_doc.get("version") or 1) + 1, "items": merged}
    emu_path = out_dir / "final_eval_emulation.json"
    emu_path.write_text(json.dumps(out_emu, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"[OK] wrote SARIF: {sarif_path} (results={len(results)})")
    print(f"[OK] wrote emulation: {emu_path} (items={len(merged)})")


if __name__ == "__main__":
    main()

