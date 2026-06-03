# Evaluation Report

The evaluation checks whether the cascade reduces false positives without filtering out real secrets.

## Dataset

The final evaluation set contains 200 labeled findings:

- 102 true secret findings (`TP`);
- 98 false positive findings (`FP`).

Input files:

- `dev/dataset/final_eval/final_eval_200.sarif.json`;
- `dev/dataset/final_eval/final_eval_emulation.json`.

The SARIF findings contain `properties.groundTruth`, which is used as the reference label.

## Baseline

The baseline is raw GitLeaks output without additional interpretation. In this scenario every scanner finding is treated as requiring manual reaction.

| Metric | GitLeaks Baseline | Cascade Result |
|---|---:|---:|
| Total findings | 200 | 200 |
| Real secrets in labels | 102 | 102 |
| False positives in labels | 98 | 98 |
| False negatives, `FN` | 0 | 0 |
| False positives left as `TP` | 98 | 5 |
| Recall for `TP` | 1.000 | 1.000 |
| Precision for `TP` | 0.510 | 0.953 |
| Specificity for `FP` | 0.000 | 0.949 |
| Accuracy | 0.510 | 0.975 |

## Interpretation

The cascade preserved full recall for real secrets: no `TP` object was automatically filtered out. This is the primary security-first requirement.

At the same time, the system reduced noise. Out of 98 false positive findings, 93 were correctly classified as `FP`, and only 5 remained in the final `TP` set. The number of findings requiring reaction decreased from 200 to 107 while keeping `FN = 0`.

Decision distribution by stage:

- heuristic stage: 39 findings;
- ML stage: 75 findings;
- LLM stage: 86 findings.

This distribution confirms the cascade behavior: simpler findings are resolved by earlier stages, while ambiguous cases are passed to contextual verification.

## Reproduce

Start the stack first:

```powershell
docker compose -f dev\compose\docker-compose.yml up --build -d
```

Run evaluation:

```powershell
python dev\eval\eval_pipeline.py `
  --sarif dev\dataset\final_eval\final_eval_200.sarif.json `
  --server http://127.0.0.1:9000 `
  --out dev\dataset\final_eval\pipeline_run_metrics.json
```

Generated `pipeline_run*.json` files are ignored by Git.
