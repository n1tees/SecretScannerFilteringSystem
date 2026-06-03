# ML Service

The ML module is a FastAPI service that classifies normalized secret scanner findings after the heuristic stage.

At runtime the service:

1. loads a CatBoost model from `models/*.cbm`;
2. loads feature metadata from the corresponding `.meta.json`;
3. receives findings and heuristic results through `POST /predict`;
4. returns `TP`, `FP` or `UNKNOWN`.

`UNKNOWN` findings are passed to the LLM stage by the main server.

## Runtime API

- `GET /health` - service status and model status;
- `POST /predict` - batch prediction.

Swagger UI is available at `http://localhost:5000/docs` after Compose startup.

## Data

`data/` contains training and evaluation CSV files.

Important files:

- `dataset_v1_*.csv` - dataset built from annotated SARIF examples;
- `legacy_dataset_v1_*.csv` - converted legacy dataset;
- `synthetic_dataset_v1_*.csv` - synthetic examples used to expand training coverage.

One CSV row represents one finding. The target field is `label_tp`:

- `1` - real secret (`TP`);
- `0` - false positive (`FP`).

## Model Artifacts

`models/` contains CatBoost artifacts:

- `catboost_v1.cbm`;
- `catboost_v1.meta.json`;
- `catboost_v1_mix.cbm`;
- `catboost_v1_mix.meta.json`.

The metadata file stores feature order and categorical feature names. The service uses it to build the inference vector exactly as it was used during training.

## Dataset Build

```powershell
python dev\ml\build_dataset.py
```

## Training

```powershell
python dev\ml\train_catboost.py `
  --train dev\ml\data\legacy_dataset_v1_train_5000.csv `
  --test dev\ml\data\legacy_dataset_v1_test_5000.csv
```

Training on mixed data:

```powershell
python dev\ml\train_catboost.py `
  --train dev\ml\data\legacy_dataset_v1_train_5000.csv,dev\ml\data\synthetic_dataset_v1_train.csv `
  --test dev\ml\data\synthetic_dataset_v1_test.csv `
  --out dev\ml\models\catboost_v1_mix.cbm
```

## Thresholds

Runtime thresholds are configured through environment variables:

- `ML_FP_STOP_THRESHOLD` - if `P(TP)` is less than or equal to this value, the service returns `FP` and `next_stage="stop"`;
- `ML_TP_STOP_THRESHOLD` - if `P(TP)` is greater than or equal to this value, the service returns `TP` and `next_stage="stop"`;
- values between the thresholds produce `UNKNOWN` and `next_stage="llm"`.

Default security-first values:

- `ML_FP_STOP_THRESHOLD=0.20`;
- `ML_TP_STOP_THRESHOLD=0.80`.

Threshold evaluation:

```powershell
python dev\ml\eval_thresholds.py --test dev\ml\data\legacy_dataset_v1_test_5000.csv
```
