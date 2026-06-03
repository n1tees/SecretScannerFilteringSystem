# Testing And Evaluation

This file describes the basic checks for the secret finding verification pipeline.

## 1. Compose Configuration

From the repository root:

```powershell
docker compose -f dev\compose\docker-compose.yml config --quiet
```

Expected result: the command exits without output.

## 2. Build Containers

```powershell
docker compose -f dev\compose\docker-compose.yml build
```

This builds:

- `server`;
- `heuristic`;
- `ml`;
- `llm`.

## 3. Run The Stack

Create local environment file if it does not exist:

```powershell
Copy-Item dev\compose\.env.example dev\compose\.env
```

Start services:

```powershell
docker compose -f dev\compose\docker-compose.yml up --build -d
```

Check containers:

```powershell
docker compose -f dev\compose\docker-compose.yml ps
```

## 4. Health Checks

```powershell
Invoke-RestMethod http://localhost:9000/api/health
Invoke-RestMethod http://localhost:8080/health
Invoke-RestMethod http://localhost:5000/health
Invoke-RestMethod http://localhost:8000/health
```

Swagger UI:

- `http://localhost:9000/docs`;
- `http://localhost:8080/docs`;
- `http://localhost:5000/docs`;
- `http://localhost:8000/docs`.

## 5. Go Server Check

```powershell
cd dev\server
go test ./...
```

There are no dedicated unit test files yet, so this command is used as a fast compile and package check.

## 6. End-To-End Evaluation

The E2E script sends a SARIF report to the main server and compares final decisions with `properties.groundTruth`.

```powershell
python dev\eval\eval_pipeline.py `
  --sarif dev\dataset\final_eval\final_eval_200.sarif.json `
  --server http://127.0.0.1:9000 `
  --out dev\dataset\final_eval\pipeline_run_metrics.json
```

The `--out` file is generated output and is ignored by Git. Keep the input SARIF files and emulation data in the repository; do not commit generated `pipeline_run*.json` files.

## 7. ML Scripts

Dataset build:

```powershell
python dev\ml\build_dataset.py
```

Training:

```powershell
python dev\ml\train_catboost.py `
  --train dev\ml\data\legacy_dataset_v1_train_5000.csv `
  --test dev\ml\data\legacy_dataset_v1_test_5000.csv
```

Threshold evaluation:

```powershell
python dev\ml\eval_thresholds.py --test dev\ml\data\legacy_dataset_v1_test_5000.csv
```

## 8. LLM Provider Tests

Local LLM test configuration is stored in `dev/llm_test/.env` and must not be committed.

Example:

```powershell
cd dev\llm_test
python eval_llm.py `
  --mode interactive `
  --sarif sample_annotated.sarif.json `
  --providers providers.json `
  --out results `
  --env-file .env
```

The `results*` folders are generated output and are ignored by Git.
