# llm_test

Папка для быстрого сравнения LLM-провайдеров на одном размеченном SARIF.

## Что внутри
- `sample_annotated.sarif.json` — небольшой корректный размеченный SARIF (groundTruth: `TP/FP`).
- `providers.example.json` — пример списка провайдеров.
- `eval_llm.py` — скрипт прогона и расчета метрик.

## Быстрый запуск
1. Настроить `providers.json` (имена env-переменных уже проставлены).
2. Заполнить `./.env` ключами:
   - `GEMINI_API_KEY=...`
   - `GIGACHAT_CREDENTIALS=...`
   - `LLM_API_KEY_GROQ=...`
3. Запустить:

```bash
python eval_llm.py --mode interactive --sarif sample_annotated.sarif.json --providers providers.json --out results --env-file .env
```

В интерактивном меню доступны:
- проверка связи;
- тест модели;
- сравнение результатов.
- диагностика API (по слоям: credentials/network/models/chat).

В режиме "тест модели" есть выбор набора:
- `pack_1.sarif` (1 кейс)
- `pack_5.sarif` (5 кейсов)
- `pack_10.sarif` (10 кейсов)
- `pack_25.sarif` (25 кейсов)

Во время теста выводится прогресс в консоль:
- `[provider] [i/N] case=<id> ok|err <latency>ms`

## Что сохраняется
- `results/<provider>_raw.jsonl` — сырые ответы по кейсам.
- `results/<provider>_summary.json` — метрики провайдера.
- `results/all_summaries.json` — сводка по всем провайдерам.
- `results/history.jsonl` — единая история проверок связи и тестов (используется для пункта "сравнение").

## Метрики
- `precision`, `recall`, `f1`, `accuracy`
- `valid_json_rate`
- `avg_latency_ms`, `p95_latency_ms`

## Формат ожидаемого ответа модели
Скрипт ожидает строгий JSON вида:

```json
{"verdict":"TP","confidence":0.87,"explanation":"Looks like a real AWS key in production config"}
```

или

```json
{"verdict":"FP","confidence":0.92,"explanation":"Fake key in tests/fixtures"}
```

В prompt также передаются 5 строк контекста (`context_5_lines`) из `properties.code_context.lines`.

