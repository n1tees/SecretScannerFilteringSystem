# server/

Оркестратор каскада.

Функции:
- принимает SARIF (результаты gitleaks/secret scanning)
- запускает каскад `heuristic -> ml -> llm`
- сохраняет/возвращает итоговый вердикт по каждой находке

HTTP (см. `/docs`, `openapi.json`):
- `POST /api/analyze?mode=test|prod` — запуск пайплайна
- `GET /api/scan-runs/{id}` — сводка прогона + все findings
- `GET /api/findings/{id}` — одна находка со `stage_results`
- `GET /api/health` — без аутентификации

Если задан `SERVER_API_KEY`, остальные `/api/*` требуют заголовок `X-API-Key`.

Секреты/ключи НЕ хранятся в коде — только env.

