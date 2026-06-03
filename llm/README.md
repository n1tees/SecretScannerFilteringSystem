# llm/

LLM сервис/адаптер.

Требования для публикации:
- токены не хранятся в репозитории
- провайдер LLM выбирается через env
- при отсутствии ключа сервис должен работать в `disabled/mock` режиме (вердикт `unknown/review`)

## AITUNNEL (OpenAI-compatible)

Переменные окружения:
- `AITUNNEL_API_KEY`: ключ
- `AITUNNEL_BASE_URL`: по умолчанию `https://api.aitunnel.ru/v1`
- `AITUNNEL_MODEL`: по умолчанию `gpt-4.1`
- `AITUNNEL_TIMEOUT_S`: таймаут запроса (по умолчанию 30)
- `AITUNNEL_RETRIES`: количество повторов при ошибках/невалидном ответе (по умолчанию 2)
- `AITUNNEL_MIN_DELAY_S`: пауза между кейсами (по умолчанию 0)

Поведение при сбоях:
- при ошибке API / невалидном JSON / отсутствии `TP|FP` сервис возвращает `UNKNOWN` и `next_stage="review"` (безопасный fallback).

