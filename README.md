# Secret Finding Verification Pipeline

Прототип системы для интеллектуальной фильтрации результатов поиска секретов в исходном коде. Система принимает SARIF-отчет от secret scanner, нормализует найденные срабатывания и последовательно пропускает их через каскад:

1. эвристическая фильтрация;
2. ML-классификация;
3. LLM-контекстная верификация для неоднозначных случаев.

Цель пайплайна - снизить количество ложноположительных срабатываний, сохранив security-first поведение: реальные секреты не должны отбрасываться автоматически.

## Архитектура

Проект запускается через Docker Compose и состоит из следующих сервисов:

- `server` - основной Go/Fiber-сервер, принимает SARIF, управляет каскадом, сохраняет результаты и предоставляет API;
- `heuristic` - FastAPI-сервис с правилами первичной фильтрации;
- `ml` - FastAPI-сервис с CatBoost-моделью для классификации срабатываний;
- `llm` - FastAPI-сервис для контекстной проверки через OpenAI-совместимый LLM-провайдер;
- `postgres` - база данных для хранения прогонов, findings, результатов этапов и итоговых решений.

## Структура

- `compose/` - Docker Compose, пример переменных окружения и единая точка запуска;
- `server/` - основной сервер-оркестратор на Go;
- `heuristic/` - сервис эвристической фильтрации;
- `ml/` - сервис ML-инференса, обучающие скрипты, датасеты и артефакты модели;
- `llm/` - сервис LLM-классификации;
- `db/` - SQL-схема PostgreSQL;
- `contracts/` - JSON Schema и описание контрактов между компонентами;
- `dataset/` - SARIF-наборы, разметка и данные для тестового режима;
- `eval/` - скрипты и материалы для оценки полного пайплайна;
- `llm_test/` - отдельный контур проверки LLM-провайдеров;
- `TESTING.md` - заметки по проверке и экспериментальным прогонам.

## Требования

- Docker Desktop;
- Docker Compose;
- Git;
- доступ к интернету при первой сборке образов;
- ключ LLM-провайдера, если требуется проверять LLM-этап.

## Настройка окружения

Скопируйте пример переменных окружения:

```powershell
Copy-Item dev\compose\.env.example dev\compose\.env
```

Заполните `dev\compose\.env` локальными значениями. Минимально важные параметры:

- `SERVER_API_KEY` - API-ключ основного сервера; если пустой, запросы не требуют авторизации;
- `AITUNNEL_API_KEY` - ключ LLM-провайдера;
- `AITUNNEL_MODEL` - модель для LLM-этапа;
- `ML_FP_STOP_THRESHOLD` и `ML_TP_STOP_THRESHOLD` - пороги остановки ML-этапа;
- `HOST_DB_PORT`, `SERVER_PORT` - внешние порты PostgreSQL и основного сервера.

Файл `.env` не должен попадать в Git. В репозитории хранится только `.env.example`.

## Запуск

Из корня проекта:

```powershell
docker compose -f dev\compose\docker-compose.yml up --build -d
```

Альтернативно из папки `dev\compose`:

```powershell
docker compose up --build -d
```

Проверить состояние контейнеров:

```powershell
docker compose -f dev\compose\docker-compose.yml ps
```

Остановить сервисы:

```powershell
docker compose -f dev\compose\docker-compose.yml down
```

Полностью сбросить контейнеры и данные PostgreSQL:

```powershell
docker compose -f dev\compose\docker-compose.yml down -v
```

## Swagger и health check

После запуска доступны следующие адреса:

- основной сервер: `http://localhost:9000/docs`;
- эвристический модуль: `http://localhost:8080/docs`;
- ML-модуль: `http://localhost:5000/docs`;
- LLM-модуль: `http://localhost:8000/docs`.

Health endpoints:

- `GET http://localhost:9000/api/health`;
- `GET http://localhost:8080/health`;
- `GET http://localhost:5000/health`;
- `GET http://localhost:8000/health`.

## Основное API

Основной сервер предоставляет:

- `POST /api/analyze?mode=test` - прием SARIF-отчета и запуск каскада;
- `POST /api/analyze?mode=prod` - запуск с чтением контекста из файловой системы;
- `GET /api/scan-runs/{id}` - получение результата полного прогона;
- `GET /api/findings/{id}` - получение результата по конкретному срабатыванию;
- `POST /api/findings/{id}/manual-decision` - фиксация экспертного решения.

Если в `.env` задан `SERVER_API_KEY`, для защищенных запросов нужно передавать заголовок:

```http
X-API-Key: <value>
```

## Подключение к PostgreSQL через DBeaver

Параметры подключения при настройках по умолчанию:

- Host: `localhost`;
- Port: `5433`;
- Database: `mws_ai`;
- User: `mws`;
- Password: `mws`.

Если значения в `.env` изменены, используйте соответствующие `HOST_DB_PORT`, `DB_NAME`, `DB_USER` и `DB_PASSWORD`.

## Данные и модели

ML-сервис загружает модель CatBoost из `ml/models/`. Метаданные признакового пространства хранятся рядом с моделью в `.meta.json`.

Тестовый режим основного сервера использует данные из `dataset/`, включая SARIF-файлы и эмуляцию контекста исходного кода. Это позволяет проверять каскад без подключения реального репозитория.

## Проверка

Быстрая проверка конфигурации Compose:

```powershell
docker compose -f dev\compose\docker-compose.yml config --quiet
```

Проверка Go-сервера:

```powershell
cd dev\server
go test ./...
```

Для полноценной проверки пайплайна отправьте SARIF-файл на `POST /api/analyze?mode=test`, затем откройте результат через `GET /api/scan-runs/{id}`.

## Безопасность перед публикацией

Перед коммитом проверьте:

- в Git не попадает `dev/compose/.env`;
- в Git не попадают ключи LLM-провайдеров;
- временные файлы, архивы, результаты прогонов и офисные документы исключены через `.gitignore`;
- в репозитории остается только код, контракты, примеры окружения, датасеты, модели и документация по запуску.
