from __future__ import annotations

from fastapi import FastAPI

from .logic import analyze_one, load_thresholds
from .models import AnalyzeResponseDTO, FindingDTO

_TAGS = [
    {
        "name": "Служебное",
        "description": "Проверка доступности сервиса.",
    },
    {
        "name": "Эвристика",
        "description": "Первый этап каскада: правила и признаки, скалярная оценка и вердикт FP/TP/UNKNOWN.",
    },
]

app = FastAPI(
    title="Модуль эвристической фильтрации",
    version="1.0.0",
    description=(
        "Сервис первой стадии каскада: по списку нормализованных находок считает сигналы, "
        "**heuristic_score** и вердикт. Интерактивная документация OpenAPI: **`/docs`** (Swagger UI), "
        "альтернатива: **`/redoc`**."
    ),
    openapi_tags=_TAGS,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)


@app.get("/health", tags=["Служебное"], summary="Health check")
def health():
    return {"status": "ok"}


@app.post(
    "/analyze",
    response_model=AnalyzeResponseDTO,
    tags=["Эвристика"],
    summary="Анализ списка находок",
    response_description="По каждому элементу — сигналы, оценка, уровень уверенности и вердикт.",
)
def analyze(findings: list[FindingDTO]):
    t = load_thresholds()
    results = [analyze_one(f, t) for f in findings]
    return AnalyzeResponseDTO(results=results)

