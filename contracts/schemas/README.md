## `schemas/` (contract schemas)

Здесь лежат **JSON Schema** для DTO и HTTP payload’ов каскада.

### Структура
- `common/`: общие DTO (`Finding`, `CodeContext`, общие enum’ы)
- `heuristic/`: запрос/ответ эвристики + сигналы
- `ml/`: запрос/ответ ML
- `llm/`: запрос/ответ LLM
- `decision/`: финальное решение (агрегация в server)

### Правило
- **Request/Response схемы** описывают HTTP payload’ы эндпоинтов.
- “Result” схемы описывают **элемент массива результатов** по одному finding.

