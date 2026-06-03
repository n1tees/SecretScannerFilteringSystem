# Dataset v1

Структура:
- `../input_data/` — исходные файлы как есть (без нормализации).
- `unannotated/` — SARIF отчёты, нарезанные пачками по 10 findings (имена `uNNN.sarif.json`).
- `annotated/` — SARIF отчёты, нарезанные пачками по 10 findings (имена `aNNN.sarif.json`).
- `source_code_emulation.json` — эмуляция исходного кода: для каждого finding 20 строк контекста.

---

## Кратко по полям SARIF

Базовые SARIF-поля (официальные):
- `version` — версия SARIF, используется `2.1.0`.
- `runs` — список запусков сканера.
- `tool.driver.name` — имя инструмента (например, `gitleaks`).
- `results` — список найденных срабатываний.
- `ruleId` — правило, по которому найдено срабатывание.
- `message.text` — описание находки.
- `locations[].physicalLocation.artifactLocation.uri` — путь к файлу.
- `locations[].physicalLocation.region.startLine` — строка начала.
- `locations[].physicalLocation.region.endLine` — строка конца (опционально).
- `locations[].physicalLocation.region.startColumn` — колонка начала (опционально).
- `locations[].physicalLocation.region.endColumn` — колонка конца (опционально).

Расширения в `results[].properties` (для проекта, единый контракт):
- `id` — короткий стабильный ID finding (ключ для связи с `source_code_emulation.json`).
- `Fingerprint` — стабильный идентификатор находки (для дедупликации/трекинга).
- `Secret` — извлеченное значение секрета (то, что считается потенциальной утечкой).
- `Match` — строка/фрагмент кода/конфига, который вызвал срабатывание.
- `groundTruth` — истинная разметка (`TP`/`FP`) для сравнения с результатами системы.
- `isRealLeak` — булевый эквивалент `groundTruth`.
- `Entropy` — энтропия (если известна; иначе `null`).
- `Tags` — метки/категории (если есть; иначе `[]`).
- `SymlinkFile` — путь симлинка (если применимо; иначе пустая строка).
- `Commit`, `Author`, `Email`, `Date`, `Message` — git-метаданные (если есть; иначе `null`).

---

## Как использовать в проекте

- Тестовый режим:
  - берем данные из `unannotated/` и `annotated/`;
  - контекст кода подставляем из `source_code_emulation.json` (ровно 20 строк на finding).
- Боевой режим:
  - сохраняем тот же контракт SARIF;
  - контекст кода получаем из git/blob по `Fingerprint + uri + line`.
