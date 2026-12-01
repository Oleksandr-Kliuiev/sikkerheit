# Локальная сверка парка и план действий — 2026-10-25

## Результат

По запросу продолжить план улучшения при недоступной Windows-лаборатории реализован следующий независимый этап: минимизированная Atera-выгрузка + страницы устройств Sikkerheit + явные reviewed ID → сверка парка и приоритетные предложения для техника. [Инструкция](../dev/atera-inventory-planning.md), [общий план](../dev/customer-value-roadmap.md).

Техник видит пробелы сопоставления и регистрации, старый контакт, identity conflict, отзыв и агент ниже явно заданной минимальной версии. Неполные/старые источники и пустой Atera-парк не получают ложный положительный процент. Предложения зависят от обновления источников и проверки identity, где это необходимо. Реальные Atera IDs/клиенты не сопоставлялись, внешние API и credentials не использовались.

## Изменённые файлы

| Исходник | Назначение |
| --- | --- |
| `tools/atera/inventory_bridge.py` | Allowlist adapter для отдельных exports; UUID/внешние ID, однозначность bindings, границы клиентов/организаций, проверка страниц существующим snapshot reader |
| `tools/atera/inventory_actions.py` | Процент сопоставления, наблюдаемые регистрации/контакт, stable task IDs, operational priorities, причины и `blockedBy`; owner/due не выдумываются |
| `tools/atera/plan_inventory.py` | CLI с demo/тремя приватными входами, fingerprint/review metadata, предварительное резервирование нового bundle, bounded JSON и статические ошибки; shared descriptor/ACL I/O |
| `tools/atera/reconciliation.py` | Индекс имён и максимум 20 candidate ID с total/truncated; совпадение имени по-прежнему не подтверждает identity |
| `tools/atera/tests/test_inventory_planning.py` |21 новая проверка bridge/plan/CLI, synthetic inputs, отсутствие сетевых обращений, обработка частично записанного bundle |
| Документация | Новый runbook, этот протокол; обновлены Atera-инструкция, roadmap, dev README и карта контекста |

Существующий CI `atera-offline` уже использует discovery этого каталога и включает новые tests; workflow дополнительно не изменялся. Shared password audit I/O переиспользован без изменений в его source files. Web UI, серверные контракты/БД/отчёты, агенты/MSI, frozen Package0.3.2, VPS и реальные mappings остались за пределами изменения. Предыдущие изменения рабочего дерева сохранены; commit/push/deploy не выполнялись.

## Проверки и доказательства

| Проверка | Результат |
| --- | --- |
| Atera unit/CLI `unittest discover -s tools/atera/tests -q` |55/55, включая 21 новую проверку |
| Shared file/session regression `unittest discover -s tools/password_audit/tests -q` |103 ran: 83 pass, 20 explicit skips —10Linux native и10Windows native |
| Настоящий запуск CLI с `-I`, искусственный demo |exit0; три файла 0600 в новом каталоге 0700;2 клиента/3 агента, проценты 50/100, 4 предложения |
| Отдельный прежний `check_inventory.py` на новом `normalized.json` |Точный JSON-match всех полей сверки, кроме дополнительной review metadata нового bundle |
| Настоящий CLI на искусственно старых источниках |exit2; comparisonComplete=false, процентыnull, зависимые предложения блокируются refresh task |
| Source text / whitespace |exit0 |
| Hosted CI / Windows / реальные клиентские snapshots |Не запускались этим этапом |

Покрыты: чужой customer ID и device ID другой организации, отсутствующий прежний agent ID, duplicate/aliased/boolean IDs, неизвестный клиент, future review, неизвестные поля bindings, незавершённые и повторные cursors, stale/partial/future snapshots, пустой парк, identity conflict, стабильность task IDs, bounded candidates, duplicate JSON keys/NaN, закрытые ошибки без canary/path, приватные файлы и запрет повторной записи bundle. При ошибке после записи `normalized.json` новые файлы и собственный пустой каталог удаляются, входы сохраняются.

Локальные synthetic артефакты: `.dev/inventory-planning-20261025/verification.json`, `demo/{normalized,reconciliation,actions}.json`, `legacy-roundtrip.json`, `stale/`, stdout/stderr CLI и тестов. В verification сохранены SHA исходников и точный статус проверок. Это локальный QA proof, не подтверждение реальных customer bindings и не authenticated findings.

## Что остаётся

Нужны согласованные ID и полные свежие snapshots одного выбранного клиента для практической сверки. Имена сами identity не устанавливают, operator review не является криптографической аттестацией. Следующие самостоятельные шаги плана — точные mappings стороннего ПО/свежие vendor feeds и полезная диагностика Windows updates; они не выдаются за реализованные этим increment. Серверная history, назначение/PSA и включение результатов в клиентский отчёт требуют отдельной реализации и проверок.

Windows-лаборатория по-прежнему недоступна; нативные ACL/console gates password audit не закрыты. Crash recovery/защита от администратора хоста и другого процесса того же пользователя остаются вне подтверждённой модели приватности локального bundle.
