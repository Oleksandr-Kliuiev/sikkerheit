# Расширение 12 направлений проверки — 2026-10-20

## Область работы

Пользователь согласовал все 12 направлений, выбрал Atera для PSA и поручил предложить источники версий/уязвимостей с подготовкой интеграции. Рабочие исходники — 0.3.3. Соответствие направлений и измеряемых границ: [инструкция](../dev/security-expansion.md).

Добавлены WIN-015…023 и M365-008…010; ранее реализованные WIN-009/012…014 используются для Secure Boot/TPM/RDP/SMB. Каталог содержит 44 проверки: 31 agent (23 Windows, 8 macOS), 10 graph/cloud, 3 server; 227 инвариантов и прежние 52 операции OpenAPI. Новые свойства опциональны для старых политик/шаблонов. Новые Windows defaults informational, cloud расширения неактивны; WIN-015 всегда informational.

## Изменённые области

| Область | Основные файлы и поведение |
| --- | --- |
| Контракты | `contract_security_expansion.py`, `contract_windows_extension.py`, `contract_schemas.py`, `contract_policy_templates.py`, генераторы, examples/specs; `invariants_security_expansion.py`, INV-214…227 |
| Windows | `SecurityFactsCollectors.cs`, `WindowsSecurityFactsReader.cs`, `SoftwareInventory.cs`, `LocalPolicyFacts.cs`, `LapsFacts.cs`; registry/WMI/NetAPI/Audit API/event System metadata без изменения ОС |
| Оценка | `SecurityExpansionRules.cs`, `SoftwareVersionRules.cs`, `CloudExtensionRules.cs`; null/неполнота/давность не становятся pass; противоречивые CVE bounds отклоняются при сохранении политики |
| Cloud | `CloudExtensionCollector.cs`, `DefenderEndpointClient.cs`, раздельные audience, flags и квота MDE; allowlist полей/host/path, ограничения страниц и размера |
| Источники ПО | `tools/atera/software_catalog.py`, mappings и Python tests; NVD + официальные Chrome/Edge/Firefox; default offline plan, явный fetch создаёт только новый draft |
| PSA | `AteraTicketClient.cs`, `AteraDeliveryStore.cs`, `AteraTicketWorker.cs`, миграция 0006; RLS outbox, customer/check/technician mapping, sending до POST, uncertain без повторной отправки |
| Портал | `SecurityExpansionFields.tsx`, `StringListInput.tsx`, `TemplateFields.tsx`, presets v2, PolicyReview; импорт каталога, expected Entra IDs, переводы nb/nn/en, подтверждение snapshot |
| Отчёты | Названия/рекомендации/explanation keys на трёх языках и подписи новых модулей в ReportTexts |
| Документация | Пакет 01–05, 07, 10; карта контекста, workflow, dev guide и этот протокол |

Инвентарь ограничен 500 продуктами и 64 KiB сериализованных строк, включая Unicode escapes; обрезание явно complete=false. Это оставляет место другим проверкам в scan envelope 256 KiB. Defender передаёт только число исключений; null/hidden lists не считаются нулём. LAPS password, содержимое событий, пути программ/исключений, имена пользователей и UPN новые сборщики не передают.

## Проверки

Локальные логи находятся в `.dev/` и не входят в пакет.

| Проверка | Результат |
| --- | --- |
| .NET Release build, --no-restore --disable-build-servers -m:1 | Успешно, 0 warnings/errors |
| UnitTests | 197/197; optional flags/audience, 403/404, hostile nextLink и некорректные даты |
| Полный ContractTests | 287/287; `.dev/security-expansion-contract-full.log` |
| IntegrationTests: MigrationUpgradeTests + AgentApiTests | 11/11; новая миграция, payload и совместимость |
| AgentTests на Mac | 194 всего: 189 passed, 5 Windows-only skipped, 0 failed; Unicode inventory budget включён |
| Portal Vitest | 61/61; import/ошибка импорта, Reader, list editing, presets, protected customer inputs |
| Portal build/typecheck/lint | Успешно; предупреждение Vite о JS chunk >500 kB (около 524 kB, gzip 153 kB) остаётся |
| Software catalog Python | 9/9; exact mapping, OR ranges, AND/negation/qualifiers, malformed/partial pages, contradictory bounds, vendor parsers |
| C# catalog / policy defaults --check | Актуальны |
| Стандартная валидация пакета | 0 contract/docs errors, standardValidation=true; manifest=stale ожидаемо до отдельно разрешённой сборки |
| Source text / git diff --check | Успешно; Vite charset=ascii сохраняет escapes в generated JS |
| Визуальная проверка | 176 состояний на 1440/768/390/320 px, light/dark; 0 errors/warnings, 0 runtime/title defects; `.dev/security-expansion/ui/audit.json` |

Unit/Contract/Integration fixtures используют временный PostgreSQL Docker либо временный macOS Keychain. Первые sandbox-запуски получили запрет Docker/Keychain; повтор с разрешением локальных тестов прошёл. HTTP Atera/Graph/MDE подменён тестовыми handlers. Новые production dependencies не добавлены.

Визуальный прогон включает раскрытые новые настройки, импорт synthetic каталога, expected IDs и окно подтверждения без сохранения политики, а также прежние страницы/шаблоны. Скриншоты проверены вручную: устранены раскладка импорта в соседнюю колонку длинного списка, min-width значений в мобильном подтверждении и мелкий шрифт технических ID. Entra IDs показаны как code, поскольку это заданные клиентом входы покрытия. Оставшиеся off-scale-spacing — info существующей compact rem-плотности таблиц; ошибок переполнения, контраста, доступности элементов и необработанных translation keys нет.

Негативные сценарии: несопоставленное/неполное ПО, numeric comparison и CVE exclusive bounds; Defender null/audit, LAPS без matching события, отсутствующая audit subcategory, неизвестный SMB1 client/local policy/HVCI, неполные аккаунты; Intune stale, MDE без expected IDs, future/zero Secure Score; Atera lost response без POST replay, receipt другого customer, dry-run/unreviewed API без HTTP, повторное планирование без дубля и чужие строки outbox невидимы/неизменяемы.

## Условия рабочего включения

- Новые native readers не запускались в Windows в этой работе. Нужны x64/ARM64 LocalSystem и независимая сверка фактов/negative cases, особенно LAPS, Defender hidden properties, Audit API и локальная/доменная применимость.
- Intune/MDE/SecureScore требуют лицензий, отдельных application permissions/consent и реального tenant. Базовые шесть Graph grants не менялись; feature flags false.
- NVD/vendor интеграция подготовлена, live fetch не выполнялся. Curated mappings/каналы сверить с inventory; x64 Stable feed не подтверждает иные архитектуры или ESR. Неполнота/задержка NVD даёт unknown.
- Atera API contract требует авторизованной текущей спецификации и test customer. Enabled/LiveWritesApproved/ApiContractApproved по умолчанию false; реальные заявки/назначения не создавались, рабочие credentials не менялись. Нет доказанной server-side idempotency. После PITR live writes выключить до сверки outbox с Atera.
- Подпись/упаковка/распространение, soak, SP-04/SP-05 и пилот этими тестами не закрыты. Azure/VPS не развёртывались.

Manifest, VALIDATION, REVIEW-BUNDLE и ZIP 0.3.2 не пересобирались; frozen artifacts не изменены. Существующие пользовательские изменения сохранены. Результат подтверждает локальную реализацию и подготовленные интеграции в указанной области, не рабочее развёртывание всех расширений.
