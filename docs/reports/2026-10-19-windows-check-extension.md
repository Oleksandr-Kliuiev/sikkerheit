# Первый блок расширения Windows-проверок — 2026-10-19

По запросу владельца начато расширение проверок. Реализованы WIN-012 (TPM 2.0), WIN-013 (RDP/NLA стандартного RDP-Tcp) и WIN-014 (SMBv1 server). Это первый локальный блок; полный предложенный список расширений не реализован. Следующие блоки и нативная приёмка — [инструкция](../dev/windows-check-extension.md).

## Изменения

- Контракт: `contract_catalog.py`, `contract_schemas.py`, новый `contract_windows_extension.py`, `contract_policy_templates.py`, `generate_contracts.py`, `invariants_data.py`, `validate_contracts.py`. Закрытые evidence и синтетические примеры, необязательные конфигурации новых проверок, INV-211…213; количества вычисляются валидатором.
- Агент: новые `ExtendedWindowsCollectors.cs` и `Windows/ExtendedWindowsReaders.cs`; фиксированный набор и `WindowsReaders` расширены до 14 Windows-проверок. `Wmi.Select` поддерживает обязательный провайдер и PacketPrivacy. Все запросы только на чтение, без запуска PowerShell и изменения настроек ОС.
- Сервер: новые `Assessment/ExtendedWindowsRules.cs` и `ExtendedWindowsTexts.cs`, маршрутизация в `WindowsRules.cs` и `Texts.cs`. Общий порядок clock/applicability/unavailable сохранён. `PolicyTemplateContent.cs` добавляет отсутствующую конфигурацию расширения при применении нового шаблона к старой политике.
- Портал: сгенерированные типы, defaults и метаданные шаблонов; названия и описание Windows baseline на nb/nn/en. Существующая таблица автоматически показывает новые проверки, встроенный шаблон добавляет их в старый черновик. Новые поля в старых политиках не обязательны.
- Тесты: новые `ExtendedWindowsCollectorsTests.cs` и `ExtendedWindowsRuleTests.cs`; фикстуры полного пакета/читателей и проверки количества обновлены по каталогу вместо литералов. Дополнены тесты текстов и добавления новых конфигураций встроенным шаблоном.
- Документы: каталог `03`, политика/шаблоны `05`, приёмка `07`, источники `10`, карта контекста, workflow, dev README и Windows-runbook.

Существовавшие изменения рабочей копии, включая macOS/VPS, сохранены. Новые production dependencies не добавлялись. Публикация, развёртывание, сборка MSI/Development Package и создание тега не выполнялись. Frozen manifest/VALIDATION/REVIEW-BUNDLE/source 0.3.2 не изменялись; stale manifest ожидается для рабочих исходников 0.3.3.

## Проверки

| Проверка | Результат |
| --- | --- |
| `dotnet build Sikkerheit.slnx --no-restore -c Release --disable-build-servers -m:1` | 0 ошибок, 0 предупреждений |
| `Sikkerheit.Agent.Tests` | 192 всего: 187 успешных, 5 Windows-only пропусков, 0 ошибок |
| Контрактные ExtendedWindowsRuleTests, WindowsRuleInvariantTests, RegistryCoverageTests, AgentApiInvariantTests, WindowsPipelineInvariantTests | 112/112 |
| Контрактные PolicyTemplateTests | 15/15 |
| Интеграционные AgentApiTests | 8/8 |
| Unit WindowsTextsTests, CoverageTests и классы с Contract в имени | 18/18 |
| Портал: policy-templates, shared-policy-templates, policy-changes | 10/10 |
| Портал: PolicyTab | 6/6 |
| Портал typecheck и ESLint | Успешно |
| Стандартная проверка контрактов/документов | 0 ошибок; jsonschema 4.26.0, openapi-spec-validator 0.9.0 из существующего `.dev/vps-validator` |
| Сгенерированный C# каталог и policy defaults/metadata | Актуальны, `--check` проходит |
| source-text и `git diff --check` | Успешно |

Итого выбранные .NET-проверки: 340 успешных, 5 ожидаемых пропусков. Это не полный регресс всех тестов решения. Контракты содержат 32 проверки: 22 агентских (14 WIN и 8 MAC), 7 Graph и 3 SYS; 213 инвариантов; 59 отрицательных вариантов схем. Graph permissions остались прежними.

Тесты запускались непосредственно собранными xUnit DLL: `dotnet <путь/bin/Release/net10.0/сборка.dll> -class '*ИмяКласса' -noColor` (агент — весь набор). Общая фикстура ContractTests требует локальный PostgreSQL даже для выбранных чистых правил, поэтому серверные проверки выполнялись с доступом к Docker/Testcontainers. Контейнеры PostgreSQL удалены фикстурой. Первоначальные ошибки включали недоступный Docker из sandbox, устаревшие литералы количества и неверный activeCheckIds в новом тестовом шаблоне; финальные результаты выше получены после исправлений.

## Визуальная проверка

Навык `ui-layout-audit` использован для проверки существующей таблицы после добавления строк. `tools/portal/audit_workflows.mjs` выполнен на локальном Vite с синтетическими API; внешние HTTP-запросы блокировались. Ширины 1440/768/390/320, light/dark: 144 captures, 0 ошибок/предупреждений, 0 runtime errors, 0 title findings. Информационные off-scale-spacing просмотрены как сведения об общем масштабе; CSS этим блоком не менялся.

Вручную просмотрены viewport-снимки новых строк policy-checks на всех восьми сочетаниях ширины и темы. На малых ширинах таблица прокручивается внутри обёртки с подсказкой края; переполнения страницы нет. Сырые снимки и измерения: `.dev/windows-check-extension/ui/audit.json` и соседние PNG (вне git). Временный Vite остановлен. Браузер использован из уже установленного Chromium, зависимости не загружались.

## Открытые проверки и границы

Новые WMI-провайдеры на Windows в этой сессии не запускались. Прежние ARM64-протоколы относятся к набору до расширения; требуется SP-04/AT-14 под LocalSystem на x64/ARM64 с исходными фактами. Информационный режим по умолчанию предотвращает автоматическое создание новых отклонений до решения Admin.

TPM-факт не доказывает attestation и использование TPM BitLocker/ключом агента. RDP-проверка не подтверждает сетевую экспозицию, TLS/MFA или нестандартные слушатели. SMBv1 проверяется только в серверной конфигурации, клиентская часть остаётся открытой. Старые агенты не принимают новые ID закрытого каталога: нужен согласованный выпуск сервиса и агента до включения новых проверок в существующем парке.
