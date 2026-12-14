# Разработка Sikkerheit

[Внешние проверки — 29 октября](security-tooling-progress.md): 23 HTTP operations и persistent managed core/lane. [Domain Assessment](domain-assessment.md): DNS-001…005 без M365, policy/finding UI, immutable report snapshot v4. [Management UI](external-management-ui.md): assets/profiles/scopes/runs/schedules, review/retry/raw import, nb/nn/en; 229 Portal tests/128 UI states и 687 responses/40 requests по OpenAPI (30 октября). [Явные расписания](external-schedules.md): Admin intent, UTC daily/weekly, bounded downtime, quotas/RLS/export/restore quarantine; API/БД/scheduler и UI локально проверены. Текущий сервер: 706 unit/157 integration/48 contract, 0 errors/skips; standard validation 72 controls/92 operations/296 invariants. [Native lab](external-native-lab.md): native AMD64 rootless parser 31 cases и managed C# coordinator 3 cases прошли на отдельной VPS identity; production deployment/approvals не менялись. [Native Host](external-native-host.md): UID separation, семь real HTTPS/job/scanner/PG сценариев и Host SIGKILL/restart после реального deadline прошли. [Recovery](external-normalizer-recovery.md): private journal/lock, 5 native parser fault cases, early reclaim с budgets и повторный Host regression прошли. [Активный parser](external-parser-http.md): HTTP cancel/revoke и DB lease loss до первого receipt проверены, поздний output не сохраняется. [Live DNS/HTTPS](external-live-dns.md): две публичные references через настоящий broker и независимые dig/curl совпали по явно перечисленным фактам; отчёты partial. [SSH adapter](external-ssh-adapter.md): pinned 3.9.0, fixed no-rate argv, 11 offline tests и4 native loopback cases (weak/current/refused/read timeout) прошли; [TCP tunnel](external-transport-tunnel.md): 7 native network-none/SSH cases и14 socket tests на Mac/Linux прошли,23 133 IP cases совпали с Host oracle. [TLS adapter](external-tls-adapter.md): 8 native TLS/HTTPS/SMTP/IMAP scenarios, exact expiry, 19 TLS и3 baseline tests на Mac/Linux прошли; GOST engine явно unsupported. [Transport recovery](external-transport-recovery.md): durable ownership, 6 native SIGTERM/SIGKILL/watchdog/restart cases и64 targeted tests на Mac/Linux прошли. Production authority/lease/quotas/handoff, controls/reports и остаток стека ещё нужны. Остальной стек, capacity и deployment остаются открытыми; Entra/Atera/frozen package прежние.

[Месячный отчёт установлен на test VPS](monthly-report-plan.md#локальная-интеграция--27-октября-2026): готовый макет Claude, kind/0011/snapshot v3, ручное создание завершённого месяца, nb/nn/en, HTML/CSV/печать. Результаты проверок и ограничения выпуска — в плане. Установлен c14r1/schema0011, создание и ручные HTML/CSV/PDF проверены через Chrome; M365-003 отложен, Entra/baseline/cutoff не менялись.

[What If и журналы проверены через Chrome](../reports/2026-10-27-m365-whatif-chrome.md):3сценария SharePoint/macOS/Browser дали0applied CA длятройки GA. Два события владельца содержат MFA claim, но MFA CA Not Applied; admin/obelix7дней без interactive событий. Полные границы/ошибка месячной догрузки — в протоколе. Настройки/unknown/baseline/cutoff прежние; следующий поведенческий тест требует отдельного чистого входа владельцем аккаунта.


[M365-003 unknown разобран](../reports/2026-10-27-m365-enforcement-unknown.md):исключена вся роль GA;из5active у2per-user enforced,3без подтверждённого альтернативного требования.17GET/17HTTP200;Entra/baseline не менялись. Следующее доказательство — сценарные What If и sign-in logs;новый app grant для ручной проверки не нужен.


[M365-оценка включена по решению владельца](../reports/2026-10-27-m365-assessed-activation.md): company policyv4/все6assessed,2critical/6warning/1unknown; recalc и свежий Graph сбор проверены,8findings без дублей. Монитор/heartbeat обновлены,19tests проходят, issues=[]. Cutoff5ноября09:30Осло и Entra сохранены. [Исправлены preview и тексты MFA, установлен candidate13](../reports/2026-10-27-m365-preview-and-copy-fix.md): preview69пар/1unknown, HTML/CSV nb/nn/en и Chrome проверены; baselinev4 и пять ready отчётов сохранены. Настоящий W44 ожидается2ноября06:00; черновик не заменяет недельную приёмку.

[Готовность включения M365-оценки](../reports/2026-10-27-m365-assessment-readiness.md): код оценщика и пересчёт готовы, policyv3 пока informational. Предварительно по63последним фактам:1critical/7warning/11pass/1unknown/43NA.31unit+6integration на точных DLL VPS прошли. Остались baseline/выбранные checks, expectation монитора, новая revision с impact/If-Match и реальная приёмка. Два mode-only bodies подготовлены приватно, не применялись; cutoff сохранён. Полная assessed неделя при включении27октября выходит за нынешнее окно пилота.

[Доработки отчёта установлены на test VPS](../reports/2026-10-27-report-delivery-vps.md): candidate12r1 `bb2e4c52…f48b`, backend/portal summary+collection UI+HTML/CSV+legacy print вместе. Ready/главная200,60static files и36таблиц backup/restore проверены,28neighbors/конфигурация/cutoff сохранены. Chrome oldW43 preview11pages, новый контрольный W40ready и скачанный владельцем HTML совпал с VPS. Автоматические downloads заблокированы Chrome «вашей организацией» и остановлены. Новый Chrome PDF W40 сохранён владельцем и проверен:3страницыA4 без дефектов; все4ручных Chrome HTML/CSV старогоW43 и новогоW40 проверены побайтно. Все4старых отчёта неизменны. [Локальные исходники и проверки](../reports/2026-10-27-report-delivery-consolidation.md):67unit/47contract/9integration/173frontend, headless Chromium/WebKit/Firefox.

[Исходный аудит M365](../reports/2026-10-27-m365-and-client-report-status.md): сбор9/9completed,567Graph facts, policyv3 informational/assessed0 — сохранены после установки. Шаг3 остаётся открытым: решение по assessed, месячный отчёт и клиентская приёмка отдельно. Первая полная неделя W44 →2ноября06:00Осло, cutoff5ноября09:30Осло.

Приоритеты 2026-10-27: [разделение функций Sikkerheit и Atera](atera-responsibility-plan.md). Atera — обслуживание и PSA; Sikkerheit — оценка безопасности, история и клиентский отчёт. [Утренний API-этап](../reports/2026-10-27-atera-data-capabilities.md) подтвердил реестр/OS/hardware/контакт и Alerts/Tickets; актуальное состояние UI/exports/schema/token settings — в продолжении ниже.

[Продолжение в Chrome](../reports/2026-10-27-atera-chrome-exports.md): A Dale, оба Excel и OpenAPI/token settings проверены; живые3 GET/3HTTP200 на Windows sample дали16installed/9available с UTC timestamp и совпадением count с Excel. В9available —8drivers/1definition, не9уязвимостей. API inventory6agents против5report devices требует reviewed scope/mappings. Null/empty/errors/другие платформы и timezone экспортов — квалификация будущего connector; ключи/политики не менялись.

[Сверка A Dale](../reports/2026-10-27-adale-device-reconciliation.md): offline-этап завершён для согласованных **трёх лабораторий**, 3/3 точных связей проверены по установочному протоколу/первым scans/текущему API. Reviewed bindings и итоговая таблица — private `pilot-20261027/`; server bindings не применены. Полный реестр6, остальные3вне пилота без установки/удаления. Mapping100% не означает security coverage; следующий этап — M365/отчёт. Tile count0 остаётся отдельным дефектом.

Windows UI: [компактная норвежская карточка и tray](windows-agent-tray.md) — отдельный пользовательский процесс, закрытый health snapshot, опциональный MSI `-IncludeTray`, границы native приёмки.

Недостающие Windows updates: [команда агента и native x64 qualification](windows-update-diagnostics.md), [протокол](../reports/2026-10-26-windows-update-diagnostics.md). `--diagnose-updates` выполняет cached WUA search в ограниченном дочернем процессе до config/enrollment; `--online` только явно.26октября один разрешённый online query нашёл Defender KB2267602, без установки. Штатные collectors/серверные контракты не изменены.

Установленное ПО → версии: [локальный анализатор и форматы](software-version-audit.md), [протокол](../reports/2026-10-25-software-version-audit.md). Exact name/publisher/architecture и numeric version engine общий с WIN-016; private report по каждой программе, unknown для неподтверждённых случаев. Framework-only SoftwareProbe собирается offline; свежие feeds и реальные Windows exports отдельно.

Сверка парка без M365: [локальные выгрузки → reviewed bindings → предложения для техника](atera-inventory-planning.md), [протокол](../reports/2026-10-25-inventory-planning.md). Новые `tools/atera/{plan_inventory,inventory_bridge,inventory_actions}.py`, существующий reconciler; без автосопоставления имён и внешних записей. Реальные связи клиентов и серверная интеграция остаются отдельным допуском.

Password audit Windows: [ACL, приватные файлы и запуск в существующей пользовательской консоли](password-audit-windows.md), [локальный протокол](../reports/2026-10-25-password-audit-windows.md). Win32-слой реализован без новых зависимостей; Windows-лаборатория сейчас недоступна, поэтому нативная квалификация и клиентский допуск остаются открытыми. Подготовлен отдельный набор на искусственных файлах.

Windows 10 x64: [отдельный обычный пользователь — 10/10 checks и 8/8 отказов](../reports/2026-10-24-windows10-standard-user-session.md), [runbook](windows-standard-user-session.md). Настоящий primary user process/Medium без impersonation/restricted token, независимый CIM Batch4/NTLM proof. Удалены temporary accounts/profiles/hives/tasks/keys/MSI, baseline/SSH/boot сохранены; reboot не выполнялся. Это batch logon, GUI/RDP остаются отдельным испытанием.

Windows 10 x64: [17/17 access/log/native recovery checks](../reports/2026-10-24-windows10-security-lab.md), [runbook](windows-security-lab.md) — 8 реальных отказов под ограниченным thread token, три live audit канала без утечек canaries/SID, настоящий COM/WMI timeout → original worker exit1 → SCM61,69s. Без reboot; baseline/SSH/очистка семи staging и Mac ingress подтверждены. Отдельный непривилегированный logon и другие Windows этим результатом не квалифицируются.

Windows x64: [3 сценария/19 checks passed](../reports/2026-10-24-windows-x64-vps-resilience.md), [runbook](windows-vps-resilience-lab.md) — непустая очередь/SCM64,46s, registered MSI upgrade0.3.3→synthetic0.3.4, post-commit потеря receipt/exact duplicate/FIFO retry. Три unique batches/72 observations; network revoke/cleanup без fallback, Windows baseline[], company/27neighbors preserved, own ingress закрыт. PS5.1 lab reader исправлен и проверен native; production code не менялся.

Windows10Pro22H2/19045.6466 x64: [установленный LocalSystem агент → действующий VPS, 13/13](../reports/2026-10-24-windows-v2-vps-backend.md), [runbook](windows-vps-v2-lab.md). SCM сам восстановил службу после kill за64,09s; v2/24 capabilities, два пакета/48 observations, сетевой revoke и очистка подтверждены. Identity/ключи сохранены, Windows baseline совпал, компания/27 соседей VPS сохранены; временные установка и ingress удалены. [Матрица других Windows и границы квалификации](agent-windows-verification.md).

Backend VPS обновлён до candidate05/schema0008; installed macOS v2/MAC-001…010 подтверждены: [протокол 11/11 +20/20 OS comparisons, два пакета/20 observations](../reports/2026-10-24-macos-v2-vps-backend.md), [runbook](macos-vps-v2-lab.md). SIGKILL/recovery, реальные capabilities и сетевой отзыв/очистка прошли; новый backend остаётся, временный ingress/mini установка удалены. Company hashes совпали; parallel neighbor drift описан в протоколе. Итоговый encrypted B2 backup `2e65b28f…` verified после отдельного разрешения владельца, company monitor issues=[]; независимое полное восстановление этой копии не повторялось.

Регистрация и доставка из установленного macOS-агента на действующий VPS подтверждены: [протокол 11/11, 2 пакета/16 observations](../reports/2026-10-24-macos-mini-vps-backend.md), [runbook](macos-vps-backend-lab.md). Tailnet HTTPS, v1/MAC-001…008, SIGKILL/recovery и сетевой отзыв; temporary ingress и mini установка удалены, компания/27 соседей сохранены. VPS v2/MAC-009/010 и public ingress остаются отдельными gates.

Регистрация и доставка из установленного macOS launchd-агента на изолированный HTTPS API/PostgreSQL — [инструкция](macos-installed-backend-lab.md), [протокол 16/16 + backend 1/1](../reports/2026-10-23-macos-mini-backend.md). Потерянный ответ/SIGKILL/retry, два native скана и сетевой отзыв подтверждены; production/MDM/signing/soak остаются отдельными gates.

Предпросмотр влияния политики, качество сбора, capabilities v2/v1 и расширенные короткие тесты — [advanced-expansion.md](advanced-expansion.md), [протокол 2026-10-23](../reports/2026-10-23-advanced-expansion.md). Нативные доказательства привязаны к frozen payload/SHA; installed-service/MDM gates перечислены отдельно.

## Организационный пакет проверок

Охват, резервные копии/restore, приложения и почта — [инструкция](organization-assurance.md), [протокол](../reports/2026-10-20-organization-assurance.md). Source snapshots привязаны к организации и остаются приватными. Выбран Acronis через Atera: [подготовка read-only API](acronis-readonly.md), [статус](../reports/2026-10-20-acronis-readonly.md); подписка и подключение пока не активированы.

## Дополнительные проверки и Atera PSA

[12 направлений, источники, настройки, допуск и откат](security-expansion.md). Рабочие контракты добавляют WIN-015…023/M365-008…010 и организационный PSA outbox. [Локальные результаты](../reports/2026-10-20-security-expansion.md). Нативная Windows/API квалификация остаётся отдельной, новые consent/реальные заявки не выполнялись.

Расширение Windows-проверок в рабочих 0.3.3: WIN-012…014 (TPM 2.0, RDP/NLA, SMBv1 server), [включение, совместимость и нативная приёмка](windows-check-extension.md). Сборщики — `ExtendedWindowsCollectors.cs` / `Windows/ExtendedWindowsReaders.cs`, правила — `ExtendedWindowsRules.cs`; информационный режим по умолчанию.

Выпущенный комплект — 0.3.2; рабочие исходники — 0.3.3 (нативная Windows 11 ARM64). [Лаборатория Fusion и отдельные проверки x64](windows-arm64-lab.md). [Итоговое ревью и проверки](../reports/2026-10-17-release-0.3.2-review.md); [готовность к пилоту](pilot-readiness.md).

Код сервиса — в `src/`, тесты — в `tests/`, портал — в `src/Portal`, инфраструктура — в `infra/`, контракт — в `development-package/specs` (файлы встроены в сборку `Sikkerheit.Contracts`, типы портала генерируются из `openapi.json`).

Для самостоятельного размещения подготовлен отдельный Production-профиль `Vps`: [развёртывание, защита и backup/restore](vps-deployment.md), [локальный протокол](../reports/2026-10-18-vps-preparation.md). Azure-профиль сохранён. Entra/Graph остаются нужны; software keys требуют явного принятия, журнал — независимого S3 Object Lock COMPLIANCE, backup — offsite и реальной проверки восстановления.

## Инструменты

- .NET SDK 10.0.402 (`global.json`); на машине разработки — в `~/.dotnet`.
- Node 24 LTS для портала; на машине разработки — в `~/.local/opt/node24`.
- Docker Desktop: интеграционные и контрактные тесты поднимают точный образ PostgreSQL из `infra/vps/compose.yml`, локальная база — `postgres:17-alpine`.
- Azure CLI с Bicep (`az bicep install`) — для `infra/`.
- Python 3 для валидатора пакета и генератора каталога.

```bash
export PATH="$HOME/.dotnet:$HOME/.local/opt/node24/bin:$PATH" DOTNET_ROOT="$HOME/.dotnet"
```

## Проверки

Подготовка пилота и реальные проверки после предоставления доступов — [pilot-readiness.md](pilot-readiness.md).

Параллельные задания, общий ограничитель Graph, метрики и улучшения портала — [offline-improvements.md](offline-improvements.md). Сверка инвентаря Atera без API — [atera-inventory.md](atera-inventory.md).

```bash
dotnet test --project tests/Sikkerheit.UnitTests
```

```bash
dotnet test --project tests/Sikkerheit.IntegrationTests
```

```bash
dotnet test --project tests/Sikkerheit.ContractTests
```

```bash
dotnet test --project tests/Sikkerheit.Agent.Tests
```

Агент (`src/Agent`) собирается и тестируется на macOS и Linux; тесты Windows-слоя (`WindowsSmokeTests`) там пропускаются и работают в CI на `windows-latest`. Что проверяется только на Windows — [agent-windows-verification.md](agent-windows-verification.md).

```bash
cd src/Portal && npm ci && npm run lint && npm run typecheck && npm test
```

```bash
python3 -I tools/contracts/gen_csharp_catalog.py --check
```

```bash
python3 -I tools/lint/check_source_text.py
```

```bash
python3 -I tools/iac/check_arm.py
```

Production-bootstrap без Azure/БД (после Release-сборки):

```bash
python3 -I tools/iac/check_startup.py --assembly src/Sikkerheit.Host/bin/Release/net10.0/Sikkerheit.Host.dll
```

Сервис также поддерживает `dotnet Sikkerheit.Host.dll check-configuration` с настоящими настройками окружения: проверяет конфигурацию и регистрацию компонентов, не запускает HTTP, задания и миграции. Этот результат не подтверждает доступ к Azure, БД или tenant.

Интеграционные и контрактные тесты поднимают в Docker образ базы из `infra/vps/compose.yml`, то есть тот же, что на сервере; IaC-проверка собирает ARM JSON командой `az bicep build` (нужен Azure CLI с Bicep, вход в Azure не нужен).

После изменения `development-package/scripts/contract_catalog.py` перегенерировать `src/Sikkerheit.Contracts/Catalog.g.cs` командой без `--check`; после изменения OpenAPI — `npm run gen:api` в `src/Portal`. CI (`.github/workflows/ci.yml`) проверяет и то и другое.

Интеграционные тесты: каждый экземпляр сервиса получает свою базу из мигрированного шаблона (`PostgresFixture.CreateDatabaseAsync`), поэтому исполнители заданий параллельных тестов не мешают друг другу. Время сервиса двигает `TestClock` (смещённое «сейчас», таймеры идут в реальном времени); Graph и Entra заменены поддельными (`FakeGraph`, `FakeStaffIdentity`).

## Контрактные тесты реестра инвариантов

`tests/Sikkerheit.ContractTests` — проект `tests/Contract` из `02` (WP-01): на каждую запись этапа P1 из `development-package/specs/invariants.json` — автоматический негативный тест, который воспроизводит `negativeExample` и ожидает `expectedError` на уровне, указанном в `enforcement`.

- Тест помечается `[Invariant("INV-nnn")]`, класс — `[Enforcement("<enforcement>")]`; классы разложены по уровням: `PortalApiInvariantTests` (HTTP), `DatabaseInvariantTests` (RLS и области), `SchemaInvariantTests`, `CollectorInvariantTests` (поддельный Graph), `EvaluatorRuleInvariantTests` (правила и автомат проблем без базы) и `EvaluatorPipelineInvariantTests` (через запуск сбора), `WorkerInvariantTests` (задания и lease), `InfraInvariantTests` (восстановление, журнал безопасности, задания слотов). Для P2 (WP-10) добавлены классы по тем же уровням: `AgentApiInvariantTests` (`agent_api`: регистрация, сессия, приём пакета по HTTP с тестовым агентом), `WindowsRuleInvariantTests` (правила WIN и SYS без базы) и `WindowsPipelineInvariantTests` (пакет через сервис), `AgentWorkerInvariantTests`, `AgentPortalInvariantTests`, `AgentSchemaInvariantTests`, `AgentInfraInvariantTests` (повтор журнала после восстановления).
- `Invariants/RegistryCoverageTests` роняет сборку, если у записи P1 или у серверной записи P2 нет теста на её `enforcement`, если тест ссылается на неизвестную запись, запись агента или запись другого уровня, а классы серверных уровней не работают с PostgreSQL. Запись `infra` может закрыть и IaC-проверка: её кортеж `INVARIANTS` в `tools/iac/check_arm.py` читается тестом.
- Записи P2: 83 из 96 закрыты в этом проекте (WP-10 и INV-201 из WP-11). 13 записей уровня `agent` проверены в `tests/Sikkerheit.Agent.Tests` (своя отметка `[Invariant]`, `RegistryCoverageTests` читает её из исходников); INV-201 (скрипт RMM) проверяет `RmmScriptInvariantTests` — запускает `pwsh` с `tools/rmm/tests/Run-RmmTests.ps1` (без `pwsh` локально тест пропускается, в CI без него падает). Тестовый агент — `tests/Sikkerheit.IntegrationTests/Infrastructure/FakeAgent.cs`: свой ключ P-256, отпечаток машины и подписи по `05`, пакеты по примеру пакета; `AgentHost.cs` поднимает сервис с организацией и ключом регистрации.
- Реестр в пакете 0.3.0 местами старше решений, уже внесённых в код (F01, F03, F04, F10, F11, access token v1): такие тесты проверяют поведение по решению, а `Decision` атрибута называет его. Тексты 0.3.2 совпадают с реализованным поведением; все 207 записей реестра покрыты отрицательными тестами, полноту проверяет RegistryCoverageTests.
- Чтобы добавить запись: тест в класс её уровня с атрибутом `[Invariant]`; общий сценарий — `Support/ContractHost.cs`. Инфраструктура интеграционных тестов (`ApiFactory`, `PostgresFixture`, поддельный Graph, `LogCapture`) подключена в проект ссылками на файлы.

## Восстановление после PITR

Команда восстановления — режим обслуживания образа сервиса (`06`, «Резервное копирование и восстановление», шаги 3–6; RB-05):

```bash
dotnet Sikkerheit.Host.dll restore-replay --since 2026-11-03T14:20:00Z --report /home/LogFiles/restore-replay.json
```

Она работает только при `Jobs__Enabled=false`, читает журнал безопасности с T − 5 минут в порядке времени и идемпотентно повторяет `organization.disable`, `organization.schedule_deletion` (срок не раньше now + 7 суток), `organization.cancel_deletion`, `organization.delete` (состоявшееся удаление — сразу) и `m365.disconnect`; каждая применённая запись пишет аудит `restore.replay_applied` с correlationId `restore:<T>:<действие>:<id записи>`, по нему повторный запуск узнаёт уже применённое. Затем: сдвиг `deletionDueAt` всех запланированных удалений, следующая версия политики — следующая эпоха, кратная 10 000 (решение F10; отсчёт от большего из максимальной сохранённой версии и восстановленного счётчика, чтобы и повторное восстановление не выдало потерянные номера), перенос файлов отчётов и экспорта без строк в `restore-orphans/` (с `--drill` — только перечень), отметка выполненными `weekly_report` за недели из карантина, сброс lease заданий, проверка. Отчёт JSON — в stdout, журнал — в stderr; код выхода 0 — проверено, 1 — сбой или проверка не прошла, 2 — неверные аргументы, включённые задания или нет identity восстановления. Код — `Operations/RestoreReplay.cs`, `RestoreReplayCommand.cs`; тесты — `RestoreReplayTests` (копия базы в точке T вместо PITR), `InfraInvariantTests` и `Operations/RestoreReplayCommandTests`.

Identity: в Azure (задан `SecurityLog:ContainerUri`) журнал безопасности команда читает только identity восстановления, client id которой — в `Restore:ManagedIdentityClientId` (`id-sikkerheit-<env>-restore`, Storage Blob Data Reader; `04` — «Identity команды восстановления — только читать»); без этой настройки — код 2. С `--drill` ею же читаются файлы, поэтому учение перенести их не может. Реальное восстановление переносит и удаляет файлы хранилищем сервиса, то есть identity слота: записи в Blob требуют шаг 5 и повтор `organization.delete`. Вне Azure (разработка, тесты) — локальные журнал и файлы. Учение целиком — `infra/scripts/drill.sh` (RB-05, «Учебное восстановление»).

## Локальный запуск

1. База: `tools/dev/start-db.sh` (контейнер `sikkerheit-dev-pg`, порт 55432, роли как в production).
2. Сервис: конфигурация `api` в `.claude/launch.json` или `dotnet run` в `src/Sikkerheit.Host` с `ASPNETCORE_ENVIRONMENT=Development` и `--urls http://localhost:5080`. Миграции применяются при старте; задания выполняются, планировщик выключен (`Jobs:SchedulerEnabled=false`).
3. Портал: конфигурация `portal` или `npm run dev` в `src/Portal` — http://localhost:5173, прокси `/api` и `/auth` на сервис. Вход — кнопки «Utviklerinnlogging» (только Development).
4. Демо-данные: `tools/dev/seed-demo.sh` — три клиента с синтетическими tenant, наблюдениями, проблемами и решением о риске. Пересоздать базу: `docker exec sikkerheit-dev-pg psql -U postgres -c "drop database sikkerheit with (force)"`, затем шаги 1–2 и 4.

Сборка портала (`npm run build`) кладёт файлы в `src/Sikkerheit.Host/wwwroot`, откуда их раздаёт сервис; каталог не хранится в git.

## Устройство сервиса

- `src/Sikkerheit.Contracts` — встроенный контракт, валидатор схем и заголовков ответов (`ContractSchemas`), сгенерированный каталог (`Catalog.g.cs`).
- `src/Sikkerheit.Host` — модульный монолит; модули — папки и пространства имён одного проекта:
  - `Data` — SQL-миграции (`Data/Migrations/*.sql`, применяются ролью-владельцем; в Azure она же создаёт роли managed identity слотов), `DbScopes` — единственное место установки области RLS, EF Core только читает и пишет по готовой схеме; `OrganizationRows` — удаление и выгрузка строк организации из таблиц, которые называет модуль-владелец;
  - `Platform` — Problem, проверка тела по схеме, курсоры, роли, маршрутизация по hostname, заголовки безопасности, раздача портала, телеметрия без query-строк;
  - `Access` — вход Entra (code flow с PKCE на сервере, `amr=mfa` в access token v1), серверные сессии с ежечасным обновлением, CSRF, вход для разработки;
  - `Operations` — аудит, журнал безопасности (файлы в разработке, неизменяемый Blob в Azure), файлы отчётов и экспорта, идемпотентность, команда восстановления `restore-replay`;
  - `Organizations` — организации, жизненный цикл, политика, журнал аудита;
  - `M365` — подключение, клиент Graph с ограничителем и повторами, сборщик, задание сбора;
  - `Assessment` — правила, автомат проблем, оценки, пересчёт по новой политике, задания проверки свежести и истечения решений;
  - `Reports` — покрытие (одна функция для портала и отчёта), неизменяемый снимок и HTML-отчёт, задания отчётов;
  - `Exports` — ZIP-экспорт с манифестом и SHA-256;
  - `Jobs` — очередь заданий (`JobQueue`, единственный владелец таблицы `job`), исполнитель с lease, планировщик; удаление организации и сроки хранения вызывают методы модулей-владельцев;
  - `Agents` (P2) — ключи регистрации, устройства и их идентичность, challenge, регистрация и сессия агента, check-in с конфигурацией, синхронный приём пакета `submitScan`, запросы повторной проверки, повтор журнала безопасности для устройств, метрики и оповещения по парку. Агент Windows (`src/Agent`) — отдельный проект, с сервером его связывают только OpenAPI и схемы пакета. `Assessment` дополнен правилами WIN и SYS, оценкой пакета, каталогом выпусков Windows и заданиями `patch_level_sweep`, `release_import`, `release_catalog_check`.
- Каждый ответ API в интеграционных тестах сверяется со схемой OpenAPI, заголовки выдачи файлов — со схемами заголовков операции.

## Устройство агента (P2, WP-09)

Агент — отдельные проекты `src/Agent/Sikkerheit.Agent` (служба) и `src/Agent/Sikkerheit.Agent.Collectors` (сборщики); сервис их не использует, а они — только `Sikkerheit.Contracts` (схемы и каталог). Всё, что не зависит от Windows, проверяется тестами `tests/Sikkerheit.Agent.Tests`; Windows-слой лежит в папках `Windows/` и только компилируется на других ОС (`EnableWindowsTargeting`, защита `OperatingSystem.IsWindows()`).

- `Sikkerheit.Agent.Collectors`: `ICollector` и `CollectorOutcome` (факт или причина недоступности), `Readers.cs` — интерфейсы читателей фактов Windows, `Collectors.cs` — сборщики WIN-001…011 и фиксированный набор `CollectorSet`, `Mapping/` — чистое отображение сырых значений в перечисления контракта (состояния WSC и Defender, классы членов группы администраторов), `Runtime/CollectorRunner` — один поток на сборщик (STA для COM), 30 с на сборщик и 120 с на сессию, счётчик оставленных потоков; `Windows/` — реализации читателей (реестр, WMI, COM, Win32, LSA) и `WindowsReaderFactory`.
- `Sikkerheit.Agent`: `Protocol/` — base64url, отпечаток JWK по RFC 7638, подписываемые строки, признак машины; `Keys/` — интерфейсы ключа устройства и защиты секрета; `Windows/WindowsKeys.cs` — CNG (TPM, затем MSKSP), DPAPI, права каталога данных; `Storage/` — SQLite (`AgentDatabase`, `AgentStateStore`, `BatchBuffer`: лимиты по размеру и дням, перенумерация очереди); `Api/` — клиент HTTP и таблица действий по ответам (`ProblemPolicy` из каталога); `Config/` — строгий разбор конфигурации по схеме; `Scan/ScanBatchBuilder` — пакет и проверка каждого наблюдения схемой; `Runtime/AgentStateMachine` — таблица автомата как чистая функция, `AgentEngine` — шаги по состоянию (регистрация, сессия, check-in, отправка, сбор), `AgentWorker` — цикл службы; `Program.cs` — сборка службы.
- Тесты: `Support/FakeServer` — сервер API агента в памяти (настоящие nonce с HMAC, проверка подписей, схемы OpenAPI, порядок отказов по `05`), программный ключ ECDSA P-256 вместо CNG, ручные часы, заглушки сборщиков с evidence из `examples/scan-batch.json`.
- Настройки службы: раздел `Agent` (`appsettings.json` рядом с файлом службы или переменные `SIKKERHEIT_Agent__ServerUrl`, `…DataDirectory`, `…Proxy`); `ServerUrl` — только https. Ключ регистрации не настройка: его кладёт скрипт RMM файлом `enrollment.key` в каталог данных (`04`).

## Отличия от структуры `02`

Модули — не отдельные проекты, а папки одного проекта `Sikkerheit.Host` (с P2 — и папка `Agents`): так проще сборка и общий `DbContext` для транзакций, затрагивающих несколько модулей. Правило «модуль не обращается к таблицам другого модуля напрямую» проверяет архитектурный тест `tests/Sikkerheit.UnitTests/Architecture/ModuleBoundaryTests.cs`: у каждой таблицы есть модуль-владелец, обращение к чужой таблице роняет тест. 67 обращений, существовавших до теста, устранены 2026-10-16; интерфейсы модулей и сквозные операции — в [module-boundaries.md](module-boundaries.md). Тесты — `tests/Sikkerheit.UnitTests`, `tests/Sikkerheit.IntegrationTests` и `tests/Sikkerheit.ContractTests` вместо `tests/Unit`, `tests/Integration` и `tests/Contract`; тесты портала лежат рядом с кодом (`*.test.ts`).

## Распространение агента (WP-11)

- `tools/rmm/Sikkerheit-Rmm.ps1` — скрипт RMM (Windows PowerShell 5.1 и 7): `-Action Install | SetEnrollmentKey | Uninstall`. Устанавливает только MSI, закреплённый заданием (версия, SHA-256, CN и O издателя), и пишет файл ключа регистрации из переменной окружения, не печатая ключ. Коды выхода — в заголовке скрипта и в [rmm-windows-verification.md](rmm-windows-verification.md).
- `tools/rmm/tests/Run-RmmTests.ps1` — тесты скрипта без Windows (подмена фактов машины и действий); `pwsh -NoProfile -File tools/rmm/tests/Run-RmmTests.ps1`. Нужен PowerShell 7 (`brew install powershell`, на этой машине стоит). Pester и PSScriptAnalyzer не нужны; синтаксис — `tools/rmm/Test-Syntax.ps1`.
- `src/Agent/Installer/Package.wxs`, `build.ps1` — описание MSI (WiX); сборка только на Windows. Статическая проверка: `python3 -I tools/rmm/check_installer.py`, её тесты — `python3 -I -m unittest discover -s tools/rmm/tests -p 'test_*.py'`.
- Метрики `agent.*` для колец и остановки — `Agents/AgentMetrics.cs`; процедура — RB-08…RB-12 в `docs/runbooks/`.
- CI: задание `rmm` (ubuntu) и `rmm-windows` (windows-latest, не блокирует: те же тесты в Windows PowerShell 5.1).

Общая библиотека политик, переносимые поля, выбор клиентов и безопасное повторное применение — [shared-policy-templates.md](shared-policy-templates.md). Новая миграция 0004; ключи и production-зависимости не добавляются.

Дополнительная подготовка после 0.3.2: [обновление базы, сквозная репетиция, SBOM и кандидат сервиса](offline-pilot-completion.md).

Выпуск агента без платного упаковщика: [agent-release.md](agent-release.md). Реальные семь суток автономной работы: [agent-seven-day-soak.md](agent-seven-day-soak.md).

## macOS

[Нативный агент macOS](macos-agent.md): восемь MAC-checkIds, ARM64/Intel PKG, Keychain, launchd и самостоятельный гейт системной приёмки. `tools/macos/` содержит сборщик pkgbuild, safeguards tests и явно запускаемый владельцем root lifecycle lab. Базовый system lifecycle lab не регистрирует устройство; отдельные enrollment/VPS helpers и их результаты перечислены выше.

## Улучшение клиентской ценности

Локальные исходники 2026-10-25: [план](customer-value-roadmap.md), [резюме отчёта и исправление collection refresh](../reports/2026-10-25-customer-value-first-increment.md), [offline-прототип аудита экспортов паролей](password-audit.md). На VPS эти изменения не установлены; реальные vaults и клиентские системы не подключались.

[Второй этап](../reports/2026-10-25-password-audit-multi-browser.md): общий анализ нескольких browser/profile exports, явная матрица отсутствующих/неподдерживаемых источников, v2 result и локальный просмотр в портале. Реальный macOS0600+ACL отказ проверен на собственном искусственном файле; Windows/native browser qualifications и серверная история отдельно.

[Локальный терминальный мастер](password-audit-session.md), [третий протокол](../reports/2026-10-25-password-audit-session.md): скрытый ввод без ручного scope JSON, подтверждение RUN, private outputs и optional scope, actual PTY Mac на синтетике. Установленный пользовательский компонент/Windows и реальные browser exports ещё требуют квалификации.

[Linux ACL и пользовательский запуск](password-audit-linux.md), [native протокол](../reports/2026-10-25-password-audit-linux.md): проверка локальной FS/ACL и owned foreground controlling TTY, launcherбезsudo, реальные LinuxARM64 overlay/ext tests. Tmpfs без ACL, root/background/неполный сеанс закрыты; реальные desktop/SSH/browser и x64 отдельно.

[Linux x64 в настоящем SSH-сеансе](../reports/2026-10-25-password-audit-ssh-x64.md): hermes/ext,74ran/71pass/3explicit skips и10SSHcases nb/nn/en/ACL/cancel/background/noTTY,3Portal result checks. Обычный UID1000, server-created TTY, без sudo; private staging удалён и postflight подтверждён. Эта приёмка закрывает прежний x64/SSH gap, другие desktop/FS/browser версии отдельно.

## Понятный портал и отчёты (этапы 1 и 2)

Цель — «зашёл, посмотрел, понял; если не понял, есть внятное объяснение». Контракт не менялся; концепт и решения владельца — в отчётах и памяти сессий 2026-11-07…08.

- Подсказки: `src/Portal/src/components/Hint.tsx` — `Tip` (toggletip на native popover: Escape, клик вне, поверх `<dialog>`, на телефоне — лист над нижней панелью), `Term` (слово глоссария, тексты `glossary.<word>.*`, список `glossaryWords`), `Reason` (почему нет ответа: `reason.<code>` и `reasonHelp.<code>`), `Rich` (узлы React вместо `{placeholder}`). Глоссарий и ответы на частые вопросы — страница `/help` (`pages/Help.tsx`); вводные блоки страниц — `components/PageIntro.tsx`, скрытие запоминается в `localStorage` `sikkerheit.intro.<page>`.
- История находки — фразами `history.<eventType>.<cause>` (`lib/history.ts`); допустимые пары читаются из контракта (`FindingEvent.allOf`) в `lib/history.test.ts`.
- Журнал действий клиента: `audit.action.<code>`, `audit.target.<type>`, `audit.outcome.*`; `lib/audit.test.ts` собирает коды `AuditLog.*(...)` из исходников `Sikkerheit.Host`, поэтому новое действие без текста роняет тест. Длинные id показываются коротко, полный — в `title`.
- Проверка изменений политики (`pages/organization/PolicyReview.tsx`): у каждого поля `PolicyConfiguration` из контракта есть подпись (тест обходит схему), списки правил SYS-010, профилей брандмауэра и договорённых резервных копий записаны словами.
- «Siden sist» (`/since`, `pages/SinceLast.tsx`, `lib/since-last.ts`): цифры недели из `findings/weekly-summary` в определениях отчётов («nye», «verifisert løst», «andre lukkinger»), списки — из `findings` и `organizations`; вернувшиеся проблемы видны по `Finding.reopenedAt`.
- Страж читаемости: `lib/readable-text.ts` (`unreadable`) ищет ключи словаря, GUID, коды контракта, `[object Object]`, `undefined` и `NaN`; его вызывают тесты главных страниц, те же правила — в `tools/portal/audit_explanations.mjs` (браузерный прогон с синтетическим API и аудит вёрстки 1440/768/390/320 px в обеих темах).
- Одно название проверки: `check.<id>` портала совпадает с `Assessment/CheckNames.cs` (тест `Reports/CheckNamesTests` сверяет со словарями портала). Название — тема («Gjenopprettingstester»), а не утверждение, которое противоречило бы проблеме рядом. Отчёты со снимка v9 (`ReportSnapshot.CurrentVersion = 9`, `Reports/ReportNames.cs`) берут эти названия; снимки до v9 рисуются с прежними названиями и заголовками байт в байт.
- В отчёте со снимка v16 отклонение называется одинаково во всех блоках и в приложении — `Issue()` в `Reports/Paper/PaperReport.OneNumber.cs`; `CheckNames` остаётся названием контроля: первый столбец «Hva vi sjekker» и «Ikke kontrollert». Число рядом с названием — `OpenScope()`: открытые отклонения на конец периода из субъектов, к которым проверка применяется.
- Слово «revisjon» в портале означает только полугодовую ревизию: журнал — «Aktivitetslogg», версии каталогов и профилей — «Versjon», проверка паролей — «Passordsjekk», WIN-019 — «Sikkerhetslogging i Windows».
- Снимок v10 (`PaperReport.EveryOpenIssueVersion`): недельный отчёт показывает каждую открытую проблему и называет упавшие задания бэкапа; v9 закреплён хэшами в `PublishedLayoutTests`.
- Отчёты со снимка v9 строятся из блоков (`Reports/Paper/`): `ReportBlocks` — каталог и закрепления из контракта, `ReportFacts` — факты блоков, `PaperReport*.cs` и `PaperReportTexts.cs` — вёрстка и тексты, `ReportTemplates`/`ReportPreviews` — шаблоны и черновик (05 «Состав, шаблоны и версии отчёта»); снимки v1–8 рисуются прежним кодом побайтно (`ReportHtml`, `MonthlyReportHtml`).
- Полугодовая ревизия: `RevisionSnapshot.Layout` — завершение пишет 2 и список информационных проверок, снимок без поля читается как 1, черновик рисуется в 2. Layout 2: «47 av 64 kontrollpunkter», названия портала, информационные проверки отдельно; layout 1 закреплён дайджестами в `RevisionReportHtmlTests`. Счёт метрик (`Revisions.Metrics`) не менялся: инвариант INV-314 оставляет информационные пары в unknown, а `RevisionMetric.informational` (INV-328) говорит порталу показать их как «Til informasjon», а не «Ikke målt».
- Добавки контракта 0.3.3 для честных чисел (пакет не собирался): `OrganizationOverview.freshPairs` и `requiredPairs` (INV-326; те же числа, что строка отчёта «Kontrollpunkter med ferskt svar»; в портале «x av y kontrollpunkter» вместо доли), `Finding.reopenedAt` (INV-327; время последнего события `reopened`, подзапрос по индексу `finding_event_finding`, без миграции), `RevisionMetric.informational` (INV-328). `Report.summary` несёт те же `freshPairs` и `requiredPairs` из снимка; у сводок, записанных раньше, они `null`, и портал показывает прежнюю долю.
- Конструктор отчёта в портале: `pages/organization/ReportBuilder.tsx` (черновик из живых данных, «Lag rapport» создаёт, исправление — новая версия), шаблоны — `pages/report-templates/`, недельный шаблон клиента — `SettingsTab`. Сервис ничего не отправляет.
- Ядро: `development-package/scripts/contract_core.py` — 18 контролей (21 проверка) в четырёх областях и служебные проверки; остальные выключены по умолчанию, включение требует причины (`enabledReason`, правило в `PolicyWriting`). Шаблон «Kjerne» переводит существующего клиента, сохранённые политики сами не меняются. Страница `/controls` объясняет каждый контроль.
- Работа по проблеме ведётся в Atera: `components/FindingAteraLink.tsx`, `lib/atera-ticket.ts` (готовый текст заявки, ссылка или номер); исполнителя, срока и заметок в портале нет, поля API остались неиспользуемыми. Сводка в Teams удалена (ADR-22).
