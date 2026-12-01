# Sikkerheit

Сервис регулярной проверки безопасности Microsoft 365 и Windows для клиентов небольшой IT-компании (около 40 клиентов и 400 ПК): проверки Microsoft 365 через одно приложение Graph только для чтения (P1), агент Windows через RMM компании (P2); внутренний портал показывает техникам отклонения и историю, раз в неделю формируется отчёт. Разработку ведёт один разработчик с ИИ-агентами.

Состояние на 2026-10-17: локально реализованы P1 и серверная часть P2, код Windows-агента, подготовка Azure-конфигурации, параллельные задания и квоты Graph, инструменты задач, общая библиотека политик и массовое применение. Итоговое ревью и проверки — `docs/reports/2026-10-17-release-0.3.2-review.md`. Development Package 0.3.2 собран по указанию пользователя, стандартная проверка и манифест проходят; SHA-256 — в `docs/WORKFLOW.md`. Проверенные изменения зафиксированы коммитом `2a16cb5`, пакет заморожен аннотированным тегом `package-v0.3.2`. Azure, M365 и Atera не подключены, доступы владелец предоставит позже. Windows-слой, MSI/подпись, SP-04/SP-05 и пилоты не подтверждены; состояние допуска — `docs/dev/pilot-readiness.md`. Репозиторий git, ветка `main`; релиз 0.3.2 зафиксирован локально, push не выполнялся. Стадии и гейты — [docs/WORKFLOW.md](docs/WORKFLOW.md).

Перед работой прочитать [docs/AI_CONTEXT_MAP.md](docs/AI_CONTEXT_MAP.md): там типовые задачи сопоставлены с минимальным набором файлов.

Рабочие исходники на 2026-10-18 — 0.3.3: нативная Windows 11 ARM64 для Fusion, раздельные win-x64/win-arm64, MSI/RMM и SYS-002. Инструкция — `docs/dev/windows-arm64-lab.md`. Контракты сгенерированы в 0.3.3; manifest/bundle/VALIDATION/ZIP 0.3.2 остаются замороженными до явного запроса сборки. В Fusion проверены сырые журналы: первоначально 154/154, актуальный повтор — 159/159 тестов агента от LocalSystem без пропусков, RMM 35/35, payload 9/9; отдельные 5 Windows smoke, отказ x64 на ARM64 и временная служба/ACL/перезапуск прошли. SSH с Mac работает; протокол — `docs/reports/2026-10-18-windows-arm64-lab.md`. Подписанный MSI и полные SP-04/SP-05 не закрыты.

VPS-профиль в рабочих исходниках 0.3.3 — `docs/dev/vps-deployment.md`, локальный протокол — `docs/reports/2026-10-18-vps-preparation.md`. В нём Azure infrastructure API не используются: Linux/Compose, PostgreSQL TLS/FORCE RLS, file certificates/keyring, независимый S3 COMPLIANCE и Restic backup/restore с обязательным replay/gate. Software keys не являются HSM; владелец явно принял эту модель 2026-10-18, AllowSoftwareKeys=true установлен на закрытом test. Restic согласован владельцем; остальные новые production-зависимости по-прежнему требуют согласования. На выбранном Hostinger KVM 2 подготовлен закрытый test: нативные x64 keys/DB/TLS/local backup проверены, общий Caddy и другие приложения не менялись; web/jobs выключены. Адреса `sikkerheit.vardahei.tech` / `agent.sikkerheit.vardahei.tech` согласованы. По разрешению владельца созданы две Entra VPS test регистрации, Portal roles/assignment и ровно 6 read-only Graph grants в tenant компании; certificate assertions обоих приложений приняты Entra с VPS. Протоколы — `docs/reports/2026-10-18-hostinger-test-preparation.md`, `docs/reports/2026-10-18-vps-entra.md`. DNS/TLS, WORM/offsite, реальный вход/MFA/сбор и пилот ещё нужны. Варианты/стоимость хранения — `docs/dev/vps-storage-options.md`; платные ресурсы до отдельного согласования не создавать.

Решения владельца 2026-11-08 (отменяют более ранние планы выше и в `docs/dev/pilot-readiness.md`): пилотов и гейтов G2/G3, формальной приёмки агентов (SP-04/SP-05) и назначения ролей не будет. Сервис работает в боевом режиме; постоянная площадка — текущий Hostinger VPS; сроки окна сняты 2026-11-08 по `docs/dev/vps-permanent-operation.md` (end-таймеры удалены, политики AWS и ключи B2 без срока). Клиенты и ПК добавляются понемногу, неполадки правятся по мере появления. macOS на Intel отложен. Продукт: ядро из 18 контролей в четырёх областях; решение владельца 2026-11-30 (стандартная политика, отменяет включение проверок по клиенту с причиной и режимы «только для информации»): агент собирает всё, каждая проверка оценивается одинаково у всех клиентов, политика клиента — только настройки и исключения, проверка без источника данных не оценивается до его подключения (`05` «Стандартная политика», INV-352/353); работа по проблеме ведётся в Atera (в портале нет исполнителя, срока и заметок), закрывает проблему только свежая проверка; сводки в Teams нет; недельный отчёт — только изменения, отчёты без справочных фактов; решение владельца 2026-12-01 (отменяет шаблоны и настройку состава отчёта): недельный и месячный отчёты у всех клиентов в одном стандартном составе, в портале при создании — только период и комментарий месячного отчёта (`05` «Стандартный отчёт»). Решение владельца 2026-11-25 (отменяет предпросмотр техником): недельный и месячный отчёты создаются полностью автоматически по данным агента и сбора M365, без участия техника; в отчётах нет Atera, исполнителя и отметки «исправлено техником» — только состояние, риск, рекомендация и возраст проблемы. Макет недельного snapshot v11 — artifact FQk1vF6YTEM8cRFuoJqqsf. Выпуски 2026-11-30 и 2026-12-01 (живой образ `f32a525e…`: портал без шаблонов политик и редких вкладок, политика — только исключения; стандартная политика v3 со сбором не реже раза в 4 часа, снимок отчёта v14, стандартный отчёт без шаблонов, автоматические источники SYS-003, SYS-009, SYS-004 и WIN-016; код закоммичен локально в ветке `claude/standard-policy-and-automatic-sources` (`83dbd66`), не отправлен): блок «Hva vi sjekker» со списком включённых проверок и их состоянием в обоих отчётах по умолчанию — `docs/reports/2026-11-30-report-checklist-release.md`. Выпуск 20261201g (живой образ `6230e19b…`, коммит `dfc8254`, отправлен): страница «Slik fungerer Sikkerheit», блок «Dette følger vi med på» у клиента, SYS-004 без ПК — not_applicable, WIN-017 по видимым настройкам Defender. Выпуск на VPS с 2026-12-01 — одной командой `tools/release/release.py` (`tools/pilot/INTEGRATION_RELEASE.md`), из закоммиченного дерева. Коммит, push и выкладка на VPS — только по указанию владельца; репозиторий `Oleksandr-Kliuiev/sikkerheit` приватный.

## Состав корня

- `development-package/` — версионируемый пакет: документы `01`–`10`, `specs/`, `examples/`, `scripts/`.
- `sikkerheit-app-chat-transcript.md` — первоисточник идеи: переписка начальника с ChatGPT на нюнорске. Не редактировать.
- `src/` — сервис (`Sikkerheit.Host`), контракт (`Sikkerheit.Contracts`), портал (`Portal`), агент Windows (`Agent/Sikkerheit.Agent`, `Agent/Sikkerheit.Agent.Collectors`); `tests/` — модульные, интеграционные и контрактные тесты, тесты агента (`Sikkerheit.Agent.Tests`) (негативный тест на каждую запись реестра инвариантов); `infra/` — Bicep и скрипты Azure; `tools/` — генератор каталога, проверка исходников, IaC-проверка шаблонов, локальная разработка, скрипт RMM и его проверки (`tools/rmm`: PowerShell, нужен `pwsh`); `Sikkerheit.slnx`, `global.json`, `Directory.*.props` — сборка .NET; `.github/workflows/ci.yml` — CI, `deploy.yml` — развёртывание в Azure по OIDC.
- `sikkerheit-development-package-v0.1.0.zip`, `sikkerheit-development-package-v0.2.0.zip` — архивы пакета, результат сборки. Не под git: содержимое воспроизводится из коммита, а хэш архива — нет; sha256 записаны в `docs/WORKFLOW.md`.
- `AGENTS.md` — правила для всех агентов, Codex и Claude Code читают его сами. `docs/` — навигация, workflow, runbooks (`docs/runbooks/`), отчёты (`docs/reports/`) и журналы решений по ревью (`docs/reviews/`). В пакет и архив они не входят: сборка берёт только содержимое `development-package/`.
- Не создавать `CLAUDE.md`, `.claude/CLAUDE.md` или `CLAUDE.local.md` ни в проекте, ни в родительских каталогах — в том числе командой `/init`. Если такой файл есть, Claude Code перестаёт читать `AGENTS.md`, включая `~/AGENTS.md`; глобальный `~/.claude/CLAUDE.md` на это не влияет. Заметки только для Claude добавлять в этот файл. Временные worktree агентов (`.claude/worktrees/`) удаляются после слияния и в git не попадают.

## Сгенерированные файлы

Не править вручную — следующий запуск перезапишет изменения:

- `scripts/generate_contracts.py` создаёт `specs/*.json` (включая реестр инвариантов `specs/invariants.json`) и `examples/*.json`. Источники: `contract_catalog.py` (закрытые перечни: проверки, `Problem.code`, `reasonCode`, eventType × cause, роли, действия агента), `contract_schemas.py` (схемы агента, evidence, PolicyConfiguration, схемы API), `contract_paths.py` (операции OpenAPI), `invariants_data.py` (инварианты вне JSON Schema). Контракты меняются в этих модулях.
- `scripts/build_package.py` сначала вызывает `validate_package.py`, затем перезаписывает `VALIDATION.md`, `REVIEW-BUNDLE.md`, `manifest.json`, `source/boss-chat.md` (копия переписки из корня) и ZIP в корне. `validate_package.py` ничего не пишет; его части — `validate_contracts.py`, `validate_docs.py`, `validate_invariants.py`, `schema_check.py`, `doc_tables.py`.

Порядок запуска (из любого каталога):

```bash
python3 -I development-package/scripts/generate_contracts.py
```

```bash
python3 -I development-package/scripts/validate_package.py
```

```bash
python3 -I development-package/scripts/build_package.py
```

Ошибка проверки печатает `[категория] сообщение`, останавливает сборку и даёт код выхода 1; успешный запуск печатает JSON-сводку. Нейтральность пакета (правило ниже) проверяется перед выпуском версии поиском по пакету.

## Правила изменения пакета

- Версии 0.1.0, 0.2.0, 0.3.0, 0.3.1 и 0.3.2 заморожены тегами. Пакет 0.3.2 собран 2026-10-17, тег `package-v0.3.2`; новые изменения контракта после этой сборки планируются в 0.3.3 с новой сборкой и записью sha256 в `docs/WORKFLOW.md`. Сборку (`build_package.py`) и тег версии выполнять только по явному указанию пользователя: сборка перезаписывает `VALIDATION.md`, `REVIEW-BUNDLE.md`, `manifest.json` и создаёт ZIP. Решения P0 вносятся в следующую версию пакета к гейту G1.
- Поведение задают `01`, `03`, `04`, `05`; OpenAPI, схемы и реестр инвариантов уточняют поля, ответы и правила. Противоречие между файлами — дефект пакета. Переписка объясняет происхождение идеи, но не является спецификацией.
- Пакет нейтрален: в нём нет имён рецензентов и моделей, ID кластеров и замечаний ревью, ссылок на журналы и аудит.
- Документы пишутся на русском; идентификаторы, поля, endpoints и permissions — как в контрактах. Переписку на нюнорске не переводить и не исправлять.
- Количества вычисляются из контрактов и печатаются в `VALIDATION.md`. Литералами заданы только FR 13, AT 17, RB 14 и 12 сообщений переписки — `validate_docs.py` (`FR_COUNT, AT_COUNT, RB_COUNT, CHAT_MESSAGES`). Форматы таблиц, которые читает validate, — в карте контекста.
- `.py`-файлы не длиннее 700 строк; новые проверки — в соответствующий модуль `validate_*`.

## Проверка

- Встроенная проверка покрывает только используемое подмножество JSON Schema (`schema_check.py` падает на неподдерживаемом ключевом слове) и не заменяет стандартные валидаторы. `validate_package.py` запускает стандартную проверку, если установлены `jsonschema` и `openapi-spec-validator`. Глобально на машине их нет; сборка 0.3.2 использовала существующий временный venv с jsonschema 4.26.0 и openapi-spec-validator 0.9.0; для сборки 0.3.0 они ставились во временный venv в scratchpad сессии с разрешения пользователя (запуск скриптов интерпретатором этого venv). Постоянная проверка в CI — WP-01.
- Перед пересборкой оригинала можно собрать копию во временном каталоге (`development-package/` вместе с перепиской) и сравнить через `diff -rq`. Пересборка воспроизводит файлы побайтно (проверено для 0.2.0 на 2026-10-13 и для 0.3.0 на 2026-10-15); содержимое ZIP совпадает, хэш архива меняется (время файлов).

## Экономия контекста

- Не читать целиком: `REVIEW-BUNDLE.md` (повторяет весь пакет), `specs/openapi.json` (~13 600 строк), `specs/invariants.json` (~2 800 строк), `specs/observation.schema.json` (~1 100 строк), `specs/graph-observation.schema.json` (~1 000 строк). Контракт компактнее читать в модулях `scripts/contract_*.py` или выборкой через `jq`.
- Документы `01`–`10` длинные по строкам (`05` ~100 КБ, `03` ~70 КБ, `07` ~53 КБ, `04` ~41 КБ). Читать нужный раздел по заголовку `##`.
- Для поиска использовать `rg`. Функция `grep` в шелле Claude — это ugrep: шаблоны вида `.{0,80}` рядом с кириллицей превышают его лимит сложности.

## Код

Устройство сервиса, портала, агента, тестов и локального запуска — `docs/dev/README.md`; что агент проверяется только на Windows — `docs/dev/agent-windows-verification.md`; соответствие задач и файлов — карта контекста; развёртывание — `infra/README.md`. Инструменты на машине (2026-10-16): .NET SDK 10.0.402 в `~/.dotnet`, PowerShell 7.6 (`pwsh`; Pester и PSScriptAnalyzer нет, WiX нет), Node 24 в `~/.local/opt/node24`, Azure CLI с Bicep, Docker Desktop. Сгенерированные файлы кода — `src/Sikkerheit.Contracts/Catalog.g.cs` (`tools/contracts/gen_csharp_catalog.py`) и `src/Portal/src/api/schema.d.ts` (`npm run gen:api`), `policy-defaults.g.json` и `policy-template-fields.g.json` (`tools/contracts/gen_policy_defaults.py`); вручную не править. В исходниках не допускаются невидимые и двунаправленные символы (`tools/lint/check_source_text.py`), только их escape-последовательности.

## Глобальные правила

Стадии и гейты — в `docs/WORKFLOW.md`. Оркестрации, ролей моделей и внешних рецензентов в проекте нет: работа ведётся напрямую в сессиях.

Лабораторный MSI ARM64 (2026-10-18): бесплатный WiX/Util 5.0.2 (MS-RL), платный путь и принятие WiX 7 EULA исключены владельцем. Реальная сборка и цикл MSI — `docs/reports/2026-10-18-arm64-msi-lab.md`, воспроизведение — `tools/windows-lab/Run-MsiLifecycle.ps1`. Этот авторинг сохранён как исторический; активная бесплатная сборка ниже переведена на Windows Installer API/makecab.

Устойчивость ARM64 (2026-10-18): `docs/reports/2026-10-18-arm64-resilience-lab.md` — 157/157 нативных тестов без пропусков; настоящий локальный HTTPS-сервер, виртуальный TPM, 15/15 сетевых сценариев, реальный SCM recovery, reboot/S4, сохранность буфера/DPAPI/CNG и FIFO/duplicate после потерянного ответа. Лабораторные компоненты удалены, бессрочный SSH сохранён. S3/S0 недоступны; автопробуждение Fusion и семь суток наблюдения не подтверждены. Полные SP-04/SP-05, x64, физический TPM/BitLocker, подпись и внешние среды ещё нужны.

Активный процесс выпуска MSI (2026-10-18) — `docs/dev/agent-release.md`: Windows Installer COM API + makecab, код авторинга `src/Agent/Installer/Native/`, без WiX/OSMF. Исторический `Package.wxs` остаётся только для контроля совместимости; активная проверка — `check_native_installer.py` и проверка реальной базы `Native/Test-Msi.ps1`. Реальный семидневный тест — `docs/dev/agent-seven-day-soak.md`, точный статус — `docs/reports/2026-10-18-agent-release-and-soak.md`; не считать его успешным до истечения срока и проверки исходных журналов/replay.

Рабочий macOS-слой 0.3.3 (2026-10-19): `docs/dev/macos-agent.md`, `docs/reports/2026-10-19-macos-agent.md`; platform в signed enrollment/миграция 0005, MAC-001…008, native osx-arm64/osx-x64, Keychain software P-256/AES-GCM, launchd/PKG через pkgbuild без новых production dependencies. Platform-specific coverage и macOS templates/preview обязательны. Native readonly collect и пользовательский Keychain проверены отдельно от root/system lifecycle; точные системные результаты читать в протоколе. Владелец отдельно разрешил системный lifecycle test на этом Mac, пароль вводит локально. Не считать это разрешением reboot/sleep рабочего Mac, подключения платной Apple-программы или массового развёртывания. Package 0.3.2 остаётся замороженным.

macOS network qualification (2026-10-19) — `docs/dev/macos-network-lab.md`, `docs/reports/2026-10-19-macos-network-lab.md`: 33/33 checks с native collectors/Keychain/SQLite/runtime и loopback HTTPS/CONNECT. OS-default допуск TLS 1.0/1.1 обнаружен и исправлен в `MacHttpTransport`; минимум TLS 1.2 обязателен. TLS 1.3-only connected=false, не квалифицирован. Старые unsigned PKG из `.dev/macos-agent/final/` заменены `.dev/macos-network/packages/`. 100/250 часов offline ускорены; не считать soak. Network lab не устанавливает службу/CA и не меняет OS proxy, использует ранее разрешённые scoped temporary Keychain entries с очисткой. Reboot/sleep/Intel/signing и реальные production/corporate proxy gates остаются открытыми.

macOS TLS-fixed PKG lifecycle (2026-10-19): `docs/reports/2026-10-19-macos-tls-pkg-lifecycle.md` — 17/17 на Mac владельца, System Keychain 6/6, точные ARM64 PKG 0.3.3→синтетический 0.3.4→0.3.3→удаление. На каждом этапе сверены payload/receipt/TLS factory установленной DLL. `tools/macos/uninstall.sh` ждёт исчезновения собственного job после асинхронного bootout; таймаут сохраняет payload. Identity/ключи/очередь сохранены, собственные лабораторные компоненты удалены. Reboot/sleep не выполнялись; Intel/signing/soak/внешние проверки и полный пилот остаются открытыми.
