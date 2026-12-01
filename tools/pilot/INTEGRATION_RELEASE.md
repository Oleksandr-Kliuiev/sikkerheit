# Выпуск на VPS

**С 2026-12-01 выпуск делается одной командой** (решение владельца: без ручного копирования runner, правки констант образа и написанного руками обзора изменений):

```text
python3 -I tools/release/release.py build    ИМЯ                      # сборка, сканы, проверка запуска, release.json
python3 -I tools/release/release.py rehearse ИМЯ --authority "слова владельца"
python3 -I tools/release/release.py deploy   ИМЯ --authority "слова владельца"
python3 -I tools/release/release.py all      ИМЯ --authority "слова владельца"   # всё подряд, до первого отказа
```

ИМЯ — дата с необязательной буквой (`20261202`, `20261202b`). Сборка требует чистого, закоммиченного дерева; база уязвимостей обновляется сама (общий кэш `.dev/security-ci-db`). Предыдущий выпуск находится сам по `release.json`, у которого образ совпадает с работающим на VPS. Обзор изменений строится из `git diff` между коммитами выпусков. Изменённый файл зависимостей останавливает сборку, пока не назван через `--dependency-change "путь: что изменилось"`; новая миграция — пока не обновлены `integration_release_pins.json` и `PIN_SHA`/`MIGRATION_COUNT`. Образ, его хэши и число публикуемых файлов `prepare_integration_release.py` берёт из `release.json`.

Сохранённая защита: сканы уязвимостей исходников и образа, проверка настоящего запуска образа, на VPS — только образ предыдущего выпуска, резервная копия и репетиция до выкладки, ничего не повторяется автоматически. Убраны две ложные остановки: сравниваются только собственные контейнеры (`/sikkerheit-test*`), а не соседние проекты; в сетях других проектов тоже учитываются только наши контейнеры (их короткие служебные контейнеры, например `atlas-api-run-*` раз в 2 минуты, остановили выпуск 20261201g), настройки всех сетей и все контейнеры наших сетей сравниваются по-прежнему; политики клиентов после выкладки не сравниваются — сервис может сам привести их к стандарту.

Ниже — устройство контроллера и история закреплений до 2026-12-01.

## Изолированный rollout Windows integration Host

Новый контроллер не меняет исторические pinned release scripts. Capture — отдельный root-only read-only шаг. Все raw Compose/env/operator/backup inputs остаются в private VPS-каталоге; наружу возвращаются только hashes и минимальные результаты. Внешние scanners не включаются. BrowserVersion refresh с 2026-12-01 включён: это общий каталог WIN-016 (только открытые данные о версиях Chrome и Edge). Jobs/Scheduler, Graph/Atera flags, credentials, обе организационные policy и company cutoff сохраняются.

Контроллер принимает фактическую историю из capture, включая обнаруженные15 миграций. До исполнения проверяются все имена/SHA как prefix всех закреплённых SQL (`integration_release_pins.json`, с 4 ноября — 25). Историческое предположение candidate16/0013 не используется вместо live identity. Перед выкладкой обязателен root-reviewed source delta с сохранением pending registration/patch qualification и конкурентной работы.

## Подготовка на Mac — без сети

`prepare_integration_release.py` получает frozen repository, exact OCI image archive, publish161 manifest, root-approved source delta и минимальные metadata capture. Он создаёт новый local output, проверяет OCI graph/migration hashes и формирует `approval.pending.json` с `approved=false`. Роли — только имена из согласованного preflight, без паролей. Упаковщик не вызывает Docker, SSH, HTTP или deploy.

```text
python3 -I tools/pilot/prepare_integration_release.py \
 --source ABS_FROZEN_SOURCE_REPOSITORY --image ABS_EXACT_IMAGE_TAR \
 --publish ABS_PUBLISH_MANIFEST --source-delta ABS_ROOT_APPROVED_SOURCE_REVIEW \
 --output NEW_PRIVATE_OUTPUT --app-role ACTUAL_APP_ROLE --owner-role ACTUAL_OWNER_ROLE --database-owner ACTUAL_DATABASE_OWNER \
 --hostname ACTUAL_VPS_HOSTNAME --remote-work OWN_PRIVATE_VPS_ARTIFACT_DIRECTORY \
 --db-container-id EXACT_CURRENT_DB_CONTAINER_ID \
 --baseline-sha256 CAPTURE_BASELINE_SHA --compose-sha256 CAPTURE_COMPOSE_SHA \
 --expires-at-utc EXPLICIT_OPERATION_EXPIRY
```

Root проверяет код/manifest, передаёт только согласованные files в собственный каталог700, inputs600, сохраняет уже выполненный capture и его исходные скрипты. Approval — новый явно рассмотренный файл `approval.json`, его точный SHA передаётся каждому вызову. CLI не превращает pending approval в разрешение. Для последующих версий код и SHA контроллеров необходимо закреплять заново.

## Шаги на VPS — только root operator

```text
python3 -I TARGET/integration_release_capture.py --work TARGET --scope-sha256 EXACT_CAPTURE_SCOPE_SHA
python3 -I TARGET/integration_release_remote.py preflight --work TARGET --approval-sha256 EXACT_APPROVAL_SHA
python3 -I TARGET/integration_release_remote.py stage --work TARGET --approval-sha256 EXACT_APPROVAL_SHA
python3 -I TARGET/integration_release_remote.py rehearse --work TARGET --approval-sha256 EXACT_APPROVAL_SHA
python3 -I TARGET/integration_release_remote.py deploy --work TARGET --approval-sha256 EXACT_APPROVAL_SHA
python3 -I TARGET/integration_release_remote.py final --work TARGET --approval-sha256 EXACT_APPROVAL_SHA
```

Capture scope JSON: `schemaVersion=sikkerheit-integration-capture-v1`, `approved=true`, targetRoot/project/hostname/work, previousImageId, appContainerId и dbContainerId. Это разрешение только на read-only capture; не на stop/load/migration/deploy.

`stage` проверяет весь untaged OCI graph, manifest и config digest отдельно. После load native image ID привязывается к одному из этих двух проверенных digests, RootFS и полному publish inventory. Единственный собственный inspection container не запускается, network=none; удаляется по CID/name/owner label, без force. Image с foreign tags/неучтёнными members/implicit volumes отвергается.

`rehearse` кратко останавливает только точный прежний app CID под maintenance lock, получает свежий dump и private state archive с файлами/режимами/UID/GID/readback, восстанавливает отдельную собственную БД и проигрывает недостающие точные SQL. Сравниваются старые business rows SHA-256, old-column projections и полный target schema inventory. Прежний app запускается только при неизменной live migration history/CID. БД копии удаляется по сохранённым OID/owner; чужая или неизвестная БД не удаляется.

`databaseOwner` закрепляется отдельно от имени migration connection role и сверяется с live `pg_database` до stop. Копия создаётся с этим `--owner`: это сохраняет разрешение `pg_database_owner` на public schema при `SET ROLE` rehearsal. Значение postgres по умолчанию не подставляется. Исходные неудачные receipts сохраняются; повтор использует новый artifact target/capture/approval/nonce.

`deploy` снова получает свежий quiescent backup и rehearsal, затем запускает native `migrate` exact image. До старта нового app требуются все закреплённые applied hashes по порядку, неизменные старые row hashes и schema equality с rehearsal. Company operator сохраняет cutoff/scope и получает только тот же image и закреплённую дельту окружения; итоговые Compose/env/mounts/neighbors/protected hashes/policies/portal/DLL сверяются. Дельта окружения (`ENV_DELTA`): `ExternalChecks__Managed__Enabled=false`, `BrowserVersion__Enabled=false`, с 4 ноября ещё `Assurance__Enabled=true` — ежечасная оценка загрузок бэкапов и каталога AD; без `Assurance__Customers` она читает только организации с ключом загрузки и не обращается наружу.

`emergency` — отдельный разрешённый вызов. Он допускает только тот же современный image с выключенными managed/vendor execution, полную закреплённую history и сохранённый successful migration-preservation receipt. Старый image, live DB restore, повтор неизвестной/частичной миграции и автоматическая очистка state отсутствуют. При partial migration/timeout/mismatch app остаётся остановленным для решения root; requests с неизвестным исходом не повторяются автоматически.

Backup является same-VPS копией с проверенным restore/rehearsal. Это не offsite/disaster proof и не автоматическое разрешение восстановить live БД после новых ACK. Политика WIN-025 меняется отдельной явно согласованной фазой только после server acceptance. Physical MSI/identity/four-hour observer не запускаются этим контроллером.

Перезакрепление 2026-11-02: `prepare_integration_release.py` закреплён на образ `a7561f77…a25d` (исходник `a2b49fa`), протокол — [2026-11-02-integrations-release.md](../../docs/reports/2026-11-02-integrations-release.md). Живая compose-конфигурация уже содержит overlay `atera-stopat-20261101/compose.stopat.json`; контроллер берёт команду из labels контейнера и добавляет свой overlay последним, поэтому дата остановки импорта Atera сохраняется.

Проверки: `python3 -I -m unittest discover -s tools/pilot/tests -p 'test_integration_release*.py'`. Синтетические unit/model tests не заменяют native capture, rehearsal и acceptance конкретного VPS.

Миграции 2026-11-04: реестр дополнен 0023 (ключи загрузки и бэкапы), 0024 (ревизия) и 0025 (каталог AD). На test VPS применены 22; `rehearse` проигрывает три недостающие SQL на копии, `deploy` — на живой БД после свежего backup и повторной репетиции. Новые миграции создают только новые таблицы и функции, плюс колонку `revision.summaries` (`revision` создаётся в 0024), так что строки старых таблиц и их схема сверяются как раньше. Число миграций в `inventory`, проверке архива и receipts берётся из реестра, а не задаётся литералом.

Миграции 2026-11-08: реестр дополнен 0026 (удаляет задания закрытой сводки Teams), 0027 (встроенный шаблон «Kjerne» в библиотеке) и 0028 (состав отчёта, шаблоны отчётов). На test VPS применены 25. 0026 и 0027 меняют строки старых таблиц, поэтому сверка «старые строки неизменны» читает `job`, `policy_template` и `policy_template_revision` без ровно этих строк (`REVIEWED_ROW_CHANGES`) и до, и после миграций, на копии и на живой БД; всё остальное в этих таблицах и все прочие таблицы сверяются как раньше. 0028 только добавляет колонки и меняет ограничения `report`; сравниваются старые колонки. Дельта окружения с 8 ноября включает `AteraInventory__StopAt=''`: площадка постоянная, импорт Atera без даты остановки.

Перезакрепление 2026-11-08: `prepare_integration_release.py` закреплён на образ `47318e83…67f5` (исходник `59d54a1`, обновление apt в `infra/vps/Dockerfile`), публикация 161 файл, протокол — [2026-11-08-portal-release.md](../../docs/reports/2026-11-08-portal-release.md).

Второй выпуск 2026-11-08: `prepare_integration_release.py` закреплён на образ `de41d360…78af` (исправления после просмотра портала, миграций нет), публикация 161 файл; протокол тот же.

Выпуск 2026-11-09: `prepare_integration_release.py` закреплён на образ `d2815cfa…2228` (снимок отчёта v10, миграций нет), публикация 161 файл.

Выпуск 2026-11-25: `prepare_integration_release.py` закреплён на образ `888ec139…53f8` (автоматический месячный отчёт, база .NET `aspnet:10.0.15-noble` из-за трёх high CVE 10.0.14, миграций нет), публикация 161 файл; протокол — [2026-11-25-monthly-report-release.md](../../docs/reports/2026-11-25-monthly-report-release.md).

Второй выпуск 2026-11-25: `prepare_integration_release.py` закреплён на образ `db7b1b91…01fa8` (снимок отчёта v11, миграций нет), публикация 161 файл; протокол тот же.

Выпуск 2026-11-30: `prepare_integration_release.py` закреплён на образ `2064a992…512b0d` (снимок отчёта v12, блок «Hva vi sjekker», миграций нет), публикация 161 файл; протокол — [2026-11-30-report-checklist-release.md](../../docs/reports/2026-11-30-report-checklist-release.md).

Второй выпуск 2026-11-30: `prepare_integration_release.py` закреплён на образ `1e58e90b…13fb2d` (подписи блока «Hva vi sjekker» в портале, сервис и API не менялись), публикация 161 файл; протокол тот же.

Третий выпуск 2026-11-30: `prepare_integration_release.py` закреплён на образ `b7b5d469…ff813c7` (стандартная политика, снимок отчёта v14, WIN-010 по подключённому tenant, миграций и изменений API нет; собранный и не выложенный `6f976d5e…` заменён), публикация 161 файл; протокол тот же.

Четвёртый выпуск 2026-11-30: `prepare_integration_release.py` закреплён на образ `2971ec1d…29c306` (стандартная политика v2: полный сбор не реже раза в 4 часа), публикация 161 файл; протокол тот же.

Выпуск 2026-12-01: `prepare_integration_release.py` закреплён на образ `902bd067…6cffdb0` (стандартный отчёт без шаблонов в портале, react-router 8.5.1), публикация 158 файлов; протокол тот же.

Выпуск 2026-12-01b: `prepare_integration_release.py` закреплён на образ `db46fe89…dfda5d0` (автоматические источники SYS-003, SYS-009, SYS-004, WIN-016), публикация 155 файлов; протокол тот же.

Выпуск 2026-12-01c: `prepare_integration_release.py` закреплён на образ `f32a525e…` (чистка портала), публикация 137 файлов; протокол тот же.
