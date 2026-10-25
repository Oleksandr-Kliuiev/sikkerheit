# Независимый журнал и offsite backup внутреннего пилота — 2026-10-22

Владелец разрешил отдельный AWS bucket и ограниченные доступы для 14-дневного пилота без новых платных подписок. [Эксплуатация и границы](../dev/company-storage-pilot.md).

## Выполнено

- Новый AWS bucket `sikkerheit-company-pilot-journal-20261022-926804199556`, eu-north-1: все public access blocks, BucketOwnerEnforced, AES256, versioning, default COMPLIANCE 30 дней, lifecycle current 45 / noncurrent 1 день. Старый test bucket не менялся.
- Два API-only IAM пользователя с равными inline policy/permissions boundary: writer до **2026-11-05 08:37:31 UTC**, read-only recovery до **2026-12-31 08:37:31 UTC**. Scope только новый bucket; explicit deny вне scope/после срока, writer/recovery без удаления. Owner CLI logout exit 0 после завершения настройки.
- Production `S3SecurityLog`: synthetic append → HEAD checksum/retention/version → version-aware replay; duplicate PUT получил 412. Отдельный read-only key восстановил запись на Mac. Компания/Graph данные в qualification record не использовались. Одна synthetic запись хранится по COMPLIANCE.
- Fresh policy+boundary IAM custom simulation подтверждает разрешённые операции, deny удаления, другой bucket и всех действий после cutoff. Principal simulator в managed Free account отдаёт `AllowedByOrganizations=false` даже для работающих S3 операций: его отрицательный результат не выдан за доказательство фактического отказа. Live COMPLIANCE delete с отдельной разрешающей ролью в новом bucket не повторялся; предыдущая квалификация backend от 19 октября остаётся отдельным историческим доказательством.
- B2 созданы ровно writer/recovery/metadata monitor. Writer/recovery — один existing bucket и новый prefix; monitor — account-wide metadata для полного inventory. Scope/expiry каждого проверены независимой авторизацией. Master вводился владельцем только в локальную форму, не сохранён, не передан VPS. Форма закрыта, helper остановлен. При первых двух неудачных отправках создание ключей не начиналось: исправлены single-thread blocking и `no-referrer`/Origin на POST, добавлены token и безопасный browser preflight.
- В VPS runtime установлены AWS writer files root:1654/0440 вместо двух нулевых placeholders; в private config изменён только `SecurityLog.S3`. Исходный config и backup script сохранены отдельно. B2 writer/monitor и AWS writer для проверки Free plan — root/0600. Recovery identities только Mac. Web/jobs выключены.
- Перед backup реализован fail-closed guard: ACTIVE FREE, ≥$90 credits, срок Free plan покрывает recovery tail; полный размер всех B2 версий, запрет unfinished uploads, запас загрузки и ограничения payload/repository. Включены ежедневный backup, watch каждые 15 минут и точный end timer, все только для `sikkerheit-test`.

## Первая настоящая внешняя копия

| Поле | Проверенный результат |
| --- | --- |
| Snapshot | `faa35b63aedee92ba6ee1e346f19fa836838cab07c6348cbb16ae3ea2e5da0ad` |
| Restore point | `2026-10-22T09:13:38.807465Z` |
| Backup complete/full read-data check | `2026-10-22T09:13:45.515882Z`, verified |
| Offsite | B2 `sikkerheit-test-backup-20261018/company-m365-pilot-20261022/` |
| Read-only download | 6 pinned versions, 29,482 bytes; без VPS/cloud writes |
| Offline restore | 5 фаз exit 0, сеть выключена, 27 файлов совпали с payload manifest |
| Реальный дамп | Успешно импортирован в одноразовый offline PostgreSQL 17; 0 application tables, как в исходной predeployment БД |
| Ключ к копии | Existing dedicated pilot password отдельно сохранён на Mac; не lab password, не входит в snapshot |

Restic 0.19.1 SHA-256 `20d4142678d0d95ec11a4759def1b73fd9190abc9ca19e4b62d067c0b387e639`. Offline runtime local image ID `sha256:d278be1d65b94496ab221d20292369de8f615b17244763c7565f5a5dc099a1ac`, PostgreSQL local ARM64 image ID `sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24`; `--pull=never`, сеть/порты не подключались, persistent PostgreSQL volume не создавался.

После backup/account-wide watch: 40 версий / 34,085 bytes суммарно в аккаунте; active pilot repository 29,482 bytes, unfinished 0, inventory 3 calls. Watch `healthy=true`, Result=success/ExecMainStatus=0. Следующий backup 2026-10-23 02:00 UTC; stop timer 2026-11-05 08:37:31 UTC. End stop не зависит от expiry B2 credential. Состояние FREE/ACTIVE и $100 credits подтверждено перед owner logout; Free plan expiry 2027-04-18T21:40:08.606Z. B2 caps/alerts оставлены прежними, платных переходов не было.

## Сохранность окружения

Baseline `2026-10-22T08:33:42Z` → final `2026-10-22T09:21:02Z`: 26/26 контейнеров с теми же ID/image/StartedAt/health/restarts/ports/networks; добавленных и изменённых контейнеров нет. Сети, common Caddy runtime/config и edge Compose, оба Sikkerheit Compose, DB roles и application relation count совпали. Это сравнение состояния, не функциональный тест соседних продуктов.

Исходный private appsettings SHA-256 `41420d17043fbf1a3e5b01cedfd2daa9024ab26debfaf1aafa881575e7c56b7e`; после изменения только S3 target — `9bf42035558b981db474a4164383d18f407b02f04f6fd5a1accff72f86209ca7`. Common Caddy SHA-256 `bfb3df7e924b22ea884f97660d51348028bc8072789ca529a17a36c412252013`, edge Compose `3501618e889c223fc9649a818cb7dae4b92dc26fcddb21ac8e12aa4820c0f276` неизменны.

## Изменения и проверки

Новые tools: `pilot_common.py`, `pilot_aws.py`, `pilot_b2.py`, `pilot_guard.py`, `pilot_watch.py`, `pilot_install.py`, `pilot_recovery.py`, `pilot_restore_database.py`, `pilot_permissions.py`, `PilotJournal/`. В `backup.py` добавлены pilot-only credentials/guards/size limits, запрет prune, возможность watch остановить app без загрузки истёкших repository credentials. VPS также получил existing standard-library `b2_preflight.py`.

`PilotJournal` build: 0 warnings/0 errors, новых production dependencies нет. Python AST 10 файлов, source-text lint и `git diff --check` проходят. Unit/integration/E2E suites не добавлялись и не запускались. Выполнены перечисленные реальные storage/recovery operations; systemd units прошли `systemd-analyze verify`. Локальная credential form успешно проверена реальным Chrome POST без ключей; полный responsive UI audit не выполнялся, форма временная и уже закрыта. Frozen package 0.3.2, Git commits/tags/push не изменялись.

## Private evidence и открытые гейты

Mac `.dev/company-storage-pilot-20261022/`: `pilot-plan.json`, `aws/` (scope/keys/qualification/simulation/logout), `b2/` (scope/keys/inventory), `recovery/` (material, pinned manifest, encrypted repository, offline-result, database-import-result), install results и baseline/final comparison. Credentials/password/private configs не публикуются в документах. VPS evidence `/srv/sikkerheit-test-artifacts/company-storage-pilot-20261022/`; statuses `/srv/sikkerheit-test/backups/`.

Первая копия доказывает offsite encryption/download/manifest и импорт настоящего **пустого** predeployment dump. Не выполнены restore заполненной прикладной БД, actual application replay после restore, проверка DP decrypt на recovered keys, post-M365 restore, внешний канал watch-оповещений и многодневное наблюдение. Writer текущие версии B2 может скрыть/перезаписать, но не удалить истории: первоначальные pinned versions сохранены вне VPS; автоматический поиск безопасной исторической точки после компрометации не квалифицирован. Production backup password/keys находятся на доверенном Mac, независимость от потери самого Mac требует отдельного escrow владельца.

Дальше: согласованный app/DNS/TLS/proxy deployment, Entra вход/MFA, реальный Graph сбор и полная приёмка/replay. G1/G2 остаются открытыми. На cutoff приложение/backup/watch остановятся без удаления cloud data; продление/cleanup требуют отдельного решения. Recovery до 31 декабря; retention tail покрыт. Acronis отложен.
