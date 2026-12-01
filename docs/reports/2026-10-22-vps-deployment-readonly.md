# VPS: проверка только чтением и точный deployment diff — 2026-10-22

## Результат

Профиль **ssh vardahei-vps работает**, использует существующий ключ id_ed25519_vps и адрес 179.198.210.22. StrictHostKeyChecking=yes и BatchMode=yes сохранены. Предыдущая проверка через root@IP не выбирала этот SSH identity: вывод о необходимости восстановить доступ был ошибочным. Настройки SSH/ключи не менялись, доступ владельца для повторного подключения не требуется.

Подготовлены [план](../dev/company-m365-vps-deployment-plan.md), [Caddy diff](../../infra/vps/plans/company-m365-20261022/Caddyfile.patch), [edge Compose diff](../../infra/vps/plans/company-m365-20261022/edge.compose.yaml.patch), baseline/proposal hashes и operational overlay. **На VPS ничего не развёрнуто и конфигурация не применена.**

Полный baseline: 07:33:00 UTC / 09:33 Europe/Oslo; итоговый readback: 07:45:09 UTC / 09:45. Чтение выполнено через SSH, без Hostinger API. Hostinger skill прочитан; callable Hostinger tools/зарегистрированные scoped servers в этой сессии отсутствуют. Plugin setup/OAuth/локальную MCP-конфигурацию не меняли: указанный владельцем SSH позволяет выполнить весь запрос.

## Фактическая инфраструктура

| Область | Проверенный результат |
| --- | --- |
| Сервер | srv2003058, Linux x86_64, 2 CPU, 7935 MiB RAM, available 5552 MiB; free disk 83 662 049 280 bytes (~77.9 GiB) в baseline, swap нет |
| Docker / Compose | 29.8.1 / 5.5.1 |
| Контейнеры | 26 всего, 24 running; sikkerheit-test-db-material-1 завершён штатно; kartlegging-app-1 уже exited/unhealthy до проверки |
| Общий proxy | atlas-edge-caddy-1, Caddy 2.10.2, linux/amd64, Compose project atlas-edge |
| Caddy сеть | Только atlas_edge, 172.16.2.4, gateway 172.16.2.1; порты 80/443 TCP и 443 UDP |
| Caddy mounts | Single-file /etc/atlas-edge/Caddyfile → /etc/caddy/Caddyfile:ro; отдельные прежние caddy_data/caddy_config volumes |
| Runtime config | GET localhost:2019/config/ внутри Caddy доступен; совпадает с локально adapted текущим Caddyfile |
| Sikkerheit DB | Healthy, только internal sikkerheit-test_database, 172.16.5.2; опубликованных DB ports нет, прикладных tables в public/app — 0 |
| DB roles | sikkerheit_app/owner без superuser, BYPASSRLS, CREATEDB, CREATEROLE. Полная FORCE RLS/ownership приёмка нужна после миграций |
| App images | Ни hostinger-test-20261018, ни новый company candidate на VPS не найдены. App контейнера нет |
| Новая proxy сеть | sikkerheit-test_outbound пока отсутствует; 172.30.42.0/24 не пересекается с текущими Docker IPAM/host routes |
| Private config | Hosting=Vps, AllowSoftwareKeys=true; tenant и обе client IDs совпадают с планом; KnownProxies ровно [172.30.42.2], PortalHosts ровно [sikkerheit.vardahei.tech], AgentHosts ровно [disabled.invalid] |
| Закрытые функции | Jobs=false, DevelopmentLogin=false, MigrateOnStart=false; Scheduler/новые modules в старом private JSON явно не заданы, поэтому применяются явные stage overrides кандидата |
| Журнал | Endpoint не настроен, named runtime access/secret key files отсутствуют |
| Backup | status=verified, возраст к окончанию 84.14 h, проверку <26 h не проходит. backup-credentials/config.json отсутствует: штатный default — локальный Restic repository. Password file присутствует, значение не читалось |
| Backup timer | service и timer sikkerheit-test-backup не установлены (LoadState=not-found); scheduled timers 0 |
| DNS | Оба authoritative NS byte.dns-parking.com/pixel.dns-parking.com: portal A/AAAA/CNAME/CAA NXDOMAIN; vardahei.tech CAA NOERROR с пустым answer. Записей не создавали |

В старом checkout есть только migrations 0001…0004: hashes совпадают с текущим кандидатом. БД пустая, поэтому при будущем согласованном migrate выполняются все семь embedded migrations кандидата. Состояние пустой схемы не доказывает работающую RLS на прикладных таблицах.

## Минимальный diff и применение в будущем

Добавляется один portal site block с upstream 172.30.42.3:8080 и запретом agent paths. В edge Compose появляется один additional external network attachment .2 с gw_priority=-1. Нет изменения прежних сайтов, портов, mounts, image или volumes.

Для сохранения работающего Caddy план использует будущий docker network connect с отрицательным gateway priority и caddy reload. Edge Compose up/recreate не предлагается для первого подключения. Учтён single-file bind: Caddyfile обновляется с сохранением inode, иначе текущий контейнер может видеть старый файл. Доступ к DB network и private material Caddy не получает.

| Файл | Исходный SHA-256 | Предложенный SHA-256 |
| --- | --- | --- |
| /etc/atlas-edge/Caddyfile | bfb3df7e924b22ea884f97660d51348028bc8072789ca529a17a36c412252013 | 015f466f9808d30e4abec6580610d54178762975229ac8b4422fbba517174207 |
| /opt/atlas/deploy/edge.compose.yaml | 3501618e889c223fc9649a818cb7dae4b92dc26fcddb21ac8e12aa4820c0f276 | 32f627887819e20063a3e97cffa627e85137ceb642302c9d45961835d749b565 |

Перед применением обязательны свежие hashes/readback: этот diff не следует автоматически переносить на изменившийся общий сервер. При новых чужих изменениях откат должен снимать собственные additions, сохраняя чужие изменения.

## Локальная проверка подготовленных файлов

- Оба полных Caddyfile: adapt и validate успешны в локальном Caddy 2.10.2, без сети/published ports, с временными /data,/config,/tmp. Это ARM64 validator на Mac; VPS Caddy AMD64, версия та же. VPS validator/reload не запускался.
- Исходный adapted JSON в точности равен live Caddy admin GET /config/. Восемь прежних host routes сохранены семантически; admin group10→group11 — служебная перенумерация adapter, связи группы сохранены. Logging и общие HTTP server settings совпадают, добавлен ровно один host.
- Первое строгое JSON-сравнение выявило перенумерацию группы Caddy и null→{} в Compose default attachment. После проверки этих эквивалентностей нормализованное сравнение проходит. Это не изменение маршрута/исходной сети.
- Caddy validate предупреждает об избыточном явном X-Forwarded-For (сохранено по принятой proxy-модели) и о прежнем форматировании shared Caddyfile. Общий файл ради formatter не переписывается.
- Edge Compose и closed/manual/scheduled Compose валидны. Проверены unchanged ports/mounts/volumes, explicit gateway priority, app UID/read-only/loopback, closed integrations, DB isolation и сохранение трёх старых DB bind source paths через operational overlay.
- Оба patches применены к отдельной локальной temporary копии baseline через git apply --check/apply, результаты побайтно совпадают с предложенными SHA-256.
- Hashes локальных image/source/SBOM archives от 21 октября повторно подтверждены; base Compose/Hostinger overlay и три PostgreSQL static files совпадают с VPS. Python tools/pilot проходят AST parsing. Source text и whitespace checks выполнены отдельно.

Новые unit/integration/E2E suites не добавлялись и не запускались. Сеть/ACME/backend не запускались для демонстрации: локальная конфигурационная проверка не доказывает будущую доступность или непрерывность работы сайтов при применении.

## Сохранность VPS

Повторный read-only снимок подтвердил:

- те же 26 container names/IDs/images/StartedAt/status/health/restart counts/port bindings/network attachments;
- неизменные все Docker networks/IPAM/members и runtime JSON Caddy;
- прежние hashes Caddyfile, edge Compose, обоих Sikkerheit Compose files и private appsettings;
- ту же пустую прикладную схему; app/jobs/timer по-прежнему не запущены.

Выполнялись чтение файлов/metadata, Docker inspect/ps/stats, Caddy version/admin GET, systemd show/list, SQL schema/role metadata в BEGIN READ ONLY … ROLLBACK, DNS queries. Не было remote file writes, docker run/up/load/connect, reload/restart, migrate/backup/restore, DNS changes, cloud credentials/grants, paid activation или запросов к приложениям соседних проектов. SSH/системные audit/activity logs могут штатно фиксировать чтение.

Private evidence только локально в `.dev/company-m365-deployment-20261022/` (directory 0700, raw snapshots 0600): `vps-state.{before,after}.private.json`, `sikkerheit-state.{before,after}.json`, `supplemental-state.json`, `noninterference.json`, `dns-authoritative.json`, `caddy-validation.json`, `compose-validation.json`, `patch-validation.json`, private полные конфигурации/логи. В tracked proposals только минимальные patches и публичные параметры, секреты не копировались в документы.

## Оставшиеся решения и границы

Для запуска нужны постоянная модель доступа к независимому журналу, offsite backup/password escrow/restore, разрешение конкретного deployment/DNS/proxy diff и интерактивный вход/MFA владельцем. Техник/alert recipient и scheduled stage — после одного ручного сбора и сверки результатов. Acronis отложен, software keys уже приняты, шесть существующих Graph grants расширять не требуется. SSH больше не blocker.

Изменены только локальные tools/docs/proposals; активные service исходники и frozen 0.3.2 artifacts не менялись. Commit/push/tag/publish/build_package.py не выполнялись. G1/G2 и реальный M365-пилот не объявлены пройденными.
