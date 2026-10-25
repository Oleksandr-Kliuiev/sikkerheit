# Развёртывание внутреннего M365-пилота на существующем VPS

**Обновление 2026-10-22:** владелец разрешил выполнение; этот кандидат, миграции, одна A запись и оба proxy diffs применены. [Протокол развёртывания и текущие ограничения](../reports/2026-10-22-company-m365-deployment.md). Портал доступен по HTTPS с выключенными Jobs/Scheduler, ожидает вход/MFA владельца. Разделы ниже сохраняют исходный план и baseline до выполнения; их «не применено» не является текущим статусом.

Подготовлено 2026-10-22 по фактическому чтению через `ssh vardahei-vps`. **Это план, изменения на сервере не применены.** Область — портал и M365 tenant компании; исходные решения и приёмка — [company-m365-pilot.md](company-m365-pilot.md). Снимок инфраструктуры и проверки — [протокол](../reports/2026-10-22-vps-deployment-readonly.md).

## 1. Проверенное размещение

| Компонент | Фактическое состояние → предложение |
| --- | --- |
| VPS | 179.198.210.22, srv2003058, Linux x86_64, 2 CPU, RAM 7935 MiB; available 5552 MiB, свободно около 77.9 GiB на момент снимка |
| Существующий proxy | atlas-edge-caddy-1, Caddy 2.10.2, Compose atlas-edge; 80/443 TCP и 443 UDP уже опубликованы |
| Текущая сеть Caddy | atlas_edge, 172.16.2.4/24, gateway 172.16.2.1 |
| Конфигурация proxy | /etc/atlas-edge/Caddyfile → /etc/caddy/Caddyfile:ro; /opt/atlas/deploy/edge.compose.yaml |
| Sikkerheit | Project sikkerheit-test, private root /srv/sikkerheit-test; старые deployment files /opt/sikkerheit |
| БД | sikkerheit-test-db-1 healthy, internal сеть sikkerheit-test_database, 172.16.5.2; порты на хост не опубликованы; прикладных таблиц нет |
| Приложение | Контейнер отсутствует; старый и новый app images на VPS отсутствуют. Нужен перенос подготовленного локального кандидата |
| Новая сеть | sikkerheit-test_outbound пока отсутствует; создать штатным Sikkerheit Compose с 172.30.42.0/24, gateway .1, dynamic pool .128/25 |
| Новый путь запроса | sikkerheit.vardahei.tech → тот же Caddy, дополнительный IP 172.30.42.2 → app 172.30.42.3:8080 |
| Ограничения app | UID 1654, read-only rootfs, 0.75 CPU / 1 GiB, host port только 127.0.0.1:18080; доверенный proxy только 172.30.42.2 |

Сеть 172.30.42.0/24 не пересекается с сетями/маршрутами, видимыми в данном снимке. Это не постоянная гарантия: перед применением повторить проверку. 0.75 CPU / 1 GiB — ограничения контейнера, не зарезервированные ресурсы; текущий свободный объём позволяет небольшой пилот, нагрузку надо наблюдать. Общий VPS/Docker root остаётся границей доверия принятой модели software keys.

## 2. Конкретные изменения proxy

Комплект [infra/vps/plans/company-m365-20261022](../../infra/vps/plans/company-m365-20261022/):

- [Caddyfile.patch](../../infra/vps/plans/company-m365-20261022/Caddyfile.patch) — дописать один site block после последнего существующего сайта. Восемь текущих virtual hosts и общие настройки сохраняются.
- [edge.compose.yaml.patch](../../infra/vps/plans/company-m365-20261022/edge.compose.yaml.patch) — добавить только external network sikkerheit-test_outbound и static attachment .2 к caddy; исходная edge сеть, image, порты и volumes сохраняются.
- [baseline-and-proposal.json](../../infra/vps/plans/company-m365-20261022/baseline-and-proposal.json) — hashes исходных/предложенных файлов, container ID, image и deployment identity; applied=false.
- [compose.deployment.json](../../infra/vps/plans/company-m365-20261022/compose.deployment.json) — сохранить три существующих абсолютных DB bind paths при использовании Compose из нового release directory.
- [deployment.env.example](../../infra/vps/plans/company-m365-20261022/deployment.env.example) — публичные параметры размещения, без credentials.

Portal block закрывает `/api/v1/agent*`, ограничивает тело 1 MB, отключает access log для OAuth URL и задаёт Host/HTTPS/реальный remote IP, удаляя X-Forwarded-Host. Agent hostname в diff отсутствует. Caddy не получает ни private root, ни DB network, ни сертификаты приложения.

Для дополнительной сети задан `gw_priority: -1`. При живом подключении использовать такой же `--gw-priority -1`, сохраняя текущий default gateway Caddy через atlas_edge. External network создаёт проект Sikkerheit; edge Compose её не создаёт и не удаляет. [Docker: подключение работающего контейнера](https://docs.docker.com/reference/cli/docker/network/connect/), [Compose gw_priority](https://docs.docker.com/reference/compose-file/services/#gw_priority).

**Не выполнять edge Compose up для первого подключения.** Изменение сети через Compose может пересоздать общий Caddy. Сохранить persistent diff для следующих обслуживаний, текущий контейнер подключить к сети отдельной операцией и выполнить graceful reload. Перед будущим пересозданием Caddy external network должна существовать. [Caddy reload](https://caddyserver.com/docs/command-line#caddy-reload) применяет конфигурацию через admin API без остановки сервера.

## 3. Артефакт и пути будущего размещения

Локальные исходники/образ уже подготовлены 21 октября. Новая сборка в этой проверке не выполнялась.

| Артефакт | Идентичность |
| --- | --- |
| Image tag | sikkerheit-vps:company-m365-pilot-20261021-candidate01 |
| Image ID | sha256:d278be1d65b94496ab221d20292369de8f615b17244763c7565f5a5dc099a1ac |
| image-candidate.tar.gz | SHA-256 774b0c5115014a76610ab0054a878347ee7023df8ee3776e2c6ff7ab782ce97e |
| source-candidate.tar.gz | SHA-256 22d68c998c7e7d133ec82af5ae912770e5c8ecccfc5beba0cf3c2181e850b032 |
| launch-final/bundle-manifest.json | SHA-256 d3d17f99e6a55405ec575029a59b4c72496a6b8d61e09313c3c78fe5b6e74af5 |
| Новый source release directory | /opt/sikkerheit/releases/company-m365-20261021-candidate01 |
| Новый artifact directory | /srv/sikkerheit-test-artifacts/company-m365-20261021-candidate01 |

Переносить только эти проверенные архивы, launch-final и подготовленные deployment proposals, не весь working tree или .dev. Source archive — 272 public inputs с per-file hashes; старые backup tools в /opt/sikkerheit/tools/vps не подменять неполным архивом. Новые tools чтения и этот план не входят в image, его identity остаётся прежней. Приватные материалы остаются в /srv/sikkerheit-test, vps-init повторно не запускать. Frozen Development Package 0.3.2 не пересобирать.

Новый source directory позволяет сохранить старые файлы. При этом существующий DB контейнер продолжает использовать /opt/sikkerheit/infra/vps/{postgres.conf,pg_hba.conf,init-db.sql}. Operational overlay сохраняет именно эти источники, чтобы новый путь Compose не менял описание DB mounts. Не выполнять общий up/down, up db, down -v, recreate DB или db-material. Для app использовать только up --no-deps --no-build; для maintenance — run --no-deps.

## 4. Условия, которые надо закрыть перед запуском

1. **Постоянный независимый журнал.** На VPS SecurityLog endpoint не настроен и runtime credential files отсутствуют. Нужны выбранный backend, scoped writer/recovery identities, ротация и независимый administrator. Предыдущий AWS synthetic test и удалённые временные credentials не являются runtime настройкой. Возможные расходы отдельно согласовать; не менять journalQualified вручную.
2. **Offsite/escrow/восстановление.** backup-credentials/config.json отсутствует: текущий backup.py использует локальный repository. Последний verified backup старше 26 часов; timer не установлен. Согласовать offsite реальных DB/keys/config, отдельное хранение Restic password и доступ к точным release artifacts. Выполнить verified snapshot и независимое восстановление/replay в изолированной среде. БД сейчас пустая: это не полноценная проверка восстановления данных после первого живого сбора.
3. **Изменения этого плана.** Разрешение на перенос image, конфигурацию runtime, миграции, запуск app, одну DNS запись и два proxy diffs. Текущий запрос разрешает только подготовку и чтение.
4. **Entra и вход.** Company IDs и software-key acceptance на VPS совпадают с подготовкой. Сверить существующие apps/шесть grants в Entra, выполнить вход/MFA владельцем. Новые Graph grants не требуются. Роли техника/Reader проверять на согласованных существующих пользователях.

Не ослаблять startup/restore/S3/MFA gates для демонстрации портала. Уже принятые software keys и tenant компании повторно не согласовывать. Если понадобится новая платная услуга или credential change — сначала конкретное решение владельца.

## 5. Порядок будущего исполнения

Ниже команды для согласованного окна, **сейчас не выполнены**. При любом несовпадении baseline или непрохождении gate остановиться и обновить diff.

### A. Baseline и перенос

1. Повторить оба read-only снимка из tools/pilot через ssh vardahei-vps; сохранить hashes Caddyfile/edge Compose, ID/StartedAt/сети/ports всех соседних контейнеров и runtime Caddy JSON. Сверить исходные hashes с baseline-and-proposal.json; сопоставить файл с текущим GET Caddy admin config. Не применять старый diff к изменившемуся файлу.
2. Создать только новые release/artifact directories, перенести архивы/launch/proposals и сверить SHA-256 на VPS. Проверить per-file source/bundle manifests до использования. Сохранить private копию исходных proxy файлов, runtime config и deployment state для отката.
3. Загрузить image archive через docker load; сверить docker image inspect ID, linux/amd64 и tag. Не строить образ на общем VPS и не делать pull latest. Использовать deployment.env.example как отдельный публичный deployment.env нового artifact directory; старый operator.env остаётся историческим.
4. Настроить только согласованные private runtime/offsite параметры, file ownership/permissions. Проверить отсутствие дополнительных AgentHosts, точные KnownProxies/PortalHosts, отсутствие owner/recovery credentials в app и срок сертификатов. Внести accepted runtime значения приватно; в Git/чат secrets не копировать.
5. Сделать свежий snapshot до миграций, проверить check --read-data, age и восстановление с ключами. Точные image/source/launch/proxy proposals также сохранить в согласованном recovery storage.

### B. Compose, миграции, закрытый backend

Пути после будущего переноса:

```bash
release=/opt/sikkerheit/releases/company-m365-20261021-candidate01
artifacts=/srv/sikkerheit-test-artifacts/company-m365-20261021-candidate01
stage=closed

dcp() {
  docker compose --env-file "$artifacts/deployment.env" --project-name sikkerheit-test \
    --file "$release/infra/vps/compose.yml" \
    --file "$release/infra/vps/compose.hostinger-test.yml" \
    --file "$artifacts/compose.deployment.json" \
    --file "$artifacts/launch-final/compose.company-m365.$stage.json" "$@"
}
```

Выбирать ровно один stage overlay последним. Полный rendered config хранить приватно; прежде сверить его с фактическими private settings.

```bash
dcp config --quiet
dcp run --rm --no-deps app check-configuration
dcp run --rm --no-deps migrate
dcp up --detach --no-deps --no-build app
```

Maintenance container получает owner connection только в migrate; web — только sikkerheit_app. Миграции 0001…0007 встроены в новый image, applied scripts неизменяемы. Сейчас на VPS файлов 0001…0004, их hashes совпадают с кандидатом, но прикладная схема не применена вообще: нужны все семь, а не только 0005…0007. После migrate проверить migration checksums, FORCE RLS, роль app без ownership/BYPASSRLS/owner membership, TLS VerifyFull и /ready. Проверять backend через loopback с `Host: sikkerheit.vardahei.tech`; /ready вызывает живую проверку S3 и Data Protection. До готовности не добавлять публичный маршрут.

Эти команды могут впервые создать sikkerheit-test_outbound; после создания проверить фактический IPAM/dynamic pool, app .3 и отсутствие пересечений заново. DB и соседние контейнеры не пересоздавать. Jobs=false / Scheduler=false сохраняются.

### C. DNS и действующий Caddy

Авторитетные NS byte.dns-parking.com / pixel.dns-parking.com 22 октября вернули NXDOMAIN для portal A/AAAA/CNAME/CAA; у vardahei.tech CAA answer пустой. Перед изменением проверить повторно, включая актуальную политику CAA и весь применимый путь DNS. Предложение — **одна A запись** sikkerheit → 179.198.210.22, TTL 300; AAAA/CNAME не добавлять. NS, firewall/80/443 и agent hostname не менять. TTL 300 не отменяет прежнее negative caching.

После разрешения и готового backend:

1. Применить ровно edge.compose.yaml.patch к прежнему файлу, предварительно проверив baseline hash. Это persistent описание сети; edge Compose up не запускать.
2. Подключить существующий контейнер к уже созданной сети, сохранив его исходную сеть/ID:

```bash
docker network connect --ip 172.30.42.2 --gw-priority -1 \
  sikkerheit-test_outbound atlas-edge-caddy-1
```

3. Проверить обе сети, сохранность default route через atlas_edge, доступ из Caddy к app и /ready с правильным Host. Не подключать Caddy к sikkerheit-test_database.
4. Сформировать полный предложенный Caddyfile из свежего baseline + точного patch; проверить caddy validate тем же 2.10.2 до установки. **Caddyfile смонтирован отдельным bind-файлом:** обновлять содержимое существующего файла с сохранением inode/permissions после private backup. Atomic rename/замена inode может оставить текущему контейнеру старый файл. Затем сравнить hashes файла на хосте и /etc/caddy/Caddyfile внутри Caddy. Не форматировать весь старый файл.
5. Создать согласованную A запись и проверить оба NS/public resolver/IP, отсутствие конфликтующих AAAA/CNAME и возможность ACME. Применить конфигурацию:

```bash
docker exec atlas-edge-caddy-1 caddy reload \
  --config /etc/caddy/Caddyfile --adapter caddyfile
```

6. Проверить HTTPS certificate/hostname, редирект HTTP→HTTPS, /health, защищённый API без входа, реальный MFA/роли/CSRF, /api/v1/agent*→404 и обработку поддельных forwarded headers. Не печатать OAuth query strings/cookies в evidence. Сравнить runtime Caddy JSON и прежние маршруты; проверить прежние сайты согласованными read-only HTTP запросами. ID/StartedAt Caddy и соседних контейнеров должны сохраниться.

Если network connect уже применён, повторное подключение не выполнять вслепую: сначала inspect и сверка IP/gateway priority. При изменении текущего baseline новое окно требует нового diff.

### D. Tenant и один сбор

1. Jobs закрыты: создать организацию через Portal API и сразу применить подготовленную начальную policy (M365-001…006 informational, WIN-011 sentinel), получить server-assigned organizationId. Не использовать tenant ID вместо organizationId и не seed SQL вручную.
2. Пройти consent/verify компании с allowCompanyTenant=true по существующей инструкции. Проверить ровно шесть текущих read-only Graph grants и фактический tenant.
3. Проверить, что нет другой активной организации/чужих pending jobs. Установить `stage=manual`, выполнить только `dcp up --detach --no-deps --no-build app`; запустить один collection run с подготовленным idempotency key. Scheduler остаётся false. Сверить факты с Entra; unknown/unsupported не заменять pass.
4. Проверить свежий offsite backup уже реальных данных и независимое восстановление/replay. Затем — приёмка владельцем, assessed policy, alert recipient и отдельное решение о scheduled stage. Первую недельную приёмку проводить по реально наблюдавшемуся периоду.
5. До scheduled установить согласованный backup service/timer: текущие templates ссылаются на отсутствующий старый image. В отдельной подготовленной копии unit заменить SIKKERHEIT_IMAGE на проверенный candidate, сохранить ограничения и пути существующих backup tools/Restic. Сначала ручной verified offsite backup/check и проверка restart app с тем же stage, затем timer 02:00 UTC и мониторинг возраста <26 h. Учитывать краткую остановку только Sikkerheit app при consistent backup. Templates автоматически не устанавливать.

## 6. Остановка и откат

- До публичного открытия: остановить только sikkerheit-test app; DB/private files/evidence сохранить. Старого app image на VPS нет, поэтому «вернуть прежний тег» не является рабочим откатом.
- Если новый сайт мешает proxy: восстановить только исходный Caddyfile из private backup с сохранением inode, сверить container-visible hash и сделать caddy reload. Если были последующие чужие изменения, удалить только свой блок из свежего файла, не заменять весь файл старой копией.
- После удаления маршрута отсоединить только sikkerheit-test_outbound от Caddy и вернуть соответствующий persistent network diff, сохранив atlas_edge. При появлении чужих изменений снимать только собственное добавление. Сеть/DB volumes автоматически не удалять.
- Если создана DNS запись, решение о её удалении/замене выполнять только для этой записи после проверки ID/current value; учитывать DNS cache. Общую зону/NS не откатывать.
- После миграций не запускать старое приложение на несовместимой схеме. Для возврата DB требуется отдельный isolated restore + journal replay + review gate; не применять down migrations или старый dump в работающую БД. В первом пилоте практическая безопасная остановка — app stopped и прежний proxy, а не потеря накопленных данных.

## 7. Что подтверждено подготовкой

Полные baseline/proposed Caddyfiles проходят локальный Caddy 2.10.2 adapt/validate в контейнерах без сети и published ports. Исходный adapted JSON равен реальному GET /config/ действующего Caddy. Все восемь прежних host routes семантически сохранены; adapter лишь перенумеровал внутреннюю группу admin route group10→group11, сохранив её связи. Logging и общие server settings совпадают. Новый host ровно один.

Edge Compose и все три стадии Sikkerheit разобраны Docker Compose; проверены mounts, networks, gateway priority, image, loopback port, DB isolation и закрытые функции. Это статическая/конфигурационная проверка: live TLS/ACME, доступность backend и непрерывность работы сайтов после будущего изменения пока не доказаны. Во время этой работы не было deploy, reload, DNS edits, network connect, миграций, timer install, cloud credentials/permissions или платной активации.
