# Запуск Sikkerheit на VPS без инфраструктуры Azure

Рабочие исходники 0.3.3, профиль `Hosting:Profile=Vps`. Платные ресурсы не создаются этими файлами. Azure App Service, Azure PostgreSQL, Blob, Key Vault, Managed Identity и Azure Monitor для этого профиля не используются. Microsoft Entra и Graph нужны для входа сотрудников и проверок M365; это отдельная настройка Microsoft 365, а не аренда инфраструктуры Azure.

**Подготовка к развёртыванию не означает допуск пилота.** Сервер, DNS/TLS, независимое WORM-хранилище, offsite backup, реальные Entra-приложения и приёмка ещё нужны. [Локальные проверки и ограничения](../reports/2026-10-18-vps-preparation.md).

## Модель защиты и её границы

- Приложение работает непривилегированным UID/GID `1654`, образ read-only, capabilities сброшены, core dumps и .NET diagnostics отключены. Наружу его порт не публикуется: только `127.0.0.1:18080` для reverse proxy.
- PostgreSQL 17 находится в отдельной внутренней Docker-сети, без опубликованного порта. TCP — TLS `VerifyFull` с отдельным CA и SCRAM. `sikkerheit_app` не superuser, не владелец, без BYPASSRLS/CREATEROLE/CREATEDB. FORCE RLS остаётся включённым. `sikkerheit_owner` доступен только одноразовому контейнеру миграций.
- Секреты читаются из отдельных приватных файлов. В обычном app-контейнере нет owner-connection, ключа восстановления журнала, пароля Restic или сокета Docker. Никаких паролей в Compose environment, image layers или аргументах команд.
- Portal, Graph и Data Protection используют разные RSA 3072 сертификаты. PKCS#12 зашифрован; пароли находятся в отдельных файлах на read-only secret mounts. Data Protection keyring также зашифрован сертификатом и переживает рестарт. На Linux приватные сертификаты загружаются с `EphemeralKeySet`.
- Это **software keys**. Root сервера, доступ к Docker daemon или полный доступ к secret mounts позволяют получить ключи. Это не неэкспортируемый HSM. `Hosting:AllowSoftwareKeys` по умолчанию false; перед реальными данными владелец должен явно принять эту модель либо потребовать отдельный HSM-вариант. HSM-интеграция в этот профиль не входит.
- Журнал хранится отдельно от БД и VPS, в приватном S3-совместимом bucket с Object Lock **COMPLIANCE**, versioning и независимым администрированием. Записи создаются условно (`If-None-Match: *`), подписываются SigV4, имеют SHA-256 checksum, SSE AES256 и retention 30 суток. До подтверждения версии, retention и checksum ограничивающее действие не считается выполненным. При отказе журнала действие блокируется.
- Перед записью проверяются default lock, versioning, lifecycle и отсутствие публичных ACL. Replay читает версии, поэтому delete marker не скрывает сохранённую запись. Несколько версий одного имени или изменённое содержимое останавливают replay. Для восстановления выдаётся отдельный read-only ключ.
- Bucket на диске того же VPS не обеспечивает независимость от его root. Симулятор из `tools/vps/tests` годится только для тестов протокола. В реальной эксплуатации нужен другой доверенный контур хранения; поддержка S3 сама по себе не доказывает COMPLIANCE.

## 1. Подготовить сервер и адреса

Hostinger API и SSH к двум существующим VPS подтверждены: [проверка 2026-10-18](../reports/2026-10-18-hostinger-preflight.md). Владелец выбрал KVM 2 — `srv2003058.hstgr.cloud`, подтвердил адреса и разрешил [конкретный test-план](hostinger-test-plan.md). [Закрытая подготовка выполнена](../reports/2026-10-18-hostinger-test-preparation.md): ключи, отдельная DB и local backup проверены, web/jobs выключены. Там порты 80/443 уже занимает общий Caddy в Docker; пример Nginx ниже требует адаптации, а loopback хоста недоступен как `127.0.0.1` из этого контейнера. Общий proxy не менялся; подготовленный Caddy fragment пока только проверен. Конфигурацию соседних приложений не заменять.

Нужны поддерживаемый Linux, Docker Engine с Compose **2.33.1+** (`gw_priority`), Python 3.12+, Nginx, tar и **restic 0.19.1** или последующая проверенная совместимая версия. Restic — согласованная владельцем бесплатная зависимость; ставить из доверенного источника с проверкой опубликованной подписи/контрольной суммы. При обновлении повторить backup/restore drill. Сервису нужен только .NET runtime внутри образа.

Начальный профиль для проверки нагрузки: 2 vCPU, 4 GiB RAM, SSD с запасом под БД, plaintext staging одного backup и зашифрованный репозиторий. Это не измеренная гарантия ёмкости. У app и БД в Compose лимит по 1 GiB; Restic, Docker и ОС также требуют памяти. Размер диска выбирать по реальному объёму и срокам хранения. Диск/снимки VPS должны быть зашифрованы; пароль PKCS#12 рядом с PFX не защищает от полного чтения диска.

Подготовить `portal.<домен>` и, для P2, отдельный `agent.<домен>`. Открыть снаружи только HTTPS и ограниченный SSH; HTTP нужен для перенаправления/выдачи сертификата, если выбран соответствующий ACME challenge. PostgreSQL и 18080 снаружи закрыты. SSH по ключу, root/password login — по политике компании, NTP и обновления ОС обязательны. DNS, firewall и настройки SSH в этой работе не менялись.

В примерах checkout расположен в `/opt/sikkerheit`, приватные данные — `/srv/sikkerheit`. Сначала выбрать и проверить исходный коммит/образ; опубликованного VPS-релиза ещё нет. Собранный на Mac ARM64 образ не является x64-образом: для x64 VPS собрать на x64 либо выполнить отдельную проверку cross-build.

```bash
cd /opt/sikkerheit
docker build --file infra/vps/Dockerfile --tag sikkerheit-vps:0.3.3-candidate .
export SIKKERHEIT_ROOT=/srv/sikkerheit
export SIKKERHEIT_PROJECT=sikkerheit-vps
export SIKKERHEIT_IMAGE=sikkerheit-vps:0.3.3-candidate
```

Dockerfile фиксирует версии Node/SDK/runtime/PostgreSQL, restore использует lock-файлы. Теги базовых образов не равны immutable digest: для принятого выпуска зафиксировать OCI digest и хранить образ/исходники на весь срок восстановления, не полагаться на перезаписываемый тег. Секреты, `.dev`, bin/obj и node_modules исключены из build context. Образ и пакет 0.3.2 не публиковались и не пересобирались.

## 2. Создать новые ключи локально на сервере

Команда откажется от существующего каталога; она не создаёт Entra-приложения и не обращается в облако. Parent `/srv` должен существовать. Чтобы не получать ключи на диске разработчика, выполнить инициализацию непосредственно на целевом Linux:

```bash
sudo docker run --rm --network none --user 0:0 \
  --mount type=bind,src=/srv,dst=/srv \
  --entrypoint dotnet "$SIKKERHEIT_IMAGE" Sikkerheit.Host.dll vps-init /srv/sikkerheit
```

До копирования checkout убедиться, что `/srv/sikkerheit` не входит в него. Получатся приватные подкаталоги: `certificates`, `runtime-secrets`, `maintenance-secrets`, `db-secrets`, `restore-credentials`, `offline-material`, `backup-credentials`; данные — `files`, `dataprotection`, `backups`, настройки — `config`. Пароли не печатаются. Public certificates для регистрации — `config/portal.cer` и `config/graph.cer`.

Не повторять `vps-init` для обновления: это другая идентичность/ключи. CA БД живёт в `offline-material`; он не монтируется в app. TLS private key БД нужен PostgreSQL незашифрованным, хранится отдельно с ограниченными правами и попадает только в зашифрованный backup. Для продления TLS до истечения сертификата нужен сохранённый CA и отдельная проверенная процедура; не заменять TLS-режим на `Prefer`/`Disable`.

## 3. Настроить независимый журнал

Хранилище и аккаунт владелец выбирает отдельно, до расходов. Нужен отдельный bucket и отдельные credentials для runtime/restore. Его администратор не должен зависеть от доступа root к VPS. Включить versioning, private access/Public Access Block, SSE AES256, default Object Lock COMPLIANCE 30 дней и lifecycle из `infra/vps/s3/`. COMPLIANCE нельзя отменить для уже удерживаемых версий; на этапе лаборатории использовать только синтетические данные.

Файлы подготовлены как шаблоны, **не применены**:

- `object-lock.json`, `lifecycle.json` — retention 30 дней, current expiry 45 дней, noncurrent expiry 1 день после перехода в noncurrent. S3 lifecycle асинхронен; физическое удаление не гарантируется ровно в секунду 45-го дня.
- `runtime-policy.json`, `restore-policy.json` — разграничение прав. Заменить `BUCKET_NAME`, проверить, что у ключей нет других разрешающих ролей; restore не имеет Put/Delete.
- `bucket-policy.json` — отказ plaintext, записи без conditional create, неверного lock/encryption и retention вне установленного диапазона. Синтаксис и condition keys ориентированы на S3 API; каждый совместимый провайдер должен подтвердить их реальное применение. Это не автоматически переносимая IAM-политика любого продукта.

Перед пилотом реально проверить отказ перезаписи и удаления **каждым** ключом, сохранность записи для независимого владельца, запрет сокращения retention, невозможность скрыть версию delete marker и работу lifecycle. Не считать ответы HTTP-заголовков доказательством физической неизменяемости.

Внести `Endpoint`, `Region`, `Bucket` в `config/appsettings.vps.json`; endpoint — корневой HTTPS URL без path/query/userinfo, используемый клиентом в path-style. Данные runtime — в `runtime-secrets/SecurityLog__S3__AccessKey` и `...SecretKey`; read-only данные — в `restore-credentials/Restore__S3__AccessKey` и `...SecretKey`. Файлы редактировать локально, не передавать в чат и не добавлять в Git. В production журнал не переключается на локальную папку.

## 4. Подготовить Entra / Microsoft 365

Эти действия требуют доступа владельца и отдельно разрешённых изменений tenant. Их не выполняет `setup.sh` Azure: **его для VPS не запускать**.

Для выбранного Hostinger test владелец уже принял software keys и разрешил Entra setup; обе регистрации [созданы и проверены](../reports/2026-10-18-vps-entra.md), IDs записаны на VPS. Повторно создавать приложения или спрашивать это разрешение не нужно. Operator tooling на Mac с Azure CLI: `tools/vps/entra.py plan|apply` проверяет выбранный tenant, принимает только public DER certificates и изменяет только собственные помеченные VPS test apps; `tools/vps/verify_entra.py` читает итоговые настройки. Readback state и безопасные результаты сохранены в private artifacts, не содержат private keys/tokens. Шаги ниже описывают общий порядок для новой установки.

1. Создать отдельную single-tenant регистрацию Portal, записать tenant/client ID. Web redirect URI — `https://portal.<домен>/auth/callback`; implicit grants выключены. Загрузить только публичный `portal.cer`.
2. Expose an API: `api://<portal-client-id>`, delegated scope `access_as_user`; requested access token version **1**, как в текущем Azure bootstrap, чтобы сохранить проверку `amr`. Выдать согласие на собственный scope. App roles — Admin, Technician, Reader, member type User. В Enterprise application включить **Assignment required**, назначить владельца в Admin, техников — в нужные роли.
3. Настроить MFA через политику компании; проверить, что токен несёт `amr=mfa` либо согласованный authentication context (`Auth:Entra:AuthenticationContext`). Нужные лицензии и прекращение сессий проверяются на реальном tenant; software certificate не меняет требования MFA.
4. Создать отдельную multi-tenant регистрацию Graph Reader, web redirect `https://portal.<домен>/consent-complete`, загрузить только публичный `graph.cer`. Application permissions Microsoft Graph: `Organization.Read.All`, `User.Read.All`, `UserAuthenticationMethod.Read.All`, `RoleManagement.Read.Directory`, `GroupMember.Read.All`, `Policy.Read.All`. Не добавлять write permissions или `AuditLog.Read.All` без изменения согласованного scope. Admin consent в клиентском tenant выдаёт PRA/Global Administrator; Application Administrator не может выдавать Graph application consent.
5. Заполнить IDs и URL в `config/appsettings.vps.json`. `Auth:Entra:Credential=FileCertificate`, пути PFX/password оставить внутренними container paths. `M365:CompanyTenantId` — tenant компании. Для живых клиентов нужны договоры обработки и отдельный consent каждого tenant.

При изменении домена обновить и DNS/TLS, и redirect URI регистрации, и конфигурацию сервиса. Для P1 можно оставить `Hosting:AgentHosts=["disabled.invalid"]`; включение P2 требует отдельного hostname/TLS, подписи агента, Atera и приёмки.

## 5. Проверить конфигурацию, базу и приложение

В `config/appsettings.vps.json` заполнить публичные параметры, правильные portal/agent hosts и известный IP reverse proxy. По умолчанию Docker outbound subnet — `172.30.42.0/24`, gateway — `172.30.42.1`; `Hosting:KnownProxies` должен совпадать с фактическим источником прокси. Если сеть занята, согласованно изменить `SIKKERHEIT_PROXY_SUBNET`, `SIKKERHEIT_PROXY_GATEWAY` и KnownProxies. Два окружения на одном Docker daemon требуют разных подсетей.

Явно установить `Hosting:AllowSoftwareKeys=true` только после принятия описанной модели. `Auth:DevelopmentLogin=false`, `Database:EntraAuth=false`, `Database:MigrateOnStart=false`. Owner connection не добавлять в runtime secrets; для миграций используется отдельный mount. `Jobs.Enabled` на этапе первичной проверки можно оставить false.

```bash
sudo bash infra/vps/prepare-permissions.sh "$SIKKERHEIT_ROOT"
docker compose --file infra/vps/compose.yml config --quiet
docker compose --file infra/vps/compose.yml up -d db
docker compose --file infra/vps/compose.yml run --rm migrate
docker compose --file infra/vps/compose.yml run --rm --no-deps app check-configuration
```

`check-configuration` не подтверждает доступ к БД, S3 или tenant. При настоящем запуске VPS проверяет TLS/роль БД, WORM policy/lifecycle/ACL и roundtrip Data Protection до открытия HTTP. Если SQL initialization оборвалась, не продолжать с частично созданным томом; исправить причину и отдельно решить вопрос его удаления. Скрипты не очищают существующую БД автоматически.

```bash
docker compose --file infra/vps/compose.yml up -d app
curl --fail --silent --show-error -H 'Host: portal.<домен>' http://127.0.0.1:18080/ready
```

Установить собственный HTTPS reverse proxy по `infra/vps/nginx.conf.example`, с настоящими сертификатами и автоматическим продлением. Nginx передаёт фиксированный Host и только доверенные Forwarded headers; .NET доверяет одному hop с конкретных KnownProxies. Не включать доверие ко всем адресам. Query strings с OAuth/consent не должны попадать в access logs. Дополнительно настроить default vhost для отказа неизвестным Host на сервере, учитывая остальные сайты; пример не заменяет всю конфигурацию Nginx.

После `nginx -t` и согласованной загрузки конфигурации проверить HTTPS снаружи, вход/MFA/роли, 401 без сессии, CSRF, разделение portal/agent hosts, tenant isolation и отсутствие опубликованного 5432/18080. Включить задания после этих проверок; проверить реальные журналы/оповещения. `/health` — liveness, `/ready` — БД/журнал/keyring. Ошибки и RAM/restart требуется мониторить отдельно.

## 6. Включить и проверять резервное копирование

Restic password — `backup-credentials/password`. Сохранить его отдельную защищённую копию вне VPS; без него данные не восстановить. Он **не входит в snapshot**. Runtime container этого файла не видит. `backup-credentials/config.json` необязателен: `{"repository":"sftp:backup-user@backup-host:/path/to/dedicated-repository"}`. Настроить отдельный SSH key/known_hosts для backup; не отключать проверку host key. Пароли в URL запрещены.

По умолчанию repository локальный: `/srv/sikkerheit/backups/repository`. Это вариант проверки и локального восстановления, **не защита от потери VPS**. До пилота нужен удалённый репозиторий/независимая реплика и проверка восстановления с неё. Runtime app не должен иметь credentials от backup. Пароль Restic не препятствует удалению ciphertext пользователем backend с Delete: для устойчивости к компрометации backup-оператора дополнительно нужен independently managed append-only/retained backend и отдельный оператор удаления. Локальный backup и пароль не объявляются WORM.

```bash
sudo python3 -I tools/vps/backup.py --root "$SIKKERHEIT_ROOT" --project "$SIKKERHEIT_PROJECT" init-repository
sudo python3 -I tools/vps/backup.py --root "$SIKKERHEIT_ROOT" --project "$SIKKERHEIT_PROJECT" backup
sudo python3 -I tools/vps/check_backup.py --root "$SIKKERHEIT_ROOT"
```

Вызовы Docker/Restic выполняются argv, без shell interpolation секретов. Для sudo передать согласованные `SIKKERHEIT_IMAGE`/сетевые переменные в среду явно по политике сервера: sudo может удалить экспортированные переменные. Смена Compose project name создаёт другие тома; не менять его при обычном обновлении.

Backup проверяет репозиторий, останавливает только app, копирует files/keyring/certificates/runtime/maintenance/db material, снимает `pg_dump -U postgres` через **локальный сокет** контейнера, затем передаёт tar в Restic через `--stdin-from-command` и делает `check --read-data`. Отдельный оператор имеет доступ к Docker/БД; приложению эти права не выдаются. FORCE RLS не выключается для выгрузки. Schema owner без BYPASSRLS не может снять полную копию, поэтому им backup не выполняется.

Копия содержит БД, HMAC-ключи, PFX/password, Data Protection XML, файлы и настройки в одном консистентном окне; owner/CA material находится только внутри зашифрованного snapshot. Снимок отмечается verified после проверки репозитория. Staging plaintext находится в приватном каталоге и удаляется; в finally возобновляется только ранее работавший app, даже при ошибке копирования. SIGKILL/выключение сервера не дают гарантий finally: после аварии проверить private staging, статус backup и состояние app. При первом снимке app ещё может быть остановлен.

Установить проверенные unit/timer из `infra/vps/sikkerheit-backup.*`, поправив пути/project/env сервера; ежедневно в 02:00 UTC, Persistent=true. Это подготовленные файлы, таймер на машине пользователя не включался. Срок хранения — окно восстановления 14 суток. Предпросмотр удаления:

```bash
sudo python3 -I tools/vps/backup.py --root "$SIKKERHEIT_ROOT" --project "$SIKKERHEIT_PROJECT" retention-preview
```

Команда `expire --confirm-expire-owned-backups` применяет `forget --keep-within 14d --prune` только с тегом/host этого проекта; запускать отдельным backup-оператором по согласованной политике, после проверки результатов. Истечение не равно гарантии удаления из чужих backend snapshots/реплик — их политику тоже проверить. Компрометация текущей БД не должна давать доступ к удалению истории backup.

Подключить оповещения на failed systemd job, `backups/status.json` и `check_backup.py`: nonzero при failed/stale, предел 26 часов. Логи не содержат содержимое backup или секреты; поле `phase` указывает сорвавшийся шаг. Регулярно проверять свободное место, RPO фактическим расписанием (при ежедневном snapshot — до 24 часов) и RTO реальным drill. Это logical snapshot, **не непрерывный PITR** Azure.

## 7. Восстановление с обязательным replay

**Квалификация 2026-10-22:** [первое восстановление](../reports/2026-10-22-company-full-restore.md) обнаружило ложный отказ проверки семидневной отсрочки из-за потери долей микросекунды PostgreSQL. По отдельному разрешению владельца [исправленный candidate03 установлен и восстановлен из новой внешней копии](../reports/2026-10-22-company-restore-fix-deployment.md). Image `sha256:9555a75e8370d81e20b90a8a69d2a2ea7856aff2b868f0e5f9a1ef7b91d3e4ed`, реальные replay/повтор, DP/ключи и приложение проверены; технический DR gate внутреннего M365 пилота закрыт. Candidate02 содержит прежний дефект. При восстановлении выбирать проверенный исправленный образ, сохранять verification/gate и не открывать gate по failed report. Эта квалификация не разрешает failover или новый replay рабочей БД.

Работать на **новом** private root и отдельном Compose project/томе, без опубликованного портала. Старую БД не чистить. Выбрать полный 64-символьный ID snapshot не старше 14 суток; `latest` не принимается. Сохранить/получить отдельно пароль Restic и read-only credentials журнала. Нужен совместимый образ сохранённого выпуска.

```bash
sudo python3 -I tools/vps/backup.py --root /srv/sikkerheit --project sikkerheit-vps \
  restore --snapshot <полный_snapshot_id> --target /srv/sikkerheit-restore
```

Проверяются tar paths, запрет symlink/hardlink/special files, полнота manifest и SHA-256 всех файлов. Конфигурация извлечённой копии получает `Jobs.Enabled=false`, `Database.MigrateOnStart=false`, `Restore.Required=true`; создаётся закрытый restore gate. Существующий target не перезаписывается. Пароль Restic/restore credentials не извлекаются из snapshot — их нужно предоставить отдельно.

```bash
export SIKKERHEIT_ROOT=/srv/sikkerheit-restore
export SIKKERHEIT_PROJECT=sikkerheit-vps-restore
export SIKKERHEIT_PROXY_SUBNET=172.30.43.0/24
export SIKKERHEIT_PROXY_GATEWAY=172.30.43.1
sudo bash infra/vps/prepare-permissions.sh "$SIKKERHEIT_ROOT"
docker compose --file infra/vps/compose.yml up -d db
sudo python3 -I tools/vps/restore_database.py --root "$SIKKERHEIT_ROOT" --project "$SIKKERHEIT_PROJECT" --confirm-empty-database
```

Импорт допускается только при остановленном app, единственном запущенном сервисе db и пустой схеме; транзакция `pg_restore --single-transaction --exit-on-error`, FORCE RLS остаётся в восстановленной схеме. Повторный import отказывается. После import можно согласованно изменить KnownProxies/домены: до import изменение восстановленного config запрещает контроль хеша.

Поместить отдельные read-only S3 данные в `restore-credentials`, заново применить permissions. Значение `<T>` взять из `restore-status.json:restoreSince`, не из времени окончания backup. На этапе вызова Jobs должны оставаться false:

```bash
docker compose --file infra/vps/compose.yml run --rm replay restore-replay --since '<T>' \
  > /srv/sikkerheit-restore/replay.json
sudo python3 -I tools/vps/activate_restore.py --root "$SIKKERHEIT_ROOT" \
  --report /srv/sikkerheit-restore/replay.json --confirm-owner-review
```

Перед подтверждением проверить результат каждого шага: restrictive actions, disconnected tenants/revoked devices, перенесённые удаления, policy epochs, карантин файлов, сброшенные leases и организации без enrollment key. Replay читает журнал от T минус 5 минут; real replay обязателен, `--drill` не открывает gate. Успешность, соответствие T и время отчёта после import проверяются инструментом. До открытия gate обычный web/check-configuration завершается отказом. Сами задания после открытия остаются false.

Сделать новый проверенный backup, проверить `/ready`, вход, роли и результаты ограничений, затем отдельно разрешить возврат DNS/прокси и включение заданий. Карантин `restore-orphans/` удаляется VPS sweep через 30 дней после перемещения, а обычные reports/exports — прежними retention jobs. Не возвращать удалённые организации, отозванные ключи и закрытые tenant connections из старого snapshot без replay.

## 8. Обновление, откат и ротация

Здесь описано обновление приложения. Минорный выпуск PostgreSQL ставится отдельно: [порядок обновления базы](vps-database-update.md).

Перед обновлением нужен verified offsite snapshot и сохранённый digest текущего образа. В окне обслуживания остановить app, выполнить `migrate` новым образом, затем запустить новый app и проверить `/ready`/вход/оповещения; никаких owner credentials в app. Для предыдущего приложения допустим только откат на схему, совместимую с expand/contract. Если нужна старая БД — новое восстановление и replay по разделу выше; нельзя просто залить старый dump в работающий сервер.

Сертификаты создаются на год. Оповещение об истечении и план ротации обязательны: для Portal/Graph сначала загрузить новый публичный сертификат в Entra, сохранить перекрытие, заменить локальный PFX/password приватно и проверить реальную аутентификацию. Секреты в существующем `vps-init` не перегенерируются. Для Data Protection сохранить прежние сертификаты и добавить их в `DataProtection.PreviousCertificates` (массив `CertificateFile`, `CertificatePasswordFile`). Не удалять старые ключи, пока они нужны живым keyring/кешам и retained backups. Старый expired сертификат допускается только для расшифровки, новый signer обязан быть действующим.

Мониторинг, offsite restore drill, реальный S3 deny test, MFA/Graph/клиентская приёмка и подпись/нативный x64/Windows-парк остаются условиями допуска. Локальные сертификаты и симулятор не заменяют эти проверки.

## Первичные источники

- [ASP.NET Core на Linux/Nginx](https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/linux-nginx).
- [Data Protection и ротация сертификатов](https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/configuration/overview).
- [S3 SigV4 и эталонные примеры](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sig-v4-header-based-auth.html), [PutObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html).
- [Restic: backup](https://restic.readthedocs.io/en/stable/040_backup.html), [проверка репозитория](https://restic.readthedocs.io/en/stable/045_working_with_repos.html).


## Временные AWS session credentials

В рабочем коде 2026-10-19 поддержаны optional `SessionToken` и `CredentialsExpireAt` для S3 runtime и отдельной restore identity. Token загружается из private файла и подписывается SigV4; expiry проверяется перед каждым запросом. После истечения доступ блокируется, автоматического refresh нет. Не устанавливать краткоживущий token как постоянное решение без процесса ротации. На VPS конфигурация не переключалась. [Квалификация и private filenames](aws-journal-qualification.md), [проверки и остаток](../reports/2026-10-19-autonomous-preparation.md).
