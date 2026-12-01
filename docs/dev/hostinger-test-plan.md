# План test-развёртывания Sikkerheit на Hostinger KVM 2

Сервер выбран владельцем 2026-10-18: `srv2003058.hstgr.cloud`, API ID `2003058`, Düsseldorf, x86_64. [Read-only проверка](../reports/2026-10-18-hostinger-preflight.md) подтвердила Hostinger API и SSH. Владелец подтвердил оба адреса и разрешил подготовку test по этому плану без платных ресурсов и воздействия на другие приложения. Закрытая подготовка выполнена: [протокол](../reports/2026-10-18-hostinger-test-preparation.md). Портал, DNS и общий Caddy ещё не включены для Sikkerheit.

Последующее согласование: software keys приняты, настройка Entra разрешена и [выполнена](../reports/2026-10-18-vps-entra.md). Выбор/расходы S3 и offsite ещё не согласованы: [сравнение и расчёт](vps-storage-options.md).

## Параметры

| Область | План |
| --- | --- |
| Compose project | `sikkerheit-test`, не менять при обновлении |
| Исходники / private root | `/opt/sikkerheit` / `/srv/sikkerheit-test`; отсутствие проверить повторно |
| Образ | Отдельный Linux AMD64 candidate; сохранить SHA-256 исходного артефакта, image ID и базовые OCI digests перед допуском |
| Portal | Подтверждён владельцем: `sikkerheit.vardahei.tech` |
| Agent | Подтверждён владельцем: `agent.sikkerheit.vardahei.tech`; публикация после допуска P2 |
| Reverse proxy | Уже установленный Caddy `atlas-edge-caddy-1`; второй proxy на 80/443 не устанавливать |
| Данные | Свои PostgreSQL volume, роли/CA, certificates, encrypted keyring и файлы; чужие БД и секреты не использовать |
| Начальные ограничения | App: 1 GiB RAM / 0.75 CPU; DB: 1 GiB RAM / 0.75 CPU; проверить нагрузкой, не считать гарантией свободных ресурсов |
| Первоначальный режим | Production profile Vps, Jobs.Enabled=false, без реальных клиентских данных; P2 до отдельной проверки выключен |
| Backup | Согласованный Restic; локальная репетиция, затем отдельно выбранный offsite backend |

Сборка тяжёлого образа выполнена вне общего VPS; конфигурации и override прошли `docker compose config` на сервере до `up db`. Установка Docker, Python, Nginx или увеличение тарифа для выбранного VPS сейчас не требуются. На Python 3.14 прошли 9 backup/recovery tests и локальная backup/restore репетиция; timer пока не установлен.

Закрытая подготовка уже выполнена. Для работы с ней использовать переменные из `infra/vps/hostinger-test.env.example` (не содержит секретов), а не default paths общего runbook. На VPS копия — `/srv/sikkerheit-test-artifacts/operator.env`:

```bash
cd /opt/sikkerheit
set -a
. /srv/sikkerheit-test-artifacts/operator.env
set +a
docker compose -f infra/vps/compose.yml -f "$SIKKERHEIT_COMPOSE_OVERRIDE" ps -a
python3 -I tools/vps/check_backup.py --root "$SIKKERHEIT_ROOT"
```

Эти команды только читают состояние. `up app`, `migrate`, timer enable и подключение общего proxy отложены до условий запуска из протокола; повторный vps-init существующего root запрещён.

## Домены и callback URI

Следующие значения приняты для настройки: Portal/callback URI и Entra IDs внесены в закрытую конфигурацию VPS и Entra registrations, AgentHosts пока disabled.invalid. DNS не менялся:

| Назначение | Значение |
| --- | --- |
| Portal URL / Hosting:PortalHosts | `https://sikkerheit.vardahei.tech` / `["sikkerheit.vardahei.tech"]` |
| Auth:Entra:RedirectUri | `https://sikkerheit.vardahei.tech/auth/callback` |
| M365:ConsentRedirectUri | `https://sikkerheit.vardahei.tech/consent-complete` |
| Agent URL после допуска P2 | `https://agent.sikkerheit.vardahei.tech` |
| Hosting:AgentHosts до допуска P2 | `["disabled.invalid"]`; агентский сайт пока не публиковать |
| План A record портала | `sikkerheit.vardahei.tech` → `179.198.210.22` |
| План A record агента для P2 | `agent.sikkerheit.vardahei.tech` → `179.198.210.22` |

Перед записью DNS проверить authoritative zone, существующие A/AAAA/CNAME, CAA и фактический IP VPS. IPv6 публиковать только после отдельной проверки firewall/HTTPS. Проверить выпуск TLS для каждого фактически включаемого hostname. Владение DNS-зоной и отсутствие конфликтов текущим выбором имени не подтверждены.

## Подключение к Caddy

Предлагаемая схема для последующей реализации и проверки:

1. Sikkerheit создаёт отдельную outbound/proxy-сеть `sikkerheit-test_outbound`, предварительно `172.30.42.0/24`. Проверить не только Docker IPAM, но и таблицы маршрутов/VPN. В override зафиксировать app IP `172.30.42.3`; loopback port 18080 оставить только для проверки с хоста.
2. Подключить только существующий Caddy к этой сети с IP `172.30.42.2`. Сохранить его существующую сеть `atlas_edge`, порты, mounts и сайты. В edge Compose описать дополнительную external network с тем же именем/static IP, чтобы подключение пережило пересоздание Caddy. Сеть БД остаётся internal, к ней Caddy не подключается.
3. Upstream двух новых virtual hosts — `172.30.42.3:8080`. `Hosting:KnownProxies` содержит только `172.30.42.2`, forwarded limit — один hop. Не доверять всей подсети. Caddy должен переписывать Host на ожидаемый hostname, X-Forwarded-Proto на https, X-Forwarded-For на реальный remote IP и удалять входящий X-Forwarded-Host. Проверить подделку forwarded headers отдельными HTTP-запросами.
4. На Portal закрыть `/api/v1/agent*`; на Agent разрешить только `/api/v1/agent/` и liveness, остальное 404. Проверить варианты пути со slash, escaped path и другой Host. Не включать access logging с query strings OAuth/consent. Секреты, файлы приложения и keyring в Caddy не монтировать.
5. После готовности Entra/WORM и backend readiness снять приватную копию существующих Caddyfile и edge Compose, подготовить минимальный diff нужных сайтов/одной сети, проверить Caddy validate и выполнить graceful reload в рамках согласованного test-плана. Проверить доступность прежних сайтов до/после. Отдельно согласовать расширение, если потребуется менять поведение соседних приложений.

Указанные IP — план, не существующие назначения. Plain HTTP разрешён только внутри локальной Docker-сети proxy↔app; внешний доступ HTTPS. Набор новых конфигураций должен пройти проверку на изолированном Docker-стенде до применения на VPS.

## Порядок работ после разрешения deployment

1. Повторить read-only проверку RAM/disk/портов/сетей и сохранить baseline существующих приложений. Проверить текущие nftables/iptables, IPv4/IPv6 и способ SSH-доступа. Новую firewall policy подготовить отдельно, не включать UFW или default deny вслепую.
2. Установить уже согласованный Restic из проверенного источника, развернуть конкретный candidate artifact в новый checkout, создать private root и ключи на VPS штатным `vps-init`; применить `prepare-permissions.sh`. Ключи не передавать на Mac или в чат.
3. Выполнить native x64 проверку сертификатов/permissions и конфигурации без внешней сети. Это ещё не работающий портал. Без настоящих Entra-настроек и COMPLIANCE backend production validation/readiness не обходить.
4. После готовности Entra и независимого журнала запустить отдельную БД, TLS VerifyFull, однократные миграции и app с выключенными jobs. Проверить ограниченные роли, FORCE RLS, отсутствие 5432/18080 на внешних интерфейсах.
5. После согласования доменов/DNS/TLS и proxy diff подключить Caddy. Проверить readiness, 401 без входа, MFA/роли/CSRF, разделение хостов и отказ поддельных proxy headers.
6. С синтетическими данными выполнить native x64 backup/restore с replay в отдельном project/private root; получить offsite snapshot и проверить его восстановление. Только после этого согласовать timer/мониторинг и включение фоновых задач.
7. Проверить при совместной нагрузке отсутствие OOM/restart, фактическую RAM/CPU/диск и влияние на соседние приложения. Собирать только нужные метрики, не содержимое их БД/секретов. Допуск реальных клиентов оформляется отдельно по pilot-readiness.

## Откат

- До изменений proxy подготовить точные копии и обратный diff; при отказе убрать только новые сайты, validate/reload и проверить прежние сайты. Не восстанавливать весь VPS из снимка: это откатило бы другие проекты.
- Остановить только `sikkerheit-test` app/jobs. Сохранить private root/volume/evidence; не применять `down --volumes` и Docker prune.
- Если требуется удаление proxy-сети, сначала убрать её из edge Compose и отсоединить только дополнительное подключение Caddy. Не удалять его исходную сеть/volumes. Остановка приложения не требует удаления сети.
- Откат базы после появления данных — новое восстановление из проверенного snapshot с обязательным replay; простая заливка старого dump в работающую БД запрещена.

## Что ещё требуется от владельца

- Оба домена, KVM 2 и подготовка test подтверждены. Публикация Agent относится к P2; изменения поведения соседних сервисов не разрешены.
- Software-key модель принята владельцем; AllowSoftwareKeys=true установлен по этому разрешению. Повторное согласование не требуется.
- Выбрать независимое Object Lock COMPLIANCE-хранилище и offsite backup, согласовать возможные расходы до создания; подтвердить шифрование диска/снимков у провайдера.
- Настройка Entra-приложений, consent и ролей разрешена и выполнена. После публикации портала проверить настоящий вход/MFA; для клиентского tenant нужен отдельный admin consent. Пароли и токены в чат не передавать.

Наличие доступа к VPS закрывает только вопрос доступа. Пилот, реальные M365/Atera-интеграции, подпись агента и Windows x64-проверки остаются отдельными гейтами. Общий порядок и команды — [vps-deployment.md](vps-deployment.md).
