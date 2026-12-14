# Постоянная работа на VPS — без дат окончания (решение 2026-11-08)

Решение владельца 8 ноября: этот VPS (Hostinger KVM 2, compose-проект `sikkerheit-test`) — постоянная production-платформа. Пилотов и окон больше нет; ничто не должно останавливать приложение, Jobs, сбор M365 или резервные копии из-за наступления даты.

Состояние: **переключено 2026-11-08** ([протокол](../reports/2026-11-08-portal-release.md), раздел «Постоянная работа»): шаги 1–6 выполнены, end-таймеры удалены, политики AWS `v3` и ключи B2 `…-permanent-20261108` без срока. Внеплановая копия шага 7 не запускалась, первой настоящей загрузкой новым ключом будет ночная копия. Оповещения healthchecks.io настроены в тот же день. Ниже — описание шагов, по которым это сделано. Инструменты: `tools/vps/pilot_permanent.py`, `tools/vps/pilot_permanent_remote.py`, `tools/vps/pilot_b2.py --permanent`.

## Что сейчас привязано к дате

| Что | Где | Что случится | После переключения |
| --- | --- | --- | --- |
| `sikkerheit-company-pilot-end.timer` (+ drop-in `extension-20261101.conf`), 2026-12-31 08:37:31 UTC | VPS, systemd | `pilot_watch.py --end` останавливает backup/watch и app | timer, service и drop-in удалены; `--end` на постоянном плане отказывает до любых действий |
| `sikkerheit-company-m365-observation-end.timer` (+ drop-in), 08:30:00 UTC | VPS, systemd | `control.py close`: Jobs/Scheduler=false | timer, service и drop-in удалены |
| `pilot-plan.json`: `endsAt`, `recoveryUntil`, окна только 14/70 дней | VPS, Mac | guard закрывается | новый план `permanent: true` без этих полей |
| AWS IAM writer/recovery: boundary и inline с `DateLessThan` и запретом после cutoff | AWS | журнал безопасности и guard теряют доступ (журнал — это app!) | те же действия и bucket, без условий по дате |
| B2 writer/monitor до 2026-12-31, recovery до 2027-01-31 | B2 | backup и watch перестают работать | новые ключи без срока, тот же scope и prefix |
| Guard: только FREE, кредиты ≥ 90 USD, срок плана ≥ recoveryUntil | VPS | backup запрещён, watch останавливает app | тип плана и кредиты больше не условие: FREE и PAID оба допустимы |
| Guard: активный репозиторий ≤ 128 МБ, payload ≤ 64 МБ | VPS | backup запрещён примерно через три месяца | 6 ГБ и 192 МБ, расчёт ниже |
| ~~`AteraInventory__StopAt` 2026-12-31 08:30 UTC~~ — снято выпуском 2026-11-08 | env контейнера app | импорт Atera и BrowserVersion останавливались | значение пустое, см. раздел «Импорт Atera» |
| `backup.py`: writer key с датой, `pilot_recovery.py`/`full_restore_material.py`: старый recovery key и лимиты 128 файлов/128 МБ | VPS, Mac | backup и восстановление отказывают | учтено в коде |

`DEADLINE` в `control.py` проверяется только в `activate()` (она отказывает, потому что каталог уже существует), на `close` и на работу приложения не влияет — не трогаем. `stopAt` в `context.json` остаётся историческим значением (контроллер релизов только сравнивает его равенством).

## Порядок действий

Все команды — из корня репозитория на Mac. Шаги 2 и 3 требуют рук владельца. Шаг 6 трогает VPS.

### 1. План (локально, без сети)

```bash
python3 -I tools/vps/pilot_permanent.py prepare
```

Создаёт `.dev/company-storage-pilot-20261022/permanent/pilot-plan.json` (0600): без `endsAt`/`recoveryUntil`, `permanent: true`, отметка владельца, прежние лимиты аккаунта. Повторный запуск отказывает. Проверка: вывод `permanent: true`, `endsAt: null`.

С этого момента `pilot_extend.py`, `pilot_aws.py --apply-approved-pilot` и `pilot_install.py` на этом Mac отказываются работать: они создают датированные объекты.

### 2. AWS: те же политики без даты (владелец)

Владелец входит в AWS локально тем же способом, что и 1 ноября (изолированный профиль `sikkerheit-owner-setup` в `.dev/aws-20261019/`, вход и MFA в браузере); в чат ничего не передаётся:

```bash
P="$PWD/.dev/aws-20261019"
AWS="$P/awscli-expanded/aws-cli.pkg/Payload/aws-cli/aws"
env AWS_CONFIG_FILE="$P/config" AWS_SHARED_CREDENTIALS_FILE="$P/credentials" AWS_LOGIN_CACHE_DIRECTORY="$P/login-cache" \
  "$AWS" login --profile sikkerheit-owner-setup
python3 -I tools/vps/pilot_permanent.py aws
env AWS_CONFIG_FILE="$P/config" AWS_SHARED_CREDENTIALS_FILE="$P/credentials" AWS_LOGIN_CACHE_DIRECTORY="$P/login-cache" \
  "$AWS" logout --profile sikkerheit-owner-setup
```

Для каждого из writer и recovery: новая версия boundary (старая остаётся как предыдущая версия), тот же текст в inline `PilotScope`, чтение обратно, отсутствие прикреплённых политик, затем read-only симуляция IAM: сейчас и через 10 лет ответы одинаковые, вне bucket — запрет. Ключи AWS не меняются; действует сразу. FREE или PAID — оба годятся; при чужом account id команда останавливается. Результат: `.dev/.../permanent/aws-result.json`, документы — `permanent/aws-*-policy.json`.

Проверка: вывод содержит оба `boundaryVersion`; в `aws-result.json` есть `simulation`, а в документах нет `aws:CurrentTime`.

### 3. B2: ключи без срока (владелец вводит Master key в локальной форме)

```bash
python3 -I tools/vps/pilot_b2.py --serve-owner-input --permanent
```

Команда печатает адрес `http://127.0.0.1:…/<одноразовый путь>`; владелец открывает его на этом Mac, вводит Master key ID и Application key. Master не сохраняется и не покидает Mac. Создаются `…-writer/recovery/monitor-permanent-20261108` с теми же правами и prefix, **без `validDurationInSeconds`**. B2 ([`b2_create_key`](https://www.backblaze.com/apidocs/b2-create-key)): поле необязательное, при его отсутствии `expirationTimestamp` в ответе нет и ключ не истекает; если задавать, максимум 1000 дней. Инструмент сверяет отсутствие срока и scope каждого ключа и хранит результат в `.dev/.../b2-permanent/`. Recovery-ключ остаётся только на Mac; старые ключи не трогаются и истекают сами. После «Готово» остановить helper (Ctrl+C).

Повторный запуск запрещён (каталог уже существует): при сбое сначала изучить `b2-permanent/*` и `b2-permanent-provision-failure.json`.

Проверка: `b2-permanent/{writer,monitor,recovery}.verified.json` с `neverExpires: true`.

### 4. Записать текущие файлы сервера (только чтение VPS)

```bash
python3 -I tools/vps/pilot_permanent.py record-server-hashes
```

Читает SHA-256 заменяемых файлов (5 инструментов, план, 2 B2-файла, unit/drop-in end-таймеров) и сверяет с ожидаемыми: инструменты — с закреплёнными значениями в `pilot_permanent.py`, план и ключи — с копиями на Mac (`extension/`, `b2-extension/`). Расхождение: команда останавливается, детали — в `permanent/server-hash-differences-*.json`; перед продолжением разобраться, кто менял файл.

### 5. Локальная репетиция

```bash
python3 -I tools/vps/pilot_permanent.py vps-dry-run
```

Без SSH и сети: та же программа, что будет выполнена на VPS, отрабатывает на временном синтетическом дереве: проверка хэшей, копии, замена инструментов/плана/ключей, удаление end-таймеров, отказ при втором запуске, откат. Проверить вывод: `planPermanent: true`, `secondApplyRefused: true`, список `sandboxActions`, `recoveryKeySent: false`, `serverHashesRecorded: true`.

### 6. Переключение на VPS

Перед запуском убедиться, что backup не идёт (02:00 UTC) и нет релиза «на полпути» (см. раздел «Релизы»). Приложение, БД и Caddy не перезапускаются.

```bash
python3 -I tools/vps/pilot_permanent.py vps
```

Под блокировкой `/srv/sikkerheit-test/.maintenance.lock` (ждёт до 15 минут, потом отказывает): снова сверяет хэши, сохраняет копии всех заменяемых файлов и unit в `/srv/sikkerheit-test-artifacts/company-storage-permanent-20261108/before/`, заменяет инструменты, план и `b2-writer.json`/`b2-monitor.json`, отключает и **удаляет** оба end-таймера с service и drop-in, `systemctl daemon-reload`, запускает guard (должен сказать `backupAllowed: true`, `permanent: true`) и проверяет новый writer-ключ через `restic cat config`. Любой сбой после первого изменения возвращает все файлы и таймеры автоматически и оставляет `rolled-back.json`; повторный запуск после этого отказывает, пока причина не разобрана. Успешный запуск второй раз отказывает.

### 7. Проверка после переключения (только чтение, кроме одной копии)

```bash
ssh vardahei-vps 'systemctl list-timers --all "sikkerheit-company-*" --no-pager'   # end-таймеров нет, backup/watch есть
ssh vardahei-vps 'cat /srv/sikkerheit-test/backups/pilot-watch.json'   # healthy: true, permanent: true в guard, warnings
ssh vardahei-vps 'systemctl start sikkerheit-company-pilot-backup.service; systemctl show sikkerheit-company-pilot-backup.service --property=Result'
ssh vardahei-vps 'cat /srv/sikkerheit-test/backups/status.json; docker inspect -f "{{.State.Status}}" sikkerheit-test-app-1'
```

Внеплановая копия: проверяет новый writer-ключ на настоящей загрузке, кратковременно останавливает только app (теперь на время копирования и dump, не на время загрузки). Ожидается `Result=success`, `state: verified`, app `running`. Затем запустить `tools/pilot/company_observation.py status` на Mac: список `issues` пуст или содержит уже известные пункты.

### 8. Импорт Atera

Отдельно, см. раздел ниже. Сделать до 2026-12-31 08:30 UTC.

## Что происходит при отказах

| Событие | Сегодня (план с окном) | После переключения (постоянный план) |
| --- | --- | --- |
| Guard закрыт: ёмкость, идентификатор аккаунта/bucket/prefix, B2-инвентарь | backup отказывает; watch **останавливает app** | backup отказывает, статус `failed`, unit `failed`; app работает; watch `healthy=false`, причина в `problems`, код выхода 1 |
| AWS: план FREE/PAID, кредиты, чтение плана не удалось | кредиты < 90 или не FREE: guard закрыт, watch **останавливает app**; ошибка чтения: то же (после одного повтора при таймауте) | предупреждение в `warnings` (дата и дней осталось, тип, причина), backup идёт, watch healthy |
| Backup упал на restic/B2 (сеть, лимит, ключ) | app перезапускается в finally; но `status: failed` и следующая watch **останавливает app** | app уже запущен (перезапуск до загрузки); `status: failed`, `backup_service_failed`, watch unhealthy; app не останавливается |
| Backup завис дольше `TimeoutStartSec=30min` | systemd убивает процесс по SIGTERM, `finally` не выполняется, **app остаётся остановленным** | загрузка идёт при запущенном app; SIGTERM во время копирования/dump обрабатывается и app запускается |
| Backup старше 26 часов (таймер не сработал, блокировка) | watch **останавливает app** | watch unhealthy `backup_missing_failed_or_older_than_26h`; app работает |
| Watch упал | сбой внутри проверок: app останавливается; сбой до них (нечитаемая конфигурация): unit failed, app не трогается | unit failed, код выхода 1; app не трогается никогда |
| App не запущен | не проверяется | watch unhealthy `app_not_running` |
| Наступила дата (end-таймеры, IAM, ключи B2) | остановка | нет дат |

Постоянный план: watch никогда не вызывает `compose stop` (неопознанный план тоже считается «не окно» и не останавливает). Отказ виден в: `systemctl status sikkerheit-company-pilot-watch.service` (код выхода 1), `systemctl --failed`, `journalctl -u`, `/srv/sikkerheit-test/backups/pilot-watch.json`, `status.json`, `pilot-guard.json`, и на Mac в `tools/pilot/company_observation.py status` (`storage_watch_unhealthy`, `backup_service_failed`). Предупреждения (`warnings`) здоровья не меняют и видны там же.

**Как владелец узнает об отказе.** Через бесплатный healthchecks.io (выбор владельца 2026-11-08). После каждой копии `backup.py` и после каждой проверки `pilot_watch.py` посылают пинг; нет пинга или пришёл `/fail` — письмо. Заметит и смерть самого VPS. Наружу уходит только код причины, данных клиентов там нет; ошибка пинга работу не прерывает. Пока файла `backup-credentials/heartbeat.json` нет, ничего не отправляется.

Настройка (один раз, владелец): на healthchecks.io создать бесплатную учётную запись и три проверки: «Sikkerheit backup» (период 1 день, grace 6 часов), «Sikkerheit drift» (период 15 минут, grace 30 минут), «Sikkerheit varsler» (период 1 день, grace 1 день). Затем на Mac:

```bash
python3 -I tools/vps/heartbeat_setup.py
```

Команда спрашивает три Ping URL скрытым вводом (в чат их не передавать), кладёт файл на VPS с правами 0600 и посылает пробный пинг с сервера. Настоящие пинги пойдут после шага 6: код уезжает на сервер вместе с переключением. «Sikkerheit varsler» переходит в down, когда guard выдаёт предупреждение: за 90 дней до конца бесплатного тарифа AWS и при заполнении хранилища на 80 %.

### Сбои сервиса

С 2026-12-10 тот же 15-минутный watch читает базу (`tools/vps/service_health.py`) через административный сокет контейнера `db`, поэтому проверка работает и при упавшем приложении. Найденный сбой — это problem в `pilot-watch.json`, watch становится unhealthy, «Sikkerheit drift» получает `/fail` с кодом, владельцу уходит письмо. Новой проверки на healthchecks.io заводить не нужно. Приложение watch не останавливает. Читаются только количества, наружу уходит только код. Каждое правило смотрит в ограниченное окно, поэтому старый случай сам перестаёт срабатывать и не заслоняет новый.

| Код | Когда | Где смотреть и что делать |
|---|---|---|
| `service_report_failed` | отчёт активного клиента в состоянии `failed` за 14 дней, и позже нет готовой версии того же периода | портал, «Rapportar» клиента: `failure_code`; журнал приложения; после исправления «Lag ny versjon» |
| `service_report_missing` | после понедельника 10:00 по времени клиента нет недельного отчёта прошлой недели или после 1-го числа 10:00 нет месячного отчёта прошлого месяца (клиент создан раньше конца периода) | очередь заданий `weekly_report`/`monthly_report`, журнал планировщика |
| `service_report_stuck` | отчёт в очереди дольше 2 часов | журнал приложения, задания отчётов |
| `service_job_backlog` | задание ждёт исполнителя дольше часа или его аренда истекла час назад (кроме внешних сканеров) | приложение живо, но исполнители заданий стоят: журнал, перезапуск app |
| `service_job_failed` | фоновое задание исчерпало 10 попыток за последние 24 часа (кроме `m365_collect` и внешних сканеров) | `job.last_error`, журнал приложения |
| `service_collection_stale` | есть активные подключения M365, но ни у одного из них за последние 30 часов нет полного или частичного сбора по текущему подключению | сертификат приложения Entra, доступ к Graph, журнал `m365_collect` |
| `service_tenant_overdue` | у активного подключения нет полного сбора за 48 часов, включая длительную серию частичных ответов | открыть список клиентов, сверить последнюю попытку, дату полного сбора и недоступные модули |
| `service_agent_scans_stale` | активный ПК выходил на связь за 8 часов, но с регистрации или последнего полного пакета прошло больше 72 часов | сверить время связи с полными данными на «Enheter», затем состояние очереди агента |
| `service_agents_silent` | есть агенты, которые выходили на связь за 30 дней, но ни один не выходил 80 часов | приём агентов: DNS/TLS `agent.sikkerheit.vardahei.tech`, Caddy, журнал приложения |
| `service_health_unreadable` | база не ответила дважды подряд за 60 секунд | контейнер `db`, место на диске |

80 часов у агентов — чтобы выходные с выключенными ПК не давали ложной тревоги. Коды длительных сбоев учитывают и одного клиента. При общем отказе M365 сигнал `service_collection_stale` имеет приоритет. Идентификаторы клиентов и ПК остаются внутри сервиса. Снаружи видны только коды. Для агента триггер требует недавнего выхода на связь, поэтому выключенный на выходные ПК сам по себе тревогу не вызывает. Посмотреть, что видит проверка сейчас, ничего не отправляя (на VPS от root):

```bash
python3 -I /opt/sikkerheit/tools/vps/service_health.py --root /srv/sikkerheit-test
```

Локальная проверка запроса запускается командой `python3 -I tools/vps/tests/check_service_health_sql.py`. Нужен локальный образ базы из `infra/vps/compose.yml`, тот же, что в интеграционных тестах. Проверка работает на синтетических данных в одноразовом контейнере без сети. Она проверяет, что неудачная попытка не отменяет более ранний результат в пределах 30 часов, а данные прежнего подключения не скрывают сбой нового. Серия частичных ответов не заменяет полный сбор для порога 48 часов. Изменение локального скрипта вступает в силу после отдельного обновления файлов мониторинга на VPS.

Обновление на VPS — копированием трёх файлов в `/opt/sikkerheit/tools/vps/`, сначала `service_health.py`, затем `backup.py` и `pilot_watch.py` (новый `pilot_watch.py` без `service_health.py` не запустится). Это запись на VPS, только по указанию владельца. Перед этим — запуск команды выше, чтобы уже существующие сбои не стали неожиданным письмом.

Установлено 2026-12-10 в 09:45 UTC по указанию владельца (коммит `6c16a59`). Файлы на VPS до замены совпадали с `main` побайтно; прежние `backup.py` и `pilot_watch.py` сохранены рядом с суффиксом `.before-service-health-20261210`. Чтение живой базы перед установкой: проблем нет, 3 из 3 подключённых клиентов M365 со свежим сбором, 14 из 14 агентов на связи, недельные и месячные отчёты на месте. Ручной запуск watch сразу после установки: `healthy: true`, код выхода 0.

## Лимит репозитория: 6 ГБ и почему

Наблюдаемый рост: 9,4 МБ (23 октября) → 35,3 МБ (1 ноября), в среднем 2,9 МБ/сутки с учётом релизов, около 1 МБ/сутки в спокойные дни. Что удаляет старые данные: **никто и ничего**. `backup.py expire` на этой конфигурации отказывает; у writer-ключа нет `deleteFiles`, bucket «Keep all versions», lifecycle пустой: даже скрытые объекты занимают место. Это намеренно (скомпрометированный VPS не сотрёт историю). Значит репозиторий и аккаунт только растут.

Аккаунт: лимит guard 8 ГБ минус резерв загрузки 256 МБ = 7,744 ГБ доступно. Остальные данные аккаунта были около 34 КБ (22 октября). 6 ГБ оставляют 1,744 ГБ на другие данные и на будущий prune (restic prune временно нужен запас, а скрытые версии остаются до явной очистки). При 3 МБ/сутки 6 ГБ — через ~5,4 года, при 1 МБ/сутки — через ~16 лет; при росте парка в разы быстрее (10 МБ/сутки — около 1,6 года, это грубая оценка, замеров на полном парке нет). Предупреждения в guard: репозиторий от 80 % лимита (4,8 ГБ), аккаунт от 80 %, инвентаризация от 15 из 20 запросов (порядка 13 000 версий; лимит 20 запросов — это защита дневного лимита класса C).

Отдельно: `restic check --read-data` раз в день читал бы весь репозиторий; лимит скачивания аккаунта B2 — 1 ГБ/сутки бесплатно (записано 22 октября, сверить на странице Caps & Alerts: публичные цены с тех пор могли измениться, но отказ произойдёт именно по настроенному лимиту). Поэтому на постоянном плане ежедневная проверка читает одну седьмую часть пакетов ([`--read-data-subset=N/7`](https://restic.readthedocs.io/en/stable/045_working_with_repos.html), номер группы по порядковому номеру даты), каждый пакет — раз в 7 суток: максимум ~857 МБ/сутки при 6 ГБ. Структура и индекс проверяются ежедневно. Полное чтение (`restic check --read-data`) остаётся ручным.

Payload одной копии: лимит поднят с 64 МБ до 192 МБ (внутри резерва загрузки 256 МБ), иначе рост БД остановил бы копии задолго до лимита репозитория.

Когда понадобится очистка: нужен отдельный ключ с `deleteFiles` только на Mac, retention-решение и prune с независимого места. Этого инструмента нет и он не входит в эту работу. Если данные не помещаются в 10 ГБ, вариант — платное хранение B2 (`vps-storage-options.md`: ~6,95 USD/ТБ/мес, 100 ГиБ ≈ 0,75 USD/мес).

## Импорт Atera: дата остановки снята

Выпуском 2026-11-08 ([протокол](../reports/2026-11-08-portal-release.md)) `AteraInventory__StopAt` стал пустым: значение входит в `ENV_DELTA` контроллера, overlay выпуска лежит последним и перекрывает прежние даты для `app` и `migrate`. Проверено на живом контейнере: `AteraInventory__StopAt=`; настоящий класс настроек получает `StopAt` без значения, поэтому импорт Atera больше не останавливается. Файл `/srv/sikkerheit-test-artifacts/atera-stopat-20261101/compose.stopat.json` можно оставить: его значение перекрывается. Запасной путь `tools/pilot/atera_stopat_extension.py remove` больше не нужен.

## Напоминание: AWS Free plan заканчивается 2027-04-18

Это единственный оставшийся срок, и он реальный. Free plan AWS заканчивается через 6 месяцев или при исчерпании кредитов; затем аккаунт **закрывается автоматически**, доступ к ресурсам теряется, данные хранятся 90 дней, повторно открыть можно только переходом на Paid. Для Sikkerheit это означает: журнал безопасности в S3 недоступен → действия, требующие записи в журнал, отвечают 503; проверка `/ready` не проходит; приложение не стартует при следующем перезапуске (а ночной backup его перезапускает).

- **Срок для решения: не позже 2027-03-31.** С 2027-01-18 (90 дней) guard выдаёт предупреждение `aws_free_plan_ending` с датой и днями; при кредитах < 25 USD — `aws_free_plan_credits_low`.
- **Что сделать:** в консоли AWS: Billing → Upgrade plan → Upgrade account (<https://console.aws.amazon.com/billing/home?#/freetier/upgrade>), владелец, с MFA. Тип плана меняется на PAID; guard уже принимает оба варианта, ничего больше менять не нужно. После этого включить бюджетное оповещение AWS (Budgets) для контроля.
- **Условия AWS:** [выбор и завершение плана](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/free-tier-plans.html). Перед решением ещё раз прочитать актуальный текст.
- **Сколько стоит при этой нагрузке:** только журнал S3. По модели из `vps-storage-options.md` (1 ГиБ хранения, 10 000 записей, 100 000 чтений в месяц): около **0,12 USD/месяц** (≈1,15 NOK без НДС, по ценам Франкфурта; регион журнала — Стокгольм, порядок тот же). Оставшиеся кредиты (сейчас около 100 USD) автоматически применяются к счетам; условия AWS говорят о сроке действия кредитов 12 месяцев с регистрации, точную дату смотреть в Billing → Credits. B2 остаётся бесплатным, пока аккаунт ≤ 10 ГБ. После апгрейда действует pay-as-you-go: при превышении кредитов приходят счета, поэтому бюджетное оповещение стоит включить сразу.

## Откат

Откат VPS возможен только до **2026-12-31 07:30 UTC** (иначе восстановленный Persistent-таймер сработает сразу при включении):

```bash
python3 -I tools/vps/pilot_permanent.py vps-rollback
```

Возвращает файлы из `before/` байт в байт (инструменты, план с окном, старые ключи B2 — они действуют до 31 декабря) и включает end-таймеры. После этой даты откат только по отдельному плану, вручную.

Повторное применение после отката — только после разбора причины: переместить `/srv/sikkerheit-test-artifacts/company-storage-permanent-20261108` и удалить `.dev/.../permanent/{vps-result.json,vps-rollback-result.json}`; `vps` и `vps-rollback` сами этого не делают.

AWS: откат не нужен для работы сервиса (политики без даты шире только по времени). При необходимости — вернуть предыдущую версию boundary (`previousBoundaryVersion` в `aws-result.json`) и прежний inline-документ:

```bash
"$AWS" iam set-default-policy-version --policy-arn arn:aws:iam::926804199556:policy/SikkerheitCompanyPilot-writer-20261022-boundary --version-id <previousBoundaryVersion> --profile sikkerheit-owner-setup --region us-east-1
"$AWS" iam put-user-policy --user-name SikkerheitCompanyPilot-writer-20261022 --policy-name PilotScope --policy-document file://.dev/company-storage-pilot-20261022/extension/aws-writer-policy.json --profile sikkerheit-owner-setup --region us-east-1
```

Аналогично для `recovery` (с теми же env, что в шаге 2). Ключи B2: новые ключи без срока можно оставить или удалить в кабинете B2 — это действие владельца. Atera: вернуть дату невозможно иначе как новым пересозданием контейнера с другим overlay.

## Релизы приложения и переключение

Текущий контроллер релизов (`integration_release_*`) снимает baseline со `stopAt` и хэшем `systemctl show` наблюдательного таймера. После удаления таймера `systemctl show` возвращает другое значение — хэш меняется. Поэтому **нельзя** выполнять переключение между `capture` и `final` одного релиза: сначала завершить релиз или начать capture после переключения. Старые закреплённые сценарии релизов (`portal_ux_*`, `hourly_check_in_*`, `report_delivery_*` и другие с проверкой `ActiveState=active` таймера) после переключения повторно не использовать — они и раньше не были актуальны.

Обновление PostgreSQL пересоздаёт контейнер базы, а контроллер сверяет его идентификатор. Поэтому его тоже нельзя выполнять между `capture` и `final`: [порядок обновления базы](vps-database-update.md).

## В контейнере приложения нет командной оболочки

Образы новее выпуска 20261214b содержат только библиотеки для .NET и несколько утилит Ubuntu ([протокол](../reports/2026-12-14-host-image-findings.md)). Команда `docker exec … sh` в контейнере `sikkerheit-test-app-1` завершится ошибкой, установить в него программу нельзя.

- Журнал: `docker logs sikkerheit-test-app-1`.
- Файлы: `docker exec sikkerheit-test-app-1 find …`, `docker exec sikkerheit-test-app-1 cat …`.
- Команды сервиса: `docker compose … run --rm --no-deps app …`, как в [описании развёртывания](vps-deployment.md).

Выкладка, резервное копирование, наблюдение и восстановление по `vps-deployment.md` оболочку в этом образе не используют. Контейнер базы данных остался прежним. Учебный сценарий `tools/vps/full_restore_runtime.py` закреплён на старом образе. Для репетиции с новым образом шаги распаковки и прав в нём нужно перевести на образ PostgreSQL, где `/bin/sh` есть.

## Что ещё имеет срок

- Сертификаты `vps-init` (выпущены при подготовке 2026-10-18 на 365/364 дня): Portal, Graph, Data Protection, PostgreSQL TLS — окончание около **2027-10-17**. Проверка: `openssl x509 -inform DER -in /srv/sikkerheit-test/config/graph.cer -noout -enddate` (аналогично `portal.cer`, `dataprotection.cer`; `db-secrets/server.crt` и `certificates/postgres-ca.crt` — PEM без `-inform DER`). Без перевыпуска к сроку: не работают вход в портал, сбор Graph и подключение к БД. Процедуры перевыпуска сейчас нет; подготовить её к **2027-09** — ближайший срок после AWS.
- TLS портала и агента (Let's Encrypt, общий Caddy) обновляется автоматически.
- PostgreSQL: на сервере с 14 декабря 2026 работает 17.12. Выпуски 17 выходят раз в квартал, ближайший — **2027-02-11**. Когда новый выпуск появляется на Docker Hub, ежедневная проверка `security-ci` на GitHub завершается ошибкой, пока закреплённый образ не обновлён. Дальше — [порядок обновления базы](vps-database-update.md).
- IAM access keys и новые B2-ключи бессрочны; плановая ротация — отдельное решение владельца, сейчас не настроена.

## Что по-прежнему называется pilot или test и не должно вводить в заблуждение

Переименования не выполнялись. Эти имена остаются и обозначают постоянную работу:

- Compose-проект `sikkerheit-test`, контейнеры `sikkerheit-test-app-1`/`-db-1`, каталоги `/srv/sikkerheit-test`, `/srv/sikkerheit-test-artifacts`, файл `infra/vps/compose.hostinger-test.yml`, образ-тег `…company-m365-pilot-20261021-candidate01` в `Environment=SIKKERHEIT_IMAGE` unit-файлов backup/watch (не влияет на запуск).
- Хранилище: bucket B2 `sikkerheit-test-backup-20261018`, prefix `company-m365-pilot-20261022/`; bucket AWS `sikkerheit-company-pilot-journal-…`; IAM-пользователи `SikkerheitCompanyPilot-writer/recovery-20261022` с inline `PilotScope`; ключи B2 `sikkerheit-company-pilot-*`.
- Сервер: таймеры `sikkerheit-company-pilot-backup/watch` и их описания со словом pilot; файлы `pilot-plan.json`, `pilot-guard.json`, `pilot-watch.json`; `pilotGuard` в `config.json`; поля отчёта `pilotCurrentBytes`, `pilotEndsAt` (теперь `null`); каталоги `…/company-m365-20261022-candidate04/observation/` (`control.py`, `context.json` с историческим `stopAt`).
- Mac и код: `tools/vps/pilot_*.py`, `tools/pilot/*`, `.dev/company-storage-pilot-20261022/`, `company_observation*.py`, Entra-приложения «… VPS test».

## Что проверено и что нет

Локально (2026-11-08): модульные тесты `tools/vps/tests` (план, guard, watch, backup, B2, IAM-политики и симуляция, recovery, `pilot_permanent*`, удалённая программа на синтетическом дереве, откат), `vps-dry-run` на синтетической директории, запрет скрытых символов. Не проверено: реальные вызовы AWS, B2, restic на VPS, новый ключ B2, настоящий systemd на VPS, поведение Compose/`docker start` при реальной копии, привязка пустого `AteraInventory__StopAt` в .NET. Это проверяется шагами 2–8 с владельцем.
