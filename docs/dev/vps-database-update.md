# Обновление базы данных на VPS

Минорный выпуск PostgreSQL 17 меняет только программу. Каталог данных остаётся прежним, выгружать и загружать данные не нужно. Выпуски выходят четыре раза в год: во второй четверг февраля, мая, августа и ноября, ближайший — 11 февраля 2027. PostgreSQL 17 поддерживается до 8 ноября 2029. Для перехода на PostgreSQL 18 этот порядок не подходит.

Образ базы закреплён в `infra/vps/compose.yml` (сервисы `db-material` и `db`) вместе с хэшем, потому что тег на Docker Hub могут пересобрать под тем же именем. Из этого файла образ берут интеграционные и контрактные тесты, проверка запуска образа приложения (`tools/security_ci/host_runtime/run.py`) и репетиция ниже, поэтому они всегда проверяют ту же базу, что будет на сервере.

Обновляет `tools/vps/database_update.py`: `plan` только читает, `apply` обновляет. Возврат — та же команда с предыдущим образом.

## 1. Подготовка на Mac

1. Прочитать примечания ко всем выпускам между текущим и новым: [postgresql.org/docs/17/release.html](https://www.postgresql.org/docs/17/release.html), раздел «Migration to Version 17.N». Там перечислены действия после обновления, обычно перестроение индексов определённого вида. На 14 декабря 2026 в нашей схеме только индексы btree, нет столбцов `char`, секционированных таблиц и расширений, кроме `plpgsql`.
2. С разрешения владельца загрузить новый образ на Mac и заменить обе строки в `infra/vps/compose.yml` на `postgres:17.N-alpineX.Y@sha256:…`. Хэш печатает `docker buildx imagetools inspect postgres:17.N-alpineX.Y` (строка `Digest`).
3. Запустить интеграционные и контрактные тесты.
4. Отрепетировать обновление, около десяти минут. Образы должны быть загружены заранее для платформы сервера:

```bash
python3 -I tools/vps/tests/database_update_rehearsal.py --app-image sha256:ОБРАЗ_ПРИЛОЖЕНИЯ_С_VPS --previous postgres:17.N-alpineX.Y@sha256:ОБРАЗ_БАЗЫ_С_VPS --work .dev/database-rehearsal-ДАТА
```

Репетиция поднимает копию сервера с вымышленными клиентами: настоящие файлы Compose, настоящий образ приложения, его миграции и `/ready`. Она спрашивает план, обновляет базу, возвращает её после новых записей, затем ломает обновление: образ не запускается, Compose обрывается посреди возврата, у контейнера базы есть настройка, изменённая вручную, приходит запрос на остановку, приложение не становится готовым, процесс убит, каталог данных испорчен. После каждого случая сравниваются строки, версия, файлы и работа приложения, после удачных обновлений — ещё TLS `VerifyFull`, `FORCE RLS`, копия с восстановлением и все индексы.

## 2. Когда можно обновлять сервер

- Владелец прямо разрешил обновление и его дату. Портал и приём данных от агентов недоступны примерно минуту, а если новая версия не подойдёт и придётся возвращаться — до пяти минут. Агенты потом отправляют данные сами.
- Не идёт выпуск приложения. У базы меняется контейнер, а контроллер выпуска сверяет его идентификатор от `capture` до `final`. Начатый выпуск сначала закончить или начать заново под новым именем после обновления. Следующий выпуск прочитает новый идентификатор сам.
- Начало через 1–7 минут после :00, :15, :30 или :45. Не с 01:30 до 02:45 (резервная копия), не с 06:05 до 06:25 и не с 12:05 до 12:25 UTC (импорт Atera).

Инструмент сам не начнёт работу в другое время, без проверенной копии не старше часа, при занятой блокировке `.maintenance.lock`, при выполняющемся задании, при нехватке места (нужно три размера базы и ещё 2 ГБ), если файлы Compose на сервере не совпадают с работающим контейнером и если подключённые к базе файлы настроек изменились после её запуска.

## 3. Порядок на сервере

Этими командами 14 декабря 2026 база обновлена до 17.12 ([протокол](../reports/2026-12-14-postgresql-17-12.md)). Для следующего выпуска заменить в них номер, хэш образа и имя каталога.

**Заранее, хоть днём.** Эти шаги сервис не затрагивают.

Загрузить образ:

```bash
ssh vardahei-vps 'docker pull --quiet postgres:17.12-alpine3.24@sha256:df4939fd88f9ee26401fafed5288c170bd5898da6bf640aa904192aed8f18c1c'
```

Создать закрытый каталог:

```bash
ssh vardahei-vps 'mkdir -m 700 /srv/sikkerheit-test-artifacts/database-17.12'
```

Положить в него инструмент:

```bash
scp tools/vps/database_update.py vardahei-vps:/srv/sikkerheit-test-artifacts/database-17.12/
```

Убедиться, что на сервере лежит тот же файл, — хэши должны совпасть:

```bash
shasum -a 256 tools/vps/database_update.py; ssh vardahei-vps 'sha256sum /srv/sikkerheit-test-artifacts/database-17.12/database_update.py'
```

Спросить план, он ничего не меняет. В `preview` должно быть `Recreate`: Compose заменит контейнер базы и ничего больше. В `refusals` до копии остаётся только `verified_backup_of_the_last_hour_required`, а вне окна ещё `start_1_to_7_minutes_after_a_quarter_hour`. Любую другую причину сначала разобрать:

```bash
ssh vardahei-vps 'cd /srv/sikkerheit-test-artifacts/database-17.12 && python3 -I database_update.py plan --root /srv/sikkerheit-test --project sikkerheit-test --work $PWD/work --image postgres:17.12-alpine3.24@sha256:df4939fd88f9ee26401fafed5288c170bd5898da6bf640aa904192aed8f18c1c'
```

Записать, что наблюдение показывает до обновления (`healthy` и `problems`):

```bash
ssh vardahei-vps 'cat /srv/sikkerheit-test/backups/pilot-watch.json'
```

**В окне.** Копию начинать через минуту после :00, :15, :30 или :45: она занимает около 40 секунд, и до конца окна остаётся запас. Приложение при этом останавливается примерно на 10 секунд, отправка и проверка копии идут уже без остановки. В ответе должны быть `Result=success` и `"state": "verified"`:

```bash
ssh vardahei-vps 'systemctl start sikkerheit-company-pilot-backup.service; systemctl show sikkerheit-company-pilot-backup.service --property=Result; cat /srv/sikkerheit-test/backups/status.json'
```

Обновить. Команда сама повторяет все проверки плана и при отказе ничего не меняет. Если окно закончилось, подождать следующего: копия годится час.

```bash
ssh vardahei-vps 'cd /srv/sikkerheit-test-artifacts/database-17.12 && python3 -I database_update.py apply --root /srv/sikkerheit-test --project sikkerheit-test --work $PWD/work --image postgres:17.12-alpine3.24@sha256:df4939fd88f9ee26401fafed5288c170bd5898da6bf640aa904192aed8f18c1c'
```

Что делает `apply`:

1. Берёт блокировку обслуживания и повторяет все проверки плана.
2. Останавливает приложение, записывает число и отпечаток строк каждой таблицы, роли, права, политики и индексы.
3. Останавливает базу, проверяет, что она закрылась чисто, и сохраняет холодную копию тома `work/database-volume.tar`.
4. Записывает новый образ в оба файла `compose.yml` (базы и приложения) и пересоздаёт только контейнер базы.
5. Сверяет версию, настройки контейнера, сеть, права и все строки с записанными.
6. Запускает прежний контейнер приложения, ждёт `/ready` и проверяет, что его соединения с базой идут по TLS.

Результат — `work/result.json`, шаги со временем — `work/state.json`. Обрыв SSH и Ctrl+C на Mac закрывают только соединение, обновление продолжается. Каталог `work` каждый раз новый: для повторной попытки указать `--work $PWD/work-2`, прежний остаётся для разбора.

## 4. Проверка после обновления

```bash
ssh vardahei-vps 'docker ps --filter name=sikkerheit-test --format "{{.Names}} {{.Image}} {{.Status}}"; docker logs --since 30m sikkerheit-test-db-1 2>&1 | grep -E "ERROR|FATAL|PANIC"; cat /srv/sikkerheit-test/backups/pilot-watch.json'
```

- База работает на новом образе, в журнале нет ошибок.
- После ближайших :00, :15, :30 или :45 в `pilot-watch.json` те же `healthy` и `problems`, что до обновления.
- Ещё одна копия той же командой, что выше, заканчивается `verified`: новый `pg_dump` прошёл весь путь. Приложение снова остановится примерно на 10 секунд.
- В портале открываются клиент и готовый отчёт, у ПК обновляется время связи.

Холодную копию удалить через несколько дней, после удачных ночных копий: в ней данные клиентов. Прежний образ не удалять: он нужен для возврата.

```bash
ssh vardahei-vps 'rm /srv/sikkerheit-test-artifacts/database-17.12/work/database-volume.tar'
```

## 5. Возврат

**Сам.** Любая ошибка после остановки приложения возвращает прежние файлы и прежний образ. То же делает `kill` процесса на сервере, но после окончания текущего шага. Если на обратном пути не удался один вызов Docker, инструмент повторяет его. Команда заканчивается кодом 1 и причиной, вывод новой базы сохранён в `work/failure.txt`. Последний шаг `service_ready_on_previous_version` означает, что сервис снова работает на прежней версии.

Если последний шаг другой, сервис не работает. Что делать, зависит от причины:

| Причина | Действие |
| --- | --- |
| `database_rows_differ`, `database_rights_or_schema_differ` или `rows_written_by_the_new_version_not_compared_app_left_stopped` | Приложение не запускать: данные после возврата не совпали с записанными или их не удалось прочитать. Нужен разбор |
| Любая другая | Выполнить команды из пункта «Процесс прервался» ниже |

Причина `container_settings_differ` означает, что у контейнера базы была настройка, которой нет в файлах Compose, например после `docker update`. Сервис после возврата работает, но уже без неё. Разница записана в `work/settings.json`.

**Позже.** Если ошибка нашлась через часы или дни, повторить раздел 3 с предыдущим образом и новым каталогом. Новые записи сохраняются, формат данных у выпусков 17 общий. Предыдущий образ для 17.12:

```text
postgres:17.11-alpine3.24@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24
```

**Процесс прервался** (убит, сервер перезагрузился). Остановленные контейнеры сами не запускаются. Последний шаг и исходное место каждого сохранённого файла записаны в `work/state.json`. На сервере, от root:

```bash
cd /srv/sikkerheit-test-artifacts/database-17.12/work && cat state.json
```

Если последний шаг — `database_updated`, новая база уже проверена, и нужна только команда `docker start sikkerheit-test-app-1`. Иначе вернуть прежние файлы и прежний образ:

```bash
cat compose-1.yml > /opt/sikkerheit/infra/vps/compose.yml; cat compose-2.yml > /opt/sikkerheit/releases/company-m365-20261022-candidate04/infra/vps/compose.yml
```

```bash
cd /opt/sikkerheit/infra/vps && SIKKERHEIT_ROOT=/srv/sikkerheit-test SIKKERHEIT_PROJECT=sikkerheit-test docker compose --file compose.yml --file compose.hostinger-test.yml up --detach --no-deps --pull never --wait db && docker start sikkerheit-test-app-1
```

**Каталог данных повреждён.** Холодная копия подходит, только если приложение после неё не запускалось: иначе в базе есть более новые записи, и нужно [восстановление с replay](vps-deployment.md#7-восстановление-с-обязательным-replay). Сверить `sha256sum database-volume.tar` со значением `coldCopy` в `state.json`, выполнить обе команды ниже, затем вернуть файлы и образ, как в предыдущем пункте:

```bash
docker stop sikkerheit-test-app-1 sikkerheit-test-db-1
```

```bash
docker run --rm --pull never --network none --user 0:0 --entrypoint sh --mount type=volume,src=sikkerheit-test_database,dst=/data --mount type=bind,src=/srv/sikkerheit-test-artifacts/database-17.12/work,dst=/copy,readonly postgres:17.11-alpine3.24 -euc 'find /data -mindepth 1 -delete; tar -C /data -xpf /copy/database-volume.tar'
```

## 6. Что не меняется вместе с базой

Закрытые сценарии восстановления и лабораторий (`tools/vps/full_restore_*.py`, `pilot_restore_database.py`, `tools/external_checks/native*_host_lab.py`) и отчёты закреплены на образе своего времени и остаются как есть. Контейнер `db-material` один раз копирует сертификаты при установке и при обновлении не запускается.
