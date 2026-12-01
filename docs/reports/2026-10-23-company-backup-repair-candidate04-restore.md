# Исправление backup и полное восстановление candidate04 — 23 октября 2026

## Результат и разрешение

Владелец явно разрешил исправить конфликт backup/watch, выполнить **одну** внеплановую копию с краткой остановкой только Sikkerheit и затем проверить candidate04 в отдельной среде. Исправление установлено, единственный backup успешен, полная локальная проверка восстановления завершена и стенд удалён. Повторять этот DR автоматически не требуется.

Приложение на VPS не обновлялось. M365, grants, роли, политика v2 и все шесть informational checks сохранены; оценка выключена. Дневное/недельное расписание, cutoff 5 ноября 09:30 Oslo и storage end не менялись. Новых доступов, подписок и production dependencies нет. Windows all-history fix из рабочего дерева в candidate04 не переносился.

## Причина и исправление

23 октября в 04:00 Oslo backup завершился `BlockingIOError` до создания snapshot: одновременно storage watch держал общую `.maintenance.lock`. Прежняя verified копия оставалась свежей, поэтому проверка возраста сама не обнаруживала упавшее задание.

Добавлена отдельная `tools/vps/backup_lock.py`: только процесс backup ждёт блокировку до **120 секунд**, затем при таймауте отказывает до остановки app. Watch/end сохраняют неблокирующее поведение. Обёртка вызывает прежнюю реализацию backup и возобновляет ровно исходный app ID. Исходный `backup.py` candidate04 не изменён, его SHA-256 до/после `0c7aa8dfbd88fb8a7dc36d0f43d2dfa46b7304320f451e34c6f7f7ed217606ef`.

На VPS установлен только root-owned wrapper в `/srv/sikkerheit-test-artifacts/company-backup-lock-20261023/` и drop-in `/etc/systemd/system/sikkerheit-company-pilot-backup.service.d/20-maintenance-wait.conf`, заменяющий `ExecStart`. `ExecStartPost`, environment, timers, watch/end, Caddy и app composition сохранены. Выполнен `daemon-reload`, без перезапуска Docker/Caddy/БД. Wrapper SHA-256 `4c700603769e60b7fde84a66895336c1cb53d9712d478dff2d0d15cd05712e12`.

Наблюдение теперь дополнительно читает `systemctl show` этого backup service и сообщает `backup_service_failed`, даже если предыдущий snapshot младше 26 часов. Изменение read-only helper не устанавливает код в app и не меняет разрешённую область наблюдения.

## Единственная новая копия

| Поле | Значение |
| --- | --- |
| Задание | 09:20:07–09:20:29 Oslo, exit 0 / Result=success |
| Snapshot | `d2db3dbab4435e02a3d208dd2cdb91d7ecbc4edd2669cdcb44dbadc1af7057a4` |
| Restore boundary | `2026-10-23T07:20:15.082239+00:00` |
| Verified | `2026-10-23T07:20:29.598503+00:00` |
| Независимое скачивание | 58 pinned versions, 9 427 015 bytes, существующий read-only B2 recovery identity |
| Authenticated payload | 67 файлов; Restic `check --read-data`, snapshot ID и все manifest hashes проверены без сети |
| Данные | 4 completed runs, 52 user subjects, 252 Graph facts, 264 observations/assessments с учётом SYS |

Вызов `systemctl start` выполнен ровно один раз; локальный intent и серверный marker предотвращают повторный запуск после неоднозначного ответа. Повторной копии или дополнительного M365 сбора не было. 22 секунды — длительность задания целиком, не отдельное измерение недоступности портала. Возобновлён прежний app ID, `/ready=200`.

## Проверенный артефакт и изоляция

- Image `sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3`.
- Host DLL `ebf1dda5f766ebac47638128a1c6b58386cd0652426039901cbd32ea5cd3e152`.
- Contracts DLL `f3f11c23ba639b631863c909c2c276b51d1aca6396d77c49949cf97a5f826925`.

Image и фактические DLL внутри запущенного стенда сверены. Из backup восстановлены identity/source archive candidate04 и operational escrow; приложение из текущего дерева не пересобиралось. Пересобраны только diagnostic probes против замороженных DLL, с пустыми внешними NuGet sources.

Новые volumes имели label `sikkerheit.restore=sikkerheit-candidate04-restore-20261023`; Compose containers/networks — собственный project label. App/БД находились только во внутренней сети; HTTP relay опубликован на loopback. Наружу разрешён только exact-host AWS CONNECT proxy. Graph/Entra egress отказал. Jobs/Scheduler/MigrateOnStart в стенде false; runtime writer заменён существующим read-only recovery identity до запуска app/probe. Production cookies не использовались, техническая сессия создана только в локальной БД.

## Ключи, журнал и история

Три RSA-3072 сертификата прошли sign/verify. Проверены DP roundtrip, wrong-purpose rejection, cursor HMAC/wrong-key, nonce key, PostgreSQL VerifyFull TLS, безопасная runtime role, 37 tables, 23 FORCE RLS tables и пустая чужая организация.

В свежем dump **нет token caches**: первичный keys probe честно остановился с `no_real_encrypted_cache_to_verify`. Для проверки реального расшифрования использован один настоящий ciphertext из более раннего pinned snapshot `0ac078f6…`: старый repository и authenticated manifest проверены офлайн, извлечён только encrypted cache specimen. Свежие восстановленные DP keys успешно расшифровали его; значение не выводилось, в Microsoft не использовалось. Это исторический specimen, не кэш свежего snapshot. Извлечённые старые plaintext payload/дамп, COPY output и ciphertext specimen после проверки удалены.

Настоящий AWS `restore-replay --since <authenticated T>` выполнен дважды **только на локальной восстановленной БД**. Оба прохода: non-drill, все 8 steps, verification passed. В окне replay 0 записей; отдельно production S3 reader проверил 1 историческую immutable запись. Повтор не продвинул policy epoch второй раз (`nextVersion=10000`, second `alreadyAdvanced=true`). Облачные записи для наполнения окна не создавались.

На второй одноразовой БД прошли пять synthetic restrictive actions, crash lease reset, deletion grace, quarantine/orphan removal и idempotence. Основная восстановленная история не изменялась этими fixtures.

По canonical JSON до/после replay и fixtures сохранены все 4 runs, 54 subjects, 264 observations и 264 assessments, включая evidence/basis_snapshot. Отдельно относительно baseline 22 октября сохранены все исходные 3 runs и их 201 observation/assessment с SYS; изменения `subject.last_seen_at` от четвёртого штатного сбора учтены. Каждый из четырёх runs содержит 63 Graph facts. Дубли ID, within-run `(subject,check)` и assessment-per-observation отсутствуют. Все 252 M365 assessments informational, result/severity=null.

## Приложение и отчёт

**24 HTTP/API checks passed**: health/ready, portal assets, 401/404, локальный Admin, organization/connection/policy, все runs, current=69 и history=264 с полным cursor traversal (100+100+64), шесть M365 checks, audit/staff и загрузка сохранённого HTML. История API сопоставлена со всеми IDs из SQL; current projection соответствует последним фактам. Локальные `/me.reportAutomation` processing/schedule=false.

Скачан существующий W42 report из backup. Это проверка сохранности файла и приложения; **не приёмка ещё не завершённой W43**. Настоящий W43, DST и реальная выдача после 26 октября 06:00 Oslo остаются в почасовом наблюдении. Настоящие Entra Technician/Reader, новый MFA challenge, G1/G2 и весь срок пилота этим DR не закрываются.

## Сохранность и очистка

Все защищённые hashes config/certificates/credentials/Caddy/systemd units, сети, M365 policy/connection и прежняя история на VPS сохранены. На исходной сверке 26 из 27 соседей неизменны; `/varde-app` получил другой container/image в **09:19:49 Oslo**, до нашего backup в 09:20:07. Наши mutation commands целились только в Sikkerheit backup wrapper/drop-in/service. Происхождение отдельного обновления Varde не установлено; откат/перезапуск не выполнялся. От post-backup baseline до окончания DR все 27 соседей, app StartedAt/config и история неизменны.

Локально все 27 исходных контейнеров сохранены. Во время проверки появились два чужих тестовых контейнера; не менялись. Свой Compose project, два volumes, сети, восстановленные plaintext files/keys/password, исторический specimen, техническая cookie/CSRF receipt и оба временных probe build directories удалены. Исходный recovery escrow сохранён. Encrypted repositories, хэши и private receipts оставлены 0700/0600. Новых постоянных локальных служб нет.

Приватные доказательства: `.dev/company-backup-repair-20261023/`, `.dev/company-candidate04-restored-20261023/`; `qualification-result.json`, `cleanup.json`, `post-dr-preservation.json`, `historical-cache-provenance.json`. Финальный readback: exact candidate04, ready=200, backup verified, storage watch healthy, 0 assessed M365 rows/duplicates/failed jobs, Jobs/Scheduler=true по прежнему разрешению.

## Проверки и эксплуатационные ограничения

7 lock tests и 10 monitor tests passed; 12 Python sources parsed; source-text check passed. Полный DR выше выполнен реально, не заменён unit tests. Изменены только operational tools/tests/docs; commit/push и сборка Development Package не выполнялись.

Таймаут ожидания блокировки ограничен: при watch дольше двух минут backup откажет и наблюдение сообщит о service failure. Новая обёртка хранится отдельно от замороженного source archive candidate04: при полном восстановлении **самого systemd расписания** её и drop-in нужно восстановить из operational исходников проекта. Этот DR проверял приложение/данные/ключи/replay, автоматическое включение расписания на восстановленном сервере не выполнялось. Rollback ремонта — удалить только новый drop-in и выполнить daemon-reload после согласования; оригинальная unit/source сохранены в серверном artifact. Повторный backup не является частью rollback.
