# Повторное восстановление candidate04 после ночной копии

## Завершено 23 октября 2026 — автоматически не повторять

Владелец отдельно разрешил исправить конфликт backup/watch и выполнить **одну внеплановую копию**. [Полный протокол](../reports/2026-10-23-company-backup-repair-candidate04-restore.md): snapshot `d2db3dba…`, restoreSince `2026-10-23T07:20:15.082239+00:00`, exact candidate04 восстановлен; все 4 среза/252 Graph facts/264 строки истории проверены, исходные 3 сохранены. Ключи/RLS, настоящий AWS replay и повтор, 5 fixture actions и 24 HTTP checks прошли. В свежей копии cache отсутствует; реальные DP keys проверены на authenticated историческом ciphertext, без Microsoft login. Стенд, volumes, plaintext keys и техническая сессия удалены. Completion `.dev/company-candidate04-fresh-restore-20261022/completion.json`, proof `.dev/company-candidate04-restored-20261023/qualification-result.json` и `cleanup.json`.

Поручение этого runbook **выполнено**; следующие heartbeat продолжают только наблюдение/W43 по ранее заданным срокам и не повторяют DR/backup. Известный сбой backup исправлен, service result=success, новая копия verified, storage watch healthy. M365/оценка/расписание сохранены. Ниже — историческое ожидание и критерии до нового разрешения, не активное требование повторного запуска.

## Разрешение и текущее состояние

22 октября 2026 владелец разрешил восстановить свежую резервную копию с тремя срезами в отдельной среде, проверить приложение, ключи, журнал и историю. Рабочий VPS и M365 менять нельзя, оценку включать нельзя. После обнаружения, что последняя копия предшествует третьему сбору, владелец выбрал **дождаться штатной ночной копии и проверить её**. Внеплановый backup и остановка рабочего app не разрешены этим этапом.

Статус: **ожидается новая штатная копия; восстановление candidate04 не выполнено**. Полная прежняя проверка относится к candidate03, её нельзя выдавать за этот результат.

Read-only baseline сохранён в `.dev/company-candidate04-fresh-restore-20261022/before.json`, runtime — `before-runtime.json`. На 22 октября 21:08 Oslo: три completed runs, 189 Graph observations, 201 строка общей истории; M365 informational, Jobs/Scheduler=true. Последний verified snapshot `0ac078f6302d547150d63502ec4f5bdac949feebcda0a051edde042c2f2dbe10`, restoreSince `2026-10-22T18:11:10.834330+00:00`, содержит только два среза. Его encrypted repository независимо скачан read-only B2 identity: 54 pinned versions, 9 026 900 bytes, cloudWrites=false. Это скачивание не является проверкой восстановления.

Штатный backup timer прочитан без изменений: `OnCalendar=*-*-* 02:00:00 UTC`, то есть ближайший запуск **23 октября 04:00 Oslo**. Дневной сбор идёт после 03:00 Oslo, поэтому в новой копии ожидается уже **не менее четырёх** срезов. Проверить все имеющиеся и обязательно сохранность трёх исходных, не удалять дополнительную историю ради фиксированного числа.

## Условие продолжения

Существующее почасовое наблюдение `sikkerheit-m365` должно продолжить эту проверку один раз, когда появился новый verified snapshot с restoreSince после `2026-10-22T18:40:51.484915Z`. Не запускать backup, collection, службу, migration или replay на VPS. Не менять timer, grants, роли, сертификаты, policy или tenant. Сначала получить свежий read-only capture/runtime через существующие helpers с новыми именами квитанций. Убедиться, что exact candidate04 всё ещё установлен и оценка выключена. При смене образа/области остановиться и сообщить конкретное расхождение.

До cutoff пилота ожидать новую копию без повторяющихся уведомлений. Недоступность Docker/escrow/recovery key или просроченная копия — конкретный blocker; не менять внешние доступы и не запускать Docker Desktop/чужие контейнеры без отдельного разрешения. Выполнение зависит от доступности локального executor Codex.

## Отдельная среда и проверяемый артефакт

- Новый приватный workspace под `.dev/`, 0700/0600, уникальный Compose project/volumes с собственными labels. Не переиспользовать существующие или чужие volumes. Снять baseline всех локальных контейнеров до работы; Claude Code может работать параллельно.
- Image `sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3`; Host DLL `ebf1dda5f766ebac47638128a1c6b58386cd0652426039901cbd32ea5cd3e152`; Contracts `f3f11c23ba639b631863c909c2c276b51d1aca6396d77c49949cf97a5f826925`. Не пересобирать приложение из изменяемого рабочего дерева.
- Переиспользовать `tools/vps/pilot_recovery.py`, `full_restore_material.py`, `full_restore_runtime.py`, `full_restore_verify.py`, `full_restore_http.py`, `requalify_restore.py` как проверенные строительные блоки. У них исторические constants и предположения candidate02/03/один run: требуется новый scoped driver и проверка ожиданий, прямой запуск старого requalify_restore запрещён.
- Image и publish candidate04 доступны в `.dev/company-portal-presentation-20261022/`; identity — `deployment-identity.json`. В новом payload проверить `offline-material/company-m365-candidate04/identity.json`, manifest/source archive и observation escrow, а не candidate03 identity.
- Runtime только на internal network, PostgreSQL TLS VerifyFull, app/replay/probe с Jobs/Scheduler=false, migration=false. Наружу только AWS journal через exact-host CONNECT proxy и существующий read-only recovery identity. Microsoft Graph/Entra блокируются. Только loopback HTTP. Ни writer identity, ни реальные cookies не использовать для входа в стенд.

## Последовательность и критерии приёмки

1. Независимо скачать **точный новый snapshot ID** через существующий B2 recovery key. Проверить scope, pin versions/checksums, весь Restic repository с `check --read-data`, manifest и все payload hashes без сети. Original escrow не менять. Использовать новый recovery target; скачанный двухсрезовый repository не выдавать за свежую копию.
2. Восстановить dump/files/certificates/DP keys в новые пустые volumes production restore/import code. До replay gate закрыт. Без jobs и Microsoft. Прежде чем менять локальную конфигурацию, проверить исходный authenticated payload.
3. Проверить три RSA сертификата sign/verify, реальное расшифрование сохранённого token cache без использования его в Microsoft, DP roundtrip/wrong-purpose, cursor HMAC/wrong-key, nonce key, VerifyFull TLS, runtime DB role и FORCE RLS/чужой org scope.
4. Адаптировать diagnostic probe/HTTP driver к фактическому числу runs/фактов/истории свежей копии. Старый `RestoreLabProbe.cs` и `full_restore_http.py` ожидают один run/63 facts, старый finish тоже: это не дефект многосрезовой копии. Пересобрать **только probe** против точных candidate04 DLLs без новых package sources/dependencies. Не менять production binary или уменьшать данные для прохождения assertions.
5. Реальный AWS `restore-replay` на **локальной восстановленной БД**, since из authenticated restore-status. Проверить все восемь steps и verification, повторить и доказать idempotence/однократный policy epoch. Число событий в T−5m окне сообщить фактическое; при нуле отдельно проверить историческую immutable AWS запись. Не создавать cloud records для наполнения окна.
6. Проверить отрицательные gate reports (drill, wrong since, stale, unverified), затем открыть только локальный gate. Пять restrictive fixture actions и crash lease/grace/quarantine/idempotence — только на второй одноразовой локальной БД, исходная восстановленная история не меняется.
7. Проверить HTTP health/ready, portal/assets, 401/404, API/роль, connection/policy, все runs и current/history с полной cursor pagination. Техническая сессия допускается **только в локальной копии**, без cache/dev login. Это не новая SSO/MFA приёмка.
8. Сверить данные SQL и API: три исходных run IDs ниже, их subjects/observations/assessments/evidence/basis_snapshot сохранены побайтно по canonical JSON относительно private baseline; 63 Graph facts на каждом исходном run, 52 users, повторное использование subject IDs. Проверить все дополнительные срезы из новой копии, отсутствие дублей IDs/пар within-run/assessment-per-observation, полный historical/current projection. SYS история учитывается отдельно. Все шесть M365 informational, result/severity=null, findings не превращать в security pass. Restore policy epoch может менять next policy version/аудит, но не старые строки истории.
9. Проверить image/DLL identity, internal-only app, loopback bind, proxy allowlist/logs. Снять новый read-only VPS capture/runtime: соседние container IDs/StartedAt/config/certs/Caddy/networks и M365 настройки неизменны. Естественные scheduled jobs/новая история не являются нашими изменениями. Рабочие Jobs/Scheduler остаются true до прежнего cutoff; локальные false.
10. Удалить только собственный Compose project/volumes по labels, plaintext payload/скопированные ключи/password/техническую cookie. Сохранить encrypted repository и приватные receipts. Чужие lifecycle changes документировать, не перезапускать автоматически. Записать отчёт в `docs/reports/`, обновить этот статус/карту, сохранить machine-readable completion. Не повторять DR на следующем heartbeat после подтверждённого завершения.

Исходные run IDs: `01a16320-152e-7985-bb6f-f207aeda9bd7`, `01a1643e-86de-705e-a468-428c34392df8`, `01a164cf-9a9a-7e4a-96f0-f74f5cf7858f`.

Успех объявляется только после фактического выполнения и cleanup. G1/G2, агенты Windows/macOS, реальные Technician/Reader и SSO/MFA этим восстановлением не закрываются. Оценка не включается.
