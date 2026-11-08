# Подготовка пилота: состояние и следующие действия

Обновление 2026-11-08: по решению владельца пилотов, гейтов G2/G3 и формальной приёмки агентов не будет; сервис работает в боевом режиме на текущем VPS ([решение](../WORKFLOW.md), [снятие сроков](vps-permanent-operation.md)). Разделы ниже — история подготовки.

Обновление 2026-10-25: по решению владельца для внутреннего RMM-выпуска обязательный сертификат отменён. Установка, release verifier, Atera preflight и workflow допускают unsigned MSI с утверждёнными SHA-256/версией/архитектурой; Authenticode — дополнительная опция. Исторические требования подписи ниже не являются текущим блокером. Актуальный процесс — [agent-release](agent-release.md), [подготовка Atera](agent-client-preparation.md); реальный Atera запуск и безопасный канал enrollment key ещё требуют проверки. Согласованный короткий профиль — [четыре часа без семи суток](pilot-expansion.md#приёмка-без-семи-суток).

Обновление 2026-10-31: владелец решил **не продлевать** окно company-пилота и перейти к следующему этапу. Расписания не менялись. По read-only проверке VPS 31 октября: `sikkerheit-company-m365-observation-end.timer` — 5 ноября 08:30 UTC (09:30 Oslo), `sikkerheit-company-pilot-end.timer` — 5 ноября 08:37:31 UTC; end останавливает собственные backup/watch и app `sikkerheit-test-app-1`, автозапуска нет, DB-контейнер и соседи не затрагиваются. После этого портал и agent API перестают отвечать, а запись бэкапов и журнала прекращается; recovery доступен до 31 декабря. Для работы после 5 ноября нужны отдельные решения о новом окне записи и хранении ([company-storage-pilot.md](company-storage-pilot.md)).


Обновление 2026-11-01: разделы ниже с датами 22–23 октября (в том числе «оценка выключена» и «информационный режим») описывают состояние на ту дату. Сейчас у company tenant policy v4: M365-001…006 в режиме assessed с 27 октября ([протокол](../reports/2026-10-27-m365-assessed-activation.md)). С 22 октября по 1 ноября на VPS выполнено 15 сборов, все completed, без failed. Недельный отчёт W44 должен сформироваться автоматически в понедельник 2 ноября в 06:00 Oslo. Следующий этап — [план от 1 ноября](m365-next-steps-2026-11-01.md).

Обновление 2026-11-01, вечер: владелец изменил решение 31 октября — сервер остаётся на этом VPS, окно записи продлено до 31 декабря 2026, recovery до 31 января 2027. Таймеры `pilot-end` и `m365-observation-end` перенесены на 31 декабря, остановка импорта Atera — тоже. Выполнено и проверено в ту же ночь: [vps-continued-operation-2026-11-01.md](vps-continued-operation-2026-11-01.md).

Обновление 2026-11-02: на VPS выкачен образ `a7561f77…` — портал и отчёты по реальным источникам клиента (Microsoft 365 и ПК), снимок отчёта v7. Миграций по-прежнему 22; окно записи, таймеры и остановка импорта Atera не менялись. Протокол — [2026-11-02-integrations-release.md](../reports/2026-11-02-integrations-release.md).

## Три новых сборщика прошли привилегированный read-only прогон — 2026-10-23

[Протокол](../reports/2026-10-23-privileged-new-collectors.md): WIN-024 под LocalSystem на Windows x64 и MAC-009/010 под root на ARM64 Mac mini collected, 13/13 + 22/22 OS-reference comparisons, 0 replacements/abandoned; console UID501, baseline и SHA проверены. Свои задачи/каталоги/процессы очищены. На mini отсутствующая screensaver preference/два receipts остаются null; root CLI не подтверждает launchd/реальную блокировку/MDM/актуальность XProtect. Следующий этап — отдельно согласованные installed-agent/lifecycle/4h и остальные architecture/network gates. VPS/tenant/режимы/расписание не менялись. Ниже — исходный статус локальной реализации до этих запусков.

## Дополнительные проверки и короткий допуск подготовлены локально — 2026-10-23

[Реализация/проверки](../reports/2026-10-23-pilot-expansion.md), [runbook](pilot-expansion.md): WIN-024, MAC-009/010, UI/report, совместимость старых политик и internal-pilot-4h вместо обязательного семидневного окна для ограниченного внутреннего пилота. 77 contract/26 integration, нагрузка 40 org/400 synthetic devices, agent/unit/frontend/tooling и стандартные схемы прошли; OS skips перечислены в протоколе. Реальный четырёхчасовой установленный агент/fault/lifecycle, Windows LocalSystem WIN-024 и root/launchd MAC-009 ещё требуют квалификации. На VPS эти изменения не установлены; tenant/режимы/расписание не менялись. Гейты полного выпуска сохраняются.

## Backup и полный DR candidate04 подтверждены — 2026-10-23

[Протокол](../reports/2026-10-23-company-backup-repair-candidate04-restore.md): конфликт backup/watch исправлен отдельным lock-wait wrapper; одна явно разрешённая копия verified. Точный candidate04 восстановлен независимо: 4 среза/252 Graph facts/264 history, ключи/исторический cache decrypt, AWS replay×2, 5 restrictive fixtures, 24 HTTP checks; стенд удалён. M365/оценка/расписание не менялись. Завершение отмечено в [runbook](company-candidate04-fresh-restore.md); повторный DR не назначать. W43 после 26 октября, Entra Technician/Reader, весь срок наблюдения и G1/G2 остаются открыты.

## Windows: синтетический этап подтверждён, нативный ожидает ВМ — 2026-10-22

[Протокол](../reports/2026-10-22-windows-synthetic-pipeline.md): 5 профилей/23 checks/115 наблюдений, полные ожидаемые результаты, регистрация/приём/история/отчёт, смешанная нагрузка 40 org/400 devices/800 новых пакетов и 400 repeats. 331 выбранный тест passed без skips. Дефект all-history, скрывавший historical, исправлен локально одним predicate; **VPS не обновлялся**, M365/оценка/расписание не менялись. Нативная Windows-ВМ требовала включения/пароля шифрования, реальные LocalSystem/WMI/engine тесты не выполнены. ARM64 payload и отдельный стенд подготовлены; x64/физический TPM/подпись/семь суток/SP-04/SP-05 остаются открытыми. 27 исходных локальных контейнеров сохранены; исчезновение двух прежних контейнеров отмечено в протоколе, чужие ресурсы не восстанавливались.

## Первый scheduled M365 сбор подтверждён — 2026-10-22

[Read-only результат и история](../reports/2026-10-22-company-m365-first-scheduled-collection.md): completed 20:40:51 Oslo, 45,687 с, attempts=1; все 52 users/63 факта, без изменения evidence/объяснений. Сохранены два manual baselines и их строки; DB/UI current69/history201 без дублей. 27 VPS соседей/config/сети/policy сохранены, шесть M365 informational, Jobs/Scheduler=true. Новый сбор этой проверкой не заказывался. Weekly W43, реальные Technician/Reader и весь срок наблюдения/G1/G2 ещё открыты. Ниже — первоначальная активация до завершения планового задания.

## Company M365: расписание включено, оценка выключена — 2026-10-22

[Четыре этапа](../reports/2026-10-22-company-pilot-four-stages.md), [runbook](company-m365-observation.md): explicit daily/weekly + hourly Codex approval получено, Jobs/Scheduler=true, daily 03:00 Oslo с jitter, Monday report 06:00; cutoff 5 ноября 09:30, прежнее storage end 09:37. Все шесть M365 informational, policy/первые два среза/27 VPS соседей/config сохранены. 62 unit, 45 integration, 8 monitor tests passed; первый scheduled run ещё ждёт 22 октября 20:40:05 Oslo. В настоящем Entra только Admin assignment, Technician/Reader нет: live входы этих ролей открыты, создания/выдачи прав не было. W43 acceptance после 26 октября 06:00, hourly heartbeat `sikkerheit-m365` ACTIVE. Предварительная offsite копия `0ac078f6…` verified, новый full DR не повторён. G1/G2 и наблюдение за всем сроком открыты. Ниже — исторический этап до разрешения расписания.

## Повторный ручной сбор и история проверены — 2026-10-22

[Сравнение](../reports/2026-10-22-company-m365-second-collection.md): ровно один новый manual run completed, 45,994 с, attempts=1; те же 52 users/63 факта и объяснения. Первый срез неизменен; UI current=69, history=132 (100+32), повторных subjects/observations/assessments нет. Все шесть checks informational, Jobs/Scheduler=false. 27 соседей, действующий Caddy/сети/config/credentials/policy сохранены. Новый offsite snapshot `c03dbbda…` runtime verified; независимый full DR именно этой копии не повторён. Повторный сбор закрыт; реальные Entra Technician/Reader, завершённая отчётная неделя, оценка/расписание/оповещения и G1/G2 ещё требуют отдельных действий. Ниже — состояние до второго сбора.

## Candidate04 установлен, три замечания портала закрыты на VPS — 2026-10-22

[Рабочая приёмка](../reports/2026-10-22-company-portal-candidate04-deployment.md): по разрешению владельца установлен ранее проверенный image `c5773d6b…`, точные DLL hashes подтверждены. Только app заменён; 27 соседей, текущий Caddy/сети/config/credentials и M365 hashes сохранены. Настоящий Admin SSO/роль, шесть checks/69 informational rows, выключенная автоматизация/пауза/disabled кнопка отчёта подтверждены. Read-only renderer на VPS показал 63 объяснения и шесть нейтральных checks на трёх языках; W43 только watermarked simulation, production reports/jobs=0. Оценка/Jobs/Scheduler выключены. Post-update backup `e616e115…` runtime verified; независимый full DR нового snapshot не повторён. Реальные Entra Technician/Reader, новое MFA, повторный сбор и G1/G2 остаются открыты. Ниже — исторический локальный этап до установки.

## Три замечания портала исправлены, ожидается разрешение переноса — 2026-10-22

[Candidate04 / повторная локальная приёмка](../reports/2026-10-22-company-portal-presentation-fix.md): нейтральные названия шести checks/63 сохранённых объяснения в HTML nb/nn/en, честные статусы автоматизации/паузы и баннер выключенной оценки; 25 unit, 16 frontend, 53 API, 72 visual variants и стандартная проверка контрактов прошли. Source/image/rollback proposal подготовлены; **на VPS остаётся candidate03, установки не было**. Jobs/Scheduler=false, M365 и соседи сохранены. Свой стенд/keys/sessions удалён. Реальные Entra Technician/Reader, production acceptance после переноса, новое MFA и G1/G2 остаются открыты. Предыдущие замечания ниже описывают исходную приёмку до исправления.

## Портал M365 проверен, отчёт требует доработки представления — 2026-10-22

[Приёмка](../reports/2026-10-22-company-portal-acceptance.md): настоящий Admin SSO и шесть M365 checks/63 информационные строки подтверждены; локальные роли Admin/Technician/Reader, 53 API checks и 15/15 report tests прошли на точном candidate03. Entra входы Technician/Reader и новое MFA не проверены. Production отчётов/заданий отчётов нет, VPS/26 соседей/M365/config hashes неизменны, Jobs/Scheduler=false. До клиентской отправки нужны детали шести информационных checks в HTML, фактический статус автоматизации и пояснение «оценка выключена» вместо возможного прочтения зелёного нуля как успеха. W43 завершится 26 октября; просмотренный макет явно помечен как симуляция. Свой стенд удалён; повторная остановка локального CRM SQL рассмотрена отдельно. Допуск G1/G2 и окончательная приёмка отчёта открыты.

## Техническая проверка восстановления M365 закрыта — 2026-10-22

[Candidate03 установлен и повторно восстановлен](../reports/2026-10-22-company-restore-fix-deployment.md) из новой внешней копии: 60 файлов, те же deployed image/Host DLL, данные/RLS, DP/ключи, настоящий AWS replay/повтор, пять ограничительных сценариев и 20 HTTP checks прошли. Исправление точности времени прошло 21/21 unit. **DR gate этого внутреннего M365 этапа закрыт.** 26 постоянных VPS соседей, DB/Caddy/сети/config/credentials и M365 data hashes сохранены; Jobs/Scheduler=false, шесть checks informational. Локальный стенд удалён; отдельно остановившийся Mac CRM SQL возвращён в работу по разрешению владельца, причина остановки не подтверждена. Человеческая приёмка, новый SSO/MFA, повторный сбор, расписание и G1/G2 остаются отдельными этапами. Следующий раздел описывает предшествующий прогон до установки исправления.

## Полное восстановление проверено локально, найдено исправление — 2026-10-22

[Протокол](../reports/2026-10-22-company-full-restore.md): app, реальный DP decrypt, сертификаты, данные и RLS восстановлены из B2 без VPS. Исходный и исправленный образы прошли по 20 HTTP checks; настоящий AWS replay/повтор успешны, в окне после T нет событий. Положительные fixtures на второй БД выявили ошибку округления семидневного deletion deadline; исправление прошло 21/21 unit и пять действий настоящего PostgreSQL replay с повтором. Исправлен только локальный образ; **production candidate02 содержит дефект, перенос исправления требует отдельного разрешения, его DR gate ещё открыт**. Stand уничтожен, 27 остальных локальных контейнеров сохранены; VPS/M365 не менялись. Fresh SSO/MFA, человеческая приёмка, повторный сбор, расписание и G1/G2 этим не закрываются.

## Entra: причина неполного MFA coverage подтверждена — 2026-10-22

[Read-only сверка](../reports/2026-10-22-company-entra-focused-read.md): общая MFA policy исключает всю роль Global Administrator — 5 active и 1 disabled, с дополнительным прямым исключением одной той же записи. Два GA имеют per-user enforced; три active GA остаются вне найденных CA MFA policies при per-user disabled. Passkey-группа пуста; Huntress policy нацелена только на disabled account. Назначение пяти password-only записей не подтверждено профилями; no native CBA/hardware OATH у проблемного GA уточнено. Перед изменениями нужны attribution и согласованный план защиты/аварийного доступа; assessment не включён. Policy/Jobs/Scheduler/DB/Caddy/grants неизменны, 27 containers сохранены. Это подтверждённый configuration gap, не доказательство отсутствия MFA во всех приложениях Microsoft или допуск G1/G2.

## M365: подключение и один сбор подтверждены — 2026-10-22

[Протокол первого сбора](../reports/2026-10-22-company-m365-first-collection.md): владелец вошёл/MFA, одна company organization/tenant active, policy v2 с шестью M365 checks informational. Первый отдельно разрешённый manual run completed: 52 учётные записи, 63 collected observations, девять available modules, P1=true. Workers/Scheduler=false; остальные 26 контейнеров сохранены. Внешняя копия первых данных прошла полное локальное восстановление; результат и оставшийся дефект рабочего образа описаны выше. Перевод в assessed и разрешение расписания/оповещений остаются открыты. G1/G2 остаются открыты. Ниже — исторические состояния.

## M365 VPS доступен, ожидает MFA — 2026-10-22

[Фактический протокол](../reports/2026-10-22-company-m365-deployment.md): https://sikkerheit.vardahei.tech, trusted TLS, 7 migrations/37 tables/23 FORCE RLS, live S3/DP readiness. Один DNS A и минимальные Caddy/edge changes применены; соседние сайты сохранили ответы, общий Caddy и DB не перезапускались. Jobs/Scheduler=false, компании/Graph collection ещё нет. Postdeployment offsite независимо восстановлен: 53 файла, импорт 37 таблиц. Следующее действие — вход владельца рабочей учётной записью/MFA, затем initial policy/одна company organization/ручной сбор и full post-data replay. Один повторный запуск собственного db-material при первом backup обнаружен и исправлен; это не выдано за неизменность всех прежних StartedAt. Ниже — исторические состояния до deploy.

## Хранение внутреннего пилота — 2026-10-22

[Настроенный 14-дневный профиль](company-storage-pilot.md), [проверенный протокол](../reports/2026-10-22-company-storage-pilot.md): отдельный AWS COMPLIANCE journal, B2 encrypted offsite и scope/expiry ключей настроены; первая настоящая копия скачана отдельным read-only key и восстановлена на Mac без сети. 27 файлов и импорт исходной пустой БД подтверждены. Daily backup/watch 15 min/end timers включены; stop **5 ноября 09:37 Осло**, read-only recovery **31 декабря 09:37 Осло**. 26 контейнеров/сети/Caddy сохранены, web/jobs выключены. До запуска нужны разрешённый app/DNS/TLS/proxy deployment, MFA/Graph и full restore/replay/DP decrypt после заполнения прикладной БД. G1/G2 открыты. Следующий read-only раздел — состояние до хранения, а не текущий backup/journal статус.

## Уточнение VPS — 2026-10-22

Существующий SSH-профиль vardahei-vps работает; прежний вывод об отсутствии доступа исправлен. [Read-only протокол](../reports/2026-10-22-vps-deployment-readonly.md) и [точный deployment/proxy plan](company-m365-vps-deployment-plan.md): 26 контейнеров/сети/Caddy сохранены, ничего не применено. Sikkerheit app images/схема/outbound network отсутствуют, DB healthy; local backup ~84 h, offsite config/timer/runtime journal не настроены, portal DNS NXDOMAIN. Готовы проверенные локально patches для одного portal host и одной external proxy network, без пересоздания общего Caddy в первом подключении. До запуска остаются journal/offsite/restore, разрешение конкретных изменений и вход/MFA владельцем; G1/G2 не закрыты.

## Внутренний M365 пилот компании — 2026-10-21

Владелец выбрал company tenant, Acronis отложен. [Подготовленный запуск и доступы](company-m365-pilot.md), [протокол](../reports/2026-10-21-company-m365-preparation.md): локальный Linux AMD64 кандидат и launch bundle готовы к рассмотрению. SSH authorization не проходит, portal DNS не разрешается; deployment, runtime journal/offsite restore, MFA/Graph и человеческая приёмка ещё не выполнены. Только M365-001…006; дополнительные integrations/PSA/агенты выключены. Нативная x64/подпись/семидневный run относятся к будущему пилоту устройств и не выдаются за условия или результаты этого внутреннего M365 этапа. G1 клиентского пилота не закрывается локальной подготовкой или единственным company tenant.

## macOS: TLS-исправленные PKG, системный цикл — 2026-10-19

На Mac владельца прошли **17/17** проверок точных ARM64 PKG 0.3.3 → синтетический 0.3.4 → 0.3.3 → удаление; System Keychain 6/6. При каждом install/upgrade/возврате сверены все файлы payload, receipt и TLS factory установленной DLL (минимум TLS 1.2, штатный OS trust). Identity, ключи и очередь сохранены, SIGKILL recovery и запрет второго экземпляра подтверждены. Исправлена асинхронная остановка launchd при uninstall; postflight подтверждает удаление собственных тестовых компонентов. [Протокол с хэшами и ранними отрицательными прогонами](../reports/2026-10-19-macos-tls-pkg-lifecycle.md).

Перезагрузка и сон не выполнялись. Этот локальный ARM64 гейт закрыт; Intel hardware, reboot/sleep, реальный soak, подпись/notarization, внешний backend и корпоративный proxy/CA остаются открытыми. Общий пилот ещё не допущен.

## macOS: локальная сеть квалифицирована — 2026-10-19

На ARM64 Mac владельца прошли 33/33 проверок стенда: 32 функциональные проверки и отдельный TLS 1.3-only capability probe. Native AgentEngine/8 collectors/Keychain/SQLite использовали настоящий loopback HTTPS, HTTP/HTTPS CONNECT и HTTPS_PROXY в новом процессе. Подтверждены offline collection/retention, runtime restart, FIFO reconnect, точный retry после потерянного ответа и 407 recovery. 100/250 часов — ускоренные часы, не многодневный soak. [Протокол](../reports/2026-10-19-macos-network-lab.md), [воспроизведение](macos-network-lab.md).

Найденный допуск TLS 1.0/1.1 в macOS/.NET OS default исправлен явным минимумом TLS 1.2. Старые unsigned PKG заменены кандидатами `.dev/macos-network/packages/`; матрица 33/33 повторена через factory из фактического ARM64 PKG. TLS 1.3-only connected=false: пилотный endpoint должен допускать TLS 1.2. Корпоративные CA/PAC/auth proxy, launchd/system proxy, внешний production backend, reboot до login, sleep/wake, длительное наблюдение, Intel hardware и подписанный/notarized кандидат остаются отдельными открытыми гейтами. Общий Mac-пилот ещё не запущен. 182 Agent tests: 177 passed/5 Windows-only skips; временные lab credentials очищены, OS trust/настройки сети не менялись.

## Atera: API чтение подключено — 2026-10-19

Bearer GET Customers/Agents прошли: 38 клиентов, 393 агента, 213 Online на момент чтения; все 2/20 страниц проверены. Новый read-only exporter сохраняет минимальный private snapshot, не делает установок/записей и не назначает mappings. 25/25 Atera tests; [протокол и условия следующего шага](../reports/2026-10-19-atera-api.md). Scope/expiry/IP allowlist token в панели владельца не проверены. Нужны выбранный test Customer и Windows x64. Atera официально не поддерживает запуск скриптов через API — установка требует UI/Automation Profile; RMM-пилот не закрыт. Исторические записи о неподключённом Atera ниже относятся к предыдущим этапам.

## AWS: живой тест журнала — 2026-10-19

Production S3 append/HEAD/replay и duplicate 412 прошли; отдельная read-only роль восстановила запись на Mac без VPS. Writer/recovery не могут удалять, recovery не может писать. Для отдельно разрешённой 15-минутной роли IAM подтвердил Allow удаления точной версии, S3 COMPLIANCE вернул AccessDenied; версия сохранилась. Итог: 1 версия / 409 bytes / 0 delete markers. Все 3 роли удалены, старые сессии получают 403, credential-файлы удалены, изолированная owner CLI сессия отключена. Постоянные ключи/Paid plan/deployment не создавались. 85/85 VPS Python; [протокол, SHA-256 и границы](../reports/2026-10-19-aws-journal-live.md). Полный DR, долговременная ротация/контроль хранения и допуск пилота остаются открытыми. Исторические записи ниже о неподключённом AWS относятся к предыдущим этапам. Для Atera нужен отдельный x64 ПК/ВМ: её Windows Agent не поддерживает ARM64; [что подготовить владельцу](atera-inventory.md#что-подготовить-владельцу--сверено-2026-10-19).

## Текущий итог автономной подготовки — 2026-10-19

В рабочем коде добавлены временные AWS session credentials с подписью token/проверкой expiry и отдельными restore secrets; готов production API probe (по умолчанию без записи), новая CI стадия только build/--plan. 187/187 UnitTests, 71/71 VPS Python и 9/9 soak tooling tests. AWS credential grants/deploy/DNS/новых платных ресурсов нет; live journal и настоящий offsite restore открыты.

**Семидневный ARM64 run от 18 октября сорван suspend ВМ:** реальный gap ~12 ч 13 мин при максимуме 30 минут. ВМ возобновлена, SSH/служба работают; исходные журналы сохранены, координатор завершён с `failed_evidence_preserved`, replay/cleanup не выполнялись. Ожидание до 25 октября не исправляет этот run. Нужен новый непрерывный семидневный window, он пока не начат. Исторические описания ниже отражают предыдущие этапы; текущий статус — [протокол и зависимости от владельца](../reports/2026-10-19-autonomous-preparation.md). Пилот по-прежнему не допущен.

## AWS Free plan: проверка регистрации — 2026-10-18

Владелец зарегистрировал AWS и отдельно разрешил один private test bucket в Stockholm. Созданы versioning, SSE-S3, default Object Lock COMPLIANCE / Fixed / 30 days, lifecycle current45/noncurrent1/multipart7 и Deny-only bucket policy; сохранённые значения проверены в UI. После настройки Console Home по-прежнему показывает Free plan, $100 credits до 2027-04-18 и текущий месяц $0.00 (billing может запаздывать). Объектов 0; IAM credentials/production signer/live deny/replay ещё не выполнены, `journalQualified=false`. Paid plan и другие ресурсы не подключались. [Протокол](../reports/2026-10-18-aws-free-preflight.md).

## Независимое восстановление B2 — 2026-10-18

Отдельный read-only key только на Mac, 10 pinned versions/2936 bytes, настоящий offline Restic 6/6, оба payload совпадают; `independentRecoveryVerified=true` на синтетике. Production backup/escrow/DR и журнал ещё не допущены. Среди проверенных провайдеров постоянный бесплатный совместимый журнал не подтверждён; выбран кандидат AWS S3 Free plan для временной квалификации, без создания аккаунта/ресурсов. Владелец подтвердил отсутствие прежнего AWS аккаунта; Free plan eligibility, MFA и последующее согласование COMPLIANCE нужны отдельно. [Протокол и следующий шаг](../reports/2026-10-18-independent-recovery.md). 66/66 Python tests; guards, web/jobs и другие VPS приложения сохранены.

Состояние после итогового ревью и сборки 0.3.2, с дополнениями на 2026-10-18. **Готово к подготовке развёртывания и квалификационным проверкам на тестовой среде; реальный пилот ещё не допущен.** Код проверен локально; **G1, G2, допуск пилота Windows и G3 не пройдены**. Azure-вход и действующие Owner/Global Administrator в tenant компании подтверждены 2026-10-18; test ещё не создан, расходы ожидают согласования. Клиентские M365 и Atera не подключены; Windows 11 ARM64 в Fusion доступна и проверяется локально. Эта запись не заменяет протоколы экспериментов и приёмку человеком.

## Альтернативное размещение VPS — 2026-10-18

Текущий выбор хранения — [бесплатная квалификация B2 EU](b2-free-test.md) в пределах 10 GB. EU/email/MFA/$0 caps подтверждены; [настоящий B2 Restic basic/history restore](../reports/2026-10-18-b2-restic-live.md) прошёл: 8/8 + 6/6 фаз, отказ version delete/outside-prefix write 403, старые версии восстановлены и live config отремонтирован/проверен. Все uploaded versions test prefix — 4133 bytes. **Conditional PUT возвращает 501 NotImplemented — текущий journal backend несовместим**, guards не ослаблялись. Независимый recovery/password escrow, настоящие offsite backup/restore и совместимый журнал ещё нужны; production/timer/web/jobs не включались. 59/59 Python tests, source-text/diff проходят; платное AWS предложение остаётся только расчётом.

По запросу владельца подготовлен `Hosting:Profile=Vps`: [инструкция развёртывания и восстановления](vps-deployment.md), [протокол локальной репетиции](../reports/2026-10-18-vps-preparation.md). Azure-инфраструктура не требуется этому профилю; Azure default сохранён. Подтверждены локальный Linux-контейнер, TLS/разделение ролей PostgreSQL, сертификаты/keyring, HTTPS/SigV4 протокол журнала, зашифрованный backup, восстановление в новую БД и обязательный replay до открытия web gate.

На выбранном и согласованном Hostinger KVM 2 подготовлен закрытый test: отдельные ключи, PostgreSQL VerifyFull TLS, нативные x64 crypto/keyring и local Restic backup с восстановлением файлов проверены. Web/jobs выключены, миграции ещё не применялись; [протокол и границы](../reports/2026-10-18-hostinger-test-preparation.md). Владелец принял software keys; AllowSoftwareKeys=true установлен. По его разрешению [созданы Entra приложения](../reports/2026-10-18-vps-entra.md), ровно 6 read-only Graph grants в company tenant, роль владельца Admin; оба сертификата прошли настоящий OAuth с VPS, ID company organization прочитан. Это не проверка интерактивного входа/MFA или полного сбора M365. До допуска нужны DNS/внешний TLS/proxy, независимый S3 COMPLIANCE/IAM deny tests, offsite restore, MFA/Graph/клиентская приёмка и мониторинг. [Варианты и стоимость](vps-storage-options.md); платные ресурсы не создавались. Ключи VPS не являются неэкспортируемыми HSM-ключами. Azure PITR/слоты не отмечаются как проверенные; вместо них нужна профильная приёмка VPS.

## Закрытые расхождения кода и развёртывания

| Расхождение | Изменение | Проверка |
| --- | --- | --- |
| Production требует `Agents:NonceKey`, setup и Bicep его не задавали | `agents-nonce-key` в Key Vault, ссылка обоим слотам; существующий ключ не заменяется при ошибке чтения | IaC, негативные варианты, офлайн-тесты setup, реальный bootstrap с синтетическими настройками |
| Без `Hosting:AgentHosts` API агента принимал любой hostname | Явный hostname; `disabled.invalid` закрывает P2 для первого выпуска M365; у staging отдельное правило для smoke | IaC, HTTP-тесты разделения hostname |
| Минимальная версия могла сброситься при setup или swap | Setup сохраняет live hostname и minimum version; параметры закреплены за слотами | Тест повторного setup и негативная проверка sticky settings |
| Linux App Service не передавал приложению исходный IP/HTTPS | Включён стандартный forwarded-headers режим ASP.NET Core для единственного ingress App Service | Проверка ARM; реальную цепочку proxy/IP подтверждает SP-02/SP-05 |
| Deployment не проверял API агента и результат после swap | Challenge `purpose=enroll`, 201 при включённом P2; иначе 404; разделение hostname; smoke после swap | Настоящий HTTP API в интеграционном тесте, отказ smoke вызывает cleanup |
| Не было отдельной проверки Production-bootstrap | Список обязательных настроек сверяется с ARM; ключи проверяются на base64/32 байта; команда `check-configuration` | Три запуска bootstrap: M365, Windows, staging, без внешних запросов |
| Не было отдельных Azure Monitor правил P2 | Пять правил: ошибки агента, перезапуски, память, отклонённые пакеты, скорость/5xx приёма | Bicep, IaC, имена метрик сверяются с исходниками; KQL и доставку письма подтвердить в SP-05 |

Закрыты и локальные недоделки: редактор параметров WIN/SYS и расписания агента, фильтр и подтверждённый отзыв устройств по ключу, RB-13. Ручной импорт каталога больше не придумывает дату выпуска; дата обязательна. Подготовлен ручной workflow `agent-release`: подпись файлов → MSI → подпись MSI → проверка издателя, отметки времени, версии и SHA-256. **На Windows он ещё не выполнялся.**

Дополнительные локальные задачи после выпуска 0.3.2 выполнены: обновление заполненной базы, сквозная репетиция M365, SBOM и кандидат сервиса. Конкретный список и действия владельца — [offline-pilot-completion.md](offline-pilot-completion.md). Они усиливают локальную проверку, сохраняя открытыми реальные критерии ниже.

## Что готово и что ограничивает допуск

| Область | Локально подтверждено | Для допуска требуется |
| --- | --- | --- |
| P1 Microsoft 365 | Сервис, портал, отчёты, задачи, библиотека политик; тесты ролей, RLS, повторов, Graph и очереди | SP-01 с consent и лицензиями; SP-02 с Entra/MFA, HSM, доступами, staging и восстановлением |
| Обновление с 0.3.1 | Новые миграции 0003 (квоты Graph) и 0004 (библиотека и квитанции), прежние SQL-миграции сохранены | Миграции владельцем схемы в staging, smoke до/после swap; старые слоты остановлены |
| Эксплуатация | Скрипты, runbooks, синтетические оповещения и метрики, нагрузочный профиль PostgreSQL | Проверить KQL на поступившей телеметрии, получение оповещений, AT-11/PITR и фактические ресурсы Azure |
| Windows / Atera | Код и сервер P2, RMM, конвейер кандидата, офлайн-сверка; нативные тесты ARM64 и полный лабораторный цикл MSI ([протокол](../reports/2026-10-18-arm64-msi-lab.md)) | Windows SP-04/SP-05, подписанный MSI, подтверждение Atera API и реальной доставки через RMM |

Без этих сред невозможно подтвердить работоспособность внешних интеграций. Готовность не выражается одним процентом: код и комплект готовы к проверкам, а облачные и Windows-критерии приёмки остаются открытыми.

## Последовательность до пилота M365

1. Владелец выбирает `test`/`prod`, почтовый адрес оповещений и подтверждает расходы. Вход в своём терминале — `az login`; секреты не передавать через чат. До развёртывания согласовать конкретное окружение и изменения.
2. Выполнить `infra/scripts/setup.sh <env>`, затем `deploy-app.sh <env>` по [infra/README](../../infra/README.md). Для первого M365-выпуска агент остаётся закрытым; отдельный домен ему пока не нужен.
3. Пройти **SP-02**: Entra/MFA и прекращение сессий, managed identity и RLS, HSM-подпись, неизменяемость журнала, staging/migrations/swap, задания и оповещения. Провести настоящее учебное восстановление `drill.sh`, измерить RTO и оформить AT-11. Локальная копия базы не доказывает работоспособность PITR Azure.
4. Пройти **SP-01** на tenant компании и двух пробных tenant Business Premium/Business Standard. Зафиксировать endpoint, право, лицензию, фактический ответ, время и контрольные входы MFA. Клиентские tenant — после договоров обработки данных. Проверить обоими путями consent, отзыв consent, PIM, неполные данные, лицензии и эталонный отрицательный случай report-only.
5. Принять части P1 **AT-01…AT-11**, тексты nb/nn/en и примеры отчётов. Настроить Workflows Teams, роли сотрудников и Conditional Access, подтверждение издателя Graph Reader. Назначить Security Owner, заместителя и владельцев RB-01…RB-07/RB-14.
6. Владелец фиксирует **G1** и выбранных 3–5 клиентов. Запустить четырёхнедельный пилот; еженедельно записывать доставку, unknown, ложные pass/fail, понятность отчёта, время техников и затраты. Условия продолжения — `01`, «Экономика пилотов». По итогам исправлений и приёмки AT-17 — G2 и подключение остальных клиентов.

## Подготовка Windows параллельно с пилотом M365

1. **SP-04:** [Windows-лаборатория](agent-windows-verification.md), LocalSystem, реальные CNG/TPM и DPAPI, WMI/COM, Defender и сторонние продукты, клоны, семь суток офлайн, время/ресурсы, прокси и настоящий сервер. Уточнить источники и классификацию MSRC, затем выполнить RB-13 на реальных выпусках.
2. Подготовить DNS/TLS: `infra/scripts/configure-agent-host.sh <env> agent.example.no --plan` показывает CNAME/TXT. После настройки DNS оператор отдельно выполняет `--apply`, затем setup с `SIKKERHEIT_AGENT_HOST=agent.example.no`. Скрипт привязки TLS сам API агента не включает.
3. В GitHub создать защищённое окружение `agent-release`: Required reviewers, ветка `main`; отдельная OIDC identity с правом подписи только нужного certificate profile. Переменные: `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `SIGNING_ENDPOINT`, `SIGNING_ACCOUNT`, `SIGNING_PROFILE`, `PUBLISHER_COMMON_NAME`, `PUBLISHER_ORGANIZATION`.
4. Владелец завершает проверку организации Artifact Signing. Бесплатная сборка MSI переведена на штатные Windows Installer API и makecab, код авторинга сопровождается проектом; [процесс выпуска](agent-release.md). Затем вручную запустить workflow `agent-release` с версией, издателем и HTTPS origin агента. Он создаёт **кандидат**, не публикует его в RMM или на клиентские ПК. EULA WiX 7 и оплата исключены решением владельца 2026-10-18.
5. **SP-05:** [проверка распространения](rmm-windows-verification.md), первый подписанный MSI, установка/обновление/понижение с сохранением идентичности и буфера, неудачное обновление и удаление; секрет через окружение RMM, а не подстановка текста. Проверить все выходы RMM и отсутствие ключей в 4688/4104/журналах.
6. На настоящем Application Insights подтвердить таблицы/поля KQL и все пять оповещений, экспорт метрик, адресата письма, пороги и остановку кольца. Пройти остальные части P2 приёмки, включая совместимость N−1/N+1 и нагрузку на целевой масштаб. Назначить владельцев RB-08…RB-13.
7. После допуска — пилот 20–40 ПК у 3–5 клиентов на шесть недель, исправления и G3. Раскатка — только по кольцам RB-08 с наблюдением и проверенным откатом.

## Как вести доказательства

Итоговый протокол — [ревью 0.3.2](../reports/2026-10-17-release-0.3.2-review.md): Release без ошибок/предупреждений, .NET 602 успешных и 5 ожидаемых пропусков (607 всего), портал 54 теста и typecheck/lint/build, IaC 50 проверок и 62 отвергнутых испорченных варианта, Azure-скрипты 44 офлайн-теста, Atera 15, RMM 31, валидатор MSI 4. Отдельно проверены Production-bootstrap и профиль очереди на 1100 синтетических заданий. Стандартная проверка пакета выполнена jsonschema 4.26.0 и openapi-spec-validator 0.9.0; ZIP и manifest проверены. Пропуски — четыре Windows smoke и профиль нагрузки, который выполняется отдельным запуском. CI на GitHub и Windows release-workflow в этой работе не запускались.

Протоколы SP-01/SP-02/SP-04/SP-05: дата, версии и окружение, процедура, сырые обезличенные замеры, результат каждого критерия, дефекты, остаточный риск и подпись ответственного (`07`, «Правила этапов и гейты»). Сценарий, проверенный на заглушке, не отмечается как прошедший в Azure/Windows. Данные клиентов, ключи, токены и ссылки SAS не сохранять в Git.

Пакет 0.3.2 собран по указанию владельца; SHA-256 — в [WORKFLOW](../WORKFLOW.md). Создан локальный аннотированный тег `package-v0.3.2` на коммите `2a16cb5`; облачное развёртывание не выполнялось. Пакет содержит документы и контракты, не MSI и не исполняемый сервис. P3 остаётся вне утверждённого объёма: каждое расширение требует отдельного решения.

## Источники для новых интеграций

- [ASP.NET Core за reverse proxy](https://learn.microsoft.com/en-us/aspnet/core/host-and-deploy/proxy-load-balancer?view=aspnetcore-10.0): App Service Linux, forwarded headers и граница доверия ingress.
- [Azure CLI: managed certificates и TLS](https://learn.microsoft.com/en-us/cli/azure/webapp/config/ssl?view=azure-cli-latest).
- [Scheduled query rules](https://learn.microsoft.com/en-us/azure/templates/microsoft.insights/2023-12-01/scheduledqueryrules).
- [Azure Artifact Signing Action](https://github.com/Azure/artifact-signing-action): OIDC, подпись файлов до упаковки, RFC3161 timestamp.
- [Windows Installer / makecab и границы сопровождения](agent-release.md): активный конвейер не зависит от WiX. Подпись и допуск клиентов остаются отдельными условиями.

## Дополнение: Windows 11 ARM64, 2026-10-18

Рабочие исходники 0.3.3 поддерживают нативные ARM64-сборки агента/MSI/RMM и SYS-002; архив 0.3.2 сохранён. [Инструкция Fusion и список проверок x64](windows-arm64-lab.md) позволяет начать Windows-лабораторию без Azure/M365/Atera. Публикация обеих архитектур и тесты на macOS проверяют код и состав файлов; Windows smoke, MSI/подпись, физический TPM и x64-парк требуют отдельных протоколов. Гейты и допуск пилота не изменены.

2026-10-18: в Fusion ARM64 получены и проверены сырые журналы: агент 154/154 без пропусков, RMM 35/35 на заглушках, payload 9/9. Через работающий SSH-канал отдельно выполнены 5 Windows smoke от SYSTEM, отказ x64 на ARM64 с кодом 2, временная служба LocalSystem, ACL, сохранение идентификатора после перезапуска и удаление службы. Администратор без смены владельца не смог прочитать БД. Это частичная SP-04; [реальный протокол и оставшиеся проверки](../reports/2026-10-18-windows-arm64-lab.md). Подписанный MSI, полная Windows x64, внешние среды и допуск пилота остаются открытыми; неподписанный лабораторный MSI проверен отдельно.

2026-10-18, продолжение ARM64: [реальный протокол устойчивости](../reports/2026-10-18-arm64-resilience-lab.md) подтверждает 157/157 нативных тестов, настоящий локальный HTTPS-сервер, регистрацию и скан с виртуальным TPM, 15/15 сетевых сценариев, SCM recovery, перезагрузку и S4 с сохранностью CNG/DPAPI/буфера, FIFO и идемпотентный повтор после потерянного ответа. Тестовый CA, ключи, агент и задачи удалены; бессрочный SSH сохранён. S3/S0 недоступны в этой ВМ, автопробуждение Fusion не подтверждено; семь суток реальной автономной работы и полный ресурсный/аппаратный парк ещё нужны. Проверки не подтверждают Azure, M365, Atera или подпись и не закрывают SP-04/SP-05 целиком.

Бесплатный релизный путь и длительная проверка (2026-10-18): [процесс выпуска](agent-release.md), [семидневный тест](agent-seven-day-soak.md), [фактический протокол](../reports/2026-10-18-agent-release-and-soak.md). Нативные тесты — 159/159, сборка/цикл MSI ARM64 без WiX проверены; x64 MSI собран, его нативная приёмка остаётся. Семидневный запуск имеет отдельный реальный дедлайн, результат ещё не принят. Подпись и внешние пилоты не подтверждены.

## Дополнение 2026-10-19: macOS

Реализован нативный агент ARM64/Intel, MAC-001…008, подписанная неизменная platform, платформенные оценки/coverage и macOS-шаблоны с preview. Инструкция — [macos-agent.md](macos-agent.md), доказательства — [отчёт](../reports/2026-10-19-macos-agent.md). Native сбор, пользовательский/System Keychain, PKG install/update/возврат/remove, launchd SIGKILL recovery и сохранность identity/буфера/ключей подтверждены на ARM64 Mac. Это не подтверждение работы после reboot до login, Intel hardware, сна, внешнего production endpoint/корпоративной сети или production подписи. Локальная сеть отдельно квалифицирована следующим сетевым протоколом выше. Mac-pilot остаётся отдельным незакрытым гейтом, Windows-результаты ему не приписываются.
