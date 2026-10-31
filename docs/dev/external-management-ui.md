# Управление внешними проверками в портале

Рабочие исходники 0.3.3, 29 октября 2026. Продолжение [Domain Assessment](domain-assessment.md) и [полного плана](security-tooling-integration-plan.md). Точные локальные доказательства — [журнал](security-tooling-progress.md). Это не допуск scanner или установка на VPS.

## Пользовательский поток

Вкладка External checks внутри организации содержит пошаговую Security assessment и пять разделов управления: объекты, профили, разрешения, запуски и расписания. Есть nb/nn/en, отдельный заголовок страницы, ссылка из DNS finding и переход к DNS policy. Состояние форм, выбранного запуска и загружаемого файла сбрасывается при смене организации. Данные и query keys привязаны к organizationId.

- Admin создаёт domain/service asset, задаёт явные protocol/port для service и может вывести объект из наблюдения с текущим If-Match revision. История не удаляется и retirement не называется исправлением.
- Профиль фиксирует adapter/tool version/digest/rules/check set. Server-approved candidates можно скопировать в профиль организации. Advanced manual profile не добавляет approval в registry и не разрешает исполнение.
- Admin явно выбирает asset/profile revisions, UTC interval и закрытую authorityReference. Проверки несовместимого target/adapter не предлагаются. Перед сохранением показаны конкретное имя, контроли, интервал и назначение действия. Само разрешение не создаёт recurring scan.
- Admin/Technician выбирает разрешение и подтверждает одну managed run либо создаёт import slot. Managed кнопка требует enabled и exact совпадение всех profile fields/check set с server capabilities. При отсутствии допуска видна причина. DNS оценивается отдельной policy; TLS/SSH/Nuclei пока имеют только operator intake, без обещания автоматического scanner или новых findings.
- История показывает readable target/authorityReference, время, execution status и provenance отдельно. Открыв run, техник видит counts/deadline/reason и может запросить отмену. cancelRequested не выдаётся за terminal acknowledgement; lease token/UUID не показываются в человеческом тексте.
- Admin отдельно создаёт daily/weekly расписание с конкретным UTC anchor и review. История показывает next slot/last outcome и последний run; disable прекращает только будущие slots. Disable/quarantine нельзя возобновить. Refresh обновляет также разрешения и approvals. Подробности — [расписания](external-schedules.md).
- Reader читает историю без mutation controls. Inactive organization, expired/revoked/quarantined scope и retired/stale asset блокируют новые действия в UI; сервер повторно проверяет все ограничения независимо от браузера.

## Пошаговая Security assessment — 31 октября 2026

Раздел связывает существующие API без новых HTTP operations или миграций: выбрать один ранее созданный объект → выбрать совместимые профили, точно одобренные текущим сервером → выбрать действующее разрешение либо создать его от Admin → отдельно просмотреть и подтвердить каждый managed run. Для HTTPS можно выбрать TLS и проверку веб-экспозиции одновременно, сохраняя отдельные profile/scope/run и бюджеты. Reader просматривает варианты; Technician использует существующие разрешения; Admin может создать новое с явными UTC-границами и authority reference. Каждый профиль отображает конкретные проверки, включая три reviewed Nuclei templates.

Сохранение разрешения не запускает scanner; подтверждение одного запуска не запускает остальные и не создаёт расписание. Успех одного шага сохраняется независимо от остальных. Повтор после потери ответа использует исходные idempotency/run IDs; снятие и возврат выбора профиля не создаёт новый intent. При изменении организации/asset revision состояние сбрасывается, а current scope/expiry/revocation и exact capabilities перепроверяются для нового действия. Сервер повторяет проверки независимо от UI и отклоняет устаревший preview.

При disabled managed executor или отсутствии точного одобренного профиля запуск недоступен с объяснением и переходом к настройкам. Подготовка scope, получение run receipt и результат scanner показаны раздельно; фактический итог читается в истории. Nuclei по-прежнему ограничен reviewed HTTP GET templates и positive-only evidence: отсутствие match не превращается в pass. Эта функция не добавляет произвольные exploit-команды или парольные атаки. Развёртывание и реальный запуск на клиентском ресурсе не подтверждаются тестами UI.

## Import и повтор запроса

При awaiting_report можно скачать closed envelope template, который содержит только skipped/not_executed/null facts. Он явно назван метаданными без измерений. Нельзя получить фиктивный observed/pass из одного нажатия.

Файл должен быть UTF-8 JSON до 1 MiB. Клиент проверяет organization/run и запрещённое назначение provenance, не отображает facts/parse errors. Он сохраняет исходный текст и отправляет rawJson через общий same-origin/CSRF client. Объект JSON не сериализуется повторно: duplicate keys и точные bytes проверяет сервер. Server-side closed schema, timestamps, scope/profile binding, exact expected set и idempotent receipt остаются обязательными. Для rawJson и обычного body одновременно запрос запрещён до fetch.

До отправки файла открывается review с именем файла и конкретным объектом/разрешением. После приёма видны executed/expected/skipped/unsupported/errors и явный operator-provided/unverified. История/Assessment не превращают эту provenance в managed execution. Смена организации во время асинхронного чтения не открывает review в новой организации.

Общий review держит immutable payload намерения. Повтор после потерянного ответа использует тот же idempotency/run ID; новый ID при каждом retry не создаётся. Audit/roles/CSRF/quota/idempotency обеспечиваются существующими HTTP operations, нового production dependency или browser-side scanner нет.

## Ограничение чтения

Cursor pages читаются по 25 вручную; ссылки на старые asset/profile/scope разрешаются отдельными scoped GET, без выдачи UUID за имя. Нет eager обхода всей истории. Первую страницу runs с активной работой портал обновляет раз в 15 секунд; после загрузки старых страниц чтение выполняется явно. В открытых managed details run/execution опрашиваются раз в 5 секунд до terminal status. Эти интервалы не задают расписание сканирования.

## Проверка и остаток

Новые тесты покрывают роли, inactive/expired/revoked/quarantine, source revisions/UTC, review-before-write, exact approval, retry identity, cancellation acknowledgement, исходный JSON и смену организации во время чтения. Browser QA использует только synthetic API, собственный headless context/loopback и блокирует внешние requests. Requests/responses дополнительно сверяются со стандартными OpenAPI schemas. Это не доказательство реального HTTP→job→socket→scanner пути.

Полный Portal runner после schedule UI: 229 тестов в 49 файлах, без ошибок; build с TypeScript и lint прошли. Browser QA: 128 состояний — прежние восемь состояний на английском, четыре schedule состояния en, заполненные scope/schedule формы nb/nn, каждое при 1440/768/390/320 px в светлой и тёмной темах. Измеримый аудит не оставил замечаний. Новые schedule viewport просмотрены на всех размерах и темах, длинные формы и выборочные прежние разделы — отдельно. Прежние 80 management viewport были просмотрены на предыдущем этапе; полный ручной повтор всех 128 не заявляется. Стандартная сверка 687 ответов и 40 запросов с OpenAPI дала 0 ошибок. Артефакты и exact bundle: `.dev/external-checks-20261029/schedules-ui-accepted/`; source manifest отдельно фиксирует текущий Portal и неизменность прежнего серверного proof.

[Явный recurring intent](external-schedules.md) реализован в API/БД/scheduler и портале: immutable authorization не является согласием на автоматическое повторение. Далее нужны native rootless/full scanner qualification, разрешённая live сверка, остальные adapters, exact deployment/restore/rollback и client pilot. Managed defaults/approvals не включались. Frozen package не пересобирался.
