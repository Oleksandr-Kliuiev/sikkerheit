# Явные расписания внешних проверок

Рабочие исходники 0.3.3, 29 октября 2026. Продолжение [management UI](external-management-ui.md) и [полного плана](security-tooling-integration-plan.md). Реализованы локальные API/БД/scheduler и Portal UI создания, чтения и отключения расписаний. Проверка UI завершена 30 октября; это не native scanner qualification. Managed defaults остаются disabled, server approvals не включались. На VPS миграция не применялась.

## Настройка и смысл

Scope фиксирует разрешённый объект, профиль и временное окно. Автоматическое повторение требует отдельного Admin intent — POST `external-checks/schedules`. Тело закрыто: idempotencyKey, scopeId, scopeRevision, cadence=daily/weekly и firstDueAt в UTC. Создание доступно только для active организации, действующего либо будущего immutable scope, актуального asset revision и точного server-approved managed profile. Первая дата не может быть в прошлом, за пределом разрешения или дальше 366 суток. Наличие обычного manual profile не даёт approval.

Daily/weekly означает 24/168 часов от исходного UTC anchor; переход DST не меняет время UTC. Политика assessment/freshness независима от расписания. Расписание не меняет policy, Entra или Atera.

Не более 200 live schedules на организацию, не более одного на scope revision. Переход на другой cadence/anchor/scope требует отключить старую запись и создать новую с явным просмотром. Старый intent нельзя отредактировать, возобновить или вывести из quarantine. Disabled/quarantined история остаётся читаемой.

API:

| Операция | Роли | Поведение |
| --- | --- | --- |
| GET `/schedules` | Admin/Technician/Reader | Cursor pages, limit 1–100, default 50; cursor связан с organization и operation |
| GET `/schedules/{scheduleId}` | Admin/Technician/Reader | Чужой/отсутствующий id — 404 |
| POST `/schedules` | Admin | Idempotency 24 часа; повтор возвращает исходную create receipt, актуальное состояние читается через GET |
| POST `/schedules/{scheduleId}/disable` | Admin | Без тела; повтор не создаёт новый audit; будущие слоты прекращаются |

Общие CSRF, active lifecycle, body limits, rate limits и closed schema применяются до owner mutations. Отключение расписания не означает отмену уже queued/running run: для него есть отдельная операция cancel и отдельное terminal acknowledgement.

## Исполнение и простой

Scheduler вызывает owner после commit обычной platform transaction. Owner использует organization-scoped transaction и повторно блокирует lifecycle; отдельный read-all путь для schedule tables не добавлен. Не более 20 due schedules одной организации за tick, в порядке nextDueAt/id. Организационная блокировка и атомарный commit run/execution/job/progress/audit защищают один slot от повторной постановки несколькими scheduler instances. В БД progress только продвигается, intent/disable/quarantine необратимы.

После простоя обрабатывается только последний наступивший slot. Все более старые интервалы считаются пропущенными; они не превращаются в последовательность сетевых probes. Текущий slot запускается при опоздании строго меньше 30 минут; при 30 минутах и позже записывается missed_window без run, результата или обновления freshness. Следующий slot сохраняет исходный anchor. Audit фиксирует число пропущенных старых интервалов.

Перед постановкой повторяются active organization, scope/asset/revocation/quarantine и exact registry checks. Наличие другого queued/running managed execution того же asset, в том числе с другим scope, даёт execution_active без нового start. Применяются прежние persistent quotas (20 queued/running и 40 starts за UTC hour на организацию) и отдельная external lane. Совпадающие anchors не отменяют quotas; время большого числа объектов следует распределять. Ошибка reservation откатывается до savepoint и не оставляет частично созданный run или лишний budget charge. При global disabled dispatcher не ставит новые задания. При выполнении job действуют прежние fresh lease, runtime budget, authority и HMAC receipt guards; расписание их не обходит.

LastDueAt/lastRunId/lastOutcome объясняют последний обработанный slot. Outcomes queued/missed_window/approval_removed/execution_budget/execution_active/scope_inactive описывают планирование, не оценку безопасности. LastRunId сохраняется как историческая ссылка без FK: удаление 90-day evidence не удаляет и не перематывает watermark. Готовые snapshots прежних отчётов остаются независимыми.

## Данные и восстановление

Миграция `0020_external_schedules.sql` добавляет FORCE RLS, составную связь scope, единственность live intent и immutable/forward-only guards. Таблица включена в штатные organization export/deletion. История расписания хранится до удаления организации.

Restore replay ставит terminal quarantine всем live schedules вместе с прежними scopes. Восстановленная БД, потерявшая более позднее отключение, не получает разрешение на новые probes. Возобновление требует нового проверенного scope и нового Admin intent. Replay verification проверяет отсутствие unquarantined scopes/schedules; повтор не меняет прежние timestamps. Это не доказательство provider-specific backup/restore или бинарного rollback на VPS.

Audit actions: external.schedule_create/schedule_disable с details=null; external.schedule_slot с закрытой схемой dueAt/nextDueAt/skippedPeriods/runId/outcome. Hostnames, raw reports, lease tokens и credentials в этих details отсутствуют.

## Доказательства и дальнейшая работа

706 unit, 157 integration и 48 contract tests прошли без ошибок/пропусков; integration включает 33 новых schedule cases и External/migration/lifecycle регрессию, contract — External/worker/registry subset. Стандартная валидация: 72 controls/92 operations/296 invariants, 0 errors. Серверные исходники/контракты и точные DLL сверены с этим прогоном без изменений; тесты сервера при добавлении UI не запускались повторно. Точные логи/хэши — в [журнале](security-tooling-progress.md). Использованы отдельные PostgreSQL databases, настоящий HTTP/queue и synthetic signed scanner. Проверены competitive ticks, UTC/DST/clock rollback, bounded downtime, role/CSRF/foreign IDs/cursors/idempotency, future authorization, ручной профиль без approval, quotas, revoke/expiry/retire/quarantine/global disable, export/deletion, clone/restore и evidence retention. Нет реальных DNS/HTTPS запросов к клиентам.

Портал: отдельный раздел расписаний, Admin create/disable, чтение для всех ролей, cursor pages и Refresh. Review показывает полный authorityReference, target/profile/check set, cadence, первую дату и expiry в UTC, локальное время; повтор после потери ответа сохраняет исходное намерение. История разделяет intent и состояние разрешения, показывает next slot/last outcome и ссылку на последний run. Disable прекращает только будущие slots; cancel текущего run остаётся отдельным действием. Refresh перечитывает scopes/assets/profiles/capabilities, в том числе отзыв разрешения. Даты nn в браузере без поддержки Nynorsk используют норвежский формат nb-NO; native datetime input зависит от браузера, но поле явно обозначено UTC и review показывает YYYY-MM-DD UTC.

Полный Portal runner: 229/229 в 49 файлах, build/TypeScript/lint прошли. Browser QA проверил 128 состояний при 1440/768/390/320 px, light/dark, 0 unresolved; 687 responses/40 requests проходят OpenAPI. Просмотрены новые schedule состояния en/nb/nn на всех размерах и темах, длинные формы и выборочные прежние разделы. Точный bundle/related-source/evidence manifest: `.dev/external-checks-20261029/schedules-ui-accepted/source-manifest.json`. QA использует synthetic API без внешних requests. Далее остаются full native rootless scanner qualification, live независимая сверка, остальные adapters, нагрузка и exact deployment/restore/rollback/pilot полного плана.
