# Четыре следующих этапа внутреннего M365 пилота — 2026-10-22

Последующая [проверка первого scheduled сбора](2026-10-22-company-m365-first-scheduled-collection.md): completed 20:40:51 Oslo, attempts=1; три среза/история сохранены без дублей, current69/history201, оценка выключена. Указанное ниже ожидание первого задания относится к первоначальному readback активации.

## Текущий результат

Владелец поручил запустить все четыре этапа. После двух автоматических отказов отдельно и явно подтвердил **production daily/weekly schedule до 5 ноября** и **почасовое read-only наблюдение Codex**. До этих подтверждений ни расписание, ни automation не создавались. Подтверждения получены, согласованная активация выполнена и проверена.

| Этап | Выполнено | Что остаётся |
| --- | --- | --- |
| Реальные роли | Entra Portal app прочитана в правильном tenant: одна запись Admin, Technician/Reader отсутствуют. Синтетические role/CSRF/API проверки прошли | Владелец выбирает существующих пользователей и отдельно разрешает assignments; затем реальные входы/MFA обеих ролей |
| Недельный отчёт | Изолированные report/period/HTML тесты и настоящий Scheduler на тестовой БД прошли, включая 169-часовую W43/DST. Weekly automation включена | Готовый production W43 после 26 октября 06:00 Oslo; heartbeat назначен для приёмки |
| Сбои/восстановление сбора | Синтетические consent/credential/network/partial/interruption/restart сценарии прошли без потери истории/дублей | Несколько настоящих последовательных scheduled runs и наблюдение в течение разрешённого окна |
| Регулярное наблюдение | Jobs/Scheduler=true, daily 03:00 Oslo + до 30 мин jitter, weekly Monday 06:00, cutoff 5 ноября 09:30, hourly heartbeat ACTIVE | Длительность и итог наблюдения ещё не пройдены; первый запланированный сбор ожидает своего времени |

Все шесть M365 checks **informational**, policy v2 сохранена; **оценка не включена**. Settings Microsoft 365, consent/grants и role assignments не менялись. Нет новых пользователей, платных подписок, внешних сообщений или обновления приложения. [Эксплуатация и границы](../dev/company-m365-observation.md).

## Изолированные проверки

На новую private копию исходников замороженного candidate04 добавлены test inputs. Полное сравнение исходников Host/Contracts с рабочей копией до прогона показало **0 runtime source differences**. Locked restore использовал существующий NuGet cache с пустым списком внешних источников. Новые production dependencies не добавлены. Тесты выполнялись последовательно, с отдельным PostgreSQL и FakeGraph/FakeStaffIdentity; production connections/keys в тестах не использовались.

- **62/62 unit tests**, без skipped: Graph retry/backoff/quota, malformed/incomplete responses, cancellation, ReportPeriod/ReportHtml и job options/metrics.
- **45/45 integration tests**, без skipped: StaffSignIn, role/organization boundaries, M365Collection, JobConcurrency, ReportApi и шесть новых pilot resilience cases.
- **8/8 offline monitor tests**: здоровое состояние, future jitter, stuck/failed jobs, partial/failed collection, stale backup/collection, изменённая оценка/дубли, недоступный runtime/watch и failed report.

Новые resilience cases проверяют:

1. consent_missing → failed без изменения первых facts → новый completed run после восстановления;
2. credential_error (имитация отказа сертификатных credentials) → сохранение истории → восстановление;
3. сетевой отказ Graph → temporary_error, сохранение facts/subjects → восстановление;
4. неполный /users через недоверенный nextLink → partial/usersComplete=false без retirement отсутствующих пользователей → полный повтор;
5. прерывание worker до финальной транзакции → run остаётся running, незавершённые facts не записаны → новый экземпляр забирает expired lease того же run и завершает его без дублей;
6. два Scheduler ticks в понедельник → один scheduled run/один weekly report, правильные W43 UTC boundaries и informational snapshot, без findings.

Во всех сценариях проверяются прежние observation IDs, активные user subjects, отсутствие false assessed/pass и повторов `(run, subject, check)`. Двух экземпляров/lease fencing дополнительно касается существующий JobConcurrency набор.

В первом integration прогоне обнаружен **устаревший тест**, ожидавший включение всех checks, кроме server, в policy v1 (43 против действующих 38). Дополнительные cloud modules намеренно отключены defaults. В OrganizationApiTests теперь сверяется точный default набор из контрактной схемы и валидность IDs. Production policy/defaults не менялись. Прогон повторён: сначала 44/44, после отдельного credential_error case — **45/45**. Первый запуск через неподходящие параметры MTP не выполнил тестов; итоговый запуск — штатным xUnit executable с зафиксированным XML, не этот пустой проход.

Лаборатория не разворачивала копию production БД и не извлекала реальные token caches. Собственные Testcontainers PostgreSQL завершены/удалены fixtures. Из 29 исходных локальных контейнеров 28 имеют прежние ID/StartedAt/status/image; ранее существовавший `jolly_curie` к концу отсутствует, причина не установлена в параллельной сессии. Он не был целью наших cleanup-команд. CRM SQL был **exited до тестов** и остался таким; его состояние не менялось. Новых постоянных локальных контейнеров нет.

## Реальные назначения Entra

Попытка GET-only инвентаризации через существующий Graph Reader получила **403 на service principals**: текущие шесть scopes не включают Application/Directory.Read.All. Это ожидаемая граница прав; grants не расширялись. Диагностический контейнер с двумя read-only certificate mounts удалён; secrets/tokens не печатались и не сохранялись.

Проверка продолжена штатным Entra UI с уже подписанной записью владельца, без нового MFA challenge. Подтверждены tenant `0d1a85ad-8071-4d43-bd29-602cebf92fe4`, Portal app ID `25113d33-4ca1-474f-978f-58d49440fcee`, service principal `c888bd63-1153-4bcd-a835-760bc57130ba`. В Users and groups без фильтра — **один User/Admin**, владелец. Других назначений/групп нет. Add user/group/Edit/Remove не нажимались; изменён только фильтр списка приложений для просмотра собственных app registrations.

Новые accounts не нужны, если владелец выбирает существующих пользователей для двух app roles. Этот выбор и изменения доступа отдельно не разрешены словом «запускай все 4»; они не выполнялись. Реальный Reader/Technician acceptance остаётся открытым.

## Активация на VPS

`company_observation.py` / `company_observation_remote.py` получили свежую фактическую composition из живого app. Прежде чем применить её, проверены exact candidate04, одна active company organization, policy v2, два completed manual baselines, отсутствие queued/running/failed jobs, informational всех шести checks, storage guard healthy и три исходных storage timers active.

Сравнение полного Compose configuration разрешило ровно два environment changes: **Jobs__Enabled false→true и Jobs__SchedulerEnabled false→true**. Защищённые files/сети/конфигурация/certificates/credentials сохранены, 27 соседних VPS контейнеров имеют прежние ID/StartedAt/status/image. Image остаётся `sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3`. MigrateOnStart=false. Original closed composition сохранена для cutoff/rollback.

Отдельный systemd timer активен на **2026-11-05 08:30:00 UTC / 09:30 Oslo**, возвращает Jobs/Scheduler=false. Старые storage units не менялись; их end остановит собственный app в 09:37:31 Oslo. Source/context/overlay помещены в существующий backup escrow. Перед включением получена runtime verified offsite копия:

`0ac078f6302d547150d63502ec4f5bdac949feebcda0a051edde042c2f2dbe10`

Restore boundary **18:11:10.834330 UTC**, verified **18:11:21.866289 UTC**. Новый независимый full DR этой копии не проводился; прежний DR gate описан в [отдельном протоколе](2026-10-22-company-restore-fix-deployment.md). Ежедневные backup/watch продолжены без изменения сроков/расходного профиля.

Начальный readback после активации: Jobs/Scheduler=true, /ready=200, 0 assessed M365 rows, 0 duplicates/findings/reports. Девять первых maintenance jobs succeeded; одно scheduled m365_collect с periodKey=2026-10-22 ожидает **18:40:05.455533 UTC / 20:40:05 Oslo**, attempts=0. Это нормальный initial catch-up с jitter, не выполненный третий сбор. События/metadata после этой квитанции проверяет heartbeat. После включения отдельно сверены неизменность всех строк первых двух runs/observations/assessments, policy/organization hashes, tenant business settings и 27 соседей. Служебная история может пополняться Scheduler, первые срезы не удаляются.

В рабочем портале Reports видны включённая автоматизация Monday 06:00 и прежний баннер выключенной оценки. Current week отсутствует в списке завершённых недель; production reports пока нет. Create report не нажималась.

## Продолжение и evidence

Codex heartbeat **sikkerheit-m365**, ACTIVE, раз в час в текущем чате. Владелец отдельно подтвердил её после автоматического отказа. Она читает состояние по SSH, сообщает только о новой проблеме/существенном изменении/нужном действии, после **26 октября 06:00 Oslo** принимает настоящий W43 report, после **5 ноября 09:40** проверяет завершение и приостанавливается. Она не активирует расписание и не меняет M365/VPS; внешних сообщений нет. Её доступность зависит от локального executor; серверные jobs/stop/storage timers от него не зависят.

Private evidence — `.dev/company-pilot-four-stage-20261022/`: frozen source receipt, unit/integration XML, qualification-final.json, real Entra role receipt/AX/screenshot, before/after/preservation snapshots, activation/initial scheduled status, automation receipt и portal screenshot. 0700/0600; PII не входит в git/package.

Изменены только test helpers/tests и операционные инструменты/документация: FakeGraph token failure injection, PilotCollectionResilienceTests, исправление OrganizationApiTests default expectation; four_stage_checks, portal_role_inventory/PortalRoleInventory, company_observation/control/classifier tests. Код приложения не менялся, образ не обновлялся. AST/source-text/diff checks выполнены; commit/push/package build не делались. G1/G2, настоящие Technician/Reader и завершённый период наблюдения не объявляются пройденными.
