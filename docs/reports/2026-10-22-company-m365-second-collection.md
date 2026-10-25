# Повторный ручной сбор M365: сравнение и история — 2026-10-22

## Результат

По прямому разрешению владельца выполнен **ровно один повторный manual run** на установленном candidate04. Второй сбор completed, **17:33:43–17:34:29 Europe/Oslo**, 45,994 с; первый сбор completed в **12:29:09–12:29:55**, 46,360 с. Оба используют policy v2, usersComplete=true и Entra P1=true. **Оценка и расписание не включались; Jobs снова false, Scheduler всё время false.**

| Проверка | Первый сбор | Второй сбор | Изменения фактов / объяснений |
| --- | ---: | ---: | --- |
| M365-001 — MFA пользователей | 52 | 52 | 0 / 0 |
| M365-002 — MFA администраторов | 7 | 7 | 0 / 0 |
| M365-003 — принуждение MFA | 1 | 1 | 0 / 0 |
| M365-004 — legacy authentication | 1 | 1 | 0 / 0 |
| M365-005 — Global Administrators | 1 | 1 | 0 / 0 |
| M365-006 — согласие пользователей на приложения | 1 | 1 | 0 / 0 |

Получены те же **52 user subjects** и **63 collected Graph observations**. Evidence совпадает побайтно по значениям JSON; нормализация порядка массивов для этого результата не потребовалась. Basis snapshots совпадают, кроме ожидаемого observedAt. Девять нужных модулей Graph available, остальные пять skipped; набор и статусы идентичны первому сбору. Самостоятельный sign-in activity не включён.

Предварительные отклонения и неуточнённое назначение учётных записей из [разбора первого сбора](2026-10-22-company-m365-results-review.md) сохраняются. Ноль findings в informational не означает отсутствие проблем или успешное прохождение правил. [План MFA/аварийного доступа](../dev/company-admin-mfa-remediation-plan.md) остаётся отложенным, разрешения менять tenant нет.

## История и отсутствие дублей

- Первый run, все его наблюдения и сохранённые assessments остались неизменными: сравнение полных строк до и после сбора. Ничего не перезаписано.
- Повторно использованы все **54 subject IDs**: 52 users, tenant и organization. Новых, повторных или выведенных из обращения subjects нет; у существующих обновлено только допустимое lastSeenAt.
- Всего **126 Graph observations**: по 63 с разными collectionRunId и timestamps. Дублей `(organization, run, subject, check)` нет. Повторение одного факта в двух разных сборах — ожидаемая история.
- Всего **132 сохранённые строки assessments**: 126 M365 и шесть прежних служебных SYS-004…009. На observation/policy/rule/scope приходится одна строка; повторных observation/assessment IDs нет.
- Текущая проекция выбирает последнюю строку по `(subject, check)`: **69 строк**, из них **63 M365** второго сбора и шесть прежних SYS. Исторические строки физически сохраняют assessmentScope=current; актуальный набор определяется выборкой, а не удалением старых строк.
- В настоящем Admin UI проверены «Gjeldende» — **69** строк и «Hele historikken» — **132** строки. Полная история загружена двумя страницами **100+32**, без повторов между страницами. По шести M365 checks история содержит 104/14/2/2/2/2 строки; текущий набор — 52/7/1/1/1/1. В M365 видны оба времени, 12:29 и 17:34; текущие 63 строки имеют только 17:34. Все строки «Til informasjon», баннер выключенной оценки сохранён.
- Новое задание ровно одно, m365_collect, succeeded, attempts=1. Ожидающих, выполняющихся и failed jobs нет. Штатный POST имеет одну idempotency-запись с ответом 202 для второго run. Повтор POST или третьего Graph-сбора не выполнялся: replay идемпотентного запроса отдельно не испытывался.

## Как выполнен запуск

Первый run `01a16320-152e-7985-bb6f-f207aeda9bd7`; второй — `01a1643e-86de-705e-a468-428c34392df8`. После свежего read-only baseline в подписанной рабочей сессии Admin **один раз** нажата штатная кнопка «Samle inn nå». Портал показал queued; SQL подтвердил ровно один новый run и одно ожидающее задание для него. Cookies, CSRF, пароли и session/token caches не читались.

`repeat_company_collection.py` / `repeat_collection_remote.py` проверили exact candidate04, одну организацию/нужный tenant, policy v2 с шестью informational checks, единственное ожидающее задание и healthy storage guard. Состав Compose получен из labels живого app, а не из старого deployment; сравнение итоговой конфигурации разрешило изменить только Jobs__Enabled. Временный oneshot `sikkerheit-company-m365-repeat-20261022` с ограничением времени и ExecStopPost обработал именно второй run. Finally вернул исходную closed-конфигурацию. Unit inactive/dead, Result=success; закрывающая проверка выполнена повторно через ExecStopPost. Образ/приложение не обновлялись.

Live image: `sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3`. MigrateOnStart=false. Все шесть M365 остаются informational/result=null; assessed rows, findings, finding events и reports — **0**. Расписание периодических сборов, отчёты и внешние доставки не запускались.

## Сохранность и резервная копия

До и после выполнено строгое сравнение **27 соседних контейнеров**: ID, StartedAt, status, image ID совпали. Только собственный app пересоздан при временных manual/closed переходах. Сохранены действующий Caddy, сети, защищённые configuration/credentials/certificates и systemd storage units. Полные hashes организации/policy совпали; бизнес-поля tenant_connection неизменны. Поля последнего сбора/сохранённые capabilities обновлены штатным сбором. Настройки Microsoft 365, grants, roles и consent не менялись; новые интеграции и зависимости не добавлялись. Docker на Mac не использовался.

Создана копия в уже настроенном внешнем хранилище, без новых подписок:

`c03dbbdadc92b3f9e96750ce983cd33692e895c75c00296bdf664f15d3255217`

Restore boundary **2026-10-22T15:36:21.579173 UTC**, runtime verified **15:36:31.848590 UTC**. Вокруг backup дополнительно совпали полные данные, DB hashes, соседи и защищённые файлы; app готов, Jobs/Scheduler=false. Независимое полное восстановление именно этой новой копии не повторялось; ранее закрытая техническая проверка восстановления описана [отдельно](2026-10-22-company-restore-fix-deployment.md). Replay live БД не выполнялся.

## Проверки и evidence

Private evidence, каталог 0700/файлы 0600, без git/package: `.dev/company-m365-second-collection-20261022/` — before/queued/completed/post-data-backup/final snapshots, comparison-verified.json, UI receipt, полный AX текущего набора/истории и screenshot `two-completed-runs.png`. PII хранится только в private evidence. VPS bounded worker и guard/closed receipts — candidate04/repeat-run; при повторной попытке launch существующий каталог блокирует новый dispatch.

`compare_company_collections.py` выполняет сравнение read-only captures локально. Проверены настоящий результат и четыре негативных варианта копии evidence (повтор observation ID, изменение старой assessment, включение scheduler, повтор subject): **5/5**. На первом проходе offline checker усилен проверкой уникальности IDs; live данные дублей не содержали. AST/source-text/whitespace проверки новых helpers выполнены. Код приложения, production dependencies, package 0.3.2 и git history не менялись.

Проверка повторного сбора, истории и отсутствия дублей закрыта для этих двух запусков. Реальные Entra Technician/Reader, завершённая отчётная неделя, эксплуатационные оповещения, разрешение оценки/расписания и G1/G2 остаются отдельными этапами. Storage window заканчивается **5 ноября, 09:37 Europe/Oslo**; два manual runs не считаются регулярным наблюдением за 14 дней.
