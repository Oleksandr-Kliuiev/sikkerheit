# Первый плановый сбор M365: результат и история — 2026-10-22

## Результат

Первое задание после [включения расписания](2026-10-22-company-pilot-four-stages.md) выполнено штатным Scheduler/JobRunner: **scheduled, completed**, **20:40:05–20:40:51 Europe/Oslo**, **45,687 с**. Job succeeded, **attempts=1**, failureCode=null. Run/job ID `01a164cf-9a9a-7e4a-96f0-f74f5cf7858f`, periodKey=2026-10-22; за этот день существует ровно одно плановое collection job.

Получены все **52 учётные записи**, usersComplete=true, Entra P1=true, **63 collected Graph observations**. Все девять нужных модулей available, пять дополнительных skipped — набор совпадает с обоими ручными сборами. По шести проверкам получены 52/7/1/1/1/1 факта. Evidence и объяснения совпадают с обоими прежними срезами; различается ожидаемый observedAt.

**Оценка не включена:** policy v2, M365-001…006 informational, result/severity=null; assessed M365 rows=0. Scheduler/Jobs продолжают работать по согласованному плану. На свежем чтении /ready=200, runtime issues=[], все имеющиеся jobs succeeded, findings/finding events/reports=0. Предварительные вопросы по MFA из [сверки первого сбора](2026-10-22-company-m365-results-review.md) этим не устранены; informational не означает pass.

## История и отсутствие дублей

| Срез M365 | Тип | Время завершения, Осло | Факты |
| --- | --- | --- | ---: |
| Первый | manual | 12:29 | 63 |
| Второй | manual | 17:34 | 63 |
| Третий | scheduled | 20:40 | 63 |

- Строки обоих ручных runs и все прежние observations/assessments совпали с private baseline после активации расписания. Сохранены **138 прежних строк истории**, включая уже существовавшие к baseline служебные записи. Перезаписи или удаления первых срезов нет.
- Все **54 subject IDs** повторно использованы: 52 users, tenant и organization. Новых/повторных/retired subjects нет; допустимо обновлён только lastSeenAt.
- **189 M365 observations/assessments** — три разных сбора по 63. Дублей `(organization, collectionRun, subject, check)` нет; observation/assessment IDs уникальны. На observation/policy/rule/scope приходится одна assessment.
- Служебных SYS-004…009 строк **12**: по две на check, ранее созданные policy/rule recalculation. Они имеют собственные моменты наблюдения и не являются повторами M365 или новыми успешными внешними проверками.
- Полная история — **201 строка**; текущая проекция — **69**, из них 63 M365 именно третьего сбора и шесть последних SYS. Старые строки остаются доступны в истории, текущая проекция выбирает одну последнюю строку по `(subject, check)`.
- В настоящем Admin UI проверены «Gjeldende» — 69 строк и «Hele historikken» — 201 строка, pagination **100+100+1**. Дубли текущих пар и полных исторических строк — **0**. В истории есть ровно по 63 M365 строки с временем 12:29, 17:34 и 20:40. Все 201 строки «Til informasjon»; баннер выключенной оценки сохранён.

## Метод и сохранность

Выполнено только чтение: SSH vardahei-vps со строгой проверкой host key, `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY` для данных и обычный просмотр портала. Новые collection/report jobs не заказывались. Cookies, CSRF, token caches, private keys и пароли не извлекались.

Сравнены полные private captures: `.dev/company-pilot-four-stage-20261022/after-schedule.json` и новый `.dev/company-m365-first-scheduled-20261022/snapshot.json`. Exact candidate04, полный app composition/runtime flags, policy/organization hashes, tenant business settings, protected configuration/certificates/credentials/systemd storage files, сети и все **27 соседних VPS контейнеров** (ID/StartedAt/status/image) совпали. Настройки M365, оценка, расписание и cutoff не менялись. Старый общий Caddy не восстанавливался.

`tools/pilot/check_first_scheduled_collection.py` сравнивает уже сохранённые captures локально, без сети/DB writes; использует существующие comparison helpers. Настоящий результат и четыре отрицательных варианта копии evidence (повтор observation, изменение старого run, включённая assessment, повтор subject) — **5/5**. AST/source-text/whitespace/diff checks прошли. Код приложения, зависимости и frozen package не менялись.

Private evidence (0700/0600): `.dev/company-m365-first-scheduled-20261022/` — snapshot/runtime, comparison.json, comparison-checks.json, полный AX текущего набора/истории, UI receipt и screenshot трёх completed runs. Фактическая основная read-only квитанция — **2026-10-22T18:43:57.224051 UTC / 20:43:57 Oslo**; итоговая квитанция содержит последующее состояние. PII остаётся в private evidence, не в отчёте/git/package.

## Продолжение

Первый scheduled collection и сохранность его истории подтверждены. Далее — ежедневные сборы после **03:00 Europe/Oslo** с разрешённой задержкой, hourly Codex observation и настоящий W43 report после **26 октября 06:00 Oslo**. До завершения недели отчёт остаётся будущей приёмкой. Настоящие Technician/Reader входы требуют выбранных владельцем пользователей/отдельно разрешённых assignments. Cutoff остаётся **5 ноября 09:30 Oslo**, storage end — 09:37:31. Несколько часов/три среза не заменяют всё окно наблюдения и не закрывают G1/G2.
