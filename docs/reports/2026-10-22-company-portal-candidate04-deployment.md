# Candidate04 установлен на VPS: повторная проверка портала — 2026-10-22

## Результат

По прямому разрешению владельца установлен ранее [проверенный candidate04](2026-10-22-company-portal-presentation-fix.md). **Три замечания представления закрыты на рабочем портале. Оценка, обработчик заданий и расписание выключены.** Новый сбор, изменения tenant/grants/ролей Entra, DNS/Caddy и production-отчёты не выполнялись.

| Артефакт | Установленное значение |
| --- | --- |
| Image tag | `sikkerheit-vps:company-m365-pilot-20261022-candidate04` |
| Image ID | `sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3` |
| Host DLL SHA-256 | `ebf1dda5f766ebac47638128a1c6b58386cd0652426039901cbd32ea5cd3e152` |
| Contracts DLL SHA-256 | `f3f11c23ba639b631863c909c2c276b51d1aca6396d77c49949cf97a5f826925` |
| Предыдущий image / откат | candidate03 `9555a75e8370d81e20b90a8a69d2a2ea7856aff2b868f0e5f9a1ef7b91d3e4ed` |
| Release / artifact | `/opt/sikkerheit/releases/company-m365-20261022-candidate04`; `/srv/sikkerheit-test-artifacts/company-m365-20261022-candidate04` |

Повторной сборки приложения не было: перенесены точные согласованные image/source archives с проверкой хэшей и каждого файла source manifest. На предыдущем этапе этот image прошёл 25 unit, 16 frontend, 53 API и 72 visual variants. В текущем этапе проверены уже установленное приложение и его реальные DLL; эти предыдущие числа не выдаются за повтор всего набора на production.

## Установка и сохранность

Свежая preflight-сверка обнаружила 28 контейнеров: с прошлого этапа добавился `lng-practice-app-1`, а общий Caddyfile изменился до наших работ. Данные M365 совпали с прошлым этапом. Для установки зафиксирован свежий baseline, включая новый соседний проект и действующий Caddy; прежний Caddyfile не восстанавливался.

До переключения выполнена штатная резервная копия; подготовлен `rollback.json` с исходной Compose-командой candidate03. Сравнение развёрнутых Compose-конфигураций допустило только новый image и пути к новому release. В пределах `.maintenance.lock` проверена конфигурация и заменён только `app` с `--no-deps --no-build --pull never`. При ошибке готовности предусмотрен автоматический возврат candidate03; откат не потребовался.

После установки и окончательной проверки:

- **27 соседних контейнеров сохранили ID, StartedAt, status и image**, включая общий Caddy, БД и новый языковой проект. Сети и защищённые config/credential hashes совпадают со свежим baseline.
- Runtime environment и mounts приложения сохранены; миграции не выполнялись. Jobs=false, Scheduler=false.
- Hashes организаций, политик, подключений, observations, assessments и collection runs неизменны. Остался один completed run, 52 пользователя и 63 Graph observations.
- Все M365-001…006 остаются `informational`; **0 assessed M365 rows, 0 non-null M365 results**. Сохранена policy v2.
- **0 reports, 0 report_generate jobs, 0 queued jobs**. `/health` и `/ready` — 200.

## Рабочий портал в Chrome

Открыта новая вкладка, выполнен настоящий Entra SSO существующей рабочей учётной записью владельца. На странице сотрудников подтверждена роль **Administrator**, статус «Aktiv». Нового MFA challenge не было; новое прохождение MFA этим не заявляется.

Подтверждены реальные страницы:

1. **Отчёты:** видны «Vurdering av Microsoft 365 er slått av», пояснение, что ноль проблем не подтверждает безопасность, «Automatisk rapportering er av» и сообщение о паузе обработки. Кнопка «Lag rapport» disabled, история пустая. Автоматическое формирование по понедельникам при выключенном scheduler больше не обещается.
2. **Проверки:** присутствуют все шесть M365 IDs и 69 строк «Til informasjon»: 63 M365 и 6 дополнительных SYS. Старые объяснения/состояния не превращены в pass/fail или score.
3. Реальные входы Technician/Reader и новые назначения ролей не выполнялись; для них сохраняется результат предыдущей изолированной API/UI-приёмки, не end-to-end Entra подтверждение.

Снимок рабочего интерфейса — private `.dev/company-portal-deploy-20261022/portal-reports-live.png`, компактный фрагмент `portal-reports-live-detail.png`. Рабочая вкладка оставлена владельцу на странице отчётов; старые пользовательские вкладки не менялись.

## Read-only проверка отчёта на VPS

Одноразовый `PortalReadonlyReportProbe` выполнен **на установленном image с проверкой Host DLL hash**. Npgsql startup option `default_transaction_read_only=on` включена до открытия organization scope; `SHOW transaction_read_only` вернул `on`. Транзакция не фиксировалась. Нет создания сессий/fixture-пользователей, заданий, отчётных записей, файлов в app storage или запросов к Microsoft.

Настоящие ReportBuilder/ReportHtml прочитали текущие данные для явно смоделированного завершения W43. В nb/nn/en есть шесть нейтрально названных проверок, 63 подробных объяснения, время наблюдения и предупреждение о выключенной оценке. Все 63 nb explanations совпали с сохранённым API-результатом предыдущей приёмки; M365 hashes дополнительно подтверждают неизменность данных. Нет scripts, внешних ресурсов или зелёной карточки нулевых критических проблем; coverage/compliance остаются null.

**Это watermarked simulation, не готовый production-отчёт:** 22 октября неделя W43 ещё не завершена, generated date 26 октября используется только в памяти renderer, системные часы не менялись. HTML возвращён в private локальные файлы `deployed-report-preview-{nb,nn,en}.html`. API-ограничение завершённой недели не изменялось. Реальный содержательный недельный отчёт возможен после 26 октября 00:00 Europe/Oslo, с пояснением неполной истории с 22 октября.

Одноразовый контейнер удалён штатным `--rm`; временный DLL на VPS удалён, что подтверждено финальной сверкой. Диагностические исходники и локальная сборка не добавляют production dependencies.

## Внешняя копия и границы

После установки штатный backup service создал новую внешнюю копию:

- snapshot `e616e1155cae7ddbe57766abe28ac13759a8a696a967a51ab7be8e4e59e04072`;
- T / restoreSince `2026-10-22T15:14:19.974772+00:00`;
- runtime state **verified**, время проверки `2026-10-22T15:14:36.817992+00:00`;
- exact source archive/manifest и identity candidate04 включены в отдельный `offline-material/company-m365-candidate04`.

Статус подтверждён штатным сервисом; независимое скачивание/полное восстановление именно этого нового snapshot в текущем этапе не повторялось. `replayRequired=true` относится к будущему восстановлению копии: replay на рабочей БД не запускался. Прежняя техническая квалификация DR candidate03 сохраняется как отдельное доказательство и не подменяется этой проверкой портала. Сроки существующего хранения/backup timers не менялись; новых платных ресурсов нет.

## Доказательства

Private evidence: `.dev/company-portal-deploy-20261022/`; `preflight.json`, `deploy.json`, `post-backup.json`, `final.json`, `portal-ui-result.json`, `deployed-report-result.json`, `deployed-report-audit.json`, `qualification-result.json`. На VPS сохранены исходный baseline и rollback command, без публикации секретов.

Helpers: `tools/pilot/deploy_portal_candidate04.py`, `portal_candidate04_remote.py`, `portal_deployed_report.py`, `PortalReadonlyReportProbe.cs`; переиспользованы scoped snapshot/archive/preservation helpers из `restore_fix_remote.py`. C# diagnostic собран существующим SDK без источников NuGet; Python compile/source-text/scoped diff проверки прошли. Git commit/push/package build не выполнялись.

**Итог:** candidate04 установлен, исправленное представление подтверждено на рабочем портале и read-only renderer. Оценка/Jobs/Scheduler выключены, соседние проекты и M365 сохранены. G1/G2, реальные Entra Technician/Reader, повторный collection run и решение о дальнейшем наблюдении остаются отдельными этапами.
