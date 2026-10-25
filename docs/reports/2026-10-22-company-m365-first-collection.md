# Первый реальный сбор M365 компании — 2026-10-22

Последующая [сверка шести правил](2026-10-22-company-m365-results-review.md) выполнена по сохранённым фактам без нового сбора: обнаружены кандидаты на отклонения и незакрытые вопросы; серверный режим остаётся informational.

## Текущий результат

Владелец самостоятельно выполнил рабочий вход/MFA, затем отдельно разрешил **один уже поставленный в очередь сбор**. В tenant Vardahei IT выполнен ровно один manual run: **completed**, 2026-10-22 **12:29:09–12:29:55 Europe/Oslo** (46,36 с). Повторный сбор не ставился. Jobs снова **false**, Scheduler всё время **false**, портал доступен: <https://sikkerheit.vardahei.tech/>.

Получен полный список **52 учётных записей**; Entra P1=true. Все девять нужных модулей Graph available: tenant, licenses, users, auth_methods, roles, security_defaults, conditional_access, authorization_policy, per_user_mfa. Sign-in activity, Intune, Defender Endpoint, Secure Score и application governance skipped по конфигурации. Microsoft 365 не изменялся, новые grants/consent, подписки, агенты, Acronis, PSA и Teams не включались.

## Вход, подключение и область

- Рабочий вход владельца подтверждён порталом; роль Admin. Пароль/MFA вводил владелец. Session/token values не читались и не выгружались.
- Создана одна организация `01a16311-1796-750c-907d-f878392c5bb2`, язык nb, Europe/Oslo. Company tenant `0d1a85ad-8071-4d43-bd29-602cebf92fe4`, Vardahei IT / vardahei.no, connection active.
- Через штатный редактор сохранена policy v2; read-only SQL подтвердил точное совпадение с подготовленным initial body, кроме несущественного порядка activeCheckIds. Активны M365-001…006 и обязательный WIN-011 sentinel без устройств/enrollment. Все шесть M365 — **informational**, excludedUserIds пуст.
- Tenant подтверждён штатной кнопкой проверки подключения и certificate-based Graph organization probe. Уже существующих шести read-only grants хватило; Microsoft adminconsent не принимался повторно.
- Первое Verify само создаёт manual run. Поэтому отдельная кнопка «Samle inn nå» не нажималась: исполнен существующий run `01a16320-152e-7985-bb6f-f207aeda9bd7`.

## Исправление редактора перед сохранением политики

Предварительный просмотр показал, что редактор не позволял отключить MAC-008 даже после отключения остальных MAC checks. Политика с лишней MAC-008 не сохранялась. В `src/Portal/src/pages/policy-templates/TemplateFields.tsx` блокировка MAC-008 теперь зависит от наличия других активных MAC checks; при их включении обязательная MAC-008 по-прежнему добавляется. WIN-011 остаётся обязательной.

Из неизменяемого candidate01 создан изолированный candidate02: изменён ровно один из 272 public source inputs, без новых dependencies и backend изменений. SHA-256 обоих backend DLL совпали. TypeScript/Vite build и dotnet publish прошли; прежнее предупреждение Vite о размере chunk осталось.

| Артефакт candidate02 | Идентичность |
| --- | --- |
| Image | `sikkerheit-vps:company-m365-pilot-20261022-candidate02` |
| Image ID | `sha256:89cbd67f0849b981fd560d4ec3193750bf459b9e58477740031e1dbb84c960a3` |
| Image archive SHA-256 | `ea5b7cf1ed47fbc530d5eb49d419f0598e4a68720b661a161ab13ab11bb860b1` |
| Source archive SHA-256 | `f75ca5f253778d86bee56c5a4beece9ff2d697c930e2e7f638431ac397321a61` |

На VPS применён app-only upgrade без миграций/DB/Caddy recreation. Первое одноразовое configuration validation остановилось до upgrade из-за занятого app static IP; для validation-only контейнера адрес сброшен отдельным overlay. Runtime сохранил исходный static IP. Проверка конфигурации и subsequent readiness прошли.

UI-layout-audit: выполнены доступные read-only проверки геометрии на 1440/768/390/320 px, 0 errors/0 warnings; снимки просмотрены. Полный contrast/canvas/text audit недоступен в DOM bridge, его прохождение не заявляется. На узком экране таблица имеет собственную видимую горизонтальную прокрутку; page overflow отсутствует.

## Один сбор и итоговые данные

`tools/pilot/run_company_collection.py` проверил candidate02, одну организацию, tenant, policy v2, ровно один queued manual run и два известных задания: m365_collect/recalculate_policy. Storage watch подтвердил действующий Free/capacity/backup gate. Временный systemd oneshot включил manual overlay (Jobs=true/Scheduler=false), ожидал именно этот run, в finally вернул closed overlay. ExecStopPost дублирует закрытие при аварийном завершении; время ограничено. Оба задания succeeded с attempts=1; queued/running заданий не осталось.

Первоначальный локальный SSH wait истёк при синхронном systemd-run; это не остановило независимый VPS unit. Его состояние прочитано, повторного запуска не было. Helper исправлен на --no-block. Сбор завершился успешно, unit inactive/dead, Result=success; closed readback подтвердил тот же image и Jobs/Scheduler=false.

| Проверка | Полученные наблюдения | Режим / результат |
| --- | ---: | --- |
| M365-001 | 52 | informational / null |
| M365-002 | 7 | informational / null |
| M365-003 | 1 | informational / null |
| M365-004 | 1 | informational / null |
| M365-005 | 1 | informational / null |
| M365-006 | 1 | informational / null |

Итого **63 graph observations**, все collected; current assessments соответствуют им. **0 findings** ожидаемы для informational: это не доказательство отсутствия нарушений и не pass шести правил. Требуется ручная сверка исходных фактов и отдельное решение о переводе правил в assessed.

Пересчёт политики дополнительно создал шесть внутренних server observations SYS-004…009: unavailable/partial_data, informational/null. Это штатный локальный пересчёт существующих полей policy, а не сбор из внешних источников: OrganizationAssurance.RecalculateAsync использовал отсутствующие локальные факты; Assurance worker выключен. Эти строки не считаются успешной проверкой coverage/backup/mail и не включены в 63 M365 observations.

## Сохранность и внешняя копия

Вокруг manual/closed transitions и повторно после backup сравнены все **26 остальных контейнеров**: ID, StartedAt, status совпали; включая shared Caddy, DB и db-material. Менялся только собственный app. Caddy/DNS/Graph permissions в ходе сбора не менялись. Финальная проверка с обычным TLS: `/` и `/ready` = 200, неавторизованный `/api/v1/me` = 401; Caddyfile hash совпал с deployment. Финальная квитанция `manual-run/final-acceptance-confirmed.json` подтверждает Jobs/Scheduler=false и verified post-data snapshot.

После MFA/onboarding создан snapshot `59cacc19a0cdc39c133b03c3aef1b3ce844ad898dccbd09896534460eeb15529`. После реального сбора создан и полностью проверен Restic snapshot:

`3158621169d2fbe44f9e84c63be56f17942bfdfe8e6ebe7a50b30beb0f70fde2`

Restore boundary **2026-10-22T10:30:41.518403Z**, verified **10:30:54.163849Z**. App возвращён по своему exact container ID, обработчики остаются выключенными. Отдельным read-only recovery key на Mac скачаны 30 version-pinned файлов (4 107 267 bytes); offline repository check/exact snapshot/archive manifest прошли, восстановлены **57 payload files**. Импорт в disposable PostgreSQL 17 без сети подтвердил **37 таблиц**.

В старом recovery helper обнаружено hardcoded m365DataPresent=false, хотя содержимое dump он не исследовал. Исправлено на null с databaseContentsInspected=false; исходная квитанция сохранена как историческое свидетельство, не доказательство отсутствия данных. Database import helper дополнен только агрегатами содержимого восстановленной БД; повторный offline import подтвердил **1 организацию, 1 completed collection run, 63 graph observations и 52 user subjects**, m365DataPresent=true. Его отдельная квитанция является источником наличия M365 data. Постоянная локальная БД не создавалась, контейнер удалён после импорта.

Полный application restore/replay/DP decrypt остаётся **открытым**, import таблиц его не заменяет. Режим хранения заканчивается **5 ноября 2026, 09:37 Осло**, read-only recovery — **31 декабря, 09:37 Осло**; существующие daily backup/watch/end timers сохраняются. Новых платных подписок нет.

## Evidence, проверки и следующие действия

Private evidence (0700/0600, не входит в git/package):

- `.dev/company-m365-ui-fix-20261022/`: source/image identities, deployment receipts, responsive-layout и screenshots.
- `.dev/company-m365-first-connection-20261022/connection-readback.json`: точное сравнение initial policy, tenant/roles/queued run без sessions/tokens.
- `manual-run/evidence.json`: before/after, capability statuses, counts, attempts и preservation; `portal-completed.png` — видимый Fullført/P1/источники.
- `post-data-recovery/`: version-pinned repository, manifests, offline result и database import receipts; секретный recovery material не публиковать.
- VPS artifact candidate02/manual-run: bounded worker, progress/result/closed confirmation. Unit завершён, расписание сбора не добавлялось.

Изменённые исходники: TemplateFields.tsx, one-run helper, точность recovery/import metadata; backup resume fix описан в [deployment protocol](2026-10-22-company-m365-deployment.md). Выполнены сборки UI/backend для одного исправления, syntax/source-text/diff checks и фактический единственный сбор/backup/offline import. Новые unit/integration/E2E tests не добавлялись и не запускались.

Дальше: ручная сверка шести M365 правил/исключений, full post-data application restore/replay/DP qualification, решение владельца о assessed и расписании/оповещениях. G1/G2 не закрыты; клиентский/Windows/macOS rollout не разрешён этим company run. Frozen package 0.3.2 не пересобран.
