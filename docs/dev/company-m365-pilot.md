# Первый внутренний пилот M365 на tenant компании

## Действующее наблюдение — 2026-10-22

Первый scheduled сбор [завершён и проверен](../reports/2026-10-22-company-m365-first-scheduled-collection.md) в 20:40:51 Oslo: attempts=1, 52 users/63 facts, прежняя история сохранена, дублей нет. UI current69/history201; policy v2 и шесть M365 informational, Jobs/Scheduler=true. Дальнейшее наблюдение, weekly report и live Technician/Reader остаются открыты.

Владелец отдельно подтвердил daily 03:00 Oslo + до 30 мин jitter, weekly Monday 06:00, Jobs/Scheduler=true до **5 ноября 09:30 Oslo** и hourly read-only heartbeat Codex `sikkerheit-m365`. Активация выполнена, оценка всех шести checks **остаётся informational**, policy v2/27 соседей/первые два среза сохранены. [Протокол 62+45+8 проверок и оставшихся этапов](../reports/2026-10-22-company-pilot-four-stages.md), [операционная инструкция](company-m365-observation.md). Первая scheduled collection ожидает 22 октября 20:40:05 Oslo; настоящий W43 report — после 26 октября 06:00. В Entra назначен только Admin: реальные Technician/Reader требуют выбранных владельцем пользователей и отдельно разрешённых assignments. Следующий раздел отражает состояние до включения расписания, а не действующий запрет.

## Следующие шаги после первого сбора — 2026-10-22

1. **Проверка восстановления закрыта:** [candidate03 установлен и восстановлен из новой внешней копии](../reports/2026-10-22-company-restore-fix-deployment.md). Приложение, ключи/DP decrypt, данные/RLS, настоящий non-drill replay/повтор и пять restrictive fixtures проверены тем же image, что работает на VPS. Ошибка deadline исправлена, 21/21 regression и 20 HTTP checks прошли. 26 соседей/Caddy/БД/M365 сохранены, Jobs/Scheduler=false.
2. **Candidate04 установлен, три замечания закрыты на рабочем портале:** [установка/приёмка](../reports/2026-10-22-company-portal-candidate04-deployment.md), [предшествующая локальная проверка](../reports/2026-10-22-company-portal-presentation-fix.md). Настоящий Admin SSO/шесть checks, информационный режим, фактические automation/pause notices подтверждены; deployed renderer в read-only транзакции показал 63 explanations на трёх языках. 27 соседей и M365 сохранены, Jobs/Scheduler=false, production reports=0. Реальные Entra Technician/Reader ещё не проверены. W42 пустая до первого сбора, W43 завершится 26 октября; оценку/расписание не включать.
3. **Повторный ручной сбор/история закрыты:** [сравнение](../reports/2026-10-22-company-m365-second-collection.md), второй completed в 17:34 Oslo, attempts=1, те же 52 users/63 факта без изменений. Первый срез сохранён, текущие 69/история 132 строки в UI без дублей. 27 соседей/config сохранены; новая внешняя копия `c03dbbda…` runtime verified. Jobs/Scheduler=false, шесть checks informational.
4. Далее — реальные входы Entra Technician/Reader, отчёт за завершённую неделю и отдельное решение об оценке, расписании и эксплуатационных оповещениях в пределах текущего окна хранения до **5 ноября, 09:37 Europe/Oslo**. Регулярный collection monitoring ещё не включён; два manual runs не являются 14 днями наблюдения.

[План MFA администраторов](company-admin-mfa-remediation-plan.md) сохранён по просьбе владельца, **к исполнению не разрешён**. Атрибуция Obelix/изменения tenant идут отдельно; Sikkerheit можно проверять на существующих фактах в informational. Ни одна оценка/периодический сбор/изменение доступов не включается автоматически следующими пунктами. Это список дальнейшей работы, не результаты приёмки или допуск G1/G2.

## Фактический первый запуск — 2026-10-22

[Протокол первого сбора](../reports/2026-10-22-company-m365-first-collection.md): вход/MFA и tenant компании подтверждены; policy v2, один manual run completed, 52 учётные записи/63 observations, девять modules available/P1=true. Workers/Scheduler выключены; все шесть M365 правил informational. После candidate02 установлен candidate03 с исправлением replay, проверка восстановления закрыта; проверка портала выполнена с замечаниями к отчёту, окончательная приёмка открыта. Подготовительные состояния ниже не описывают текущий deployment.

Состояние подготовки: 2026-10-22. Владелец поручил начать с tenant своей компании и самостоятельно подготовить доступные шаги, отдельно выделив доступы/подтверждения. Эта инструкция задаёт конкретную область и порядок; она не означает запуск web/jobs, выдачу прав или прохождение G1 клиентского пилота. [Точный план VPS и proxy diff](company-m365-vps-deployment-plan.md) основан на свежем чтении через ssh vardahei-vps.

## Область и исходные решения

| Параметр | Подготовленное значение |
| --- | --- |
| Company tenant | 0d1a85ad-8071-4d43-bd29-602cebf92fe4 |
| Portal client | 25113d33-4ca1-474f-978f-58d49440fcee |
| Graph Reader client | ac9d372d-12db-45bc-af5b-c843e578c87d |
| Portal | https://sikkerheit.vardahei.tech |
| Существующий test | VPS 179.198.210.22, /opt/sikkerheit, /srv/sikkerheit-test, Compose sikkerheit-test |
| Начальная политика | M365-001…006 informational, без исключённых пользователей |
| После ручной квалификации | M365-001/002/003/005/006 assessed по существующим defaults; M365-004 остаётся informational |
| Предложение языка/времени | nb, Europe/Oslo; язык можно изменить до создания организации |

M365-001 — регистрация MFA пользователей; 002 — регистрация MFA администраторов; 003 — принуждение MFA; 004 — блокировка legacy authentication; 005 — число Global Administrators; 006 — user app consent. **M365-007 deferred: не собирается и в активный набор не включена.** unknown/unsupported из-за лицензии или неполных данных не заменяется pass.

В существующем контракте WIN-011 обязателен в activeCheckIds. Он оставлен informational как технический sentinel; Windows-агент не устанавливается, enrollment и агентский домен не открываются. Полные параметры остальных checks сохраняются из схемы для совместимости; неактивные checks не входят в предмет пилота. Для этой подготовки правила продукта не менялись.

**Acronis отложен владельцем.** Клиентские backup checks, Windows/macOS enrollment, Intune/MDE/SecureScore, application governance, Exchange/DNS assurance и Atera PSA выключены. Backup БД/ключей самого Sikkerheit, независимый журнал и восстановление остаются обязательными. Принятая 18 октября модель VPS software keys сохраняется; новые HSM/платные ресурсы не предполагаются.

## Что подготовлено локально

Генератор `tools/pilot/prepare_company_m365.py` не делает сетевых запросов, не читает secrets и не применяет конфигурацию. Создаёт только новый каталог, валидирует шесть API bodies по текущему OpenAPI, фиксирует input hashes и migration manifest.

```bash
python3 -I tools/pilot/prepare_company_m365.py --output .dev/company-m365-pilot-NEW/launch --as-of-date 2026-10-21 --report-language nb
```

Актуальный подготовленный комплект — `.dev/company-m365-pilot-20261021/launch-final/`:

- `scope.json`, `dns-proposal.json`, `source-inputs.json`, `migration-manifest.json`, `bundle-manifest.json`;
- bodies для создания организации, начальной/последующей policy, consent start с allowCompanyTenant=true, одного collection run и примера отчёта за завершённую неделю;
- три Compose JSON overlays: closed, manual, scheduled;
- **только портал** в `Caddyfile.company-m365.fragment`; это не замена общего Caddyfile;
- `acceptance.json`: все критерии not_verified, pilotAdmitted=false; реальные evidence добавляются после выполнения.

Образ `sikkerheit-vps:company-m365-pilot-20261021-candidate01` собран локально как Linux AMD64 из текущего working tree. Он не загружен на VPS и не является опубликованным/подписанным релизом. Source archive и образ сохраняются отдельно; точные hashes — [в протоколе](../reports/2026-10-21-company-m365-preparation.md). Нельзя считать тег Docker неизменяемой идентичностью: сверять digest и архив. `tools/pilot/source_candidate.py` сохраняет выбранные public build inputs и per-file manifest без .dev/secrets/bin/obj/node_modules/wwwroot.

## Фактические ограничения текущей сессии

- SSH через существующий профиль **vardahei-vps работает** с ключом id_ed25519_vps, строгая host key checking сохранена. Попытки root@IP 21 октября не выбирали этот identity; прежний вывод о необходимости восстановить доступ исправлен.
- Оба read-only скрипта `read_company_m365_state.py` и `read_vps_deployment.py` выполнены 22 октября. Подтверждены совпадение tenant/client IDs и software-key acceptance, выключенные jobs, отсутствие app image/контейнера/прикладной схемы и runtime journal. Локальному backup около 84 h, offsite config/timer отсутствуют. [Протокол и сохранность 26 контейнеров](../reports/2026-10-22-vps-deployment-readonly.md).
- Оба authoritative NS 22 октября возвращают NXDOMAIN для sikkerheit.vardahei.tech (A/AAAA/CNAME/CAA); у vardahei.tech CAA answer пустой. DNS и proxy не менялись, реальный TLS не выпускался.
- Свежего readback Entra/Graph и AWS нет. Доказательства регистрации приложений и grants относятся к 18 октября; временные роли AWS из лаборатории 19 октября удалены. Не использовать старые отчёты как текущие credentials/readiness.

Для повторного чтения использовать согласованный профиль, сохранив stdout в private evidence:

```bash
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 vardahei-vps 'python3 -' < tools/pilot/read_company_m365_state.py
```

Не использовать StrictHostKeyChecking=no, автоматическое принятие ключа, password login или изменение SSH policy для обхода отказа. Если ключ менялся — владелец независимо сверяет fingerprint у провайдера.

## Три стадии конфигурации

Overlays применяются только к app, поверх существующего Compose и Hostinger overlay. Выбрать **ровно один** company overlay последним. Не менять project name/private root, не выполнять повторный vps-init. Environment overrides не заменяют полноценную private VPS configuration, credentials, restore gate и проверку результирующих массивов Hosts.

| Стадия | Jobs / Scheduler | Когда применять |
| --- | --- | --- |
| closed | false / false | После согласования deployment, для входа/настройки до сбора |
| manual | true / false | После инфраструктурных gates, mapping и проверки отсутствия чужих jobs; один ручной сбор |
| scheduled | true / true | После ручной сверки, alert/backup readiness и решения владельца о наблюдении |

Все стадии принудительно отключают дополнительные Graph modules, Assurance и AteraTickets, dev login, MigrateOnStart и Teams webhook; concurrency 1/1. AgentHosts[0]=disabled.invalid, в конечной конфигурации нужно подтвердить отсутствие дополнительных agent hosts из старых массивов. Teams не начнёт отправлять данные через сохранённый ранее webhook. Его реальное включение требует отдельного согласования канала/адресата и удаления override пустого WebhookUrl, а не помещения secret URL в tracked overlay.

Пример **будущей проверки Compose**, без up/migrate/reload:

```bash
docker compose -f infra/vps/compose.yml -f infra/vps/compose.hostinger-test.yml -f /private/launch/compose.company-m365.closed.json config --quiet
```

Перед командой на VPS оператор задаёт SIKKERHEIT_ROOT=/srv/sikkerheit-test, SIKKERHEIT_PROJECT=sikkerheit-test и проверенный SIKKERHEIT_IMAGE. Секреты не копируются в environment или командную строку. При согласованном запуске использовать тот же набор -f и env, что проверен. Общий Caddy сохраняет исходные сайты/сети/ports, добавляется только portal host и согласованное подключение к sikkerheit-test_outbound с trusted proxy 172.30.42.2; upstream 172.30.42.3:8080. Agent virtual host не применять.

## Порядок первого реального сбора

1. **Восстановить доступ и снять свежий baseline.** Подтвердить проект/root, hashes proxy, app stopped/jobs closed, backup age, пустую или согласованную схему/очередь. Не обновлять чужие контейнеры и не читать чужие клиентские данные.
2. **Закрыть эксплуатационные gates.** Рабочий независимый журнал с runtime/recovery roles и ротацией; offsite backup БД/сертификатов/keyring, отдельный пароль escrow; реальное восстановление/replay/проверка инвариантов. Лабораторный COMPLIANCE test не заменяет этого. Не применять fail-open или искусственное journalQualified=true.
3. **Принять конкретный deployment.** Сверить source/image hash, compatibility/откат; backup перед миграциями, отдельный migrate с owner credentials, затем runtime без owner/recovery secrets. Проверить FORCE RLS, неповышенные права app, certificate/keyring и /ready.
4. **DNS/TLS и Portal.** Владелец утверждает конкретную DNS запись и минимальный proxy diff. После применения — внешний HTTPS, /health, /ready, 401 на /api/v1/me без session, отсутствие agent routes, проверка forwarded headers и прежних сайтов. Затем настоящий вход владельца с MFA и сверка tenant/app/role.
5. **Создать только одну организацию через UI/API.** Jobs ещё closed. Сохранить серверный organizationId, сразу применить policy-initial.body.json. Organization v1 по умолчанию имеет более широкий scope — нельзя оставлять его для первого сбора. Entra tenant UUID не подставлять вместо organizationId. Demo SQL/ручные inserts не использовать.
6. **Подключить компанию штатным flow.** Start consent с body allowCompanyTenant=true, затем verify. Уже существующие шесть grants сверить без автоматического расширения прав. Owner выполняет интерактивный вход/MFA и, если потребуется, отдельно проверяет окно consent. Нельзя доверять одному browser callback: подтверждение /organization выполняет backend. Точный company tenant должен принадлежать только выбранной организации.
7. **Один ручной запуск.** Проверить, что нет чужих активных организаций, старых pending jobs и других schedulers; выставить manual stage. POST collection-runs с подготовленным idempotencyKey выполняется как штатное действие техника с CSRF. При потере ответа сначала проверить runs, повторить только тот же key; новый key означает новый запуск. Никаких Graph write permissions или изменений tenant policies.
8. **Сверить факты.** Сохранить sanitized run/capabilities/observedAt и агрегаты результатов. Owner/техник сравнивает MFA registration, admin roles/PIM/groups, CA/Security Defaults, legacy policy и app consent с Entra. Отдельно зафиксировать лицензии, report-only/exclusions, неизвестные данные и ложные pass/fail. Не отключать MFA/CA для создания отрицательного случая в рабочем tenant: использовать существующие безопасные примеры либо отдельную согласованную тестовую область.
9. **Решить assessed и расписание.** После принятия фактов — отдельная policy-after-qualification. M365-004 остаётся informational, M365-007 выключена. Scheduled stage — только после реальных alerts/backup/rotation checks и решения владельца. Для обслуживания ролей нужны выбранные существующие Reader/Technician пользователи; не создавать и не назначать их самостоятельно.
10. **Наблюдение и отчёт.** Пример ReportCreate — за последнюю завершённую ISO-неделю, а не доказательство данных за неё. После первого сбора такой отчёт может иметь unknown/no observations. Приёмку недельного отчёта проводить после реально наблюдавшегося периода; понедельники вычислять в Europe/Oslo, включая переход DST. Замерять успешность/длительность сбора, unknown, ложные оценки, время техника, доставку и стоимость. Company-only результаты не закрывают проверку разных лицензий и клиентский G1/G2.

## Что нужно от владельца

| Когда | Доступ или решение | Конкретная граница |
| --- | --- | --- |
| Выполнено | SSH-доступ к test VPS проверен 2026-10-22 | Существующий профиль vardahei-vps работает; дополнительных ключей или действий владельца не требуется |
| До runtime | Согласовать постоянную модель доступа к журналу | Конкретные runtime/recovery permissions, ротация, независимый администратор, место хранения и допустимые расходы. Старые временные роли уже отозваны |
| До runtime | Утвердить offsite backup и password escrow | Размещение реальных данных/ключей, права writer/recovery, retention, независимый restore; Acronis не требуется |
| Перед изменениями | Подтвердить deploy конкретного digest, миграции, DNS и минимальный Caddy diff | Портал sikkerheit.vardahei.tech, согласованный IP, сохранность соседних приложений; agent domain не публиковать |
| Для входа/прав | Локальный вход/MFA в Entra и Portal | Проверка существующих apps/grants, действия в consent/roles, если потребуются. Дополнительные Graph grants в этот пилот не входят |
| Для приёмки | Назначить техника и ответственного за эксплуатацию, alert recipient/канал | Подтвердить nb/nn/en, правила оценки, обработку unknown и критерии наблюдения. Teams setup/отправка — отдельное разрешённое действие |

Общая подготовка и read-only сверка разрешены текущим запросом. Отдельные подтверждения нужны по правилам AGENTS.md для deployment, credentials/расширения доступа и внешних изменений; интерактивный MFA может выполнить только владелец. Уже принятые решения о tenant компании, software keys и отказе от Acronis повторно не запрашиваются.

## Остановка и откат

Остановить сбор при неверном tenant, появлении лишних permissions, неготовом журнале/backup, ошибках TLS/MFA/изоляции или неподтверждённых данных. Вернуть closed stage и остановить только Sikkerheit app при необходимости. Нельзя отключать глобальные защиты Microsoft 365, отзывать общие grants чужих приложений или заменять общий proxy config. Сохранить историю и evidence, не удалять организации для очистки.

При проблеме миграции не делать автоматический down/drop. Использовать ранее проверенный совместимый образ только при подтверждённой совместимости схемы; иначе отдельное восстановление в новый root/БД, обязательный journal replay и owner acceptance до открытия сервиса. Offsite backup/пароль/release artifact должны быть доступны независимо от рабочего VPS.
