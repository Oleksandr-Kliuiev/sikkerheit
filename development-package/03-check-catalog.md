# Каталог проверок и ограничений

Каталог определяет измеряемые факты, условия вывода и границы интерпретации. Пороговые значения ниже — параметры политики v1, которую сервер создаёт вместе с организацией; любое изменение даёт новую неизменяемую ревизию политики и запись в аудите. `checkId` хранится в наблюдении и совпадает с машинным каталогом `specs/check-catalog.json`.

Проверки Microsoft 365 (M365-*) относятся к P1; M365-007 отложена вместе с правом `AuditLog.Read.All`. Базовый сбор охватывает M365-001…006; M365-008…010 включаются отдельно с дополнительными правами. Проверки агентов Windows (WIN-*) и macOS (MAC-*), а также серверные проверки (SYS-*) относятся к P2. Полный перечень и количества задаёт машинный каталог. Для каждой проверки каталог задаёт:

- `defaultAssessmentMode` — `assessed` или `informational`;
- `source` — `graph`, `agent` или `server`;
- `subjectType` — тип объекта.

Колонки «Объект» и «Режим по умолчанию» в таблицах ниже совпадают с этими полями каталога.

## Ядро

Ядро — 18 контролей в четырёх областях. Контроль — один вопрос к клиенту; за ним стоит одна проверка каталога, а для Windows и Mac — по одной на платформу. Ядро задано в `scripts/contract_core.py`; сервер и портал получают его из каталога.

| Область | Контроль | Проверки |
| --- | --- | --- |
| Учётные записи и вход | mfa-required | M365-003 |
| Учётные записи и вход | mfa-users | M365-001 |
| Учётные записи и вход | mfa-admins | M365-002 |
| Учётные записи и вход | legacy-auth | M365-004 |
| Учётные записи и вход | global-admins | M365-005 |
| Учётные записи и вход | app-consent | M365-006 |
| Компьютеры | disk-encryption | WIN-002, MAC-002 |
| Компьютеры | antivirus | WIN-003 |
| Компьютеры | av-updates | WIN-004 |
| Компьютеры | firewall | WIN-005, MAC-003 |
| Компьютеры | os-supported | SYS-002 |
| Компьютеры | os-updates | SYS-003 |
| Компьютеры | local-admins | WIN-008, MAC-007 |
| Компьютеры | exploited-software | WIN-016 |
| Резервные копии | backup | SYS-005 |
| Резервные копии | restore-test | SYS-006 |
| Видимость | agent-coverage | SYS-004 |
| Видимость | fresh-data | SYS-001 |

Новый клиент начинает с ядра. Вместе с ним активны проверки данных, без которых ядро нельзя оценить, и решением техника они не являются: WIN-011 (редакция для WIN-002, сборка для SYS-002 и SYS-003), WIN-015 (программы для WIN-016) и MAC-008 (обязательна при любой активной проверке macOS). Такая же проверка данных LIN-010 активна только вместе с проверкой Linux. Все остальные проверки каталога у нового клиента выключены и включаются у конкретного клиента с причиной (`05`, «Политика клиента»). Сохранённые политики клиентов при этом не меняются; перевод на ядро — встроенный шаблон Kjerne.

## Внешние сервисы TLS, SSH и HTTP

TLS-*, SSH-* и WEB-* — optional P2 server controls с subjectType=service. Subject.key — стабильный UUID внешнего service asset; displayName — canonical service/host/port. Никакой tenant/device identity не создаётся. Defaults informational/freshness72h не добавляют контроль в сохранённые activeCheckIds автоматически. Policy не даёт разрешение на scan: отдельно нужен approved scope/profile. RuleEngine version1.0.6; 1.0.7 — стандартная политика и WIN-010 по подключённому tenant (05 «Стандартная политика»).

| ID | Проверка и данные | Объект | Режим по умолчанию | Условие оценки | Severity при fail | Ограничения |
| --- | --- | --- | --- | --- | --- | --- |
| TLS-001 | Certificate chain trusted | service | informational | trusted=true в квалифицированной trust store | warning | Не доказывает доверие каждого клиентского устройства |
| TLS-002 | Certificate hostname matches | service | informational | matches=true для утверждённого hostname/SNI | warning | Другая virtual host identity не подменяет service asset |
| TLS-003 | Certificate notAfter | service | informational | До expiry больше minimumValidityDays, default14 | warning | Null/неизмеренный expiry не даёт pass; точные секунды сохраняются |
| TLS-004 | TLS1.0/1.1/1.2/1.3 handshakes | service | informational | TLS1.0/1.1=false и TLS1.2 либо1.3=true | warning | Null обязательного legacy flag не даёт pass; не client simulation |
| TLS-005 | Weak ciphers in qualified tested set | service | informational | weakCipherCount=0 в квалифицированном наборе | warning | GOST unsupported и отсутствие client simulation явно видны; это не полный аудит всех cipher capabilities |
| SSH-001 | Offered weak algorithms | service | informational | weakAlgorithmCount=0 | warning | Неизвестная классификация даёт unknown; hostKeyMinimumBits только factual, без эквивалентности RSA/Ed25519 |
| WEB-001 | Directory index at root | service | informational | matched=true/content либо protocol подтверждает экспозицию и даёт fail; managed ответ сервера без признака (matched=false/response) даёт pass | warning | Нет crawl; без ответа сервера, null или version-only — unknown |
| WEB-002 | Exposed symbolic Git HEAD | service | informational | matched=true/content либо protocol подтверждает экспозицию и даёт fail; managed ответ сервера без признака (matched=false/response) даёт pass | warning | Один GET /.git/HEAD; credentials/repository не скачиваются; любой ответ без признака, включая 404/503, означает «не открыто в момент проверки» |
| WEB-003 | Public registry catalog response | service | informational | matched=true/content либо protocol подтверждает экспозицию и даёт fail; managed ответ сервера без признака (matched=false/response) даёт pass | warning | Имена repositories отбрасываются; назначение публичного registry оценивается отдельно |

Оценка использует только свежий managed_runner конкретного контроля. Operator-provided, stale/future/missing, unavailable/failed/cancelled и partial facts дают unknown, а не чистый результат. Положительный частичный факт может подтвердить конкретный fail; для WEB negative evidence — только managed-результат matched=false/evidenceKind=response: адаптер получил ответ сервера на единственный запрос шаблона, и matchers не совпали. Ошибка соединения, TLS или таймаут не дают такого результата и остаются unknown; operator-provided matched=false тоже unknown. Pass того же sourceBinding закрывает открытое WEB-отклонение обычным путём; если экспозиция вернётся, следующая проверка откроет его снова. Version-only finding не подтверждает экспозицию. Неизмеренный GOST не запрещает использование остальных независимо измеренных TLS-фактов и не превращается в утверждение о полном TLS coverage.

HTTPS asset применим к TLS и WEB, HTTP — только WEB, SSH — только SSH, TLS/SMTP STARTTLS/IMAP STARTTLS — к TLS. Остальные пары не добавляются в denominator. Сервис определяется server asset, не scanner input. Последний terminal attempt выбирается отдельно по adapter/check по server createdAt/runUUID. Pending и старый поздний receipt не подменяют новую проекцию; новый failed/cancelled не восстанавливает старый pass. Последний подтверждённый fail сохраняет sourceBinding через unknown; pass другого scope/profile не закрывает finding. Retired asset и отключённая policy закрывают соответственно как subject_retired/policy_changed, не как подтверждённое исправление.

## Независимые проверки доменов

DNS-* относятся к P2, source=server, subjectType=domain. Subject.key — UUID внешнего domain asset; canonical hostname — displayName. M365 connection и агент не нужны. Настройки optional для прежних policy, informational по умолчанию; каждый DNS control явно включается в activeCheckIds. Изменение RuleEngine для этих проверок — 1.0.5; SYS-009 сохраняет прежнюю отдельную семантику.

| ID | Проверка и данные | Объект | Режим по умолчанию | Условие оценки | Severity при fail | Ограничения |
| --- | --- | --- | --- | --- | --- | --- |
| DNS-001 | SPF presence/validity, lookupCount, allAction и authorization | domain | informational | Валидная policy до 10 DNS terms, допустимое завершение, полный pass-set analysis и отсутствие чрезмерно широких разрешённых сетей | warning | requireHardFail=true; минимальный IPv4 prefix 8, IPv6 32; macros/ptr/limit могут дать unknown; confirmed broad range даёт fail и при неполном анализе |
| DNS-002 | DMARC requested policy и legacyPercentage | domain | informational | Валидная quarantine/reject policy и допустимый legacy pct | warning | requireReject=false, minimumLegacyPercentage=100; наследование sp/np и t учитываются parser; поведение получателей не проверяется |
| DNS-003 | MTA-STS TXT/HTTPS policy и MX coverage | domain | informational | policyPresent=true, valid=true и mode=enforce | warning | Не выполняет SMTP connection или delivery test; отсутствие MX не подменяет unknown на pass |
| DNS-004 | TLS-RPT TXT | domain | informational | Единственная валидная опубликованная policy | warning | Не подтверждает фактическую доставку отчётов |
| DNS-005 | DNSSEC trust chain | domain | informational | validated=true от квалифицированного adapter | warning | Текущий checkdmarc worker возвращает unsupported; AD flag не становится доказательством цепочки |

Оценка использует свежий managed_runner result соответствующего контроля. Manual operator_provided, failed/cancelled/error/skipped/unsupported, missing/future/stale observations дают unknown; старые отчёты без новых необходимых SPF/DMARC facts не дают pass. Окно freshness по умолчанию 72 часа, граница включительна. Частичный run может подтвердить конкретный fail либо свежий полный результат выполненного контроля, но не закрывает невыполненные controls. DKIM явно not_checked; DNS-* не являются полным mail protection или тестовым проникновением.

Current projection выбирает terminal attempt каждого check по server createdAt, затем run UUID; pending не вытесняет свежий terminal result, поздний старый импорт не заменяет более новый attempt, а новая неудача не воскрешает прежний pass. Scope/profile/asset revision связываются серверным sourceBinding. Finding хранит binding последнего подтверждённого fail через последующие unknown. Pass другого binding остаётся unknown и при повторении; исправление требует свежего полного контроля в том же scope/profile. Retired domain закрывает открытый finding как subject_retired, а отключение control — policy_changed, не как исправление. Rule/policy recalculation и freshness sweep используют этот же read model; immutable reports сохраняют полученные оценки.

## Охват, резервные копии, приложения и почта

Организационные SYS-004…009 относятся к серверной части P1 и имеют subjectType=organization: они не требуют регистрации каждого ПК или агента Windows. Объект организации отделён от tenant, поэтому отсутствие регистрации устройства или подключения M365 не скрывает проблему охвата. Новые настройки optional для старых политик и informational по умолчанию. SYS-* вычисляются сервером, без activeCheckIds; M365-011/012 включаются отдельно.

| ID | Проверка и данные | Объект | Режим по умолчанию | Условие оценки | Severity при fail | Ограничения |
| --- | --- | --- | --- | --- | --- | --- |
| SYS-004 | Полнота охвата Atera → Sikkerheit/Intune/Defender | organization | informational | Полные свежие источники, все ожидаемые привязки присутствуют и актуальны | warning | Только явные CustomerID/AgentID/deviceId/Entra ID; неоднозначность — unknown |
| SYS-005 | SLA резервных копий, retention и immutability | organization | informational | Заданные workload IDs, свежий успешный backup, нет последующего failed attempt, retention и обязательная immutable policy подтверждены | warning | Не доказывает восстановление; без provider data/ожидаемого списка — unknown |
| SYS-006 | Проверка восстановления | organization | informational | У ожидаемых workloads документирован успешный restore test не старше maxRestoreTestAgeDays | warning | Успешный backup без restore record не даёт pass |
| SYS-007 | Внешняя переадресация и inbox rules | organization | informational | Нет неразрешённого внешнего forwarding/redirect; нет эвристики delete+markAsRead | warning | Только метаданные; эвристика требует проверки человеком и не доказывает компрометацию |
| SYS-008 | SMTP AUTH | organization | informational | Организационная SMTP AUTH отключена, нет неподтверждённых mailbox overrides вне исключений | warning | null mailbox наследует известный tenant setting; неизвестный tenant — unknown |
| SYS-009 | SPF/DKIM/DMARC ожидаемых доменов | organization | informational | Явные DNS records соответствуют поддерживаемой строгой политике | warning | Это проверка конфигурации, не delivery simulation или полный RFC validator |
| M365-011 | Фактически выданные application/delegated grants | tenant | informational | Нет riskyPermissions у приложений вне approved application IDs | warning | Permission квалифицирован resource appId:value; unknown mapping/неполнота не дают pass |
| M365-012 | Владельцы и сроки credentials локальных приложений | tenant | informational | Есть ответственный owner и нет истёкших/скоро истекающих credentials | warning | Только metadata; внешние приложения не оцениваются по чужим credentials |

SYS-004: Atera — ожидаемый парк, с дополнительной проверкой зарегистрированных Sikkerheit устройств без привязки Atera. Полный scoped inventory сопоставляется по явным bindings; hostname/UPN/serial не используются. Непривязанный Atera AgentID — известный пробел охвата, а не доказательство отсутствия установленной программы; stale agent/cloud heartbeat — пробел актуальности. Неоднозначный binding, неполная пагинация, будущий/stale snapshot дают unknown. Пустой парк (решение владельца 2026-12-01): полный свежий список Atera без рабочих станций и ни одного ПК с агентом даёт not_applicable («Gjelder ikke»); ПК с агентом при пустом списке Atera — unknown. Intune/MDE нужны только при requireIntune/requireDefender; облачные наблюдения должны принадлежать текущему подключённому tenant организации. maxSnapshotAgeHours default 24, agent/cloud heartbeat — серверная настройка 72 часа.
SYS-004 из Atera API (решение владельца 2026-12-01): если в политике указан `ateraCustomerId`, задание `atera_coverage` раз в час читает агентов этого клиента Atera (`/api/v3/agents/customer/{id}`, страницами по 50, каждая строка должна принадлежать этому клиенту) и привязывает агента к активному ПК с тем же именем компьютера без учёта регистра. Имя, которое носят два ПК или два агента Atera, не привязывается и остаётся пробелом, а не догадкой. В расчёт не входят серверы (ОС Atera содержит «Server») и агенты Atera, не выходившие на связь больше 30 дней; имя сравнивается без DNS-домена (решения владельца 2026-12-01). Имя компьютера из Atera записывается в evidence строки устройства (`devices[].name`, необязательное поле), чтобы пробел охвата можно было найти по имени ПК; в файле инвентаря имени нет, и поле отсутствует. Явные bindings и файл инвентаря в Assurance остаются для клиентов, у которых они настроены; у них SYS-004 по-прежнему берётся из файла.

SYS-005/006: expectedWorkloadIds обязательны для pass. Отсутствующий ожидаемый workload в полном свежем источнике — fail; отсутствующие времена/retention/обязательная immutability — unknown. Default backup age 48 часов, retention 30 дней, restore test 90 дней; requireImmutable=false. Последующий failed backup attempt даёт fail даже при недавнем успешном копировании. Нет выдуманного подтверждения restore из backup success. Источник backup — отдельный provider-adapter export, поставщик согласуется отдельно.

SYS-007/008: expectedMailboxIds задаются Admin; отсутствие строки/неизвестные поля не равны безопасной настройке. allowedForwardingMailboxIds снимает только требование отсутствия forwarding, не эвристику скрытия. allowedSmtpMailboxIds разрешает override только конкретного mailbox, не включает SMTP AUTH всему tenant. Exchange metadata собирается отдельным read-only инструментом при единственном подключении к ожидаемому tenant; новый Graph reader consent не даёт автоматически прав Exchange.

SYS-009 (решение владельца 2026-12-01): источник — сам сервис. Для организации с активным подключением Microsoft 365 задание `mail_domain_check` раз в сутки берёт подтверждённые домены tenant из Graph (`organization.verifiedDomains`, кроме `*.onmicrosoft.com`, не больше 50) и читает их публичные записи DNS через DNS-over-HTTPS (`cloudflare-dns.com`, только TXT, CNAME и MX, не больше 300 запросов). Список `expectedDomains` в политике необязателен: пустой — ожидаются все подтверждённые домены. SPF: одна запись, на самом домене оканчивается `-all` или `~all`; `+all`, `all`, `?all`, больше 10 include/redirect или петля — fail; ptr и макросы — unknown. DMARC: одна запись `p=quarantine`/`reject` с `pct=100`, иначе fail; организационное наследование не выводится. DKIM: домен без MX в почте не участвует и DKIM не требует; иначе selector1/selector2 (CNAME Microsoft 365 или TXT) должны публиковать ключ, пустой `p=` — fail. Подписывает ли Exchange этим ключом, DNS не показывает. Ошибка DNS — unknown. MTA-STS и TLS-RPT (решение владельца 2026-12-09) — только факты в evidence, на результат SYS-009 не влияют; у домена без MX — null. `mtaSts`: нет TXT `_mta-sts` с `v=STSv1` — missing; запись есть, но политика `https://mta-sts.<домен>/.well-known/mta-sts.txt` (публичный адрес, проверенный сертификат, без redirect) не читается как `version: STSv1` с одним `mode` — invalid; иначе mode — enforce, testing или none. `tlsRpt`: TXT `_smtp._tls` с `v=TLSRPTv1` и `rua=` — present, иначе missing. Внешний DNS-сканер DNS-* для этого не нужен. Файлы почты SYS-007/008 в Assurance остаются, SYS-009 из них больше не берётся.

M365-011/012: отдельный ApplicationGovernanceEnabled flag и activeCheckIds. Module application_governance читает /servicePrincipals, /applications, /oauth2PermissionGrants, appRoleAssignments и owners. Нужны отдельно Application.Read.All и DelegatedPermissionGrant.Read.All. Scope permission — resource application UUID плюс имя права; без fuzzy matching. Неизвестный grant/credential expiry, неполные owners/pages не превращаются в pass. Проверяются metadata keyId/kind/endDateTime, не secretText/hint/сертификаты/owner names. Disabled app всё ещё может иметь опасные grants. Для M365-012 при полном отсутствии locally managed apps — not_applicable; default owner обязателен, предупреждение за 30 дней до expiry.

Согласованные исключения охвата задаются отдельно для Atera AgentID и Sikkerheit DeviceID, с обязательной причиной и expiresAt не более года вперёд. Применённые исключения сохраняются в evidence. После срока worker возвращает устройство в ожидаемый парк, а старый cached snapshot с истёкшим исключением даёт unknown. Пустой парк после исключений не даёт pass.

## Семантика результата

Сборщик возвращает для каждого наблюдения `collectionStatus` — `collected` либо `unavailable`. Evidence передаётся только при `collected` и только по закрытой схеме проверки:

- агента — `specs/observation.schema.json`;
- M365 — `specs/graph-observation.schema.json`;
- серверных проверок SYS-* — `evidenceSchema` в `specs/check-catalog.json`.

Причины недоступности описывают только сбор. Агент передаёт `permission_denied`, `unsupported`, `collector_timeout` или `temporary_error`. Сборщик M365 выставляет только четыре причины (`GRAPH_COLLECTOR_REASONS` каталога, перечисление `reasonCode` схемы `specs/graph-observation.schema.json`):

- `permission_denied` — 403 на запрос;
- `temporary_error` — сбой или исчерпаны повторы;
- `license_missing` — модулю нужна лицензия, которой нет по `subscribedSkus`;
- `partial_data` — неполные страницы, нет обязательного свойства или наблюдение не прошло схему.

`unsupported` и `collector_timeout` сборщик M365 не выставляет: функция, которой нет в tenant, проявляется как `license_missing` или 403, а таймаут запуска — как `temporary_error`.

Сборщик не решает, применима ли проверка: это делает сервер по действующей ревизии политики и фактам того же источника.

Сервер оценивает наблюдение как `pass`, `fail`, `unknown` либо `not_applicable`; успешное получение факта не означает pass. Причины unknown и not_applicable, которые выставляет только сервер:

- `missing_observation`, `clock_inconsistent`, `unmapped_state`;
- `applicability_input_missing`, `policy_not_applicable`, `evidence_time_invalid`;
- `os_version_unknown`, `os_inventory_missing`;
- `release_catalog_stale`, `build_not_in_catalog`;
- `enforcement_unconfirmed`.

Вместе с шестью причинами сбора они образуют закрытый перечень `Assessment.reasonCode` из 17 значений.

Оценка определяется по порядку, действует первое совпадение:

1. Признак часов пакета агента — unknown/`clock_inconsistent` (`05`, «Время и часы устройства»).
2. Применимость, если она зависит от другого наблюдения того же пакета или от атрибутов субъекта. Вход отсутствует или `unavailable` — unknown/`applicability_input_missing`; применимость известна и проверка не применима — not_applicable/`policy_not_applicable`.
3. Собственное наблюдение: отсутствует — unknown/`missing_observation`; `unavailable` — unknown с причиной наблюдения.
4. Правило проверки.

`assessmentMode` хранится в ревизии политики явно для каждой проверки; наличие входных настроек — необходимое, но не достаточное условие режима `assessed`.

Informational-оценка всегда имеет `result=null`, `severity=null`, не создаёт finding и не участвует в compliance. В неё переносятся только причины отсутствия данных — шесть причин сбора, `missing_observation`, `clock_inconsistent` и `applicability_input_missing`. Остальные причины правил informational-оценке не присваиваются: `result=null`, `reasonCode=null`.

`Finding.severity` — `critical` или `warning` по колонке «Severity при fail».

Отдельно хранится `freshness=fresh|stale`. Окно свежести `freshnessWindowHours` задаётся в политике для каждой проверки: 48 часов для M365 (сбор раз в сутки), 72 часа для Windows. Свежесть вычисляется при чтении на текущий момент и при формировании отчёта на `periodEnd`. Устаревший pass показывается как прошлый результат с датой. Метрики покрытия и пример — `05`, раздел «Отчёт и покрытие».

## Проверки Microsoft 365

| ID | Проверка и данные | Объект | Режим по умолчанию | Условие оценки | Severity при fail | Права и ограничения |
| --- | --- | --- | --- | --- | --- | --- |
| M365-001 | Регистрация MFA пользователя: `accountEnabled`, `userType`, признак учётной записи синхронизации, `methodKinds` | user | assessed | По правилу M365-001 ниже; входные настройки не нужны | warning | `User.Read.All`, `UserAuthenticationMethod.Read.All`; без лицензии P1. Регистрация метода не доказывает обязательность MFA |
| M365-002 | Регистрация MFA администратора: роли, способ назначения, временные активации PIM, `methodKinds` | user | assessed | По правилу M365-002 ниже; список ролей не пуст по схеме | critical; гость с ролью — warning | `RoleManagement.Read.Directory`, `GroupMember.Read.All`; активные назначения, включая временные активации PIM |
| M365-003 | Принуждение к MFA: Security Defaults, политики CA с MFA, per-user MFA | tenant | assessed | По правилу M365-003 ниже | critical | `Policy.Read.All`; Conditional Access требует Entra ID P1; per-user MFA — только Graph beta |
| M365-004 | Блокировка устаревшей аутентификации: Security Defaults и политики CA | tenant | assessed | Правило M365-004 ниже | warning | `Policy.Read.All` |
| M365-005 | Число включённых глобальных администраторов | tenant | assessed | fail вне [`minGlobalAdmins`, `maxGlobalAdmins`] (2…4) | warning | Активные назначения, прямые или через группу; отключённые учётные записи не считаются |
| M365-006 | Согласие пользователей на приложения: `permissionGrantPolicies` | tenant | assessed | По правилу M365-006 ниже | warning | `Policy.Read.All` |
| M365-007 | Неактивные учётные записи: последний успешный вход | user | informational | Инвентаризация; для assessed — `inactiveDays` (90) | warning | Отложена: `AuditLog.Read.All` не входит в первый consent. Требует Entra ID P1; лимит `signInActivity` — 10 запросов в минуту |
| M365-008 | Соответствие и шифрование Intune | tenant | informational | В assessed: актуальный полный непустой парк без несоответствий | warning | Отдельный Intune consent и действующая лицензия; только устройства, видимые Intune |
| M365-009 | Состояние и риск Defender for Endpoint | tenant | informational | В assessed: актуальные здоровые устройства, охвачены все ожидаемые Entra ID | critical | Отдельный API MDE и `Machine.Read.All`; без списка ожидаемых устройств — unknown |
| M365-010 | Microsoft Secure Score | tenant | informational | В assessed: актуальный процент не ниже `minimumPercent` | warning | `SecurityEvents.Read.All`; индикатор внедрения контролей, не вероятность взлома |

Все запросы — Graph v1.0, кроме модуля `per_user_mfa` (раздел «Возможности подключения»). Приложение имеет только права чтения и ничего не меняет в tenant. Объём сохраняемых данных ограничен allowlist-схемой: номера телефонов, адреса и названия методов не сохраняются. Наблюдение, не прошедшее схему, сохраняется как unavailable/`partial_data`, а его модуль получает `partial`. Строки из Graph с недопустимыми символами (управляющие, `<`, `>`) нормализуются заменой символа на U+FFFD, а не отклоняются.

Причина `partial_data` возникает тремя путями: модуль получил неполные данные, ответ неизвестной формы (правило M365-003 ниже), или правило M365-005 не смогло прочитать членов группы с ролью. Причины `permission_denied`, `temporary_error`, `license_missing` и `partial_data` переносятся в наблюдения из статусов модулей по таблице «Проверка → модули» ниже.

Чего проверки не видят:

- доступ сотрудников компании в tenant клиента через GDAP: он не отражается в назначениях ролей клиента (проверяет SP-01);
- назначения eligible в PIM до активации;
- регистрацию методов гостя в его домашнем tenant;
- администраторов ролей вне `privilegedRoleTemplateIds`: M365-002 их не оценивает, но шаблоны таких ролей перечисляет M365-005 (`uncoveredRoleTemplateIds`), чтобы Admin решил, добавить ли роль в политику.

Explanation называет эти ограничения там, где они влияют на вывод.

### Правило M365-001 и M365-002

Сборщик нормализует `@odata.type` методов аутентификации в `methodKinds`:

- `microsoftAuthenticatorAuthenticationMethod` → `microsoft_authenticator`;
- `fido2AuthenticationMethod` → `fido2`;
- `windowsHelloForBusinessAuthenticationMethod` → `windows_hello_for_business`;
- `platformCredentialAuthenticationMethod` → `platform_credential`;
- `softwareOathAuthenticationMethod` → `software_oath`;
- `phoneAuthenticationMethod` → `phone`;
- `externalAuthenticationMethod` → `external`;
- `emailAuthenticationMethod` → `email`;
- `temporaryAccessPassAuthenticationMethod` → `temporary_access_pass`;
- `passwordAuthenticationMethod` → `password`;
- `qrCodePinAuthenticationMethod` → `qr_code_pin`;
- остальные типы → `other`.

`methodKinds` равен null, если методы пользователя не запрашивались.

Метод MFA — `microsoft_authenticator`, `fido2`, `windows_hello_for_business`, `platform_credential`, `software_oath`, `hardware_oath`, `external`, а при `phoneMethodsAccepted=true` — также `phone`. Не считаются: `password`, `email` (используется только для сброса пароля), `temporary_access_pass` (временный), `qr_code_pin` (вход сотрудников с общими устройствами) и `other`. Аппаратные токены OATH Graph показывает только в beta. В P1 они не читаются: пользователь только с аппаратным токеном получит fail, а explanation назовёт эту причину. Гипотеза H-MFA2 в SP-01 решает, читать ли их в новой `ruleVersion`; до этого такой fail оформляется решением `suppressed`.

M365-001 — объект: каждый пользователь tenant.

- **Применимость.** Проверка применима к пользователю с `accountEnabled=true`, `userType=Member` (null считается Member), id вне `excludedUserIds` и без роли Directory Synchronization Accounts (`d29b2b05-8046-44ba-8758-1e26182fcf32`). Учётная запись синхронизации Entra Connect не может иметь MFA, и Security Defaults её тоже исключают. Остальные пользователи — not_applicable/`policy_not_applicable`; методы для них не запрашиваются.
- **Результат.** Pass — есть хотя бы один метод MFA. Fail warning — метода MFA нет. Отказ 403 на методы пользователя — unknown/`permission_denied`, сбой — unknown/`temporary_error`.
- **Границы вывода.** Explanation называет зарегистрированные виды методов и не утверждает, что MFA обязательна при входе: это оценивает M365-003.

M365-002 — объект: пользователь, у которого есть или была в предыдущем полном сборе активная роль из `privilegedRoleTemplateIds`.

- **Источник ролей.** Назначение прямое или через группу с назначаемыми ролями. Состав каждой группы читается через `transitiveMembers` один раз за сбор, включая все страницы. Если Graph вернул 404 с кодом `Request_ResourceNotFound`, сборщик сверяет группу с полным перечнем групп клиента. Для групп вне перечня он проверяет членство со стороны всех пользователей через `transitiveMemberOf`, включая гостей и отключённые учётные записи. Нужны полный непустой перечень пользователей и полные ответы по каждому из них. Сам по себе ответ 404 не подтверждает отсутствие членов. Если состав не удалось проверить, в том числе при отказе в доступе, модуль `roles` получает `partial`. Прямые назначения по-прежнему учитываются. Непрочитанная группа глобальных администраторов означает unknown/`partial_data` для M365-005.
- **Что учитывается.** Назначения с областью административной единицы считаются: MFA нужна и ограниченному администратору. Активные временные назначения PIM учитываются отдельным видом назначения: при Entra ID P2 сборщик сверяет назначения с `roleAssignmentScheduleInstances`, и роли, которые у пользователя действуют только как активация (`assignmentType=Activated`), перечисляются в `temporaryRoleTemplateIds`, а explanation называет активацию. Администратор, активировавший роль без метода MFA, получает fail, как и постоянный: именно в это время у него есть привилегии. Когда активация заканчивается, пара получает not_applicable и в отчёте попадает в «стали неприменимыми», а не в «исправлено». Назначения eligible до активации не видны.
- **Сбор методов.** Методы администраторов читаются всегда, даже если они в `excludedUserIds`: учётные записи аварийного доступа тоже должны иметь метод MFA, лучше FIDO2.
- **Результат** по порядку:
  1. Ролей больше нет (`roleTemplateIds` пуст) — not_applicable/`policy_not_applicable`; finding закрывается событием `resolved`/`applicability_change` и в отчёте попадает в «стали неприменимыми», а не в «исправлено».
  2. `accountEnabled=false` — not_applicable/`policy_not_applicable`.
  3. Гость (`userType=Guest`) — fail warning: методы гостя хранятся в его домашнем tenant и здесь не подтверждаются, а гость в привилегированной роли — отдельный риск. Explanation рекомендует выдавать такой доступ через GDAP или учётную запись в tenant.
  4. Есть метод MFA — pass.
  5. Иначе — fail critical.

Обязательная MFA Microsoft для порталов администрирования, введённая в 2024–2025 годах, не делает регистрацию лишней: без метода MFA администратор остаётся уязвим в остальных сценариях входа.

Роли политики v1 (`privilegedRoleTemplateIds`), идентификаторы шаблонов сверены со справочником встроенных ролей Microsoft Entra:

| Роль | Template ID |
| --- | --- |
| Global Administrator | 62e90394-69f5-4237-9190-012177145e10 |
| Privileged Role Administrator | e8611ab8-c189-46e8-94e1-60213ab1f814 |
| Privileged Authentication Administrator | 7be44c8a-adaf-4e2a-84d6-ab2649e08a13 |
| Security Administrator | 194ae4cb-b126-40b2-bd5b-6091b380977d |
| Conditional Access Administrator | b1be1c3e-b65d-4f19-8427-f6fa0d97feb9 |
| Exchange Administrator | 29232cdf-9323-42fd-ade2-1d097af3e4de |
| SharePoint Administrator | f28a1f50-f6e7-4571-818b-6a12f2af6b6c |
| User Administrator | fe930be7-5e62-47db-91af-98c3a49a38b1 |
| Authentication Administrator | c4e39bd9-1100-46d3-8c65-fb160da0071f |
| Authentication Policy Administrator | 0526716b-113d-4c15-b2c8-68e3c22b9f80 |
| Password Administrator | 966707d0-3269-4727-9be2-8c3a10f19b9d |
| Application Administrator | 9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3 |
| Cloud Application Administrator | 158c047a-c907-4556-b7ef-446551a6b5f7 |
| Intune Administrator | 3a2c62db-5318-420d-8d74-23affee5d9d5 |
| Helpdesk Administrator | 729827e3-9c14-49f7-bb1b-9608f156bbb8 |
| Billing Administrator | b0f54661-2d74-4c50-afa3-1ec803f12efe |
| Directory Writers | 9360feb5-f418-4baa-8175-e2a00bac4301 |
| Partner Tier2 Support | e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8 |

Microsoft помечает привилегированными и другие роли, например Hybrid Identity Administrator и Domain Name Administrator. Гипотеза H-ROLES в SP-01: доступен ли признак `isPrivileged` определений ролей в Graph v1.0. Если доступен, следующая версия правила дополняет список ролями с этим признаком; до этого Admin может добавить их в политику.

### Правило M365-003

Evidence:

- `securityDefaults` — `enabled` или `disabled`;
- `conditionalAccess` — `available` или `license_missing` (нет Entra ID P1 или P2 по `subscribedSkus`);
- `mfaPolicies` — сводка политик CA с grant control `mfa` или authentication strength в любом state. По каждой политике хранятся:
  - охват: все пользователи, все приложения и число исключённых приложений, все типы клиентов;
  - заданные условия: риск пользователя и входа, внутренний риск, расположения с отдельным признаком «исключены только доверенные», платформы, фильтр устройств, потоки аутентификации, клиентские приложения;
  - оператор grant (`AND` или `OR`) и набор grant controls;
  - даёт ли authentication strength требование MFA (`requirementsSatisfied = mfa`);
  - число исключённых пользователей вне `excludedUserIds` (прямо, через группы и роли) и число исключений, членов которых прочитать не удалось;
- `perUserMfa` — счётчики состояния per-user MFA включённых member-пользователей вне `excludedUserIds` и без роли синхронизации: `required` — enforced, `notRequired` — disabled, `enabled` — enabled, `unknown` — отсутствующее или нераспознанное состояние. Счётчик `enabled` необязателен: если его нет, состояние enabled учтено в `unknown`. null — модуль `per_user_mfa` не выполнялся.

**Безусловная политика** — политика, у которой выполнено всё перечисленное:

- state `enabled`;
- все пользователи, все приложения без исключённых приложений, все типы клиентов;
- нет условий. Исключение только доверенных расположений допускается, если `trustedLocationsExclusionAccepted=true`;
- MFA требуется всегда: grant содержит `mfa` или authentication strength с `requirementsSatisfied = mfa`, и при операторе `OR` других grant controls нет. Grant «MFA или соответствующее либо гибридное устройство» допускается, если `deviceAlternativeAccepted=true`;
- `excludedUsersOutsidePolicy` = 0 и `unresolvedExclusions` = 0. Исключения учётных записей аварийного доступа допустимы, если они внесены в `excludedUserIds`.

Исключение гостей и внешних пользователей не мешает: M365-001 их не оценивает.

Правило применяется по порядку, действует первое совпадение:

| № | Условие | Результат |
| --- | --- | --- |
| 1 | `securityDefaults=enabled` | pass; explanation: Security Defaults требуют MFA «при необходимости», а не при каждом входе |
| 2 | `conditionalAccess=available` и есть безусловная политика | pass; explanation называет политику и исключения |
| 3 | `perUserMfa` не null, у всех пользователей per-user MFA в состоянии enforced (`notRequired` = 0, `unknown` = 0, `enabled` = 0 или нет) | pass |
| 4 | `perUserMfa` не null, `notRequired` = 0, `enabled` + `unknown` > 0: у части пользователей состояние enabled или не распознано | unknown/`enforcement_unconfirmed`: enabled до подтверждения в SP-01 принуждением не считается |
| 5 | `conditionalAccess=available` и есть политики в state `enabled`, требующие MFA, но ни одна не безусловна | unknown/`enforcement_unconfirmed`: охват объединением или условиями политик не доказывается |
| 6 | `perUserMfa` null — модуль `per_user_mfa` выключен по итогам H-MFA1 | unknown/`enforcement_unconfirmed`; рекомендация — включить Security Defaults или политику CA |
| 7 | Иначе: Security Defaults выключены, безусловной политики нет, а per-user MFA у части пользователей disabled | fail critical |

Политики в состоянии report-only (`enabledForReportingButNotEnforced`) и disabled MFA не требуют. Поэтому единственная report-only политика при выключенных Security Defaults и per-user MFA даёт fail, а не pass — это эталонный отрицательный случай (пример `examples/m365-collection.json`, AT-05).

Модули `security_defaults` и, при Entra ID P1, `conditional_access` обязательны: их сбой (`temporary_error`, `permission_missing`) делает наблюдение M365-003 unavailable с той же причиной. Сбой не превращается в `disabled` и не даёт ложный fail.

Неизвестная форма ответа даёт unknown, а не pass. Неизвестной формой считаются:

- ответ Security Defaults без логического свойства `isEnabled`;
- политика CA с grant control `mfa`, authentication strength или block, у которой state не `enabled`, `enabledForReportingButNotEnforced` или `disabled`;
- такая же политика с заданным условием вне перечня `CA_CONDITIONS`, в том числе `servicePrincipalRiskLevels`, `times` и `deviceStates`.

Такой ответ не нормализуется с потерей смысла: модуль получает `partial`, наблюдения M365-003 и M365-004 — unavailable/`partial_data`, и M365-003 даёт unknown/`partial_data`. Положительная ветвь правила включается только для проверенной формы ответа; новое условие или новая защита попадают в перечень новой версией правила.

Per-user MFA читается только в Graph beta (`/beta/users/{id}/authentication/requirements`, право `Policy.Read.All`) и только когда шаги 1–2 не дают pass. Состояния `enabled` и `enforced` хранятся раздельно: pass даёт только enforced. В состоянии enabled MFA требуется лишь после регистрации метода, и обход в отдельных сценариях не исключён, поэтому до проверки в SP-01 оно даёт unknown/`enforcement_unconfirmed` (шаг 4). Гипотеза H-MFA1 в SP-01: endpoint работает стабильно на трёх tenant, а ответ различает disabled, enabled до регистрации метода и enforced при контролируемых входах. Если SP-01 подтвердит, что enabled означает принуждение, новая версия правила засчитывает его; если endpoint нестабилен, модуль `per_user_mfa` выключается (статус `skipped`), и шаг 6 даёт unknown.

Гипотеза H-SD1 в SP-01: Microsoft вводит отдельное включение защит Security Defaults (preview). Нужно выяснить, как Graph это показывает. Пока форма ответа не проверена, ответ с отдельными защитами вместо логического `isEnabled` даёт unknown/`partial_data`; если `isEnabled=true` перестанет означать включённую MFA для всех, шаг 1 в новой версии правила проверяет конкретную защиту.

### Правило M365-004

Assessed по умолчанию (входит в ядро и может открыть проблему у нового клиента): показывает, блокирует ли tenant устаревшую аутентификацию. Блокировку дают включённые Security Defaults либо политика CA с grant control block, которая отвечает всем условиям:

- state `enabled`;
- все пользователи и все приложения без исключённых приложений;
- без условий;
- типы клиентов Exchange ActiveSync и «другие клиенты»;
- без исключений вне `excludedUserIds`.

В режиме `assessed`:

- блокировка есть — pass;
- Conditional Access доступен, Security Defaults выключены, такой политики нет — fail warning;
- Conditional Access недоступен и Security Defaults выключены — unknown/`enforcement_unconfirmed`.

Exchange Online выключает Basic-аутентификацию SMTP AUTH по умолчанию в конце декабря 2026 года, но администратор может включить её обратно, а окончательная дата отключения ещё не объявлена; поэтому инвентаризация остаётся полезной.

### Правило M365-005

Evidence:

- `globalAdminUserIds` — включённые пользователи с активным назначением Global Administrator, прямым или через группу, без временных активаций PIM;
- `disabledGlobalAdminUserIds` — отключённые учётные записи с этой ролью;
- `unresolvedGroupAssignments` — группы с ролью, членов которых прочитать не удалось;
- `uncoveredRoleTemplateIds` — необязательное поле: шаблоны ролей каталога вне `privilegedRoleTemplateIds` политики, назначенные включённым пользователям. На результат оно не влияет, explanation перечисляет такие роли и предлагает Admin проверить, не добавить ли их в политику M365-002.

Сервисные principal в число не входят.

- `unresolvedGroupAssignments` > 0 — unknown/`partial_data`.
- Число включённых администраторов вне [`minGlobalAdmins`, `maxGlobalAdmins`] — fail warning.
- Иначе — pass.

Explanation называет число и UPN администраторов и отдельно — отключённые учётные записи с ролью, у которых роль лучше снять. Рекомендация: два–четыре включённых глобальных администратора, включая учётную запись аварийного доступа. Один администратор — единая точка отказа, больше четырёх — лишняя поверхность атаки.

### Правило M365-006

Evidence — записи `ManagePermissionGrantsForSelf.*` из `defaultUserRolePermissions.permissionGrantPoliciesAssigned`. Префикс сравнивается без учёта регистра и сохраняется в каноническом написании; записи `ManagePermissionGrantsForOwnedResource.*` к согласию пользователей не относятся и не сохраняются.

Известные политики Microsoft — данные правила:

| Политика | Смысл | По умолчанию |
| --- | --- | --- |
| `…microsoft-user-default-legacy` | Пользователи согласуют любые приложения | fail |
| `…microsoft-user-default-recommended` | Управляемая Microsoft политика, по умолчанию для новых tenant; допускает приложения непроверенных издателей для многих разрешений | fail, пока не разрешена политикой клиента |
| `…microsoft-user-default-low` | Только проверенные издатели и разрешения низкого влияния | Разрешена (`allowedPermissionGrantPolicies` v1) |
| Политика почтовых клиентов Microsoft (`…microsoft-user-default-allow-consent-apps`, в документации встречается и другое написание) | Согласие только для одобренных Microsoft почтовых приложений | Не влияет на результат; фактическое написание подтверждает SP-01 |

Правило по порядку:

1. Есть `…-legacy` — fail warning.
2. Список пуст — согласие пользователей выключено — pass.
3. Каждая запись входит в `allowedPermissionGrantPolicies` или является политикой почтовых клиентов — pass.
4. Есть известная политика Microsoft вне разрешённых — fail warning.
5. Иначе (собственная политика клиента) — unknown/`unmapped_state`; Admin может разрешить её после проверки.

### Правило M365-007

M365-007 отложена: право `AuditLog.Read.All` в первый consent не входит, модуль `sign_in_activity` всегда получает `skipped`, и наблюдений M365-007 сборщик не пишет. В режиме informational (по умолчанию) оценок M365-007 нет, а перевод в assessed даёт каждому пользователю unknown/`missing_observation`. Проверка вводится новой версией правил с повторным consent всех клиентов (`04`, «Права Graph»; RB-03); правило ниже действует с этой версии.

Informational по умолчанию: число дней с последнего успешного входа (`lastSuccessfulSignInAt` из `signInActivity`). Поле заполняется Microsoft с 1 декабря 2023 года; null означает, что успешного входа с этой даты не было. Применимость — как у M365-001. Без Entra ID P1 модуль получает `license_missing`, и оценка — `result=null` с этой причиной.

Если политика переводит проверку в `assessed`, fail warning даёт любое из условий:

- `lastSuccessfulSignInAt` старше `inactiveDays`;
- `lastSuccessfulSignInAt` null при `createdAt` старше `inactiveDays`;
- `lastSuccessfulSignInAt` null при `createdAt` null — учётная запись создана до июня 2018 года.

Иначе — pass.

## Возможности подключения

### Дополнительные облачные проверки

M365-008…010 по умолчанию неактивны и informational. Для запроса нужны одновременно activeCheckIds и соответствующий серверный флаг `M365:IntuneEnabled`, `DefenderEndpointEnabled` или `SecureScoreEnabled`. Без флага наблюдение unavailable/partial_data, модуль skipped; сетевых запросов расширения нет. Новые права не добавляются в базовые шесть автоматически. 403 означает permission_missing, а не отсутствие лицензии; 404 и неизвестная форма — partial_data, таймаут — temporary_error.

Intune читает `/v1.0/deviceManagement/managedDevices`, сохраняет только ID, Entra device ID, lastSyncDateTime, complianceState и isEncrypted. `noncompliant`, `error`, `conflict` дают fail; неизвестное состояние, неполная пагинация, пустой парк или синхронизация старше `maxSyncAgeHours` (72) — unknown. При `requireEncryption=true` явно false даёт fail, null — unknown. Это агрегат видимой Intune выборки, без доказательства охвата всех ПК клиента.

MDE читает `https://api.security.microsoft.com/api/machines`, отдельный token audience `https://api.securitycenter.microsoft.com/.default`. Права Graph не используются как права MDE. Health inactive/impaired, onboarding=false, high risk и, по политике, medium risk дают fail. Unknown/null, давность lastSeen свыше 72 часов или неполный ответ не дают pass. Для pass требуется непустой, заданный Admin `expectedEntraDeviceIds` и наличие каждого ID; имена, IP и UPN для сопоставления не используются. Возвращаемые MDE машины ограничены сроками хранения провайдера.

Secure Score читает Graph `/v1.0/security/secureScores?$top=1`. Pass возможен только при `maxScore>0`, `0<=currentScore<=maxScore`, не будущем createdAt, давности не более 72 часов и проценте не ниже `minimumPercent` (70). Остальное — unknown либо fail при известном недостаточном проценте. Только числа и время, без пользователей и названий контролей.

Intune/MDE ограничены 2000 устройствами; превышение лимита и непрочитанные страницы явно неполны. MDE использует общий limiter с отдельной квотой (1 запрос/с, 1000/час), ограниченные повторы 429 и allowlist host/path для продолжения страниц. Все три источника требуют реальной квалификации лицензий и разрешений перед рабочим включением.

Каждый модуль запуска сбора получает статус:

- `available` — данные получены полностью;
- `skipped` — модуль в этом запуске не нужен или выключен;
- `permission_missing` — 403 Authorization_RequestDenied на основной запрос модуля;
- `license_missing` — по `subscribedSkus` нет нужного плана, запрос не выполнялся;
- `partial` — не все страницы, нет обязательного свойства, наблюдение вне схемы, отклонён `@odata.nextLink` или 403 на часть вложенных запросов (члены отдельных групп);
- `temporary_error` — 5xx, таймаут или исчерпаны повторы.

| Модуль | Endpoints | Права | Лицензия |
| --- | --- | --- | --- |
| tenant | `/organization` | `Organization.Read.All` | — |
| licenses | `/subscribedSkus` | `Organization.Read.All` | — |
| users | `/users` со списком полей | `User.Read.All` | — |
| auth_methods | `/users/{id}/authentication/methods` в JSON batch | `UserAuthenticationMethod.Read.All` | — |
| roles | `/roleManagement/directory/roleAssignments`, `/groups/{id}/transitiveMembers`; при Entra ID P2 — `roleAssignmentScheduleInstances` | `RoleManagement.Read.Directory`, `GroupMember.Read.All` | — |
| security_defaults | `/policies/identitySecurityDefaultsEnforcementPolicy` | `Policy.Read.All` | — |
| conditional_access | `/identity/conditionalAccess/policies`; члены исключённых групп — `transitiveMembers` | `Policy.Read.All`, `GroupMember.Read.All` | Entra ID P1 |
| authorization_policy | `/policies/authorizationPolicy` | `Policy.Read.All` | — |
| sign_in_activity | `/users` с `signInActivity`; отложен вместе с M365-007, в P1 всегда `skipped` | `User.Read.All`, `AuditLog.Read.All` | Entra ID P1 |
| per_user_mfa | `/beta/users/{id}/authentication/requirements` | `Policy.Read.All` | — |
| intune_devices | Graph `/deviceManagement/managedDevices` | `DeviceManagementManagedDevices.Read.All`, отдельно | Intune |
| defender_endpoint | MDE `/api/machines` | `Machine.Read.All`, отдельно от Graph | Defender for Endpoint |
| secure_score | Graph `/security/secureScores` | `SecurityEvents.Read.All`, отдельно | Возможности tenant |

Проверка → модули. Сбой обязательного модуля делает наблюдение проверки `unavailable` с причиной, перенесённой из статуса модуля. Условный модуль со статусом `license_missing` отражается в evidence, а не в причине.

| Проверка | Обязательные модули | Условные модули |
| --- | --- | --- |
| M365-001 | users, roles; auth_methods — для пользователя, к которому проверка применима | — |
| M365-002 | users, roles; auth_methods — для каждого администратора | — |
| M365-003 | licenses, security_defaults; conditional_access — при Entra ID P1; per_user_mfa — когда он нужен по правилу | conditional_access без P1 (`conditionalAccess=license_missing`) |
| M365-004 | licenses, security_defaults; conditional_access — при Entra ID P1 | conditional_access без P1 |
| M365-005 | roles | — |
| M365-006 | authorization_policy | — |
| M365-007 | users, roles | sign_in_activity — после ввода проверки; без P1 — `license_missing` в оценке |
| M365-008 | intune_devices | — |
| M365-009 | defender_endpoint | — |
| M365-010 | secure_score | — |

Как модули влияют на сбор и оценку:

- **Лицензия P1 или P2.** Определяется только по планам `AAD_PREMIUM` (servicePlanId `41781fb2-bc02-4b7c-bd55-b576c07bb09d`) и `AAD_PREMIUM_P2` (`eec0eb4f-6444-4f95-aba0-50c24d67f998`) во включённых подписках, а не по имени SKU: например, `O365_BUSINESS_PREMIUM` — это Business Standard без P1.
- **403 и лицензия.** Ответ 403 не считается доказательством отсутствия лицензии.
- **Неполный ответ.** Ответ 200 без обязательного свойства не считается полным наблюдением.
- **Перенос статуса в наблюдения.** `permission_missing` → `permission_denied`, `license_missing` → `license_missing`, `partial` → `partial_data`, `temporary_error` → `temporary_error`.
- **Частичный доступ.** Tenant с частично доступными модулями остаётся подключённым с явным перечнем недоступных проверок; запуск получает `partial`.
- **Ограничения запросов.** Запросы идут только к `graph.microsoft.com` по фиксированным путям; следующая страница — только по `@odata.nextLink` того же host и пути. Произвольные URL не выполняются.

Фактическую достаточность прав, ответы без лицензии (в том числе Conditional Access в tenant без P1, поведение которого не документировано), стабильность модуля `per_user_mfa`, отражение Security Defaults по отдельным защитам (H-SD1), признак `isPrivileged` ролей (H-ROLES), написание политики почтовых клиентов и видимость доступа GDAP проверяет SP-01 на трёх tenant.

## Проверки Windows

| ID | Проверка и данные | Объект | Режим по умолчанию | Условие оценки | Severity при fail | Права и ограничения |
| --- | --- | --- | --- | --- | --- | --- |
| WIN-001 | Свободное место на томе ОС: `totalBytes`, `freeBytes` | volume | assessed | fail warning при менее 10% или 10 GiB; fail critical при менее 5% или 2 GiB | по порогу | Объект — том ОС (`volumeId`, `role=os`); эксплуатационный показатель, не доказательство защиты |
| WIN-002 | BitLocker тома ОС: `volumeStatus`, `protectionStatus`, `encryptionPercentage` | volume | assessed | По таблице правила WIN-002 ниже: pass только при завершённом шифровании и включённой защите, приостановленная защита — fail (эталонный отрицательный тест). Редакции из `notApplicableEditionIds` по `editionId` WIN-011 — not_applicable | critical | Recovery password никогда не извлекается и не передаётся |
| WIN-003 | Антивирусы: `products[]` до 10 элементов и объект `defender` | device | assessed | По таблице решений WIN-003; для assessed нужен непустой `approvedProviders` или `defenderApproved=true` | critical | Сторонний продукт — только статус, который он сообщает Windows Security Center |
| WIN-004 | Давность сигнатур Defender: `signatureLastUpdatedAt` | device | assessed | fail warning старше `warnDays` (3) суток, critical — старше `criticalDays` (7); время позже `observedAt` — unknown/`evidence_time_invalid`. Применима только при `defenderApproved=true` и `amRunningMode=normal` по WIN-003 того же пакета | по порогу | Без пригодного WIN-003 — unknown/`applicability_input_missing`. Плановый сбор начинается не раньше чем через 60 минут после загрузки ОС, чтобы после отпуска Defender успел обновить сигнатуры |
| WIN-005 | Брандмауэр: `domainEnabled`, `privateEnabled`, `publicEnabled`, `firewallProducts[]` | device | assessed | Включены все профили из `requiredProfiles` либо активен одобренный сторонний firewall (правило WIN-005 ниже) | critical | Сторонний firewall — по статусу, который он сообщает Windows Security Center |
| WIN-006 | Служба обновлений: `lastSearchSuccessAt`, `lastInstallSuccessAt`, `wsusConfigured` | device | informational | По правилу WIN-006 ниже | warning | Уровень установленных исправлений оценивает SYS-003 |
| WIN-007 | Требование перезагрузки: `rebootRequired`, `lastBootAt` | device | assessed | Эпизод по правилу WIN-007 длится не меньше `warnDays` (3) суток — fail warning | warning | Снятие требования внутри одного сеанса между сборами не обнаруживается |
| WIN-008 | Прямые члены группы локальных администраторов: `members[]` до 100 — SID, класс и RID | device | assessed | По правилу WIN-008 ниже | warning | Вложенные группы AD и Entra не раскрываются |
| WIN-009 | Secure Boot: `enabled`, `platform` | device | assessed | При `secureBootRequired=true` выключенный Secure Boot или `legacy_bios` — fail | critical | Нет доступа — unknown/`permission_denied` |
| WIN-010 | Присоединение устройства: `joinType`, `tenantId`, `entraDeviceId` | device | informational | По правилу WIN-010 ниже; для assessed нужен `expectedTenantId` или активное подключение Microsoft 365 | warning | Регистрация уровня пользователя (workplace join) не наблюдается |
| WIN-011 | OS-инвентарь: `editionId`, `displayVersion` (у старых сборок — `ReleaseId`), `build`, `ubr`, `architecture` | device | informational | Всегда informational; вход SYS-002, SYS-003 и применимости WIN-002 | — | Обязательна в `activeCheckIds` |
| WIN-012 | TPM: `present`, `enabled`, `activated`, `specVersion` | device | informational | В assessed pass только для присутствующего, включённого и активированного TPM 2.0; отсутствие, отключение, деактивация или 1.2 — fail; неполные данные — unknown | warning | Не доказывает attestation, использование TPM ключом агента или защитником BitLocker |
| WIN-013 | RDP: `rdpEnabled`, `nlaRequired` | device | informational | В assessed pass при отключённом RDP либо обязательной NLA; включённый RDP без NLA — fail, неизвестная NLA — unknown | critical | Эффективная конфигурация стандартного слушателя RDP-Tcp; доступность порта и внешняя экспозиция не проверяются |
| WIN-014 | SMBv1 server: `smb1ServerEnabled` | device | informational | В assessed pass только при явно выключенном SMBv1 server; включённый — fail | critical | Серверная конфигурация; SMB-клиент, optional features и протокол сеансов не проверяются |
| WIN-015 | Инвентаризация приложений: name/publisher/version/architecture/scope | device | informational | Только инвентаризация, без finding | — | Uninstall registry машины и загруженных пользователей; до 500, без путей и Win32_Product |
| WIN-016 | Известные CVE и устаревшие версии программ | device | informational | В assessed: CVE — critical, доступная новая версия — warning, неполные данные — unknown | по факту | Точное сопоставление WIN-015 и проверенного каталога; не сканер всех программ |
| WIN-017 | Усиленные настройки Defender | device | informational | В assessed: обязательные Tamper/Cloud/BAFS/PUA, лимит исключений и заданные ASR в block | critical | Только локальные свойства, без содержимого исключений; неизвестное не включено |
| WIN-018 | Машинная блокировка, UAC и политика локальных паролей | device | informational | В assessed: inactivity до 900 с, UAC, длина от 14, lockout 1…10 | warning | Не доказывает доменную/пользовательскую/Windows Hello политику |
| WIN-019 | Расширенный системный аудит | device | informational | В assessed: все заданные GUID success/failure включены | warning | Audit API, без чтения событий и per-user override; отсутствие подкатегории — unknown |
| WIN-020 | Гигиена локальных учётных записей | device | informational | В assessed: Guest выключен, включённые аккаунты требуют пароль | warning | SID и флаги; не проверяет содержимое, сложность или возраст пароля |
| WIN-021 | Windows LAPS | device | informational | В assessed: backup destination, срок политики и свежий успешный event | warning | Без чтения LAPS password; legacy AdmPwd — unknown |
| WIN-022 | VBS, HVCI и Credential Guard | device | informational | В assessed: заданные защиты действительно running | critical | Win32_DeviceGuard; configured не считается running |
| WIN-023 | SMBv1 client и устаревшие службы | device | informational | В assessed: SMBv1 client выключен; заданные RemoteRegistry/TlntSvr/SNMP отсутствуют либо disabled и stopped | warning | Фиксированный allowlist; без сканирования портов и смены конфигурации |
| WIN-024 | Широкие сетевые условия активных разрешающих правил Windows Firewall для административных TCP-портов | device | informational | В assessed: нет кандидатов для Public/Any, полный ActiveStore и разобранные фильтры; иначе warning либо unknown | warning | Порты 445/3389/5985/5986; без сканирования, адресов, имён правил и обещания внешней доступности |
| WIN-025 | Защита процесса LSA и настройка WDigest | device | informational | В assessed: фактически работающая LSA protection и отключённый UseLogonCredential согласно policy; неизвестные обязательные факты не дают pass | critical | Только registry и PROCESS_QUERY_LIMITED_INFORMATION; без чтения памяти процесса, паролей, ключей или изменения настроек |
| WIN-026 | Состояние физических дисков | device | informational | MSFT_PhysicalDisk сообщает предупреждение или отказ | warning / critical | Статус провайдера Windows, без сырых данных SMART |
| WIN-027 | Остаточная ёмкость батареи | device | informational | Минимум отношения полной ёмкости к проектной меньше minimumPercent | warning | Без батареи не применяется |
| WIN-028 | Последняя проверка Defender | device | informational | Последнее завершение быстрой или полной проверки старше maxDays | warning | Только при включённом Defender |
| WIN-029 | Ошибки Windows Update | device | informational | От threshold неудачных установок подряд за 30 дней | warning | Журнал System, события 19 и 20 |
| WIN-030 | Неожиданные выключения | device | informational | От threshold событий Kernel-Power 41 за семь дней | warning | Причина не устанавливается |
| WIN-031 | Автоматические службы | device | informational | Среди контролируемых служб с автоматическим запуском есть остановленные | warning | Только имена из схемы |
| WIN-032 | Срок сертификатов компьютера | device | informational | Подтверждённая привязка и до окончания не больше warnDays, включая истёкшие. Для прежнего формата применяется ближайшая дата | warning | LocalMachine/My с закрытым ключом, привязки HTTP.sys и удалённого рабочего стола, только даты и количества |
| WIN-033 | Локальная резервная копия Windows | device | informational | Последняя попытка завершилась ошибкой или успех старше maxDays | warning | Windows Backup, события за 90 дней, без оценки других продуктов |
| WIN-034 | Расхождение часов | device | informational | Модуль разницы с сервером больше maxSeconds | warning | Опорное время последней связи с сервером не старше двух часов |
| WIN-035 | Аварийные завершения программ | device | informational | От threshold событий Application Error 1000 за семь дней | warning | Числа и самое частое допустимое имя exe без пути |
| WIN-036 | Модель компьютера, память и процессоры | device | informational | Всегда informational | — | Без серийного номера |
| SYS-001 | Свежий полный сбор: `lastFullScanAt`, `lastSeenAt` | device | informational | Всегда informational: истинно, если последний полный сбор не старше окна свежести SYS-001 | — | Вычисляется сервером; выключенный ПК не получает fail |
| SYS-002 | Версия ОС на обслуживании Microsoft | device | assessed | По подразделу «Жизненный цикл ОС» | critical | Вычисляется сервером по последнему collected WIN-011 в окне свежести; ОС вне матрицы агента даёт unknown, а не fail |
| SYS-003 | Уровень установленных исправлений ОС | device | assessed | По подразделу «Правило SYS-003 и каталог выпусков» | по отставанию | Вычисляется сервером по WIN-011 и сверенным месяцам каталога выпусков |
| SYS-010 | Нежелательные программы по списку клиента | device | informational | По подразделу «Правило SYS-010» | по правилу списка | Вычисляется сервером по WIN-015; без списка правил — без оценки |
| SYS-011 | Устаревшие учётные записи AD | organization | informational | По подразделу «Правило SYS-011 и SYS-012» | warning | По документам `directory-evidence-v1` контроллера домена; без имён в оценке |
| SYS-012 | Число администраторов домена | organization | informational | По подразделу «Правило SYS-011 и SYS-012» | warning | Прямое или вложенное членство в Domain Admins, Enterprise Admins, Administrators |

### Политика по умолчанию и входные настройки

Разрешённые члены группы администраторов (например, SID ролей Entra на присоединённых к Entra ПК), одобренные антивирусы и firewall, ожидаемый tenant согласуются с клиентом и записываются в параметры политики. Политика v1 включает в `activeCheckIds` все проверки M365 и WIN; режимы равны `defaultAssessmentMode` каталога; стартовые параметры — `05`, подраздел «Политика клиента». Без входных настроек проверка остаётся informational и не создаёт ложных отклонений.

Применимость проверки может зависеть от наблюдения другой проверки того же пакета:

- WIN-002 — от `editionId` из WIN-011 (`notApplicableEditionIds`; в политике v1 — Core, CoreN, CoreSingleLanguage, CoreCountrySpecific);
- WIN-004 — от объекта `defender` из WIN-003.

Если такого наблюдения в пакете нет или оно `unavailable`, зависимая проверка получает unknown/`applicability_input_missing`, а не not_applicable.

### Правило WIN-003

**Одобренный продукт** — элемент `products[]`, у которого `provider` начинается с записи из `approvedProviders` (без учёта регистра, поэтому смена версии в названии продукта не ломает сопоставление), а также Defender при `defenderApproved=true`. SP-04 проверяет, стабилен ли GUID продукта в Windows Security Center и не надёжнее ли сопоставлять по нему. Defender опознаётся по элементу со `statusSource=defender`. Он активен только при `amRunningMode=normal` и `realTimeProtectionEnabled=true`; режимы `passive`, `edr_block`, `sxs_passive`, `not_running` и `other` активным антивирусом не считаются. **Активный продукт** — продукт с `productState=on`, Defender — по правилу выше.

| № | Условие | Результат |
| --- | --- | --- |
| 1 | Хотя бы один одобренный продукт активен | pass |
| 2 | Активного одобренного нет, а хотя бы у одного одобренного `productState=unknown` | unknown/`unmapped_state` |
| 3 | Одобренные продукты есть, все в `off`, `snoozed` или `expired` либо Defender не активен | fail |
| 4 | Ни одного одобренного продукта (включая пустой `products[]`) | fail |

Лабораторная матрица SP-04 состоит из пяти конфигураций:

1. только Defender;
2. активен сторонний антивирус;
3. сторонний антивирус вместе с MDE или Smart App Control;
4. у стороннего антивируса истекла лицензия;
5. snoozed.

При политике «одобрен только Defender» ожидаются pass/fail/fail/fail/fail, при политике «Defender + VendorX» — pass/pass/pass/fail/fail.

### Правило WIN-002

При `encryptionRequired=false` проверка даёт not_applicable/`policy_not_applicable`. При `encryptionRequired=true`:

| volumeStatus | protectionStatus | Результат |
| --- | --- | --- |
| fully_encrypted | on | pass |
| fully_encrypted | off | fail: защита приостановлена (эталонный отрицательный тест ниже) |
| fully_encrypted | unknown | unknown/`unmapped_state` |
| encrypting | любой | unknown/`unmapped_state`: идёт первичное шифрование, итог покажет следующий сбор |
| encryption_paused, decrypting, decryption_paused, fully_decrypted | любой | fail |

Значение `Win32_EncryptableVolume` вне этих перечней агент передаёт как unavailable/`unsupported` (`02`, «Выполнение локальной проверки»).

### Правило WIN-005

1. Включены все профили из `requiredProfiles` — pass.
2. Иначе среди `firewallProducts[]` есть продукт, у которого `provider` начинается с записи из `approvedFirewallProviders` (без учёта регистра), в `productState=on` — pass.
3. Иначе одобренный продукт есть, но его состояние `unknown` — unknown/`unmapped_state`.
4. Иначе — fail.

### Правило WIN-008

Агент передаёт для каждого прямого члена группы SID, класс и RID относительно SID машины или домена присоединения. Класс определяется через LSA.

| kind | Член группы |
| --- | --- |
| builtin_administrator | Встроенная учётная запись Administrator (RID 500 SID машины); убрать её из группы нельзя |
| local_account | Другая локальная учётная запись или группа ПК, в том числе учётная запись Windows LAPS или RMM |
| domain | Учётная запись или группа домена, к которому присоединён ПК |
| entra | SID Entra (`S-1-12-1-…`): пользователь, группа или роль каталога |
| well_known | Известный SID Windows |
| unknown | SID другого домена или SID, который не удалось разрешить |

Член группы разрешён, если это `builtin_administrator` при `allowBuiltinAdministrator=true`, `domain` с RID из `allowedDomainRids` (512 — Domain Admins) или SID из `allowedSids`. Локальных учётных записей вне `allowedSids` допускается не больше `maxOtherLocalAccounts` (например, 1 для учётной записи LAPS). Все члены разрешены и лимит соблюдён — pass, иначе fail warning с перечнем лишних членов. Windows добавляет в группу ПК, присоединённого к Entra, SID ролей «Global Administrator» и «Microsoft Entra Joined Device Local Administrator» и по умолчанию — пользователя, выполнившего присоединение. Поэтому перед переводом в assessed SID ролей этого tenant вносятся в `allowedSids`, а пользователь с правами администратора остаётся отклонением.

### Правило WIN-010

Ожидаемый tenant — `expectedTenantId`, а если он не задан — Entra tenant активного подключения Microsoft 365 организации (INV-351). Без того и другого проверка только показывает присоединение (unknown/`applicability_input_missing`), а политика с assessed и пустым `expectedTenantId` отклоняется. При известном ожидаемом tenant:

| joinType | tenantId | Результат |
| --- | --- | --- |
| entra_joined, hybrid_joined | равен ожидаемому | pass |
| entra_joined, hybrid_joined | другой | fail |
| entra_joined, hybrid_joined | null | unknown/`unmapped_state` |
| domain_joined, not_joined | — | fail |

Агент передаёт `joinType` только при успешных вызовах `NetGetJoinInformation` и `NetGetAadJoinInformation`; `NetGetAadJoinInformation` с успехом и без данных означает, что устройство не присоединено к Entra ID. Ошибка любого вызова — наблюдение недоступно с `temporary_error`, а не `not_joined`: иначе сбой API выглядит как отклонение. Заголовок проверки не называет причину («не присоединена к Entra ID клиента»); причину называет объяснение результата (не присоединена, присоединена только к домену, другой tenant).

### Правило WIN-006

Evidence — время последнего успешного поиска и последней успешной установки службы автоматического обновления (`LastSearchSuccessDate`, `LastInstallationSuccessDate`) и признак политики WSUS. Это показатель работоспособности службы обновлений, а не уровня исправлений: уровень оценивает SYS-003.

По умолчанию проверка informational, потому что поиск может управляться WSUS или RMM. Если политика переводит её в `assessed`:

1. `lastSearchSuccessAt` позже `observedAt` — unknown/`evidence_time_invalid`.
2. `lastSearchSuccessAt` null или старше `maxSearchAgeDays` (7) до `observedAt` — fail warning.
3. Иначе — pass.

### Правило WIN-007

Эпизод требования перезагрузки — последовательность принятых по `sequence` сборов текущего сеанса загрузки, в каждом из которых `rebootRequired=true`. Сбор относится к тому же сеансу, если его `lastBootAt` отличается от начала сеанса (`device.rebootEpisodeBootAt`) не больше чем на 2 минуты: `LastBootUpTime` — расчётное значение и сдвигается при коррекции часов и гибернации.

- **Начало эпизода** — `observedAt` первого такого сбора (`device.rebootEpisodeSince`).
- **Сброс.** Значение `false` или `lastBootAt`, отличающийся больше чем на 2 минуты, эпизод прерывают; следующий `true` начинает новый.
- **Пропуски.** Сбор без наблюдения WIN-007 или с `unavailable` эпизод не прерывает. Пакеты с признаком часов в эпизод не входят.
- **Результат.** Fail warning — `observedAt` текущего сбора минус начало эпизода не меньше `warnDays`.

Вывод формулируется только как наблюдение: «требование перезагрузки зафиксировано во всех сборах с T; последний запуск ПК — B». Непрерывность требования между сборами не утверждается: оно могло исчезнуть и возникнуть снова, и такое снятие внутри сеанса не обнаруживается.

Поведение `LastBootUpTime` при Fast Startup, после синхронизации времени и после гибернации проверяет SP-04. Если источник окажется ненадёжным, WIN-007 переводится в informational «требование перезагрузки обнаружено» без длительности.

### Правила WIN-012…WIN-014

WIN-012 читает `Win32_Tpm` в `root\CIMV2\Security\MicrosoftTpm`: `IsEnabled_InitialValue`, `IsActivated_InitialValue`, `SpecVersion`. Отсутствующий namespace/class — unavailable/`unsupported`; только успешный запрос без экземпляров означает `present=false`. Версия — первое поле до запятой, строго `1.2` или `2.0`; другие строки и отсутствующая версия становятся `unknown`. При `present=false` остальные поля null. В assessed отсутствие TPM — fail warning; известное отключение, деактивация или версия 1.2 — fail warning; остальные неполные состояния дают unknown/`unmapped_state`. Pass требует enabled=true, activated=true, specVersion=2.0.

WIN-013 читает `AllowTSConnections` из `Win32_TerminalServiceSetting`, а при включённом RDP — `UserAuthenticationRequired` стандартного RDP-Tcp из `Win32_TSGeneralSetting`. Namespace `root\CIMV2\TerminalServices` открывается с PacketPrivacy. Значения принимаются только как 0/1; неизвестное состояние RDP делает сбор недоступным, неизвестное состояние NLA сохраняется как null. При отключённом RDP `nlaRequired=null`, результат assessed — pass. При включённом RDP: NLA=true — pass; false — fail critical; null — unknown/`unmapped_state`. Это не проверка TLS, сертификата, MFA, нестандартных слушателей или достижимости по сети.

WIN-014 читает `Output.EnableSMB1Protocol` через статический getter `MSFT_SmbServerConfiguration.GetConfiguration` в `root\Microsoft\Windows\SMB`. Используется тот же getter, что и в `Get-SmbServerConfiguration`; перечисление экземпляров класса не требуется. Факт принимается только при `ReturnValue=0` и явно полученном boolean. Пустой ответ, отсутствующий провайдер/getter и нераспознанное значение не заменяются false: сбор unavailable/`unsupported`, результат assessed — unknown. Только явно полученный false даёт pass; true — fail critical. Отсутствие доступа даёт unknown/`permission_denied` для всех трёх проверок. Изменение конфигурации ОС не выполняется.

Новые проверки информационные до явного выбора assessed. Старые политики и шаблоны могут не содержать WIN-012…014; расширение включается новой ревизией политики. Для выпуска требуется реальная приёмка новых WMI-провайдеров под LocalSystem на x64 и ARM64.

### Правила WIN-015…WIN-023

Новые проверки необязательны для старых политик и шаблонов; новые политики включают Windows-проверки в informational. WIN-015 всегда informational; WIN-016 требует WIN-015 в том же пакете. Новые сборщики ничего не исправляют в Windows. Неизвестное обязательное свойство даёт unknown/unmapped_state; известный отрицательный факт может дать fail даже при неполноте остальных фактов.

WIN-015 читает uninstall registry в 64/32-bit views HKLM и загруженных HKU SID. Не загружает чужие hive, не запускает Win32_Product, не собирает пути, имена пользователей и install command. Полнота относится только к этой области: portable/MSIX и незагруженные профили не покрыты. У 64-bit view architecture=unknown, если точная архитектура не доказана; x86 view помечается x86. Отсечение на 500 продуктах и ошибка чтения дают complete=false.

WIN-016 (решение владельца 2026-12-01) проверяет только известные программы. Каталог по умолчанию ведёт сам сервис, один для всех клиентов: последние версии Chrome и Edge из открытых данных производителей, обновляются каждые 6 часов (`SoftwareCatalogSource`); он говорит только, последняя ли версия, и CVE не перечисляет. Программа, которой нет в каталоге, не проверяется и пробелом не считается. Собственный каталог в политике клиента по-прежнему имеет приоритет: revision, publishedAt, точные name/publisher/architecture, latestVersion, CPE и CVE с числовыми диапазонами. Неполный каталог, неоднозначное сопоставление, неизвестный формат версии и каталог старше `maxCatalogAgeDays` (7) дают unknown/partial_data. Сравнение числовых компонентов, не строк; границы inclusive/exclusive различаются. Противоречивые границы отклоняются при сохранении политики и не дают pass при оценке. Известная CVE даёт critical, новая стабильная версия — warning; это сравнение версии, без утверждения о доступности обновления через RMM. Каталог CVE не является доказательством отсутствия всех уязвимостей.

Необязательный `catalog.kev` дополняет уже применимые CVE сведениями CISA Known Exploited Vulnerabilities. Связь только по точному CVE ID после прежнего сопоставления продукта и диапазона версии; KEV не задаёт собственную применимость и не создаёт дополнительный finding. Сохраняются canonical source URL, catalogVersion, dateReleased, retrievedAt и SHA-256 исходного feed; в политику входят не более500 минимизированных совпадений. Повторные или не относящиеся к CVE каталога ID и невозможные даты отклоняются. Обновление/откат выбирает явный immutable snapshot и требует review новой policy revision; возраст исходного vendor/NVD каталога не сбрасывается.

Отсутствие записи или недоступный KEV не снимает найденную CVE и не превращает unknown в pass. Future snapshot не украшает прошлую оценку; stale snapshot показывается как исторический с датой, а не свежая intelligence. Возраст KEV проверяется независимо по release/retrieval и `maxCatalogAgeDays`. Known ransomware/forensic triage относятся к записи CVE, не доказывают компрометацию устройства; федеральные dueDate не становятся сроками клиента. Общая critical/warning оценка WIN-016 не меняется из-за KEV.

WIN-017 читает только локальные настройки Defender через WMI: Tamper Protection, MAPS, DisableBlockAtFirstSeen, PUA, число исключений и ASR GUID/action. PUA audit и ASR audit/warn не равны block. Содержимое исключений не передаётся. При отсутствии провайдера/свойства неизвестное не заменяется безопасным значением; requiredAsrRuleIds задаётся явно. Исключение (решение владельца 2026-12-01): если Windows скрывает списки исключений (`exclusionCount = null`, например HideExclusionsFromLocalUsers), лимит исключений не оценивается и не считается нулём, а ответ строится по остальным видимым настройкам. Если из требований не выполнена только защита от нежелательных программ (PUA), результат fail с severity warning (решение владельца 2026-12-01); Tamper, Cloud, BAFS, лимит исключений и ASR остаются critical.

WIN-018 читает машинные InactivityTimeoutSecs/UAC и NetUserModalsGet для локальных min length/lockout; это не результирующая политика домена, конкретного пользователя, Windows Hello или screen saver. WIN-019 читает системную Audit Policy API по GUID; default требует success/failure Logon `0cce9215-69ae-11d9-bed3-505054503030`. Per-user override не подтверждён. WIN-020 ограничен 200 локальными SID и флагами enabled/passwordRequired/passwordExpires; default проверяет Guest RID 501 и passwordRequired, но не passwordExpires и не пароль.

WIN-021 выбирает первый непустой источник Windows LAPS в порядке CSP → GPO → local → legacy. BackupDirectory 0 — fail, 1=AD, 2=Entra. Требует успешный matching event 10018 (AD) либо 10029 (Entra) в `Microsoft-Windows-LAPS/Operational`, не старше maxBackupAgeDays (35), и PasswordAgeDays до 30. Будущий event — unknown/evidence_time_invalid; отсутствие события или legacy — unknown, а не доказательство отсутствия ротации. Текущий пароль и event payload не читаются в evidence, только System time/provider/id. Политика плюс исторический event не доказывают доступность пароля в каталоге сейчас.

WIN-022 использует Win32_DeviceGuard: VBS running, SecurityServicesRunning HVCI/Credential Guard; настроенная, но не запущенная защита не проходит. WIN-023 проверяет драйвер SMBv1 клиента mrxsmb10 и фиксированные службы; служба должна отсутствовать либо быть stopped и disabled. WIN-009 остаётся проверкой флага Secure Boot, WIN-012 — TPM; новые факты VBS не доказывают measured boot/attestation или актуальность сертификатов Secure Boot.

### Эталонный отрицательный тест BitLocker

В синтетическом примере `examples/scan-batch.json` у WIN-002 записаны `volumeStatus=fully_encrypted`, `protectionStatus=off` и `encryptionPercentage=100`. При `encryptionRequired=true` ожидается fail, а не pass: защита приостановлена, хотя том полностью зашифрован. Случай закреплён в domain-тесте AT-14, в записи реестра инвариантов с ожидаемым результатом fail и в сборочной проверке, что пример его содержит.

### Сбор данных и источники

Сборщики обращаются к WMI/CIM, COM и Win32 API напрямую из .NET. Запуск `powershell.exe`, `cmd.exe` и любых дочерних процессов запрещён (`02`, «Выполнение локальной проверки»). Evidence передаётся только по закрытой схеме проверки. Кандидаты API, которые подтверждает SP-04:

| Проверка | Источник |
| --- | --- |
| Свободное место, том ОС | `GetVolumeNameForVolumeMountPoint` для `volumeId` тома ОС, `Win32_Volume` |
| BitLocker | `Win32_EncryptableVolume` |
| Defender | `MSFT_MpComputerStatus` |
| Антивирусы и сторонний firewall | Windows Security Center (`IWSCProductList`) |
| Брандмауэр | `INetFwPolicy2` |
| Служба обновлений | `IAutomaticUpdatesResults` (`LastSearchSuccessDate`, `LastInstallationSuccessDate`), политика `WUServer` и `UseWUServer` |
| Перезагрузка | `ISystemInformation.RebootRequired`, `Win32_OperatingSystem.LastBootUpTime` |
| Локальные администраторы | `NetLocalGroupGetMembers` по известному SID группы, класс и RID — через LSA |
| Secure Boot | `GetFirmwareEnvironmentVariable` либо реестр `SecureBoot\State` |
| Присоединение к Entra | `NetGetAadJoinInformation` и сведения о домене |
| OS-инвентарь | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (`EditionID`, `DisplayVersion`, у старых сборок `ReleaseId`, `CurrentBuild`, `UBR`); архитектура — `IsWow64Process2` |

Учётная запись LocalSystem, права и время каждого вызова на поддерживаемых редакциях фиксирует протокол SP-04. Каждый сборщик ограничен 30 секундами, сессия — 120 секундами; при исчерпании бюджета оставшиеся проверки получают `unavailable/collector_timeout`. Изоляция зависшего вызова — `02`, «Выполнение локальной проверки».

## Поддержка ОС и уровень патчей

SYS-001…SYS-003 вычисляет сервер; их наблюдения имеют `source=server`, а evidence — закрытые структуры `evidenceSchema` в `specs/check-catalog.json`: SYS-001 — `lastFullScanAt` и `lastSeenAt`; SYS-002 — продукт, семейство, версия, build, архитектура и `servicingEndsAt`; SYS-003 — ветка, UBR, уровень устройства, ожидаемый месяц, отставание, KB недостающего выпуска и `verifiedThroughMonth`. Вход SYS-002 и SYS-003 — последнее collected наблюдение WIN-011 в окне свежести WIN-011 из пакетов, которые могли менять проекцию, а время оценки — время сервера (`05`, «Выбор текущего состояния» и «Время и часы устройства»).

### Матрица совместимости агента

| Продукт | Версии | Семейства | Архитектура |
| --- | --- | --- | --- |
| Windows 11 | 21H2 (22000) и новее | home_pro, enterprise_education, ltsc, iot_ltsc | x64, arm64 |
| Windows 10 | LTSC 2019 (1809, 17763) и новее | home_pro, enterprise_education, ltsc, iot_ltsc | x64 |

MSI устанавливается только на клиентскую ОС (`MsiNTProductType=1`) с соответствующей пакету нативной архитектурой x64 или ARM64; ARM64 — только Windows 11 (`06`, «Распространение агента через RMM»). Windows 10 ARM64 и серверы вне матрицы: если агент всё же работает на такой ОС, WIN-011 сообщает фактическую архитектуру и редакцию, а SYS-002 даёт unknown/`os_version_unknown`, а не fail, потому что Microsoft такую ОС может поддерживать. Windows 10 22H2 и старые версии Windows 11 включены, чтобы клиент видел устаревшую ОС: SYS-002 даёт для них fail. Оплаченный ESU (только 22H2) оформляется решением `risk_accepted` по SYS-002 со сроком пересмотра не позже окончания оплаченного года ESU. Windows 11 26H1 выпускается для новых устройств на отдельных новых процессорах, обновление на неё с других версий не предлагается. В лаборатории SP-04 испытываются версии с действующим обслуживанием и Windows 10 22H2, а LTSC, IoT LTSC и Education — если они есть у клиентов (вопрос 3 в `08`).

### Жизненный цикл ОС

Семейство определяется по `editionId` из WIN-011:

| Семейство | editionId |
| --- | --- |
| home_pro | Core, CoreN, CoreSingleLanguage, CoreCountrySpecific, Professional, ProfessionalN, ProfessionalEducation, ProfessionalEducationN, ProfessionalWorkstation, ProfessionalWorkstationN |
| enterprise_education | Enterprise, EnterpriseN, Education, EducationN, IoTEnterprise, ServerRdsh |
| ltsc | EnterpriseS, EnterpriseSN |
| iot_ltsc | IoTEnterpriseS |

Продукт определяется по `build`: ниже 22000 — Windows 10, от 22000 — Windows 11. Версия — `DisplayVersion`, а у сборок без него (2004 и старше) — `ReleaseId`. Строка таблицы выбирается по семейству и `build`, поэтому отсутствие версии в реестре старой сборки результат не меняет.

Конвенция времени. «Последний день обслуживания» — дата окончания обновлений со страниц Windows release information и Microsoft Lifecycle. `servicingEndsAt` — исключающая граница: начало следующего календарного дня в America/Los_Angeles, переведённое в UTC по действующему в этот момент смещению (−07:00 летом, −08:00 зимой). Данные правила хранят только `servicingEndsAt`.

Таблица — данные правила SYS-002, а не параметр клиентской политики; её изменение выпускается новой версией сервиса и даёт `rule_change`. Значения сверены 2026-10-15.

| Продукт | Семейство | displayVersion | build | Последний день обслуживания | servicingEndsAt |
| --- | --- | --- | --- | --- | --- |
| Windows 10 | ltsc | 1809 | 17763 | 2029-01-09 | 2029-01-10T08:00:00Z |
| Windows 10 | iot_ltsc | 1809 | 17763 | 2029-01-09 | 2029-01-10T08:00:00Z |
| Windows 10 | ltsc | 21H2 | 19044 | 2027-01-12 | 2027-01-13T08:00:00Z |
| Windows 10 | iot_ltsc | 21H2 | 19044 | 2032-01-13 | 2032-01-14T08:00:00Z |
| Windows 10 | home_pro | 22H2 | 19045 | 2025-10-14 | 2025-10-15T07:00:00Z |
| Windows 10 | enterprise_education | 22H2 | 19045 | 2025-10-14 | 2025-10-15T07:00:00Z |
| Windows 11 | home_pro | 21H2 | 22000 | 2023-10-10 | 2023-10-11T07:00:00Z |
| Windows 11 | enterprise_education | 21H2 | 22000 | 2024-10-08 | 2024-10-09T07:00:00Z |
| Windows 11 | home_pro | 22H2 | 22621 | 2024-10-08 | 2024-10-09T07:00:00Z |
| Windows 11 | enterprise_education | 22H2 | 22621 | 2025-10-14 | 2025-10-15T07:00:00Z |
| Windows 11 | home_pro | 23H2 | 22631 | 2025-11-11 | 2025-11-12T08:00:00Z |
| Windows 11 | enterprise_education | 23H2 | 22631 | 2026-11-10 | 2026-11-11T08:00:00Z |
| Windows 11 | home_pro | 24H2 | 26100 | 2026-10-13 | 2026-10-14T07:00:00Z |
| Windows 11 | enterprise_education | 24H2 | 26100 | 2027-10-12 | 2027-10-13T07:00:00Z |
| Windows 11 | ltsc | 24H2 | 26100 | 2029-10-09 | 2029-10-10T07:00:00Z |
| Windows 11 | iot_ltsc | 24H2 | 26100 | 2034-10-10 | 2034-10-11T07:00:00Z |
| Windows 11 | home_pro | 25H2 | 26200 | 2027-10-12 | 2027-10-13T07:00:00Z |
| Windows 11 | enterprise_education | 25H2 | 26200 | 2028-10-10 | 2028-10-11T07:00:00Z |
| Windows 11 | home_pro | 26H1 | 28000 | 2028-03-14 | 2028-03-15T07:00:00Z |
| Windows 11 | enterprise_education | 26H1 | 28000 | 2029-03-13 | 2029-03-14T07:00:00Z |
| Windows 11 | home_pro | 26H2 | 26300 | 2028-10-10 | 2028-10-11T07:00:00Z |
| Windows 11 | enterprise_education | 26H2 | 26300 | 2029-10-09 | 2029-10-10T07:00:00Z |

Правило SYS-002 на время оценки t:

1. Нет collected WIN-011 в окне свежести — unknown/`os_inventory_missing`.
2. Архитектура не x64/arm64, Windows 10 на arm64 или `editionId` вне таблицы семейств (например, серверная редакция) — unknown/`os_version_unknown`: ОС вне матрицы агента.
3. Есть строка с тем же семейством и `build`: t ≥ `servicingEndsAt` — fail, иначе — pass.
4. Строки нет:
   - `build` ниже 19045 у home_pro и enterprise_education или ниже наименьшего `build` своего семейства у ltsc и iot_ltsc — fail: обслуживание всех таких версий закончено;
   - иначе (новая версия до обновления таблицы, Insider) — unknown/`os_version_unknown`.

Explanation называет дату окончания обслуживания и, для Windows 10 22H2, возможность ESU.

### Правило SYS-011 и SYS-012

Вход обеих проверок — последние документы `directory-evidence-v1` активных ключей загрузки организации, по одному на ключ и домен (`05`, «Данные каталога AD»). В оценку и в evidence наблюдения попадают только вид учётной записи, `enabled`, `lastLogonAt`, `createdAt` и `privileged`, без имён и идентификаторов; имена видит только техник в портале (`listDirectoryAccounts`). Источник старше `maxSnapshotAgeHours` или с `complete=false` даёт unknown/`partial_data`, а не pass.

- **SYS-011.** Устаревшая — включённая учётная запись без входа дольше `inactiveDays` (90 по умолчанию; `lastLogonTimestamp` отстаёт до 14 суток, поэтому не меньше 30). Запись, созданная позже этого срока и ещё без входа, не устаревшая; запись без `createdAt` и без входа — устаревшая. Компьютеры учитываются при `includeComputers`. Fail, если устаревших больше `maxStaleAccounts`; explanation называет число.
- **SYS-012.** Fail, если включённых учётных записей с `privileged` больше `maxDomainAdmins` (4 по умолчанию).

### Правило SYS-010

SYS-010 сравнивает свежий инвентарь программ устройства (последнее collected наблюдение WIN-015 в окне свежести WIN-015 из пакетов, которые могли менять проекцию) со списком `rules` политики клиента. Программа совпадает с правилом, если её имя содержит `name`, а издатель — `publisher` (без учёта регистра; `publisher=null` — любой издатель). Список общий для клиентов и переносится шаблонами политики: в нём нет данных клиента.

- Пустой список — pass без находки: проверка не настроена и в отчёте не отображается как недостаток данных.
- Есть совпадения — fail с наибольшей severity совпавших правил, даже если инвентарь неполный: найденная программа — положительный факт. Explanation называет число и до пяти имён программ.
- Совпадений нет при `complete=false` — unknown/`partial_data`; нет свежего WIN-015 — unknown/`missing_observation`. Ни то ни другое не становится pass.
- Evidence (`source=server`, `inputObservationId` — наблюдение WIN-015): `complete`, число программ и правил и совпадения — имя, издатель, версия, `scope` и severity, не больше 100. Имена пользователей и пути не сохраняются.

Assessed требует WIN-015 в `activeCheckIds` и хотя бы одно правило, иначе 422 `policy_inputs_missing`. SYS-010 вычисляется при приёме пакета, заданием `patch_level_sweep` и при пересчёте политики, как SYS-002 и SYS-003.

### Правило SYS-003 и каталог выпусков

SYS-003 сравнивает установленный уровень исправлений (`build`.`ubr` из WIN-011) с каталогом выпусков Windows и считает отставание в месяцах безопасности, а не в числе выпусков.

Каталог — платформенная таблица `windows_release` с ключом (продукт, ветка `build`, `ubr`). Продукт в P2 один — `client`: серверные выпуски общей ветки 26100 (Windows Server 2025) не импортируются. Каждая запись содержит KB, `releaseAt`, вид и `securityMonth` — месяц, исправления безопасности которого включены в выпуск:

- `security_monthly` — ежемесячный выпуск безопасности второго вторника;
- `security_oob` — внеочередной выпуск с исправлениями безопасности;
- `nonsecurity_oob` и `preview` — без новых исправлений безопасности; `securityMonth` — месяц выпуска безопасности, на котором они построены;
- `hotpatch` — выпуск hotpatch: меняет UBR без перезагрузки, и его UBR может быть ниже UBR обычного выпуска того же месяца (май 2026: hotpatch 26100.8390 и обычный выпуск 26100.8457).

`autoOffered` отмечает, предлагает ли Windows Update выпуск автоматически; в P2 он только дополняет пояснение. Ветки 24H2 (26100), 25H2 (26200) и 26H2 (26300) хранятся отдельно, потому что часть внеочередных выпусков выходит не для всех веток.

Каталог наполняется сам (решение владельца 2026-12-01): планировщик каждый день ставит `release_import` для каждого месяца из последних четырёх, второй вторник которого уже прошёл, а в каталоге он ещё не введён в действие (`inputId` «YYYY-MM@дата»). Задание читает документ MSRC CVRF месяца и сразу вводит его записи и месяц в действие без участия человека (`verifiedBy` пустой); запись, противоречащая уже действующей, не меняется и пишется в журнал; документ, которого ещё нет или в котором нет записей Windows-клиента, ничего не вводит — на следующий день попытка повторяется. Ручной импорт черновиком (`importWindowsReleases`) и сверка Admin (`verifyWindowsReleaseMonth`, месяц без записей — с флагом `noNewReleases`) остаются только как ручная поправка. `verifiedThroughMonth` — последний месяц, до которого сверены все месяцы подряд. Пополнение каталога не меняет `ruleVersion`: `verifiedThroughMonth` пишется в `basisSnapshot`, а сверка месяца ставит `patch_level_sweep`, и отставшие устройства получают события с `source_change`. Ошибочная сверенная запись исправляется новой версией сервиса с новой `ruleVersion` SYS-003 и пересчётом с `rule_change`.

Обозначения для устройства с веткой B и UBR u в момент оценки t:

- **Уровень устройства** — `securityMonth` сверенной записи ветки B с точным совпадением UBR; без точного совпадения — наибольший `securityMonth` сверенных записей ветки, кроме `hotpatch`, с UBR не выше u.
- **Ожидаемый месяц** E(t) — последний месяц M, у которого дата второго вторника + `graceDays` (14) ≤ дата t в UTC.
- **Отставание** — число месяцев с записью `security_monthly` ветки B после уровня устройства и не позже E(t). Отдельного подтверждения ESU нет: Windows 10 без ESU не получает ежемесячных выпусков и отстаёт сам; окончание обычного обслуживания отдельно оценивает SYS-002.

Правило:

1. Нет collected WIN-011 в окне свежести — unknown/`os_inventory_missing`.
2. Ветки нет в каталоге (например, Insider) — unknown/`build_not_in_catalog`.
3. `verifiedThroughMonth` раньше E(t) — unknown/`release_catalog_stale`: месяц, срок grace которого наступил, ещё не сверен.
4. Отставание 0 — pass; от 1 до `criticalBehindMonths` − 1 — fail warning; не меньше `criticalBehindMonths` (2) — fail critical. UBR ниже самой ранней записи ветки — не меньше `criticalBehindMonths`, то есть fail critical. Аттестаций ветки и месяца и подтверждений ESU по устройству правило больше не читает (решение владельца 2026-12-01); их таблицы и операции API остаются для совместимости, портал их не показывает.

Внеочередные выпуски отставание не увеличивают: месяц считается один раз, и hotpatch даёт тот же уровень, что обычный выпуск своего месяца. Explanation называет build и UBR, уровень устройства, ожидаемый месяц, KB недостающего выпуска безопасности ветки и число пропущенных месяцев, а при доступном внеочередном выпуске безопасности с `autoOffered` — и его KB. Обновление, которое установлено, но ждёт перезагрузки, UBR ещё не меняет и даёт отставание вместе с WIN-007. SYS-003 не оценивает обновления Office, драйверов и стороннего ПО.

Источник — API MSRC CVRF (`api.msrc.microsoft.com/cvrf/v3.0`): без аутентификации, с KB и `FixedBuild` по продуктам; месяц вводится в действие на следующий день после второго вторника. Документы CVRF дополняются и после выпуска; поправка ошибочной записи — ручной импорт или новая версия сервиса. Задание `release_catalog_check` поднимает оповещение, если месяц не введён в действие через 7 суток после второго вторника; при `graceDays` 14 это неделя запаса до unknown. Сверка через 1–13 суток после выпуска не даёт ни одного unknown по календарю 2026–2027, в том числе в месяцы с интервалом 35 суток между выпусками. При `graceDays` меньше 7 сверка должна идти быстрее, иначе SYS-003 этой организации временно даёт unknown.

## Следующие модули

Модули P3 оцениваются отдельно, после пилотов:

- **Microsoft 365:**
  - сопоставление устройств Intune по подтверждённому `entraDeviceId` (без сопоставления по имени и UPN);
  - расширение Intune/MDE за пределы реализованных M365-008…010, включая инциденты Defender;
  - назначения eligible в PIM;
  - журналы входов.
- **Windows:**
  - расширение источников WIN-015/016 на другие продукты, каналы и форматы версий; WinGet пока не используется;
  - блокировка экрана и Windows Hello — нужен пользовательский контекст измерения;
  - резервное копирование — нужна интеграция с поставщиком и подтверждение восстановления;
  - Windows 10 ARM64 и серверы;
  - сертификаты Secure Boot 2023: сертификаты Microsoft 2011 для Secure Boot истекают в 2026 году, а WIN-009 видит только, включён ли Secure Boot.

## Проверки macOS

P2 расширена macOS 14+ (нативные arm64 и x64). Это отдельная платформа, не эмуляция Windows. Для всех MAC-* объект — устройство; Windows volume GUID, SID, BitLocker, Defender, SYS-002 и SYS-003 к Mac не применяются. SYS-001 отражает свежесть полного Mac-скана. Отсутствие доступа, неизвестный/переходный вывод команды и таймаут дают unavailable, не pass.

| ID | Проверка | Объект | Режим по умолчанию |
| --- | --- | --- | --- |
| MAC-001 | Свободное место на загрузочном APFS | device | assessed |
| MAC-002 | FileVault | device | assessed |
| MAC-003 | macOS Application Firewall | device | assessed |
| MAC-004 | Gatekeeper | device | assessed |
| MAC-005 | System Integrity Protection | device | assessed |
| MAC-006 | Локальные настройки обновлений | device | informational |
| MAC-007 | Число прямых членов локальной группы admin | device | informational |
| MAC-008 | Версия macOS, build и архитектура | device | informational |
| MAC-009 | Настройки блокировки подтверждённого консольного пользователя | device | informational |
| MAC-010 | Метаданные установленных XProtect receipts и фоновых обновлений | device | informational |
| MAC-011 | Состояние системного диска по SMART, если доступно | device | informational |
| MAC-012 | Остаточная ёмкость батареи | device | informational |
| MAC-013 | Последняя успешная копия Time Machine | device | informational |
| MAC-014 | Программы в /Applications и заданные минимальные версии | device | informational |
| MAC-015 | Локальные сведения Apple о доступных обновлениях | device | informational |
| MAC-016 | Модель компьютера, память и процессоры | device | informational |

MAC-001: freeBytes <= totalBytes; ниже criticalFreeBytes — fail critical, ниже warnFreeBytes — fail warning; иначе pass. Default critical=2 GiB, warning=10 GiB; warning >= critical. MAC-002…MAC-005: при required=true только положительно прочитанное enabled=true даёт pass, enabled=false — fail critical; required=false — not_applicable. Неизвестное состояние даёт unknown, включая переходное шифрование и custom SIP. Отсутствие прав не свидетельствует об отключении защиты.

MAC-007, MAC-008 и MAC-016 всегда informational и не дают pass/fail. Настройки обновлений не подтверждают установленный патч или отсутствие доступных обновлений. Прямые члены admin не равны транзитивным/делегированным привилегиям; передаётся только число, без имён. FileVault recovery key, пароли, серийные номера и сырой hardware UUID не собираются. Каталог жизненного цикла macOS и полноценная MDM/EDR проверка не реализованы.

Если MAC-проверки включены, MAC-008 обязательна. Старые политики без MAC entries сохраняются без изменения истории; для Mac нужна новая явно включающая MAC-* ревизия. Новые defaults включают MAC-проверки. Каждому устройству сервер выдаёт только проверки платформы, закреплённой при регистрации.

### Дополнения по результатам пилота

M365-002 допускает необязательный параметр `phishingResistantRegistrationRequired` (default false). При true принимаются наблюдаемые зарегистрированные `fido2`, `windows_hello_for_business`, `platform_credential`; другие известные методы не удовлетворяют этому требованию, `other`/непрочитанные методы дают unknown. Это проверка регистрации, а не разрешённости метода tenant policy или фактического требования при входе. Неизвестные CBA/внешние механизмы исследуются отдельно; гостевой/отключённый статус и снятая роль сохраняют прежнюю семантику.

M365-003 сохраняет необязательный `scopeDiagnostics` у включённых MFA CA policies: исключённые привилегированные role template IDs, число включённых групп, число полностью прочитанных пустых групп и число неразрешённых групп. Не более 100 дополнительных уникальных group reads за run, одна страница на группу и общий deadline; неполный/скрытый/ошибочный ответ не означает пустую группу. Новых Graph grants нет. Счётчики объясняют `unknown/enforcement_unconfirmed`; они не являются полноценной симуляцией Conditional Access и не доказывают, что определённый пользователь входит без MFA. Ранее сохранённые evidence без диагностики валидны.

M365-003 может сохранять необязательный `whatIf` — сводку симуляции Conditional Access What If для привилегированных активных пользователей (не break-glass/синхронизации, не более `WhatIfPrivilegedUsers` серверной настройки, по умолчанию 0 — выключено, максимум 100). Для каждого пользователя выполняются две симуляции входа в браузере (Exchange Online и SharePoint Online) через уже выданный `Policy.Read.All`; запрос типизирован и не принимает произвольные параметры. Пользователь считается защищённым, если в каждом сценарии применяется enabled-политика с MFA или блокировкой (report-only и disabled не считаются) либо per-user MFA enforced; `uncoveredUsers` — без такой защиты при известном per-user disabled, `unconfirmedUsers` — при enabled/неизвестном/нечитаемом per-user MFA. Поле `complete=false` при любом отказе или неожиданной форме ответа: такая сводка не доказывает ни пробел, ни его отсутствие. При полной сводке с `uncoveredUsers > 0` объяснение `unknown/enforcement_unconfirmed` меняется на `m365-003.unknown.simulated_gap`, статус остаётся unknown: симуляция не является входом и не учитывает Security Defaults, токены с ранее выполненным MFA, classic policies и обязательное MFA ресурса. Идентификаторы пользователей и имена политик в `whatIf` не сохраняются.

WIN-024 читает ActiveStore через встроенный Windows PowerShell/NetSecurity: enabled/inbound/allow, Public либо Any profile, TCP либо Any protocol, Any remote address и административный порт или включающий его диапазон. Сохраняются только счётчики, полнота и scope; условия приложений и приоритет block rules не интерпретируются. Неполные/динамические фильтры не дают pass, положительно найденный кандидат требует проверки даже при неполном списке. Лимит 2000 правил, 128 port/address entries на фильтр и 512 KiB вывода; переполнение не считается отсутствием правил.

MAC-009 допускает assessed после квалификации источника. Параметры: maxLockSeconds=900 и maxPasswordDelaySeconds=60. Суммарное время известного запуска блокировки и запроса пароля ограничивается maxLockSeconds. Для display timeout учитываются все прочитанные power profiles; screensaver — альтернативный триггер. Отсутствующая preference не считается 0. Консольный UID должен быть пользовательским. Совпадающий UID читает настройки напрямую; root выполняет ровно два разрешённых чтения с понижением прав до текущего console UID через non-interactive sudo. Чужой непривилегированный SSH-сеанс даёт unavailable/unsupported; смена владельца консоли во время чтения отклоняется. Данные сеанса не доказывают настройки других пользователей. Root daemon требует отдельной нативной квалификации. Фактическое поведение, MDM override и новые версии ОС требуют отдельной сверки.

MAC-010 всегда informational: версии и время двух известных XProtect package receipts и nullable сочетание CriticalUpdateInstall/ConfigDataInstall. Возраст receipt не доказывает устаревание движка; отсутствие receipt не доказывает отсутствие XProtect. Секреты, имена пользователей, пути исключений и сырой plist не передаются.

## Проверки Linux

Все LIN-проверки имеют subject=device и выполняют только чтение. Новые LIN-параметры опциональны в старой политике; Linux включается отдельным шаблоном. При любой активной LIN-проверке обязательна LIN-010.

| ID | Проверка | Объект | Режим по умолчанию |
|---|---|---|---|
| LIN-001 | Свободное место на root-разделе | device | assessed |
| LIN-002 | Шифрование block-backed root-раздела | device | assessed |
| LIN-003 | Состояние UFW/firewalld | device | informational |
| LIN-004 | Глобальные настройки sshd | device | informational |
| LIN-005 | APT periodic и unattended upgrade timer | device | informational |
| LIN-006 | AppArmor/SELinux | device | informational |
| LIN-007 | Secure Boot из EFI variable | device | assessed |
| LIN-008 | Подтверждённая синхронизация NTP | device | assessed |
| LIN-009 | Фиксированные параметры защиты ядра | device | informational |
| LIN-010 | Дистрибутив, версия, kernel и архитектура | device | informational |
| LIN-011 | Прямые члены sudo/wheel | device | informational |
| LIN-012 | Настройки хранения audit/journal | device | informational |

LIN-001 использует byte thresholds: warnFreeBytes не меньше criticalFreeBytes. LIN-002/007/008 оценивают только известное enabled и required; required=false означает not_applicable. Остальные LIN-проверки всегда informational. Ошибка/отказ/неизвестный формат означают unavailable, а не enabled=false или безопасное состояние. Отсутствие EFI, overlay/network root или неизвестная topology означают unsupported. LIN-002 охватывает только root volume и не подтверждает защиту прочих дисков/boot. `dm_crypt` не выдаётся за подтверждённый LUKS.

LIN-003 не охватывает произвольные nftables/iptables rules; LIN-004 не раскрывает пользовательские Match-блоки. LIN-005 не доказывает установку последних патчей; отсутствующие значения остаются null. LIN-006 считает профили без передачи имён/процессов. LIN-011 передаёт только count и признаки групп, без account names; sudoers, nested groups и эффективные права отдельно. LIN-012 описывает конфигурацию, не полноту/неизменность логов. Linux не выводит безопасное состояние из недоступного источника.

### Защита учётных данных WIN-025

WIN-025 читает RunAsPPL и UseLogonCredential в 64-bit HKLM. RunAsPPL отражает настройку (disabled, uefi_lock, without_uefi_lock, not_configured либо unknown), но не доказывает активную защиту. lsaProtectionRunning берётся отдельно из GetProcessInformation(ProcessProtectionLevelInfo) после проверки полного пути открытого процесса: LSA_LIGHT подтверждает true, NONE — false, отказ/другой уровень/неоднозначный процесс — null. Доступ ограничен PROCESS_QUERY_LIMITED_INFORMATION; память процесса, токены и секреты не читаются, привилегии не включаются.

wdigestUseLogonCredential отражает конфигурацию, а не наличие паролей в памяти: DWORD0/1 даёт false/true; читаемое отсутствие на Windows8.1+ даёт документированный default false. Отказ доступа, неизвестный тип или значение сохраняют null. Новая проверка первоначально квалифицируется только для native Windows x64; другие архитектуры возвращают unsupported. requireLsaProtection и requireWdigestDisabled по умолчанию true; по умолчанию режим informational. В assessed известное нарушение даёт critical даже при другом неизвестном факте; pass требует всех обязательных измерений, а отсутствие требований даёт unknown.


### Оценка диагностики устройств

При включении стандартной политики диагностические правила оцениваются по времени наблюдения. Неполный ответ, отсутствие поддерживаемого источника и отсутствие прав не дают pass. WIN-029 без записей и WIN-033 без истории дают unknown. WIN-032 без подходящих сертификатов, WIN-028 при выключенном Defender, явно отсутствующие батарея и настройка резервной копии дают not_applicable. Отказ диска даёт critical, остальные отклонения дают warning.

WIN-029 дополнительно показывает идентификатор KB последнего сбоя и число его повторов в серии до предыдущей успешной установки. Сохраняются только однозначно распознанные номера. Сам заголовок события в пакет не входит. Порог применяется ко всей серии.

WIN-032 при наличии boundCount использует ближайшую дату окончания среди привязанных сертификатов boundExpiry. Если срок заканчивается только у сертификата без подтверждённой привязки, результат unknown. Отсутствие видимой привязки не исключает использования сертификата. Прежняя форма без boundCount оценивается по earliestExpiry.

MAC-006 проверяет автоматический поиск и критические обновления. Явное отключение хотя бы одного даёт fail, для pass нужны оба подтверждения. MAC-011 и MAC-012 следуют правилам WIN-026 и WIN-027. MAC-013 учитывает последние известные даты успешных копий настроенных назначений Time Machine. Для каждого назначения берётся самая новая успешная копия. Если самая старая из них превышает maxDays, результат fail. При отсутствии других нарушений назначение без известной копии даёт unknown. В прежней форме без destinations доступна только общая дата. Проверка не подтверждает возможность восстановления. MAC-014 сравнивает до 250 пакетов верхнего уровня с minimumVersions по bundleId без учёта регистра. Версии сравниваются численно по компонентам с дополнением нулями. Отсутствие заданий или совпадений в полном списке даёт not_applicable. Неполный список или несопоставимая версия дают unknown, если не обнаружена устаревшая версия. MAC-015 учитывает только свежие локальные сведения о количестве рекомендованных обновлений Apple. Такое обновление может относиться к программе, а не к ОС. Каталог старше maxDays не подтверждает актуальность.
