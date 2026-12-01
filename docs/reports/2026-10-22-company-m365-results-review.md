# Сверка шести проверок первого M365 сбора — 2026-10-22

Последующее [точечное чтение Entra](2026-10-22-company-entra-focused-read.md) раскрыло identities/exclusion mechanisms и альтернативное MFA coverage; исходный run/policy/assessment не менялись. Неизвестное назначение записей не выдано за подтверждённые служебные/аварийные исключения.

## Область и метод

Проанализирован только первый run `01a16320-152e-7985-bb6f-f207aeda9bd7` от **22 октября, 12:29 Europe/Oslo**, policy v2, 63 graph observations. Read-only repeatable-read snapshot БД подтвердил одну collection run, отсутствие pending jobs и все шесть режимов informational; Jobs/Scheduler=false. Новый сбор, изменения Microsoft 365, политики, grants и findings не выполнялись.

Для сверки использована **настоящая RuleEngine DLL из точного candidate02**, не переписанная имитация правил. Hash обеих DLL совпал с файлами работающего контейнера VPS:

- Sikkerheit.Host.dll: `4fd9fb90aaf56c7f12201b0aa669e93fbbd762c5291704b2d767a223e54a4c93`.
- Sikkerheit.Contracts.dll: `39429c025d353ee8fb953c27967c9ba87d3448cbf07363b85ae461d071fe1173`.

Библиотеки извлечены из уже имеющегося image без запуска сервиса/сети. Локальный console evaluator вызвал чистую RuleEngine.Evaluate, меняя assessmentMode на assessed **только в памяти**. Все 63 explanation/arguments совпали с сохранёнными informational assessments. Source hashes Rules.cs, RoleNames.cs и M365Collector.cs совпали с immutable candidate02 на VPS. Независимые проверки связности подтвердили одинаковые методы активных администраторов в M365-001/002 и точное совпадение Global Administrator identities в M365-002/005.

Это предварительная оценка фактов, а не сохранённые результаты assessed. Успешное получение Graph данных не доказывает полноту всех возможных механизмов аутентификации или практическое поведение входа.

## Итог

| Проверка | Что получено | Предварительная оценка по policy v2 |
| --- | --- | --- |
| M365-001 — зарегистрированные методы MFA пользователей | 52 записи: 11 применимых, 33 активных гостя, 8 отключённых | 6 pass, 5 fail warning, 41 not_applicable |
| M365-002 — методы MFA привилегированных пользователей | 7 записей, 5 активных и 2 отключённых | 4 pass, 1 fail critical, 2 not_applicable |
| M365-003 — требование MFA | Security Defaults disabled; 3 enabled MFA CA policies; общая имеет 6 исключений вне Sikkerheit policy | unknown/enforcement_unconfirmed |
| M365-004 — блокировка legacy authentication | 1 enabled block policy, все пользователи/приложения, оба legacy client types, без дополнительных условий/исключений | pass |
| M365-005 — число Global Administrator | 5 активных при диапазоне 2–4; отдельно 1 отключённая запись с ролью; unresolved groups=0 | fail warning |
| M365-006 — самостоятельное согласие на приложения | microsoft-user-default-recommended и microsoft-user-default-allow-consent-apps; в allowlist только microsoft-user-default-low | fail warning из-за recommended вне allowlist |

Всего по 63 парам subject/check: **11 pass, 8 fail (7 warning + 1 critical), 1 unknown, 43 not_applicable**. Одно лицо может дать несколько срабатываний: привилегированная запись без метода MFA входит и в M365-001, и в M365-002. Это не восемь разных пользователей/инцидентов. В работающем портале остаётся 0 findings, поскольку режим informational не менялся.

## Что требует уточнения

### M365-001/002: методы и назначение записей

Пять активных записей имеют только password в собранном methodKinds. Одна из них имеет активную роль Global Administrator. Их идентификаторы и методы сохранены только в private CSV/evidence, не в tracked отчёте. Владелец ответил **«я не знаю»** о назначении критической записи и остальных четырёх; подтверждённых сервисных/ресурсных/аварийных исключений нет.

Нужно установить владельца/назначение каждой записи, нужен ли интерактивный вход, действительно ли отсутствует MFA или используется не покрытый сбором способ. По имени почтового ящика это не устанавливается. Три включённые записи имеют userType=null; текущее правило трактует null как Member, включая одну из пяти проблемных. Это дополнительный предмет сверки, а не подтверждение service-account типа.

Текущий v1.0 collector не подтверждает аппаратный OATH через beta и сертификатную CBA как индивидуальный метод в этом evidence. Поэтому формулировка — «метод MFA не обнаружен сбором», а не безусловное «вход возможен только с паролем». Зарегистрированный метод также не доказывает, что он разрешён tenant authentication methods policy и реально требуется при входе. [Microsoft Graph: поддержка и ограничения методов](https://learn.microsoft.com/en-us/graph/api/resources/authenticationmethods-overview?view=graph-rest-1.0).

phoneMethodsAccepted=true, но ни один из шести положительных пользователей не проходит только за счёт телефона: у каждого есть иной принимаемый правилом метод. Изменение этого параметра на false не убрало бы обнаруженные пять отклонений. Требование именно phishing-resistant MFA текущая M365-001/002 не проверяет.

Не добавлять неизвестные записи в excludedUserIds автоматически. Этот список меняет применимость M365-001 и допустимость CA exclusions; M365-002 продолжает проверять администраторов даже при исключении. Если критическая запись аварийная, это само по себе не доказывает достаточную защиту; Microsoft описывает независимую сильную аутентификацию и отдельную проверку аварийного доступа. [Рекомендации Microsoft](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).

### M365-003: охват условным доступом

- Policy `bb644252-5d13-44db-ae32-6bb455e85be7`: enabled, MFA/all apps, но allUsers=false.
- Policy `16205996-a0e3-4d9a-ba94-0d4d3bc1bcea`: enabled authentication strength requiring MFA, но allUsers=false и условие locations_other.
- Policy `0e3b956a-c31d-4fea-9b45-1cadd92b8a0c`: enabled, MFA/all users/all apps/all client types, без условий, **excludedUsersOutsidePolicy=6**. В Sikkerheit excludedUserIds пуст.
- Во всех трёх unresolvedExclusions=0; неизвестность вызвана охватом/неподтверждёнными исключениями, а не отказом Graph.

Нормализованный snapshot хранит количество исключений, но **не их identities, причины, исходные include groups/roles или названия CA policies**. По первому сбору нельзя назвать этих шестерых, доказать, что все они активные Member, или что остальные две политики их покрывают. Для этого нужен отдельный точечный read-only просмотр CA конфигурации и сопоставление пользователей/групп; при необходимости — контролируемый What If/проверка реального входа с владельцем. Новые права AuditLog.Read.All и сбор sign-in activity в этой работе не включались.

Per-user MFA: 2 enforced, 9 disabled, 0 enabled/unknown; сумма 11 совпадает с применимыми M365-001. **9 disabled не означает 9 пользователей без MFA:** Conditional Access не меняет per-user MFA state. Нельзя устранять эту цифру массовым переключением per-user MFA. [Разъяснение Microsoft](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userstates).

### M365-004: подтверждённая конфигурация с ограниченными выводами

Policy `5a792fb6-7cfc-40ea-8113-9d543d503b92` удовлетворяет всем условиям текущего правила: enabled/all users/all apps, Exchange ActiveSync+other clients, conditions=[], исключений вне policy=0, unresolved=0. Перевод в assessed выглядит обоснованным после обычного подтверждения владельцем. Отдельного доказательства отключения SMTP AUTH по tenant/mailbox, отсутствия app passwords и эксплуатационных проверок протоколов этот сбор не содержит.

### M365-005: пять активных глобальных администраторов

Количество согласуется с role evidence; unresolvedGroupAssignments=0 и uncoveredRoleTemplateIds=[] в рамках текущего каталога. Это расхождение с **текущим порогом Sikkerheit 2–4**, а не универсальное доказательство ненужности пятой роли. Нужно установить назначение всех пяти и основания постоянных прав, отличить аварийный доступ от рабочих пользователей/интеграций. Отключённая запись с Global Administrator не входит в число пяти, но сохранённая роль требует отдельного решения. Автоматическое удаление роли или отключение записи не выполнялось.

### M365-006: выбор допустимой политики consent

Legacy/unrestricted consent не найден. Предупреждение вызывает microsoft-user-default-recommended, отсутствующая в строгом allowlist Sikkerheit. Mail-client policy текущим правилом принимается отдельно.

Microsoft действительно предлагает динамическую управляемую recommended policy; поэтому это **несовпадение выбранного baseline**, а не признак заражения или неправильного названия Microsoft. До assessed нужно осознанно выбрать: принять managed policy в Sikkerheit либо сохранить более строгую политику verified publisher/low impact. Изменять tenant для устранения предупреждения без решения владельца не следует. [Microsoft: managed consent policies](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-app-consent-policies), [варианты и ограничения consent](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-user-consent). Существующие app grants это правило не инвентаризует.

## Приоритет и готовность оценки

1. Атрибутировать привилегированную password-only запись и подтвердить её способы защиты. Это первый приоритет; личность/назначение владельцем пока не подтверждены.
2. Сопоставить шесть CA exclusions с назначением и альтернативным покрытием; до этого M365-003 должен оставаться unknown при тех же фактах.
3. Атрибутировать четыре остальные password-only записи, подтвердить service/resource сценарии и допустимость документированных исключений.
4. Согласовать число постоянных Global Administrator и судьбу отключённого назначения.
5. Выбрать baseline consent. M365-004 — наиболее готовая проверка для первого перевода в assessed.

Наличие отклонений не требует сначала устранить всё до включения оценки. Нужно подтвердить корректность интерпретации, порогов и исключений, затем отдельно разрешить сохранение новой policy. В этой работе оценка/расписание/внешние уведомления не включались. Эти результаты не закрывают отдельный full restore/replay/DP gate.

## Файлы и проверки

Добавлен read-only helper `tools/pilot/read_company_results.py`. Evidence 0700/0600: `.dev/company-m365-result-review-20261022/` — facts.private.json, preview.private.json, review-summary.json, runtime-libraries.json/runtime-hashes-confirmed.json, deviations.private.csv и owner-clarifications.json. Частный evaluator Review.cs и временный SDK project не являются production компонентами; пакетных sources/зависимостей не добавлено, production сервис не запускался локально.

Проведены 63 настоящих rule evaluations, сравнение explanations/arguments и связности identities/методов, hash-сверка DLL/source, syntax/source-text/whitespace checks. База и M365 только читались; отдельные unit/integration suites не запускались. Результаты относятся к snapshot 12:29 и не объявляются новым состоянием tenant.
