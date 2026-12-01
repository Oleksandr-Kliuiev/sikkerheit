# Точечное чтение Entra: пять записей и исключения MFA — 2026-10-22

## Результат и границы

По прямому запросу владельца прочитаны актуальные метаданные пяти password-only записей и исходная конфигурация общей MFA-политики. Два прохода завершены **22 октября, 12:53 и 12:56 Europe/Oslo**. Это отдельная точечная диагностика, не новый collection run и не пересмотр сохранённого snapshot 12:29.

Подтверждена существенная причина unknown M365-003: общая политика **исключает роль Global Administrator целиком**. Сейчас это 6 пользователей, из них 5 включённых и 1 отключённый. Проблемная привилегированная запись дополнительно указана в excludeUsers, но уже входит в эти шесть: считать её седьмым исключением нельзя.

Никакие настройки Entra, credentials, grants, роли, группы, методы MFA или policy Sikkerheit не менялись. Graph выполнял только GET; штатное получение app-only OAuth token не является записью Graph. Jobs/Scheduler=false, policy v2 по-прежнему informational, collection run остаётся один. Все 27 существовавших контейнеров сохранили ID/StartedAt/status. Одноразовая диагностическая программа и её контейнер на VPS удалены.

## Назначение пяти записей

Получены displayName, даты создания, accountEnabled/userType, наличие лицензий и отметки синхронизации, jobTitle/department/companyName, manager, группы и прямые роли. Идентификаторы, UPN и группы с клиентскими названиями хранятся только в private evidence/CSV.

| Запись по displayName | Подтверждённые факты | Что можно заключить о назначении |
| --- | --- | --- |
| Obelix | Включена, Member, создана 20.03.2025, без assignedLicenses; прямой Global Administrator со scope `/`; отдельное исключение общей MFA-политики | Высокопривилегированная запись; аварийное/служебное назначение **не подтверждено** |
| Spamsjekk | Включена, Member, создана 11.02.2022, без assignedLicenses и прямых directory roles | Название похоже на проверку спама, но конкретный сервис/владелец не установлены |
| Alert | Включена, Member, создана 27.06.2025, без assignedLicenses и прямых directory roles | Название похоже на оповещения; использование и владелец не подтверждены |
| Møterom-1 | Включена, Member, создана 21.08.2019, без assignedLicenses и прямых directory roles | Название похоже на комнату; RoomMailbox/shared mailbox/Teams Rooms этим чтением не подтверждены |
| Testområde | Включена, создана 19.09.2014, userType=null, без assignedLicenses и прямых directory roles; UPN начинается G45… | Название означает тестовую область; старая техническая/ресурсная функция остаётся предположением |

У всех пяти manager GET вернул 404: заданная связь с руководителем не найдена. jobTitle/department/companyName пусты. Это не доказательство, что у записей нет ответственного в компании. Entra-поля не устанавливают владельца процесса и не показывают Exchange recipient type; доступ к почте/Exchange не добавлялся.

Свежий GET authentication/methods подтвердил прежние данные: у всех пяти возвращён только passwordAuthenticationMethod. Телефонные номера, recovery codes, сертификатные private keys и значения методов в отчёт не выгружались — сохранены только типы.

Для Obelix дополнительно проверены:

- per-user MFA=disabled;
- certificateUserIds пуст;
- tenant X509Certificate authentication configuration **disabled**;
- beta hardwareOathMethods вернул **0 назначенных методов**.

Таким образом, две ранее оговорённые альтернативы (native CBA и показанные этим beta API аппаратные OATH) текущими данными не подтверждаются. История входов/создания, внешний процесс автоматизации и фактическая попытка входа не проверялись. Не утверждается, что аппаратный токен вне данного API или иной внешний механизм невозможен.

## Откуда взялись шесть исключений

`Require multifactor authentication for all users`, ID `0e3b956a-c31d-4fea-9b45-1cadd92b8a0c`:

- state=enabled, includeUsers=[All], все приложения и client types, grant=mfa;
- excludeRoles=[Global Administrator, `62e90394-69f5-4237-9190-012177145e10`];
- excludeUsers содержит Obelix;
- excludeGroups пуст; описание политики null;
- created 20.03.2025 11:53:31 UTC, modified 20.03.2025 12:02:52 UTC.

Прочитаны все roleAssignments для этой исключённой роли: шесть прямых назначений пользователям, group principals среди них нет. Их identities точно совпали с union active/disabled Global Administrators из первого сбора. Точечное чтение не обнаружило ошибки подсчёта M365-003; проблема — в реальном исключении роли. Новое назначение Global Administrator также попадёт под исключение роли, пока конфигурация сохраняется.

| Исключённая запись (короткое имя) | Account enabled | Другой механизм, подтверждённый чтением |
| --- | --- | --- |
| asbjorn | true | per-user MFA=enforced |
| bjarte | true | per-user MFA=enforced |
| oleksandr | true | per-user MFA=disabled; среди прочитанных CA политик нет подходящего требования MFA |
| admin | true | per-user MFA=disabled; среди прочитанных CA политик нет подходящего требования MFA |
| obelix | true | per-user MFA=disabled; среди прочитанных CA политик нет подходящего требования MFA |
| HuntressMDRadmin | false | Отдельная CA policy Huntress MDR Admin нацелена на эту запись; она отключена, per-user state для неё не запрашивался |

Это шесть исключённых **объектов**, а не шесть активных пользователей без MFA. Состояние per-user MFA читается отдельно; оно не отражает все способы принуждения MFA. [Microsoft о per-user states](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userstates).

## Другие политики и фактический охват

Получен текущий полный список **5 CA policies** и сопоставлен с тремя исходными MFA policies. Их conditions/grantControls/state совпали между индивидуальным GET и inventory в этом проходе; чтение Graph не является единой транзакцией.

- **Huntress MDR Admin** (`bb644252-5d13-44db-ae32-6bb455e85be7`) требует MFA только для отключённой Huntress-записи. Пять активных GA она не покрывает.
- **Krever Passkeys for M365 login** (`16205996-a0e3-4d9a-ba94-0d4d3bc1bcea`) требует Phishing-resistant MFA для группы **Passkey brukere**. В группе **0 transitive members**. Поэтому сейчас она не даёт альтернативного покрытия этим администраторам. В ней также исключено named location; его адреса не запрашивались, поскольку пустая группа уже определяет отсутствие охвата.
- **Block legacy authentication** — блокировка legacy clients, не замена MFA для modern sign-in.
- **[HUNTRESS] Block - Confirmed Adversary Infrastructure** — блокировка по расположениям, не требование MFA. Её вспомогательные группы/сетевые адреса не раскрывались.
- Общая политика MFA — описанное выше исключение роли GA.

Четыре непривилегированные password-only записи **включены** в область общей MFA policy: они не входят в шесть GA/direct exclusions. Отсутствие зарегистрированных методов у них не означает, что modern sign-in успешно пройдёт без MFA. Практическая регистрация/вход и поведение технических клиентов остаются непроверенными.

У трёх активных GA без альтернативного per-user enforcement не подтверждено tenant-wide требование MFA этими CA policies. При этом нельзя говорить «MFA никогда не запрашивается»: Microsoft отдельно требует MFA для определённых административных приложений и операций. Это может сосуществовать с найденным пробелом и не закрывает все сценарии входа. [Microsoft: mandatory MFA scope](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-mandatory-multifactor-authentication).

## Что осталось неизвестным и следующий шаг

1. Кто отвечает за Obelix, используется ли она для аварийного доступа или автоматизации. Реальные данные об отсутствии метода и исключении усиливают приоритет разбора, но не устанавливают назначение записи.
2. Почему общая MFA policy исключает **всех** Global Administrators. В её описании нет причины; из метаданных нельзя установить автора решения. Время создания Obelix совпадает с днём настройки policy, однако это не доказательство аварийного назначения.
3. Кто использует четыре остальные записи, нужны ли им вход/лицензии и какой у них mailbox/resource type. Для этого нужны сведения о внутренних сервисах/Exchange, которых в этом Entra чтении нет.
4. План защиты администраторов и отдельной схемы аварийного доступа нужно подготовить до изменений. Не удалять исключения/роли вслепую и не признавать все шесть обоснованными аварийными аккаунтами.
5. Для аудита автора/последнего реального использования нужны отдельные источники истории. AuditLog.Read.All не запрашивался, audit/sign-in logs не читались, с людьми внешние сообщения не отправлялись.

Режим оценки остаётся informational. Для M365-003 сохраняется корректный **unknown/enforcement_unconfirmed** по прежней политике; точечное чтение объясняет его причину, но не меняет правило или assessment rows. Полный restore/replay gate этой работой не закрывается.

## Как выполнено и что сохранено

Добавлены `tools/pilot/EntraFocusedRead.cs` и `run_entra_focused_read.py`: fixed company tenant/client/target IDs, Graph GET allowlist для v1.0 и точных beta authentication paths, origin/path validation pagination, bounded calls/response/time/retries. Использованы прежние read-only grants; никаких новых dependencies или image builds. Диагностика собрана локальным SDK с reference на exact candidate02 DLL. На VPS запускалась в disposable read-only контейнере с UID 1654, cap-drop ALL/no-new-privileges/core=0, без опубликованных портов, БД, journal/config/owner/recovery mounts. Из секретов смонтированы только существующие Graph certificate/password read-only. Access tokens оставались в памяти; Docker logging отключён, stdout сохранён в private evidence.

Первый проход: 33 GET; уточнение роли/охвата: 89 GET (79 HTTP 200 и 10 ожидаемых manager 404). Все core user/policy/role/group/authentication reads успешны; 403 и выдачи новых прав не было. В обоих проходах контейнер/temporary diagnostic files удалены, 27 прежних containers ID/StartedAt/status сохранены.

Финальный read-only SQL подтвердил **ту же policy v2/configuration**, 1 run, 0 findings, 0 queued/running jobs; Jobs/Scheduler=false. Private config SHA-256 `9bf42035558b981db474a4164383d18f407b02f04f6fd5a1accff72f86209ca7` и Caddy SHA-256 `015f466f9808d30e4abec6580610d54178762975229ac8b4422fbba517174207` совпали с deployment baseline. Production файлы/ресурсы не менялись; новые исходники/протокол находятся только в локальном workspace.

Private evidence `.dev/company-entra-focused-20261022/` (0700/0600): initial/live.private.json, role-exclusion-resolution/live.private.json, summary.json, final-preservation.json, accounts.private.csv/exclusions.private.csv и build receipts. CSV содержат полные адреса/назначения, не коммитить и не публиковать. Пройдены фактические Graph reads, dedup/identity/source-count checks, local build и syntax/source-text/whitespace checks; unit/integration suites не запускались.
