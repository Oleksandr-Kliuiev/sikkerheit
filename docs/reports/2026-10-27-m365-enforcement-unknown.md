# M365-003: почему остаётся unknown и как проверить вход

Последующее выполнение: [три What If, журналы и подтверждённый гостевой вход oleksandr в18:58](2026-10-27-m365-whatif-chrome.md). Владелец исправил время18:48→18:58 и подтвердил сопоставление: пароль принят, SharePoint доступен без MFA challenge, все5CA Not Applied. Пробел в этом сценарии подтверждён; автоматический статус unknown сохранён. В последующем протоколе указаны оставшиеся шаги к pass. Ниже сохранён первоначальный read-only разбор и предложенная матрица; не все её сценарии исполнены.


27 октября 2026 года выполнен read-only разбор после candidate13. Настройки Entra, принятый baseline v4 и срок пилота не изменялись.

## Подтверждённая причина

Последний штатный run завершён **27октября14:00:17 Europe/Oslo**. M365-003 собран успешно (`collected`), conditional_access/security_defaults/per_user_mfa — available. Текущая оценка: `unknown`, `reasonCode=enforcement_unconfirmed`, explanation=`m365-003.unknown.scope_review`; arguments:excludedRoles=1,emptyGroups=1,unresolvedGroups=0. Это не отказ API или недостающие права чтения конфигурации.

Отдельный текущий проход **14:56:06Осло**:17Graph GET/17HTTP200,6пользовательских объектов,1группа,полный inventory5CA policies,прямые назначения исключённой роли и per-user MFA активных записей. Все пять conditions/grantControls/state/displayName/id совпали с [точечным чтением22октября](2026-10-22-company-entra-focused-read.md); метаданные OData исключены из сравнения. Graph не даёт единой транзакции этих endpoints, поэтому временные границы чтения сохранены приватно.

| Механизм | Текущее состояние | Почему не подтверждает общий охват |
| --- | --- | --- |
| Security Defaults | disabled по штатному сбору14:00 | Этот путь положительного результата отсутствует |
| Require multifactor authentication for all users | enabled,all users/all apps/all client types,grant=mfa; исключена **вся роль Global Administrator**, дополнительно один из её пользователей | Реальное исключение роли охватывает6объектов:5active/1disabled. Отдельное excludeUsers дублирует одного участника; седьмого объекта нет |
| Huntress MDR Admin | enabled,grant=mfa;includeUsers содержит одну отключённую Huntress-запись | Не покрывает5активных GA |
| Krever Passkeys for M365 login | enabled,Phishing-resistant MFA;только группа Passkey brukere | В группе0transitive members. Дополнительно исключено одно named location, его IP/адреса этим проходом не читались |
| Две block policies | Block legacy authentication и [HUNTRESS] Block - Confirmed Adversary Infrastructure | Блокировка отдельных клиентов/расположений не является общим требованием MFA для modern sign-in |
| Per-user MFA | Для11применимых пользователей по сбору:2enforced/9disabled/0enabled/0unknown | Не подтверждает принуждение для всех. Точечные GET подтвердили2enforced и3disabled у5активных исключённых GA |

Per-user `disabled` **не означает отсутствие MFA** при действующей Conditional Access: CA не меняет это поле. Исключение пользователя или роли имеет приоритет над включением в рамках одной CA policy. [Microsoft:per-user states](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userstates), [область CA и исключения](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-users-groups).

Индивидуальная матрица6объектов с identities,типами зарегистрированных методов и статусом per-user сохранена только в `.dev/m365-enforcement-review-20261027/accounts.private.json`. У двух активных GA есть подтверждённый per-user enforced; у трёх других существующие CA/per-user настройки не дают подтверждения принуждения. Это приоритет проверки, а не утверждение об успешном входе только с паролем.

Зарегистрированные Authenticator/Windows Hello/passkey показывают возможность использования метода, но не обязательность его предъявления каждому ресурсу. Отдельное обязательное MFA Microsoft для Azure/Entra/Intune/M365 admin portals может потребовать MFA даже при исключении из пользовательской CA policy. Его наличие в конкретном tenant/сеансе этим чтением не подтверждалось; область такого требования не равна всем приложениям. Поэтому одного успешного MFA-входа в админ-портал недостаточно для общего вывода. [Microsoft:mandatory MFA scope](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-mandatory-multifactor-authentication).

## Ограничение текущего оценщика

[M365Rules.MfaEnforcement/IsUnconditional](../../src/Sikkerheit.Host/Assessment/Rules.cs) принимает один из трёх путей:Security Defaults,одна enabled безусловная CA policy полного охвата с допустимыми исключениями/controls,либо per-user enforced для всего применимого набора. [MfaScopeDiagnostics](../../src/Sikkerheit.Host/Assessment/MfaScopeDiagnostics.cs) затем уточняет причину unknown наличием исключённой привилегированной роли/пустой группы.

Оценщик не является полным движком Entra: он не доказывает совокупное покрытие несколькими условными CA policies и индивидуальным per-user MFA по всем пользователям/ресурсам/сценариям, не использует sign-in logs или What If. В данном случае ограничение существенно, но исходный пробел не выдуман:3активных GA не имеют подтверждённой альтернативы среди прочитанных CA/per-user механизмов.

## Конкретная проверка без изменения Entra

1. **Матрица What If.** Три активных GA с неподтверждённым принуждением — первые объекты; один из GA с per-user enforced и обычный пользователь под общей MFA policy — контроль. Для каждого:реальные resource application IDs Exchange Online/SharePoint Online или другого рабочего приложения,отдельно admin portal;browser и фактически используемый desktop client;фактическая платформа/тип устройства;обычное рабочее и внешнее расположение. Нужные device/risk/location значения брать из реального сценария, не подставлять произвольные IP. Сохранять applied/not applied/not evaluated,reason,grant/authentication strength и время. Report-only policy не считать принуждением. What If не проверяет все сервисные зависимости и не доказывает реальный результат входа. [Microsoft:What If](https://learn.microsoft.com/en-us/entra/identity/conditional-access/what-if-tool).
2. **Существующие sign-in logs.** Через Entra ID → Monitoring & health → Sign-in logs,с фильтром на эти аккаунты/ресурсы/время;проверить Conditional Access и Authentication Details:источник требования,применённые политики,выполненный метод,результат,использование ранее полученного MFA claim. Не делать вывод только по `authenticationRequirement` или наличию/отсутствию нового запроса Authenticator. Для фиксации события нужны timestamp,request/correlation ID,resource/client,источник MFA и детали удовлетворения требования. [Microsoft:интерпретация MFA events](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-reporting).
3. **Если подходящих событий нет — контролируемый вход с владельцем аккаунта.** Отдельный чистый браузерный контекст,согласованное рабочее приложение и обычный клиент;не завершать текущие рабочие/аварийные сессии и не сбрасывать методы/пароли ради опыта. Проверить,требуется ли MFA,блокируется ли доступ при невыполненном требовании,затем сверить соответствующее событие. Фактическое испытание входа в этой работе не выполнялось.
4. **Зафиксировать интерпретацию.** Подтверждённое per-scenario покрытие — отдельное доказательство,оно само не меняет правила M365-003. Если полный согласованный охват реализован комбинацией политик/альтернатив,для автоматического pass нужна отдельная доработка Sikkerheit с явной моделью охвата и тестами. Простой перевод unknown в pass по одному удачному входу или ослабление baseline недопустимы.

What If можно выполнить в существующей административной сессии. Официальный `POST /v1.0/identity/conditionalAccess/evaluate` является симуляцией,а не изменением policy;ему достаточно уже имеющегося у Graph Reader **Policy.Read.All**,расширять grants для этого не требуется. Этот endpoint в текущем проходе не вызывался:сценарные параметры и реальные resource/client/location должны быть согласованы и зафиксированы. [Microsoft Graph:What If evaluate/permissions](https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-evaluate?view=graph-rest-1.0).

Для чтения sign-in logs в интерфейсе используется существующая подходящая роль пользователя;для CA details нужны права чтения CA. В существующем app-only токене6прежних read-only permissions,**AuditLog.Read.All отсутствует**. Поэтому регулярный сбор не читает события входов. Если позднее понадобится именно серверная автоматизация журналов,потребуется отдельное согласование AuditLog.Read.All,ограничений периода/объёма/хранения и реализации collector;для ручной проверки через текущую административную сессию новый app grant не нужен. [Microsoft Graph:list signIns](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0).

## Сохранность и остаток

Настройки CA,группы/роли,Security Defaults,per-user MFA,методы/credentials и grants не записывались. Принятая policyv4/full canonical hash `b8686515967ee8bfa38b04ab63e52f4178f224066608fa086edde45e428c4d15`,candidate13,10runs/630Graph facts/126assessed rows,8findings и cutoff5ноября09:30Осло сохранены. Новый штатный collection run,report,job или deployment не создавались. Все29существовавших контейнеров сохранились;disposable diagnostic и временные файлы удалены. Graph access token остался только в памяти.

Приватно `.dev/m365-enforcement-review-20261027/`:DB readback,source/build и exact-DLL references,live raw GET evidence/receipt,матрица6объектов,summary и финальная сохранность. Production source/schema/tests не менялись,регрессионные suites не запускались:выполнены сборка изолированной диагностики,17фактических GET,сверка policies с22октября и baseline/readback.

**Результат:**unknown объяснён и остаётся корректным. Первые следующие проверки — What If и sign-in evidence трёх неподтверждённых активных GA с контрольными пользователями. Удалять исключение роли,включать Security Defaults,массово переключать per-user MFA или наполнять passkey group только ради зелёного результата этим протоколом не предлагается и не разрешается.
