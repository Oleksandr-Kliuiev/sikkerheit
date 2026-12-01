# M365-003: What If и журналы входов через Chrome

27 октября 2026 года по запросу владельца выполнены три What If и просмотр доступных sign-in logs через **его Chrome**, под существующей административной сессией нужного company tenant. Продолжение [разбора unknown](2026-10-27-m365-enforcement-unknown.md). Настройки Entra, baseline v4 и срок пилота не изменялись.

## Выполненные What If

Использован Microsoft Entra admin center → Conditional Access → Policies → What if. После зависшей первоначальной загрузки новый React What If открылся при обычном reload. Симуляции запускались кнопкой What if; страницы изменения policies не открывались.

Один воспроизводимый сценарий для каждого из трёх аккаунтов:

- Resource:**Office 365 SharePoint Online**, application ID `00000003-0000-0ff1-ce00-000000000000`, выбран в реальном resource picker.
- Device platform:**macOS**; client app:**Browser**; country:**Norway**.
- IP взят из существующего входа владельца27 октября08:08:25 Осло. Точное значение сохранено только приватно. Для остальных двух identities это модель того же сценария, не доказательство их фактического устройства или расположения.
- Risk, authentication flow и device filters оставлены незаданными. Не утверждается проверка всех значений этих условий или всех местоположений.

| Identity по запросу владельца | Policies that will apply | Policies that will not apply |
| --- | --- | --- |
| oleksandr | 0 | 5 |
| admin | 0 | 5 |
| obelix | 0 | 5 |

Для каждого результата проверены обе вкладки, окончание загрузки и причины всех5 политик:

| CA policy | Причина неприменения |
| --- | --- |
| Huntress MDR Admin | Users and groups |
| Krever Passkeys for M365 login | Users and groups |
| Require multifactor authentication for all users | Users and groups |
| Block legacy authentication | Client app |
| [HUNTRESS] Block - Confirmed Adversary Infrastructure | Location |

Таким образом, для **этого сценария** общий MFA/Passkey CA control не применяется ко всем трём identities. Это согласуется с отдельно прочитанными исключением роли GA и пустой passkey group. What If показывает первую не прошедшую область policy, а не все возможные причины. Classic policies инструмент явно не оценивает; Security Defaults, per-user MFA, обязательное MFA ресурса и существующий MFA claim не становятся проверенными только из-за списка CA. Симуляция не является фактическим входом. [Microsoft:границы What If](https://learn.microsoft.com/en-us/entra/identity/conditional-access/what-if-tool).

Другие ресурсы, Windows/desktop client, другой IP/страна и конкретные risk/device combinations в этом проходе не симулировались. Результат нельзя обобщать на все возможные sign-in contexts.

## Доступные события входов

В Chrome открыт Conditional Access → Sign-in logs, tenant Vardahei IT. Права существующей сессии позволили читать Basic info, Authentication Details и Conditional Access. Новые application permissions, включая AuditLog.Read.All, не добавлялись. Даты в UI — **Local**, для этой сессии Europe/Oslo.

| Identity | Что проверено | Результат |
| --- | --- | --- |
| oleksandr | Месячная интерактивная выборка:просмотрены50 загруженных строк; неинтерактивная за7 дней:50 загруженных групп, агрегация24 ч. Списки не исчерпаны; детально проверены2 события | Существующие успешные события с сообщением об удовлетворении MFA через token claim. MFA CA policies в этих событиях Not Applied |
| admin | Интерактивные за7 дней, точный Username с дополнительным совпадающим displayName filter | **0**, No sign-ins found/Done loading |
| admin | Неинтерактивные за1 месяц, точный Username | **0**, No sign-ins found/Done loading |
| obelix | Интерактивные и неинтерактивные за7 дней, точный Username | В обоих случаях **0**, No sign-ins found |

Месячная интерактивная выборка admin не принята как полная:при Load more интерфейс вернул **Something went wrong. Please retry.** После этого использован более узкий семидневный период, который завершился. Пустой список с Load more не выдавался за отсутствие событий. Семидневный период покрывает текущий пилот с22 октября, но не заменяет всю историю. Отсутствие событий не доказывает ни защиту аккаунта, ни возможность входа без MFA.

### Два проверенных события oleksandr

1. **27 октября13:51:39 Осло**, interactive, **Sikkerheit Portal (VPS test)**, Browser. Status=Success, Authentication requirement=Single-factor authentication. Одновременно Basic info сообщает **MFA requirement satisfied by claim in the token**. В Authentication Details:Previously satisfied, true, First factor requirement satisfied by claim in the token; session lifetime policy — Remember multifactor authentication. Отдельный свежий MFA challenge этим событием не подтверждается. Все5 CA policies, включая общую MFA, Not Applied.
2. **27 октября14:17:05 Осло**, non-interactive, **Microsoft Office → Microsoft Exchange Online Protection**, Mobile Apps and Desktop clients. Раскрыта отдельная строка внутри24 часовой группы; 01:00 в заголовке группы не использовано как время самого события. Status=Success, Authentication requirement=Single-factor authentication, Additional Details=**MFA requirement satisfied by claim in the token**. Authentication Details:No Authentication Details. Все5 CA policies также Not Applied.

Request/correlation IDs, UPN, IP и исходные AX/screenshot доказательства сохранены приватно. Эти события показывают принятие существующего MFA claim; они не устанавливают, каким первичным методом и когда он был получен, или потребовал бы ресурс MFA в чистом сеансе без такого claim. Нельзя объявлять их доказанным password-only входом по одной колонке Single-factor. [Microsoft:интерпретация MFA events и token claims](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-reporting).

## Промежуточный вывод до гостевого теста

**Пробел CA-покрытия подтверждён симуляцией трёх аккаунтов в выбранном сценарии.** Логи владельца согласуются с отсутствием применённых MFA CA policies, но содержат признак ранее удовлетворённого MFA. Для admin/obelix свежих событий в проверенных окнах нет. Статус M365-003 остаётся **unknown/enforcement_unconfirmed**; результат не переключался.

Следующее фактическое доказательство потребует контролируемого входа владельцем соответствующего аккаунта в согласованное рабочее приложение из отдельного чистого контекста, без отзыва текущих сессий/сброса credentials/методов. Сверять надо само событие и источник требования. Для admin/obelix только такой вход или подходящее найденное историческое событие даст поведенческое подтверждение. Для расширения границ What If нужны отдельные явно заданные resource/client/location сценарии. Эти испытания текущим просмотром не выполнялись.

## Последующая проверка гостевого входа oleksandr

Владелец сообщил о входе в SharePoint из гостевого окна Chrome: пароль запрашивался, MFA prompt не было. В последующем сообщении он **подтвердил, что найденная цепочка принадлежит его тесту, и исправил время18:48 на18:58** по часам Mac. Корреляция с гостевым входом подтверждена владельцем. Гостевой контекст и отсутствие prompt наблюдал владелец; агент проверил связанные события в Entra через его обычную административную Chrome-сессию.

В интерактивной выборке точного UPN за последние24 часа, Show dates=Local, после обновления обнаружен отдельный успешный вход **SharePoint27 октября18:58:36 Осло**. Basic info: Single-factor authentication, Browser, правильные identity/resource tenant, отдельный Session ID. Сообщения `MFA requirement satisfied by claim in the token` в Basic info этого события нет. Все5 CA policies — Not Applied. Authentication Details при первом чтении и повторном открытии после обработки журнала: **No Authentication Details**; наличие session lifetime policy `Remember multifactor authentication` само по себе не доказывает выполненный MFA.

После последнего Refresh загрузились15 строк/Done loading, в том числе начальный SharePoint event **18:58:12** с **тем же Session ID**, что и успешный18:58:36. В Basic info: Interrupted/50140; Additional Details объясняет штатный вопрос, оставаться ли signed in. В Authentication Details ровно один шаг: **Password / Password in the cloud / true / Correct password**. Таким образом, пароль независимо подтверждён журналом в этой цепочке; показанных MFA steps нет. У финального success-события детализация остаётся пустой, что не противоречит наличию шага пароля в начальном событии. Старый общий banner `Something went wrong` остаётся на странице; итоговый список загрузился, а результаты здесь относятся к прочитанным конкретным карточкам, не к гарантии полноты всего tenant log.

После исправления времени владельцем цепочка18:58:12–18:58:36 считается **сопоставленным контрольным гостевым входом**. Совместно пользовательское наблюдение и журнал подтверждают: в этом сценарии oleksandr получил доступ к SharePoint после ввода пароля без MFA challenge. Это фактический контрпример всеобщему принуждению MFA в принятом охвате. Вывод не распространяется на все ресурсы/условия или на admin/obelix; прежние события с MFA claim остаются отдельными и ему не противоречат.

События OfficeHome18:50:28/SharePoint18:51:23 относятся к другой сессии и могли появиться при подготовительном открытии SharePoint в обычном Chrome. У них есть сообщение об удовлетворении MFA через token claim; они исключены из доказательства чистого гостевого входа. Сопутствующий Shell18:58:40 содержит `First factor requirement satisfied by claim in the token`; это сообщение о первом факторе, а не доказательство MFA.

Предшествующая read-only сверка VPS: полная policy v4, runtime candidate13, история/findings и cutoff **5 ноября09:30 Осло** с активным timer сохранены. При фиксации подтверждения владельца новых внешних запросов/записей не выполнялось. M365-003 в приложении остаётся unknown/enforcement_unconfirmed. Код, настройки Entra, baseline и срок пилота не менялись; тестовые suites не запускались. Приватные исходные AX/PNG, пользовательское наблюдение, подтверждение корреляции и результат сверки — `.dev/m365-clean-signin-20261027/`. Пустая детализация финального события не выдана за отсутствие шага пароля, найденного в начальном.

### Что осталось для закрытия M365-003

**Разбор причины и подтверждение пробела для oleksandr завершены; исправление охвата и автоматический pass ещё не выполнены.** Повторять этот исходный тест или проверять все оставшиеся аккаунты, чтобы доказать сам факт пробела, уже не требуется.

1. **Согласовать конкретное исправление Entra.** В текущей общей MFA policy исключены вся роль Global Administrator и отдельно obelix. Нужно обеспечить обязательное MFA для применимого набора, включая oleksandr/admin/obelix: устранить непокрытые исключения либо покрыть их действующим альтернативным механизмом. Аварийные аккаунты и восстановление доступа разобрать отдельно до применения; менять accepted baseline/excludedUserIds автоматически нельзя. Пустую passkey group не обязательно наполнять для M365-003, если полный охват достигается общей MFA policy; требование регистрации phishing-resistant метода у администраторов относится отдельно к M365-002. Предпочтителен понятный общий CA-охват, а не массовое переключение legacy per-user MFA. Microsoft рекомендует базовую policy All users/All resources с требованием MFA; сначала проверяют impact/report-only, затем включают. [Microsoft: MFA для всех пользователей](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-mfa-strength). Изменения Entra этим протоколом не разрешены и не применены.
2. **Принять поведение после исправления.** Повторить What If для трёх аккаунтов в согласованных рабочих сценариях; затем контролируемые чистые входы с владельцами и сверка источника требования/Authentication Details/CA. Проверить, что без выполнения требуемого MFA доступ не выдаётся, а после выполнения — выдаётся. Не использовать прежний claim как доказательство нового challenge. Сценарная матрица зависит от выбранных условий/альтернатив; What If не заменяет реальный вход и не проверяет все зависимости сервисов. [Microsoft: границы What If](https://learn.microsoft.com/en-us/entra/identity/conditional-access/what-if-tool). Контрольный обычный пользователь и уже enforced администратор полезны для проверки сохранности прежнего охвата.
3. **Получить автоматический результат Sikkerheit и проверить доставку.** Нужен свежий штатный Graph collection после изменения конфигурации, оценка M365-003, корректное закрытие/обновление finding без дублей и согласованное представление в портале/HTML/CSV. Встроенный оценщик принимает Security Defaults, одну подходящую CA policy полного охвата либо per-user enforced всего применимого набора. Он не читает ручные sign-in evidence и не складывает общий CA+отдельные альтернативы в доказательство полного охвата. Если выбран комбинированный вариант, который текущая модель не умеет доказать, потребуется отдельная доработка модели охвата и тестов; blanket GA exclusion нельзя считать допустимым только по нескольким положительным входам. Исторические immutable отчёты остаются прежними; новый результат должен попасть в последующий отчёт в пределах существующего срока пилота.

Если Entra пока не менять, подтверждённый пробел остаётся открытым, а `unknown` в приложении ожидаем: текущая модель не умеет переводить этот ручной контрпример в автоматический `fail`. Такая интеграция evidence — отдельная продуктовая задача, не повод вручную выставлять pass или ослаблять baseline. Новое разрешение AuditLog.Read.All не требуется для существующего конфигурационного пути к pass и не добавлялось.

## Сохранность и доказательства

Entra policies, группы/роли, Security Defaults, per-user MFA, методы, credentials и grants не записывались. Выполнялись чтение журналов, изменение только фильтров/сценарных полей и симуляции. Для доступа использована штатная существующая Chrome-сессия; её обычная аутентификация в Entra не считается специально проведённым свежим MFA-тестом трёх аккаунтов.

Read-only VPS readback совпал с предыдущим:company policy v4/full configuration неизменна, candidate13 прежний, 10 runs/630 Graph facts/126 assessed rows/8 findings, cutoff **5 ноября2026, 09:30 Осло** и активный timer сохранены. Новые runs/jobs/reports/deployment не создавались. Реальные What If и журналы читались только через Chrome, без переноса session tokens в CLI или вызова скрытого web API.

Приватно `.dev/m365-whatif-chrome-20261027/`:по каждому What If сохранены applied/not-applied, условия и исходные снимки, целевые log lists/details/screenshots, verification и evidence hashes, read-only сохранность. Ненужный исходный общий список tenant удалён из собственных временных доказательств; оставлены целевые выборки. Тестовые suites не запускались — production code не изменялся. Сверены3 законченные симуляции, 4 завершённые пустые выборки и2 детальных события. В Chrome оставлены вкладки результата What If и проверенного события для владельца.
