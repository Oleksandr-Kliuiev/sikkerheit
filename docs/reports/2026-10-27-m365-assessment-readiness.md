# Готовность включения оценки M365 — 2026-10-27

Продолжение27октября: по явному решению владельца baseline применён как companyv4, все6assessed. Актуальные результаты, монитор и найденные дефекты отчёта — [протокол включения](2026-10-27-m365-assessed-activation.md). Нижний текст сохраняет предшествующий этап.

Проверка выполнена по поручению владельца после [установки отчётов candidate12r1](2026-10-27-report-delivery-vps.md). Оценщик уже реализован и работает на VPS. Для перехода нужны решение о baseline и выбранных проверках, новая версия политики Sikkerheit и согласование ожиданий монитора. Новая разработка сборщика или выдача дополнительных Graph grants для M365-001…006 не требуется по проверенному охвату.

Это read-only аудит и локальный предварительный расчёт. Режим, политики Sikkerheit/Entra, grants, расписания, cutoff и отчёты на VPS не изменены; новый Graph сбор не запускался. Отдельное поручение на включение оценки пока не получено. Разрешение observation прямо сохраняет informational: [действующий runbook](../dev/company-m365-observation.md).

## Проверенное состояние

Срез БД — **27 октября 2026, 13:21 Europe/Oslo**, одна repeatable-read/read-only транзакция, только company organization. Runtime candidate12r1, image `bb2e4c52…f48b`; SHA Host/Contracts DLL совпали с локальным опубликованным образом. A Dale остаётся лабораторией устройств, к M365 не подключён.

| Область | Результат |
| --- | --- |
| Policy | v3, M365-001…006 все informational, excludedUserIds пуст |
| Сбор | 9 завершённых runs, 567 Graph observations; последний 27 октября 03:06:15 Осло |
| Последний snapshot | 63 факта, все collected, все в окне свежести48ч; usersComplete=true, EntraP1=true |
| Источники шести checks | tenant/licenses/users/auth_methods/roles/security_defaults/conditional_access/authorization_policy/per_user_mfa доступны |
| Результаты на VPS | assessed rows=0, findings=0, pending company jobs=0; нули не означают успешную оценку |
| Runtime | Jobs/Scheduler=true, readiness200; cutoff 5 ноября 09:30 Осло активен |

## Предварительная оценка на точной DLL VPS

RuleEngine1.0.3 вызван локально на последнем snapshot. Менялся только assessmentMode в памяти; параметры и исключения сохранены. Все сохранённые explanations/arguments совпали с повторным вычислением исходного informational режима. Это результат по фактам последнего сбора, не новая проверка текущей конфигурации Entra и не сохранённые findings.

| Проверка | Если включить assessed при нынешних параметрах | Что осталось согласовать/проверить |
| --- | --- | --- |
| M365-001: зарегистрированные методы MFA | 6pass, 5warning, 41not_applicable | Назначение пяти записей без обнаруженного метода; допустимость phoneMethodsAccepted=true и документированных исключений. У трёх активных записей userType=null; правило обрабатывает их как Member |
| M365-002: методы привилегированных пользователей | 4pass, 1critical, 2not_applicable | Назначение и способы защиты одной привилегированной записи; принятый список из18role template IDs. Простое внесение в excludedUserIds не исключает эту проверку |
| M365-003: требование MFA | 1unknown/enforcement_unconfirmed | Разобрать одно исключение привилегированной роли и одну пустую included group; unresolved groups=0. Unknown — корректный результат при неподтверждённом охвате, а не программный блок включения |
| M365-004: блокировка legacy authentication | 1pass | Самая готовая для отдельного включения. Pass описывает наблюдаемую конфигурацию CA, не эксплуатационный тест каждого протокола |
| M365-005: число Global Administrator | 1warning | 5активных/1отключённый при выбранном диапазоне2–4, unresolved groups=0. Подтвердить допустимый диапазон и назначения; это параметр Sikkerheit, а не универсальное требование Microsoft |
| M365-006: согласие пользователей на приложения | 1warning | Подтвердить baseline consent. Текущий allowlist содержит low, наблюдается Microsoft-managed recommended + allow-consent-apps; правило отдельно допускает известные mail-client policies |

Итого: **11pass, 7warning, 1critical, 1unknown, 43not_applicable**. Это63пары check/subject. Шесть отклонений MFA относятся к пяти различным аккаунтам; один из них попадает в обе проверки. Восемь fail не означают восемь пользователей или инцидентов.

У положительных пользователей нет случая прохождения только за счёт phone. Исключения не добавляются автоматически. Назначение спорных записей в материалах проекта не подтверждено владельцем; имя аккаунта не доказывает сервисную или аварийную роль.

Регистрация метода не доказывает применение MFA при входе. Для используемых CBA/hardware-OATH сценариев требуется точечная проверка полноты источника: v1.0 не поддерживает hardware tokens, а доступность метода определяется также tenant authentication methods policy. Это ограничение трактовки M365-001/002, не повод автоматически расширять права. [Microsoft Graph: методы и ограничения](https://learn.microsoft.com/en-us/graph/api/resources/authenticationmethods-overview?view=graph-rest-1.0).

`recommended` не равно запрещённому широкому legacy-consent: это действующий управляемый Microsoft baseline с обновляемыми условиями. Текущее warning означает расхождение с выбранным low baseline Sikkerheit. Выбор между ними требует решения; изменение tenant ради зелёного результата не предлагается. [Microsoft: встроенные consent policies](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-app-consent-policies).

Если спорная привилегированная запись аварийная, это не отменяет требования подтвердить её защиту и работоспособность. Для реального изменения CA/аварийного доступа существует [отдельный план](../dev/company-admin-mfa-remediation-plan.md), который этой проверкой не исполняется. [Microsoft: emergency access](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).

## Что уже готово в коде

- Admin-only `POST /api/v1/organizations/{organizationId}/policy-impact` выполняет предварительный анализ без записи policy/assessments/findings/jobs, в read snapshot с If-Match. Перед изменением нужен актуальный impact всего organization scope; локальный расчёт этого аудита покрывает63M365пары последнего run.
- Admin-only `POST .../policy-revisions` с текущим If-Match создаёт новую ревизию, пишет аудит `policy.revision_create` и ставит `recalculate_policy`. При текущей v3 ожидается новая v4; перед записью версию необходимо перечитать.
- Пересчёт использует сохранённые observations. Следовательно, первые assessed результаты и findings могут появиться **до следующего Graph сбора**. Отдельный свежий сбор нужен для подтверждения текущего источника, а не для реализации самого переключения.
- Повторный пересчёт не создаёт повторных событий. Последующий pass закрывает finding; недоступный источник даёт unknown. Готовые старые отчёты сохраняют исходный snapshot и informational содержание.
- Возврат к informational — новая ревизия поверх актуальной политики. Открытые findings уходят из очереди с событием policy_changed; это не подтверждённое исправление tenant. Историю или старую БД для такого возврата не восстанавливать.

## Осталось до переключения

1. **Утвердить baseline и точный список assessed checks.** Подтвердить смысл результатов MFA/CA, диапазон GA и consent. Не требуется сначала получить все pass: корректные fail/unknown нужны для аудита. Неизвестные аккаунты сохраняются как вопросы разбора, а не скрываются исключениями.
2. **Согласовать ожидания мониторинга.** `tools/pilot/company_observation.py:issues` сейчас требует все6informational и0assessed; любой перевод вызовет assessment_scope_changed. При разрешённом переключении обновить ожидаемые режимы/ревизию и тесты монитора адресно, сохранив детектор неожиданных изменений. Сам наблюдающий heartbeat и его ограничения тоже должны соответствовать новому разрешению. Не отключать все scope-проверки. Cutoff close проверяет образ, но не informational режим; срок 5ноября09:30 должен сохраниться.
3. **Повторить актуальный impact и применить выбранную новую ревизию штатным API.** Сравнить body с текущей v3: только согласованные assessmentMode/параметры, без соседних checks, excludedUserIds, расписания или Graph scopes. Подтвердить завершение recalculate_policy, ожидаемые результаты/причины/количество уникальных findings и отсутствие дублей.
4. **Проверить свежий источник и клиентское представление.** После отдельно разрешённого сбора/следующего штатного run проверить причины, сохранение history и отсутствие дублей. В следующем доступном отчёте проверить policy versions, informational/assessed разделение, coverage, HTML/CSV и старые immutable отчёты. Возврат режима не должен считаться remediation.

Безопасное включение оценки не требует изменения Entra CA, удаления администраторов, новых grants, deployment backend или расширения клиента-пилота. Если нужно менять tenant, это отдельная операция с согласованным планом.

## Подготовленные варианты и границы

Приватно подготовлены полные API bodies от текущей v3 и точные mode-only diffs:

- `candidate-policy-legacy-only.json`: один путь `/checks/M365-004/assessmentMode`, предварительно1pass/62informational. Это частичная оценка. Общее уведомление «вся M365-оценка выключена» исчезает уже при одном assessed check; это не означает включение MFA/всех шести правил. Для клиентской приёмки частичный охват нужно показывать явно.
- `candidate-policy-all-six.json`: шесть assessmentMode, результат в таблице выше; параметры/исключения не изменены. Это не утверждённое решение по baseline и не готовое разрешение отправить body.

Варианты не применялись. M365-007 и расширенные проверки не добавлены: они имеют отдельные источники/permissions/квалификацию. Полная приёмка внешнего tenant и Technician/Reader остаётся отдельной, не является техническим условием смены режима у company pilot.

Если включить assessed27октября, W44(26октября–1ноября), отчёт2ноября06:00Осло, будет неделей со сменой policy. Это первая полная неделя сбора, но не полная неделя единого assessed режима. Первая такая неделя — W45(2–8ноября), отчёт9ноября06:00, за пределами нынешнего cutoff5ноября09:30. Продление пилота требует отдельного решения; этот аудит срок не меняет.

## Проверки и артефакты

Точные Host/Contracts DLL candidate12r1: **31/31 M365 unit tests, 6/6 M365 integration tests**, без пропусков. Integration использовала временный локальный PostgreSQL17 и fake Graph; проверены informational→assessed, policy_change, повторный пересчёт, устранение по новым фактам, недоступный модуль и изоляция tenant. Тестовый контейнер удалён. Новые production dependencies и функциональные изменения не добавлены.

Приватно `.dev/m365-assessment-readiness-20261027/`(0700/0600): status receipt, facts, exact-DLL hashes, одноразовый evaluator, оба candidate bodies/diffs, предварительные результаты/агрегаты, XML тестов и финальный readback. UPN/индивидуальные evidence не перенесены в tracked документацию. Исторические числа22октября не подставлялись вместо актуального snapshot27октября.


## Предложенный baseline всех шести проверок

Предложение подготовлено по следующему запросу владельца; **не утверждено и не применено**. Имена пяти спорных аккаунтов показаны владельцу в чате; identities/object IDs остаются только в приватных исходных evidence. Основание — сбор27октября03:06Осло, а не новая проверка входов или назначения аккаунтов.

| Проверка | Предложение для первой оценивающей политики |
| --- | --- |
| M365-001 | `phoneMethodsAccepted=false`: SMS/voice сами по себе не удовлетворяют baseline. Принимать поддерживаемые сильные методы; предупреждение при отсутствии такого зарегистрированного метода. Disabled/guest/sync исключаются штатными правилами; индивидуальные excludedUserIds пока пусты |
| M365-002 | `phishingResistantRegistrationRequired=true`; существующие18privileged role IDs сохранить. Для активного привилегированного пользователя требовать регистрацию FIDO2/passkey, WHfB или platform credential из поддержанного evidence. Отсутствие — critical. Регистрация не подтверждает применимость/фактическое принуждение этого метода при входе; CBA/внешние методы требуют отдельной квалификации |
| M365-003 | Сохранить `deviceAlternativeAccepted=false`, `trustedLocationsExclusionAccepted=false`. Устройство/расположение не заменяют MFA. При неполном подтверждении охвата оставлять unknown, разбирать role-wide exclusion и пустую группу. Аварийные исключения утверждать поимённо после проверки независимых входов |
| M365-004 | Требовать enabled блокировку legacy для всех пользователей/приложений, Exchange ActiveSync и Other clients, без неподтверждённых исключений/дополнительных условий. Параметры `{}`; существующая логика проверки сохраняется |
| M365-005 | Сохранить `minGlobalAdmins=2`, `maxGlobalAdmins=4` как исходный организационный порог. Превышение — warning для разбора назначения/постоянных прав. Аварийные identities учитываются в общем числе; порог не является указанием удалять роли |
| M365-006 | Принимать `ManagePermissionGrantsForSelf.microsoft-user-default-low`, `ManagePermissionGrantsForSelf.microsoft-user-default-recommended`, `ManagePermissionGrantsForSelf.microsoft-user-default-allow-consent-apps`. Последний также допускается текущим правилом как известная mail-client policy. Широкий legacy-consent — warning, неподдержанная custom policy — unknown; отключённый user consent допустим |

`freshnessWindowHours=48` для всех6, collectionHourLocal=3, activeCheckIds, прочие проверки и excludedUserIds сохраняются. Параметры подготовлены для будущего assessed режима; в действующей v3 все6по-прежнему informational.

Более строгая регистрация MFA администратора соответствует направлению [рекомендаций Microsoft](https://learn.microsoft.com/en-us/entra/identity/conditional-access/how-to-policy-phish-resistant-admin-mfa). Проверяемый Sikkerheit факт — наличие регистрации поддерживаемого метода, не полный эквивалент CA authentication strength и не испытание реального входа. Изменения принуждения MFA в Entra остаются отдельной работой. Consent baseline принимает действующий [Microsoft-managed recommended](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-app-consent-policies); это осознанное расширение прежнего low-only allowlist, а не изменение tenant.

Предложение рассчитано на63фактах точной DLL candidate12r1 и прошло стандартный JSON Schema validator против **точной развёрнутой PolicyConfiguration**. Разница с v3:6будущих assessmentMode, phoneMethodsAccepted, phishingResistantRegistrationRequired и consent allowlist — всего9путей. Это локальный API body, не новая ревизия на VPS.

Ожидаемые результаты при таком baseline: **2critical, 6warning, 11pass, 1unknown, 43not_applicable**. В сравнении с прежними параметрами consent переходит warning→pass; ещё один активный администратор с Authenticator/phone, но без обнаруженной phishing-resistant регистрации, переходит pass→critical. Он не относится к исходным пяти password-only записям. Три администратора проходят по зарегистрированному WHfB; пригодность этого входа на используемых устройствах требует практической проверки. Не считать это доказательством phishing-resistant enforcement во всём tenant.

Приватный body/diff и прогноз — `.dev/m365-assessment-readiness-20261027/baseline-proposal/`. Функциональный код, исходные fixtures предыдущего аудита и режим VPS сохранены.
