# Graph What If для Conditional Access: типизированный вызов

31 октября 2026, рабочие исходники 0.3.3. Клиентский уровень `GraphClient.EvaluateConditionalAccessAsync` ([GraphWhatIf.cs](../../src/Sikkerheit.Host/M365/GraphWhatIf.cs)) подключён к сбору M365-003 как **необязательное evidence, по умолчанию выключенное**. Статус M365-003 он не меняет: симуляция уточняет только объяснение.

## Зачем

M365-003 иногда даёт `unknown` (`enforcement_unconfirmed`), потому что список политик не доказывает, что конкретный вход конкретного пользователя будет защищён: есть исключения привилегированной роли и пустые группы. What If отвечает на этот вопрос симуляцией по настоящим политикам tenant. Права не расширяются: `POST /identity/conditionalAccess/evaluate` принимает `Policy.Read.All` (delegated и application), он уже входит в базовые grants. Симуляция остаётся отдельным видом evidence и не заменяет чтение политик или реальные sign-in события (`AuditLog.Read.All` по-прежнему не выдан).

## Границы вызова

- Один сценарий — один вход одного известного пользователя: `WhatIfScenario(UserId, Application, ClientApp)`. Приложения (`ExchangeOnline`, `SharePointOnline`, `AzureManagement`) и типы клиентов (`Browser`, `MobileAppsAndDesktopClients`, `ExchangeActiveSync`, `Other`) — закрытые перечисления. Нет свободного тела, пути, IP или страны; пустой GUID и неизвестные значения отклоняются до запроса.
- Путь фиксирован (`v1.0/identity/conditionalAccess/evaluate`), `appliedPoliciesOnly=true`, один запрос резервируется в лимите `ConditionalAccess`. Повторы, Retry-After и cooldown — прежние, общие с остальным клиентом. В метриках вызов помечен `kind=whatif`, `$batch` остался `batch`.
- Из ответа берутся только `id`, `state`, `analysisReasons`, признаки `mfa`/`block` из `grantControls` (включая authentication strength с `requirementsSatisfied=mfa`). Имена политик и условия не сохраняются.
- Неизвестное состояние, неверный `id`, нестрогие типы, чужие символы в `analysisReasons`, `grantControls` неправильной формы и `@odata.nextLink` делают результат `Complete=false`; известные соседи не отбрасываются, но неполный ответ не доказывает ни дыру, ни отсутствие дыры.

## Проверка

`GraphWhatIfTests` (15 случаев): точная форма запроса и один резерв, фильтрация только применяемых политик без имён, MFA через authentication strength, 9 форм некорректных ответов, смешанный ответ, 403 и 429 с полной задержкой Retry-After, отклонение сценариев до запроса. Весь `Sikkerheit.UnitTests`: 804 теста, 803 passed, 1 skipped (прежний), сборка Host без предупреждений.

## Подключение к M365-003

- **Включение.** `M365:WhatIfPrivilegedUsers` (0 — выключено, по умолчанию; максимум 100) — серверная настройка владельца, не часть policy. Без неё запросов What If нет, evidence не содержит `whatIf`, поведение прежнее.
- **Кого и что симулируем.** Активные привилегированные пользователи (без break-glass и синхронизационных аккаунтов, по возрастанию ID, не более N); два входа в браузере на пользователя — Exchange Online и SharePoint Online. Не выполняется при включённых Security Defaults, при безусловной политике MFA (M365-003 и так pass), без включённых политик MFA и при недоступном модуле Conditional Access.
- **Что сохраняется.** Только счётчики `evaluatedUsers`, `uncoveredUsers`, `unconfirmedUsers`, `scenarios` и `complete`. ID пользователей и имена политик в evidence не попадают. Пользователь защищён, если в каждом сценарии применяется enabled-политика с MFA/блокировкой (report-only и disabled не считаются) либо per-user MFA enforced. `uncovered` — без защиты при известном per-user disabled; `unconfirmed` — при enabled, неизвестном или нечитаемом per-user MFA.
- **Правило.** Если `complete=true` и `uncoveredUsers > 0`, M365-003 остаётся `unknown/enforcement_unconfirmed`, но объяснение — `m365-003.unknown.simulated_gap` (nb/nn/en) с числами. При отказе 403/throttling или неожиданной форме ответа `complete=false`, сбор не падает и не повторяет запросы, объяснение прежнее.
- **Контракт.** Необязательное `M365-003.evidence.whatIf` в `graph-observation.schema.json` (генерируется из `contract_schemas.py`), описание — в `03-check-catalog.md` и `05-data-and-api.md`; старые наблюдения остаются валидными.

## Проверка

`GraphWhatIfTests` (15 случаев клиента) и `MfaWhatIfTests` (17 случаев сбора, правила и текстов; `FakeGraph` отвечает на evaluate). Полные наборы: UnitTests 804 (803 passed, 1 skipped прежний), ContractTests 461, подмножество IntegrationTests (Graph/Collection/M365) 27 (26 passed, 1 skipped прежний); валидатор пакета без ошибок; сборка Host без предупреждений.

## Что остаётся

1. ~~Первый живой вызов на company tenant~~ — выполнен 31 октября (22:16 UTC) по разрешению владельца одноразовой проверкой на настоящем `GraphClient` (вне репозитория): вход владельца по device code с MFA, приложение Graph CLI с уже выданным согласием (токен содержал `Policy.Read.All`, права не добавлялись), 10 POST What If без ошибок. Среди 6 учёток Global Administrator 5 активных и 1 отключённая. Результат для 5 активных: **`evaluatedUsers=5`, `uncoveredUsers=3`, `unconfirmedUsers=0`, `scenarios=10`, `complete=true`**. Во всех 10 симуляциях применяющихся политик 0; у двух пользователей enforced per-user MFA (покрыты им), у трёх per-user MFA disabled. Это совпадает с [разбором и ручным What If 27 октября](../reports/2026-10-27-m365-whatif-chrome.md) (3 активных GA без подтверждённого принуждения, 2 с per-user enforced). Если бы настройка была включена в сборе, M365-003 получил бы объяснение `simulated_gap` «3 из 5». Результат хранится только локально (`.dev/maester-lab-20261031/out/whatif-live.json`, без UPN). Сам сбор на VPS с `WhatIfPrivilegedUsers` не включался и новая сборка не развёртывалась.
2. **Решение о статусе.** Сегодня подтверждённый пробел (в том числе контрольный гостевой вход 27 октября, [протокол](../reports/2026-10-27-m365-whatif-chrome.md)) остаётся `unknown` по решению владельца. Перевод `simulated_gap` в `fail` требует отдельного явного решения и модели охвата: Security Defaults, token claims и обязательное MFA ресурса симуляция не оценивает.
3. Портал и отчёт показывают объяснение через общий механизм текстов; отдельной визуализации сценариев нет.
