# Maester на tenant Vardahei: первый ограниченный прогон — 31 октября 2026

Один изолированный операторский прогон Maester 2.3.0 (Pester 5.9.1, `Microsoft.Graph.Authentication` 2.39.0) по company tenant `0d1a85ad-8071-4d43-bd29-602cebf92fe4` (Vardahei IT). Это независимая сверка и источник для будущего импорта, а не замена собственного Graph collector и не оценка клиента.

## Что и как выполнено

- По решению владельца: скачивание модулей из PowerShell Gallery в `.dev/maester-lab-20261031/modules/` (хэши — `download-receipt.json`), затем вход владельца по device code с MFA на своём Mac, первый прогон — согласие на **9** read-only delegated scopes: `Directory.Read.All`, `Policy.Read.All`, `Policy.Read.ConditionalAccess`, `RoleManagement.Read.All`, `RoleEligibilitySchedule.Read.Directory`, `UserAuthenticationMethod.Read.All`, `DirectoryRecommendations.Read.All`, `EntitlementManagement.Read.All`, `OnPremDirectorySynchronization.Read.All`. По решению владельца для шести тестов с ошибкой scopes добавлены `Reports.Read.All` и `RoleManagementAlert.Read.Directory`, второй прогон выполнен с **11** scopes (оба read-only, входят в стандартный список Maester). Токен только в памяти процесса (`-ContextScope Process`), `Disconnect-MgGraph` выполнен.
- В токене был ещё `Organization.Read.All` (read-only): запрошен не нами, вероятно из прежнего согласия приложения «Microsoft Graph Command Line Tools».
- Подмножество тестов: Entra (без agent/preview тестов) и EIDSCA, long-running не включались. Telemetry и проверка версий выключены, сторонние уведомления не использовались, идентичности заменены псевдонимами (`AllOutputs`). Tenant guard сверил `TenantId` до запуска тестов.
- Сырые `results.json` (первый прогон, SHA-256 `fe1b79f8…a2d`) и `results-run2.json` (SHA-256 `2197c864…8222`, итоговый), по 1,2 МБ, остаётся только локально в `.dev/`. В нём нет `@vardahei.no`; имя пользователя встречается лишь в локальных путях скриптов.

## Результат: 136 тестов за 20 секунд (итоговый прогон 2, 11 scopes)

| Семейство | Passed | Failed | Skipped | Error | NotRun |
| --- | --- | --- | --- | --- | --- |
| MT (Maester Entra) | 37 | 36 | 6 | 0 | 13 |
| EIDSCA | 17 | 21 | 6 | 0 | 0 |
| Всего | 54 | 57 | 12 | 0 | 13 |

Первый прогон (9 scopes) дал 51/54/12/6/13: шесть Error были вызваны нехваткой scopes (`reports/azureADPremiumLicenseInsight` 403 и role management alerts). После добавления двух scopes MT.1022, 1023 и 1030 стали Passed, MT.1029, 1031 и 1032 — Failed (устаревшие учётные записи в привилегированных ролях, одно постоянное назначение вне PIM, высокая доля Global Admin). Остальные результаты не менялись. Это показывает, что неполный набор scopes давал Error, а не ложный pass.

Крупнейшие группы failed: Conditional Access baseline (MT.1001, 1005, 1006, 1011–1019, 1035, 1036, 1052, 1071, 1181), рекомендации MT.1024.*, права на создание групп/устройств/tenant и 21 настройка EIDSCA. **12 Skipped** — условные тесты (MT.1021 пропущен как «для tenant без Entra ID Premium», что косвенно подтверждает Premium); **13 NotRun** — тесты, требующие других условий. Skipped и NotRun не превращаются в pass.

## Осторожности при чтении

- «Failed» у Maester означает «не нашлось соответствующей настройки», а не доказанную уязвимость. Например MT.1006 не нашёл Conditional Access политику MFA для администраторов, а MT.1024.turnOffPerUserMFA указывает на per-user MFA. Возможна защита другим механизмом, поэтому сверка с нашим M365-003/004/005 обязательна до любого клиентского вывода.
- Не все 54 failed — ошибки конфигурации Vardahei: многие тесты — рекомендации (Insider Risk, Device Code, DevOps, agent risk) для функций, которыми tenant может не пользоваться.
- Один tenant, один момент времени, delegated права владельца; результат не воспроизводит app-only режим нашего collector.

## Что остаётся

1. Согласовать **отзыв или сохранение** согласия на 11 scopes для приложения «Microsoft Graph Command Line Tools» в Entra (изменение tenant). Без решения оно остаётся.
2. ~~Расширять scopes для Error-тестов~~ — выполнено, Error=0.
3. Построить `minimized` импорт: стабильные Maester test ID → наши control ID, `Skipped/NotRun/Error` отдельно от pass, без сырых JSON и без identity; сначала на этом `results.json`, затем на синтетике.
4. Сверить Failed с нашими M365-001…006 и Conditional Access (отдельно подготовить Graph What If для M365-003 — он использует уже выданный `Policy.Read.All`).
