# Локальное расширение MFA — 2026-10-23

По уточнению владельца завершена только MFA-часть расширения. Начатые Windows/macOS/короткий ресурсный профиль сохранены отдельно в private `.dev/mfa-expansion-20261023/deferred-non-mfa.patch` и двух combined-source snapshots; их активных записей каталога, сборщиков, правил и qualification scripts в этом изменении нет. Последующая работа остановлена после завершения MFA.

## Реализация

- M365-002: optional/default-false `phishingResistantRegistrationRequired`, отдельные объяснения зарегистрированного FIDO2/WHfB/platform credential и отсутствия поддерживаемого наблюдаемого метода; unknown для неполных/непонятных методов. Регистрация не выдана за разрешённость метода или фактический enforcement.
- M365-003: optional CA scope diagnostics с role exclusions, пустыми и неразрешёнными included groups; кеш и предел 100 дополнительных уникальных group reads/run, максимум одна страница, существующие grants/deadline/quotas. Report-only/disabled не выполняют новые reads. Объяснение остаётся unknown/enforcement_unconfirmed и не утверждает password-only sign-in.
- Совместимость прежних policy revisions/evidence, informational semantics и клиентских protected inputs сохранена. Каталог остаётся 52 checks; исходные 6 Graph permissions не расширялись. RuleVersion — 1.0.2.
- Портал: настройка, пояснение границ, review, переносимые шаблоны и сохранение существующего требования при применении convenience presets; nb/nn/en.
- M365Collector разделён на основной файл (588 строк), ConditionalAccess (300) и Observations (226); исходные методы перенесены, новый сбор отделён от сохранения observations. Сборщик больше не превышает 700 строк в одном исходном файле.

Основные источники: `contract_schemas.py`, `invariants_mfa_expansion.py`; `M365Collector*.cs`; `Assessment/Rules.cs`, `MfaScopeDiagnostics.cs`, `MfaExpansionTexts.cs`, `Texts.cs`; Portal `PolicyTab`, `PolicyReview`, `TemplateFields`, `policy-templates`, i18n. Сгенерированные OpenAPI/Graph schema/инварианты/portal types/defaults обновлены генераторами. [Границы и использование](../dev/mfa-expansion.md).

## Результаты

| Набор | Итог |
| --- | --- |
| MFA rule/collector cases и registry coverage | 25/25, без пропусков |
| Прежние M365Rules + GraphRetry unit tests | 67/67, без пропусков |
| Прежний сквозной M365Collection на локальной PostgreSQL/FakeGraph | 6/6, без пропусков |
| MFA UI/переносимые шаблоны/convenience presets | 11/11 |
| .NET builds | Без warnings/errors |
| Portal typecheck/lint | Успешно |
| Стандартная проверка jsonschema/OpenAPI | Успешно в существующем `.dev/vps-validator` |
| Проверка текстов исходников и diff whitespace | Успешно |
| Визуальный аудит | 24 варианта: policy/review/template × 1440/768/390/320 × light/dark; 0 errors, 0 warnings, 0 runtime errors |

Визуально просмотрены новая настройка/пояснение на четырёх ширинах обеих тем и мобильные/настольные review/template. Аудит сохранил информационные off-scale-spacing у существующих общих элементов; новая CSS не добавлялась. Все API браузера синтетические, внешняя сеть заблокирована, policy POST=0. Применён локальный skill `ui-layout-audit`.

Тесты отдельно проверяют ordinary MFA против нового требования, `other`/null, informational, отсутствие нового поля у старых revisions, неверный тип, переводы, пустую/запрещённую/непустую группу, кеш, отсутствие чтений для report-only/disabled и лимит 100 при двух политиках с 101 группой. INV-238/239 покрыты отрицательными тестами.

Ранний запуск contract tests внутри sandbox остановился из-за запрета локального Docker socket; это не успешный прогон. Финальные прогоны выполнены с разрешённым локальным Docker, fixture создавала и удаляла только собственную PostgreSQL. Ранние ошибки новой тестовой разметки/TS и неверное имя UI selector исправлены до финальных результатов. Private evidence — `.dev/mfa-expansion-20261023/`: build/tests XML и logs, стандартная validation, UI audit/screenshots.

## Ограничения и сохранность

Рабочие VPS, Microsoft/Entra, credentials, grants, текущие политики/режимы и расписание не использовались и не менялись. Новые production dependencies не добавлены. Package build/ZIP/manifest/VALIDATION/tag/commit/push/deploy не выполнялись. Изменения других задач сохранены.

Это локальная реализация проверок регистрации и диагностических фактов CA, а не завершение полного MFA-пилота: индивидуальные What If/настоящий вход, разрешённость методов, CBA/прочие механизмы и решения владельца о tenant remediation остаются отдельными. Другие направления расширения и длительные прогоны не выполнялись после уточнения владельца.
