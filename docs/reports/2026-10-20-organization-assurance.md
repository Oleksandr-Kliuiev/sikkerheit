# Организационный пакет проверок — 2026-10-20

## Запрос и состояние

Пользователь поручил реализовать охват устройств, резервные копии, приложения M365 и безопасность почты. Добавлены SYS-004…009 (organization/server/P1) и M365-011/012 (tenant/graph/P1), contract evidence/policy, findings/report integration, read-only source tooling и UI. [Инструкция, конфигурация и границы](../dev/organization-assurance.md).

**Обновление после реализации:** владелец выбрал рекомендованный Acronis Cyber Protect Cloud через Atera и разрешил подготовку read-only API без платной активации. [Отдельный статус адаптера](2026-10-20-acronis-readonly.md). Результаты тестов ниже относятся к организационному пакету до добавления этого адаптера. Общие правила SLA/retention/immutable, независимый restore proof, закрытая schema, private importer и pipeline реализованы; реальные копии/восстановления ещё не подтверждены.

Внешние источники и Jobs не включались, permissions/credentials не менялись, Atera tickets не отправлялись. Новые production dependencies не добавлены. ExchangeOnlineManagement автоматически не устанавливается, read-only exporter требует существующей операторской connection и минимального RBAC. Подключение реальных клиентских данных — отдельная квалификация.

## Основные изменённые файлы

- Контракты: `contract_assurance.py`, `contract_catalog.py`, `contract_schemas.py`, `contract_policy_templates.py`, `invariants_assurance.py`; generated specs/examples/catalog/defaults/API types. Теперь 52 check IDs (31 agent, 12 graph, 9 server), 237 invariants; число HTTP operations остаётся 52. Стандартный validator различает platform device checks P2 и organization server checks P1.
- Backend: `AssuranceRules.cs`, `OrganizationAssurance.cs`, `OrganizationAssuranceInputs.cs`, `AssuranceTexts.cs`; `ApplicationGovernanceCollector.cs`, расширение cloud module и flags; `AssurancePolicyRules.cs`, template merge defaults; миграция `0007_organization_subject.sql`. Policy recalculation учитывает organization subjects и текущее время для app expiry.
- UI: `AssuranceFields.tsx`, новые cloud application settings, private expected/exception lists, PolicyReview ID formatting, переводы nb/nn/en; схема/списки генераторов актуальны.
- Tools: `tools/assurance/Collect-ExchangeMail.ps1`, `mail_dns.py`, `backup_import.py`; у существующего Atera exporter добавлен безопасный --output без overwrite.
- Документация: пакет 01–05/07/10, context map, workflow, dev README, инструкция и этот протокол. Frozen package artifacts 0.3.2 не пересобирались.

## Проверки

Логи и screenshots в `.dev/` локальны, не входят в package.

| Проверка | Результат |
| --- | --- |
| Release .NET build --no-restore --disable-build-servers -m:1 | Успешно, 0 warnings/errors |
| UnitTests | 200/200, без пропусков; `.dev/assurance-unit-full.log` |
| ContractTests, полный прогон | 302/302, без пропусков; `.dev/assurance-contract-full.log` |
| Registry + новые assurance contract tests | 21/21 в первом адресном прогоне |
| MigrationUpgradeTests | 3/3, без пропусков; `.dev/assurance-migrations.log` |
| Portal Vitest | 63/63, включая independent backup/restore lists, invalid IDs и Reader |
| Portal build/typecheck/lint | Успешно; известное предупреждение Vite о JS chunk >500 kB (около 535 kB, gzip 156 kB) |
| Python assurance sources | 6/6; SPF strict subset/loop/budget, DMARC, unsupported DKIM, backup cross-org/future/secret-field rejection |
| Atera Python regression | 34/34, включая существующий inventory/catalog |
| PowerShell Exchange collector | 2 синтетических сценария без сети: normal и missing rule state; адреса не выходят в snapshot |
| UI audit | 200 состояний, 1440/768/390/320 px × light/dark; 0 errors/warnings/runtime/title defects |
| Standard package validator | 0 contract/docs errors, standardValidation=true; manifest=stale ожидаемо до отдельной сборки |
| Generated C# catalog/policy defaults --check, source-text, git diff --check | Успешно |

Контрактные тесты используют временный scoped PostgreSQL; unit fixtures — существующий временный Keychain. Реальные Graph/Atera/Exchange/DoH API не вызывались. UI использует synthetic API и блокирует внешние запросы. Скриншоты новых coverage/backup/mail/application forms и review проверены вручную; ID, необходимые для подтверждения scope, показаны как code. Остались только info о существующей compact rem-плотности.

Новые negative tests покрывают incomplete/ambiguous inventory, unknown retention/restore/grants/expiry/inbox rules/SMTP/domain, cross-org snapshot, RLS observation isolation, невозможность переноса expected customer lists общими templates и восстановление полных defaults для старой политики. Application tests проверяют квалифицированные resource:permission grants, unknown owner metadata и отсутствие secretText/hint/owner names в evidence.

## Измеряемые границы и остаточные условия

- Охват использует Atera agents выбранного customer и explicit bindings. Нет сопоставления по именам, IP или serial, нет автоматического вывода PC/server/сети. Исключения вне scope задаются явно с причиной/сроком до года и сохраняются в evidence; после срока они не поддерживают pass. Пустой парк после исключений unknown. Неполная или неоднозначная выборка не подтверждает отсутствие агента.
- Backup API adapter Acronis подготовлен отдельно и ожидает квалификации read-only доступа в выбранном Atera account. Unknown immutable/retention не выдумываются. Источник restore test не заменяется backup success. Формат не доказывает доверие к фактам без квалификации адаптера/процесса восстановления.
- App grants проверяются по заданным resource appId:permission; lifecycle — для locally managed registrations, а не чужих vendor credentials. Нужны отдельные Application.Read.All/DelegatedPermissionGrant.Read.All, pagination/throttle/tenant qualification. Credentials сохраняются только как metadata.
- Exchange read-only collector проверен на mocked cmdlets, не на реальном tenant/версиях EXO module. Нужны минимальные RBAC, single expected TenantID, private output ACL и независимая сверка forwarding/rules/SMTP inheritance. Эвристика delete+markAsRead требует решения техника.
- DNS — bounded configuration subset: strict SPF root -all и поддерживаемые include/IP mechanisms, explicit enforcing DMARC, enabled DKIM + ожидаемые selectors/RSA SPKI. Нет полной SPF/RFC/DMARC inheritance или проверки подписи реального письма. Неизвестный/неподдерживаемый формат не даёт pass.
- Источники — trusted private server files, не публичный upload. Неверные scope/schema/time не принимаются; старый/future snapshot не возвращает проекцию к старому pass. Требуются безопасная доставка и обновление источников, затем opt-in Assurance/Jobs и явный assessed.
- На рабочих клиентах ничего не запускалось и не исправлялось; Windows agent code/payload этим пакетом не расширяются. Pilot/readiness, подпись и ранее открытые gates сохраняются.

Существующие пользовательские изменения сохранены. Manifest/VALIDATION/REVIEW-BUNDLE/ZIP 0.3.2 не изменены. После выбора Acronis реальное подключение ожидает доступного API и квалификации на согласованном тестовом scope.
