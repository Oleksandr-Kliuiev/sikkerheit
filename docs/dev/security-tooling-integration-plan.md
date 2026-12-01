# Интеграция внешних проверок безопасности в Sikkerheit

Состояние: реализация начата 29 октября 2026 года после подтверждения владельцем необходимых разрешений. Основание — [сравнение всех кандидатов и выбор стека](../reports/2026-10-29-security-tooling-selection.md). [Точный прогресс и проверенные результаты](security-tooling-progress.md). Новые production dependencies, grants, установки и клиентские проверки пока не применены. Frozen Development Package 0.3.2 сохраняется.

## Цель и границы первого выпуска

Дать технику дополнительный проверяемый результат по доменам, TLS, SSH и известным рискам согласованных сервисов; связать его с существующими findings, историей, политикой и отчётом. Клиент без M365 должен получать этот результат без фиктивного tenant connection.

Состав v1: существующий Host/Portal/PostgreSQL и native agents/Atera; checkdmarc, testssl.sh, ssh-audit, reviewed Nuclei templates, KEV enrichment существующего vendor/NVD catalog. Отдельный CI-контур: существующий SBOM, Trivy, Gitleaks CLI. Maester — следующий согласованный M365-аудит; HardeningKitty/mSCP/Lynis — программа независимой квалификации.

В v1 нет широкого discovery всех подсетей, произвольного shell/SQL, автоматического исправления, хранения паролей, собственного SIEM/EDR и автоматического пентеста всех SaaS. Эти пробелы должны быть видимы в охвате услуги.

## Архитектура

```mermaid
flowchart LR
    Assets["Организация, assets и разрешённый scope"] --> Plan["План и профиль проверки"]
    Plan --> Queue["Существующая очередь Jobs"]
    Queue --> Runner["Изолированный исполнитель"]
    Runner --> Adapter["Версионированный адаптер и минимизация"]
    Operator["Согласованный импорт отчёта"] --> Adapter
    Adapter --> Intake["Schema, binding, provenance, dedup"]
    Intake --> Facts["Факты и результаты внешних проверок"]
    Facts --> Assessment["Assessment по версии политики"]
    Assessment --> Findings["Findings и история"]
    Findings --> Reports["Портал и immutable отчёт"]
    Feed["Reviewed vendor/NVD и KEV snapshots"] --> Assessment
```

Host не запускает scanner в web request. Использовать существующую очередь и ограниченный отдельный worker pool; scanner не получает DB/portal/Graph credentials, ключи агента и Docker socket. Исполнитель на сервере пригоден для внешних сервисов. Внутренняя точка запуска появляется только при утверждённом клиентском scope и реальной необходимости.

Сначала реализовать проверяемый импорт искусственного отчёта. Планировщик не делает данные достовернее; provenance и обязательные negative cases нужны до автоматизации сетевых запросов.

## Обнаруженные ограничения существующего кода

1. OrganizationAssuranceInputs.LoadAsync привязывает mail snapshot к активному M365 tenant. DNS-only data нельзя подкладывать туда с вымышленным tenantId.
2. SYS-009 evidence объединяет SPF/DKIM/DMARC. Первому DNS adapter нужен отдельный факт и явное состояние непроверенного DKIM; pass полного контроля допустим только при всех требуемых доказательствах.
3. OrganizationAssurance.WriteAsync работает с organization subject. Домен, endpoint и URI scope нуждаются в стабильной asset identity; один IP не является идентификатором клиента или устройства.
4. SoftwareProductMatching уже общий для сервера и offline tool. Расширение CVE/KEV должно использовать его reviewed identities и полноту, а не второй fuzzy matcher.
5. tools/release/sbom.py уже создаёт CycloneDX из lock files. CI scanners должны дополнять этот путь и exact image scan, без замены его новым SBOM daemon.

## Assets и разрешённый scope

Новый модуль ExternalChecks владеет своими assets, profiles, runs и receipts. Assessment владеет subjects/observations/assessments/findings. Обмен — через ограниченные интерфейсы, с обновлением module-boundary tests.

| Сущность | Минимальное содержание |
| --- | --- |
| Asset | organizationId, внутренний UUID, тип domain/service, canonical hostname, scheme/port при необходимости, lifecycle и reviewed binding |
| Scope | asset IDs, допустимые endpoints/paths, разрешённые профили и время, точка запуска, срок действия, ответственное утверждение |
| Profile revision | adapter version, tool release/digest, rules/templates commit и hashes, допустимые параметры, timeout, quotas и output schema |
| Run | runId, scope/profile revision, expected checks, начало/окончание, состояние, coverage и ошибки |
| Receipt | organizationId/runId/adapterVersion, digest содержимого, provenance и стабильный ключ идемпотентности |

Домены нормализовать с IDNA и явным правилом поддоменов. Владение доменом и разрешение проверять сервис фиксируются отдельно. Общий SaaS hostname, CDN или shared IP не дают права сканировать инфраструктуру поставщика.

Для внешнего runner запрещены loopback/private/link-local/metadata destinations, IPv6-equivalents, недопустимые redirects и перескок за scope через CNAME/re-resolution. Проверять фактическое подключение, а не только входную строку URL. Для внутреннего runner разрешить только утверждённые CIDR/ports, без доступа к служебным сетям управляющей платформы. SNI и TLS hostname validation сохраняются.

## Контракт результата

Operator result v1 уже зарегистрирован в OpenAPI и реализован в HTTP intake; точный охват — [журнал](security-tooling-progress.md). Managed execution manifest, source identity и независимая DNS Assessment реализованы локально; приёмка и оставшиеся адаптеры перечислены в журнале. Таблица ниже описывает общую итоговую модель.

| Группа | Что хранить |
| --- | --- |
| Binding | schemaVersion, organizationId, runId, assetId, scopeRevision, profileRevision |
| Происхождение | adapterVersion, toolVersion/digest, rulesRevision, source kind, source identity, receivedAt |
| Время | startedAt, completedAt, observedAt; отдельно время исходного отчёта и feed |
| Полнота | expected/executed/skipped/errored checks, причины, общий partial/complete; сведения о необследованных assets |
| Факты | закрытые адаптерные типы полей, стабильные control IDs, endpoint и подтверждающие значения |
| Находки источника | исходный rule/template/CVE ID и source severity; это ещё не оценка Sikkerheit |
| Lifecycle | идемпотентный receipt, digest, связь с предыдущими runs, отмена/retirement |

Общий envelope не заменяет schema каждого adapter. Закрыть неизвестные поля, размер, глубину, строки, timestamps и счётчики. Не доверять organizationId/hostname из отчёта без server-side binding. JSON parsing и XML/XCCDF при будущих адаптерах не должны разрешать внешние references/entities.

Ручной импорт отмечать как operator-provided; hash подтверждает неизменность, но не истинность или время измерения. Исполнитель с подписанным заданием даёт более сильное происхождение, но не аттестует отсутствие ошибок scanner и достоверность каждой строки. Scanner-provided pass/fail не переносится напрямую в наш RuleEngine.

Существующие collected/unavailable и pass/fail/unknown/not_applicable сохраняют значение. Permission denied, skipped, unsupported, timeout, stale, no target и empty expected scope не дают pass. Частичный запуск может подтвердить конкретный fail, но не закрыть остальное покрытие.

Это поведение задаётся для новых внешних controls. Текущий AssuranceRules.Fresh требует complete до оценки; не менять его семантику молча. Любое объединение с SYS-009 или другими существующими controls требует явной новой ruleVersion, contract changes и regression tests.

## Правила по выбранным адаптерам

| Адаптер | Профиль v1 | Что обязательно проверить |
| --- | --- | --- |
| checkdmarc | Зарегистрированные домены; DNS/HTTP policies отдельно от optional MX connection | NXDOMAIN/timeout/SERVFAIL, IDNA, subdomain policy, SPF lookup limit, public suffix logic; DKIM остаётся непроверенным без собственного источника |
| testssl.sh | Фиксированные TLS/STARTTLS endpoints и рассмотренный набор probes | SNI, IPv4/IPv6, chain/hostname/expiry, протоколы, отсутствие handshake, clock/timeouts и partial JSON |
| ssh-audit | JSON, connection rate test отключён; stress/DHEat запрещены | Exact argv profile, weak/current algorithms, нестандартный порт, refusal/timeout, ограничение соединений |
| Nuclei | Explicit allowlist template hashes, no auto-update, no OAST, no raw response bodies | Уязвимая и исправленная fixture для каждого template; redirects/scope, version-only evidence, execution gaps и ложные срабатывания |
| KEV enrichment | Единый cache публичного catalog snapshot | CVE ID match, дата/схема/hash, обновление/откат, stale feed, отсутствие записи не является pass |
| Trivy CI | Наш SBOM и точный image отдельно; vulnerability/config scanners | DB age, runtime/dev scope, restore/build reproducibility, errors/partial, dedup и отсутствие секретов в CI artifacts |
| Gitleaks CLI | Репозиторий и Git history, redaction, reviewed allowlist | Секрет в старом commit, добавленный/удалённый секрет, fake fixtures, скрытие совпавшего значения и безопасный вывод ошибок |

Ни no-interactsh, ни тег severity сам по себе не гарантирует допустимость Nuclei template. Проверить protocol, методы, destination, нагрузку и эффект каждого выбранного шаблона. Отсутствующий finding без доказанного исполнения не закрывает предыдущую находку. Если API движка не даёт достаточной negative coverage, оставить соответствующую оценку unknown.

## Очередь, безопасность и эксплуатация

- Во время разработки engine/rules/feeds фиксируются по release/hash; автоматического latest в клиентском job нет. Обновления проходят corpus, diff результатов, review и возможность отката.
- Отдельные process/container limits по CPU/RAM/time/output/connections, один task-specific workdir, запуск без root и лишних capabilities. У shell нет аргументов из клиентской строки; допустимы только типизированные argv.
- Небольшой фиксированный профиль параллелизма в пилоте; окончательные quotas выбираются по измерениям. Лимиты Graph, web и backup не расходуются сетевыми scanners.
- Lease expiry не должен оставлять прежний scanner работающим и запускать второй. Нужны fencing/cancel/owned process cleanup. Receipt idempotency предотвращает дубли БД, но не повторные сетевые probes.
- Cancellation, выключение adapter или истечение scope прекращают новый запуск; остановка касается только своих процессов. Retry после частичного скана учитывает оставшийся budget и подтверждённое завершение предыдущего процесса.
- Runner egress ограничивается на уровне сети; фильтр строк аргументов не заменяет сетевую изоляцию.
- Raw output хранится только в ограниченном приватном staging на согласованный короткий срок. В общий evidence попадают allowlisted поля; request bodies, cookies, tokens, CSV passwords и mail contents исключены.
- Adapter secrets, если понадобятся позже, изолируются по organization/purpose. Существующий Graph app не становится общим credential для всех tools.
- Метрики: duration, peak resources, counts, skipped/errors, age, retry и queue lag. Метки без hostname/UPN и содержимого отчёта; подробности доступны по scoped run ID.

## Findings, отчёты и данные клиента

В Assessment передавать нормализованные факты через владельца модуля. Fingerprint строится по стабильному asset/control/instance, а не по tool name или текущему IP. Несколько scanners могут подтверждать один риск; их evidence сохраняется раздельно. Не объединять разные установки продукта, TLS endpoints или разных клиентов на одном shared host.

Внешний negative result закрывает finding только при свежем полном исполнении соответствующего контроля на том же scope. Удалённый asset получает retirement с историей, а не ложное «исправлено». Изменение profile/ruleVersion проходит обычную policy revision/recalculation процедуру.

В snapshot отчёта сохранять source и coverage, ключевые версии и время, подтверждённые риски и рекомендуемое действие. Показать три разных уровня: настройки, симуляция и фактическое испытание. Значения severity исходного scanner проходят нашу политику. Ready reports не перестраиваются из новых данных.

Новый модуль обязан участвовать в organization export/delete, retention, audit, restore/replay и offboarding. Сроки raw staging и normalized evidence согласовать явно; не наследовать 90 дней автоматически для любого сырого scanner report. Подключение должно работать и при отсутствии M365.

## Привязка к файлам проекта

Пути ниже задают места реализации. Внутреннее ядро ExternalChecks и первая миграция уже созданы; остальные участки отмечены в журнале прогресса.

| Участок | Файлы и изменения |
| --- | --- |
| Каталог и инварианты | development-package/scripts/contract_catalog.py, contract_assurance.py, contract_schemas.py, contract_paths.py, invariants_data.py; новые независимые модули до превышения лимита размера |
| Контракты | Генераторы C# catalog, portal schema и policy defaults; generated files вручную не править, frozen package не пересобирать |
| Backend | Новый src/Sikkerheit.Host/ExternalChecks/ с разделением assets/scope/intake/runs/adapters; Assessment получает минимальный интерфейс приёма фактов |
| Данные | Следующая свободная Data/Migrations миграция после сверки актуальных исходников; RLS и ownership всех новых таблиц; DbScopes/SchemaMigrator по существующим правилам |
| Задания | Jobs/JobQueue, JobRunner, execution limits и registration; вынесенный worker pool без блокировки M365/web |
| Скрипты | tools/external_checks/ с parser/normalizer fixtures; tools/atera/software_catalog.py для enrichment; tools/assurance/Collect-ExchangeMail.ps1 сохраняет отдельный источник |
| UI | Portal organization assets/runs/coverage/finding details; общий i18n nb/nn/en и existing report snapshots |
| Lifecycle | AssessmentData, новый владелец ExternalChecks, Jobs/DataLifecycleJobs, Exports, Operations restore/replay и аудит |
| CI | .github/workflows/ci.yml и существующий tools/release/sbom.py; pin binaries/images и отдельные задачи Trivy/Gitleaks |
| Проверки | UnitTests/ExternalChecks, ContractTests для закрытых schemas/invariants, IntegrationTests для API/RLS/jobs/restore; fixture adapters и UI tests по изменённым потокам |

Перед реализацией повторно сверить текущую рабочую ветку: в ней много незакоммиченных изменений. Не фиксировать номер миграции, release version или live configuration по исторической карте.

## Этапы и критерии приёмки

Оценки ниже — предварительные человеко-дни одного разработчика для выбранного v1. Это разработка/проверки, без ожидания доступов, согласований и длительного клиентского наблюдения.

| Этап | Работа | Готовность и проверяемый результат | Оценка |
| --- | --- | --- | --- |
| 0 | Точный scope, dependency/license register, fixtures и правила соответствия | Для каждого release полный состав лицензий, hash и supported matrix; определены control IDs, обязательные факты и budgets | 2–3 |
| 1 | Assets, profiles, intake, provenance, RLS, lifecycle и dry-run runner | Искусственный scoped report проходит полный путь до informational результата; forged binding, duplicate/conflict, timeout и cross-org доступ отклоняются | 4–6 |
| 2 | checkdmarc adapter и независимый DNS control | Работает без M365 connection; fixtures всех DNS states; разрешённый тестовый домен сверяется независимо; coverage и отчёт честно показывают DKIM unknown | 3–5 |
| 3 | TLS/SSH adapters и process/network limits | Положительные/отрицательные loopback fixtures, SNI, scope escape, skip-rate-test, cancel и cleanup; затем точные согласованные endpoints | 3–5 |
| 4 | Nuclei allowlist и границы negative evidence | Каждый template принят на vulnerable/fixed corpus; OAST/raw/code/stress выходы закрыты; partial/no-output не дают ложного pass | 5–7 |
| 5 | KEV enrichment и reviewed software workflow | Existing matcher и policy review сохранены; stale/partial feed, неоднозначный product и rollback проверены; один CVE не размножает finding | 2–4 |
| 6 | Полный report/finding lifecycle и пилот | Сквозной импорт → finding → исправление fixture → квалифицированная перепроверка; delete/export/restore/replay и immutable report пройдены; 2–3 клиента с утверждённым scope | 4–6 |

Итого основной v1: **23–36 рабочих дней**, примерно **5–8 рабочих недель**; календарный срок увеличится на ожидание и окно наблюдения. Первый полезный DNS результат после этапов 0–2 — **9–14 рабочих дней**. Уточнить оценку после этапа 1, когда известны реальный parser corpus и объём контракта.

Независимые и следующие этапы:

| Этап | Работа и критерий | Оценка |
| --- | --- | --- |
| CI | Trivy/Gitleaks CLI по exact release/SBOM/image; redacted artifacts, DB freshness, pinned dependencies и воспроизводимый local run | 1–2 дня |
| M365 | Выбрать subset Maester на одном согласованном tenant; роли/scopes по каждому тесту, стабильный JSON parser, skipped/identity redaction; сравнить с нашим collector | 4–7 дней |
| M365 scenarios | Отдельный ограниченный Graph What If adapter с имеющимся Policy.Read.All, scenario coverage и новым видом evidence; фактические входы и sign-in API не включены в этот объём | 3–5 дней |
| ОС | HardeningKitty/mSCP/Lynis reference corpus по текущим платформам; отдельная сверка user/machine/MDM/locales, перечень полезных новых native checks | 3–5 дней для первоначального сравнения |
| Password | Продолжить существующий отдельный план: реальные разрешённые форматы, упаковка user runtime, provenance и retention; не включать в стоимость network v1 | Отдельная оценка |
| Backup | Использовать текущий provider и доказательство restore; работа зависит от его API/export и выбранного workload | Отдельная оценка |

Первоначальные 3–5 дней reference сравнения ОС не означают готовность всех новых checks или массового развёртывания. Полный formal audit, ZAP auth contexts, OpenVAS, public cloud, BloodHound, Wazuh и Atomic Red Team требуют собственных scope и estimates.

Для M365-003 сохранять существующий finding/unknown, пока новая модель не умеет доказать результат в полном согласованном охвате. Ручной контрпример или один положительный вход не подменяют tenant-wide coverage. Контролируемый вход выполняет владелец выбранного аккаунта; старый MFA claim, PRT/SSO или отсутствие prompt не являются самостоятельным доказательством нового challenge или его отсутствия.

## Набор обязательных проверок

1. Isolation: другой organizationId/assetId/tenant, shared IP, IDNA collisions, revoked/expired scope и неавторизованная роль.
2. Intake: unknown schema/fields, oversized/deep JSON, malformed/truncated output, future/stale times, ложные counters, повтор с иным digest и XSS/CSV formula content.
3. Network: DNS rebinding, redirects, IPv6/private/link-local destinations, вывод за port/path scope и отказ resolver.
4. Execution: command injection, превышение time/output/resources, отмена, kill/restart, потерянный receipt, lease fencing и отсутствие orphan scanner.
5. Evidence: skipped/empty/partial/error не дают pass, один проверенный fail не скрывается соседним error, повторный scanner не дублирует риск, scope change не закрывает старый finding.
6. Lifecycle: export/delete/offboarding, retention, restore/replay, re-import, audit и неизменность ready reports.
7. Scale: искусственный набор 40 организаций и 400 devices плюс отдельно заданные domain/service assets; измерить очередь и память. Не превращать 400 устройств автоматически в 400 внешних целей.
8. UI/report: nb/nn/en, desktop/mobile, coverage и provenance; при изменении UI выполнить ui-layout-audit. Архитектура не требует нового продукта или неограниченной страницы raw scanner logs.

На локальных этапах использовать синтетические inputs и собственные loopback services. Живые обращения и установки выполняются лишь на следующем отдельно согласованном точном scope; прежние разрешения на M365 collection, Mac lifecycle или Atera не расширяются этим планом.

## Пилот и решение о расширении

Начать с одного внутреннего тестового набора и затем 2–3 согласованных клиентов. Предлагаемое окно наблюдения — 14 календарных дней после стабильного запуска, при сохранении индивидуальных сроков согласия. Действующее M365 окно до 5 ноября 2026 года в 09:30 Осло не продлевается этим планом.

Фиксировать: onboarding/time техника, % утверждённых assets с полным свежим результатом, unsupported/skipped/errors, подтверждённые ложные срабатывания и дубли, длительность/jobs/resources, время разбора и закрытия finding. Coverage считается по утверждённым assets/checks, не по неизвестному полному парку.

Обязательные условия выпуска: ноль cross-org leaks и secret exposure в qualification corpus; ноль ложных pass из error/partial; все выбранные templates имеют vulnerable/fixed proof; timeout/cancel/rollback/restore проходят. Числовые SLO производительности и допустимую долю ложных срабатываний согласовать на этапе 0 и подтвердить измерениями до расширения.

## Условия перехода к внедрению

Выбор стека и локальная подготовка документов не меняют production. Перед добавлением конкретной production dependency представить владельцу её release/hash/license, состав, режим запуска, обработку данных, результат локальной проверки и точный diff. Отдельно согласуются deployment, платные ресурсы, новые credentials/grants и scope клиентских испытаний.

После допуска двигаться по этапам. OpenVAS/Wazuh/BloodHound/Prowler не устанавливать «на будущее»; критерий их возвращения — подтверждённая клиентская задача, которую выбранный стек не решает с разумной стоимостью.
