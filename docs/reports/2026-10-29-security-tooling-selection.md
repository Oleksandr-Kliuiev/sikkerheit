# Выбор бесплатных инструментов безопасности для Sikkerheit

Дата оценки: 29 октября 2026 года. Проект: около 40 клиентов и 400 компьютеров, один разработчик, Atera как канал обслуживания, собственные агенты и портал Sikkerheit. Это выбор архитектуры и кандидатов, а не допуск к установке, новым grants или сканированию клиентов. План исполнения — [интеграция](../dev/security-tooling-integration-plan.md).

## Решение

Сохранить собственный сборщик, Atera, PostgreSQL, механизм оценок и immutable отчёты. Добавлять небольшие изолированные исполнители и проверяемые справочники через общий контракт результатов.

| Слой | Выбор | Роль |
| --- | --- | --- |
| Регулярные факты компьютеров | Существующие native collectors + подтверждённые данные Atera | Шифрование, firewall, Defender/XProtect, обновления, локальные права, покрытие |
| Домен и внешние сервисы | checkdmarc, testssl.sh, ssh-audit, затем ограниченный Nuclei | Новый охват без обязательного M365-подключения |
| Уязвимости ПО | Существующий reviewed vendor/NVD catalog + CISA KEV | Достоверное сопоставление продуктов и приоритет подтверждённой эксплуатации |
| M365 | Существующий read-only Graph collector; Maester как дополнительный аудитор | Сохранить рабочие проверки; расширять охват выбранными тестами и независимой сверкой |
| Сборки Sikkerheit | Существующий CycloneDX SBOM + Trivy + Gitleaks CLI | Зависимости, контейнеры, конфигурации и секреты в истории Git |
| Backup | Существующий Restic и отдельное доказательство восстановления workload | Свежесть копии, целостность, фактическое восстановление |
| Проверка профилей ОС | HardeningKitty, mSCP, Lynis в лаборатории и по запросу | Источники дополнительных правил и независимая квалификация native checks |

Для регулярного контура не нужны ещё одна система управления агентами, отдельный SIEM, графовая БД или коммерческий feed. Эти классы инструментов остаются кандидатами для отдельных клиентских задач.

«Бесплатно» здесь означает отсутствие обязательной платы за выбранные движки и нужные им открытые данные. Существующий сервер, трафик, хранилище, время техника и имеющиеся лицензии Microsoft остаются расходами. Расширение охвата, требующее покупки Entra/Defender/Intune, не входит в бесплатный базовый стек.

## Критерии и метод выбора

Бесплатность — обязательный фильтр: проверить конкретную версию, engine, templates, feed, wrapper и модель использования MSP. Наличие открытого репозитория или бесплатной пробной версии недостаточно.

После этого сравниваются:

1. Дополнительный охват именно наших клиентских рисков, включая компьютеры и сервисы без M365.
2. Достоверность фактов: свежесть, полнота, поддерживаемые платформы, различение fail и unknown.
3. Совместимость: машинный формат, возможность изолированного запуска, отсутствие обязательного vendor cloud.
4. Сопровождение одним разработчиком: обновления, ложные срабатывания, версии правил, нагрузка и дополнительные службы.
5. Контроль данных и воздействия: секреты, права, сетевые назначения, возможность ограничить проверки.

Решения «основа», «дополнение», «лаборатория», «резерв» и «исключить из базового стека» относятся к Sikkerheit. Это инженерное сравнение; оценки производительности инструментов в нашей среде ещё не измерены.

## Исходная архитектура и реальные пробелы

Текущий contract_catalog содержит **67 проверок**: M365 12, WIN 24, MAC 10, LIN 12, SYS 9. Количество вычислено импортом каталога; оно не означает нативную квалификацию или включение всех проверок у клиентов.

| Существующий участок | Что переиспользовать | Что изменить |
| --- | --- | --- |
| Assessment/OrganizationAssuranceInputs.cs | Проверки schema, organization binding, размера и времени | MailSnapshotFile принимается только при активном tenant connection и совпадении tenantId; независимому DNS-аудиту нужен собственный вход |
| Assessment/OrganizationAssurance.cs, AssuranceRules.cs | Оценки, полнота, история, связь с policy | SYS-009 сейчас оценивает общий mail snapshot со SPF/DKIM/DMARC; DNS-only evidence не должно изображать полный почтовый аудит |
| tools/atera/software_catalog.py | Allowlist vendor/NVD, reviewed mapping и bounded pagination | Добавить KEV enrichment и воспроизводимое происхождение данных; второй NVD connector не нужен |
| Assessment/SoftwareProductMatching.cs | Exact name/publisher/architecture и ограниченное сравнение версий | Не подменять существующую строгую модель fuzzy/CPE угадыванием; расширять правила сопоставления явно |
| tools/release/sbom.py, .github/workflows/ci.yml | Уже существующий CycloneDX 1.6 из lock files | Проверять уязвимости SBOM и точного опубликованного образа; lock-file SBOM не доказывает состав установленного runtime |
| Jobs/, Assessment/, Reports/, Operations/ | Очередь, leases, policy revisions, findings, audit и отчёты | Изолировать тяжёлые probes от web/Graph и добавить внешние assets, provenance, lifecycle |
| tools/password_audit/ | Локальный анализ выбранных экспортов и закрытый результат | Реальные форматы, упаковка, provenance и retention остаются отдельными работами |

Собственные источники уже дают часть нужного результата. Проектное разделение ролей — [Atera и Sikkerheit](../dev/atera-responsibility-plan.md), [расширенные проверки](../dev/security-expansion.md), [границы модулей](../dev/module-boundaries.md).

## Сеть и веб

### Nuclei — основа ограниченного поиска известных рисков

Сильная сторона — большой набор шаблонов и JSONL без необходимости поддерживать собственный движок сетевых тестов. Engine и основной templates repository имеют MIT-лицензию. Выбирать конкретные проверенные templates по нужным клиентам сервисам; подпись шаблона подтверждает происхождение, но не отсутствие воздействия.

Главный недостаток для нашего отчёта: отсутствие finding не доказывает исполнение каждой проверки и полноту поверхности. Нужны manifest ожидаемых templates, ошибки выполнения и отдельная coverage; до этого импортировать положительные находки без автоматического pass. Отключить внешние OAST callbacks, произвольные code/headless/fuzzing templates, автоматические обновления во время запуска и raw request/response output. Решение: включить после общего runner и простых probes.

Источники: [engine license](https://github.com/projectdiscovery/nuclei/blob/main/LICENSE.md), [templates license](https://github.com/projectdiscovery/nuclei-templates/blob/main/LICENSE.md), [выполнение](https://docs.projectdiscovery.io/opensource/nuclei/running), [CLI и параметры](https://github.com/projectdiscovery/nuclei).

### testssl.sh — основа TLS

Проверяет согласованные TLS/STARTTLS endpoints и выдаёт машинный JSON. Это удобнее, чем самостоятельно поддерживать базу алгоритмов и криптографических проверок. GPLv2 допускает использование при выполнении её условий; упаковка скрипта и сопутствующих бинарных компонентов требует собственного учёта лицензий.

Стоимость — время соединений, зависимость от TLS backend и необходимость различать невозможность handshake, сетевой отказ и подтверждённый дефект. Для recurring режима выбрать ограниченный профиль; полный набор probes не запускать как неизменяемый безопасный default. Hostname, SNI, порт, точка запуска и время должны быть частью evidence. Решение: отдельный серверный executable/контейнер, сначала внешние тестовые сервисы.

Источник: [официальный проект, форматы и лицензия](https://github.com/testssl/testssl.sh).

### ssh-audit — основа SSH с изменённым профилем запуска

MIT, JSON и узкая предметная область делают адаптер небольшим. Проверяет предлагаемые сервером алгоритмы и дополняет чтение sshd configuration нашим LIN-004. Не подтверждает корректность всех способов аутентификации, effective Match sections и прав пользователей.

Существенная деталь: стандартный аудит может включать connection-rate test. Наш профиль обязан отключать его через поддерживаемый выбранной версией skip-rate-test, запрещать DHEat и ограничивать concurrency. Проверку отказа этого профиля включить в допуск, а не полагаться на default CLI. Решение: включить рядом с TLS, только для явно зарегистрированных SSH endpoints.

Источник: [режимы, JSON, MIT и skip-rate-test](https://github.com/jtesta/ssh-audit).

### OpenVAS Community — резерв для обследования внутренних сетей

Преимущество — широкий network vulnerability assessment, включая устройства, где своего агента нет. Недостатки — отдельный manager/scanner/feed stack, сопровождение БД и базы тестов, квалификация authenticated scans и нагрузка. Открытый Community Feed не равен Enterprise Feed: часть enterprise tests и compliance content отсутствует.

Компоненты и данные имеют GPL/AGPL/ODbL условия; готовый продукт OPENVAS FREE обозначен поставщиком как non-commercial и не должен подменять Community source edition в выборе MSP. Официальная инструкция Community Containers предназначена для знакомства и тестирования, а не готового production-развёртывания. Решение: не включать в базовый стек; отдельный PoC, если клиенту нужен внутренний сетевой аудит.

Источники: [лицензии](https://www.greenbone.net/en/license-information/), [сравнение редакций](https://www.greenbone.net/wp-content/uploads/solution_comparison_EN.pdf), [назначение контейнерного руководства и ресурсы](https://greenbone.github.io/docs/latest/22.4/container/index.html).

### ZAP — дополнение для собственных веб-приложений

Apache 2.0, Automation Framework и поддержка веб-контекстов полезны для клиентов с собственным сайтом или API. Но crawling, auth/session handling, исключения URL и ложные срабатывания требуют работы на каждое приложение. Baseline Scan использует spider и passive analysis: это реальный обход сайта, а не полностью пассивное наблюдение сети.

Решение: подготовить импорт отчёта после основной интеграции, автоматический active scan оставить отдельной процедурой. Общий ZAP по всем произвольным SaaS клиентов не соответствует нашему регулярному read-only охвату.

Источники: [лицензия](https://github.com/zaproxy/zaproxy/blob/main/LICENSE), [Automation Framework](https://www.zaproxy.org/docs/automate/automation-framework/), [Baseline Scan](https://www.zaproxy.org/docs/docker/baseline-scan/).

### Nmap — исключить из автоматизированного базового продукта

Для ручной работы техника Nmap полезен как discovery/port/service scanner. Однако NPSL отдельно ограничивает встраивание и использование внутри proprietary products; Windows Npcap имеет дополнительные условия. Запуск отдельным процессом сам по себе не доказывает отсутствие лицензионной проблемы.

Решение: не делать Nmap обязательной производственной зависимостью при критерии гарантированно бесплатного стека. В v1 проверять только зарегистрированные endpoints; широкий discovery всего адресного пространства остаётся явным пробелом. Если он станет необходим, отдельно выбрать и квалифицировать допустимый инструмент.

Источники: [NPSL](https://nmap.org/npsl/), [legal notices](https://nmap.org/book/man-legal.html).

## Microsoft 365 и домены

### Maester — выбранный дополнительный аудитор M365

MIT, тесты Microsoft security configuration и машиночитаемые отчёты подходят для независимого аудита и onboarding. Выбрать стабильную ветку и фиксированный набор тестов: документация различает release и preview с изменениями runtime/форматов. Приоритет — проверки, которых ещё нет в M365-001…012, а не дублирование всех findings.

Maester рассчитан на чтение, но optional privileged scopes, mail/Teams notification scopes и дополнительные сервисы требуют отдельного выбора. Не запускать общий запрос всех scopes и не расширять существующее Graph-приложение автоматически. Изолированный operator run и минимизированный импорт — первый путь; собственный регулярный Graph collector остаётся основным. Skipped tests не превращаются в pass. Сырой экспорт может содержать реальные identities.

Источники: [проект и MIT](https://github.com/maester365/maester), [подключение и scopes](https://maester.dev/docs/connect-maester/), [экспорт и redaction](https://maester.dev/docs/export-results/).

Для нашего M365-003 есть более прямой путь улучшения: специальный вызов Graph v1.0 What If Evaluation API с уже предусмотренным Policy.Read.All. Общий Maester для этой единственной задачи не обязателен. В GraphClient нужен узкий метод evaluate с типизированным сценарием и прежними quota/retry guards, а не произвольный POST. Симуляция остаётся отдельным видом evidence; реальные sign-in events требуют отдельного AuditLog.Read.All, которого текущий базовый список grants не включает.

Источники: [What If API и permissions](https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-evaluate?view=graph-rest-1.0), [границы симуляции](https://learn.microsoft.com/en-us/entra/identity/conditional-access/what-if-tool), [sign-in permissions](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0).

### ScubaGear — независимая расширенная приёмка, не второй recurring engine

CC0 для основного проекта, готовые SCuBA policies и HTML/JSON/CSV дают полезную контрольную точку для Exchange, Entra, Teams, SharePoint и других продуктов. Профили SCuBA требуют адаптации к согласованной политике клиента; fail по американскому baseline не является автоматически нарушением нашей политики.

Есть отдельные зависимости, поддерживаемая Windows execution environment и permissions для выбранных продуктов. Брать ScubaGear, когда нужен конкретный охват SCuBA или независимая сверка; не устанавливать одновременно весь Maester и ScubaGear для одинаковых recurring checks. Решение: резервный импорт baseline report после Maester, без автоматического переноса его оценок в M365-003.

Источники: [проект и выходные форматы](https://github.com/cisagov/ScubaGear), [CC0](https://github.com/cisagov/ScubaGear/blob/main/LICENSE), [execution](https://github.com/cisagov/ScubaGear/blob/main/docs/execution/execution.md), [permissions](https://github.com/cisagov/ScubaGear/blob/main/docs/prerequisites/permissions.md).

### checkdmarc — первый новый клиентский адаптер

Apache 2.0, JSON/CSV и проверки SPF/DMARC/DNSSEC/MTA-STS/TLS reporting закрывают полезный пробел без учётных данных M365. Предпочесть отдельный Python executable/образ, чтобы не вводить Python-библиотеку внутрь .NET Host. По умолчанию отделить DNS/HTTP policy чтения от опционального подключения к MX.

Он не подтверждает enabled DKIM и фактическую подпись исходящих сообщений, SMTP AUTH или forwarding в tenant. Не присваивать pass всему SYS-009 из двух DNS записей. Нужны отдельная domain asset identity, IDNA/поддомены, DNS errors и TTL, а также сохранение непроверенных измерений. Решение: первый PoC после контракта импорта.

Источники: [функции и Apache 2.0](https://github.com/domainaware/checkdmarc), [документация](https://domainaware.github.io/checkdmarc/).

## Компьютеры и профили ОС

### osquery — резервный источник отдельных фактов

Позволяет читать OS state через SQL и выбирать Apache 2.0 из двух предложенных лицензий. Подходит для изучения недостающих таблиц, разовых фиксированных запросов и проверки решений собственного collector.

Для нас универсальный второй daemon означает упаковку, обновление, права, дополнительные данные и повторную квалификацию OS/architecture. SQL tables и полнота различаются по платформам; установка движка не делает одинаковыми Windows ARM64, Windows x64 и macOS. Решение: сначала сравнить несколько полезных фактов в лаборатории. Добавлять только если доказано снижение стоимости собственного сбора; не создавать Fleet-подобную платформу поверх него.

Источники: [назначение](https://osquery.io/), [выбор лицензии](https://github.com/osquery/osquery/blob/master/LICENSE), [архитектура](https://osquery.readthedocs.io/en/stable/).

### HardeningKitty — источник правил и независимый Windows-аудит

MIT и режим Audit с CSV позволяют быстро проверить больший набор настроек, чем наши текущие WIN checks. Но шаблоны нужно согласовать с версией и назначением Windows; документация предупреждает об ошибках на неанглийских системах. Машинный аудит и user settings требуют разных контекстов прав.

Решение: лабораторный/reference tool, затем ограниченная операторская проверка. Каждое полезное правило переносить в native collector только после сопоставления фактического источника и негативного теста. HailMary/GPO/remediation режимы не входят в интеграцию проверки. Норвежская локаль и ARM64 — обязательные отдельные случаи квалификации.

Источник: [режимы, ограничения и MIT](https://github.com/scipag/HardeningKitty).

### mSCP — выбранная база для развития MAC checks

Проект генерирует compliance scripts, profiles и документацию для выбранных правил Apple platform security. Полезен как база дополнительных MAC checks и независимый эталон, но чтение preference ещё не доказывает effective MDM policy или фактическое поведение.

Решение: брать версионированные audit rules по поддерживаемой macOS и проверять их отдельно от enforcement. Основной материал CC BY 4.0 с исключением некоторых Apple Vendor Description; сохранять attribution и не копировать исключённый текст. Выполнение всех сгенерированных скриптов без разбора режима не является нашим способом интеграции.

Источники: [проект](https://github.com/usnistgov/macos_security), [точные условия](https://github.com/usnistgov/macos_security/blob/main/LICENSE.md).

### Lynis — выбранный reference для Linux

GPLv3, локальный аудит Unix-систем и текстовый machine report делают его полезным для расширения LIN checks без новой центральной платформы. Он также поддерживает macOS, но mSCP лучше соответствует нашей задаче Apple-specific policies.

Потребуется разбор report format, фиксированные test IDs и поддерживаемая конфигурация. Числовой hardening index нельзя превращать в вероятность взлома или общий балл Sikkerheit. Решение: offline fixture parser и независимый аудит согласованных Linux-лабораторий; recurring native checks расширять по проверенной ценности. Enterprise plugins/cloud не являются частью бесплатного выбора.

Источники: [платформы и GPLv3](https://cisofy.com/downloads/), [условия Community](https://cisofy.com/legal/), [report file](https://cisofy.com/faq/).

### OpenSCAP и ComplianceAsCode — резерв для формальных требований

LGPL 2.1 у scanner и BSD 3-Clause у основного ComplianceAsCode content. Сильная сторона — формальные XCCDF/OVAL/ARF результаты и profiles; слабая для нашего MSP — необходимость подбирать точный продукт, версию, профиль и трактовать not applicable/not checked.

Решение: подключать для клиента, которому требуется конкретный поддерживаемый benchmark. В обычном Linux-контроле начать с собственного collector и Lynis. Не загружать произвольный XML с внешними entities и не включать remediation. Движок и лицензии сторонних benchmark documents проверяются раздельно.

Источники: [OpenSCAP](https://github.com/OpenSCAP/openscap), [content](https://github.com/ComplianceAsCode/content), [лицензия content](https://github.com/ComplianceAsCode/content/blob/master/LICENSE).

## Уязвимости программ и безопасность сборок

### Trivy — выбран для сборок и поддерживаемых workloads

Apache 2.0, CVE/SBOM, misconfiguration и secret scanners позволяют закрыть несколько задач одним CI-инструментом. Переиспользовать наш CycloneDX и дополнительно сканировать точный OCI image: сведения lock files и runtime filesystem имеют разные границы.

Trivy не является универсальным детектором уязвимости всех программ из Windows uninstall registry. Не подменять им WIN-016. Версия vulnerability DB, поддержка package ecosystem, scanner errors и список development dependencies должны быть видимы. Решение: CI и VPS image qualification; client workload scan только при точном поддерживаемом источнике. Новые сторонние CI binaries/образы требуют фиксации provenance.

Источник: [поддерживаемые классы целей, scanners и Apache 2.0](https://github.com/aquasecurity/trivy).

### Grype и Syft — альтернатива Trivy, не параллельный обязательный стек

Grype под Apache 2.0 проверяет container/filesystem/SBOM и поддерживаемые package ecosystems. Syft под Apache 2.0 строит SBOM из image/filesystem и дополняет Grype. Эта пара полезна, если PoC покажет лучшую точность именно на наших .NET/npm/OS components. Для первого этапа дополнительные SBOM collectors не нужны: CycloneDX уже формируется в проекте.

Решение: сохранить Grype как comparator на одном искусственном и одном точном build artifact. Переходить при измеримом преимуществе по missed vulnerabilities, false positives или сопровождению. Syft оценивать только при обнаруженной неполноте текущего SBOM; не заменять существующую offline lock-file сборку ради нового названия инструмента.

Источники: [Grype, форматы и лицензия](https://github.com/anchore/grype), [Syft, состав SBOM и лицензия](https://github.com/anchore/syft).

### Gitleaks CLI — выбран; Betterleaks — резерв

Оба проекта MIT. Gitleaks известен как Git/file secret scanner; текущий maintainer объявляет feature-complete режим с будущими security patches и развитие Betterleaks. Это причина следить за сопровождением, а не автоматически менять движок.

Решение: фиксированный CLI в собственном CI step с redacted output, контролем истории и allowlist. Отдельный gitleaks-action имеет собственную лицензию и процедуру получения бесплатного ключа для organization repositories; он не нужен выбранному CLI пути. Betterleaks сравнить на одном корпусе fake secrets перед возможной заменой. Проверка находит секрет, но удаление строки не заменяет отзыв скомпрометированного credential.

Betterleaks также поддерживает HTTP validation найденных credentials. В нашем профиле такие обращения не разрешаются автоматически: secret detection и использование найденного ключа для внешнего запроса — разные действия.

Источники: [Gitleaks](https://github.com/gitleaks/gitleaks), [Betterleaks](https://github.com/betterleaks/betterleaks), [условия wrapper action](https://github.com/gitleaks/gitleaks-action).

### NVD и vendor advisories — основа сопоставления; KEV — приоритет

NVD уже используется нашим bounded connector; нужны reviewed product mappings и точная интерпретация affected versions. NVD имеет задержки, ограничения API и неполные записи. Наличие CVE по похожему CPE не доказывает применимость к установленному экземпляру.

KEV — открытый CC0 каталог подтверждённой эксплуатации с JSON/CSV. Использовать как дополнительный приоритет для уже сопоставленного CVE. Отсутствие CVE в KEV не означает отсутствие эксплуатации. Vendor catalog не обновляет policy без существующей процедуры review. Решение: один общий snapshot/feed cache, не запрос на каждый из 400 компьютеров.

Источники: [NVD](https://www.nist.gov/itl/nvd), [официальный KEV mirror и CC0](https://github.com/CISAGov/kev-data), [существующая реализация](../../tools/atera/software_catalog.py).

## Backup и пароли

### Restic — развивать существующий путь

BSD 2-Clause, уже согласован владельцем и используется проектом. Разделить свежесть backup, успешность задания, проверку структуры, чтение data packs и восстановление конкретного workload. Обычный check не читает все data packs; read-data/read-data-subset дают иной охват и стоимость чтения.

Решение: reuse backup/restore evidence и SYS-005/006. Полный restore с проверкой приложения не заменять успешным check. Restic не читает резервные копии произвольного Acronis/Veeam; там нужен подтверждённый provider API/export. Не вводить новый backup продукт каждому клиенту ради унификации отчёта.

Источники: [лицензия](https://github.com/restic/restic), [проверка репозитория](https://restic.readthedocs.io/en/stable/045_working_with_repos.html), [наш профиль](../dev/vps-deployment.md).

### Локальный password audit и HIBP — отдельный пользовательский компонент

Существующий локальный анализатор сохраняется. Pwned Passwords API бесплатен и использует prefix range; email/domain breach APIs — отдельная услуга с другой авторизацией. Для API возможен минимальный исходящий hash-prefix запрос, но требуется согласованный профиль обмена. Offline полный corpus потребует иного индекса, чем нынешний bounded prototype.

Решение: не связывать CSV secrets с network runner, root/service или центральными finding fingerprints. Нет универсального бесплатного API для чтения фактических паролей всех SaaS. MFA registration, policy simulation и контролируемый вход остаются разными доказательствами; никакой из выбранных сканеров этого различия не устраняет.

Источники: [HIBP API](https://haveibeenpwned.com/API/v3), [текущий прототип](../dev/password-audit.md), [проект retention](../dev/password-audit-retention-draft.md).

## Большие платформы и активные испытания

### Wazuh — резерв при появлении отдельной услуги мониторинга

Открытый agent/manager stack собирает логи, inventory, configuration и integrity events. Полезен для постоянной корреляции событий, но потребует хранения, tuning, обновлений и разбора alerts. Это другая эксплуатационная нагрузка по сравнению с периодическими отчётами.

Решение: не добавлять второго endpoint daemon и SIEM в текущий базовый MSP-пакет. Если у клиента Wazuh уже есть, рассмотреть ограниченный API import нужных фактов. Лицензии engine, rules, dashboard и indexer разбирать отдельно; наличие GPL у основной части не описывает весь стек. Не объявлять Wazuh заменой действующего EDR.

Источники: [agent и функции](https://documentation.wazuh.com/current/getting-started/components/wazuh-agent.html), [лицензия основной части](https://github.com/wazuh/wazuh/blob/main/LICENSE).

### BloodHound CE — резерв для анализа прав AD/Entra

Основной проект Apache 2.0, графовый анализ находит цепочки доступа, которые трудно выразить простыми counts локальных администраторов. Но нужны отдельные collectors, точный directory scope, чувствительные permission graphs и дополнительный database stack.

Решение: отдельная услуга углублённого identity audit и импорт отобранных результатов. Не ставить всем 40 клиентам; сначала наличие AD/сложного Entra и польза конкретного сценария. Лицензия CE не подменяет проверку SharpHound/AzureHound и зависимостей. Найденный путь — модель отношений, а не доказательство выполненного проникновения.

Источник: [архитектура, collectors и лицензия](https://github.com/SpecterOps/BloodHound).

### Prowler OSS — резерв для клиентского public cloud

Apache 2.0 и cloud security checks полезны при появлении AWS/Azure/GCP resources в согласованном охвате. Наш VPS-профиль не использует Azure infrastructure API, а M365 app не даёт доступа к Azure subscriptions.

Решение: не разворачивать сейчас. Добавить import adapter только при реальном клиентском cloud workload, ограниченных read roles и выбранных checks. Open-source CLI и коммерческая hosted platform — разные варианты. Сканер не отменяет стоимость самого облака и требования к доступу.

Источник: [Prowler OSS](https://github.com/prowler-cloud/prowler).

### Atomic Red Team — отдельная квалификация обнаружения

MIT tests позволяют воспроизводить конкретные техники и проверять реакцию защиты. Они выполняют реальные действия и могут менять систему, скачивать зависимости, создавать процессы или вызывать alerts. Набор tests не является read-only scanner и не доказывает полноту EDR.

Решение: лабораторная программа с поштучно рассмотренными tests, исходным состоянием, cleanup и сопоставлением ожидаемого alert. В регулярный job runner не включать. Применение на клиентском устройстве требует самостоятельного scope испытания; разрешение на обычную проверку компьютера этого не даёт.

Источник: [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team).

## Что улучшится и что останется за пределами

| Направление | Улучшение выбранного стека | Сохраняющаяся граница |
| --- | --- | --- |
| Клиенты без M365 | Домены, TLS, SSH, зарегистрированные внешние сервисы | Нет утверждения полного обнаружения всех assets |
| Компьютеры | Независимые reference checks и более точный CVE priority | Физическая защита, TPM/BitLocker и platform behavior требуют native qualification |
| Почта | DNS и transport security плюс существующий Exchange exporter | DNS не доказывает tenant configuration и доставку подписанного письма |
| M365 | Дополнительные tests и воспроизводимый baseline audit | Состав scopes/licences и реальный вход проверяются отдельно |
| Backup | Разделённые доказательства копии, целостности и восстановления | Неуниверсальный доступ к закрытым форматам других providers |
| Собственный продукт | CVE/SBOM и secret checks в CI | Scan не заменяет review, обновление и проверку точного опубликованного binary |
| Отчёт | Происхождение, полнота, свежесть и проверка исправления | Процент coverage не означает вероятность отсутствия взлома |

## Итоговая очередность

1. Контракт внешних assets/results, provenance, lifecycle и изолированное исполнение.
2. checkdmarc; затем testssl.sh и ssh-audit.
3. Ограниченный Nuclei и KEV enrichment существующего software catalog.
4. Отчёты, закрытие находок только при достаточном повторном evidence, пилот 2–3 клиентов.
5. Maester на согласованном tenant; reference qualification HardeningKitty/mSCP/Lynis.
6. Отдельно CI Trivy/Gitleaks с существующим SBOM; это небольшой независимый этап, который можно выполнить раньше.

Выбор не является установкой production dependencies. Для каждого выбранного release до внедрения нужны лицензии его полного состава, поддерживаемые ОС/архитектуры, source/hash, формат отчёта и локальный qualification corpus. Конкретные шаги, оценки и критерии завершения — в [плане](../dev/security-tooling-integration-plan.md).
