# Atera: чтение API и локальная сверка инвентаря

## Доступные данные проверены — 2026-10-27

Актуальное продолжение: [Chrome / Excel A Dale / API](../reports/2026-10-27-atera-chrome-exports.md). `https://api.atera.com/devportal` публикует OpenAPI3.0.4 и GET `/api/v3/agents/{deviceGuid}/installed-patches` / `available-patches`. Реальный Windows sample проверен через Chrome после применения владельцем существующего token: GET карточки подтверждает A Dale, оба patch GET вернули200/совпавший DeviceGuid/timestamp,16installed и9available;9совпало с Excel. Available содержит8drivers/1definition, а не9уязвимостей. Software Detailed Excel проверен:275groups/387rows/5names, без IDs/timezone. Для интеграции нужны reviewed bindings;6APIagents→5report devices не становится100%охватом. Token settings прочитаны, ключи не менялись; null/empty/errors и другие платформы ещё требуют квалификации.

Patch Status Summary Excel A Dale тоже проверен: Summary0/0/1/4,4vulnerable rows/21device-patch occurrences; Top10 не является полной матрицей обновлений, device IDs/scan timestamps отсутствуют. Видимый путь: **Reports → Monitoring → Patch status summary**, затем A Dale / All / Hide excluded patches=false / Generate → Export → Excel. Это фильтр чтения, не изменение patch exclusion policy. Для автоматического контроля нужен квалифицированный per-device API source; штатные collectors этим не отключаются. Следующий абзац описывает утренний API-only этап.

[Матрица источников, ограничения и приватные доказательства](../reports/2026-10-27-atera-data-capabilities.md), [план разделения функций](atera-responsibility-plan.md). Новый полный snapshot `.dev/atera/inventory-20261027.json`: 38 клиентов/398 агентов, Online190 на момент чтения. Customers/Agents и по одной detail-карточке Windows/macOS/Linux возвращают200; первая страница Alerts/Tickets также200. Реестр/OS/hardware/disks/LastSeen доступны, но отдельных security/software/missing-update fields в обследованных agent responses нет. Это не утверждение об отсутствии иных API endpoints. Последний контакт старше7суток у115записей не означает отсутствие защиты. UI session/schema/реальные Software Inventory и patch exports/token settings пока не проверены; outbox/mappings/refresh/install не включались.

Повторный согласованный снимок делается существующим `read_inventory.py --fetch --output <новый приватный путь>`; исторические файлы не перезаписываются. Подробности ниже про393агента и Windows readiness относятся к проверке19октября, не к текущему парку.

Дополнение2026-10-25: [переход от отдельных выгрузок и reviewed ID к сверке и предложениям для техника](atera-inventory-planning.md). Локальный `plan_inventory.py` выдаёт новый приватный bundle без API-запросов. Реальные bindings не назначаются автоматически, M365-доступ для этого этапа не нужен.

## Подключение проверено — 2026-10-19

Настоящие GET Customers/Agents с локально сохранённым Bearer token прошли: **38 клиентов, 393 агента**, 213 отмечены API как Online. Прочитаны все 2/20 страниц, ID не повторяются, counts/nextLink проверены. Полный отчёт — [протокол подключения](../reports/2026-10-19-atera-api.md). Это чтение инвентаря, не тест установки, не подтверждение фактической архитектуры ПК и не сопоставление с Sikkerheit. Scope/expiry/IP restrictions token в панели владельца ещё не проверены.

`tools/atera/read_inventory.py` по умолчанию выводит offline plan; `--fetch` делает только GET на фиксированный `app.atera.com`, с интервалом не менее секунды между страницами. Bearer token читается из private `.dev/atera/api-key`; значения не попадают в output/аргументы. TLS проверяется, redirects запрещены. На 401/403/429, неверном nextLink, дублях ID, изменении counts или превышении лимита сбор останавливается; частичная выгрузка не получает complete=true. Лимиты: 100 страниц/2000 записей на домен, 2 MiB на response, 20 секунд на запрос. Автоматических retries нет.

```bash
python3 -I tools/atera/read_inventory.py
python3 -I tools/atera/read_inventory.py --fetch
```

Повторная запись существующего `.dev/atera/inventory-20261019.json` запрещена. Это фиксированный лабораторный путь, не production scheduler; перед новым согласованным сбором сохранить предыдущие доказательства отдельно. Поиск сервера/новые ключи/изменения Atera не выполняются.

Снимок (0600, private каталог 0700, вне Git) содержит только customerId/name и agentId/customerId/name/operatingSystem/online/lastSeen. Контакты, Notes, координаты, logged users, IP/MAC, serial и прочие raw поля не сохраняются. Имена ПК/клиентов всё равно являются внутренними данными. Online — значение Atera на момент чтения, не доказательство здоровья Sikkerheit. Страницы проверены на согласованность, но API не предоставляет здесь транзакционного снимка одного момента.

Формат `atera-readonly-inventory-v1` — выгрузка источника, а не автоматически готовый вход сверки ниже. Сначала владелец подтверждает customer/device mappings; затем формируется общий snapshot с текущими Sikkerheit pages. Совпадение имён не подтверждает identity.

**Установить агент через API нельзя:** [официальный Scripts FAQ](https://support.atera.com/hc/en-us/articles/23346314457628-Scripts-FAQ) прямо указывает запуск только через интерфейс Atera или Automation Profiles. Нужны тестовый клиент и Windows x64; запуск/раскатка пока не выполнялись. Наличие API token не заменяет доступ к интерфейсу для этого шага.

Владелец выбрал Atera для RMM/PSA. `tools/atera/check_inventory.py` читает нормализованные локальные снимки Atera и Sikkerheit, проверяет явные связи клиентов и устройств, формирует JSON-отчёт. Сетевых запросов, установки агента, отзыва устройств и создания заявок нет. Ключ API не нужен.

## Возможности

Сверяются неподтверждённые связи в обоих направлениях, отсутствие ранее связанного ID в полном свежем снимке, отзыв, конфликт идентичности, старый контакт и версия ниже явно переданного минимума. Проверяются полнота страниц и свежесть источников.

Совпавшие имена — только кандидаты внутри связанной организации. Они не устанавливают идентичность: `PC-01` может существовать у разных клиентов. Старый контакт Sikkerheit не доказывает, что ПК был онлайн по RMM; это отмечается в результате.

## Вход

Пример с вымышленными данными — `tools/atera/examples/pilot-snapshot.json`. Это формат инструмента, не предполагаемая схема ответа Atera API.

| Поле | Содержание |
| --- | --- |
| `schemaVersion` | Целое `1` |
| `atera.capturedAt`, `sikkerheit.capturedAt` | Время снимка ISO с timezone |
| `atera.complete`, `sikkerheit.complete` | Явное подтверждение полноты в выбранной области |
| `atera.agents` | Нормализованные `agentId`, `customerId`, `name` |
| `sikkerheit.organizations` | `organizationId` и `pages` с ответами `listDevices` |
| `pages[].cursor` | Курсор запроса; первая страница — `null` |
| `pages[].items`, `pages[].nextCursor` | Данные `DevicePage`; последняя страница — `nextCursor=null` |
| `customerMappings` | Подтверждённые `customerId` → `organizationId`, один к одному |
| `deviceMappings` | Подтверждённые `agentId`, `organizationId`, `deviceId`, один к одному |

Не подтверждать полноту, если выгрузка ограничена страницей или фильтром, исключающим устройства выбранных клиентов. Неверная цепочка страниц, повторные ID и связь через границу клиента отклоняются. Неизвестные поля источников не копируются в отчёт.

## Запуск

Из корня репозитория, без доступов:

```bash
python3 -I tools/atera/check_inventory.py \
  --input tools/atera/examples/pilot-snapshot.json \
  --report .dev/scaling/atera-example-report.json \
  --as-of 2026-10-17T12:00:00Z \
  --minimum-agent-version 0.1.0
```

Для реальных снимков убрать `--as-of`: используется текущее UTC-время. По умолчанию свежесть снимка — до 24 часов, старый контакт — более 48 часов. Параметры: `--snapshot-max-age-hours`, `--stale-hours`. Версии сравниваются численно; без минимальной версии эта проверка не выполняется.

Коды завершения: `0` — сравнение полных свежих снимков выполнено, даже при найденных расхождениях; `2` — полнота или свежесть не подтверждена; `1` — ошибочный вход или запись. `comparisonComplete` означает достаточность снимков, а не исправность устройств или покрытие проверок.

Отчёт содержит область клиентов, время источников, сводку и `issues`. `unlinked_agent`/`unlinked_device` требуют проверки связи. `mapped_device_missing` и `mapped_atera_agent_missing` требуют достаточного снимка источника; `coverage_unconfirmed` не объявляет устройство отсутствующим. `last_seen_old` не подтверждает онлайн-присутствие по RMM.

Отчёт может содержать имена ПК и ID клиентов. В macOS/Linux файл имеет права `0600`; `.dev/` исключён из git. В Windows использовать каталог с доступом ответственных сотрудников. Вход не перезаписывается, максимальный размер — 10 MiB.

```bash
python3 -I -m unittest discover -s tools/atera/tests
```

## Следующий этап API

### Что подготовить владельцу — сверено 2026-10-19

Если token уже есть, сохранить его скрытым локальным вводом, без передачи в чат:

```bash
python3 -I /Users/oleksandr/sikkerheit-development/tools/atera/save_api_key.py
```

Скрипт для Mac создаёт `.dev/atera/api-key` (0600, каталог 0700, исключён из Git), не перезаписывает существующий файл и **не обращается к API**. Наличие файла ещё не означает успешный вход, проверку scope/expiry или выполненную выгрузку. Для текущего JWT нужен `Authorization: Bearer`; legacy `X-API-KEY` вернул 401, Bearer GET — 200. Клиент не переключает auth scheme автоматически после отказа.

1. Войти в Atera и выполнить MFA локально. Для первой проверки нужна роль техника с доступом к выбранному клиенту, запуску Scripts от SYSTEM и просмотру результатов. Изменение общих политик и доступ ко всем клиентам не нужны.
2. Указать один изолированный тестовый Customer/Folder и **один онлайн Windows 11 x64 ПК/ВМ с установленным Atera Agent**, его agentId и соответствующую организацию Sikkerheit. Подтвердить разрешение устанавливать/обновлять/удалять только Sikkerheit на этом устройстве. Atera Agent не удалять.
3. Fusion ARM64 подходит для нативной лаборатории Sikkerheit, но **Atera Windows Agent официально поддерживает только x64, ARM не поддерживается**: [требования Atera](https://support.atera.com/hc/en-us/articles/23230440105628-Install-Atera-s-Windows-Agent). Для настоящего RMM-теста требуется отдельное x64 устройство.
4. Для последующего API-инвентаря: Admin → Data management → API → New token; короткий срок, Custom access **Read только Customers и Agents**, Specific IPs для согласованного исполнителя. Полный доступ, Write/Delete/Tickets не нужны. Создание token выполняется отдельно с разрешения владельца; секрет вводится/сохраняется локально, не в чат и не в аргументы команд. Для первой проверки RMM через интерфейс API key вообще не требуется.
5. До enrollment проверить, как Atera передаёт секреты и что попадает в output/history. Наш скрипт читает `SIKKERHEIT_ENROLLMENT_KEY` из окружения процесса и очищает его; подстановка enrollment key в текст скрипта/командную строку недопустима. Наличие обычных script variables ещё не доказывает скрытую передачу секрета.

Запуск MSI через Atera зависит от подписанного релиза и доступного HTTPS endpoint Sikkerheit. Эти условия пока не подтверждены; чтение инвентаря можно начать отдельно. Платный тариф или дополнительные лицензии автоматически не подключать.

[Atera описывает](https://support.atera.com/hc/en-us/articles/219083397-Using-the-Atera-API) домены Agents и Customers и токены с ограничением по IP, сроком и Custom access по доменам. Для инвентаря нужны только чтения этих доменов. Ключ не передавать в чат, Git или аргументы команд.

Публичное чтение `app.atera.com/apidocs` требует входа (401). Действующие Customers/Agents, Bearer, envelope/page/nextLink и Online/LastSeen сверены настоящими GET; полная OpenAPI schema при этой проверке не получена. Транспорт/адаптер других доменов и лимиты аккаунта этим не подтверждены. Общая сверка по-прежнему требует подтверждённых mappings и полного свежего снимка Sikkerheit.

Запись заявок требует отдельной части: минимальные права Tickets, подтверждённое соответствие клиентов, устойчивая ссылка на finding, защита от дублей и сверка неопределённого результата отправки. Закрытие заявки Atera не должно само закрывать техническое отклонение: устранение подтверждает повторная проверка источника. Запись заявок здесь не проверялась и не выполнялась.

## Регулярный импорт трёх лабораторий — 27 октября 2026

По поручению владельца реализован отдельный GET-only импорт карточки устройства и двух списков обновлений официального API v3. Имена не используются для связи: проверяются AgentID/CustomerID/DeviceGuid/platform и активная уникальная регистрация Sikkerheit. Scope: только три ранее согласованные лаборатории A Dale; остальные устройства клиента не включены. Период пилотной конфигурации — 5 минут, исходный срок остановки — 5 ноября 09:30 Oslo. По умолчанию worker отключён.

Новый снимок `atera_inventory_run` (0012) отделён от подписанных observations и assessment/finding. Один run на организацию/период, FORCE RLS, экспорт и удаление вместе с организацией, очистка через 90 суток. Отсутствие массива/времени не равно нулю; stale/partial/failed явно показаны. `Device.atera` — optional nullable поле; блок в карточке показывает источник, source timestamp, контакт и обновления, без оценки CVE или команды установки. Установленные обновления: только количество и SHA-256 исходного массива. Software inventory пока остаётся ручным Detailed Excel: поддержанный регулярный API-путь ПО не подтверждён.

Реальные read-only ответы 27 октября: все три пары идентичности подтверждены; все шесть patch GET вернули HTTP200 с ожидаемым DeviceGuid. Windows: 0 available/19 installed; оба Mac: 7 available/55 installed. Семь записей Mac включают альтернативные версии ОС, поэтому не означают семь уязвимостей. Ключ API не получает новых прав; действующий токен не доказан ограниченным только клиентом A Dale на стороне Atera. Ограничение импорта обеспечивается проверенными bindings и GET-only кодом.

Кандидат15 собран поверх точного deployed candidate14r1, image `sha256:1e7e185e274c7f213c1c0bb2a76180c0f9dd969d8bb6064295abae4affeaa884`. В изолированном архиве изменены 19 путей, Reports/M365/Assessment и зависимости побайтно прежние. Проверки: 17 unit/architecture, 11 contract (реальный временный PostgreSQL; scope/identity/null/idempotency/history/RLS/export/retention/delete/cutoff), 2 portal, typecheck/build/lint, стандартная проверка пакета. Package 0.3.2 не пересобирался. Источники/сборка: `tools/pilot/atera_inventory_release.py`, guarded установка/backup/restore/rehearsal/rollback: `atera_inventory_release_remote.py`; приватные доказательства `.dev/atera/regular-import-20261027/` и `.dev/atera-import-deploy-20261027/`.

Состояние установки: владелец явно разрешил хранение существующего API-токена на test VPS vardahei-vps. Ключ provisioned как owner1654/mode0400/read-only mount; новые credentials/grants не создавались. Candidate15 установлен через guarded retry c15r1: ready200/schema0012, 37 таблиц. Первая попытка корректно откатилась к c14r1: проверка operator без maintenance-профиля не учитывала отсутствие migrate. Аддитивная0012/данные сохранены; helper исправлен, случай закреплён regression test; повтор прошёл. Backup/restore/rehearsal и хэши прежних строк проверены. Два настоящих периодических run21:38:55/21:40:59UTC — completed, все3imported, 0/7/7available. В Chrome владельца проверены все3карточки, включая Mac→MacBook-Pro-Oleksandr. Первый запуск немедленный, затем временные бакеты по5минут; первые два могут быть ближе5минут.

Точные опубликованные Host/Contracts DLL: ещё3contract tests на отдельном PostgreSQL прошли;21 integration compatibility tests (MigrationUpgrade/LifecycleJob/AgentLifecycle), 4release guard tests, portal lint и стандартная проверка пакета прошли. UI1440/768/390/320 light/dark и прокрутка до низа просмотрены; существенных layout defects нет, вертикальные mobile tabs отдельно проверены геометрически. Итоговый strict final не прошёл из-за последующего перезапуска Parasol crm-web в21:40:15UTC: прежние containerID/image/status, изменены start и его endpoints в3собственных сетях. Операции Sikkerheit этот контейнер не трогали. Результат не скрыт: exact reviewed foreign restart разобран отдельно, остальные31сосед/все прочие endpoints/network config/protected hashes/baselinev4/cutoff совпали. Report row hashes прежние. Приватные доказательства — `.dev/atera-import-deploy-20261027/vps-evidence/`, remote c15r1.

Первый реальный цикл завершён. MAC-003 на Vardaheis-Mac-mini: исходный firewall disabled подтверждён терминалом Atera; после проверки hostname и разрешения встроенных подписанных служб выполнен только `socketfilterfw --setglobalstate on`, ответ enabled/State1, RMM Online. MacBook владельца и прочие настройки не менялись. Штатный scan request verify_remediation создан в21:27:21UTC, получен агентом на очередном check-in22:22, выполнен штатным сборщиком. Новый observation22:23:02UTC (23:23Oslo): source=agent, collectionStatus=collected, evidence.enabled=true; native full scan, replacedProjection=true, clockInconsistent=false, policyVersion1. Assessment assessed/pass, finding resolved22:23:03UTC, событие resolved/cause=source_change привязано к этой оценке, scan request completed. Подписанный ingest и payloadHash проверены по связанному scan_batch; результаты/состояние агента вручную не редактировались. В Chrome владельца открыта карточка «Verified resolved 27/10/2026, 23:23», свежая Last observed и история Resolved видны. Частные связанные ID/сырые данные/receipt и screenshots — `.dev/atera/regular-import-20261027/{cycle-proof.private.json,remediation-receipt.private.json,portal-verified-resolved.png}`.

На момент закрытия цикла —10completed imports/10unique periods, все3устройства imported во всех периодах. Один цикл «проблема→исправление через Atera→независимое подтверждение Sikkerheit» доказан на Mac mini; остальные проблемы устройств этим не объявляются решёнными. Отчёты/M365-003/Entra/baseline/cutoff не менялись. В плане отдельно зафиксирована задержка ручного скана до часового check-in как следующая узкая доработка.


## Квалификация источников вместо дублирования — 28 октября 2026

По поручению владельца выполнено read-only сравнение только трёх утверждённых лабораторий A Dale: OPTIPLEX7040, Vardaheis-Mac-mini и MacBook-Pro-Oleksandr (Sikkerheit: Mac). Сверены 44 пары «устройство × проверка», 34 различных checkId: 24 Windows и по 10 на каждом Mac. Связи проверены по ранее утверждённым AgentID/CustomerID/DeviceGuid/deviceId/organizationId, а не по именам. Снимки Atera и текущих подписанных проекций получены 28 октября около 00:26–00:27 Oslo. Сравнение полное для этого согласованного объёма; **полных замен существующих collectors одобрено 0**. Это завершённое решение о границах источников, а не блокировка следующей разработки.

| Область / проверки | Что подтвердилось в нашей Atera | Решение |
| --- | --- | --- |
| Реестр, ресурсы и обслуживание | Три карточки доступны; hardware, CPU/RAM, контакт и patch lists | Основной operational source — Atera. Не создавать в Sikkerheit второй общий RMM, установщик обновлений или монитор CPU/RAM |
| ОС: WIN-011, MAC-008 | Шесть совпадений version/build; оба ARM64 Mac обозначены `macOS Tahoe x64`. Windows edition передана строкой OS, без канонического editionId. Время наблюдения каждого inventory-поля неизвестно | Сохранить native OS facts для оценки и выбора архитектуры; Atera — сведения реестра. Не выводить hardware architecture из её OS label |
| Диск: WIN-001, MAC-001 | Total Windows совместим с binary MiB, двух Mac — с decimal MB. HardwareDiskDto не объявляет единицы | Это гипотезы по полному размеру, не правило конвертации. Free/available semantics и совпадение времён не квалифицированы; native bytes сохранить |
| Связь и перезагрузка | Online/LastSeen относятся к агенту Atera. Windows LastRebootTime совпал с native lastBootAt | Не заменять свежесть агента Sikkerheit или rebootRequired: это разные факты |
| Обновления: WIN-006/007, MAC-006, AV checks | Windows: 1 available (Defender definitions KB2267602), 19 installed; Mac: 7 available, 55 installed каждый. Шесть записей Mac — альтернативные версии ОС | Atera отвечает за patch lists и установку. Список не заменяет WUA search/install time, WSUS, pending reboot, настройки автообновления и текущее состояние защиты. Количество не означает число CVE или результат pass |
| ПО: WIN-015/016 | В native Windows 33 продукта, complete в области machine_and_loaded_users. В текущей public OpenAPI (83 paths) маршрут регулярного software inventory не найден | Manual Detailed Excel не заменяет регулярный сбор. WIN-016 уже использует WIN-015; второго перечисления ПО здесь нет. Offline user profiles этим не покрыты |
| XProtect: MAC-010 | Четыре последние записи установки из Atera независимо совпали с InstallHistory обоих Mac: PlistConfigData 5368, Payloads 170 | Можно повторно использовать Atera installation history как информационное дополнение, не создавать отдельный native history collector. Это не текущая effective version или подтверждение защиты; native receipts/preferences сохранить |
| Остальные security checks | Эквивалентных полных фактов с нужной областью и временем в обследованных ответах нет | Сохранить собственный security collect и независимое подтверждение после исправлений через Atera |

У обоих Mac текущий MAC-010 имеет null для receipt versions/dates; automaticSecurityUpdatesEnabled=true. На Mini независимый pkgutil для двух базовых package IDs также не нашёл receipts. Это не доказательство отсутствия XProtect. Atera history неполна относительно системной истории: Mini 5 против 19 записей двух семейств, MacBook 2 против 96. Последняя дата установки не доказывает актуальность по каталогу Apple и не превращается в assessment. LastSeen, Modified и fetchedAt также не используются как время наблюдения inventory.

Добавлены локальные инструменты [qualify_sources.py](../../tools/atera/qualify_sources.py), [source_qualification.py](../../tools/atera/source_qualification.py), [source_history.py](../../tools/atera/source_history.py). CLI сравнивает приватные снимки offline, требует явных reviewed IDs, проверяет policy/projection/freshness/fullness, сохраняет SHA входов и новый файл mode0600 без перезаписи. История ограничена двумя точными семействами; latest выбирается по дате, неоднозначность/неверный формат/null/stale/future остаются unknown. Результат advisoryOnly=true, changesApplied=false, assessmentResult=null. Это **не интеграция history в live DTO/портал/assessment** и не механизм отключения collectors.

Проверки: `python3 -m unittest discover -s tools/atera/tests -q` — 103/103, включая 21 новую проверку квалификации/CLI: изоляция клиентов и устройств, неполные/старые факты, конфликт архитектуры, единицы диска, история downgrade/ties/дат, private I/O и отсутствие изменений оценки. Реальный offline CLI: comparisonComplete=true, 3 устройства, 44 проверки, 0 замен, 2 architecture conflicts, 4 независимо совпавших history events.

Приватные доказательства: `.dev/atera/source-qualification-20261028/` — `scope.private.json`, `atera.private.json`, `native.private.json`, `mini-history.private.json`, `book-history.private.json`, `qualification-final.private.json` с SHA входов. Сохранена прочитанная public schema `openapi.public.json`, SHA-256 `7b30715f066a7b96003f07b1ffffa126cf4e9390c65930088cdba5babebf4692`. Девять API GET ограничены утверждёнными устройствами. Токен не печатался и не менялся; новые права не выдавались. Сервер/агенты/отчёт/M365-003/Entra/baseline/срок пилота не менялись. Быстрый сигнал на Mini остаётся отдельно подготовленным, без установки до восстановления Atera-доступа.

Следующая работа плана — ручная связь finding с заявкой Atera. Для неё не нужно ждать замены collectors. Более широкий парк, Linux и автоматическое переключение источников этой сверкой не квалифицированы.
