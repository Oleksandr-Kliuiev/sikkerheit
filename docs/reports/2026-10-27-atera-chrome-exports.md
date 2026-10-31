# Atera: Chrome, реальные отчёты и актуальная API-схема — 2026-10-27

## Итог и область

Продолжение [утренней API-проверки](2026-10-27-atera-data-capabilities.md) и шага 1 [плана разделения функций](../dev/atera-responsibility-plan.md). По прямому указанию владельца использован его Chrome с открытой сессией Atera. Владелец уточнил тестового клиента: **A Dale**. Подключение клиентов или устройств Sikkerheit этим не утверждается.

Подтверждено:

- Новый официальный API portal и исходная OpenAPI 3.0.4 доступны. Есть отдельные GET для установленных и доступных patches; прежний вывод по отсутствию полей в Agents response не определяет возможности всего API.
- После применения владельцем существующего токена выполнены три GET через Chrome: карточка одного Windows-устройства A Dale, installed-patches и available-patches. Все ответы 200; получены 16 installed и 9 available updates с совпадающим DeviceGuid и UTC timestamp. Available count совпал с Excel.
- Реальный **Detailed Excel Software Inventory для A Dale** получен ручной загрузкой владельца: 275 групп ПО, 387 строк установок, 5 имён устройств. Все сводные счётчики согласованы.
- Последующий `Software_Inventory (3).xlsx` также проверен: владелец подтвердил, что загрузку вызвало действие агента. Все значения ячеек совпадают с файлом `(2)`; подтверждён UI-экспорт ПО, а не Patch Status Summary.
- Настоящий `Patch_Status_Summary.xlsx` получен от владельца и проверен: 5 desktop records, 1 up to date и 4 out of date; missing counts 9/7/3/2 совпадают с интерфейсом. Это сводка/Top 10 без стабильных device IDs и времени patch scan.
- Прочитаны настройки существующих API tokens без раскрытия значений, создания/редактирования/отзыва ключей.

Внешняя работа выполнялась только через Chrome. Локальные Excel-файлы, указанные владельцем, прочитаны без изменения оригиналов; приватные копии — 0600 в игнорируемом каталоге 0700. Refresh, install/uninstall, scripts, scheduling/email, заявки, новые subscriptions, production code и deployment не выполнялись. Изменялся только выбор области и видимость исключённых patches в форме отчёта.

## Актуальная API-схема

Кнопка **API documentation** в Admin → Data management → API открыла `https://api.atera.com/devportal`. DOM-атрибут `spec-url` у опубликованного RAPI-DOC указал `/proxy/publicapi/v3/openapi`; этот точный URL прочитан в новой временной вкладке Chrome. JSON разобран как OpenAPI **3.0.4**, версия API `v3`: **83 paths, 71 GET operation**. Портал показывает API server `https://api.atera.com` и HTTP Bearer JWT. Полная схема прочитана в браузере, локальное сохранение полного JSON не заявляется.

| Источник | Подтверждённый контракт | Граница |
| --- | --- | --- |
| Account | `GET /api/v3/account`, в ответе предусмотрены `Plan` и `TimeZoneName` | Схема прочитана; реальный account response и точное название тарифа не запрашивались |
| Installed patches | `GET /api/v3/agents/{deviceGuid}/installed-patches` | `deviceGuid` — UUID, не числовой AgentID |
| Available patches | `GET /api/v3/agents/{deviceGuid}/available-patches` | Отдельный read endpoint; отсутствие этих данных в обычной карточке агента не означает отсутствие API |
| Devices без агента | GET `/api/v3/devices/genericdevices`, `/httpdevices`, `/snmpdevices`, `/tcpdevices` | Утренний 404 на `/api/v3/devices` относится только к тому пути; теперь известны опубликованные маршруты |
| Tickets без комментариев | `GET /api/v3/tickets/noComments` | Кандидат для минимизированного чтения рабочего статуса вместо копирования переписки |
| Статусы заявок | GET `/api/v3/tickets/statuses` и `/statuses/behaviors` | Статусы account-specific; нельзя жёстко задавать только стандартные названия |
| Software/security inventory | В опубликованном списке GET paths нет отдельного software inventory, antivirus, firewall или BitLocker endpoint | Generic custom fields могут содержать произвольные сведения, но не являются готовым квалифицированным security source |

Patch response содержит `deviceGuid`, `timestamp` и `installedUpdates` либо `availableUpdates`. Installed item: `name`, `class`, `kbId`, `installDate`; available item: `name`, `class`, `kbId`, `status`. Все эти поля nullable, обязательный `complete` отсутствует. Пустой/null список при неизвестном timestamp не объявляется отсутствием недостающих обновлений.

Схема Agents явно помечает `LastPatchManagementReceived` как больше не поддерживаемый nullable field. Использовать его как подтверждение свежести нельзя. Новый portal также описывает account-level rate limiting с `Retry-After` и incremental sync; числовой лимит запросов аккаунта не установлен этим чтением.

При первом открытии нового API portal было **No API key applied**. После проверки файлов владелец самостоятельно применил существующий token в Authentication → HTTP Bearer → SET; значение в чат и файлы не передавалось. Затем выполнена фактическая GET-проверка ниже. Старые Customers/Agents/Alerts/Tickets reads остаются подтверждены утренним протоколом на `app.atera.com`; production connector на новый host этим этапом не переносился.

### Живое чтение patch API через Chrome

Из приватного полного API snapshot выбран один Windows agent A Dale с именем из проверенного Detailed Excel. Сначала выполнен **GET `/api/v3/agents/{agentId}`** на `https://api.atera.com`: статус200, AgentID совпал с выбранным ID, CustomerID/CustomerName подтвердили A Dale, имя совпало со строкой Excel. Только после этого валидированный DeviceGuid ответа использован для двух patch requests. Reviewed bindings Sikkerheit не создавались.

| Запрос | Реальный результат | Контроль |
| --- | --- | --- |
| GET карточки агента | 200, Windows, Online=true | Клиент и AgentID подтверждены до чтения patches; LastSeen = `2026-10-27T09:11:02Z` |
| GET installed-patches | 200, массив из16 items | DeviceGuid совпал; поля class/installDate/kbId/name; пустых kbId/installDate нет |
| GET available-patches | 200, массив из9 items | DeviceGuid совпал; поля class/kbId/name/status; count9 совпал с соответствующей vulnerable row Excel |

Оба patch responses содержат один timestamp **`2026-10-27T08:51:46.19Z`**, то есть **09:51:46.190 Europe/Oslo**. Это реальное значение поля источника; его точная семантика collection/update time отдельно не квалифицирована и не заменяется временем GET или загрузки Excel.

В available response все 9 items имеют status **Available**; классы — **8 Hardware driver updates и 1 Definition Updates**. Название definition item подтверждает Microsoft Defender, kbId = **KB2267602**. У 8 driver items kbId пустой. Поэтому девять доступных обновлений нельзя трактовать как девять security vulnerabilities или уникальных KB; driver updates без kbId являются наблюдаемой формой данных и требуют собственного ключа сопоставления. Установку, refresh/scan, изменение approvals и исключений эти requests не запускали.

Подтверждён **положительный read-only сценарий на одном Windows-устройстве**. Mac/Linux, другой tenant/customer, null/empty responses, права отказа, 429/timeout и полнота исторического installed list этим прогоном не проверены. Production transport/import, freshness policy и негативные fixtures остаются следующей работой. Raw agent response, в том числе возможные licence/user fields, не сохранялся; приватно записаны только минимизированные проверки и счётчики. Контрольные hashes raw responses получить не удалось; их наличие не заявляется.

## Настройки доступа

Страница Admin → Data management → API показывает **7 tokens: 5 active и 2 revoked**. У всех семи указан IP policy **Any**. Из пяти active один ограничен **Agents (Read), Customers (Read), Devices (Read)**; четыре имеют **Full access**. Отображаемые даты окончания: 31 июля — 24 сентября 2027. Значения tokens не раскрывались; кнопки New/Revoke не использовались.

Прямое сопоставление локального `.dev/atera/api-key` с конкретной строкой интерфейса не выполнено: `credentialScopeVerified=false` сохраняется. Совпадения срока окончания недостаточно для доказательства identity token. Нельзя объявлять наш credential Read-only только потому, что наши запросы GET.

Для будущего connector достаточно отдельного Custom Read по действительно используемым доменам; создание/смена такого token требует отдельного поручения и не входит в проверку. Владелец применил уже существующий token для GET-проверки, новые credentials и права не создавались. Доказано чтение Agents/patch endpoints; отсутствие Write/Delete не проверялось. Существующие integrations не изменяются. Срок/область token и подтверждённые read endpoints — разные свойства.

На странице Reports Analytical reports предлагали upgrade to Growth; точное название действующего плана не определено. Classic operational reports Software Inventory и Patch Status Summary реально открылись и сформировались, поэтому для этих проверок покупка Analytical reports не понадобилась.

## Software Inventory: настоящий Detailed Excel A Dale

Владелец вручную скачал и указал файл `/Users/oleksandr/Downloads/Software_Inventory (2).xlsx`. Размер **32527 bytes**, SHA-256 **`67cf86018ecd7aef7cf6d667e7619aa6ffee8dbad0fe747b219098164571352f`**. Проверена неизменённая приватная копия `.dev/atera/chrome-20261027/adale-software-detailed.xlsx`.

| Лист | Реальный состав | Проверка |
| --- | --- | --- |
| `Summary` | `Total Software`, значение A2 = 275 | Совпадает с UI A Dale и числом строк Software |
| `Software` | 275 data rows: Software Name, Software Publisher, Size in MB, Software Version, Number of Devices | Сумма Number of Devices = 387; это число установок, не число уникальных устройств |
| `Devices` | 387 data rows: Software Name, Software Publisher, Size in MB, Software Version, Device name, OS platform, Customer Name, Installation date, Date Last checked | Все Customer Name строго A Dale; 5 разных имён устройств; 275 групп name/publisher/version |

Подсчёт Devices по каждой группе name/publisher/version полностью совпал с Number of Devices в Software: **0 расхождений, 0 лишних групп**. Это согласованность этой выгрузки, не доказательство полноты всех установок физического парка.

Границы импорта:

- Нет `AgentID`, `CustomerID`, `DeviceGuid` columns и hyperlink relationships: стабильные ID не скрыты в ссылках workbook. Нужны reviewed mappings отдельного inventory; имя ПК само по себе не identity.
- В Devices нет пустых Device name или Date Last checked. Пустой publisher у 8 строк установок, version у 6; неизвестные mappings/версии должны оставаться unknown.
- `Date Last checked` — строки вида `27 Oct 2026 08:09 AM`, без timezone. Пять различных значений, диапазон **26 октября 08:31 — 27 октября 08:09**, timezone источника не подтверждён. Не превращать их в UTC по часовому поясу Mac без проверки.
- `OS platform` содержит Work Station и Mac: 148 и 239 строк установок соответственно. Это категории источника, не подтверждение architecture или applicability каждой проверки.
- В workbook нет формул и внешних hyperlinks. Файл не пересохранялся и не пересчитывался. Предупреждение openpyxl об отсутствии default style не меняет исходник.

### Повторная выгрузка, вызванная агентом

В ответ на запрос Patch Status Summary владелец указал `/Users/oleksandr/Downloads/Software_Inventory (3).xlsx` и уточнил, что загрузку вызвал агент. Файл проверен по содержимому, а не по ожидаемому действию браузера: это **Detailed Software Inventory A Dale**, без данных patch report.

Размер 32528 bytes, SHA-256 `eaaa1d8a8b22fead8dd9be97a504b03a5df3044fcba7c7864c3898e471cbc642`; приватная копия `.dev/atera/chrome-20261027/software-inventory-download3.xlsx` совпадает по SHA с оригиналом. В `Summary`, `Software` и `Devices` **0 изменённых ячеек** относительно `(2)`; 275 групп, 387 установок, 5 имён устройств, все Customer Name = A Dale, контроль групп снова без расхождений. В ZIP отличается только `docProps/core.xml`; различие SHA не означает изменение inventory.

Это уточняет прежний технический результат: download event инструмента не подтвердился, но фактическая загрузка файла ПО действием агента подтверждена файлом и сообщением владельца. Полная воспроизводимость unattended export и файловый экспорт обновлений этим не доказаны. Исходники `(2)`/`(3)` не редактировались.

### Полнота относительно API

Утренний полный API snapshot содержит **6 agents A Dale**, Excel — **5 имён устройств**. Для каждого из этих пяти имён в API есть ровно один exact-name candidate внутри этого CustomerID; отсутствующих и неоднозначных name candidates нет. Это **кандидаты**, не утверждённые bindings.

Оставшаяся по имени API-запись — Linux, `Online=false`, LastSeen примерно **4822.9 часа** до утреннего snapshot. Отчёты Software и Patch не показывают её в текущем охвате. Разница по времени снимков и отсутствие утверждённой identity учитываются: не удалять регистрацию, не списывать устройство и не объявлять 100% охват автоматически. Решение по активному scope/исключению принимает владелец.

## Обновления A Dale

Patch Status Summary сформирован для **A Dale**, Patch Class = All, Exclude retired devices = false, **Hide excluded patches = false**. Это изменение фильтра отображения, не изменение patch exclusion policy.

Интерфейс показал: servers = 0; desktops = **5**, из них **1 up to date, 4 out of date**. В таблице Top 10 Most Vulnerable Desktops четыре строки с **9, 7, 3 и 2 missing patches**; также показаны названия recent patches. Отсутствие servers не объявляется отсутствием серверов в физическом парке.

### Реальный Excel Patch Status Summary

Владелец предоставил `/Users/oleksandr/Downloads/Patch_Status_Summary.xlsx`. Размер **7279 bytes**, SHA-256 **`607b9384303c0923859eb343cf532b31dcf9486668cb4efbbc35b66e4d77d647`**; приватная копия `.dev/atera/chrome-20261027/patch-status-summary.xlsx` совпадает с оригиналом.

| Лист | Реальный состав | Проверка |
| --- | --- | --- |
| `Summary` | Четыре счётчика: servers up/out of date, desktops up/out of date | A2:D2 = 0/0/1/4; cohort desktops = 5, как в UI |
| `Servers Missing Patches` | Заголовки Patch Name / Total Agents; data rows нет | Согласуется с отсутствием servers в этой выборке |
| `Desktops Missing Patches` | 10 строк Patch Name / Total Agents | Все Total Agents числовые, сумма = 10; это Top 10, не полный список 21 недостающей позиции |
| `Vulnerable Servers` | Заголовки Agent Name / Operating System / Total Missing Patches; data rows нет | Согласуется со сводкой |
| `Vulnerable Desktops` | 4 строки Agent Name / Operating System / Total Missing Patches | C2:C5 = 9/7/3/2, сумма = 21; число строк совпадает с desktops out of date |

Все четыре Agent Name содержат суффикс `(A Dale)`; после его удаления имена совпадают с четырьмя из пяти имён проверенного Software Inventory. Это согласованность двух выгрузок, не утверждённая identity binding. Самостоятельных CustomerID/Customer Name columns, AgentID/DeviceGuid, hyperlinks, формул и времени patch scan в workbook нет. Название и ID единственного up-to-date устройства из этой сводки отдельно не восстанавливаются.

Сумма **21 — число недостающих позиций по устройствам**, а не 21 уникальный KB/CVE. Список Top 10 не является полной матрицей «устройство × patch»: 10 показанных agent occurrences не обязаны равняться 21 из Vulnerable Desktops. Отсутствие серверных строк и статус одного desktop up to date относятся только к охвату отчёта и не доказывают полный физический парк или отсутствие риска.

Файловая проверка Patch Status Summary закрыта. Это полезный источник сводки, но таблицы ограничены Top 10 и время фактического patch scan не квалифицировано. Не создавать автоматические findings по одному изображённому проценту и не отключать WIN-006/WIN-007/SYS-003 до квалификации более подробного источника.

## История выгрузок и технические ограничения

До уточнения тестового клиента был сформирован отчёт внутреннего клиента компании: 84 строки Software. Владелец подтвердил обычный Excel `/Users/oleksandr/Downloads/Software_Inventory (1).xlsx` (8813 bytes, SHA-256 `c927a5952e3694d1a1681fee5ea5aaaf2f34fc288e8c7ddffbac0dde677733c5`). Он содержит только Summary/Software, без device IDs/names и per-device timestamps. Этот файл **не A Dale** и не подменяет его Detailed Excel.

Первоначально download event инструмента и появление нового файла после кликов Detailed Excel/patch Excel не были подтверждены. Позднее владелец указал `(3)` и подтвердил, что загрузку вызвал агент; это проверенная повторная **software** выгрузка. Во время работы наблюдались ошибки legacy UI `TypeError: a is not a function`, timeout и AngularJS `$rootScope:inprog`; причинная связь с экспортом не доказана. Затем владелец предоставил настоящий `Patch_Status_Summary.xlsx`, который также проверен. Утверждение «экспорт Atera не работает» неверно.

При прямом переходе основного приложения был spinner и `isDemoAccount` TypeError; владелец перезагрузил вкладку, затем переходы через меню работали. Download event инструмента не подтвердился. Для анализа использованы файлы, указанные владельцем, а не состояние browser download history. Ограничение браузерного инструмента на `chrome://downloads` не обходилось.

Подтверждённый видимый путь в интерфейсе владельца: **Reports → Monitoring → Patch status summary**. Отдельный пункт Classic Reports для этого не требуется. Фильтры A Dale / All и Generate → Export → Excel относятся к чтению отчёта; Hide excluded patches снимается в форме для видимости исключённых позиций, без изменения exclusion policy.

## Решение и оставшиеся проверки

1. **ПО брать из Atera через Detailed Excel** как ручной источник после проверки клиента, timezone/freshness и reviewed device mappings. Существующий WIN-015 пока сохранить; автоматический API software connector не объявляется готовым.
2. **Patching оставить в Atera.** Реальный доступ к installed/available-patches GET подтверждён на Windows sample после проверки клиента; returned count согласован с Excel. Следующий этап — production read transport/import с источником времени, nullable fields, driver/definition classes и negative cases. Установку patches не запускать.
3. **Охват брать из полного реестра + согласованный scope**, а не из 5 строк отчёта. Отдельно решить судьбу старого Linux record A Dale.
4. **Права не расширять автоматически.** Для ограниченного connector определить минимальные Read domains и подтвердить конкретный token; Full access и Any — наблюдаемые настройки части существующих integrations, а не разрешение на запись.
5. **Разведка источников шага1 выполнена в описанном объёме:** реальные software/patch Excel, актуальная OpenAPI, token settings и положительный Windows patch API сценарий проверены. Приёмка автоматического connector отдельно: null/empty/errors и другие платформы, семантика timestamp/timezone экспортов, reviewed mappings и сопоставление конкретного credential. Наличие данных не закрывает pilot/release gates.

## Доказательства и воспроизведение

Private `.dev/atera/chrome-20261027/`: `chrome-observation.json`, `adale-software-detailed.xlsx`, `.metadata.json`, `adale-software-analysis.json`, повторный `software-inventory-download3.xlsx` и `download3-{observation,analysis}.json`, `patch-status-summary.xlsx`, `patch-workbook-{observation,analysis}.json`, `patch-api-smoke-observation.json`; отдельно обычный внутренний software workbook и его минимизированный анализ. В Git — только этот протокол и навигационные изменения. Имена устройств/ID и исходные данные установок остаются приватными.

Проверки: Summary = UI = Software rows = 275; Software device counts = Devices rows = 387; per-group mismatches = 0; один клиент A Dale; 5 name candidates без автоприменения; отсутствие device ID columns/hyperlinks/formulas; originals SHA совпадают с копиями; private modes 0600. Это проверка источника, не приёмка production import.

Patch workbook: Summary 0/0/1/4 совпал с UI; четыре vulnerable rows дают 9/7/3/2 и сумму 21; четыре имени согласованы с software scope A Dale. Проверены header-only server sheets, Top 10 ограничения, отсутствие device IDs/scan timestamps/hyperlinks/formulas и совпадение SHA исходника/копии.

Живой API:3 GET/3 HTTP200; AgentID/CustomerID/CustomerName проверены до patch requests, DeviceGuid обоих responses совпал,16installed/9available,9согласовано с Excel. API token в исходники/логи не выводился. Это позитивный источник проверки, не полная квалификация API-клиента.

Локальные ссылки семи затронутых документов: **225 проверено**, ошибок нет. Проверка отсутствия credential reflection и сравнение SHA исходников с приватными копиями прошли; после получения patch workbook повторно проверены все четыре исходных файла. `git diff --check` и source-text также проверены. Исходные workbook не редактировались.

Production code и тесты не изменялись; предыдущие 82/82 Atera tests остаются результатом утреннего этапа, повторный прогон из-за изменения документации не требовался. Package/manifest/ZIP/tag и VPS не менялись; commit/push/deploy не выполнялись.

Основные источники: [API portal](https://api.atera.com/devportal), [исходная OpenAPI](https://api.atera.com/proxy/publicapi/v3/openapi), реальная страница Admin → Data management → API, Software Inventory и Patch Status Summary в Chrome, исходный Detailed Excel владельца.
