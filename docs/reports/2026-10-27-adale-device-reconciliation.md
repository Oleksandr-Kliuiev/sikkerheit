# A Dale: сверка Atera и Sikkerheit — 2026-10-27

## Актуальный результат: пилот из трёх лабораторий

После уточнения владельца **«Только три подключённые лаборатории»** подготовительная offline-часть шага 2 завершена для этого охвата. Три точные ID-связи проверены локально и сохранены в reviewed bindings. Production/server bindings не применялись. Полный реестр A Dale сохранён: 6 записей, из них 3 вне пилота.

| Показатель | Актуальное состояние |
| --- | --- |
| Согласованный пилот | Windows-лаборатория, Mac mini и MacBook владельца; 3 Atera agents ↔ 3 Sikkerheit devices |
| Доказательства сопоставления | Протокол установки/защищённой доставки 26 октября, текущие точные UUID регистраций и уникальные времена первого scan из трёх локальных public statuses; MacBook дополнительно подтверждён владельцем |
| Свежее чтение Sikkerheit | Chrome, `2026-10-27T10:04:41.329Z`, полный listDevices без status/name filters: 3 active, identityState=ok, nextCursor=null |
| Текущий Atera UI | Chrome, `10:04:43.897Z`, те же 6 имён/GUID; числовые AgentID из полного API baseline `07:30:08Z`, все исходные записи проверены |
| Пилотная сверка | 3/3 сопоставлены, 0 конфликтов, 0 пробелов регистрации, 0 предложенных задач; recent contact <48h |
| Полный A Dale | 3/6 сопоставлены; остальные 3 record явно вне пилота. Это не ошибка пилотного охвата |
| Внешние изменения | 0: bindings не записаны на сервер, установки/заявки/ключи/политики не менялись |

100% — **полнота сопоставления согласованного пилота**, не процент безопасных устройств, не полнота security checks и не готовность к массовому развёртыванию. Два других Windows и старый Linux остаются в Atera. Исключение из пилота не определяет их жизненный цикл и не означает удаление из обслуживания.

### Почему первоначальные кандидаты теперь проверены

В [протоколе подключения](2026-10-26-macos-desktop-delivery.md) уже зафиксированы точные Atera DeviceGuid и привязанные к hostname install/enrollment действия для всех трёх лабораторий. В первоначальной сверке этот источник не был учтён. Повторный read-only API вернул те же Sikkerheit UUID, даты enrollment и первые full scans. Они до секунды совпали с сохранёнными `windows-public-status.json`, `mini-current-public-status.json`, `book-current-public-status.json`: `19:00:10Z`, `19:18:34Z`, `19:22:40Z` 26 октября. Снимок `A-Dale-three-active.png` из того же этапа просмотрен: три active/OK регистрации, локальные времена 20:00/20:18/20:22 Europe/Oslo.

Это техническая сверка provenance, а не криптографическая аттестация hardware. Для двух Mac пара numeric AgentID ↔ GUID взята из уникального customer/name в API baseline вместе с историческим GUID и текущим UI; direct GET всех пар потребуется при квалификации production connector. Для Windows такой GET уже выполнен на шаге 1. Новый API portal показывает `No API key applied` после закрытия прежней вкладки; новый token не запрашивался, секреты не читались.

### Файлы и проверка

Актуальный приватный bundle — `.dev/atera/adale-reconciliation-20261027/pilot-20261027/` (каталог 0700, файлы 0600):

- `pilot-review.md` — итоговая таблица трёх точных связей и явный список трёх записей вне пилота.
- `pilot-scope.json` — прямое решение владельца по охвату; `identity-evidence.json` — источники проверки, SHA-256 и границы уверенности.
- `reviewed-bindings.json` — customer/organization и 3 agent/device ID. `reviewId` относится к локальной технической сверке ассистентом по поручению владельца; это не подпись человека и не server audit ID.
- `sikkerheit-devices.json`, `source-observation.json` — свежее минимизированное чтение; `whole-customer-*` сохраняют полный шестизаписный customer scope.
- `pilot-normalized.json`, `pilot-reconciliation.json`, `pilot-actions.json` — отдельная явная проекция по трём AgentID **после валидации полного источника**. Остальные записи не объявлены отсутствующими в Atera.
- `cli-whole-customer-check/` — настоящий запуск существующего `plan_inventory.py` с полным API baseline и новым reviewed bindings, exit0. Его три `verify_binding` proposals относятся к трём записям вне пилота, поскольку CLI работает на уровне customer; они не стали заданиями пилота и не отправлены наружу.

Проверены полный источник из 398 agents до ограничения области, взаимная однозначность связей, customer/organization boundaries, 3 совпадения первого scan, полные cursor chains, полнота/свежесть пилотной сверки и сохранность исходных файлов. Версии/минимальная версия не менялись. Source code/frozen Package 0.3.2 не изменены; новых production dependencies, credentials или deployments нет.

Следующий пункт плана — M365-аудит и отчёт на согласованном M365 scope. A Dale остаётся device lab без M365 connection; решение о трёх лабораториях не разрешает подключать M365 A Dale или устанавливать агенты на остальные устройства.

## Первоначальная сверка — история до уточнения охвата

Ниже сохранено состояние первоначального прогона. Нулевые bindings, девять предложений и открытые кандидаты в этом разделе относятся к тому моменту; актуальный результат приведён выше.

По поручению владельца выполнена подготовительная часть шага 2 [плана разделения функций](../dev/atera-responsibility-plan.md): получен полный список регистраций Sikkerheit для A Dale, сопоставлен с реестром Atera и подготовлена приватная таблица точных ID для проверки техником. Позднее владелец подтвердил, что Mac с общим именем — его MacBook; это записано как owner assertion. Серверные связи не применены. Шаг 2 целиком остаётся открытым до подтверждения остальных кандидатов и согласования охвата.

| Показатель | Результат |
| --- | --- |
| Atera, выбранный клиент | 6 записей: 3 Windows, 2 macOS, 1 Linux |
| Sikkerheit, выбранная организация | 3 регистрации: 1 Windows, 2 macOS |
| Состояние регистраций Sikkerheit | 3 active, 3 identityState=ok, 0 revoked; все контакты моложе часа на момент сверки |
| Точное совпадение имени и платформы | 2 кандидата: Windows и Mac mini; identity ещё не подтверждена |
| Mac с общим именем | Владелец подтвердил: это его MacBook; соответствие записано как owner assertion, без независимой технической аттестации |
| Atera без точного кандидата по имени | 4: два Windows, MacBook и Linux |
| Sikkerheit без точного кандидата по имени | 1 Mac |
| Утверждённые device bindings в подготовленном входе | 0; существующие серверные bindings этим этапом не читались |

Неточное имя не означает отсутствие установки агента. Отсутствие регистрации в выбранной организации не доказывает отсутствие службы на физическом устройстве. Результат описывает два реестра, а не полный физический парк или охват проверками безопасности.

## Источники и полнота

Внешние чтения выполнены через Chrome владельца. Для Sikkerheit использован обычный существующий вход Microsoft; credentials, роли и разрешения не менялись. Применять Atera token повторно не понадобилось.

| Источник | Наблюдение и время UTC | Граница |
| --- | --- | --- |
| Полный API snapshot Atera | `2026-10-27T07:30:08.460575+00:00`: 38 customers / 398 agents, complete=true; выбраны все 6 agents A Dale, остальные 392 исключены из review bundle | Сохранён исходный утренний snapshot; это не новое чтение API |
| Atera → Customers → A Dale → Devices | `09:48:29.395Z`, точная customer page, «Displaying 6 of 6 devices»; получены имена, UI DeviceGuid, платформы и Availability | Числовой AgentID взят из API baseline; кроме одного ранее проверенного Windows sample, его пара с UI GUID установлена по уникальному customer/name между двумя снимками одной Atera. Перед применением нужна прямая проверка пары ID |
| Sikkerheit `GET /api/v1/organizations?limit=100` | `09:41:25.282Z`, HTTP 200, 8 организаций, nextCursor=null, одно точное совпадение A Dale со статусом active | Выбран точный organizationId; production customer/organization/tenant binding этим не утверждён |
| Sikkerheit `GET /api/v1/organizations/{organizationId}/devices?limit=100` | `09:42:00.527Z`, HTTP 200, одна страница, 3 записи, cursor=null / nextCursor=null; фильтры имени/status не использовались | Все три регистрации active/identityState=ok; платформы и версии взяты из device DTO |
| Detailed Software Excel | 5 имён, 387 строк установок; все пять имён имеют уникального кандидата в выбранном Atera customer | Excel без стабильных IDs и timezone; это проверка согласованности имён, не identity |
| Patch Status Summary Excel | Cohort 5; четыре vulnerable rows: 9/7/3/2, сумма 21 device-patch occurrences | Сводка/Top 10; нет полного device-patch matrix, stable IDs и scan timestamp |

Три контакта Sikkerheit: `09:02:09Z`, `09:21:06Z`, `09:24:10Z`; версии `0.3.7`, `0.3.9`, `0.3.9`. Минимальная версия для этой сверки не назначалась, требование обновить агента не выводится. `identityState=ok` описывает состояние регистрации Sikkerheit и само по себе не подтверждает её связь с Atera.

Утром Atera показывала 3 Online, позднее UI — 4. У одного Windows состояние изменилось между чтениями; эти значения сохранены отдельно. Online не доказывает успешную проверку безопасности; Offline не является основанием для удаления.

## Что требует решения

1. **Два кандидата с совпадающим именем/платформой.** Проверить точные Atera AgentID/DeviceGuid и Sikkerheit deviceId на том же устройстве, затем отдельно утвердить bindings. Совпадение hostname не превращено в связь.
2. **Mac с общим именем — уточнено владельцем.** Сообщение «Mac - это мой макбук» снимает неоднозначность назначения этой регистрации. Соответствие точных ID и источник подтверждения записаны в приватном `owner-confirmation-001.json`; метод — `owner_asserted_not_independently_verified`. Это ручное подтверждение владельца, серверная связь пока не применена.
3. **Два Windows без точного кандидата.** Проверить локальную службу/регистрацию, возможное переименование и согласованный охват. Новый enrollment или deployment требует отдельного решения; в этой сверке установки не выполнялись.
4. **Старый Linux record.** LastSeen Atera — `2026-04-09T08:33:50Z`, около 201 суток. Имя отсутствует в software Excel; число записей Atera 6 против 5 отчётных имён объясняется этим расхождением списков. Причина исключения отчётом и фактический жизненный цикл ПК не установлены. Запись оставлена в scope; нужны решение владельца и, если ПК обслуживается, свежие сведения. Автоматического исключения нет.

Отсутствующая строка в Vulnerable Desktops не трактуется как ноль недостающих updates: в review JSON значение `null`. Label `x64` в строке Atera macOS не используется как подтверждение физической архитектуры CPU.

## Отдельное расхождение счётчика Sikkerheit

Карточка организации показала 0 устройств, полный devices API вернул 3. В [OrganizationEndpoints.List](../../src/Sikkerheit.Host/Organizations/OrganizationEndpoints.cs) поле `ActiveDevices` при создании `OrganizationOverviewDto` задаётся нулём и в текущем обработчике не пересчитывается; назначение поля видно в [DTO](../../src/Sikkerheit.Host/Organizations/Dtos.cs). Это обнаруженный дефект сводного счётчика; исправление и проверка развёрнутой версии в этот этап не входят. Источник сверки — полные device pages, а не tile count.

## Приватные результаты и проверка

Каталог `.dev/atera/adale-reconciliation-20261027/` игнорируется Git, mode 0700; файлы 0600:

- `mapping-review.md` — таблица для техника: Atera AgentID, UI DeviceGuid, Sikkerheit deviceId, состояние кандидата и следующий шаг.
- `mapping-review.json` — актуальная таблица с одним подтверждением владельца; `mapping-review-initial.json` — исходный машинный анализ, `owner-confirmation-001.json` — отдельное подтверждение с точными ID. Формат proposal, не reviewed bindings.
- `sikkerheit-devices.json`, `sikkerheit-source-observation.json`, `atera-selected-source.json`, `atera-ui-observation.json` — минимальные источники и область чтения; без токенов, cookies и logged-in usernames устройств.
- `normalized.json`, `reconciliation.json`, `actions.json` — результат существующего offline reconciler/action planner; `source-byte-hashes.json`, `verification.json`, `build_review.py` — проверка исходников и воспроизводимый локальный разбор.

Для offline анализа `customerMappings` задаёт выбранную пользователем область A Dale; это **не утверждённая production-связь**. `deviceMappings=[]`. Формат `plan_inventory.py --bindings` не создавался: `reviewId`/`reviewedAt` не выдумывались, metadata исходного прогона имеет статус `prepared_not_approved`. Актуальная таблица имеет статус `prepared_with_owner_confirmation`: одно owner-confirmed соответствие, 0 применённых серверных связей. Исходные normalized/reconciliation/actions сохранены, API после уточнения повторно не читались.

Существующий reconciler подтвердил свежесть/полноту выбранных API lists (`comparisonComplete=true`), показал **6 unlinked_agent + 3 unlinked_device** и подготовил **9 verify_binding tasks**, все `proposed`, `humanReviewRequired=true`, `automaticActionAllowed=false`. Это описывает пустой список утверждённых связей на входе; нулевой mapping coverage в actions не означает нулевой охват установленными агентами или проверками безопасности.

Проверены уникальность 6 Atera имён/GUID, взаимная однозначность двух точных кандидатов, принадлежность кандидатов одной выбранной организации, полнота cursor chain, 387 software rows и согласованность patch counts. Byte SHA-256 исходного API snapshot и трёх Excel сохранены и повторно проверены; оригиналы не менялись. Atera tests: **82/82**. Проверки текста исходников, whitespace изменённых документов и локальных ссылок проходят.

Никаких связей, заявок, политик, служб или credentials не изменено. Source code и frozen Package 0.3.2 не менялись; deployment не выполнялся. Следующий допуск — проверка identity оставшихся двух кандидатов и решения по scope, затем свежие snapshots и отдельный файл reviewed bindings.
