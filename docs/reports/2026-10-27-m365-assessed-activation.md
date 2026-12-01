# Включение оценки M365 и проверка отчёта — 2026-10-27

Последующее исправление: [оба дефекта preview/MFA закрыты и candidate13 установлен на test VPS](2026-10-27-m365-preview-and-copy-fix.md). Ниже сохранён протокол первоначального включения v4.


Владелец явно принял [предложенный baseline](2026-10-27-m365-assessment-readiness.md) и поручил включить assessed для M365-001…006, обновить монитор и проверить пересчёт/отчёт, сохранив Entra и срок пилота. Поручение выполнено для **company tenant**. A Dale и другие организации не переключались.

## Применённое состояние

Через существующий Admin-сеанс владельца в Chrome и штатную форму Policy создана **policy v4**, 27 октября **13:53:53 Europe/Oslo**. До подтверждения просмотрены точный diff и штатный policy-impact, If-Match=v3. После записи конфигурация БД побайтно по значениям JSON совпала с принятым локальным API body.

- M365-001…006: `assessmentMode=assessed`, freshness48ч.
- M365-001: `phoneMethodsAccepted=false`.
- M365-002: `phishingResistantRegistrationRequired=true`; прежние18role IDs сохранены.
- M365-003: `deviceAlternativeAccepted=false`, `trustedLocationsExclusionAccepted=false`.
- M365-005: min2/max4.
- M365-006: low/recommended/allow-consent-apps.
- excludedUserIds пуст, активные checks и остальные параметры сохранены; collectionHourLocal=3.

Разница с v3 — ровно9путей:6modes и3параметра. Hash канонического JSON полной конфигурации: `b8686515967ee8bfa38b04ab63e52f4178f224066608fa086edde45e428c4d15`. Предыдущие ревизии не менялись.

## Пересчёт и свежий источник

`recalculate_policy` завершился в **13:53:54 Осло**, с первой попытки. Созданы63assessed строки с evaluatedPolicyVersion4/sourcePolicyVersion3: повторно оценены ранее сохранённые факты. Восемь findings открыты с cause=policy_change; duplicate finding pairs=0.

| Проверка | Текущий результат |
| --- | --- |
| M365-001 | 5warning,6pass,41not_applicable |
| M365-002 | 2critical,3pass,2not_applicable |
| M365-003 | 1unknown/enforcement_unconfirmed |
| M365-004 | 1pass |
| M365-005 | 1warning |
| M365-006 | 1pass |

Итого **2critical,6warning,11pass,1unknown,43not_applicable**,63пары. Две critical различаются причиной: у одного администратора нет обнаруженной MFA-регистрации; у другого есть Authenticator/phone, но нет обнаруженной регистрации, удовлетворяющей принятому phishing-resistant baseline. Имена и evidence остаются приватными; исключения/роли Entra не менялись.

Для проверки работы нового режима выполнен ровно один контрольный **read-only Graph сбор** через Collect now в Chrome. Run `01a17d71-c89d-735a-8154-fc0385fe0d8e`, **13:59:31–14:00:17 Осло**, completed, usersComplete=true/P1=true,63observations, source/evaluatedPolicyVersion4. Все результаты сохранились, восемь findings и восемь opened/policy_change events остались прежними. Повторных событий и duplicate observations нет. Итог:10runs/630Graph facts,126исторических assessed rows(63пересчёт+63новый сбор),63текущие пары. Ежедневное расписание не менялось.

## Монитор

Обновлены [классификатор](../../tools/pilot/company_observation.py), [явное ожидание](../../tools/pilot/company_observation_expectation.py) и [метаданные](../../tools/pilot/company_observation_remote.py). Старая проверка informational-only сохраняется при отсутствии подтверждённого expectation. После записи v4 активирован owner-approved receipt: company ID, версия4, hash всей политики, ровно6assessed modes, minimumAssessedRows63 и прежний cutoff. Неожиданные modes/checks/tenant, версия, параметры или отсутствие projection по-прежнему требуют внимания. Исторический счётчик assessed может расти со сборами.

Expectation: `.dev/company-pilot-four-stage-20261022/assessed-baseline.json`,0600. Копии receipt/body и архив изменённых исходников монитора/probe сохранены в приватном VPS artifact и offline escrow observation. SHA-256 source overlay archive: `e5ec765feb209067ded439c3ab88280a6e84cd8a8d964fad0742315745c79170`. Отдельные новая offsite копия и restorev4 не запускались; действует прежнее штатное расписание backup. Рабочий app/образ не заменялся: CLI передаёт актуальный read-only код метаданных; server cutoff control и таймер не переписывались.

Существующий heartbeat `sikkerheit-m365` обновлён через automation API: ожидает v4/принятый hash и известные восемь findings, молчит при неизменном состоянии, продолжает только read-only наблюдение. Его ACTIVE status, часовой интервал и целевой чат сохранены. Новые автоматизации не создавались; cutoff не продлевался. Старый информационный W43 не считается регрессией.

Финальный CLI status: **issues=[]**, readiness200, Jobs/Scheduler=true, очереди без ошибок/зависаний, duplicate observations=0, backup/storage watch healthy. [Тесты старого режима](../../tools/pilot/tests/test_company_observation.py), scope SQL и [нового expectation](../../tools/pilot/tests/test_company_observation_expectation.py): **19/19**, без пропусков. Проверены отсутствие approval, рост истории, drift tenant/modes/extra check/version/hash, отсутствие projection и запрет смены cutoff в expectation.

## Проверка отчёта

Пять существующих ready HTML/snapshot/summary остались неизменны по SHA/MD5, включая company W43 и контрольный W40. Их история сохраняет действовавшую тогда политику; новая оценка не переписывает старые отчёты.

Штатный API допускает только завершённую неделю. Для текущего W44 создан **приватный read-only черновой срез**:26октября00:00–27октября14:02:10Осло. Использован настоящий ReportBuilder/ReportHtml/ReportCsv точного candidate12r1 и repeatable-read/read-only транзакция PostgreSQL. [Probe](../../tools/pilot/M365AssessedReportProbe.cs) работал в disposable контейнере: read-only root, UID1654, cap-dropALL/no-new-privileges, только внутренняя DB сеть, единственный DB connection file и публичный DB CA. Graph/Portal certificates, owner/session keys, job runner и published ports отсутствовали. Временный контейнер и смонтированный probe удалены.

Проверены nb/nn/en:0missing translations;8OpenAtEnd(2critical/6warning), M365AssessmentDisabled=false, M365 informational rows=0. Остались6информационных SYS строк. Coverage:19/20обязательных пар с определённым свежим результатом, **95%**, compliance11/19=**57,9%**,1unknown,0stale/0noData;43неприменимых. Реальные policy versions среза: **2,3,4**. Восемь открытий при смене правил показаны как policy_change, а не новые source incidents.

Каждый CSV: UTF-8 BOM,`;`,CRLF,10колонок/**8строк находок**, значения соответствуют snapshot. HTML nb открыт в Chrome через временный loopback-only viewer с явным AUDIT DRAFT:50применённых CSS rules,1512/1512без горизонтального переполнения, console/CSP errors отсутствуют. Viewer/его вкладка закрыты. Готовый weekly report, новая report row/job или отправка клиенту не создавались.

## Найденные дефекты представления

1. **Policy-impact завышает unknown.** Штатный preview показал114пар/54subjects и45дополнительных unknown M365-002 у обычных пользователей. [SavedFacts.Applies](../../src/Sikkerheit.Host/Assessment/SavedFacts.cs) учитывает тип user, но не presence-defined applicability M365-002. Настоящие [пересчёт](../../src/Sikkerheit.Host/Assessment/M365Evaluator.cs) и [coverage отчёта](../../src/Sikkerheit.Host/Reports/Coverage.cs) пропускают такие пары корректно. В реальных63assessments и отчёте unknown ровно1. Это дефект preview, не45неизвестных администраторов.
2. **Названия/рекомендации checks недостаточно учитывают причину.** Общий [Texts.Title M365-002](../../src/Sikkerheit.Host/Assessment/Texts.cs) утверждает «администратор без зарегистрированного MFA», хотя один finding относится к отсутствию phishing-resistant регистрации при наличии Authenticator. Этот заголовок попадает в портал/HTML/CSV; для M365-003 unknown заголовок также звучит как установленное отсутствие принуждения. Расчёты/сохранённые причины корректны, но перед клиентской отправкой нужны нейтральные или зависящие от причины заголовки и согласованная рекомендация.

Эти дефекты зафиксированы; исправление runtime-кода и дополнительный deployment этим переключением не выполнялись. Проверка данных отчёта пройдена, приёмка его формулировок для клиента остаётся открытой. Настоящий W44 появится2ноября06:00Осло после завершения недели; это не заменяется черновиком. Первая полная assessed неделяW45 заканчивается8ноября за прежним cutoff.

## Сохранность и доказательства

Cutoff **5 ноября2026,09:30 Europe/Oslo** активен и совпал побайтно с исходным systemd readback. Image `bb2e4c52…f48b`, app container ID, env/labels/mounts/networks,10миграций, все прежние protected configuration/secret/certificate hashes и28соседних контейнеров сохранены. Хэш всех policy revisions без единственной новой companyv4 совпал с исходным: остальные организации и история не изменены. Настройки Entra, CA, grants, роли и credentials не записывались. Новых production dependencies, image builds/deployment или Package0.3.2 сборки не было.

Приватно `.dev/m365-assessed-activation-20261027/`: до/после metadata, принятый body/9-path diff, Chrome review/снимки, recalc before/after fresh, monitor/status/automation receipts, сохранность5отчётов и конфигурации, readonly draft snapshot/HTML/CSV/renderer hashes. VPS artifact: `/srv/sikkerheit-test-artifacts/m365-assessed-20261027/`; expectation/body escrow — существующий `offline-material/company-m365-observation-20261022/`. Индивидуальные аккаунты/методы и секреты не включены в tracked протокол.
