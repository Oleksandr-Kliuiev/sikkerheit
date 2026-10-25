# Подробности Windows/macOS в информационном отчёте — 23 октября 2026

## Результат

Ограничение, найденное в [шести лабораторных проверках](2026-10-23-platform-six-checks.md), устранено **в рабочих исходниках**. Новые информационные отчёты содержат подробные записи всех **23 WIN и 8 MAC checks**. Лабораторная приёмка: **38/38 unit, 35/35 integration**, без пропусков; **56 визуальных вариантов**, 0 ошибок и 0 предупреждений.

Исправление на рабочий VPS не устанавливалось. M365, оценка, расписание, ключи, ОС, соседние проекты и облачные доступы не менялись. Использованы ранее сохранённые настоящие native snapshots и новые синтетические fixtures в отдельной локальной базе. Новые сборы на Windows/Mac mini не запускались; Splashtop и другие компоненты устройств не читались/не менялись этим прогоном.

## Что изменилось

- SQL выбирает последний current assessment на конец периода для M365/WIN/MAC, с ограничением по organization и informational mode. Исторический поздний пакет не заменяет current; данные после конца недели не попадают в отчёт.
- Отбор дополнительно ограничен активными informational парами в coverage. SYS assessments не добавлялись к новым подробным native записям.
- Объяснение берётся из сохранённого `basis_snapshot`, без новой оценки. Факты берутся только из связанного observation той же организации, пары и check ID. При истёкшей ссылке/недоступном evidence явно показано отсутствие сохранённых фактов; более новые данные не подставляются.
- Добавлены нейтральные названия всех 31 checks на nb/nn/en и человекочитаемые факты: диски, BitLocker, антивирус, firewall, Windows Update, TPM/RDP/SMB, Defender/ASR, локальные политики, аудит, аккаунты, LAPS, VBS, FileVault/Gatekeeper/SIP, update preferences, admin count и OS inventory.
- Null не превращается в false или ноль. В частности, у MAC-006 видны отдельно неизвестное значение, «нет» и «да».
- Software inventory показывает количество, полноту, scope и не более 10 названий/версий. SIDs, member identities, tenant/device UUIDs, ASR GUIDs, raw JSON и пути исключений в fact summaries не выводятся. У direct membership явно указан неполный охват nested groups.
- Windows и macOS имеют отдельные разделы. Диски дополнены именем устройства. В отсутствие имени вместо внутреннего native ID выводится понятный тип субъекта.
- Удалена неверная Windows-empty подпись при наличии Windows данных. Общие findings/coverage больше не находятся под заголовком Microsoft 365. Источники coverage и подвал учитывают Graph, Windows/macOS agents и server calculations.
- Для informational проверок в таблице недоступных данных используются нейтральные названия; отсутствие данных не выглядит как подтверждённое нарушение.
- Optional `Facts` сохраняются вместе с `ReportInformation` в готовом snapshot. Старые записи без этого поля и version-one snapshots продолжают читаться. Готовый отчёт не перестраивается: HTML/snapshot после повторного запроса и истечения evidence остаются неизменными.

Новая информация не включает native оценку или score. Ранее сохранённые объяснения могут описывать соответствие policy, как в портале; новый раздел явно отмечен как informational, без pass/fail. Существующие findings и server-check расчёты не переписывались.

## Изменённые участки

| Область | Файлы |
| --- | --- |
| Сохранённые данные | `Assessment/AssessmentReportInformation.cs`, `Reports/InformationalReportData.cs`, `ReportBuilder.cs` |
| Allowlist и локализация фактов | Новые `Reports/NativeReportFacts.cs`, `NativeReportTexts.cs` |
| HTML и подписи | `Reports/ReportHtml.cs`, `ReportTexts.cs` |
| Unit | Новые `NativeReportFactsTests`, `NativeReportHtmlTests`; экспорт synthetic preview из `ReportHtmlTests` только при lab env |
| Integration | Новый `NativeInformationReportTests`, усиленный `NativePlatformPipelineTests`; встроенный macOS example в test project |

Production dependencies, migrations, API contracts, генераторы/пакет и agent collectors не менялись в этом поручении. Существующие изменения других задач сохранены, commit/push не выполнялись.

## Проверки

**38 unit:** рендер/периоды/coverage, старые snapshots, нейтральные названия и три языка, закрытые состояния BitLocker/join, null/false/true, UTC timestamps, отсутствие SID/скрытых полей, bounded software sample, экранирование HTML/bidi, отдельные platform sections и корректные источники.

**35 integration:**

- Смешанный synthetic Windows/macOS tenant на каждом из трёх языков: ровно 31 подробная запись, полная связь facts/explanation/observedAt, название диска с устройством и отсутствие дублей.
- Повтор пакета не создаёт новых строк; более поздний observation после конца недели не заменяет факты отчётной недели.
- Готовый snapshot и SHA-256 скачанного HTML неизменны после истечения evidence. Имитация использует штатное состояние assessment `observation_id=null/evidence_availability=expired`; не нарушает SQL constraint collected evidence. Ранняя неверная имитация с null evidence была остановлена constraint и исправлена в тесте, constraint не ослаблялся.
- Истёкшая ссылка и observation с `permission_denied` дают явные неизвестные факты, а сохранённое объяснение отказа остаётся.
- Два независимых native replay: настоящие сохранённые 23 WIN/8 MAC facts, 69/24 строк истории, retry/late projection, все подробности в HTML и snapshot, без Graph requests.
- Прежние API report, synthetic Windows scenarios, RLS, native negative/security и portal-hosting regressions прошли. Проверка точных временных backend secrets в logs/errors/HTML не обнаружила совпадений.

**Визуально:** synthetic mixed и M365 отчёты на nb/nn/en при 1440/768/390/320 px и обоих `colorScheme`; два настоящих native replay reports при четырёх ширинах. Всего 56 вариантов. Report имеет фиксированную светлую печатную палитру, отдельной тёмной темы у HTML-файла нет. Визуально просмотрены desktop/tablet/mobile фрагменты Windows/Mac, M365 banner и финальные источники/подвал. `ui-layout-audit`: 0 errors, 0 warnings; информационный off-scale-spacing относится к прежним общим CSS таблиц/карточек, новый facts grid — gap 4/16 px. Горизонтального overflow, clipping и проблем контраста не найдено. Печатная CSS сохранена, отдельная PDF/pagination приёмка не выполнялась.

Source text check пройден, сборки без warnings/errors. `ReportHtml.cs` остаётся меньше 500 строк; новые source/test files меньше 700 строк.

## Изоляция, доказательства и ограничения

Работа выполнялась из новой private копии исходников с хэшами/amendments, locked restore и пустым списком внешних package sources. Backend использовал TestServer/PostgreSQL/RLS и fake внешние клиенты, без production credentials. Headless browser имел отдельный временный профиль, блокировал page requests и не использовал пользовательский вход.

Временный PostgreSQL и браузер завершены. Сравнение сохранило все **27 исходных контейнеров** по ID/image/state/StartedAt; новых оставленных контейнеров нет. VPS/M365 и удалённые ОС этим прогоном не использовались. Сохранённый ранее Splashtop drift не откатывался и заново не квалифицировался.

Private evidence: `.dev/native-informational-report-20261023/` — frozen source/amendments, `unit-labels.xml`, итоговый integration XML, synthetic `mixed-*.html/json` и `m365-*.html`, два native reports/snapshots, visual audit/screenshots, Docker comparison и completion. Первоначальная визуальная проверка сохранена отдельно в `audit-initial/`.

Это проверка генерации отчёта и native facts replay, не новый native transport/Keychain/CNG/lifecycle/30-minute soak. Настоящая приёмка production M365 W43 по-прежнему возможна только после 26 октября 06:00 Oslo; лабораторные test-clock reports за неё не выдаются. Для появления изменений на VPS понадобится отдельное разрешённое развёртывание.
