# Отчёт: объединение доработок, legacy-печать и HTML/CSV — 2026-10-27

Продолжение: по следующему поручению владельца изменения установлены на test VPS. Актуальный runtime, сохранность и границы Chrome-приёмки — [отдельный протокол](2026-10-27-report-delivery-vps.md). Ниже сохранён результат локального этапа до установки.

## Результат

По поручению владельца готовые доработки сведены и проверены в **рабочих исходниках main**: HTML/CSV и логотип линии candidate10/11, краткое резюме nb/nn/en и исправление обновления карточки после сбора. Печать сохранённого HTML теперь не зависит от текущего хэша стилей портала. Это локальная консолидация исходников, **не merge commit и не deployment**. Существующие несвязанные изменения сохранены.

Работа закрывает локальные report/UX/contract действия из [аудита шага 3](2026-10-27-m365-and-client-report-status.md). M365 assessment, месячный отчёт, реальные роли и внешний tenant этим не включены. Test VPS остаётся на candidate11; рабочая policy и срок пилота не менялись.

## Что изменено

| Область | Итог |
| --- | --- |
| Готовые форматы и сводка | Существующие `ReportCsv`, `ReportLogo`, `ReportExecutiveSummary`, `ReportHtml.Executive`, тексты и UI проверены совместно. `ReportLogo`/`ReportService` побайтно совпадают с источником candidate11; остальные различия описаны в локальном manifest |
| Старые отчёты | Новый `GET {org}/reports/{reportId}/print` выдаёт сохранённый готовый HTML как отдельный документ, без изменения файла или snapshot. Сохраняются исходные CSS и байты; при отсутствии файла действует прежнее восстановление из snapshot |
| Безопасность печати | Те же роли Admin/Technician/Reader, tenant scope, ready/404/409 и аудит `report.download`, что у скачивания. Ответ inline, SAMEORIGIN, private/no-store, nosniff/no-referrer; отдельная CSP блокирует скрипты, формы, top navigation и внешние ресурсы |
| Политика портала | Возвращена строгая `style-src 'self'` без разрешения хэша отчёта. Портал не вставляет HTML через srcdoc/Blob; `iframe.src` получает отдельный защищённый ответ. Разрешение inline CSS относится только к самодостаточному документу отчёта |
| Жизненный цикл печати | Ограничено ожидание загрузки, API/network error не печатается. `afterprint` очищает фрейм; если браузер не прислал событие, остаётся максимум один фрейм до следующей печати/закрытия страницы. Долгий открытый диалог не теряет документ по 60-секундному таймеру |
| Меню выгрузки | Динамическая позиция через CSSOM custom properties вместо запрещённого JSX `style`; скрытый print-frame оформлен обычным CSS-классом. Меню ограничено viewport и доступно на мобильных ширинах в обеих темах |
| CSV | Только OpenAtEnd immutable snapshot, язык/timezone отчёта, UTF-8 BOM, `;`, корректные кавычки/CRLF. Защита от формул учитывает также ведущие пробелы и LF; accepted/suppressed остаются открытыми находками, закрытые события не добавляются |
| Контракт | `downloadReport` получил недостающий 422; добавлены `printReport`, его заголовки/роли/аудит и описание HTML/CSV. OpenAPI, Catalog.g.cs и schema.d.ts обновлены генераторами |
| Инварианты | INV-257 — независимая печать сохранённого HTML; INV-258 — CSV только из snapshot; INV-259 — CSV quoting/formula protection. Прежние ID/порядок сохранены, длинный import tail вынесен в последовательный цикл; новый модуль отдельный |

## Основные файлы

- [ReportEndpoints.cs](../../src/Sikkerheit.Host/Reports/ReportEndpoints.cs), [SecurityHeaders.cs](../../src/Sikkerheit.Host/Platform/SecurityHeaders.cs), [ReportHtml.cs](../../src/Sikkerheit.Host/Reports/ReportHtml.cs), [ReportCsv.cs](../../src/Sikkerheit.Host/Reports/ReportCsv.cs).
- [report-print.ts](../../src/Portal/src/lib/report-print.ts), [ReportDownload.tsx](../../src/Portal/src/components/ReportDownload.tsx), [vardahei.css](../../src/Portal/src/styles/vardahei.css).
- [Негативные API-тесты](../../tests/Sikkerheit.ContractTests/ReportDeliveryInvariantTests.cs), [тесты печати UI](../../src/Portal/src/lib/report-print.test.ts), [браузерный QA](../../tools/portal/audit_report_delivery.mjs).
- Источники контракта: [catalog](../../development-package/scripts/contract_catalog.py), [paths](../../development-package/scripts/contract_paths.py), [новые инварианты](../../development-package/scripts/invariants_report_delivery.py); согласованы `01`, `04`, `05` пакета.

## Проверки

| Проверка | Результат |
| --- | --- |
| Серверные Reports unit tests | **67/67**, без пропусков: HTML, CSV, summary, языки, escaping |
| Контрактные API/registry | **47/47**, без пропусков: три роли, чужая организация/401/404/409, audit, immutable HTML/JSONB, snapshot CSV, invalid format=422 |
| Интеграционные ReportApi/PortalHosting | **9/9**, без пропусков: настоящий service/генерация на временном PostgreSQL, заголовки и immutable history |
| Полный frontend suite | **173/173**, 40 файлов; включает быстрый terminal run/cache, WeeklyReports и print/error/timeout/долгий диалог |
| Локальные сборки | .NET build без warnings/errors; TypeScript, ESLint и production Vite build проходят |
| Стандартная проверка контракта | jsonschema/OpenAPI validator: **0 contract / 0 docs errors**, 57 operations, 259 invariants. Использован существующий временный venv; новые зависимости не устанавливались |
| Браузерная печать | **12/12**: legacy CSS и новый nb/nn/en в Chromium, WebKit и Firefox. Вызов print перехвачен в headless fixture; собственная CSP и применение CSS проверены настоящими движками |
| Отрицательная CSP-проверка | **3/3**: скрипт и внешний pixel из намеренно недоверенного synthetic HTML блокируются |
| Реальные headless downloads | **24/24**, HTML/CSV каждого случая в трёх движках; bytes и filename совпали с fixture, собранным из текущего backend renderer |
| CSV roundtrip | Python stdlib csv: BOM, 10 колонок, 3 строки данных, CRLF/quotes, формула и отдельное закрытое событие; nb/nn/en согласованы |
| Визуальный аудит | 12 HTML layouts (3 языка × 1440/768/390/320) и 16 menu layouts (страница клиента + общие Weekly reports × 4 ширины × light/dark). Скриншоты просмотрены; ошибок/предупреждений раскладки не осталось |

В Firefox отдельно сохранено информационное сообщение: `frame-ancestors` имеет приоритет над эквивалентным X-Frame-Options. Это не отказ применения CSS. В штатном print-path нарушений CSP нет; отрицательные случаи содержат ожидаемые нарушения. WebKit отдельно сообщает о запрещённом внутреннем stylesheet только во время Playwright screenshot: до съёмки нарушений нет, после неё число применённых CSS rules не меняется. Это точно ограниченное QA-only сообщение сохраняется в screenshotWarnings, не считается ошибкой продукта и не требует ослабления CSP. Старые off-scale spacing notes просмотрены; ложное сообщение о вертикальных mobile tab icons помечается reviewed только после независимой проверки их геометрии.

Начальные неуспешные проверки сохранены приватно: sandbox build завис на shared compiler и остановлен; повтор без shared compiler вне sandbox прошёл. В новом тесте исправлено сравнение порядка JSONB keys, не runtime. Native browser downloads обходили Playwright route и получали index.html от fixture: исправлен loopback server QA, после чего сравнение байтов прошло. Раскрытие фрейма для QA переведено на same-origin CSS, невидимость штатного фрейма проверяется отдельно. Screenshot-only stylesheet WebKit остаётся запрещённым и записан отдельно, с проверкой нулевых нарушений до съёмки и неизменности CSS после неё. Непрошедшие попытки не включены в итоговые числа.

## Артефакты и воспроизведение

Приватные синтетические доказательства — `.dev/report-delivery-20261027/`: `consolidation.json`, XML/log проверок, `reports/`, `browser/proof.json` и PNG. Legacy fixture берёт **только CSS** старого W43; реальные имена пользователей/факты клиента в нём отсутствуют. Product code/fixtures и собранные хэши перечислены в `verification.json`.

Браузерный инструмент требует уже собранный портал, synthetic HTML/CSV и `metadata.json` с точными backend policies. `REPORT_QA_FIXTURES` и `REPORT_QA_OUT` задают локальные каталоги; `PLAYWRIGHT_MODULE` указывает на существующий пакет с установленными Chromium/WebKit/Firefox, `UI_AUDIT_MODULE` — на `ui-layout-audit/audit.mjs`. Сервер слушает только loopback; обращения наружу запрещены. Новых production-зависимостей нет.

Frozen Package 0.3.2 не пересобирался: manifest/VALIDATION/bundle/ZIP/tag не менялись. `manifest=stale` у текущих рабочих 0.3.3 sources ожидаем до отдельно разрешённой сборки пакета. Commit/push/слияние веток Git не выполнялись.

## Оставшиеся границы

Изменения ещё не установлены на VPS. Не приняты нативный диалог Chrome/Safari «Сохранить как PDF» на развёрнутом сервисе и печатная разбивка реального клиентского отчёта. WebKit headless не объявляется такой Safari-приёмкой. Существующие ready reports на VPS не переписывались, новые отчёты/collection runs не создавались.

Для отдельного выпуска нужен единый проверенный snapshot текущих source changes вместе с portal bundle и контрактом; установка только одной стороны оставит новый print route или UI недоступным. Перевод M365 в assessed, месячный отчёт, реальные Technician/Reader, внешний tenant и полная неделя остаются отдельными действиями шага 3.
