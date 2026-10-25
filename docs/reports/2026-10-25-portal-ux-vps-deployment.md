# UX-исправления портала зафиксированы в main и установлены на VPS

25 октября 2026 UX-исправления зафиксированы коммитом `79b02ba8fa51b02f5fc0d3daa601f147003b9f7b` и установлены на [портал](https://sikkerheit.vardahei.tech). По умолчанию виден один активный клиент; шесть отключённых лабораторий доступны через переключатель и не создают тревог отсутствия данных. Общий статус без открытых замечаний нейтральный. Linux-слой, M365-пилот и соседние сервисы сохранены.

## Что установлено

| Параметр | Значение |
|---|---|
| Образ | `sikkerheit-vps:portal-ux-20261025-candidate08` |
| Image ID | `sha256:ae105819c05128ecde0d061d4c2728f44dedf347b862e0907d66ac1ce18d0c37` |
| Предыдущий образ | candidate07 `28ae7de6…dfdbe`, оставлен для возврата |
| Состав изменения | только 23 файла `wwwroot`; прежние слои и runtime config сохранены |
| Host / Contracts SHA | прежние `d08724d5…2525` / `5a321f2a…f599` |
| Публичный index SHA | `ba8e67b306ce359ada6cc60b475c68e5fc033182d89af6f22a20a33ac7bb6425` |
| Комплект | 109 434 880 байт, SHA `c2bd387415b21848f370fa8662280c2bef803f809fb03518802500567d3b427b` |
| App StartedAt | 2026-10-25T10:13:34.793573959Z; RestartCount 0, OOM false |
| Окно обновления | 5,34 с от остановки app до ready и завершения сверок; exact HTTP downtime отдельно не измерялся |

Backend DLL не пересобирались. Схема осталась 0010, migrate не запускался. Caddy, CA/trust, credentials, Graph permissions и runtime dependencies не менялись. Сохранён digest предыдущего образа; существующий offsite snapshot `bb15c37e…c2fe3` имел статус verified. Новую offsite-копию не запускали, БД и секреты не выгружали с VPS.

## Сохранность

- Все 27 соседних контейнеров совпали по ID/image/StartedAt/status; их endpoints и конфигурации сетей сохранены. Соседи, DB и Caddy не перезапускались.
- Все 30 защищённых файлов совпали по SHA, uid/gid и mode. Runtime environment hash, mounts, Jobs=true, Scheduler=true и migrateOnStart=false сохранены.
- 30 scoped aggregates строк компании и собственной Linux-лаборатории совпали до/после/final. В проверку входят policy revisions, tenant connection и история сбора/оценок, devices, scans и enrollment keys; данные иных организаций не выгружались.
- Linux lab остаётся disabled; два устройства и единственный key — revoked, три batch сохранены. Новая версия Linux-агента0.3.3, прежняя история и 12 LIN-проверок видны в портале. Это проверка сохранности; нового native/root/reboot пилота не выполняли.
- Company M365 connection active, прежний informational-режим и история сборов сохранены. Cutoff **5 ноября 08:30UTC  / 09:30Осло** и active timer не изменились.
- В двух будущих Compose-командах company operator изменён только app image через новый overlay; source operator изменён только заменой IMAGE pin. Проверены обе готовые Compose-конфигурации, company SQL scope и прежний срок. Без этого будущий cutoff мог бы вернуть прежний UI.

Перед остановкой app не было running jobs. Окно защищалось maintenance lock и 10-минутным rollback timer. Выкатка и final прошли с первого запуска, rollback не потребовался, timer остановлен. Последующий postflight: ready200, RestartCount 0, OOM false, 0 ошибок app в startup logs; unhealthy среди работающих контейнеров нет. У старого exited `kartlegging-app-1` сохранился исторический Health-флаг; тот же ID/start и exited были в preflight candidate07 до этой работы. Его не запускали и не исправляли.

## Повторные проверки

| Набор | Результат |
|---|---|
| Закоммиченный frozen frontend | 130/130 Vitest; typecheck/lint/production build passed |
| Unit | 251/251 |
| Contract | 347/347 |
| Integration | 126 passed, 8 native/capacity skips; 0 failed |
| Agent на macOS | 267 passed, 9 platform skips |
| Pilot tools | 25/25, включая 7 новых проверок выкатки |
| Linux tools | 27/27 |
| Chromium / WebKit / Firefox production preview | в каждом 53/53 сценария, 96 вариантов раскладки, 0 errors/warnings/unexpected runtime errors |
| Legacy workflow production preview | 200 вариантов, 0 errors; прежние 240 предупреждений textarea/file/select |
| Source preservation | 160 файлов агента/его тестов, Linux tools, миграций и lock-файлов совпали по SHA |
| Deployed files | все 23 portal files и обе прежние DLL совпали с комплектом |
| Обычный публичный HTTPS | 200, default certificate validation; index SHA совпал, CSP self/HSTS/no-cache сохранены |
| Стандартные валидаторы пакета / generated checks | 0 ошибок, standardValidation=true; C# catalog и policy defaults current |

Первый локальный freeze не включал OpenAPI JSON, который импортируют существующие тесты; он исправлен до upload, затем весь frozen frontend прошёл. Первый запуск pilot tools в sandbox не смог открыть loopback listener; повтор с доступом к localhost прошёл 25/25. Эти попытки не меняли VPS.

Живой Chrome в прежней Admin-сессии: Customers по умолчанию 1, archive 6, NoFreshData 0; при показе архива активная компания остаётся первой, lifecycle labels не показывают monitoring alarms, фильтр NoFreshData даёт пустой результат. В шапке компании и легенде Overview — No open findings при сохранённом notice Assessment disabled. Reports показывает прежний ready report с честным отсутствием summary. Linux devices/key сохраняют revoked, policy revision 2 содержит 12 LIN-проверок. Console errors/warnings отсутствуют. Просмотрены production-снимки Customers/архива/Overview/sign-in на четырёх ширинах в обеих темах и живой экран Customers. Запись политик, Collect now, скачивание отчётов и создание enrollment keys не выполнялись; свежая MFA и реальный Graph progress этим тестом не подтверждаются.

Протокол/артефакты: `.dev/portal-ux-release-20261025/` и `/srv/sikkerheit-test-artifacts/portal-ux-20261025/`. [Процедура и возврат](../dev/portal-ux-release.md). Frozen Development Package 0.3.2, release tag и push не менялись.
