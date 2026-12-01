# Первый пакет улучшений клиентской ценности

25 октября 2026 по поручению владельца начата реализация [плана](../dev/customer-value-roadmap.md): локальная правка состояния сбора, клиентское резюме отчёта и проверяемый offline-прототип аудита экспортов паролей. Изменения не развёрнуты на VPS и не подключены к реальным клиентским источникам.

## Изменения

### Портал

`src/Portal/src/api/hooks.ts`: переход известного queued/running collection run в completed/partial/failed и новый terminal run в ранее прочитанной истории инвалидируют `connection` текущей организации и `organizations`. Обычное повторное чтение уже terminal запуска не повторяет refresh. Query cache общий для наблюдателей, polling остаётся 2 секунды, чужие `connection` не затрагиваются.

`pages/organization/Overview.tsx`: notice отражает состояние конкретного запуска текущей организации; бессрочный boolean удалён. Подтверждённый POST run помещается в cache до refetch, поэтому быстрое завершение до первого GET списка тоже обновляет карточку. Обновление после POST использует organizationId самой mutation, чтобы переход между организациями не направлял refresh в другую область. Завершённый запуск обновляет карточку Last collection.

### Клиентский отчёт

`Reports/ReportExecutiveSummary.cs` и `ReportHtml.Executive.cs`: из существующего immutable snapshot вычисляются первые три группы рекомендуемых действий, высшая severity в группе, полнота обязательных контрольных пар и ограничения источников. Принятые/скрытые риски остаются в open totals, но отделены от предложений исправить. Владельцы задач и сроки не выдумываются; текст предлагает согласовать их с техником.

`ReportHtml.cs` / `ReportTexts.cs`: резюме nb/nn/en перед деталями, приложение начинается с новой страницы при печати. Нулевая/информационная выборка и отсутствие наблюдений периода не выдаются за успешную оценку. Coverage не объявляется полным охватом всех устройств/аккаунтов. Состояние подключения M365 явно относится к моменту генерации; старые данные и timestamps остаются в деталях. Snapshot version/API/migrations не менялись, файлы ready не пересоздавались.

### Пароли

`tools/password_audit/`: CLI принимает только явно указанный закрытый локальный CSV и scope точных usernames/hostnames. Поддержаны структуры Chromium, Firefox и Bitwarden на fixtures. Проверки: минимальная длина, опциональный exact blocklist, повторы между выбранными аккаунтами/сервисами, совпадение с переданным небольшим локальным SHA-1 корпусом. Пустые пароли, неизвестная свежесть экспорта, невыбранные записи и неопределённые сервисы сохраняют ограниченный охват. Отсутствие корпуса — unknown, не ноль подтверждённых утечек. MFA не выводится из TOTP.

Результат не содержит паролей, полных хешей, usernames, заметок, TOTP или URL path/query. Идентификация — номер записи и alias аккаунта из scope. Сеть, browser profile discovery, vault decryption, установленный агент и серверная загрузка отсутствуют. Windows-чтение экспортов fail-closed до ACL qualification; на Mac проверен POSIX file guard. Все фактические запуски использовали искусственные данные. [Подробности и границы](../dev/password-audit.md).

В CI добавлен только offline unittest step; прежние незакоммиченные Windows release изменения сохранены.

### Охват Atera

Повторно использованы существующие `tools/atera/check_inventory.py` и `reconciliation.py`. Fixture за 17 октября даёт complete comparison трёх ожидаемых агентов и правильно показывает unlinked/stale/old-version проблемы. Это искусственная offline-сверка, не текущий парк клиентов и не новый live read Atera.

## Проверки

| Проверка | Результат |
| --- | --- |
| Portal unit/component tests | 136/136, 37 файлов; шесть новых regression cases: completed/partial/failed, автоматический polling, быстрое завершение до первого list GET и новый terminal run без наблюдавшегося running |
| TypeScript + production Vite build + ESLint | Успешно |
| .NET build | 0 warnings, 0 errors |
| Полный серверный UnitTests | 257/257 без skips; включая шесть новых report cases |
| Точечные Reports после уточнения fixture | 50/50 без skips |
| Password audit unittest | 13/13; CLI/privacy/scope/corpus/reuse/неизвестность/Windows refusal |
| Offline Atera tests | 34/34 |
| Layout/runtime QA | 20 вариантов: Overview 4 ширины × light/dark; отчёт 3 языка × 4 ширины. 1440/768/390/320 px, 0 runtime errors, 0 оставшихся audit errors/warnings |
| Source text / whitespace | Успешно |

Первоначальный общий UnitTests запуск в sandbox упал в девяти существующих AppleCrypto/VPS certificate fixture tests: ОС не разрешила временный Keychain. Повтор вне sandbox прошёл 257/257; использованы только искусственные сертификаты штатных fixtures. Первоначальная команда `dotnet test --filter` не завершила сборку в используемом runner path; проверенный путь — отдельный build и запуск xUnit executable с `-namespace`/без фильтра.

В layout audit сохранены информационные сообщения о прежних off-scale spacing. Shared audit ошибочно трактовал 20 иконок штатных вертикальных mobile tabs как горизонтальные. QA adapter независимо проверяет `flex-direction: column`, центр по X и границы icon box, затем отмечает только эти конкретные сообщения как reviewed. Полные screenshots и новые executive sections просмотрены; правила навигации и shared CSS не менялись. Report palette остаётся фиксированной бумажной, как прежде.

## Воспроизведение

```bash
python3 -I -m unittest discover -s tools/password_audit/tests -v
python3 -I tools/password_audit/audit.py --demo
python3 -I -m unittest discover -s tools/atera/tests
```

Для .NET: build UnitTests с `--no-restore --disable-build-servers -m:1 -p:UseSharedCompilation=false`; затем `DOTNET_ROOT` указывает установленный SDK и запускается `tests/Sikkerheit.UnitTests/bin/Debug/net10.0/Sikkerheit.UnitTests`. Фильтр отчётов: `-namespace Sikkerheit.UnitTests.Reports`.

`tools/portal/audit_customer_value.mjs` использует loopback Vite и искусственный API, блокирует внешние browser requests. `PLAYWRIGHT_MODULE`, `UI_AUDIT_MODULE`, `UI_AUDIT_BASE`, `UI_REPORT_ROOT`, `UI_AUDIT_OUT` задаются явно при необходимости. Fixtures HTML создаются report tests при `SIKKERHEIT_EXECUTIVE_REPORT_ROOT`. Это диагностические инструменты, не deployment scripts.

Локальные доказательства: `.dev/customer-value-20261025/`: `reports/executive-{nb,nn,en}.html`, `visual/audit.json`, full screenshots/снимки executive sections/review sheets, `inventory-demo.json`, `password-audit-demo.json`.

## Открытые работы и сохранность

- Нативные новые browser/vault connectors, Windows ACL/user-session isolation, полноценная модель надёжности, memory/crash-dump qualification, upload/API/RLS/retention и портал аудита паролей ещё не реализованы. CSV parser на fixtures не является квалификацией живого продукта.
- Реальные client mappings/актуальные version feeds, внешний M365 consent, новая реальная неделя отчёта и native pilot gates остаются открытыми. Acronis сохраняет отложенное состояние.
- VPS candidate08, данные/политики/ключи/таймеры, tenant permissions и клиентские системы не менялись. Новые подписки, production dependencies, реальные пароли и внешние заявки не использовались.
- Следующий deploy требует нового согласованного приложения с backend renderer и Portal; прежнюю wwwroot-only процедуру candidate08 нельзя считать достаточной для этого пакета. Миграции этим изменением не добавлены.
- Предыдущие изменения рабочего дерева сохранены. Frozen package 0.3.2, ZIP, manifest, tag и push не выполнялись.
