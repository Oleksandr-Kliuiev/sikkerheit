# Расширение анализа и коротких тестов — 2026-10-23

Последующая [приёмка установленного launchd на Mac mini](2026-10-23-macos-mini-launchd.md) прошла 28/28 и выявила/исправила отдельный bootstrap context дефект MAC-009. Исторический root CLI ниже не квалифицировал этот контекст.

Реализованы preview влияния политики на сохранённые факты, согласование capabilities агента/сервера, единый экран качества сбора и матрица квалификации по проверкам. Добавлена миграция 0008 и контракты v2 с поддержкой v1; портал nb/nn/en. [Использование, проверки и границы](../dev/advanced-expansion.md).

## Проверенные результаты

| Проверка | Результат / доказательство |
| --- | --- |
| Контракты | 329/329, без пропусков; `contracts-final.xml` |
| Unit | 248/248; `unit-final.xml` |
| Агент на локальном Mac | 252 passed / 8 OS/lab skips; `agent-screenlock-final.xml`; numeric/parser regressions — 7/7 в `parser-final.xml` |
| Integration | 124 passed / 7 explicit lab skips; `integration-final.xml`; дополнительно 2/2 Graph worker restart cases, `graph-jobs.xml` |
| Портал | 78/78; typecheck/lint проходят; `ui-final-tests.log` |
| Визуальная проверка | 48 вариантов: 3 языка × 4 ширины × 2 темы × quality/preview; 0 errors/warnings, `ui-final/audit.json`; просмотр viewport диалога |
| Контракты пакета | `standardValidation=true`, существующий venv; `package-final.log` |

Артефакты этой работы приватны: `.dev/advanced-plan-20261023/`. До изменений сохранены baseline hashes; исходные пользовательские изменения сохранены. Результаты нативных запусков относятся к SHA в `run.json`/source manifest и не означают квалификацию позднее изменённого бинарного файла.

## Windows под LocalSystem

На Windows 11 build 26300 ARM64 и Windows 10 build 19045 x64 выполнены отдельные нативные self-contained прогоны .NET 10.0.13: SID `S-1-5-18`, по 251 passed / 3 explicit lab skips из 254 тестов. Пять WindowsSmoke тестов выполнены. Три пропуска требуют других специальных native fixtures/loopback pipeline и не засчитываются как успех.

На каждой ОС FaultProbe прошёл 10/10 случаев (FULL/READONLY/8 process kills), WIN-024 collected, 13/13 независимых сравнений с OS firewall reference, 0 schema replacements/abandoned collectors. Baseline выбранных полей совпал. Контроллер подтвердил удаление собственной задачи и GUID-каталогов. Это временный процесс LocalSystem; установленная служба не запускалась.

Доказательства: `fusion-arm64-02/qualification.json`, `windows-x64-02/qualification.json`, в каждом каталоге `cleanup.json`, возвращённый SHA-проверенный архив и исходные XML/JSON. Первый ARM64 запуск также прошёл, но без нового firewall reference. Первая x64 попытка выполнила тесты/10 storage cases, затем не нашла helper: изменяемый runner был взят после создания старого payload. Попытка сохранена как неуспешная; контроллер исправлен на копирование runner из замороженного комплекта до любых сетевых операций, повтор прошёл.

## macOS root

Первый self-contained root-прогон выполнен: UID0, MAC-009/010 collected, 10 storage cases, выбранный baseline без изменений; временный root-каталог, staging и launcher удалены. Доказательства `mac-mini-root/`, archive SHA проверен. Попытка с префиксом `mini:` перед этим завершилась `command not found` до запуска Python и не является тестом.

Ручная сверка сырого OS output обнаружила `screenLock is off`, которое production parser и reference parser ошибочно сохраняли как null. Поэтому прежние 22/22 сравнений не подтверждают корректность этого поля MAC-009. Исправлены оба независимых разбора, добавлены C# regression по реальной строке stderr и Python regression, которая обязательно отвергает null вместо false. 252 агентских теста прошли. MAC-010 и storage результаты первого прогона остаются валидными. [Исторический протокол](2026-10-23-privileged-new-collectors.md) дополнен уточнением.

Исправленный payload сначала выполнен на самом mini от UID501, затем владелец запустил новый launcher под root. Итоговый root-прогон macOS 26.6.2 / ARM64 / self-contained .NET 10.0.13: **UID0, MAC-009/010 collected, 22/22 OS comparisons (11 до + 11 после), 10/10 storage cases**, 0 replacements/abandoned. `MAC-009.passwordRequired=false` совпадает с реальным `screenLock is off` до и после сбора; production чтения выполнены с понижением до console UID501. Screensaver preference и оба XProtect receipts отсутствуют: соответствующие null сохранены, актуальность XProtect не утверждается.

Доказательства: `mac-mini-root-fixed/{qualification,verified,cleanup}.json`, SHA-проверенный `return.zip` и `evidence/*.json`; дополнительный user-прогон — `user-preflight.json`. Source manifest SHA-256 `85ff19d9b8b3909e8c28eb4ef703b2351ed5ae5590ee1bb39938605197a879e8`. Выбранный baseline без изменений; временный root-каталог удалён самим helper, staging и launcher удалены контроллером и подтверждены readback. Keychain, служба и настройки ОС не менялись. Матрица квалификации обновлена на исправленный root-артефакт; это CLI qualification, не installed launchd/MDM.

## TCP/TLS, backlog и отчёты

`https-fleet-final/profile.json`: 40 организаций / 400 устройств, 2000 уникальных batch / 48000 observations; шесть волн по 400 запросов, включая 400 exact retries, backlog и четыре заполненных HTML-отчёта. Ошибок и дубликатов записей нет; RLS scopes изолированы. p95 по волнам: 222.328 / 169.357 / 225.083 / 302.832 / 233.705 / 242.383 ms; общий максимум 491.626 ms. Время всего теста около 83 s. Предыдущий успешный `https-fleet-04` сохранён отдельно. Сертификаты только для loopback, OS trust не менялся.

Ранние попытки сохранены и не засчитаны: исправлены HTTP chunked framing лабораторного proxy и обновление истёкшей admin session перед генерацией отчётов. Не измерялись VPS capacity, deployed Caddy, внешние endpoints или реальный Graph.

## Найденные и исправленные дефекты

- Config negotiation и повтор schema rejection ограничены; downgrade не используется при 429/503.
- Переполнение версии/счётчиков больше не выбрасывает исключение из разбора конфигурации; агент сохраняет предыдущую. API ограничивает диапазоны и канонизирует целые JSON с экспонентой до записи/метрик.
- XML receipts ограничены размером/глубиной; неизвестный источник не фабрикует evidence.
- Реальная фраза macOS `screenLock is off` распознаётся как false; reference regression отвергает прежний ошибочный null.
- Preview и quality используют согласованный ограниченный снимок и текущую проекцию, не late batch.
- Обновлён retention regression: проверяется удаление конкретных старых observations и snapshot старых assessments; новые Assurance observations, созданные scheduler, не ошибочно считаются нарушением retention.

## Изменённые группы файлов и проверка

Сервер: `Agents/AgentCapabilities.cs`, `CollectionSnapshots.cs`, CheckIn/Devices/Metrics; `Assessment/SavedFacts.cs`, `PolicyImpact.cs`, report lookup через owner interface; `Operations/AnalysisEndpoints.cs`, `CollectionQuality.cs`; `Data/DbScopes.cs`, entities/mapping и migration 0008; `Platform/JsonNumbers.cs`.

Агент: configuration parser, v2 check-in/fallback и persisted retry deadline; `MacSecurityFacts.cs`; ключ сохранённого retry deadline в storage state. Портал: `CollectionQualityTab.tsx`, `CollectionSources.tsx`, `PolicyImpactPreview.tsx`, policy review/tab, routes, API types, nb/nn/en и `quality.css`. Контракты: `contract_advanced.py`, `contract_schemas.py`, `contract_paths.py`, сгенерированный OpenAPI и документы 01/05.

Тесты и инструменты перечислены в runbook; добавлены frozen native builder/controllers, FaultProbe, independent OS reference regression, HTTPS proxy/profile и visual audit. `.github/workflows/ci.yml` включает короткие storage/HTTPS/reference проверки и artifacts. Локально проверены Debug и Release builds, standard package validation, актуальность generated catalog/defaults, source-text safeguard, Python/PowerShell syntax, YAML parse и `git diff --check`. Восемь существующих `packages.lock.json` совпали с baseline; новые production dependencies отсутствуют. Новый CI-вызов HTTPS profile из Release assembly также выполнен локально: `https-fleet-release`, 1/1 passed, 0 ошибок во всех волнах; Docker fixture удалён. Финальная форма analysis API — 4/4 (`analysis-final.xml`); после подтверждения root-контекста повтор — 4/4 (`analysis-root-completion.xml`). GitHub workflow ещё не запускался удалённо.

## Остаточные ограничения

Не закрыты installed-service OS ACL/дисковые отказы с доставкой после восстановления, native launchd до входа/смена console user, MDM-managed settings, положительные XProtect receipts, отдельный процессный restart backend и внешняя сеть. [Матрица требуемых сред](../dev/advanced-expansion.md#открытые-случаи-квалификации) отделяет fixtures/CLI от этих допусков. Семидневный прогон не добавлялся; release gates не ослаблялись. Production/VPS/M365/Atera, credentials и настройки ОС не менялись; build_package/tag/commit/push/deploy не выполнялись, пакет 0.3.2 остаётся замороженным.
