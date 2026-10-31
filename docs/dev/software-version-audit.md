# Локальное сопоставление установленного ПО и каталога

Состояние 2026-10-25: реализован локальный путь от software inventory к результату по каждой программе и предложениям обновлений. Сопоставление и числовое сравнение использует **тот же C# исходник**, что серверная WIN-016: `SoftwareProductMatching.cs`. Второй реализации сравнения на Python нет. Windows-лаборатория для этого прогона не требуется; нативный сбор реальных Windows-программ этим этапом не квалифицирован.

## Запуск

Нужны существующие Python 3.10+ и .NET 10 SDK для сборки локального matcher. Новых production packages нет. Один раз из корня репозитория:

```bash
dotnet restore tools/atera/SoftwareProbe/SoftwareProbe.csproj \
  --configfile tools/atera/SoftwareProbe/NuGet.offline.config
dotnet build tools/atera/SoftwareProbe/SoftwareProbe.csproj --no-restore
```

NuGet sources в этом конфиге очищены; проект использует только framework уже установленного SDK. Сборка создаёт обычный dev tool, не устанавливает компонент на клиентские компьютеры. Если dotnet отсутствует в PATH, на этой машине используется `/Users/oleksandr/.dotnet/dotnet`.

Искусственный пример:

```bash
python3 -I tools/atera/check_software.py --demo \
  --report .dev/software-demo-new.json --as-of 2026-10-17T12:00:00Z
```

Все продукты `Demo…`, версии и устройства здесь вымышленные. В примере 8 записей: 2 устаревшие,1 совпавшая,1 новее каталога и4 неизвестных;2 предложения для machine/loaded_user установок. Exit 2 ожидаем: вместе с известными устаревшими программами остаются неполные данные. Пример не является актуальным vendor-каталогом и не рекомендует эти версии для реальных продуктов.

Настоящие **локальные** файлы:

```bash
python3 -I tools/atera/check_software.py \
  --inventory /private/path/software-inventory.json \
  --catalog /private/path/reviewed-catalog.json \
  --device-scope /private/path/inventory-bundle/normalized.json \
  --organization-id 11111111-1111-4111-8111-111111111111 \
  --report /private/path/new-software-report.json
```

Каталог родителя report должен существовать; output только новый. Источник device-scope — [сверка парка](atera-inventory-planning.md), в нём должны быть точная организация, customer mapping и устройства из всех выбранных pages. Без organisation/device scope анализ не запускается. Имена ПК, IP и serial не заменяют UUID. Для настоящих данных опустить `--as-of`, чтобы использовать текущий UTC.

`--engine` позволяет явно указать собранный `Sikkerheit.SoftwareProbe.dll`, по умолчанию Debug/net10.0 рядом с исходниками. `--dotnet` — доверенный существующий runtime executable. Инструмент не скачивает и не собирает engine автоматически. В сборку встроен исходник matcher; его SHA проверяется при запуске против текущего общего исходника. Если алгоритм изменён, старый бинарный файл отказывает с `software_engine_rebuild_required`.

## Входные данные

Inventory envelope содержит одну организацию и записи WIN-015. Даты с timezone, lowercase канонические UUID; значения ниже искусственные:

```json
{
  "schemaVersion": "sikkerheit-software-inventory-v1",
  "organizationId": "11111111-1111-4111-8111-111111111111",
  "capturedAt": "2026-10-17T12:00:00Z",
  "complete": true,
  "devices": [{
    "deviceId": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
    "observedAt": "2026-10-17T12:00:00Z",
    "collectionStatus": "collected",
    "evidence": {
      "scope": "machine_and_loaded_users",
      "complete": true,
      "products": [{"name": "Demo Browser", "publisher": "Demo Vendor", "version": "1.9", "architecture": "x64", "scope": "machine"}]
    }
  }]
}
```

Для `collectionStatus=unavailable|error` требуется `evidence=null`. Не заполнять отсутствующее наблюдение пустым успешным inventory. `observedAt` не может быть позже `capturedAt`. Device ID должен присутствовать именно у выбранной организации; чужие/повторные ID отклоняются. Отозванная регистрация и identity conflict блокируют вывод о текущих версиях этого устройства.

Каталог использует существующую структуру WIN-016/`software_catalog.py`:

```json
{
  "revision": "reviewed-local-example",
  "publishedAt": "2026-10-17T11:00:00Z",
  "products": [{
    "name": "Demo Browser", "publisher": "Demo Vendor", "architecture": "x64",
    "latestVersion": "1.10", "cpe": null,
    "advisoriesComplete": false, "advisories": []
  }]
}
```

Требуется предварительно проверенное соответствие продукту/платформе/каналу. Официальные feeds, curated CPE и условия импорта описаны в [security expansion](security-expansion.md#источники-версий-и-cve). Новых публичных запросов в этой работе нет. `publishedAt` — дата исходного каталога, её нельзя заменять текущей датой при повторном локальном анализе. Revision сохраняется как supplied identifier; это не подпись доверенного источника.

Локальный инструмент проверяет структуру полей и анализирует **версии**. CPE/advisories не подбираются, не выводятся как результат CVE и не подтверждаются этой проверкой. Полная валидация каталога перед импортом политики остаётся серверной; существующая CVE-логика WIN-016 сохранена.

## Значение результатов

| Поле/статус | Простыми словами |
| --- | --- |
| `matchStatus=matched` | Ровно одна запись каталога совпала по имени, издателю и архитектуре |
| `unmapped` | Точного соответствия нет; это не доказательство актуальности программы |
| `ambiguous` | Совпало несколько записей, в том числе возможное пересечение `any` и конкретной архитектуры; версия не выбирается |
| `versionStatus=outdated` | Установленная числовая версия ниже выбранной версии каталога при пригодных датах/identity |
| `current` | Версии равны, включая дополнение нулевых компонентов; это не security pass |
| `newer_than_catalog` | Установлена более высокая версия; предложение downgrade не создаётся |
| `unknown` | Нет mapping/сравнимой версии либо источник/каталог/identity не позволяет текущий вывод |
| `comparisonComplete` | Все предоставленные записи сравнимы, источники полные/свежие, нет отсутствующих наблюдений активных устройств; не доказательство полного физического парка или всех программ пользователя |
| `proposals` | Только предложения `review_software_update`: установленная/целевая версия, scope, число одинаковых entries; человек проверяет канал и согласованный артефакт |

Имена/издатели сравниваются через .NET OrdinalIgnoreCase, без fuzzy matching, удаления суффиксов, автоматического выбора CPE или определения канала. `architecture=unknown` не превращается в x64/ARM64. `catalog architecture=any` — явная область curated mapping, а не обнаружение архитектуры; это отмечается в reasons. Реальный Windows uninstall reader сейчас подтверждает x86 из 32-bit view, но не отличает x64/ARM64 native view.

Сравниваются от1 до8 числовых компонентов, каждый UInt64, до 80 символов. `1.9 < 1.10`, `1.2 == 1.2.0`; prerelease/build suffix, неизвестные строки, overflow и другие схемы версий дают `unknown`. Machine/loaded_user entries сохраняются отдельно. Полностью одинаковые предложения объединяются с `affectedEntries`, разные установленные версии/scope не теряются. Это не число уникальных пользователей: loaded_user не содержит SID и не охватывает все незагруженные user hives/portable apps.

По умолчанию каталог пригоден до 7 дней (`--max-catalog-age-days`,1…30), inventory/device-scope/наблюдение до 24 часов (`--max-inventory-age-hours`,1…8760). Future inventory clocks допускаются в пределах 5 минут; каталог не может быть из будущего. Каталог новее наблюдения требует повторного сбора, как server WIN-016 оценивает факт на момент наблюдения. Старые источники блокируют update proposals. Частичный **свежий** inventory может содержать известную устаревшую программу — она остаётся видна, но весь результат не становится полным. Нет наблюдений активного устройства → `missingActiveDeviceIds`, не утверждение об отсутствии программы.

Файл содержит только выбранную организацию, device UUID, allowlisted software fields, состояния, причины и proposals. Секреты/контакты/имена других клиентов не переносятся. Input content hashes — UTF-8 decoded text без BOM; engine hash — бинарный SHA. Они дают воспроизводимость локальной проверки, не authentication/provenance клиента. Имена из каталога/версии могут быть внутренними данными, поэтому используются общие private descriptor/ACL guards.

Входы до 10 MiB каждый; до 2000 устройств,500 products на устройство,10000 entries суммарно и100 mappings. В shared engine передаются только поля программ/каталога через stdin, без organisation/device IDs или файловых путей. Process timeout 30 секунд, stdout protocol ограничен и проверен. На POSIX inputs должны быть owner-only без extended ACL; result 0600, без перезаписи existing path. На Windows действует новый ACL-слой, его native qualification остаётся открытой.

Exit 0 означает полное сравнение, **даже если есть outdated entries**;2 — записан результат с неизвестными/неполными данными;1 — отказ input/privacy/engine/write;130 — обработанный Ctrl+C. Предложения не назначают ответственного/срок, не меняют политику, не скачивают пакеты и не создают заявки. Report локальный, автоматически в портал/weekly report не поступает.

## Локальная проверка

```bash
python3 -I -m unittest discover -s tools/atera/tests -q
dotnet build tests/Sikkerheit.UnitTests/Sikkerheit.UnitTests.csproj --no-restore
dotnet tests/Sikkerheit.UnitTests/bin/Debug/net10.0/Sikkerheit.UnitTests.dll \
  -class Sikkerheit.UnitTests.Assessment.SoftwareProductMatchingTests -noColor -noLogo
```

Python-тесты требуют предварительно собранный настоящий SoftwareProbe и проверяют его source hash; отсутствие engine не скрывается skip. CI `atera-offline` дополнен offline restore/build этого framework-only проекта. [Протокол и результаты](../reports/2026-10-25-software-version-audit.md). Реальные Windows exports, достоверные vendor/channel mappings и источники свежих версий остаются следующим практическим допуском.

## Windows x64: нативный экспорт и привязка — 26 октября 2026

Агент поддерживает `Sikkerheit.Agent.exe --diagnose-software`. Команда до запуска службы/конфигурации/регистрации выводит `sikkerheit-windows-software-diagnostic-v1`: capturedAt, WIN-015, collectionStatus, reasonCode, исходный evidence, identityBound=false, allUserProfilesCovered=false. Она читает тот же registry inventory, что и регулярный WIN-015; не использует Win32_Product и не загружает закрытые пользовательские hives. Код0 — полный registry read, код2 — partial/unavailable/error. Это полнота ограниченного источника, не полный список всех программ/пользователей.

**Архитектура остаётся unknown в обеих ветках реестра.** WOW6432Node — место регистрации, а не доказательство разрядности EXE. В лаборатории Edge был зарегистрирован именно там; прежний вывод x86 исправлен. Для сравнения неизвестной архитектуры нужен отдельно проверенный catalog `architecture=any`, применимый ко всем поддерживаемым Windows architecture; иначе остаётся unmapped.

`tools/atera/import_software.py --diagnostic <private.json> --device-scope <normalized.json> --organization-id <UUID> --device-id <UUID> --output <new-private.json>` связывает один экспорт с явно проверенными IDs. Требует active/identityState=ok device в указанной организации, сохраняет возраст факта, не угадывает связь по имени и всегда оставляет complete=false для парка. Далее применим обычный `check_software.py`. Оба файла проходят private ACL/owner проверки; исходный факт остаётся неподписанным операторским импортом.

Публичные stable metadata Google/Microsoft прочитаны с отдельного разрешения владельца. Для конкретного снимка проверено равенство latest версии x86/x64/arm64 перед reviewed-any mapping. NVD/установщики не запрашивались. Такой снимок не становится автоматически production policy и не доказывает CVE applicability или vendor support. Результаты — [протокол Windows x64](../reports/2026-10-26-windows-x64-delivery.md).
