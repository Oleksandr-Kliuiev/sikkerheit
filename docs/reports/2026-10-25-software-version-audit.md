# Сопоставление установленного ПО и устаревшие версии — 2026-10-25

## Результат

Реализован локальный этап плана: software inventory выбранной организации + reviewed version catalog + device scope → приватный результат по каждой программе и предложения обновления. [Инструкция и форматы](../dev/software-version-audit.md), [roadmap](../dev/customer-value-roadmap.md).

Имя, издатель и архитектура сопоставляются точно. Дубликаты и пересечение `any`/specific дают ambiguous, несравнимые версии — unknown. Current означает равенство выбранному каталогу; newer_than_catalog не создаёт downgrade. Partial/empty/missing/stale данные не получают полного положительного результата, старые источники и непригодная identity блокируют текущие update proposals. Из частичного свежего inventory известные outdated entries не скрываются.

Результат проверен на искусственных данных локально. Реальная Windows collection, vendor/channel qualification и свежие публичные feeds не выполнялись. Новых production dependencies, live policy updates, VPS/deploy, credentials и сборки frozen Package0.3.2 нет; предыдущие изменения рабочего дерева сохранены.

## Изменения

| Файл | Назначение |
| --- | --- |
| `src/Sikkerheit.Host/Assessment/SoftwareProductMatching.cs` | Общие exact matching и UInt64 numeric comparison, per-product match/version states |
| `SoftwareVersionRules.cs` | WIN-016 использует общий matcher; прежняя агрегированная/CVE семантика для корректных версий сохранена |
| `tools/atera/SoftwareProbe/{SoftwareProbe.csproj,Program.cs,NuGet.offline.config}` | Framework-only executable с тем же C# source, bounded stdin/index protocol и embedded source SHA; restore без package sources |
| `tools/atera/software_inputs.py` | Закрытые формы inventory/catalog, одна организация и точные UUID из device scope, пределы и статические ошибки |
| `software_engine.py` | Private subprocess IPC, response validation, timeout/source-hash guard; Python не сравнивает версии повторно |
| `software_report.py` | Freshness/identity/coverage, per-entry results, частичные данные и proposals с affectedEntries |
| `software_demo.py`, `check_software.py` | Полностью вымышленный demo и private file CLI с явным organization ID, exclusive result, hashes и exit codes |
| `tests/Sikkerheit.UnitTests/Assessment/SoftwareProductMatchingTests.cs` |23 C#проверки общего engine |
| `tools/atera/tests/test_software_matching.py` |22 новые проверки настоящего matcher и локального пути |
| `.github/workflows/ci.yml` | В существующий atera-offline добавлены setup-dotnet и offline restore/build probe; предыдущие правки workflow сохранены |
| Документация | Новый runbook, этот протокол; README, карта контекста, roadmap и security expansion актуализированы |

Найден и исправлен край старого числового parser: .NET UInt64.TryParse принимал trailing NUL даже с NumberStyles.None. Это подтверждено на прежнем Probe (`1.2\0` получала outdated), затем закрыто явным ASCII digit/dot guard. C# и реальный Probe теперь дают unknown; local file validator также не допускает control characters. Поведение валидных numeric/CVE ranges остаётся прежним.

## Проверки

| Проверка | Итог |
| --- | --- |
| Offline restore/build SoftwareProbe |exit 0; сборка 0 warnings/0 errors, сторонних PackageReference нет |
| Build Host/UnitTests и ContractTests `--no-restore` |exit 0;0 warnings/0 errors |
| Python Atera discovery, включая все предыдущие inventory/catalog/key tests |77/77, из них22 новых software tests, без skips |
| Native xUnit v3 direct run SoftwareProductMatchingTests |23/23, без skips |
| SecurityExpansionRuleTests после финального parser fix |19/19, без skips; WIN-016 numeric/partial/CVE и соседние правила проходят |
| Настоящий CLI demo через `python -I` |8 entries: 2 outdated / 1 current / 1 newer / 4 unknown;2 proposals, result 0600, expected exit 2 |
| Настоящий CLI со старыми источниками |8 unknown, 0 proposals, exit 2 |
| Старый бинарный matcher после изменения source |Реальный отказ `software_engine_rebuild_required`, затем successful rebuild |
| Source text / whitespace |exit 0 |
| Hosted CI / настоящая Windows / live exports |Не запускались этим этапом |

Первый контрактный запуск был заблокирован sandbox-доступом к Docker socket; он не засчитан как успешный. Повтор с доступом к **локальному desktop-linux** использовал уже имеющиеся `postgres:17-alpine`/`testcontainers/ryuk:0.14.0`. Созданы и удалены только временные test containers/DB, финальный набор 22 работающих контейнеров совпал с исходным; образы не загружались. Зависшие предварительные `dotnet test` wrapper attempts остановлены; засчитаны явные build + direct xUnit DLL runs, показанные в протоколе. Старые/промежуточные результаты не выданы за финальный source snapshot.

Проверены: numeric order/zero padding/UInt64 overflow/8 components, prerelease/Unicode/control formats, точные names/publisher/architecture, unknown/any, ambiguous catalogs, null latest, source/catalog/observation dates, revocation/identity conflict, чужая организация/устройство, duplicate/missing/partial/empty observations, machine/loaded_user и side-by-side versions, private files/existing outputs, raw error/canary suppression, engine timeout/invalid response/source drift.

Private QA: `.dev/software-versions-20261025/verification.json`, `demo-report.json`, `stale-report.json`, stdout/stderr, финальные contract logs и Docker before/after metadata. Source SHA и engine SHA сохранены. Статусы/версии demo вымышленные, proof не является подтверждением данных клиента или подписанным evidence.

## Следующий допуск

Нужны разрешённый настоящий WIN-015 export, точный device scope и проверенные vendor/product/channel mappings со свежим каталогом. Особенности native registry view, unloaded users/portable apps и неподдерживаемые схемы версий нельзя считать охваченными. Версии не заменяют CVE/support assessment, наличие update package и разрешение на установку. Серверная доставка per-product отчётов/PSA, история исправления и Windows updates остаются самостоятельными этапами; локальный файл сам их не заполняет.
