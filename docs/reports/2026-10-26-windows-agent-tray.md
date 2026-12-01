# Компактная норвежская карточка Windows-агента

26 октября 2026 года. Пользователь выбрал компактный вариант концепта и поручил реализацию с норвежскими текстами. Отдельно разрешён только UI-only прогон в существующей windows-tailscale лаборатории: передача во временную папку, собственные окна/изображения и очистка; без MSI/службы, SYSTEM tasks, настроек Windows и VPS/M365.

## Реализация

- `src/Agent/Sikkerheit.Agent.Tray/`: Windows Forms, отдельный asInvoker процесс, карточка/tray, X/Escape hide, выход только UI, один экземпляр на пользователя/сеанс, ярлык открывает существующую карточку. Основной язык Bokmål, Windows `nn` выбирает Nynorsk. System theme/high contrast/PerMonitorV2; предварительный просмотр перед копированием диагностики.
- `src/Agent/Sikkerheit.Agent.Status/`: закрытый минимальный health DTO, свежесть/неизвестность, приоритет рабочих блокировок, NorwegianText и Win32 handle/ACL reader/writer. Нет SQLite/evidence/ключей/device/customer identities в UI или public snapshot.
- Runtime публикует минимальный статус через optional publisher; macOS/Linux не получают Windows publisher. Последний результат API наблюдается без изменения протокола/повторов. UI запрашивает SCM только на чтение и сверяет PID, чтобы не принимать старый успешный статус после рестарта службы.
- MSI `-IncludeTray` и workflow `include_tray=false` по умолчанию: отдельный self-contained `Tray/`, quoted user startup/Start menu и HKLM opt-in. MSI не открывает UI от SYSTEM и не расширяет ACL заранее существующего status path. Новый защищённый public directory создаёт служба; существующие owner/DACL/reparse проверяются по handles. Приватный data directory остаётся SYSTEM-only; listener/pipes/command channel не добавлены.
- Native MSI DB validation, PowerShell authoring/payload tests и CI native UI artifacts расширены. В необязательном signed workflow собственные EXE/DLL ищутся рекурсивно, включая Tray. Внешние workflow/signing не запускались.

Процесс сборки, контракт публикации и оставшиеся gates: [runbook](../dev/windows-agent-tray.md).

## Локальная проверка

- Tray cross-build и self-contained publish Windows x64/ARM64: без предупреждений/ошибок, по 221 файлу. Native PE apphost/coreclr и dependency RID обеих архитектур проверены отдельно. Новых сторонних PackageReferences нет; Windows Desktop framework взят из существующего локального .NET cache.
- Общая сборка агента/тестов: без предупреждений/ошибок. Полный прогон 319: 310 pass / 9 explicit platform/lab skips. Новые 17 LocalStatusTests проходят, в том числе повтор после последнего уточнения NorwegianText.
- Payload: 19 positive/negative architecture/desktop completeness cases; optional tray authoring — quoted startup/installed shortcut/HKLM opt-in и запрет MSI ACL на existing path. PowerShell parsing, active native installer static guard, source text и whitespace проходят.
- `validate_package.py`: contract 0/docs 0, 256 invariants, manifest stale ожидаемо при frozen0.3.2. Стандартные jsonschema/openapi-spec-validator в текущем системном Python отсутствуют; этот прогон standardValidation=false. Схемы и frozen outputs ради UI не генерировались/не пересобирались.
- При restore сохранены исходные RID-разделы neutral collector lock; изменения NuGet locks ограничены новым project reference без смены версий библиотек.

## Настоящий Windows UI-only прогон

Windows 10 Pro 22H2, build 19045.6466, существующий non-SYSTEM SSH-сеанс. Выполнялся только точный self-contained x64 `Sikkerheit.Agent.Tray.exe --verify-ui <новый каталог>`; обычный tray/служба не устанавливались и не запускались. В этом explicit режиме формы отрисовывают только собственные controls без read/write к агентской БД/ключам, обращений к backend или изменения desktop theme.

Финал: **288/288 native captures**,0 bounds/target/contrast/diagnostic-preview findings: nb/nn × light/dark ×320/390/768/1440 ×6states ×3pages. При больших viewport карточка остаётся компактной, максимум 400 logical pixels; current DPI среды отдельно от других DPI/мониторов. Preview текста диагностики действительно видим и проверен; Copy появляется после preview. Изображения client area созданы DrawToBitmap; это не снимки реального интерактивного tray/рамки окна/другого пользовательского desktop.

Визуально просмотрены основные состояния, оба языка/темы, все четыре ширины и preview поддержки. Первый просмотр нашёл недостаточную высоту multiline поля; она исправлена, в native audit добавлены видимость/минимальная высота/непустой текст. Финальный точный кандидат прошёл повтор. Ранние собственные stages также очищены.

Приватные доказательства:

- Финал `.dev/windows-tray-20261026/native-1dd83872ab9d443e8f69caffde2949aa/`: полный payload manifest/SHA, source-hashes, SSH phase receipts,288 PNG/result, independent baseline before/after и `cleanup.json removed=true`.
- Первые прогоны `native-3b7678b1023d4c9aae08a79e1b2e9a1b`/`native-90c17486eea541f7b3d160879cce5fab`: baseline сохранён, cleanup подтверждён.
- Все переданные221 файл проверены по SHA до запуска; ZIP изображений проверен после скачивания. Финальные DLL x64 совпали с native-tested manifest после окончания всех работ. Полные hashes обоих publish — `.dev/windows-tray-20261026/candidate-hashes.json`.

SHA-256 managed DLL финального x64 кандидата:

| Файл | SHA-256 |
| --- | --- |
| Sikkerheit.Agent.Tray.dll | 66c136458c33011ab5b273c6897effc4472899e41c5b567eecb7f04e6d1a37bd |
| Sikkerheit.Agent.Status.dll | b4309d8e7bce59ce845d3668114dd9f8ee4a517109329fbccc7aad3f2f9a1607 |

Дополнительный промежуточный stage `native-ea5354853e3544da9a2d96a365bc546f` остановился на timeout проверки переданного payload до запуска UI; scoped cleanup подтверждён. Следующий финальный прогон успешен. Ещё один промежуточный успешный UI stage `native-ea529dd9fabc4e6885d2ca4ab5aeb20d` также очищен. Все стадии сохранены отдельно, не подменяют финальный manifest.

## Граница результата

Подтверждена отрисовка/геометрия/контраст/норвежские тексты текущего x64 кандидата на этой Windows. Native SYSTEM→ordinary-user file ACL/concurrent replacement/link refusal, настоящая регистрация/SCM lifecycle/tray/Explorer/logoff, MSI install/upgrade/uninstall с открытым UI, ARM64, другие DPI/мониторы и screen reader **не квалифицированы**. Подготовленный authoring и cross-publish не являются доказательством MSI lifecycle.

VPS/M365, credentials/grants, компания/пилотное расписание, клиентские установки, signing/subscriptions и frozen Package0.3.2 не менялись. Commit/push не выполнялись. Перед реальным rollout нужны отдельный согласованный MSI/ACL/tray lifecycle и приёмка точного дистрибутива.
