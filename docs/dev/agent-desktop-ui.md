# Клиентский интерфейс агента на трёх платформах

Шапка macOS использует native baseline/CoreText glyph bounds; pixel audit сравнивает видимые центры знака и надписи. Viewport проверяется по настоящему размеру окна. Общий .NET desktop bridge использует явные nb/nn тексты и числовой формат дат без дополнительной ICU dependency.

Рабочие исходники0.3.3,26октября2026. Отдельный процесс обычного пользователя показывает компактную карточку, состояние/время связи и сбора, объяснение проверок и предварительный просмотр/копирование текста поддержки. X/Escape скрывают окно, выход завершает только UI. Команд управления службой, регистрации и сетевой отправки нет. Bokmål/default, `nn` выбирает Nynorsk; scope соответствует ОС.

## Реализация

- Windows: `Sikkerheit.Agent.Tray`, WinForms/SCM query-only. `CardLabel` резервирует полную native высоту шрифта и место для нижних выносных элементов; `TypographyVerification` сравнивает границы букв с необрезанным GDI-эталоном. Изменение высоты не выводит карточку за рабочую область.
- macOS14+: `Sikkerheit.Agent.MacUI`, штатные AppKit/NSStatusItem/NSPanel. `.app` включает self-contained `Sikkerheit.Agent.Desktop --status` как read-only bridge. Повторный запуск передаёт только фиксированное сообщение показа карточки в том же пользовательском контексте. Строка меню использует template, Finder/ярлык — ICNS. Root-запуск отвергается.
- Linux: `Sikkerheit.Agent.Desktop`, self-contained .NET и системные GTK3/GIO, без NuGet GUI packages. Freedesktop StatusNotifierItem, XEmbed fallback; при отсутствии tray host окно доступно через панель задач. Нужен существующий desktop/session bus; root/headless отвергаются. GTK3 и UI-only hermes согласованы владельцем26октября2026.

Общий графический знак Vardahei IT — `src/Agent/Branding/`: ICO, ICNS, PNG/SVG hicolor, ARGB и template. Буквенных заглушек нет; Windows EXE содержит фирменную ApplicationIcon. Источник и экспорт описаны в README каталога.

## Публичный статус

Общий закрытый DTO — `Sikkerheit.Agent.Status/LocalAgentStatus`. Windows использует прежний SYSTEM-owned directory. Новый `PosixStatusFile` читает отдельный root-owned health: macOS `/Library/Application Support/Sikkerheit.Agent.Status/status.json`, Linux `/run/sikkerheit-agent-status/status.json`. Последний каталог создаёт systemd RuntimeDirectory только в UI-варианте пакета.

Приватные каталоги/БД/identity/ключи/evidence не открываются пользователю. Каталог0755 и файл0644 содержат только health DTO. Компоненты пути открываются через handles/openat без symlink; обязательны owner0, запрет group/other write, regular file и единственная hard link. macOS extended allow ACL отвергается. Запись атомарна, только root; существующие пути не получают расширенные права. При конкурентной замене допустим полный snapshot либо unknown; частичные/недоверенные данные не показываются.

UI сверяет PID снимка с текущей фиксированной launchd/systemd службой, возраст максимум2минуты и будущее максимум30секунд. Ошибка reader/bridge переводит статус в unknown. `PosixStatusPublisher` включается только с `Agent:PublicStatusEnabled=true`; ошибки ограничиваются предупреждением и не останавливают сбор. По умолчанию он выключен. Входящих HTTP listeners/pipes/команд UI→служба нет; Linux session D-Bus обслуживает только показ карточки/меню.

### Статус v2 и диагностика · 12 декабря 2026

Служба публикует `LocalAgentStatus` версии 2. На панели помощи отдельно показаны попытка сбора (`lastScanAttemptAt`), сформированный результат (`lastScanAt`), квитанция сервера (`lastReceiptAt`) и связь (`lastCheckInAt`). `stage` принимает только `none`, `collection`, `assembly`, `storage`, `delivery`, `connection`. `retryAt` выводится, когда время повтора известно и актуально. Публичный статус по-прежнему исключает сырые ошибки, сведения о клиенте и результаты проверок.

Новый интерфейс читает v1 и v2. У v1 отсутствующие сведения обозначены как неподтверждённые. Старый читатель v1 отклонит v2. При выпуске обновлять интерфейс и службу вместе или сначала обновить интерфейс. При откате сначала вернуть службу, если компоненты меняются раздельно.

Диагностику можно выделить вручную. После изменения текста отметка копирования сбрасывается. В GTK операция записи не подтверждает результат, поэтому пользователю предлагается проверить вставку. Программа не считывает буфер обратно. Для ручной проверки открыть помощь, вызвать копирование с клавиатуры, проверить уведомление, выделение и состояние после повторного открытия окна.

## Сборка без установки

После restore framework-only desktop project из разрешённого источника/cache, на macOS со штатным Swift SDK:

```bash
dotnet restore src/Agent/Sikkerheit.Agent.Desktop --locked-mode
python3 -I tools/desktop/build.py --rid osx-arm64 --output .dev/desktop/osx-arm64
python3 -I tools/desktop/build.py --rid osx-x64 --output .dev/desktop/osx-x64
python3 -I tools/desktop/build.py --rid linux-x64 --output .dev/desktop/linux-x64
python3 -I tools/desktop/build.py --rid linux-arm64 --output .dev/desktop/linux-arm64
```

Выходной каталог должен отсутствовать. Сборка не устанавливает приложение и не включает автозапуск. На macOS сборщик исключает отладочные символы из приложения и ставит локальную подпись ad hoc на весь комплект, включая Info.plist и ресурсы. Сценарии упаковки и проверки извлечённого приложения выполняют `codesign --verify --deep --strict`. У PKG нет подписи Developer ID и нотариального заверения Apple. SDK на машине пользователя не нужен. Для Windows действует [отдельная инструкция](windows-agent-tray.md).

Опциональные параметры упаковки:

- `tools/macos/build_pkg.py --ui-app <проверенный Sikkerheit.app>`: app в `/Applications`, LaunchAgent при последующем входе обычного пользователя, публикация статуса. UI не запускается из root/установщика. Архитектуры обоих Mach-O проверяются. Uninstaller удаляет только root-owned фирменный bundle/startup, сохраняет private state и не завершает пользовательские UI-процессы.
- `tools/linux/build_deb.py --desktop <проверенный native publish>`: GTK3 dependency, desktop launcher/hicolor icons, XDG autostart `--background`, opt-in status/RuntimeDirectory. Основной агент публикуется из той же ревизии исходников. Общие каталоги исключены из data archive; UI-файлы удаляет package manager.

Без параметров сохраняется прежний состав служебных пакетов. Выпуск/подпись/установка, изменение действующих служб и rollout — отдельный согласованный этап. Frozen Development Package0.3.2 не пересобирается.

## Проверка и границы

Windows `Tray --verify-ui <new directory>`:384основных+32interaction снимка и8типографических fixtures. macOS `.app/Contents/MacOS/Sikkerheit --verify-ui <new directory>` и Linux `Sikkerheit.Agent.Desktop --verify-ui <new directory>`: по288снимков, оба языка/темы,4ширины,6состояний. Проверяются native label metrics/GDI glyph extents. Демонстрационные состояния используются только явно запущенной проверкой; обычный UI читает реальную службу.

`--verify-live <new directory>` macOS/Linux временно проверяет пользовательское приложение, иконку, повторный запуск и переходы страниц, сохраняет только собственные controls и автоматически завершает тест. Linux `tools/desktop/qualify_linux.py` по умолчанию печатает план; `--run` — после разрешения подключения. Использует существующий unlocked сеанс, private stage/hash manifest; не устанавливает службу и очищает свои файлы.

Итог и hashes — [протокол](../reports/2026-10-26-agent-desktop-ui.md). Проверены текущие Windows10x64, Mac ARM64/Retina и Pop!_OS/COSMIC Wayland x64. Linux/Windows ARM64 и Intel Mac опубликованы; это не native GUI qualification этих архитектур. Signing, root/daemon→user lifecycle macOS/Linux, install/upgrade/uninstall с открытым UI, GNOME/KDE/XEmbed, другие мониторы/DPI и screen reader остаются gates перед клиентским rollout.
