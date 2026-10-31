# Клиентский интерфейс Windows, macOS и Linux

26 октября 2026 года. Исправлены обрезанные нижние элементы букв Windows, введён общий фирменный знак Vardahei IT вместо S и реализованы пользовательские карточки macOS/Linux. По дополнительному замечанию владельца шапка macOS выравнивается по видимым контурам знака и текста, а не по рамке NSTextField с внутренними отступами.

## Изменения

- Agent/Branding, tools/branding: единый векторизованный символ исходного логотипа, ICO/ICNS/PNG/SVG/ARGB/template, provenance/SHA. Windows EXE/ярлыки и native UI используют этот знак.
- Windows CardControls/CardForm.Layout/TypographyVerification/CompanyBrand/TrayIcon: полная высота glyphs, фирменная ApplicationIcon, привязка изменяемой карточки к рабочей области.
- Agent.Desktop: общий Bokmål/Nynorsk presentation, POSIX bridge и GTK3/GIO Linux card/StatusNotifierItem/XEmbed fallback. Самодостаточная .NET поставка, явная локаль/числовые даты без дополнительной ICU dependency.
- Agent.MacUI: AppKit card/NSStatusItem, template/ICNS, повторный показ, просмотр/копирование поддержки. Учтено изменение frame при назначении contentView; настоящий viewport проверяется отдельно от bitmap документа.
- PosixStatusFile и Runtime/PosixStatusPublisher: opt-in root-owned public health вне private data, PID/freshness/handle/owner/mode/link/ACL проверки, атомарная замена; ошибки публикации не останавливают сбор.
- tools/desktop и optional build_pkg.py --ui-app / build_deb.py --desktop: native candidates, architecture/payload guards, user startup/иконки. По умолчанию служебная упаковка не включает UI. GTK3 и UI-only hermes прямо разрешены владельцем; новых NuGet production packages нет.

## Проверка

- Windows10x64:384основных+32interaction изображения,8типографических fixtures,0findings. Реальная UIAutomation навигация Hjelp→предпросмотр→Status: expanded bottom994 при screen bottom1010, возврат к500px. Brukar/session1, не elevated. Старые own task/stage и навигационный probe удалены; manual-only Limited/Interactive launcher без триггеров и own stage оставлены для просмотра по просьбе владельца.
- macOS ARM64/Retina:288снимков на4ширинах, оба языка/темы; native viewport и pixel alignment audit. Центры шапки до исправления24,00/20,75pt, после24,00/24,25pt. Live проверка подтверждает template NSStatusItem, повторный показ скрытого окна, компактную высоту после переходов и навигацию внутри экрана. Тестовый UI автоматически завершается.
- Linux Pop!_OS/COSMIC/Wayland x64:288снимков/Pango metrics,0findings; card412px, StatusNotifierItem/D-Bus, повторный запуск, компактная высота после scope/help/диагностики. UID1000, существующий active/unlocked сеанс; baseline совпал, private stage удалён.
- Native POSIX status:18проверок ARM64 и18x64 в одноразовых локальных контейнерах без сети/host-записи. Root ownership/permissions, writable/foreign-owner/symlink/hard-link/FIFO/schema/size отказы, атомарная замена и конкурентное чтение full-or-unknown.
- 21/21 релевантных LocalStatus/PosixStatusPublisher тестов на Mac без пропусков: native fstat64/ACL ABI на readonly root directory, отказ user-owned файла, disabled publisher, failure isolation/rate-limited logging.
- 13 Python package guard проверок; архитектуры macOS/Linux payload и Linux desktop/autostart/icon staging проверены без установки. Windows x64/ARM64, macOS ARM64/x64, Linux x64/ARM64 собраны; source text/whitespace проходят.

Изображения просмотрены по всем четырём ширинам в светлой/тёмной темах, включая scope/help. Это собственные native controls, а не браузерный mock. Healthy состояния — только явные verification fixtures; обычный UI читает реальную службу (на UI-стендах она не установлена).

## Доказательства и границы

Private evidence: .dev/agent-desktop-20261026/ — delivery-* macOS/Linux, flyout-windows-*, source/per-file hashes, native screenshots/results, live receipts, package validation и status-unit.json. Windows финал: windows/native-67e0b76eacbc405290db3de1c33b12f5; live receipt: .dev/windows-tray-visible-20261026/555e60a31d7146e78882afdf48f1280e/. Сравнение шапки: mac-header-before-after.png. Финальный индекс: delivery-index.json.

Rollout, подпись/notarization, установка MSI/PKG/DEB или службы не выполнялись. Root/daemon→user lifecycle macOS/Linux, installer upgrade/uninstall с открытым UI, другие desktop environments, panel/Explorer restart, мониторы/DPI и screen reader остаются release gates; cross-publish не равен native GUI qualification других архитектур. Изолированные контейнеры удалены; действующие сервисы/учётные записи/настройки, VPS/M365/credentials и frozen Development Package0.3.2 сохранены. Commit/push не выполнялись.
