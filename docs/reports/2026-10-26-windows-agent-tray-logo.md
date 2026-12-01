# Фирменный знак в карточке и трее Windows

26 октября 2026 года. По запросу владельца буква S заменена графическим знаком Vardahei IT. Использованы существующие `src/Portal/src/assets/vardahei-logo.png` и `vardahei-logo-dark.png`; исходные файлы не менялись. Полные PNG встроены в Windows UI, в компактных местах рисуется их графическая часть с сохранением пропорций. Название Sikkerheit, норвежские тексты и индикатор состояния в трее сохранены.

Изменения: `CompanyBrand.cs`, `CardGlyph.cs`, `TrayIcon.cs`, `CardForm.cs`, `CardForm.Appearance.cs`, `.csproj`; `UiVerification` проверяет фирменный brand control вместо прежней S-плашки. Новых production dependencies нет, данные/SCM/сбор/установщик не менялись.

Self-contained x64 и ARM64 собраны. Native UI-only прогон на существующей Windows10x64 лаборатории:384основных изображения и32hover/focus,0findings; просмотрены light/dark на1440/768/390/320. Baseline сохранён, temporary stage проверки удалён. Доказательства: `.dev/windows-tray-logo-20261026/native-6b9a6750642547738bd8667fa6e13e0e/` — manifest/source SHA, изображения, результат, baseline/cleanup. Проверки source text и whitespace проходят. Native ARM64/другие DPI, MSI/ACL/Explorer/logoff gates прежние.

По продолжению запроса на визуальный просмотр обновлён ранее открытый UI в сеансе Brukar через Limited/Interactive запуск без триггеров. Старые собственные task/stage удалены. Новый процесс3196/session1, nb-NO, elevated=false; настоящее окно Sikkerheit412×478 открыто, его изображение просмотрено, baseline совпал. Private receipt: `.dev/windows-tray-visible-20261026/1f409ec706d64c47967b0574ec41c9e3/`. Оставленные собственные task/stage предназначены для текущего просмотра; служба/MSI не устанавливались. Hash обоих payload и исходных logo assets — `.dev/windows-tray-logo-20261026/candidate-hashes.json`.

VPS/M365, credentials, клиентский rollout и frozen Package0.3.2 не затронуты; commit/push не выполнялись.
