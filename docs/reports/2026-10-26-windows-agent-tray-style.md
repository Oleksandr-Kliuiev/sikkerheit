# Windows tray: оформление по выбранному концепту

26 октября 2026 года. Исправлено расхождение первой функциональной реализации с выбранной компактной карточкой. Эталон сохранён в `tools/windows-tray/reference/`: исходные light/dark изображения компонента и измеренные цвета/размеры. Русский язык остаётся только в эталоне; пользовательский UI — Bokmål/Nynorsk.

## Что изменено

- `CardForm.*`: borderless flyout до412px с radius12, собственная шапка48px/S/закрытие, chip44px рядом с нейтральным заголовком20px, facts surface с radius8/разделителем, muted labels, soft primary и link action, отделённый footer. Норвежский текст переносится по реальной ширине, высота рассчитывается из содержимого.
- `CardTheme`, `CardControls`, `CardGlyph`: цвета/размеры выбранного концепта, собственная отрисовка поверх WinForms, скругления, иконки, hover/focus и обычная keyboard/accessibility semantics базовых controls. Заголовок больше не окрашивается цветом состояния, стандартные прямоугольные кнопки/рамка не используются.
- `ConceptTrayMenu`: меню с теми же поверхностями, цветами, отступами, иконками и закруглением. Стандартная клавиатурная навигация ContextMenuStrip сохранена.
- NorwegianText: структурированные подписи четырёх групп сбора и блока поддержки. Формат статуса, права доступа, сбор/передача, PID/freshness checks и логика службы не изменены.
- `UiVerification`: отдельные проверки признаков концепта, text/button clipping,384основных снимка (оба языка/темы,4ширины,6состояний,3страницы+меню),32hover/focus снимка. Эталон и фактическая Windows-отрисовка просмотрены рядом; прохождение bounds/contrast само по себе не считается визуальной приёмкой.

## Проверка

Windows10x64, существующий non-SYSTEM стенд windows-tailscale, только ранее согласованный UI-only режим. Установки MSI/службы/задач, изменения настроек/темы/доверия и обращения к VPS/M365 не выполнялись. По завершении каждого прогона baseline совпал, собственный temporary stage удалён.

Native384captures/0findings плюс32hover/focus. Просмотрены light/dark на1440/768/390/320, Bokmål/Nynorsk, menu/scope/help/diagnostic preview, ожидание сервера и клавиатурный focus. Карточка на больших viewport сохраняет компактную ширину412px; screen client area рисуется настоящими WinForms controls, без браузера в приложении.

Локальная сборка Windows UI без предупреждений/ошибок; self-contained x64/ARM64 собраны. Новых сторонних production dependencies нет.17LocalStatusTests проходят; source text/whitespace проходят. Другие suites не повторялись: runtime/контракты/установщик не менялись. ARM64 — cross-publish, не native подтверждение.

Доказательства: `.dev/windows-tray-style-20261026/`, отдельные native UUID stages с payload/source SHA, native PNG/result, baseline before/after и cleanup receipts; `candidate-hashes.json` содержит итоговые hashes обеих архитектур. Финальный stage: `native-c5e8e26902ab4014bca8b07f3e26d086`; payload и текущие исходники совпали с manifest/source SHA. Промежуточные успешные stages `native-1b1e65bfb8d248bb99c545773811f04f`/`native-04080a30b674465ab16f3e699d7314c3` и stage `native-21a1957c258f4fd6bdfc6813d864b74e` с timeout до запуска UI очищены. Для финала manifest передаётся отдельным файлом с SHA и короткими SSH-командами; это устранило timeout длинного preparation script.

## Граница результата

Закрыта визуальная приёмка обновлённой карточки и отрисовки меню на текущей Windows/DPI. Это не MSI/SCM/ACL lifecycle, не реальный интерактивный tray/Explorer/logoff и не screen-reader/другие DPI квалификация. Прежние gates [runbook](../dev/windows-agent-tray.md) сохраняются. Клиентский rollout, VPS, credentials, frozen Package0.3.2, commit/push не выполнялись.

Итоговые managed DLL x64, SHA-256:

- `Sikkerheit.Agent.Tray.dll`: `a384912e4b4e4eca35e1e0177fec10c63ddcc25f8a34015bddad67b2080f0fb4`.
- `Sikkerheit.Agent.Status.dll`: `f8d961e4f7e2fad3e455f05f0b00e57ca18ea9045e05cc100206866173ad17f1`.
