# Фирменный знак агента

Общий источник — `mark.json`: векторизованная графическая часть существующего логотипа Vardahei IT из портала, без буквенной заглушки. Ссылка и SHA исходного PNG записаны в нём. `mark.svg` сохраняет пропорции символа; `app.ico`, `app.icns` и hicolor PNG/SVG используют один знак на светлой скруглённой поверхности. `menu-template.png` — одноцветный template для строки меню macOS. `tray.argb` —32×32 ARGB для StatusNotifierItem Linux.

Экспорт: `tools/branding/build_icons.py` через Python с Pillow из bundled workspace runtime. Это инструмент разработки, не зависимость устанавливаемого агента. Изменять исходные points/colors и экспортировать весь набор; не заменять отдельные платформенные файлы вручную. Hash производных файлов — `manifest.json`.
