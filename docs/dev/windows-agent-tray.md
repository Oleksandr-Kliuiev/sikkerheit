# Компактная карточка Windows-агента

Рабочие исходники 0.3.3. Пользователь выбрал компактный вариант концепта 26 октября 2026 года. UI — отдельный Windows Forms процесс обычного пользователя; закрытие не влияет на службу LocalSystem. Установка на клиентские ПК этим изменением не разрешена. Package 0.3.2 не пересобирается.

## Пользовательский интерфейс

Общий фирменный набор и macOS/Linux UI — [клиентские интерфейсы](agent-desktop-ui.md). `TypographyVerification` проверяет полные границы `g/j/p/q/y/Å` на native Windows. EXE/tray используют фирменную ICO-иконку.

Оформление соответствует выбранному компактному концепту: эталонные изображения/измерения — `tools/windows-tray/reference/`. Borderless карточка до412px, radius12, собственная шапка48px, status chip44px, отдельная facts surface/radius8, нейтральный заголовок20px, muted текст, soft primary/link actions и footer с разделителем. Нативные owner-drawn controls сохраняют keyboard/accessibility semantics; новые UI-модули — `CardTheme`, `CardControls`, `CardGlyph`, partial `CardForm.*`, `ConceptTrayMenu`. Сбор/публикация статуса и права службы этим оформлением не меняются.

- В шапке и трее используется графический знак Vardahei IT из существующего логотипа портала; `CompanyBrand` встраивает обе PNG-версии в приложение и сохраняет пропорции. Название продукта Sikkerheit и индикатор состояния в трее сохранены.
- Щелчок по фирменному значку открывает карточку возле области уведомлений; правый щелчок — меню. X и Escape скрывают окно; `Avslutt brukergrensesnittet` завершает только UI.
- Отображаются состояние службы, последняя успешная check-in связь и последний завершённый сбор. Это состояние агента, а не подтверждение безопасности устройства.
- Предусмотрены ожидание регистрации, повтор запроса, обновление версии, пауза, отзыв, identity conflict, отказ конфигурации, сбор и неизвестный статус. Неактуальные/недоверенные сведения не становятся зелёными.
- Разделы объясняют технический сбор и позволяют предварительно посмотреть/скопировать краткий текст для ИТ-поддержки. Сетевой отправки обращения нет.
- Основной язык — норвежский Bokmål; Windows UI language `nn` выбирает Nynorsk. Другие языки получают Bokmål. Тексты — `NorwegianText.cs`, без русского/английского fallback. Theme следует Windows, high contrast использует системные цвета, DPI — PerMonitorV2.

## Граница доверия

`Sikkerheit.Agent.Status` содержит закрытый DTO и представление статусов без UI-зависимостей. `Sikkerheit.Agent.Tray` ссылается только на него; ссылок на runtime, SQLite, credentials/evidence нет. Новых сторонних PackageReferences нет: используется Windows Desktop framework текущего .NET.

MSI с UI включает `HKLM\SOFTWARE\Sikkerheit\Agent\PublicStatusEnabled=1`. Служба создаёт отдельный `%ProgramData%\Sikkerheit.Agent.Status` атомарно с owner SYSTEM и защищённой DACL: SYSTEM FullControl, Builtin Users ReadAndExecute. Существующему пути ACL не назначается: он сначала проверяется по handle; подмена/чужой owner дают отказ. Так MSI не расширяет права цели заранее подставленной junction. Только там служба публикует `status.json` атомарной заменой; без opt-in публикация отключена. Приватный `%ProgramData%\Sikkerheit\Agent` остаётся SYSTEM-only.

Reader/writer проверяют owner/DACL, тип/reparse по открытым Win32 handles; reader запрещает hard links. Directory handle не разрешает DELETE sharing. Входящих listener, pipes и команд UI→служба нет. Формат максимум4096байт, schemaVersion1, закрытые поля/перечисления, duplicate/missing/unknown fields отвергаются. Только UTC-время публикации, PID службы, версия, рабочее состояние, результат последнего API-запроса, флаг сбора, время check-in/сбора и интервал связи. Названий клиентов/ПК, device IDs и evidence нет.

SCM открывается только с `SC_MANAGER_CONNECT`/`SERVICE_QUERY_STATUS`; snapshot другого PID после рестарта отвергается. Свежесть максимум2минуты, будущее максимум30секунд. Ошибка публикации не останавливает сбор/доставку; предупреждение ограничено. Остановка/отсутствие службы определяются SCM. Локальный администратор/SYSTEM остаётся доверенной границей.

## Сборка и упаковка

Cross-build с Mac/Linux не подтверждает native UI:

```bash
dotnet restore src/Agent/Sikkerheit.Agent.Tray --locked-mode
dotnet build src/Agent/Sikkerheit.Agent.Tray --no-restore -c Release
```

На Windows добавить `-IncludeTray` к обычной команде `src/Agent/Installer/build.ps1` с утверждёнными Version/Manufacturer/ServerUrl/Architecture. В `agent-candidate.yml`/`agent-release.yml` доступен boolean `include_tray` (default=false); release добавляет обязательный x64 UI-only прогон перед упаковкой. Поддерживаются x64/ARM64, payload самодостаточный, UI в отдельном `Tray/`. Без параметра сохраняется выпуск службы без UI. `-PackageOnly -IncludeTray` требует заранее опубликованный tray payload. PE/RID/self-contained проверки и `Native/Test-Msi.ps1` включают опциональный компонент.

MSI регистрирует quoted EXE в HKLM Run с единственным `--background` и ярлык меню «Пуск». MSI и служба UI не запускают. При следующем входе UI работает от пользователя без UAC; обычный запуск от SYSTEM/session0 отвергается. Повторный запуск ярлыка показывает существующее окно того же пользователя/сеанса через фиксированное сообщение Windows; допустим только показ карточки. Restart Manager получает регистрацию перезапуска UI после обновления; реальный MSI lifecycle с открытым UI проверяется отдельно.

## Проверка

`LocalStatusTests`: закрытый формат, свежесть/неизвестность, приоритет блокировок, оба норвежских варианта, отсутствие private identity/evidence в настоящем runtime snapshot. `tools/rmm/tests/Test-TrayAuthoring.ps1`: Run/shortcut/ACL без Windows COM. `Native/Test-Msi.ps1`: строки реальной базы при сборке.

Native визуальная проверка точного self-contained EXE от обычного пользователя:

```powershell
.\Sikkerheit.Agent.Tray.exe --verify-ui C:\Path\NewOwnedOutputDirectory
```

Каталог должен отсутствовать. Режим создаёт384изображения настоящих WinForms controls: nb/nn × light/dark ×320/390/768/1440 ×6состояний ×3страницы+меню, ещё32изображения hover/focus. `result.json` содержит bounds/targets/contrast, фактическую видимость preview и проверки конкретных признаков концепта: отсутствие стандартной рамки, логотип, status chip, facts surface, нейтральный заголовок, soft/link actions. Визуальное сравнение с сохранённым эталоном обязательно. Нет установки, служебной БД/ключей, регистрации tasks, изменения theme/registry/trust или серверных обращений. Проверяется текущий DPI среды; другие DPI/мониторы отдельно. Offline qualification рисует только собственные окна и допускает non-SYSTEM session0; обычный UI там не запускается. CI Windows job сохраняет эти изображения; hosted workflow ещё не запускался.

На текущем Windows 10 x64 кандидате закрыт controls UI-only прогон с оформлением по концепту:384основных изображения+32hover/focus, bounds/targets/contrast/preview/concept checks без замечаний, визуальный просмотр и cleanup подтверждены. [Актуальный протокол и SHA](../reports/2026-10-26-windows-agent-tray-style.md); [первая функциональная реализация](../reports/2026-10-26-windows-agent-tray.md) историческая. Открытые gates до клиентского выпуска: SYSTEM→обычный пользователь ACL, unsafe links/ownership и конкурентная замена; настоящий tray/второй запуск/logoff/Explorer restart; MSI install/upgrade/uninstall с открытым UI; ARM64, несколько DPI/мониторов, screen reader. Cross-publish эти gates не закрывает.
