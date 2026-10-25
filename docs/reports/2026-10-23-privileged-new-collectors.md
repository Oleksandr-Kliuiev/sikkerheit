# Новые сборщики в привилегированном контексте — 23 октября 2026

Уточнение при последующем [расширенном тестировании](2026-10-23-advanced-expansion.md): native stderr `screenLock is off` ошибочно давал null вместо false и в сборщике, и в reference parser. Поэтому исторический успешный итог ниже не подтверждает корректность `MAC-009.passwordRequired` для этого вывода. Оба parser исправлены, добавлены отдельные регрессии; актуальный статус исправленного root-прогона — в новом протоколе. Остальные поля/Windows/очистка этим дефектом не затронуты.

Прямой запрос владельца: проверить новые сборщики под LocalSystem на Windows и под root на macOS. Проверяется read-only сбор данных; установка службы/PKG/MSI, Keychain/CNG, изменение firewall/блокировки/питания и production API в этот прогон не входят. [Исходная реализация](2026-10-23-pilot-expansion.md).

## Windows: WIN-024 подтверждён под LocalSystem

Существующий стенд `windows-tailscale`: Windows 10 19045, native x64. В отдельный GUID-каталог под `C:\ProgramData\SikkerheitLabAccess` перенесён framework-dependent payload из замороженных исходников с проверенными SHA-256. Новые зависимости/runtime не устанавливались. Одна временная задача запускает процесс от SID S-1-5-18; production probe независимо сохранил privilege=LocalSystem и PID, процесс 64-bit.

`NativeProbe collect-new` запустил **только WIN-024**, без остальных native readers, очереди или ключевых хранилищ. Результат — collected, abandoned=0, replacements=0, native exit=0. Сбор занял 8.67 s. Полный scan-batch прошёл production schema guard без тихой замены evidence.

| Поле | Результат |
| --- | --- |
| scope | active_store |
| rulesInspected | 158 |
| broadManagementAllowCount | 19 |
| unresolvedRuleCount | 3 |
| complete | true |

Три неразобранных условия сохраняют неопределённость; complete относится к прочитанному списку. Девятнадцать кандидатов означают широкие сетевые условия разрешающих правил административных портов, а не подтверждённую доступность из Интернета: application filters, block precedence, профиль подключения и маршруты отдельно. Настройки клиента и assessmentMode не менялись.

Независимый PowerShell reference использует штатные Get-NetFirewallRule/PortFilter/AddressFilter и свой parser, не C# summarizer. До и после native сборщика совпали scope и все четыре поля счётчиков/полноты. **13/13 сравнений** прошли, включая фактический LocalSystem, единственный целевой check и отсутствие schema replacement/abandoned threads. Reference сохраняет только профиль/protocol и классификации port/address, без имён правил или удалённых адресов.

Сравниваемые baseline поля совпали: service definitions/start mode, все чужие scheduled tasks, Root/CA certificate metadata, firewall profiles и ActiveStore rule properties hash, WinHTTP proxy, установленный агент и boot. Это контроль перечисленных свойств, не аудит всех настроек Windows. Ничего не откатывалось. Сырые baseline/JSON/logs сохранены приватно, затем собственная задача и GUID-каталог удалены; remaining tasks/processes=0. Другие задания/службы не администрировались.

## macOS: MAC-009/010 подтверждены под root

Владелец запустил согласованный root wrapper в Terminal `vardahei-mac-mini`: native ARM64, macOS 26.6.2, существующий .NET/ASP.NET runtime 10.0.12. В отдельный пользовательский GUID-каталог перенесены и проверены SHA-256 всех 60 файлов. Root wrapper подтвердил UID=0 и SUDO_UID=501, скопировал payload в собственный root-owned каталог 0700 и сверил hashes. Collector DLL совпадает с замороженным manifest.

Оба новых checks вернули **collected**. Native privilege=root, 0 schema replacements, 0 abandoned collectors, exit=0. Реальные вызовы production RunAsConsoleUser для sysadminctl status и defaults screensaver направлены console UID=501; отдельная read-only команда подтвердила effective child UID=501. Так проверен root-процесс с понижением прав для пользовательских настроек.

**22/22 проверки** прошли: по 11 сравнений с отдельными OS references до и после сбора. Сохранённые comparison files повторно вычислены локально по исходным native/reference JSON и совпали. Проверены privilege/набор checks/schema, console UID и privilege drop, требование/задержка пароля, screensaver idle, все прочитанные power profiles, два receipts и автоматические security updates.

Отсутствующая screensaver preference дала defaults exit=1 и **null**, без подмены на нулевую задержку. Оба известных XProtect receipts на этом Mac не получены через pkgutil: версии/даты остаются null и совпадают с reference. Флаг автоматических обновлений известен. Это корректный informational сбор nullable metadata, не подтверждение наличия/актуальности XProtect; native положительный receipt-case на других версиях ОС ещё не проверен.

Before/after baseline совпали побайтно: launch definitions, boot seconds, proxy и package receipts. Root staging удалён самим wrapper; отсутствие его каталога и собственного native PID подтверждено по SSH. Все 10 JSON evidence-файлов сохранены локально с проверкой SHA-256. После проверки owner GUID, hashes evidence/source и отсутствия процесса удалён только собственный пользовательский каталог пакета на mini; оставшихся собственных процессов/каталогов нет. Никакие службы, Keychain, настройки блокировки/firewall/питания не менялись.

Первоначальная команда владельца ссылалась на путь рабочего Mac и завершилась file-not-found до запуска сборщиков. После переноса пакета на mini выполнен настоящий root run; неудачная команда не включена в успешные результаты. Root CLI квалификация не подтверждает bootstrap/сессию установленного launchd daemon, фактическую блокировку/MDM, reboot/sleep или четырёхчасовую приёмку.

## Инструменты и доказательства

- `tools/platform-lab/NativeProbe/Program.cs`: новый режим collect-new; прежние collect/resource/storage сохранены.
- `QualificationCommands.cs`: metadata privilege/PID и запись вызовов console user read; production MacCommands остаётся без изменений.
- `privileged_collectors.py`: freeze/build/start/status/fetch/cleanup только собственного Windows root/task; offline cache, manifests, приватные файлы.
- `Run-NewCollectors.ps1`: SID guard, native Windows read-only reference и baseline, structured comparisons.
- `mac_root_collect.py`: локальный root wrapper, console references и owned cleanup.

Private work: `.dev/privileged-collectors-20261023/`; source-manifest, оба payload manifests, Windows evidence/cleanup, mac-mini/evidence/cleanup и completion со статусом privileged_new_collectors_verified. Исходные завершённые MFA/native/platform evidence не перезаписывались. Framework-dependent Release publish обоих RID и Debug tool build прошли; PowerShell parser и source-text check проходят. Production collector code этим прогоном не менялся; повторная компиляция или изменение правил не понадобились. Package build, deployment, commit/push и многосуточное наблюдение не выполнялись.
