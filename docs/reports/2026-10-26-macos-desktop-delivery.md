# Установка macOS и Windows с клиентским интерфейсом — 2026-10-26

Владелец поручил повторить подготовку установки для macOS, подтвердил браузерный вход Atera и разрешил проверки на `Vardaheis-Mac-mini` и `MacBook-Pro-Oleksandr`. Mac mini в Atera находится у `A Dale`; владелец подтвердил, что это лаборатория. Дополнительно разрешены четыре реальных часа, одна перезагрузка и sleep/wake **Mac mini**. Для рабочего MacBook разрешения reboot/sleep нет.

Согласованные до запуска пределы: RSS 512 MiB, очередь 100 MiB, database+WAL+SHM 256 MiB, средний CPU 10% одного ядра. Это критерии будущего измерения, не его результат. Владелец также поручил добавить Windows x64-лабораторию в Atera и установить Sikkerheit; этот запрос не отменяет macOS-проверки.

## Подготовлено

- Отдельный managed worktree `macos-agent-acceptance`, снимок compiler/package inputs из текущего рабочего каталога; остальные изменения основного каталога сохраняются.
- Native ARM64 unsigned PKG `0.3.7` включает root launchd-службу, opt-in public status, отдельный AppKit UI и Aqua LaunchAgent. URL сервера — `https://agent.sikkerheit.vardahei.tech/`; enrollment secrets в PKG отсутствуют.
- Synthetic ARM64 `0.3.8` предназначен только для upgrade/downgrade. Intel `0.3.7` — cross-build, нативная Intel-приёмка не подтверждена.
- UI и служба имеют одну версию; installer отказывает при несовпадении. Приложение упаковано отдельным компонентом с install-location `/Applications`, без relocation и пропуска утверждённого downgrade. Metadata самой `/Applications` в payload отсутствует. Права public payload нормализуются независимо от umask. Uninstaller забывает обе собственные receipts, сохраняет private state/Keychain.
- `inspect_pkg.py` проверяет SHA-256, состав компонентов, BOM uid/gid/modes/types, точную конфигурацию, архитектуру, версии и startup, сохраняет hashes payload; ничего не устанавливает.
- First-install Atera job проверяет точные hostname/PKG SHA/version/native ARM64 и отсутствие существующей установки. PKG сначала переносится в root-only staging и повторно сверяется. Enrollment secrets и команды службы через UI не добавлены. Transport PKG через SSH и root execution через Atera необходимо учитывать раздельно: это ещё не квалификация загрузки артефакта непосредственно из Atera.

## Проверено локально

48/48 macOS/status xUnit tests, без skipped; 5 desktop packaging и 16 macOS Python tests. Первоначальный `dotnet test` с MTP не запустил тесты; успешное доказательство получено напрямую native xUnit runner с его аргументами. Несовместимый runtime fragment в Collectors lock исправлен canonical offline restore; версии зависимостей не изменены.

После чистого source commit `ecae3e87a40ba3bc070a9480a1bc576ffab980a3` кандидаты пересобраны в `final/`; предварительные hashes заменены следующими:

ARM64 0.3.7 SHA-256: `9b82f4ef2ccc3c06af7774cc0e39552c7f5f51fd2042ae1b8fb7cfe9f55c6cd6`.
Synthetic ARM64 0.3.8: `8504dcbec7ea704f9af046335f026c2ca3288c82570ea99e2dd28c306e534795`.
Intel 0.3.7: `18f9f64d5dabe78bce76070ecde1ffc69a33b24fb16e53b263760466f285266c`.

ARM64 0.3.7/0.3.8 offline PKG inspection прошла. UI из точного распакованного 0.3.7 запущен UID501: icon/template присутствуют, карточка возвращается к compact height474, навигация внутри экрана; собственный процесс завершился. Второй экземпляр в этом прогоне не запускался, поле visibleAfterSecondLaunch=false не является результатом его проверки.

Read-only preflight обоих ARM64 Mac: console UID501; Sikkerheit service/data/public status/app/receipts до установки отсутствовали.

## Фактическая доставка через Atera

Все операции ограничены подтверждёнными владельцем `MacBook-Pro-Oleksandr`, `Vardaheis-Mac-mini` и `OPTIPLEX7040`. Оба Mac находятся в Atera у `A Dale`, без папки. После отдельного уточнения владельца Windows добавлена туда же; другие устройства/клиенты не выбирались для выполнения.

| Устройство | Доказательство |
| --- | --- |
| MacBook-Pro-Oleksandr | Atera `337c49f8-34b0-471e-ad67-6f9bd87e16db`; root install job v2 exit0, PKG SHA совпал; все agent/app payload bytes совпали, launchd UID0/PID45018, GUI PID45035; data root0700, UID501 не читает private data; readonly bridge работает |
| Vardaheis-Mac-mini | Atera `3250c447-24e2-4bfe-8b30-8c3c7de11ab9`; root install job v2 exit0, PKG SHA совпал; все agent/app payload bytes совпали, launchd UID0/PID32759, GUI PID32778; data root0700, UID501 не читает private data; readonly bridge работает |
| OPTIPLEX7040 | Новый Atera `033b7eee-d806-4092-9c97-f41c06a55d5e`, Online/A Dale; официальный Atera MSI Valid signer `Atera Networks Ltd`, DigiCert timestamp, install0; Sikkerheit MSI доставлен из приватной библиотеки Atera, System job exit0; служба Running/LocalSystem/PID3704, все456 payload hashes совпали |

Windows candidate0.3.7: `9891e2ef73a241dd51991dcd384b6fc84121e988cf4a16b674563061d0110a81`, 69,926,912 bytes, содержит tray. Реальная native MSI database проверка выявила неподдерживаемый Windows Installer SQL `COUNT(*)`; verifier исправлен на optional row fetch и повторно проходит. Продуктовый MSI при исправлении verifier не менялся. Сборка свободными Windows Installer API/makecab, без WiX/платной подписи.

Установленный Windows UI реально запущен из `C:\Program Files\Sikkerheit\Agent\Tray\Sikkerheit.Agent.Tray.exe`, версия0.3.7.0, Brukar/session1/PID11980, elevated=false, visible=true, 412×500, nb-NO; public status прочитан обычным пользователем и привязан к service PID3704. Прежний собственный временный preview заменён; его manual task удалён. Новый manual Limited/Interactive UI harness сохранён, пока окно оставлено владельцу. HKLM Run и Start menu принадлежат установленному MSI.

Atera macOS исполняет shell как x86_64 под Rosetta на ARM64 hardware. Первый MacBook job безопасно отказал22 до установки из-за `uname -m`; v2 проверяет `sysctl hw.optional.arm64=1`. Оба успешных receipts подтверждают `runtime_arch=x86_64 hardware_arm64=1`. `/Applications` MacBook после установки сохраняет root:admin775; app root:wheel755.

Неуспешные attempts сохранены: длинная команда Atera terminal исказилась и не запустила installer; первый Windows Atera MSI вызов с ненативными путями вернул1619, повтор с нормализованным путём прошёл0; первый UI controller превысил8191 cmd limit, затем исправлен на stdin; null CIM trigger collection ошибочно считалась одним элементом, исправлена проверкой non-null. Успехи выше подтверждены отдельными receipts, не кодами неуспешных попыток.

## Открытые этапы

Все три лаборатории зарегистрированы в **A Dale**, версия0.3.7, Active/Identity OK; первые полные сборы приняты сервером. Фактические результаты и очистка приведены в заключительном этапе ниже. Microsoft 365 не подключался. Четырёхчасовое измерение, power phases и полная fleet-приёмка остаются открытыми.

Четырёхчасовой комплект подготовлен и передан в scoped staging mini. Окончательный run UUID `99ce50e7-c7ec-4bf6-a6f5-09c30d7640b4`, archive SHA `a0fe45048e815c2f36c3bad903f28993fa3872724abc9a12286f98f85dd37a42`; starter SHA `863fd58f9da091ecd8406685a33c043020d3220e6970b24c63a3d3f6abcf2a2a`. Измерение **ещё не запущено**. Browser control повторно теряет рабочую страницу Atera после навигации; резервная конкретная команда — `final/resource-mini-final/START-4H.txt`. Она проверяет script/archive hashes, seed только локальную offline policy без device/token, native batch, затем запускает существующий sampler на14400s. PID/hash/UTC/Stopwatch проверяются sampler; весь запуск не считается read-only: до окна один собственный service restart/локальная configuration write. Reboot/sleep этим starter не выполняются.

Публикуются только root-owned ресурсные counters, receipt и публичные agent.dll bytes; БД/ключи не экспортируются. `fleetApproved=false`, `faultMatrixExecuted=false`. Старые подготовительные run UUIDs не запускались. После настоящего старта нужны четыре часа, lifecycle/11 fault proofs, отдельные согласованные reboot/sleep и итоговый verifier; UI-only и старые0.3.3 receipts не заменяют новую приёмку. Полный fleet/production gate открыт. Frozen Development Package0.3.2 не пересобран.

Private evidence: `.dev/macos-acceptance-20261026/` в attached worktree; параметры и результаты внешних этапов дописываются после фактического выполнения.

Указание владельца для четырёхчасового starter: «Запущу позже» — не запускать его и power phases автоматически. Для всех трёх выбран клиент **A Dale** в Sikkerheit; создание отдельного многоразового ключа `LAB-20261026-desktop-037` и защищённая передача этим трём машинам разрешены. Первоначально браузерное подключение к порталу завершалось CDP timeout; доступ восстановлен в продолжении ниже. На обоих Mac фактический GUI UID501 подтверждён отдельным `ps`, службы UID0.

Актуальные локальные проверки: 48 xUnit и 24 Python (19 macOS +5 desktop), source-text и scoped diff whitespace проходят. Ни одна проверка ресурса/11 fault proofs/нового lifecycle/Intel native не объявлена успешной без запуска.

Владелец разрешил доступ к Chrome Mac mini через «Общий экран». В удалённом портале вход работает; просмотрены все 7 организаций, включая 6 отключённых: **A Dale отсутствует**. Единственная активная — `Vardahei IT - company M365 pilot`; её UUID `01a16311-1796-750c-907d-f878392c5bb2` не относится к A Dale и для лабораторий не использован. Подготовлена форма новой организации `A Dale`, Europe/Oslo, Bokmål. Автоматическая проверка отклонила создание, интерпретировав прежнее разрешение как регистрацию в существующей организации; запрошено отдельное подтверждение. Новая организация и ключ фактически не созданы, передача секретов и регистрация не начинались. Отложенные resource/power этапы не запускались.

## Продолжение: A Dale и регистрация Windows

После явного ответа владельца «Да, создать A Dale и подключить три лаборатории» организация создана через портал: UUID `01a1798b-6988-7927-ab5a-52506309858d`, Europe/Oslo, Bokmål, без M365 connection. Восстановился доступ и к существующей вкладке Sikkerheit на MacBook. В A Dale создан ровно один согласованный ключ `LAB-20261026-desktop-037`; секрет однократного показа сохранён в локальный файл0600 внутри каталога0700, в вывод/снимки/Atera-команды не включён. Ключ не отозван.

Windows OPTIPLEX7040: передача по существующему SSH, защищённый staging с ACL только SYSTEM/Administrators; одноразовая SYSTEM-задача сверила host, установленный payload по provenance и отсутствие прежнего ключа, записала System-only inbox и удалила plaintext staging. Receipt `success=true`, временная SYSTEM-задача удалена. Портал подтвердил Active/Identity OK/version0.3.7, первый полный scan принят **26.10.2026 20:00 Europe/Oslo**. Публичный status: PID3704, active, connection available, serviceRunning=true, lastScanAt `2026-10-26T19:00:10.6954679+00:00`, checkInIntervalHours1. Сводная оценка A Dale стала Critical после настоящих результатов; это найденные отклонения, а не ошибка enrollment. Исправления настроек Windows не выполнялись.

Для обоих Mac подготовлены delivery controllers, привязанные к hostname, SHA установленной DLL, владельцу/правам staging и SHA ключа. Команды сначала копируют controller в root-only staging, проверяют его SHA и только затем выполняют. Истинный путь DLL — `Agent/bin/Sikkerheit.Agent.dll`; первоначальная ошибочная проверка `Agent/Sikkerheit.Agent.dll` выявлена при подготовке и исправлена **до root-запуска**. Ключ передан в user0700/file0600 staging mini через SSH; такой же приватный staging подготовлен локально для MacBook. В root inbox Mac ключи **ещё не доставлены**, регистрация Mac не подтверждена.

Клики удалённого Atera через «Общий экран» работают, но клавиатура/вставка передают неверный текст или прежний remote clipboard. Безуспешные проверки использовали только несекретные строки. Запрошен запуск владельцем двух конкретных несекретных команд через Atera Terminal: `.dev/enrollment-20261026/RUN-MINI.txt` и `RUN-BOOK.txt` в основном каталоге. После них нужны фактические portal/status proofs двух Mac. Браузерные cookies/токены не извлекались, защиты и настройки доступа не ослаблялись. Во время проверки ввода источник клавиатуры remote mini временно переключён Norwegian→U.S.; при продолжении вернуть Norwegian. Собственный пробный TextEdit-документ содержит только имя mini и сохранён в приватную `.dev/enrollment-20261026/clipboard-probe.rtf`.

Приватные доказательства этого продолжения находятся в `.dev/enrollment-20261026/` основного каталога: JSON delivery/public status, снимки портала без секрета, подготовленные команды. Plaintext копии для двух Mac и исходный приватный ключ пока сохранены для согласованного подключения; после подтверждения доставки удалить только собственные staging-копии, сохранив действующий защищённый ключ служб. Четырёхчасовое окно/reboot/sleep не запускались. Перед будущим ресурсным прогоном учесть, что у зарегистрированного online-агента очередь уже может быть отправлена: старое ожидание непустой batch не доказывает отсутствие успешного сбора.

Продолжение подключения Mac mini: сначала в его Terminal владелец вставил команду MacBook; `cp` отказал из-за отсутствующего пути до запуска controller, ключ этим вызовом не записан. Затем правильный mini controller выполнился: в Atera виден `enrollment_inbox_delivered host=Vardaheis-Mac-mini.local root0600=true`. Публичный status PID32759/version0.3.7 стал active/available/serviceRunning, интервал1h, без перезапуска службы. Портал A Dale подтвердил `Vardaheis-Mac-mini`, macOS, Active/Identity OK, первый полный scan **26.10.2026 20:18 Europe/Oslo**; у ключа теперь 2 устройства. MacBook пока ожидает delivery. Для избежания путаницы подготовлены короткие host-guarded starters с проверкой SHA controller; MacBook command `/bin/sh /private/tmp/sikkerheit-book-037-167be401f87e/start.sh`. В удалённом Chrome уже открыт именно `MacBook-Pro-Oleksandr - Terminal`, prompt `Mac:~ root$`. Повторять mini delivery не нужно. Ресурсный тест и power phases остаются отложенными.


## Подключение трёх лабораторий завершено

Владелец выполнил короткий MacBook starter в Atera Terminal; receipt `enrollment_inbox_delivered host=Mac root0600=true`. Прежний service PID45018 сохранился, версия0.3.7, active/available/serviceRunning, checkInIntervalHours1, lastScanAt `2026-10-26T19:22:40.135396+00:00`. Портал A Dale подтвердил все три устройства и число3 у единственного согласованного ключа:

| Лаборатория / имя в портале | Статус и идентичность | Первый полный сбор, Europe/Oslo |
| --- | --- | --- |
| Windows x64 / OPTIPLEX7040 | Active / OK, 0.3.7 | 26.10.2026 20:00 |
| Vardaheis-Mac-mini | Active / OK, 0.3.7 | 26.10.2026 20:18 |
| MacBook-Pro-Oleksandr / Mac | Active / OK, 0.3.7 | 26.10.2026 20:22 |

`Mac` — фактическое системное имя MacBook, а не четвёртое устройство. Имя ОС/параметры клиента не менялись. Установленный норвежский UI MacBook проверен через AppKit accessibility и снимок: «Agenten kjører», успешная последняя связь и сбор20:22, дисклеймер про driftsstatus; logo/text alignment визуально корректны. Окно оставлено владельцу. Portal proof: `.dev/enrollment-20261026/A-Dale-three-active.png`; UI proof: `MacBook-connected-card.png` в том же каталоге основного checkout.

После проверки всех трёх защищённые ключи работающих служб сохранены; **собственные plaintext-копии удалены**: исходный файл0600, пользовательские enrollment inbox staging двух Mac, временные host-guarded starters. Перед удалением сверены путь/владелец, точные SHA controller/starter и состояние active с принятым scan; JSON proof `final-cleanup-proof.json`. Windows plaintext staging и его одноразовая SYSTEM-задача удалены ранее. ROOT/Atera installer evidence и исходные кандидаты сохранены для аудита, действующий enrollment key не отозван. Временно выбранный U.S. на remote mini возвращён в исходный Norwegian, меню NO проверено.

Scope-checks: shell syntax обоих delivery controllers/starters, PowerShell parser Windows controller и scoped report whitespace проходят; фактическая регистрация/первый сбор подтверждены отдельно порталами и public status. Нового продуктового кода, production-зависимостей, M365 grants, server deployment, package/tag/push в этом продолжении нет. Полная готовность к массовой установке **не заявляется**: four-hour/reboot/sleep/11 fault proofs/new lifecycle/Intel native и подпись остаются в своих gates. Старые RUN-MINI/RUN-BOOK завершены, staging удалён — не выполнять их повторно. Перед позднейшим четырёхчасовым тестом обновить pinned starter под уже зарегистрированный online-агент с потенциально пустой отправленной очередью; сам тест сейчас не запускать.
