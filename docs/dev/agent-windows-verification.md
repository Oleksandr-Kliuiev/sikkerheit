# Агент Windows: что проверяется только на Windows (SP-04)

Дополнение 2026-10-19: новые WIN-012…014 (TPM, RDP/NLA, SMBv1 server) требуют отдельной нативной проверки; прежние Windows-протоколы их не покрывают. Точная матрица и границы — [windows-check-extension.md](windows-check-extension.md).

Состояние на 2026-10-18. Рабочая версия 0.3.3 включает нативную Windows 11 ARM64; [инструкция Fusion, команды и отдельные проверки x64](windows-arm64-lab.md). Код агента (WP-09) написан и проверен на macOS: автомат, буфер SQLite, протокол и подпись, сборка и проверка пакета схемой, конфигурация, телеметрия, запуск сборщиков в потоках с таймаутами — тестами `tests/Sikkerheit.Agent.Tests` против поддельного сервера в памяти и с программным ключом ECDSA P-256. Всё, что обращается к Windows, лежит в двух местах и на macOS только компилируется:

- `src/Agent/Sikkerheit.Agent.Collectors/Windows/` — читатели фактов (реестр, WMI, COM, Win32, LSA);
- `src/Agent/Sikkerheit.Agent/Windows/WindowsKeys.cs` — ключ устройства в CNG/TPM, DPAPI, права каталога данных; сборка службы — `Program.cs`.

Источник правды о том, что именно должен подтвердить SP-04, — этот список. В Fusion ARM64 выполнена часть проверок: нативные Windows smoke, временная служба LocalSystem, SQLite, ACL и перезапуск; [сырой протокол и ограничения](../reports/2026-10-18-windows-arm64-lab.md). Полная приёмка разделов 1–8 остаётся открытой. Раздел 9 — что уже делает CI на `windows-latest`.

Протокол SP-04 записывает на каждый пункт: редакцию и сборку ОС, учётную запись (LocalSystem), результат, время вызова, найденное отличие от пакета. Отличие от пакета — дефект пакета, его вносят в следующую версию (`docs/reviews/0.3.0-decisions.md`, «Реализация P2»).

## Приоритет Windows и совместимость версий — 2026-10-24

По запросу владельца следующий этап сосредоточен на Windows. Таблица ниже задаёт очередь испытаний; она не объявляет перечисленные среды квалифицированными. На прежнем `windows-tailscale` была Windows 10 Pro 22H2/build 19045 x64: [сборщики и loopback](../reports/2026-10-23-win014-getconfiguration-fix.md), [новый WIN-024 под LocalSystem](../reports/2026-10-23-privileged-new-collectors.md), [storage faults](../reports/2026-10-23-advanced-expansion.md). Владелец подтвердил этот же SSH alias 2026-10-24. Свежий read-only preflight: Windows 10 Pro 22H2/19045.6466 x64, ProductType=1, native AMD64 process, admin token (не LocalSystem), PowerShell 5.1.19041.6456, .NET 10.0.13; установленной службы/payload/data Sikkerheit нет. Восемь проверенных CIM-классов доступны, ESU не установлен как факт. Helper — `tools/windows-lab/Get-CompatibilityProfile.ps1`; доступность класса не заменяет проверку чтения из LocalSystem.

На подтверждённом Windows 10 x64 прошли [260/260 native тестов и 6/6 этапов MSI lifecycle](../reports/2026-10-24-windows10-msi-lifecycle.md), со сверкой baseline и полной очисткой своих компонентов. Установленная служба/ACL, upgrade/возврат и rollback проверены. Затем [отдельный прогон 13/13](../reports/2026-10-24-windows-v2-vps-backend.md) подтвердил настоящий SCM recovery после kill за64,09s, enrollment/v2/24 capabilities, два пакета/48 collected observations и сетевой revoke на действующем VPS. Identity/CNG/DPAPI/sequence сохранены, установка и ingress удалены, baseline совпал. Тот kill был с пустой очередью. Последующий [прогон 3 сценариев/19 checks](../reports/2026-10-24-windows-x64-vps-resilience.md) подтвердил SCM с двумя настоящими queued batch, registered MSI upgrade0.3.3→synthetic0.3.4 и exact duplicate/FIFO retry после post-commit потери receipt:3 unique batches/72 observations, cleanup/baseline passed. Блокировался только scan API503, due/retry deadlines ускорялись; полное отключение сети и естественные offline/retry интервалы этим профилем не проверены.

Дополнительный [прогон 17/17](../reports/2026-10-24-windows10-security-lab.md) на той же Windows 10 x64 подтвердил 8 реальных отказов доступа под restricted Brukar thread token/Medium (процесс helper остаётся SYSTEM), три live Windows audit канала с positive controls и без canary/SID leaks, а также native COM/RPC + два WMI wait → abandoned3/actual exit1 → SCM7031/recovery61,69s/newPID/crash telemetry. Все свои компоненты удалены, baseline совпал, SSH/WMI/Tailscale сохранены; reboot не выполнялся. Это частичное покрытие разделов1/2/5/8: самостоятельная непривилегированная process/logon session не подтверждена, остальные WMI/COM providers, аппаратный TPM, другие releases и полный SP-04/SP-05 остаются отдельными испытаниями.

Следующий [прогон отдельного обычного пользователя](../reports/2026-10-24-windows10-standard-user-session.md) закрыл прежний пробел standalone process на этой Windows10x64:10/10 lifecycle и8/8 actualdenials, genuinePrimary/Medium/!admin/!restricted/!impersonation; новый Users-only account/PasswordLimitedBatch4/NTLM, independentWin32Owner+LogonSession proof. Agent/CNG/DPAPI unchanged, alltemporaryaccounts/profiles/hives/tasks/rights/installationremoved, baseline/SSH/bootpassed без reboot. Это отдельный LSA batch logon в TerminalSession0; GUI/RDP login/другиеreleases/hardwareTPM/полныйSP04/05 не квалифицируются. [Воспроизведение](windows-standard-user-session.md).

Последующий [GUI/RDP-прогон](../reports/2026-10-24-windows10-rdp-standard-user.md) на этой Windows 10 Pro x64 подтвердил настоящий RemoteInteractive10/NTLM в session2 и8/8 отказов доступа из GUI-дочернего процесса обычного пользователя. System независимо сверил primary/effective/CIM SID, GUI-parent и child, WTS protocol2/Active и Medium token без admin/restriction/impersonation. Agent/identity/DPAPI/CNG сохранены; тестовые account/profile/hives/MSI/keys/tasks/staging,22 новых SID-owned firewall rules и OneDrive task удалены. Brukar Console1/Active/locked и исходный Explorer сохранены; reboot не выполнялся, SSH и PID критических служб прежние. Только штатный SPP timer переназначила сама Windows, эта runtime-разница явно сохранена в evidence. Другие releases и аппаратный TPM требуют отдельных прогонов. [Воспроизведение GUI/RDP](windows-rdp-standard-user.md).

| Приоритет | Среда | Особый предмет испытания |
| --- | --- | --- |
| 1 | Windows 10 22H2 Pro/Enterprise x64, build 19045 | Свежий read-only baseline, все WIN-001…024, затем установленная служба/SCM, MSI/RMM и v2; статус ESU подтверждать отдельно |
| 2 | Windows 11 x64: 24H2/26100, 25H2/26200, 26H2/26300 | Отдельные строки по release и редакции; источники Defender, SMB, RDP, TPM, VBS и политика обновлений. Приоритет поддерживаемым редакциям, уже встречающимся у клиентов |
| 3 | Windows 10 Enterprise LTSC 2019/17763 и LTSC 2021/19044 | Отдельные сроки обслуживания; отсутствие DisplayVersion, LAPS или новых providers; не переносить результаты обычной 22H2 на LTSC |
| 4 | Home и Enterprise/Education на реально используемых releases | Проверить фактическую доступность BitLocker/RDP/управления; разграничить недоступный источник и неприменимость по политике |
| 5 | Windows 11 ARM64, включая 26H1/28000 при наличии устройства | Нативный payload/SQLite/CNG; отказ x64 под эмуляцией; результаты Fusion сохранять отдельно от физического оборудования |
| Отказ установки | x86, Windows 7/8.1, x64 build ниже 17763, Windows 10 ARM64 | Корректный отказ до установки; отдельной 32-битной сборки нет |
| Отдельный продуктовый объём | Windows Server | Активный MSI исключает серверные ОС через MsiNTProductType; поддержка Server не следует из совпадающего build или успешного запуска отдельного executable |

Три независимых признака записывать в протокол раздельно: технический допуск payload, фактический результат испытания и обслуживание ОС/runtime поставщиком. `AgentPlatform.IsSupported` проверяет только native architecture и минимальный build; MSI дополнительно ограничивает клиентскую ОС. Успешный запуск .NET 10 на Windows 10 Pro 22H2 не означает официальную поддержку этой пары. Self-contained payload также не меняет правила поддержки .NET. Текущая [таблица .NET](https://learn.microsoft.com/en-us/dotnet/core/install/windows#supported-versions) ограничивает перечисленные Windows 10 редакциями LTSC/Enterprise; пересверять её для точного выпуска агента.

У обычной Windows 10 22H2 общая поддержка закончилась 14 октября 2025 года; [коммерческий ESU](https://learn.microsoft.com/en-us/windows/whats-new/extended-security-updates) требует отдельного подключения. Наличие build 19045, активированной Windows или свежей KB не доказывает ESU. Без доказательства статус подключения остаётся неизвестным; текущий SYS-002 обрабатывает ESU через принятие риска, автоматическое определение лицензии этим планом не добавляется. Для Windows 11 срок зависит от release и редакции: [официальная таблица](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information). Источники сверены 2026-10-24; даты не зашивать в сборщики.

Для каждого прогона сохранять EditionID, DisplayVersion/ReleaseId, build+UBR, ProductType, native OS/process architecture, версию payload/runtime и контекст прав. ProductName из реестра не использовать единственным признаком Windows 10/11. Измерять доступность каждого нужного namespace/class/свойства и результат реального чтения; существование класса само по себе не подтверждает успешный сбор. `unsupported`, `permission_denied`, `temporary_error`, null и false должны оставаться различимыми. Если источник работает штатной read-only командой, но сборщик вернул unsupported, это пробел reader, как ранее WIN-014, а не особенность редакции.

Последовательность для новой Windows 10 лаборатории:

1. Подтвердить SSH target; read-only получить перечисленные параметры, административный контекст, runtime, наличие установленного агента и источников. Сохранить baseline служб/задач, firewall, Root/CA stores, proxy и boot time; существующую установку не заменять.
2. Подготовить свежий frozen payload с SHA и выполнить короткий профиль LocalSystem: WIN-001…024 с независимыми OS references, v1/v2 capabilities и явными ожиданиями для недоступных источников, CNG/DPAPI/SQLite и локальный HTTPS. Недоступность отдельного факта не превращает всю матрицу в успех; отсутствие TPM 2.0 не квалифицирует аппаратный P-256.
3. После подготовки reviewable комплекта согласовать временную установленную службу/MSI и собственные машинные ключи на выбранном target. Проверить install/upgrade/uninstall, SCM recovery после kill, ACL, сохранность identity/очереди и очистку. Прежнее разрешение на другой хост не переносить на новую машину.
4. Проверить установленный агент → backend: регистрация, v2/24 capabilities, два скана, точный retry после потерянного ответа, отсутствие дублей, offline recovery и сетевой revoke. Сначала изолированный backend; изменение VPS/ingress и новые credentials требуют отдельного согласования конкретного комплекта.
5. Повторить тот же профиль на остальных доступных строках матрицы. Короткие прогоны и ускоренные часы не считать многодневным soak; семидневный прогон в этот этап не включён. Reboot/sleep и изменения BitLocker/TPM/RDP/SMB/Defender требуют собственного лабораторного сценария и разрешения, их не выполнять ради получения положительного факта.

Эта актуализация меняет очередь квалификации, не production-код, политику клиента, границы runtime или статус существующих release gates.

## 1. Служба и защита на ПК (AT-15, `02`, «Выполнение локальной проверки», `04`, «Защита агента на ПК»)

| № | Проверка | Как |
| --- | --- | --- |
| 1.1 | Служба `Sikkerheit.Agent` работает под LocalSystem, тип запуска автоматический (отложенный не нужен) | `sc qc Sikkerheit.Agent`, `sc qprivs` |
| 1.2 | Каталог данных (`%ProgramData%\Sikkerheit\Agent`) доступен только SYSTEM, наследование снято | `icacls`; обычный пользователь и локальный администратор без смены владельца не читают `agent.db`, `enrollment.key.dpapi` |
| 1.3 | Каталог установки доступен на запись только SYSTEM и администраторам (задаёт MSI, WP-11; список проверок MSI и скрипта RMM — [rmm-windows-verification.md](rmm-windows-verification.md)) | `icacls`; попытка заменить `Sikkerheit.Agent.exe` обычным пользователем отклонена |
| 1.4 | Обычный пользователь не может остановить, перенастроить службу и подменить конфигурацию | `sc stop`, `sc config` от обычного пользователя; запись в `appsettings.json` |
| 1.5 | Нет входящих соединений и named pipe | `netstat -ano`, `Get-NetTCPConnection`, `handle`/`pipelist` по PID службы |
| 1.6 | Нет дочерних процессов за сутки работы и при сборе | Sysmon event 1 (ParentImage агента) или Process Monitor |
| 1.7 | Три оставленных сборщика завершают процесс кодом ошибки, SCM перезапускает службу по recovery actions MSI (`Environment.Exit(1)` в `AgentWorker`) | Зависший WMI-вызов (отключённая служба `winmgmt` или заглушка провайдера) на трёх сборщиках; Event Log «служба завершилась неожиданно», счёт `abandonedCollectors` в check-in. Сам процесс завершается без статуса STOPPED: проверить, что recovery actions срабатывают именно так |
| 1.8 | Остановка службы (`sc stop`) — чистая: следующий запуск не считается сбоем (`lastCrashAt` пуст) | `sc stop`/`sc start`, check-in |
| 1.9 | Журнал агента: Event Log (источник службы) без ключа регистрации, токена, SID членов группы | `Get-WinEvent`; локального файлового журнала нет |
| 1.10 | Плановый сбор начинается не раньше чем через 60 минут после загрузки ОС (`ProcessProbe.BootTime` = `now − Environment.TickCount64`) | Перезагрузка, первый пакет в журнале приёма; поведение при быстрой загрузке и гибернации (TickCount64 считает время без сна — проверить расхождение с реальным временем загрузки) |

## 2. Ключ устройства (H-KEY, `04`, «Ключ устройства и сессия»)

| № | Проверка | Как |
| --- | --- | --- |
| 2.1 | Microsoft Platform Crypto Provider создаёт ключ P-256, пробная подпись SHA-256 проходит; `keyProtection=tpm` | На каждой модели ПК лаборатории (TPM 2.0 разных производителей: Intel PTT, AMD fTPM, дискретные Infineon/Nuvoton/STM) |
| 2.2 | Без TPM или при отказе провайдера создаётся неэкспортируемый машинный ключ MSKSP, `keyProtection=software`, DACL только SYSTEM (`NCRYPT_SECURITY_DESCR_PROPERTY`, флаг DACL = 4) | ВМ без vTPM; `certutil -csp "Microsoft Software Key Storage Provider" -key`, проверка DACL файла ключа в `C:\ProgramData\Microsoft\Crypto\Keys`; обычный администратор не использует ключ без SYSTEM |
| 2.3 | Экспорт закрытого ключа невозможен (`ExportPolicy=None`) | Попытка `ECDsaCng.Key.Export(EccPrivateBlob)` из процесса администратора |
| 2.4 | Подпись IEEE P1363 (64 байта) принимается сервером; публичный ключ из `ExportParameters(false)` совпадает с зарегистрированным | Регистрация против сервера после WP-10 |
| 2.5 | Образ диска, перенесённый на другое ПК с TPM, не подписывает запросы (ключ не открывается), агент создаёт новый ключ и получает `identity_conflict` вида `key` (INV-106, RB-11) | Клон ВМ и физический перенос образа |
| 2.6 | Очистка TPM (`Clear-Tpm`) — тот же путь; решение `accept_new_key` возвращает агента в Active | RB-11 |
| 2.7 | Удаление ключа при `device_revoked` (INV-109): после `Revoked` ключа нет ни в TPM, ни в MSKSP | `certutil -csp … -key`, `tpmtool` |
| 2.8 | `CngKey.Exists`/`Open` по машинному ключу работают из LocalSystem после перезагрузки и смены пользователя | Перезапуск службы, перезагрузка |

## 3. Ключ регистрации и DPAPI (SP-05, `04`, «Ключ регистрации организации»)

| № | Проверка | Как |
| --- | --- | --- |
| 3.1 | Скрипт RMM под SYSTEM пишет `enrollment.key` в каталог данных; служба в течение минуты сохраняет ключ под DPAPI (LocalMachine) и удаляет файл | Файл исчезает, появляется `enrollment.key.dpapi`; содержимое не содержит текста `sikk_` |
| 3.2 | Ключ не виден в журналах: 4688 (командная строка), PowerShell 4104, Sysmon, журналы RMM | Просмотр после установки и регистрации (SP-05) |
| 3.3 | Блоб DPAPI не расшифровывается на другом ПК и непрозрачен обычному пользователю | Копия файла на другой ПК |
| 3.4 | Неверный формат файла ключа: файл удаляется, попытки регистрации нет | Файл с мусором |

## 4. Сборщики WIN-001…WIN-011 (`03`, «Проверки Windows», «Сбор данных и источники»)

Для каждой строки: вызов выполняется из LocalSystem, время вызова записывается, результат сверяется со штатным инструментом. Матрица: Windows 10 22H2 Pro, Windows 11 24H2 Pro, 25H2 Pro, Enterprise (для WIN-002 `notApplicableEditionIds`), Home (WIN-002), LTSC, Windows 11 ARM64 (в том числе Fusion; физический TPM проверяется отдельно).

| Проверка | Реализация | Что подтвердить |
| --- | --- | --- |
| WIN-001 | `GetVolumeNameForVolumeMountPoint` (volumeId, независимо от сборщиков) + `GetDiskFreeSpaceExW` по пути тома | volumeId совпадает с `mountvol`; `freeBytes` совпадает с `Get-Volume` с учётом квот. После смены буквы тома `volumeId` тот же |
| WIN-002 | WMI `root\CIMV2\Security\MicrosoftVolumeEncryption`, `Win32_EncryptableVolume` по `DeviceID`, методы `GetConversionStatus`, `GetProtectionStatus` | **Эталонный отрицательный тест**: BitLocker включён, защита приостановлена (`Suspend-BitLocker`) → `fully_encrypted`/`off`/100; `Resume`; шифрование в процессе; Home (класс отсутствует → `unsupported`); recovery password не читается и не передаётся (проверить по трассе WMI) |
| WIN-003 | `root\SecurityCenter2\AntiVirusProduct` (вместо `IWSCProductList`, см. «Реализация P2») + `root\Microsoft\Windows\Defender\MSFT_MpComputerStatus` | **Таблица `productState`**: средний байт 0x10 → `on`, 0x00 → `off`, 0x01 → `snoozed`, 0x11 → `expired` проверить на пяти конфигурациях `03` (только Defender; активен сторонний; сторонний + MDE/Smart App Control; лицензия истекла; snoozed). Режимы `AMRunningMode`: Normal, Passive mode, EDR Block Mode, SxS Passive Mode, Not running. Стабильность GUID продукта. Серверная редакция: `SecurityCenter2` отсутствует — ожидается `temporary_error`/`unsupported`, матрица ОС |
| WIN-004 | `MSFT_MpComputerStatus.AntivirusSignatureLastUpdated` (CIM datetime → UTC) | Совпадение с `Get-MpComputerStatus`; часовой пояс и летнее время; Defender снят сторонним продуктом (класс отсутствует → `unsupported`) |
| WIN-005 | COM `HNetCfg.FwPolicy2`, свойство `FirewallEnabled` для профилей 1, 2, 4; сторонний firewall — `SecurityCenter2\FirewallProduct` | Позднее связывание через IDispatch в STA-потоке из LocalSystem; профили против `Get-NetFirewallProfile`; групповая политика, отключающая профиль |
| WIN-006 | COM `Microsoft.Update.AutoUpdate` → `Results.LastSearchSuccessDate`/`LastInstallationSuccessDate` (DATE; пустое значение 1899 → `null`); реестр `Policies\Microsoft\Windows\WindowsUpdate` (`WUServer`, `AU\UseWUServer`) | Совпадение с `wuauclt`/журналом обновлений; WSUS/WUfB; Windows Update for Business |
| WIN-007 | COM `Microsoft.Update.SystemInfo.RebootRequired`, WMI `Win32_OperatingSystem.LastBootUpTime` | Требование перезагрузки после установки обновления; `lastBootAt` после быстрой загрузки (Fast Startup меняет «время загрузки») |
| WIN-008 | `NetLocalGroupGetMembers` (уровень 0, SID) по имени группы из SID `S-1-5-32-544` (локализованное имя); SID машины — `NetUserModalsGet` ур. 2; SID домена — LSA `PolicyDnsDomainInformation` | Классы `builtin_administrator`, `local_account`, `domain`, `entra` (`S-1-12-1-…`), `well_known`, `unknown`; **переименованный Administrator** (RID 500 остаётся); учётная запись Windows LAPS; Domain Admins (RID 512); Entra Global Administrator и Device Local Administrator; рабочая группа (SID домена нет); русская и английская локаль; ПК вне сети (LSA не обращается к контроллеру) |
| WIN-009 | `GetFirmwareType` + реестр `SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled` (вместо `GetFirmwareEnvironmentVariable`: не нужна привилегия `SeSystemEnvironmentPrivilege`) | UEFI с Secure Boot включённым и выключенным, legacy BIOS (ВМ gen1), ВМ gen2 без Secure Boot; ключ отсутствует на UEFI → `unsupported` |
| WIN-010 | `NetGetAadJoinInformation` (смещения `DSREG_JOIN_INFO`: тип, сертификат, `pszDeviceId`, `pszIdpDomain`, `pszTenantId`) + `NetGetJoinInformation` (домен) | Entra joined, hybrid joined, domain joined, рабочая группа; регистрация уровня пользователя (workplace join) не считается присоединением; структура на x64 и ARM64; вызов от LocalSystem |
| WIN-011 | Реестр `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (`EditionID`, `DisplayVersion`, `ReleaseId`, `CurrentBuild`, `UBR`), `RuntimeInformation.OSArchitecture` (вместо `IsWow64Process2`) | Значения на 10 22H2, 11 24H2/25H2, Server; `DisplayVersion` отсутствует у старых сборок → `ReleaseId`; ARM64 и x64 под эмуляцией |
| Идентичность | WMI `Win32_ComputerSystemProduct.UUID`, реестр `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (Registry64) | Признак стабилен между перезагрузками; пустой/нулевой UUID у части ВМ; тестовый вектор из `05` пройден на macOS |

Общие требования ко всем сборщикам: права LocalSystem достаточны (иначе `permission_denied`); время каждого вызова меньше 30 с на референсном ПК; WMI-запросы получают собственный таймаут 20 с (`System.Management.EnumerationOptions.Timeout`); отсутствие класса/пространства имён даёт `unsupported` без исключения наружу; временная ошибка (недоступен RPC, WMI-репозиторий повреждён) — `temporary_error` (INV-154); для перегруженного ПК (диск 100%) каждая проверка укладывается в 30 с или получает `collector_timeout`.

## 5. Бюджет и поведение под нагрузкой (NFR-05, AT-15)

- CPU, память (`workingSetMb`, `cpuSeconds` из check-in) и время сбора на референсном ПК; сессия — до 120 с (INV-153).
- Зависший сборщик: 7 суток подряд (счётчик `abandonedCollectors` растёт, после трёх — перезапуск, п. 1.7).
- Сбор при нехватке памяти и на ПК с медленным диском.

## 6. Сеть и прокси (`02`, «Выполнение локальной проверки»; `06`, «Распространение агента через RMM»)

- Только HTTPS на hostname агента, сертификат проверяется по хранилищу доверия Windows; перехватывающий прокси клиента с доверенным корнем (TLS inspection) не ломает запросы.
- Прокси: свойство MSI `PROXY` (`Agent:Proxy`) → `WebProxy`; иначе системный прокси. **PAC и WPAD в P2 не поддерживаются**, а `SocketsHttpHandler` с системным прокси может пытаться автоопределение: проверить поведение под LocalSystem и при необходимости перейти на `System.Net.Http.WinHttpHandler` с `WindowsProxyUsePolicy` без автоопределения (изменение кода — после SP-04).
- Автоматическое перенаправление выключено; сжатие ответа выключено (нет `Accept-Encoding`).
- 502/504 фронтенда и обрыв соединения — `retry_backoff` (проверено в тестах на поддельном сервере, на сети — повторить).

## 7. Сценарии AT-12, AT-13, AT-15 с настоящим сервером

После WP-10 (серверная часть P2): весь пакет AT-12 (регистрация, сессия, клоны, замена ключа), AT-13 (7 суток офлайн, потеря ответа, повтор пакета, часы ПК на сутки вперёд и на трое суток назад, лимит размера, переполнение буфера, повторная проверка `scanRequestId`) и AT-15 (защита) — на ПК лаборатории, не на заглушках. Тесты `Sikkerheit.Agent.Tests` проверяют агентскую сторону; серверную — WP-10.

## 8. Записи реестра уровня `agent`

Покрыты тестами `Sikkerheit.Agent.Tests` без Windows: **INV-105, 106, 107, 108, 109, 110, 111, 113, 114, 116, 152, 153, 154** (все 13). Что по ним остаётся для Windows:

| Запись | Что осталось |
| --- | --- |
| INV-106, INV-109 | Поведение настоящего ключа CNG/TPM (п. 2.5–2.7): клон и очистка TPM, удаление ключа |
| INV-114 | Только схема; значения перечислений реальных API (например, новый `AMRunningMode`) попадают в `other`/`unknown` — проверить на новых сборках Windows |
| INV-152 | 11 продуктов в настоящем WSC (п. 4, WIN-003) |
| INV-153 | Зависание настоящего COM/WMI-вызова и перезапуск службы по SCM (п. 1.7); STA-поток для COM (в тестах проверяется на Windows в CI) |
| INV-154 | Типы исключений настоящих API (`COMException`, `ManagementException`, `IOException`) на сбоях RPC/WMI: сейчас всё, кроме отказа в доступе и `NotSupported`, даёт `temporary_error` |

## 9. Что делает CI на Windows

Задание `agent-windows` в `.github/workflows/ci.yml` (`windows-latest`) запускает `Sikkerheit.Agent.Tests`: на Windows выполняются тесты `WindowsSmokeTests` — DPAPI (круг шифрования), создание и подпись ключа CNG (на раннере нет TPM, поэтому проверяется путь MSKSP), запуск всех 11 читателей под учётной записью раннера с проверкой, что каждый даёт факт или причину контракта и не бросает исключения, стабильность отпечатка машины. Задание не заменяет SP-04: нет TPM, домена, Entra, сторонних антивирусов и LocalSystem, и оно помечено `continue-on-error`, пока не прошло ни одного реального запуска на GitHub (первый запуск покажет, какие читатели ведут себя иначе, чем описано здесь).

Нативный запуск Windows smoke на ARM64 обязателен отдельно: кросс-сборка и release workflow на x64 его не заменяют. `Windows_tests_execute_as_a_native_supported_process` проверяет архитектуру ОС, процесса и WIN-011; тест CNG использует отдельное случайное имя ключа. Запуск от LocalSystem с журналами: `tools/rmm/Test-WindowsLab.ps1 -Architecture arm64` по инструкции выше.

## Дополнение 2026-10-18: устойчивость Fusion ARM64

[Дополнительный реальный протокол](../reports/2026-10-18-arm64-resilience-lab.md): 157/157 актуальных тестов; настоящий локальный сервер и виртуальный TPM; SCM recovery после реального завершения процесса, перезагрузка и S4, сохранность идентичности/DPAPI/буфера, фактическая отправка после восстановления сети и duplicate=true после потери ответа. Под SYSTEM проверен производственный HTTP-клиент — 15/15: доверие/имя/срок сертификата, CONNECT, TLS inspection, 407/502/504, разрыв соединения, redirect и gzip. Это дополняет строки 1.1/1.7/1.8 и разделы 2/6/7, но не заменяет проверку трёх настоящих зависших WMI/COM, физического TPM или семи суток наблюдения. S3/Modern Standby на данной ВМ недоступны; S4 возобновлён через Fusion, автоматическое пробуждение не подтверждено.
