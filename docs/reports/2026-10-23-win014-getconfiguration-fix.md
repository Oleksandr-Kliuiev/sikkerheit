# Исправление WIN-014 и повторная проверка Windows

23 октября 2026 на `windows-tailscale` исправлен сбор состояния SMBv1 server. Новый прогон под LocalSystem завершился в **11:21:31 Europe/Oslo**: **211/211 тестов без ошибок и пропусков**, все **23 native checks collected**. WIN-014 получила `smb1ServerEnabled=false`, совпавшее со штатной командой Windows. Временная лаборатория и ключи удалены, проверяемые системные настройки сохранены.

## Причина и исправление

На Windows 10 Pro x64 build 19045 перечисление `MSFT_SmbServerConfiguration` возвращает ноль экземпляров. При этом статический getter `GetConfiguration` доступен: успешный read-only вызов вернул `ReturnValue=0`, `Output.EnableSMB1Protocol=false` с типом System.Boolean. Установленный CDXML команды `Get-SmbServerConfiguration` также использует этот getter; её результат совпал.

`Smb1ServerReader` вынесен из `ExtendedWindowsReaders.cs` в отдельный файл и вызывает только фиксированный getter без входных параметров. Это [документированный Microsoft метод чтения](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/smb/getconfiguration-msft-smbserverconfiguration), без вызова `SetConfiguration`, запуска PowerShell из агента, чтения предполагаемых значений из реестра или изменения настроек. WMI connection и method имеют timeout 20 секунд; соединение использует PacketPrivacy. Внешние зависимости не добавлены.

Факт принимается только при uint `ReturnValue=0`, присутствующем Output и явном boolean. Пустой, неполный или нераспознанный ответ остаётся unavailable/unsupported; отказ доступа, timeout и прочие ошибки не превращаются в false. True/false сохраняются без изменения. Контракт evidence и правила оценки прежние; уточнён только способ чтения в исходном описании WIN-014.

## Проверки

| Проверка | Результат |
| --- | --- |
| Новый Smb1ServerReaderTests | 15/15, входят в общий итог 211: true/false, 8 malformed shapes внутри отдельного теста, коды ошибок и unavailable без evidence |
| Весь выбранный агентский набор | 211/211, failed/errors/skipped/not-run=0, native x64 .NET 10.0.12 под LocalSystem |
| Native batch | 23 collected, guard replacements=0, abandoned collectors=0 |
| WIN-014 | collected, `smb1ServerEnabled=false`; совпала с `Get-SmbServerConfiguration` |
| TPM и RDP | Прежние независимые сравнения со штатными средствами также совпали |
| Сквозная работа | Все 6 сценариев прошли: регистрация/DPAPI/native facts, restart/SQLite/identity, одинаковый retry без дубля, Retry-After, proxy 407/FIFO, production rejection недоверенного CA |

SMBv1 не включался ради теста. Реальный true, отсутствующий provider и отказ доступа не создавались на этом ПК: они проверены искусственными ответами. Старый Fusion-specific `WindowsLabPipelineTests` по-прежнему исключён явно; выбранный набор использует собственный loopback HTTPS и schema/signature-aware fixture.

`Run-TailscaleLab.ps1` теперь требует реального collected для WIN-014 и совпадения со штатной командой: прежний режим, допускавший явно записанный coverage gap, не позволяет закрыть этот прогон. Первая попытка запуска win-x64 test DLL на локальном ARM64 Mac остановилась до тестов с architecture mismatch и не учитывается в итоговых числах; все 15 новых случаев действительно выполнены в Windows XML.

## Сохранность и очистка

Before/after baseline служб, задач, Root/CA stores, firewall, WinHTTP proxy, установленного агента и времени загрузки совпал. В этом прогоне расхождения TrustedInstaller нет; прежние события и receipts первого испытания сохранены отдельно и не переписаны.

Свои CNG- и TLS-ключи, SQLite/DPAPI/runtime, завершённая задача LocalSystem и удалённый каталог с совпадающим owner GUID удалены; собственных процессов не осталось. Агент не устанавливался как служба, MSI/reboot/sleep не запускались. Настройки Windows, соседние проекты, VPS, M365, активные политики и оценка не менялись. Исправленные бинарные файлы использовались только в новой лаборатории.

## Доказательства и ограничения

Приватный workspace: `.dev/windows-tailscale-win014-20261023/`; getter/CDXML readback, frozen-source и transport manifests, `evidence/native-tests.xml`, `native-evidence.json`, `result.json`, before/after и `cleanup.json`. Старый `.dev/windows-tailscale-20261023/` сохранён.

- Payload ZIP SHA-256: `07b70205869b277a78dc6c69a3a3f9dc46cd7f2cf1c2be6d57c74ee3d56aa957`, 151 файл сверён после передачи.
- Collectors DLL SHA-256: `6d5ba5e5a2c585a7faf51405480179e5a2a784feaffadff1a51e5ca329d19025`.
- Native xUnit XML SHA-256: `a5d5a1990e5577f5da4ed6b581a2b0ab6b3544813226ab8fc0a36ab6bd8763e9`.

Пробел WIN-014 закрыт для этой Windows и состояния SMBv1=false. ARM64, другие SMB provider/редакции, native true и полные SP-04/SP-05 остаются отдельной проверкой. Подпись, MSI/SCM, TPM 2.0 P-256 и длительное наблюдение этим исправлением не закрываются. Development Package 0.3.2 и release artifacts не пересобирались.

`validate_package.py` завершился с contract/docs errors=0; manifest остаётся stale у замороженного пакета. Стандартные jsonschema/openapi validators в этом interpreter отсутствуют, поэтому эта дополнительная проверка не выполнена; новые зависимости не устанавливались. PowerShell Parser и проверка запрещённых символов изменённых исходников прошли.
