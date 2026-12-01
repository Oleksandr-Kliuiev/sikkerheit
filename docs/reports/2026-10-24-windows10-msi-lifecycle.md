# Проверка MSI агента на Windows 10 x64

24 октября 2026 года по явному разрешению владельца выполнены **6/6 этапов MSI lifecycle** на `windows-tailscale`: Windows 10 Pro 22H2, build **19045.6466**, native x64, Windows PowerShell 5.1, UI culture nb-NO. Сам тест работал от **LocalSystem**; SSH-сеанс был административным. Рабочая версия агента 0.3.3 и синтетическая 0.3.4 проверялись только в этой лаборатории, без публикации. [Порядок и план](../dev/windows-tailscale-lab.md), [матрица разных Windows](../dev/agent-windows-verification.md).

Тестовый worker: **10:35:05–10:35:48 Europe/Oslo**; контроллер закончил в 10:35:54. Служба обращалась только к `https://127.0.0.1:9`; регистрации, enrollment key и подключения к backend/VPS не было.

## Результаты установочного цикла

| Этап | Код | Подтверждённое поведение |
| --- | --- | --- |
| Установка 0.3.3 | 0 | Automatic LocalSystem service, точные hashes payload и версия DLL 0.3.3.0, SYSTEM-only data ACL |
| Upgrade до синтетической 0.3.4 | 0 | DLL 0.3.4.0, proxy `http://127.0.0.1:9`, сохранность тестового состояния |
| Возврат на 0.3.3 | 0 | DLL 0.3.3.0, proxy сброшен, сохранность тестового состояния |
| Аварийный upgrade и rollback | 1603 ожидаемо | Deliberate failure отдельной копии MSI после удаления старого продукта; транзакция восстановила работающий 0.3.3, его hashes, service recovery и состояние |
| Удаление | 0 | Служба, MSI-продукт, payload, данные и `HKLM\SOFTWARE\Sikkerheit\Agent` удалены |
| Отказ RMM от unsigned MSI | 32 ожидаемо | Настоящий `Sikkerheit-Rmm.ps1` вернул `signature_invalid`; агент не установлен |

Перед upgrade на остановленной службе созданы synthetic SQLite batch/sequence marker (`147`), DPAPI marker и отдельный `Sikkerheit.MsiLab.<GUID>` software P-256 key с ExportPolicy=None. После upgrade, возврата и rollback полностью совпали installation ID, sequence, байты маркера очереди, DPAPI hash/расшифровка и публичный ключ. Реальная identity зарегистрированного устройства этим маркером не моделируется.

На каждой установленной версии проверены три recovery restart с задержкой 60000 ms и включённый `FailureActionsOnNonCrashFailures`. Это проверка конфигурации SCM; принудительный kill и реальное автоматическое восстановление после него в этом цикле не выполнялись.

## Пакеты и исходники

Два unsigned x64 MSI собраны через существующие Windows Installer COM API/makecab из замороженных исходников. Каждый содержит self-contained runtime и native SQLite. `Native/Test-Msi.ps1` проверил реальные базы обоих пакетов; после скачивания на Mac повторно сверены SHA-256 и build provenance.

| Лабораторный MSI | SHA-256 |
| --- | --- |
| 0.3.3 | `0b3dfbf0b8ffc160f868460c11b7a49c8533fc6525fbdaa70c54f872bf49de64` |
| 0.3.4 | `862d09ec0b92edc6557781773079a673136d2f742bc52b52aed5dab8484aa6f1` |

До установки повторно сверены оба MSI и все **488** исходных файлов payload/helpers в защищённом staging. Новые production dependencies не добавлялись; production-код агента, сборщиков и MSI в этом цикле не менялся. Development Package 0.3.2, tag/commit/push не выполнялись.

Подготовительный native прогон из того же frozen source прошёл **260/260 тестов без пропусков**, сформировал **24/24 collected WIN observations**, без schema replacements/abandoned collectors; три OS references TPM/RDP/SMB и шесть loopback HTTPS cases прошли. Это отдельный прогон процесса LocalSystem, а не дополнительные установочные этапы.

## Очистка и состояние Windows

Baseline служб/задач, Root/CA stores, firewall, WinHTTP proxy, отсутствующего агента и boot time совпал до/после MSI и повторно после окончательной очистки: **baselineChanged=[]**. Чужие изменения не откатывались.

Независимая задача LocalSystem подтвердила отсутствие собственного synthetic CNG key и default software device key, службы, MSI-продукта, payload, данных, registry path и процессов собственного payload. Затем от LocalSystem удалён только принадлежащий этому прогону GUID staging, включая защищённый RMM staging. Собственные postflight/cleanup задачи и временный каталог возврата также удалены; receipt от 10:42:48 Europe/Oslo подтверждает удаление корня. В журнале Windows сохраняется штатная история Installer; она не очищалась.

Reboot/sleep, trust/CA, firewall, постоянная ExecutionPolicy, VPS/M365 не менялись. ExecutionPolicy Bypass применялся только к лабораторным PowerShell-процессам.

## Доказательства и дальнейшая квалификация

Приватные manifests, исходные MSI и build provenance, approval, controller/worker/msiexec logs, before/after, независимый postflight и cleanup находятся в `.dev/windows-tailscale-20261024-compat/`. Основные receipts: `msi-evidence-review.json`, `msi-independent-postflight.json`, `msi-cleanup-final.json`, `msi-qualification.json`; raw evidence — `msi-evidence/`. Архив результатов SHA-256: `aca2f0773c1df5062c3b43175b75d92214d4ab9eb2f1607c7565d335a043dc3e`.

При получении evidence устранены только ошибки лабораторного транспорта: явная загрузка System.IO.Compression для PowerShell 5.1 и UTF-8 stdout для локализованного baseline. MSI-цикл из-за этого не повторялся. Read-only `Get-CompatibilityProfile.ps1` теперь явно использует UTF-8 stdout; передача скандинавских и кириллических символов проверена на этом Windows PowerShell 5.1. В `Run-MsiLifecycle.ps1` уточнён комментарий о поддержке x64/ARM64.

Следующие отдельные сценарии — SCM recovery после kill и регистрация/v2-доставка из установленной службы. Результат относится к Windows 10 Pro/build 19045.6466 x64; другие releases/редакции, физический TPM P-256, подписанный release и полный SP-04/SP-05 требуют своих доказательств. ESU этим циклом не устанавливался как факт; семидневный прогон не выполнялся.
