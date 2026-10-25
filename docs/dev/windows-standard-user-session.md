# Отдельная сессия обычного пользователя Windows

[На Windows 10 Pro 19045.6466 x64 подтверждены 10 checks и 8 реальных отказов доступа](../reports/2026-10-24-windows10-standard-user-session.md). Перезагрузка запрещена, SSH и существующие пользователи сохраняются. Результат закрывает отдельный primary user process / LSA batch logon; GUI/RDP desktop требует другого испытания. Оно выполнено отдельным [GUI/RDP-прогоном](../reports/2026-10-24-windows10-rdp-standard-user.md).

## Границы и комплект

Нужен явно разрешённый временный local account и MSI test на выбранном стенде. Действующая установка/default device key или совпадающее имя пользователя прекращают подготовку. Новый work имеет GUID owner marker, private root под SikkerheitLabAccess и отдельный public fixture root. Прежний staging уже удалён; successful evidence хранится только локально.

Пароль создаётся внутри native SYSTEM-helper и передаётся SAM/Task Scheduler через API. Учётка с именем SkLab_<GUID prefix> входит только в Users, получает SeBatchLogonRight для своего нового SID и expiry через час. Task principal Password/Limited создаёт реальный Batch logon4. S4U не используется, поскольку ограничения этого типа входа на encrypted files исказили бы проверку. Source user/key/real backend credentials не нужны.

SecurityProbe.csproj собирается с QualifiedAgentPayload, указывающим на ранее проверенный frozen win-x64 payload; production Agent/Collectors/Contracts DLL должны совпасть по SHA. Новых PackageReference/production dependencies нет. Native MSI authoring использует Windows Installer API/makecab; origin фиксирован на https://127.0.0.1:29845. CA/trust, VPN, DNS, firewall, backend и M365 сохраняются.

## Последовательность

1. Read-only preflight проверяет native x64, boot, отсутствие установки и конфликтов имени/каталогов/порта. До task registration сохраняется baseline services/tasks, users/groups/profiles, Root/CA, firewall, proxy, hosts, Serve. SYSTEM отдельно проверяет отсутствие default CNG key и записывает исходные batch rights.
2. Тестовый account/task создаёт только native helper. Identity-only запуск пишет public result и удерживает процесс до независимой проверки SYSTEM. Проверяются primary/effective SID, owner PID, Users membership, отсутствие Administrators, Primary token/Medium/Default elevation, !System/!elevated/!restricted/!impersonating и Win32_SessionProcess → LogonSession4. После сигнала процесс выходит0.
3. MSI временно устанавливает реальный LocalSystem agent и его System-only data directory. Native helper создаёт свои synthetic machine CNG/DPAPI данные исходными production classes. Backend enrollment/delivery в этот сценарий не входит.
4. Новый запуск задачи выполняет 8 реальных операций из обычного процесса: DB/DPAPI read, executable write-open, собственный configuration canary, HKLM write-open, SCM stop/change rights и machine-key sign. Positive read control обязателен. SYSTEM до/после доказывает существование ключа в том же provider; PID/installation ID/cipher/key hashes должны совпасть.
5. Finally удаляет task, завершает только процессы нового SID, удаляет его профиль, LSA rights/account и собственные key/MSI/data/public fixture. На неудачной очистке proof сохраняется, test success не объявляется.
6. Отдельный SYSTEM postflight, SHA-verified evidence fetch и independent proof gate подтверждают результат. Private staging удаляется только после baseline[]/чистой независимой проверки. Последняя SSH-сверка проверяет boot, Running sshd/Tailscale/WMI, отсутствие обеих попыток SID/profile/hive/task/process и свободный loopback port.

Основные команды контроллера: windows_standalone_lab.py start/postflight/fetch/cleanup с --work. Generic windows_security_lab.py status читает checkpoint. Пакет содержит Run-StandaloneUser.ps1, StandaloneUser.Common.ps1 и SecurityProbe; фиксированные пути/owner IDs берутся из private profile. Изменять запущенные inputs или подменять failed evidence нельзя.

## Профиль и очистка

На этом Windows Task Scheduler оставлял user hive загруженным после завершения задачи, при отсутствии любых процессов SID. LabProfile сначала требует точные name/comment/SID/path, отсутствие own task и процессов; используется DeleteProfile, затем обычный RegUnLoadKey. Если Windows удерживает handles, допускается native NtUnloadKey2(REG_FORCE_UNLOAD) **только для SID/SID_Classes новой тестовой учётки**, после чего DeleteProfile завершает удаление. Не применять helper к существующим пользователям, не выгружать чужие hives и не останавливать общие службы ради cleanup. В успешном прогоне fallback проверен, оба target return codes0, existing profiles untouched.

Baseline проверяет восстановление полного списка batch-right assignments и исходных пользователей/групп/профилей. SAM deletion производится после profile cleanup. Остановленные попытки сохраняются как failed, а последующая recovery proof не превращает их в успешные access checks. Проверяются только права доступа, новое шифрование/интерактивный вход/пароль действующего пользователя не меняются.

Основания: [Task security contexts](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), [Password и S4U](https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-logontype-simpletype), [Win32_LogonSession](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-logonsession), [Win32_SessionProcess](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-sessionprocess), [DeleteProfile](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-deleteprofilew), [RegUnLoadKey](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regunloadkeyw). Источник результата — фактические native/CIM receipts и SHA, документация API их не заменяет.
