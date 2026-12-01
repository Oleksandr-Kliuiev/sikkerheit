# Windows 10 x64 доступ из отдельной сессии обычного пользователя

24 октября 2026 года на windows-tailscale прошли **10/10 проверок жизненного цикла и 8/8 реальных отказов доступа** из отдельного процесса обычного пользователя. Созданный для теста пользователь входил только в Users. Использован настоящий первичный токен Windows без олицетворения или CreateRestrictedToken. **Перезагрузки не было**, текущий пользователь Brukar и SSH сохранились; все временные учётные записи, профили, права, задачи, ключи, установка и staging удалены.

Среда — Windows 10 Pro 22H2 **19045.6466**, native x64, PowerShell 5.1.19041.6456, self-contained .NET 10.0.13. Успешный прогон: **15:38:36–15:39:11 UTC**, или 17:38:36–17:39:11 Europe/Oslo. [Воспроизведение](../dev/windows-standard-user-session.md), [предыдущая проверка через thread impersonation](2026-10-24-windows10-security-lab.md), [матрица Windows](../dev/agent-windows-verification.md).

## Настоящий пользователь и отдельный вход

SYSTEM-helper создал локальную временную SAM-учётную запись с привилегией USER_PRIV_USER, членством в Users и сроком действия один час. В Administrators она не добавлялась. Случайный пароль генерировался внутри helper и передавался SAM и Планировщику через API; в файлы, PowerShell variables и command line не экспортировался. Только новому SID временно предоставлен SeBatchLogonRight. Планировщик использовал **Password / Limited**, а не S4U: ограничения S4U на encrypted files не участвовали в результате.

До установки агента отдельный identity/read control подтвердил возможность запуска обычного пользователя и завершился с кодом0. Затем новый запуск той же задачи выполнил реальные проверки доступа. Пароль для повторного запуска обрабатывал Планировщик; интерактивный ввод не понадобился.

| Признак | Контрольный процесс | Процесс проверок |
| --- | --- | --- |
| PID | 1212 | 8316 |
| Authentication LUID | 0x071494a7 | **0x0716d652** |
| Win32 LogonId decimal | 118789287 | **118937170** |
| LogonType / package | Batch4 / NTLM | **Batch4 / NTLM** |
| Primary token / integrity | Primary / Medium | **Primary / Medium** |
| SYSTEM / administrator / elevated | false / false / false | **false / false / false** |
| Restricted / thread impersonation | false / false | **false / false** |

У исходного SSH-процесса Brukar был другой SID и LUID **0x071201ad**, с High integrity и административным токеном. PID пользователя, его primary/effective SID, membership и новый LUID независимо сверены SYSTEM через Win32_Process.GetOwnerSid и Win32_SessionProcess → Win32_LogonSession. Hash публичной копии executable совпал с проверенным private fixture; пользователь имел к ней только RX.

Это **отдельный LSA batch logon**, созданный Планировщиком для обычного пользователя. Terminal Services SessionId оставался0. Интерактивный рабочий стол и RDP этим результатом не квалифицируются.

## Установка и реальные данные для проверки доступа

Временный unsigned MSI0.3.3 собран штатным Native authoring из прежних квалифицированных production DLL. SHA входных490файлов проверены, database checks MSI прошли. Агент установлен как automatic LocalSystem service с единственным origin **https://127.0.0.1:29845**; внешний backend, VPS, VPN, DNS, CA/trust и firewall не менялись.

После создания настоящей agent.db и System-only data ACL helper создал собственные синтетические данные через исходные production CngDeviceKeyStore и DpapiSecretProtector: non-exportable machine key в Microsoft Software Key Storage Provider и LocalMachine DPAPI blob. До создания отсутствие default key и защищённого файла подтверждено SYSTEM. Регистрации на backend не было; этот прогон проверяет доступ к установленным файлам/службе/ключу. EFS не использовался.

| Артефакт | SHA-256 |
| --- | --- |
| MSI с loopback origin | `a009e84909374adc3b377d678473c50b1578435efe6de67f91bde442d8866e3a` |
| Companion fixture DLL | `f6f3809e7add8c11cf3b37a3b9926de682ec007c7cc0c84b04c09712192709bd` |
| Raw evidence archive | `daf7d7158c4465b688002e1377f1fce5f8271b7f8df9d23592b13b6a2cd37acc` |

## Восемь операций из обычного процесса

| Операция | Фактический результат |
| --- | --- |
| Прочитать agent.db | Отказ |
| Прочитать enrollment.key.dpapi | Отказ |
| Открыть установленный Sikkerheit.Agent.exe на запись | Отказ |
| Создать собственный canary-файл конфигурации в install directory | Отказ |
| Открыть HKLM configuration key на запись | Отказ |
| Получить SERVICE_STOP | Win32 AccessDenied5 |
| Получить SERVICE_CHANGE_CONFIG | Win32 AccessDenied5 |
| Открыть machine CNG key и выполнить подпись | NTE_BAD_KEYSET, 0x80090016 |

Перед CNG-пробой SYSTEM доказал существование ключа именно в проверяемом software provider; его отсутствие в другом provider не используется как доказательство запрета. Обычный пользователь смог прочитать свой public fixture/config как положительный контроль. Любой неожиданный доступ приводит к failed, при этом тест не подменяет конфигурацию и не останавливает службу.

PID агента **7228**, installation ID, DPAPI ciphertext SHA и public-key thumbprint до и после проб совпали. Служба и ключ не были изменены пользовательским процессом. Обе пользовательские задачи завершились с кодом0; чисто синтетический identity control не заменяет восемь операций доступа.

## Очистка без перезагрузки

Удалены пользовательская задача и её task credentials, все процессы собственного SID, профиль, SeBatchLogonRight/LSA record и SAM account. Затем удалены собственный default CNG key, MSI/payload/data/registry, public fixture и private staging. **baselineChanged=[]** для исходных users/groups/profiles, service/task definitions, Root/CA, firewall profiles/rules, WinHTTP proxy, hosts, Serve и boot; список назначений SeBatchLogonRight совпал с исходным.

Windows удерживала registry hives тестового профиля после завершения процесса и удаления задачи. Обычные DeleteProfile/RegUnLoadKey возвращали32/5. Helper сначала проверял точные name/comment/SID/path, отсутствие задачи и любых процессов этого SID, а затем выгружал **только его SID и SID_Classes** через NtUnloadKey2(REG_FORCE_UNLOAD). Оба native return codes были0; после этого штатный DeleteProfile удалил профиль. Существующие профили, общие службы и текущая сессия не затрагивались. Этот fallback ограничен новым lab account и не является общей командой очистки пользователей.

Независимый повторный SYSTEM postflight подтвердил отсутствие default key, SAM account, profile и службы, а также возврат batch rights. Итоговая read-only проверка после удаления staging проверила **оба** временных SID из остановленной и успешной попыток: profiles/hives/processes/tasks пусты. SSH доступен, sshd/Tailscale/Winmgmt Running, порт29845 свободен. Boot остался **2026-10-23T08:01:06.5000000Z**. Windows audit/history не очищались.

## Поправки helper и границы результата

До успешного прогона исправлены TOKEN_DUPLICATE для WindowsIdentity constructor, обработка HRESULT отсутствующей задачи как FileNotFoundException и нормализация Task Scheduler principal в точный SID. Остановленная попытка с bare username не засчитывается как успешный access test; её cleanup завершён отдельно, исходные evidence сохранены. Loaded profile cleanup доработан в ходе восстановления и затем повторно подтверждён в успешном прогоне.

Добавлены native helpers StandaloneIdentity/StandaloneUser/LabAccount/AccountRights/StandardUserTask/StandaloneMaterial/LabProfile и modes в Program.cs, Run-StandaloneUser.ps1, StandaloneUser.Common.ps1, windows_standalone_lab.py/proof.py и негативные proof tests. **24/24 tooling tests**, native C# publish, PS parser, Python compile, source text и SHA verification прошли. Gates отвергают SYSTEM/operator/restricted/impersonated token, неверного owner или logon type, S4U/EFS подмену, пустой список проб и изменение материала.

Private: .dev/windows-vps-v2-20261024-user-session/qualification-passed.json, evidence-review.json, independent-postflight.json, final-windows-readonly.json, cleanup.json, final-tool-source.json и user-session-evidence-8a3db47894e8483b9c2eed5be67fb7b6/. Failed archives и old input DLL/manifest сохранены рядом; активных Windows ресурсов из них нет.

Код агента, production dependencies, backend, замороженный Development Package, commit, tag и push не менялись. Результат относится к одному Windows10Pro19045.6466/x64/softwareCNG. Другие releases, hardware TPM и GUI/RDP login остаются отдельными испытаниями. Он дополняет предыдущую проверку restricted thread token и не закрывает весь SP-04/SP-05.
