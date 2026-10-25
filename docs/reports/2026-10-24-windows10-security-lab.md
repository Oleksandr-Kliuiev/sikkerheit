# Windows 10 x64 проверка доступа журналов и восстановления агента

24 октября 2026 года на `windows-tailscale` прошли **17/17 проверок**: реальные отказы доступа под ограниченным токеном, поиск утечек в журналах Windows и восстановление после трёх зависших нативных вызовов. **Перезагрузки не было**, SSH сохранился. Независимая сверка подтвердила исходные настройки и полную очистку временных компонентов Windows и входа на Mac.

Среда: Windows 10 Pro 22H2 **19045.6466**, native x64, LocalSystem, PowerShell 5.1.19041.6456, self-contained .NET 10.0.13. Успешный worker работал **13:23:36–13:28:08 UTC**, или 15:23:36–15:28:08 Europe/Oslo. [Воспроизведение](../dev/windows-security-lab.md), [матрица Windows](../dev/agent-windows-verification.md), [предыдущий тест с действующим VPS](2026-10-24-windows-x64-vps-resilience.md).

## Точный комплект и локальная API

Использован unsigned MSI 0.3.3 с ранее квалифицированным payload. **490 входных файлов** сверены по SHA. Production Agent, Collectors и Contracts DLL в companion fixture совпадают с этим payload; production code и зависимости не менялись. Повторы переиспользовали точные байты MSI.

| Артефакт | SHA-256 |
| --- | --- |
| MSI с лабораторным origin на Mac | `86ae529191cc369d07b800ce61e314aa2ab3ded6fd827c59cdc90a3843c41b1b` |
| Исходный production Worker DLL | `a69cbe1f7bd7b6ed074730f754c8810e08ef1238929875ca9731e280e0ac2224` |
| Companion fixture DLL | `ec5c99f691c2a5db0badd593d4083b2d56dcced8ee08ee1a9051063c712197fa` |
| Архив успешных доказательств | `c3edea0bcb29e823a997bf75808997ff83ae634dcb7a32311683650cdaeb184d` |

API работала только на Windows loopback 29843. Private HTTPS существующего Tailscale-узла Mac направлялся через собственный SSH forward 29844 к этой API. Штатная проверка сертификата Windows прошла; CA, trust, DNS servers, firewall и tailnet ACL не менялись. Для имени Mac использована уже существующая правильная hosts-запись, файл сохранил исходный SHA. Новые VPN identities/auth keys и реальные backend credentials не создавались; VPS и M365 не затрагивались.

API использовала имеющийся nonce/signature/schema-aware FakeServer. Установленный агент действительно зарегистрировался, получил конфигурацию v2 для WIN-001…024, использовал machine CNG и DPAPI и доставил первый пакет из 24 проверок без collector_timeout. Собственные enrollment/session canaries действовали только в этой временной API. Второй пакет принадлежит отдельной fault fixture: 21 synthetic collector и 3 unavailable/collector_timeout. Итого API приняла **2 пакета по 24 наблюдения и 2 подписанные сессии**, schemaViolations=0. Это локальная проверка клиента и контракта; PostgreSQL/VPS этим прогоном не проверяются.

## Восемь реальных отказов доступа

Из существующего SSH-токена Brukar создан ограниченный токен с DISABLE_MAX_PRIVILEGE, Administrators deny-only и **Medium integrity**. Пароль и новый пользователь не нужны. Операции выполнены синхронно через WindowsIdentity.RunImpersonated. Effective thread identity была Brukar, non-SYSTEM и non-administrator; чтение открытой fixture прошло как положительный контроль. **Процесс helper оставался SYSTEM**, поэтому этот результат не квалифицирует отдельную непривилегированную process/logon session.

| Операция | Фактический результат |
| --- | --- |
| Прочитать agent.db | Отказ |
| Прочитать enrollment.key.dpapi | Отказ |
| Открыть установленный executable на запись | Отказ |
| Создать собственный canary-файл конфигурации в install directory | Отказ |
| Открыть Registry configuration на запись | Отказ, SecurityException |
| Получить SERVICE_STOP | Win32 AccessDenied 5 |
| Получить SERVICE_CHANGE_CONFIG | Win32 AccessDenied 5 |
| Открыть и использовать machine CNG key | NTE_BAD_KEYSET в непривилегированном контексте |

SYSTEM отдельно подтвердил существование ключа именно в Microsoft Software Key Storage Provider до и после попытки. Невидимый ключ другого provider не используется как доказательство. PID установленного агента, DPAPI ciphertext SHA и public-key thumbprint сохранились. Data ACL была защищённой, с единственной разрешающей записью SYSTEM. При неожиданном успехе тест не меняет конфигурацию и не останавливает службу; результат должен быть failed.

## Нативные WMI и COM ожидания и SCM

После сетевого отзыва и удаления MSI отдельная LocalSystem service fixture загрузила исходные production AgentWorker/CollectorRunner DLL. Один сборщик вошёл в настоящий COM/RPC собственного сервера в другом процессе, два — в ManagementEventWatcher.WaitForNextEvent после подключения к root\cimv2. WMI ожидала событие создания процесса с несуществующим GUID-именем; timeout 180 секунд превышал настоящий budget сборщика 30 секунд. Permanent subscriptions/providers и остановка Winmgmt не использовались.

После реального budget появились три collector_timeout и abandonedCount=3. Исходный worker установил ShouldExit=true и завершился через свой Environment.Exit(1). Независимый открытый Win32 process handle подтвердил **exitCode=1**.

| Событие | UTC |
| --- | --- |
| Critical с тремя оставленными сборщиками, PID 2656 | 13:26:43.0451281 |
| Настоящий SCM 7031 для собственной службы | 13:26:43.0738249 |
| Получен фактический exitCode=1 | 13:26:43.0754793 |
| Восстановленный процесс PID 5248 | 13:27:44.7396468 |

**SCM recovery занял 61,694518 секунды** от critical receipt до recovery receipt, включая старт и секундный контроль. Start-Service в этом интервале не вызывался. ServiceStarts=2, lastCrashAt сохранён, abandoned=0 и ShouldExit=false. Новый PID оставался жив ещё 20 секунд. На повторном старте fixture отключала преднамеренно зависающие collectors, чтобы проверить устойчивое восстановление; это не испытание бесконечного crash loop. Пакет с тремя timeout прошёл настоящую аутентификацию и schema validation в локальной API.

## Поиск утечек в журналах

Временно включены Process Creation success, включение command line в 4688 и PowerShell ScriptBlock logging. Exact before snapshot сохранён до изменений и восстановлен после теста. Журналы не очищались. Фильтр охватывал только собственные процессы и application providers в интервале прогона.

| Канал | Проверено событий | Положительный контроль |
| --- | --- | --- |
| Application | 13, включая 6 событий установленного агента | Event 9001, record 172158 |
| Security | 22 | Event 4688, record 1638833 |
| Microsoft-Windows-PowerShell/Operational | 8 | Event 4104, record 60019 |

Искались полные значения **трёх** реально использованных enrollment/session canaries и **семи** SID, полученных из принятого payload. **Findings=[]**. SID проверялись только в Application: присутствие caller SID в Security является штатным аудитом. Отдельная независимая сверка известного SID Brukar в 11 событиях собственных Application providers также дала 0 findings. Это проверка буквальных значений в указанном scope; журналы реального RMM-поставщика и произвольные преобразования secret values не квалифицированы.

## Очистка и сохранность доступа

Оригинальный агент получил сетевой отзыв и удалил default device key; **fallback cleanup не использовался**. MSI/payload/data/registry, собственная fault service, GUID CNG key, COM CLSID, API/COM процессы и GUID event sources удалены. Существующие event sources сохранены по baseline. Независимый SYSTEM postflight подтвердил отсутствие ключей, служб и CLSID, а также exact restore audit settings/sources.

**baselineChanged=[]** для service/task definitions, Root/CA, firewall profiles/rules, WinHTTP proxy, local users, hosts SHA, Serve и boot. Все **7** Windows staging roots остановленных и успешной попыток, их задачи и процессы удалены. Own API listener 29843 отсутствует. Mac Serve вернулся к исходному пустому состоянию, собственные SSH forward и listener 29844 удалены.

Повторный SSH после очистки работает; sshd, Tailscale и Winmgmt имеют состояние Running. Boot остался **2026-10-23T08:01:06.5000000Z**. Reboot, sleep, logout и разрыв доступа не выполнялись. Временные credentials удалены вместе с памятью API и закрытым staging; локальные доказательства сохранены приватно без canary secrets.

## Исправления лабораторного helper

Остановленные попытки сохранены как failed и не суммируются с успешными 17 checks. Все они прошли независимый postflight и очистку. Первый Windows Serve не смог получить сертификат из-за DNS lookup acme-v02.api.letsencrypt.org; выбран existing Mac ingress без изменения Windows DNS. Дополнительно исправлены guard существующего hosts mapping, учёт отсутствия audit-before при раннем отказе, загрузка System.Security в PS5.1 и обработка Registry SecurityException как реального отказа.

Standalone restricted child завершался до managed Main с 0xC0000142. Независимые controls не подтвердили его запуск, поэтому результат явно ограничен thread impersonation. Попытка своей noninteractive station/desktop не меняла существующие desktop ACL; handles закрыты, неиспользуемый авторинг удалён.

Для настоящего внешнего процесса .NET Process.ExitCode после WaitForExit потерял возможность открыть завершённый PID. Helper теперь удерживает Win32 process handle до GetExitCodeProcess. Отдельный native control подтвердил exitCode=1 **до** успешного полного повторного теста. Gates отвергают privileged identity, неподходящий security context, пустые журналы, отсутствие positive controls, неверный worker SHA, managed-only или немедленный fake timeout, старый SCM event и отсутствие настоящего exit/restart.

Источники: tools/windows-lab/SecurityProbe/, Run-SecurityQualification.ps1, SecurityQualification.Common.ps1, windows_security_package.py, windows_security_lab.py, windows_security_proof.py и tests/test_security_proof.py. **21/21 tooling tests**, C# publish, PowerShell parser, Python compile и source-text checks прошли. Production dependencies, замороженный Development Package, commit, tag и push не менялись.

Private work: .dev/windows-vps-v2-20261024-security-retry06/qualification-passed.json, evidence-review.json, independent-postflight.json, final-windows-readonly.json, cleanup.json, local-ingress-cleanup.json, final-tool-source.json и security-evidence-e30262bdfbf342c186ff353302961efe/. Failed evidence находится в соседних security/…retry05 каталогах; только локальная история, активных установок там нет.

Результат относится к одному Windows 10 Pro 19045.6466 x64 и software CNG. Другие releases/редакции, hardware TPM, подписанный release и реальный RMM, отдельный непривилегированный logon, reboot/первый scan после boot, sleep и полный SP-04/SP-05 остаются отдельными проверками. Нативные ожидания подтверждают механизм timeout/recovery, а не матрицу отказов всех WMI/COM providers. Семидневный прогон не выполнялся; запрет reboot сохранён.
