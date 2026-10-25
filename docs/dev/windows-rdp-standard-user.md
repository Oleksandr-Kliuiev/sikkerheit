# Проверка обычного пользователя Windows через GUI и RDP

[Успешный прогон Windows 10 Pro 19045.6466 x64](../reports/2026-10-24-windows10-rdp-standard-user.md) подтвердил RemoteInteractive10, настоящий GUI-parent и 8 отказов доступа к установленному агенту. Требуются разрешённый временный account/MSI test, действующий административный SSH и доступный RDP. Перезагрузка и выход существующего пользователя из системы исключены.

## Подготовка

Использовать свежий GUID work под `.dev/windows-vps-v2-*`, профиль с `scenario=rdp-user-session`, native x64 и origin только `https://127.0.0.1:29845/`. Windows private root — `C:\ProgramData\SikkerheitLabAccess\vps-v2-<GUID>`, public fixture — `C:\Users\Public\SikkerheitUserLab-<GUID>`, имя учётки — `SkLab_<первые 12 символов GUID>`. `execution-approval.json` должен содержать approved=true, rebootAllowed=false. Старый successful staging уже удалён.

Перед изменениями сохранить OS/boot, службы и их PID, пользователей, группы Users/Administrators/Remote Desktop Users, профили, задачи, firewall, trust/proxy/hosts и RDP-параметры. Существующая установка/default CNG key или совпадающий пользователь останавливают тест. RDP/NLA/TLS/firewall не ослаблять. Для иной ОС или имени исходного пользователя адаптировать и проверить guard восстановления консоли; текущий helper адресован Brukar на согласованном стенде.

`RdpSessions` читает WTS session/user/domain/protocol/state и WTSINFOEX lock flag. В Win10 lock flag 0 означает locked, 1 — unlocked. Сохранить исходную консоль и её процессы до переключения. Использовать обычное переключение RDP с сохранением программ, затем завершить только собственный тестовый сеанс. Восстановление возвращает исходную console session и её lock state; прежнего пользователя не logoff.

Собрать `SecurityProbe` из замороженного квалифицированного payload без изменения production DLL:

```sh
dotnet publish tools/windows-lab/SecurityProbe/SecurityProbe.csproj \
  -c Release -r win-x64 --self-contained true --no-restore \
  -p:QualifiedAgentPayload=<absolute-qualified-publish-path> \
  -p:NuGetAudit=false -o <private-work>/probe
```

`windows_rdp_lab.py package` копирует qualified x64 payload и Native MSI authoring, вычисляет SHA, передаёт архив и запускает Build-RdpMsi.ps1 из файла. MSI содержит loopback origin. Это лабораторный MSI; frozen Development Package не пересобирается.

## Вход и проверка

1. Выполнить `windows_rdp_lab.py prepare --work <private-work>`. Короткая задача LocalSystem устанавливает MSI, создаёт синтетические CNG/DPAPI данные и новый обычный account с expiry через час. Users и Remote Desktop Users достаточны, Administrators и индивидуальный SeBatchLogonRight не назначаются.
2. Открыть только локальный SSH-forward к уже включённому RDP. Сохранить PID и точный argv для удаления своего туннеля. Не включать публичный listener или gateway.
3. Получить одноразовый пароль через `credential` в закрытый локальный файл, удалить Windows-копию. В клиенте не сохранять credentials; удалить локальную копию после успешного входа. Сверить сертификат RDP с SHA из Windows через SSH, не добавлять CA или постоянное доверие.
4. Подключиться через обычный графический RDP-клиент. Отключить перенаправление папок, устройств и буфера. Пройти первый вход нового пользователя; положить `Run access checks.lnk` только на рабочий стол его SID-профиля после проверки LocalPath/Special. Открыть ярлык и нажать кнопку.
5. Выполнить `windows_rdp_lab.py verify --work <private-work>`, пока дочерний процесс жив. Он удерживается до release.flag или максимум 300 секунд. System сопоставляет primary/effective/CIM SID, GUI-parent, LogonType10/LUID, WTS protocol2/Active и Medium token без admin/restriction/impersonation. Batch4, Session0, auth-only RDP и restricted thread token не заменяют это доказательство.
6. Восемь операций должны реально отказать в доступе. System доказывает существование того же machine key/provider, успешную DPAPI расшифровку и неизменность PID/installation ID/cipher/key. Сохранить экран GUI и исходные JSON до очистки.

## Очистка

`windows_rdp_lab.py cleanup` завершает только сеанс собственного account, восстанавливает исходную консоль и lock state. Сначала удаляет новые firewall rules с Owner=ownSID и задачу OneDrive Reporting собственного SID, проверяя их отсутствие в baseline. Затем удаляет idle профиль/account, CNG material, MSI и public fixtures. Для профиля применяется существующий guarded LabProfile; живой RDP-сеанс необходимо завершить до удаления профиля.

Проверить отсутствие SAM, профиля, SID/SID_Classes hives, собственных задач и правил, CNG, MSI/service/configuration/data. Выполнить отдельный свежий System postflight и `fetch`: SHA архива и каждого evidence-файла проверяются до чтения. После проверки доказательств удалить только свой GUID staging с owner marker и без reparse points. Повторить SSH-проверку boot, PID критических служб и исходной console session.

Для Mac-клиента сохранить отсутствие его bundle-specific данных до теста. После завершения удалить свою запись PC, закрыть клиент, удалить извлечённое приложение и новые данные. Sandbox container при запрете файлового API можно переместить через Finder в Корзину; чужие контейнеры не затрагивать. Удалить только свой SSH-forward по PID и argv; локальные evidence оставить.

`windows_rdp_baseline.py` не маскирует произвольные изменения. Он отдельно записывает единственную допустимую runtime-разницу SvcRestartTask: только StartBoundary будущего таймера Software Protection Platform, при побайтном совпадении остального XML и ограниченном сдвиге. Новое действие, principal, задача, firewall rule или другое изменение остаётся blocker. Исходный raw diff сохраняется. Штатный таймер лицензирования не откатывать ради формального равенства baseline.

Ошибки GUI/controller сохранять отдельно; после исправления повторять реальные операции. Нельзя объявлять успешным окно с ошибкой JSON reader или считать System-сверку выполненной по одному пользовательскому JSON. Проверки reader и cleanup guards — `python3 -m unittest discover -s tools/windows-lab/tests`; отдельные отрицательные сценарии находятся в test_rdp_proof.py и test_rdp_baseline.py.
