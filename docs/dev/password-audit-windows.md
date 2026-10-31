# Password audit: Windows ACL и пользовательский запуск

Состояние 2026-10-26: Windows-слой локального мастера реализован без новых зависимостей; [нативная синтетическая квалификация x64](#нативная-квалификация-x64--26-октября-2026) выполнена. ARM64, реальные экспорты и другие среды остаются открыты; клиентский пилот не допущен.

## Запуск

Нужны существующий доверенный **64-bit Python 3.10+** и обычная консоль в пользовательском Windows desktop-сеансе. Предполагаемые архитектуры — Windows x64/ARM64; синтетический прогон x64 выполнен на Windows 10, ARM64 требует нативной проверки. Никакой установки Python, агента, службы или scheduled task мастер не выполняет.

Войти как нужный пользователь, открыть PowerShell **без** «Run as administrator», перейти в копию репозитория и запустить:

```powershell
.\tools\password_audit\run-windows.ps1 `
  -PythonPath 'C:\Path\To\Existing\python.exe' `
  -OrganizationId '00000000-0000-4000-8000-000000000001' `
  -Language nb
```

Заменить PythonPath и UUID на настоящие согласованные значения; `nb`/`nn`/`en`. Если локальная execution policy запрещает `.ps1`, использовать существующий Python напрямую, без обхода этой политики:

```powershell
& 'C:\Path\To\Existing\python.exe' -I .\tools\password_audit\session.py `
  --organization-id 00000000-0000-4000-8000-000000000001 --language nb
```

Мастер запускается **в уже открытом сеансе**. Запуска из LocalSystem/RMM/службы в чужой desktop, `CreateProcessAsUser`, получения пароля Windows, impersonation или повышения прав нет. SSH/WinRM и batch logon не заменяют интерактивную квалификацию этого мастера. Стандартный каталог браузера автоматически не обходится; используются только явно выбранные CSV. Порядок выбора и границы чтения — [общий runbook](password-audit-session.md).

## Что проверяет Windows-слой

| Объект | Условие допуска |
| --- | --- |
| Токен процесса | Primary, Medium integrity, не elevated, без UIAccess/AppContainer/restrictions; отсутствует thread impersonation |
| Logon | Собственный LSA authentication LUID; SID и Terminal Services session совпадают с token/process; только Interactive/RemoteInteractive/CachedInteractive/CachedRemoteInteractive, session>0 |
| Desktop мастера | WTSActive, видимый WinSta0, Default у thread и доступного input desktop; stdin/stdout/stderr — настоящие console handles с GetConsoleMode |
| Путь | Полный обычный DOS path до240символов на локальной fixed NTFS с FILE_PERSISTENT_ACLS; UNC/device/ADS/traversal/reserved names/неоднозначные пути закрыты |
| Родители | Каждый открывается с OPEN_REPARSE_POINT и удерживается без share-delete; reparse points, junctions, offline placeholders и несовпадение нормализованного пути закрыты |
| Входной файл | Открыт без share-write/delete; disk regular file, одна жёсткая ссылка, текущий owner SID, проверенная DACL; размер ограничен общими лимитами |
| DACL | Только простые ALLOW/DENY ACE; ALLOW только текущему SID, SYSTEM и Builtin Administrators. Общие, посторонние и неизвестные/условные ACE закрыты; NULL/отсутствующая DACL закрыта |
| Result и optional scope | Все destinations резервируются CREATE_NEW до чтения экспортов, сразу с protected DACL для пользователя/SYSTEM/Administrators. Владельцем ближайшей папки должен быть пользователь, её эффективная DACL также приватна |
| Откат | Newly created outputs удаляются по исходным открытым handles через FileDispositionInfo, до закрытия. Существующие файлы не изменяются; неудачный откат обозначается статическим output_cleanup_incomplete |

Простые DENY ACE не расширяют доступ. Inherit-only ACE ближайшей выходной папки допускаются как не действующие на неё; новый файл создаётся с protected DACL и их не наследует. ACL родителей выше ближайшей выходной папки не объявляются приватными: их handles защищают разрешение пути, приватность содержимого задаёт DACL самого файла. Проверки не изменяют ACL выбранных экспортов или существующих папок автоматически. Пользовательские стандартные разрешения Documents/Downloads могут не пройти этот консервативный допуск; нужен согласованный приватный каталог.

SYSTEM и локальные администраторы — доверенные администраторы хоста, от них эта модель не защищает. Владельцу файла разрешено менять собственные ACL и содержимое; другой процесс того же пользователя также вне этой границы. Проверка desktop выполняется перед первым вопросом и повторно после RUN; постоянного наблюдения за lock/disconnect во время анализа нет. File API также проверяет обычный пользовательский token/logon, но CLI с явным input/scope не требует консольных handles.

Имя пользователя Windows, SID, пути и данные logon не добавляются в result/журналы. Result v2, локальный blocklist/corpus, неполнота источников и статус MFA прежние. Файл неподписанный, подтверждения consent/provenance/remediation серверу не даёт.

## Локальная проверка и будущая нативная квалификация

Локальный безопасный набор:

```bash
python3 -I -m unittest discover -s tools/password_audit/tests -q
```

Windows-модели — `test_windows_guards.py`: ABI-width/layout, ACL-parser bounds, broad grants с WRITE_DAC/DELETE, неподходящие токены, NTFS/drive model, ancestor handles, bounded reads, reservation/rollback и session/console failures. Это **не** Windows-прогон.

На Windows сначала обычный пользовательский console-сеанс, затем отдельный нативный набор:

```powershell
$env:SIKKERHEIT_WINDOWS_NATIVE = '1'
try {
  & 'C:\Path\To\Existing\python.exe' -I .\tools\password_audit\tests\test_windows_native.py
  if ($LASTEXITCODE -ne 0) { throw 'native_password_audit_failed' }
} finally {
  Remove-Item Env:\SIKKERHEIT_WINDOWS_NATIVE -ErrorAction SilentlyContinue
}
```

Флаг включает только тесты; production guards не обходятся. Неподходящий token/desktop в этом явном прогоне — ошибка, не успешный skip. Тесты создают собственный случайный temporary folder, меняют DACL **только своих искусственных fixtures**, создают собственные hard link/junction, удаляют их и каталог. Права реальных экспортов, учётные записи, службы, SSH и политики машины не меняются. PowerShell для junction — штатный Windows PowerShell, без bypass/elevation. Вывод unittest должен оставаться в той же консоли; pipe/Tee меняют условия console-проверки.

Подготовлены10сценариев: console+NTFS roundtrip и размер; NULL/broad DACL; unsafe output parent; hard link/duplicate; junction; блокировка write/delete входа; existing output+partial rollback; запрет замены output+incomplete cleanup; child с redirect отказывает до prompt; полный bound synthetic batch без passwords/usernames/SID в result.

После этого отдельно проверить реальный мастер в `nb`/`nn`/`en` на искусственных экспортных CSV: скрытый ввод, cancel/EOF/Ctrl+C, exact RUN, result и optional scope, отсутствие canaries в transcript/result. Проверить отказы elevated, service/session0/SSH, pipeline и locked/disconnected desktop. Запуск service/session0 для отрицательного теста потребует отдельного согласованного lab-механизма; использовать старые SYSTEM launchers без нового согласования нельзя. Для воспроизводимого отчёта записать точные SHA исходников, Python/OS/архитектуру, counts/skips, console/token context без SID/имён, и результат очистки. Нужны отдельные прогоны x64 и ARM64, реальные разрешённые экспорты браузеров и Windows Terminal/обычная console.

## Исходники и пределы

`tools/password_audit/windows_api.py` — lazy ctypes/Win64 layouts; `windows_acl.py` — owner/DACL; `windows_files.py` — NTFS/namespace/handle IO; `windows_output.py` — резервирование/откат; `windows_session.py` — token/LSA/WTS/desktop/console. Dispatch — `readers.py`, `private_output.py`, `session.py`; launcher — `run-windows.ps1`. Native ABI/API проверены в описанной x64 лаборатории; endpoint защиты/AV, другие Windows версии и работа с реальными экспортами отдельно не подтверждены. Memory erasure/crash dumps/swap и crash recovery также не квалифицированы.

Протокол текущего изменения — [Windows increment](../reports/2026-10-25-password-audit-windows.md). Package0.3.2, MSI/служба и серверная доставка не менялись.

Первичные источники: [GetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo), [CreateFile и OPEN_REPARSE_POINT](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew), [volume flags по handle](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationbyhandlew), [LSA logon/session](https://learn.microsoft.com/en-us/windows/win32/api/ntsecapi/ns-ntsecapi-security_logon_session_data), [OpenInputDesktop](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-openinputdesktop), [FileDispositionInfo](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle).

## Подготовка ARM64

Отдельный [план синтетической проверки ARM64](password-audit-arm64-plan.md) фиксирует выбор согласованной лаборатории, обязательное подтверждение нативной архитектуры ОС и процесса и ограничения существующего x64-контроллера. Выполнение ещё не проводилось.

## Нативная квалификация x64 — 26 октября 2026

Подтверждён существующий разблокированный desktop Brukar/session1, Interactive2, Primary Medium S-1-16-8192, elevated=false, Python3.14.5/AMD64. Владелец разрешил временный официальный portable Python только для лаборатории и разблокировал сеанс. **10/10 native ACL tests без пропусков**; реальные console nb/nn/en, отмена и Ctrl+C — **5/5**, ввод account/path/password-canary не появился в console buffer, отмена не создала result. System/SSH/pipe/elevated guards не обходились. Синтетические события WriteConsoleInput направлялись только в собственную консоль QA, глобальный ввод не использовался.

Исправлен native defect: TokenHasRestrictions отмечал обычную UAC фильтрацию и на Win10 возвращал1byte, поэтому прежняя проверка отвергала Limited interactive token. Теперь используется [IsTokenRestricted](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-istokenrestricted) с закрытым отказом при API error; остальные identity/LSA/WTS/desktop/console ограничения сохраняются. Дополнен негативный model test на error→false.

Повтор: `python3 -I tools/password_audit/qualify_windows.py --work <private-existing-folder> --python-archive <approved-local-embed-amd64.zip> --python-sha256 <approved-SHA>` сначала выводит только план. `--run` создаёт UUID/private stage, сверяет source hashes и официальную подпись Python EXE, запускает **Limited/Interactive** задачу только для уже вошедшего оператора с тем же SID, сохраняет evidence и удаляет собственные завершённые task/stage/Python. Скачивания, новые users/passwords, global ExecutionPolicy, service/reboot/desktop ACL не меняются. При timeout сохраняет owned root для осмотра, не удаляет работающий процесс. Внешние обращения и пользовательский сеанс должны быть заранее разрешены.

Исходники QA: `qualify_windows.py`, `windows_probe.py`, `tests/test_windows_native.py`, `tests/test_windows_qualification_safety.py`. Итоговая private evidence — `.dev/windows-x64-readiness-20261026/windows-password-eedc1765e0a049688f1d35223bcfba56/`. Portable Python и все remote fixtures удалены. Это native подтверждение синтетического flow, не квалификация реальных exports всех браузеров. Упаковка пользовательского production runtime/автоматический импорт/серверная provenance/MFA остаются отдельным этапом; Python в MSI агента не добавлен.
