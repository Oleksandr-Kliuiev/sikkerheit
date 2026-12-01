# Windows/macOS: шесть лабораторных проверок — 23 октября 2026

Последующее [исправление информационного отчёта](2026-10-23-native-informational-report.md): подробности 23 WIN/8 MAC добавлены и проверены в отдельной локальной лаборатории. Указанное ниже отсутствие детализации относится к исходному прогону; на рабочий VPS исправление не устанавливалось.

## Итог

Все шесть направлений выполнены в отдельных лабораториях. Итоговые выбранные тесты: **183/183 на Windows, 183/183 на Mac mini, 46/46 API/integration**, без пропусков. Два участка хранения исправлены только в рабочих исходниках и лабораторных сборках. Рабочий VPS, M365, оценка, расписание и соседние проекты нашими командами не менялись.

Есть два замечания: информационный HTML-отчёт пока не выводит подробные объяснения Windows/macOS; во время прогона на Mac mini появился Splashtop, поэтому полную неизменность его baseline подтвердить нельзя. Ниже приведены точные границы результата.

## Среды и изоляция

- `windows-tailscale`: Windows 10 Professional 22H2, build 19045.6466, x64; native collectors/storage/resource от LocalSystem через временную задачу, переносимые регрессии от SSH administrator.
- `vardahei-mac-mini`: macOS 26.6.2 / 25G83, ARM64; пользовательский SSH-процесс без Keychain, root, PKG и launchd установки.
- Отдельные GUID-каталоги, SHA-256 payload manifests и фактических DLL; собственной постоянной службы не устанавливалось. CNG/Keychain entries не создавались.
- Реальный ASP.NET API и PostgreSQL с RLS работали локально в disposable backend. Для каждой платформы создана отдельная тестовая организация/база; производственные подключения не использовались.
- Внешние клиенты fixture-реализаций не обращались к облакам. В native replay jobs/scheduler/assurance/Atera writes выключены; вручную выполнялся только локальный report job.
- Все 27 исходных локальных контейнеров сохранили ID/image/state/StartedAt. Новых оставленных контейнеров нет. Уже остановленный до этого прогона CRM SQL не запускался и не останавливался.

## Матрица результатов

| № | Направление | Результат |
| --- | --- | --- |
| 1 | Настоящие факты → API/БД/история/отчёт | Windows: 23 checks × 3 пакета = 69 строк; macOS: 8 × 3 = 24. Точный retry возвращает duplicate без новых строк. Поздний пакет sequence=3 сохраняется в истории, projection остаётся на sequence=2. Исходные строки неизменны, pagination без дублей, чужая платформа не появляется. HTML download и coverage snapshot проверены. |
| 2 | Хранилище и очередь | 6/6 native cases на каждой ОС: повреждённая БД не заменяется и освобождается после ошибки; duplicate atomic; отказ записи состояния откатывает пакет; последовательность не откатывается при поздней вставке; quota/reopen; read-only write rejection. Дополнительные 4 новые регрессии включены в 183/183. |
| 3 | Отказы и изоляция | По 9 отрицательных сценариев на платформу: неверная подпись, подмена подписанной platform, nonce replay, malformed evidence без commit, чужая платформа, изменённый повтор scanId, истёкшая сессия, ключ другого tenant/device и fingerprint другого устройства. Новая сессия после истечения принимает корректный пакет. Отдельные прежние RLS/agent/report regression tests также прошли. |
| 4 | Сверка с ОС | 15 Windows checks в проверенных полях и все 8 macOS checks совпали с read-only источниками. Размер свободного диска сравнивался с допуском 128 MiB из-за разных моментов чтения. Не все поля 23 Windows checks сверялись независимым вторым способом. |
| 5 | Реальные 30 минут | Windows 1800.718 s, macOS 1800.320 s. Оба завершились с exit=0, очереди пусты, insert=remove+quota-drop+remaining. Временное вытеснение при cap ожидаемое и полностью учтено. |
| 6 | Утечки | В собственных worker/test logs и двух собственных argv совпадений секретных паттернов нет. В API tests отдельно проверены точные временные enrollment/session/expired-session/CSRF secrets в логах, error bodies и HTML. Системные журналы и чужие процессы не сканировались. |

### Поля сверки Windows

WIN-001/002: диск и BitLocker; WIN-003: Defender real-time; WIN-005: три firewall profiles; WIN-007: last boot; WIN-009: Secure Boot; WIN-011: OS version; WIN-012: TPM presence/enabled/activated; WIN-013: RDP/NLA; WIN-014: SMB1 server; WIN-017: tamper protection; WIN-018: UAC/inactivity; WIN-020: local account flags/completeness; WIN-022: Device Guard/VBS; WIN-023: legacy services/SMB1 client. Полные ASR/exclusions, password/audit/LAPS/software catalog и иные поля этим вторым чтением не квалифицированы.

macOS: disk/statvfs, FileVault, firewall, Gatekeeper, SIP, SoftwareUpdate preferences с сохранением null, direct admin count, sw_vers/uname. Для части проверок используется тот же источник ОС с отдельным parser; это не независимая экспертиза оборудования и не подтверждение безопасного состояния настроек.

## Найденные и исправленные ошибки

1. `BatchBuffer.Enqueue` записывал пакет и `lastAssignedSequence` в разных транзакциях. При отказе записи состояния оставался пакет; поздняя вставка могла уменьшить номер следующего пакета. Теперь запись пакета и монотонного checkpoint выполняется в одной транзакции.
2. `AgentDatabase.Open` не освобождал connection при ошибке открытия/PRAGMA. На Windows повреждённый тестовый файл оставался занят. Теперь connection освобождается перед повторным выбросом исключения.

До исправления atomic/sequence cases локально дали 4/6; первый Windows прогон дополнительно обнаружил занятый файл. После второй правки оба неполных ресурсных прогона остановлены только по собственным PID/task и сохранены как **прерванные**, затем начаты новые полные 30 минут. Их нельзя считать успешными длительными проверками.

Регрессии проверяют rollback/retry, duplicate bytes, монотонный checkpoint после reopen и пять неудачных открытий повреждённой БД с последующим exclusive file open. Фактические DLL на двух удалённых стендах совпали с локальными SHA-256. Производственное развёртывание и пересборка development package не выполнялись.

## Ресурсы

Native collectors запускались примерно раз в минуту, SQLite получала искусственный пакет 4096 байт примерно раз в секунду. Cap — 1 MiB; после 15 минут за итерацию удалялись до двух пакетов. Время не ускорялось.

| Показатель | Windows | macOS |
| --- | ---: | ---: |
| Длительность, s | 1800.718 | 1800.320 |
| Замеров | 349 | 353 |
| Insert / remove / quota-drop / remaining | 1722 / 1115 / 607 / 0 | 1764 / 1138 / 626 / 0 |
| CPU собственного процесса, s | 26.94 | 36.01 |
| Средняя загрузка одного ядра своим процессом | 1.50% | 2.00% |
| Максимум working set/RSS, MiB | 81.55 | 88.45 |
| Медиана working set/RSS: 2–7 min → последние 5 min, MiB | 62.80 → 55.10 | 83.94 → 66.22 |
| Медиана threads: начало → конец | 14 → 14 | 16 → 16 |
| Медиана handles: начало → конец | 372 → 374 | Недоступно |
| Максимум файлов resource.db*, MiB | 1.17 | 1.17 |
| Максимальный интервал между замерами, s | 6.09 | 5.33 |

У Windows private bytes: медиана 30.86 → 36.51 MiB, максимум 49.91 MiB. У macOS runtime вернул нули private bytes/handles; они отмечены как недоступные, а не нулевое потребление. CPU относится только к своему процессу, без CPU дочерних OS commands/provider processes. Начальный и последний native snapshots содержат все 23/8 checks, без guard replacements и abandoned collectors.

Результат подтверждает ограниченный прогон harness с production collectors/SQLite. Это не доказательство отсутствия медленной утечки, не длительный production AgentEngine/service soak, не SP-04/SP-05 и не нагрузка 400 реальных устройств.

## Замечания и сохранность среды

**Отчёт.** Сохранённый coverage snapshot содержит все native informational checks без assessed results; HTML скачивается. Детальные сохранённые объяснения для informational проверок сейчас отбираются только для M365. У Windows/macOS в HTML такой детализации нет. Она не была добавлена в рамках этого тестового поручения. Тестовый report использует отдельные часы backend после конца недели; это не приёмка настоящего M365 W43.

**macOS baseline.** Появились `com.splashtop.stbrm.macosx.helper.autoupdate.plist` и receipt `com.splashtop.stbrm.macosx`. Существующие отслеживаемые plist не изменились и не исчезли; остальные сравниваемые настройки/receipts кроме этого добавления, proxy/Keychain list/boot сохранились. Причина установки не установлена. Команды лаборатории Splashtop не устанавливают; компонент оставлен на месте без отката. Поэтому нельзя заявлять полностью неизменную среду Mac mini, а ресурсные значения сняты на машине с параллельным изменением среды.

Windows baseline services/tasks/trust/firewall/proxy/boot не изменился после удаления своей задачи. У первой прерванной Mac-попытки был только дрейф `kern.boottime.usec` при неизменном `sec`; ОС и время не менялись нашими командами.

Собственные Windows/macOS процессы завершились, временные задачи и GUID-каталоги обеих попыток удалены после сохранения evidence. Никакие посторонние службы/контейнеры/Splashtop не останавливались. CNG/Keychain entries и системные ключи не создавались. Производственные M365, VPS, оценка и расписание не менялись.

## Приватные доказательства и воспроизведение

- `.dev/platform-six-20261023/resource-qualified/`: profile/manifests, SHA DLL/source, private snapshots, pipeline/security/reference receipts, 183/183 native regression results, evidence archives, `analysis.json`, `baseline-drift.json`, `cleanup.json`, `completion.json`.
- `.dev/platform-six-20261023/backend-qualified/`: frozen source/amendments, build/test logs, итоговый XML 46/46; ранние неудачные ожидания тестов сохранены отдельно.
- `.dev/platform-six-20261023/evidence/`: прерванные первые попытки, их baseline и cleanup; не успешный 30-минутный результат.
- `.dev/platform-six-20261023/docker-final-comparison.json`: исходные 27 контейнеров неизменны, новых оставленных нет.
- [Границы и инструменты](../dev/platform-six-check-lab.md). Python syntax/source text check проходят; новые активные файлы меньше 700 строк. Подпись пакетов, headless macOS Keychain, lifecycle/reboot/sleep и многосуточные/внешние gates этим прогоном не закрываются.
