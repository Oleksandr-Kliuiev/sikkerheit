# Расширение проверок пилота

Рабочие исходники 0.3.3, 23 октября 2026. Владелец возобновил весь план после завершения MFA. [MFA](mfa-expansion.md) сохранено; ниже — оставшаяся локальная реализация. Установки, изменения tenant/ОС и выпуск пакета в неё не входят. [Результаты](../reports/2026-10-23-pilot-expansion.md).

## Новые проверки клиентов

| Проверка | Данные и оценка | Граница |
| --- | --- | --- |
| WIN-024 | Счётчики широких inbound allow правил ActiveStore: Public/Any, TCP/Any, Any remote address, 445/3389/5985/5986. По умолчанию informational. В assessed найденный кандидат → warning; полные данные без кандидатов → pass; неполные/неразобранные → unknown. | Это условия сетевых фильтров, не проверка доступности из Интернета. Application filters, block precedence, сетевые маршруты требуют проверки техником. Имена правил, адреса и команды не передаются. |
| MAC-009 | Подтверждённый консольный пользователь: требование/задержка пароля, display timeout всех power profiles, screensaver idle. По умолчанию informational; assessed требует квалификации источника. | Параметры: maxLockSeconds=900, maxPasswordDelaySeconds=60. Складывается время известного триггера и задержка пароля. Отсутствующая preference остаётся null; MDM и фактическое поведение отдельно. |
| MAC-010 | Версии и даты двух известных XProtect receipts, nullable настройка фоновых security updates. | Всегда informational: отсутствие receipt не доказывает отсутствие защиты, возраст не доказывает устаревание движка. |

Windows reader использует только встроенный Windows PowerShell/NetSecurity: максимум 2000 правил, 128 элементов port/address filter, 512 KiB вывода, таймаут 20 s. Truncation и динамические фильтры не дают ложный pass.

MAC-009 сверяет UID процесса и владельца `/dev/console`, повторяет сверку после чтения. Совпадающий пользователь читает напрямую. Root допускает только два фиксированных чтения с понижением прав до console UID через `/usr/bin/sudo -n -H -u #UID -- …`: sysadminctl status и defaults screensaver idleTime. Другой непривилегированный пользователь отклоняется. Sudo отсутствует в общем command allowlist, запрос пароля и произвольные аргументы исключены. [Root CLI путь подтверждён на Mac mini](../reports/2026-10-23-privileged-new-collectors.md): UID0 → console UID501, оба checks collected и 22/22 сравнений. Контекст установленного launchd daemon требует отдельной квалификации.

## Политики, интерфейс и отчёт

Новые defaults включают три проверки в informational. Старые PolicyConfiguration и portable templates без новых optional checks остаются валидными; сохранённые политики автоматически не переписываются. Совместимость политик не подтверждает работу старого бинарника с новыми activeCheckIds: сначала квалифицировать точный обновлённый payload, затем включать checks. Старые native envelopes проверяются со своим первоначальным набором фактов. Синтетический Windows dataset расширен до 5 профилей × 24 проверки = 120 наблюдений.

Портал показывает WIN-024 в дополнительных Windows checks, MAC-009/010 в macOS policy/template и два параметра блокировки с названиями nb/nn/en. MAC-010 не предлагает assessed. Включение macOS checks сохраняет обязательный MAC-008. Сводные факты и пояснения новых checks доступны в информационном HTML-отчёте на трёх языках. Не выводятся сырой JSON, имена пользователей, адреса/имена правил или package paths.

## Проверки самого сервиса

Локальная матрица охватывает новую evidence/schema и негативные инварианты INV-240…242, неполные/неизвестные OS sources, границы и приоритет триггеров блокировки, закрытый command allowlist, XML без внешних entities, legacy policies/templates, API/tenant/platform изоляцию, retry/history и неизменяемый отчёт. Сохранённые native Windows/macOS facts повторяются в отдельном PostgreSQL без новых удалённых сборов. Нагрузочный профиль использует 40 организаций/400 синтетических устройств, два новых пакета и один repeat на устройство: 800 unique batches, 19 200 observations, без дублей. Это ASP.NET TestServer и локальный PostgreSQL, не оценка пропускной способности VPS или 400 реальных ПК.

## Приёмка без семи суток

Для ограниченного внутреннего пилота добавлен профиль `internal-pilot-4h`; запускать многодневное наблюдение для него не требуется. Он требует **четыре реальных часа установленного агента** и отдельную матрицу отказов/lifecycle на выделенном устройстве. Короткий collector harness и синтетические timestamps не заменяют этот профиль. Полный production release по-прежнему имеет свой допуск в [agent-release](agent-release.md); старый `verify_agent_acceptance.py` не ослаблен.

1. На выделенной машине проверить установку, точные payload hashes, службу/launchd, baseline, путь настоящей agent database и согласованные пределы CPU/RSS/queue/database. Системные lifecycle/fault действия требуют отдельного разрешения владельца машины. Рабочий Mac не перезагружать и не переводить в сон для этой проверки без такого разрешения.
2. Собрать `tools/platform-lab/PilotSampler/PilotSampler.csproj`. `--help` не обращается к ОС. Для измерения указать PID установленного native apphost, соседнюю `Sikkerheit.Agent.dll`, путь его SQLite DB и новый закрытый каталог:

```text
Sikkerheit.PilotSampler --pid PID --agent-assembly /absolute/path/Sikkerheit.Agent.dll --agent-executable /absolute/path/Sikkerheit.Agent --database /absolute/path/agent.db --output /private/new-pilot-run --run-id UUID --duration-seconds 14400 --interval-seconds 10
```

На Windows использовать соответствующие абсолютные пути и `Sikkerheit.Agent.exe`. Инструмент сверяет MainModule, время старта и hashes файлов на каждом sample, использует Stopwatch и UTC, читает SQLite с Mode=ReadOnly. Не устанавливает/не перезапускает агент и не меняет его очередь. Копирует DLL и сохраняет JSONL/receipt в свой каталог. Права каталога 0700, файлов 0600 на macOS. CPU/RSS относятся к выбранному процессу; дочерние PowerShell/OS-команды измеряются отдельно. `healthy=true` означает доступный процесс и читаемую очередь; network delivery и установленную службу sampler не подтверждает.

3. За пределами непрерывного ресурсного окна, в рамках того же общего run, выполнить и сохранить исходные журналы одиннадцати сценариев: `network_recovery`, `lost_response_retry`, `process_restart`, `crash_during_write`, `disk_full`, `write_denied`, `session_expiry`, `retention_expiry`, `clock_boundaries`, `os_restart`, `sleep_wake`. Для отказов записи нужны фактические fault codes и integrity/recovery; trigger/quota или readonly connection прежней лаборатории не заменяют установленный агент при disk-full. Reboot/sleep реально выполняются на лабораторной машине. Для expiry/calendar разрешены управляемые fixture clocks; четырёхчасовое окно не ускорять.
4. Подготовить `pilot-run.json` с profile, runtime=`installed_agent`, platform, runId, agentFile=`agent.dll`, agentSha256, pid, startedAt/finishedAt, baselinePreserved/cleanupPassed=true и положительными limits (`workingSetBytes`, `queueBytes`, `databaseBytes`, `cpuPercentOfOneCore`). Пределы согласовать до запуска; примерных значений без измерений инструмент не навязывает. PID и путь БД отдельно сверяются со службой. Все sample gap ≤90 s, timestamps монотонны, UTC и Stopwatch согласованы, общая длительность ≥14400 s; смена PID/hash или CPU rollback отклоняются.
5. `pilot-scenarios.json` — ровно один объект на сценарий: `scenario`, `passed`, `agentSha256`, `proof: {file, sha256}`. Каждый JSON proof содержит scenario/runId/platform/agentSha256/passed/at и `assertions`. Поля assertions и синтетический пример формата находятся в `tools/release/tests/test_pilot_acceptance.py`, проверка — в `scenario_assertions` валидатора. Для FIFO нужны точные body hashes, потерянного ответа — одни байты/одна принятая запись; lifecycle — identity/queue hashes и восстановление; отказа записи — integrity=ok, отсутствие partial rows и монотонная sequence; session/retention — отклонение expired/сохранность live; calendar — одна Oslo DST-неделя 169 h и один report/job. Ни один `passed=true` без структурированного доказательства не принимается.
6. Запустить offline `python3 -I tools/release/verify_pilot_acceptance.py /private/new-pilot-run`. Проверяются hashes ограниченных файлов внутри каталога, привязка proofs к платформе/версии/run и реальные часы. Затем техник проверяет исходные журналы и baseline/cleanup. JSON-сводка не является независимой аттестацией и сама не разрешает rollout. Успех означает только internal_pilot_only, longTermStabilityVerified=false и productionReleaseApproved=false.

Sampler receipt явно содержит runtime=`agent_process`, installedServiceVerified=false и faultMatrixExecuted=false. Его нельзя просто переименовать в pilot-run для получения допуска. Синтетические unit fixtures не являются результатом четырёхчасового прогона. Этот реальный профиль в текущей работе **не запускался**.

`NativeProbe resource PATH --duration-seconds N` отдельно поддерживает 30…14400 s (default 1800): это прежний collector/SQLite harness. Даже при N=14400 он не квалифицирует установленную службу. CI компилирует оба инструмента и выполняет offline негативные тесты валидатора; нативные lifecycle действия не запускаются в обычном CI.

## Оставшиеся внешние проверки

WIN-024 [подтверждён read-only под LocalSystem на Windows x64](../reports/2026-10-23-privileged-new-collectors.md): 13/13 сравнений ActiveStore, без schema replacements/abandoned, baseline совпал, собственная задача удалена. Native ARM64 этим прогоном не проверялся. MAC-009/010 подтверждены под root на ARM64 Mac mini/macOS 26.6.2: 22/22 сверок, реальные console-user reads, baseline совпал, собственные каталоги/процессы удалены. MAC-009 ещё нужны launchd context и сверка поведения блокировки/MDM; MAC-010 — native положительные receipts на других поддерживаемых версиях macOS (на mini оба отсутствовали, null сохранён). Четырёхчасовая приёмка установленного агента, реальные fault/lifecycle proofs, подпись пакетов, физические TPM/BitLocker, Intel macOS и внешние proxy/сети остаются отдельными этапами. Новые Graph grants, cloud flags, Atera ticket writes, Acronis и production modes не включались. Реализация тестов не означает закрытие G1/G2/SP-04/SP-05.
