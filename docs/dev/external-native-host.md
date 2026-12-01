# Native Host → job → scanner → PostgreSQL

30 октября 2026, рабочие исходники 0.3.3. Продолжение [rootless lab](external-native-lab.md), [managed core](external-managed-execution.md) и [полного плана](security-tooling-integration-plan.md). Это отдельная лаборатория на согласованном AMD64 VPS; production приложение, approvals, Entra и Atera не меняются.

## Что исполняется

`tools/external_checks/NativeHostProbe/` — dev executable, который запускает текущий Host через WebApplicationFactory с настоящим Kestrel/TLS на loopback. Development login разрешён только в Testing. Заменён только `IExternalDnsNetwork`: он возвращает synthetic DNS/policy и позволяет остановить ожидание для отказных сценариев. Время — `TimeProvider.System`, без продвижения часов. Session factory, Unix transport/HMAC, registry, JobRunner/claim/renew/fencing, persistent authority, completion и PostgreSQL остаются реальными.

Все HTTP ответы сверяются с embedded ContractSchemas. JobRunner вызывается через штатный RunOnceAsync; schedule intent создаётся HTTP, а due slot обрабатывает настоящий ExternalScheduleDispatcher. Это не нагрузочная проверка background scheduler и не проверка реального Entra login. Shared SyntheticDnsNetwork вынесен из прежнего QualificationProbe и линкуется только в dev executables; deployed Host его не содержит.

## Разделение прав

- Runner: `sikkerheit-scanlab`, UID/GID 60050, отдельный rootless Docker network=none.
- Host: `sikkerheit-scanhost`, UID/GID 60051; не состоит в Docker/runner group и не получает Docker API.
- Общая группа только для normalizer socket: `sikkerheit-scansocket`, GID 60052. Directory 2750, socket 0660, владелец runner. Group write на directory отсутствует.
- У каждого процесса собственная private 0600 копия purpose-specific HMAC key. Host не читает runner key; runner не читает Host DB configuration. `nobody` не может подключиться к normalizer socket. Host получает отказ от rootful и rootless Docker sockets. Проверяются настоящие OS отказы доступа.
- Native executable установлен root в отдельный каталог по SHA-256 bundle и не может быть изменён Host. Повторное использование требует сверки каждого файла с owned manifest; добавленные/изменённые файлы и symlinks отклоняются.
- Environment Host и normalizer ограничен необходимыми переменными; Graph/DB/cloud credentials через environment runner не передаются. DB credentials Host получает из своего private configuration file.

PostgreSQL 17.11 запускается в отдельном контейнере из уже локального exact image, network=none, без TCP listener/port mappings. Socket находится под private Host directory. Local auth — SCRAM, отдельные owner/app passwords. Root maintenance executable применяет миграции с owner credentials; Host их не получает. Проверяются `current_user=sikkerheit_app`, отсутствие superuser/BYPASSRLS и FORCE RLS у всех семи external tables. SSL Mode=Disable относится только к этому приватному Unix transport; это не проверка production PostgreSQL TLS.

## Сценарии

1. Reader/CSRF denial до job, Admin HTTP queue → native managed receipt → stored report; replay не создаёт нового исполнения/сети. DNSSEC unsupported сохраняет state=partial, не полный pass; normalizer rounds=4.
2. HTTP weekly intent → один due slot → native run. Повторный dispatch не создаёт duplicate slot. Disable расписания не отменяет уже queued run.
3. Queued cancel не открывает parser/network.
4. Running cancel после настоящего parser round прерывает ожидание и сохраняет cancelled/null provenance.
5. Scope revoke делает то же через authority guard.
6. Organization disable прерывает ожидание, managed facts не коммитятся.
7. Lease token fault injection останавливает старого worker без final receipt. После реального сохранённого 90-second deadline reclaim не увеличивает normalizations/network и завершает execution_deadline. Business deadline не меняется; изменяется только job lease для fault injection.
8. Отдельный Host process останавливается SIGKILL после настоящего parser round и записи checkpoint. Новый process читает ту же БД, ждёт исходный deadline и reclaim завершает run без повторного parser/network или provenance. Controller проверяет PID как своего непосредственного дочернего процесса с UID 60051; массовых сигналов по user/name нет.

Running cancel/revoke/lease/crash в этом корпусе происходит во время synthetic network wait после parser round. Обрыв Unix connection/SIGKILL normalizer при активном parser и ранний reclaim проверены следующим [recovery-этапом](external-normalizer-recovery.md). Следующий [parser HTTP корпус](external-parser-http.md) проверил cancel/revoke через HTTP и exact lease loss через DB fault injection до первого receipt.

## Воспроизведение и evidence

Сборка self-contained Linux x64 выполняется в отдельной копии Host/Contracts/embedded schemas и dev executable, с уже cached dependencies/.NET 10.0.13. NativeHostProbe использует существующий dev package Microsoft.AspNetCore.Mvc.Testing; новых production dependencies нет. Ни frozen package, ни original Host/Contracts lock files не пересобираются.

На выбранном lab VPS root-only controller `native_host_lab.py --bundle /ABSOLUTE/BUNDLE --expected-sha256 SHA256 --attempt N` проверяет bundle, готовит отдельные identity/socket/DB и выполняет сценарии. Не применять этот lab tool как production installer. Повторы требуют нового attempt; исходные ошибки и evidence сохраняются отдельно.

Финальный bundle: SHA-256 `2ec720b80a9e5f2da1ec12b683870aa647bd9771bfc407e6f32e6009aa19e134`. Evidence/source manifest — `.dev/external-checks-20261030/native-host/`. Attempt 01 остановился до Host scenarios на PostgreSQL connection: readiness мог принять temporary init server, добавлено ожидание конечного postgres PID 1. Attempt 02 прошёл семь случаев и separate process restart. Финальный attempt 03 прошёл 7/7 сценариев и separate process restart с RLS checks и очищенным environment. Очистка подтверждена: процессы Host/runner=0, own PostgreSQL/rootless containers=0, sockets и HMAC/DB credential files отсутствуют, normalizer exit0; 31 соседний контейнер сохранил ID/image/start/restart. 6/6 packaging/private-file tests прошли. Точные source/binary/evidence hashes — source-manifest.json.

Controller завершает конкретные свои процессы, удаляет свой PostgreSQL container и HMAC/DB config/password files, останавливает rootless user manager. Состояние ID/image/start/restart всех соседних контейнеров сравнивается с baseline. Закрытые lab identities, binary bundles и минимизированные synthetic evidence остаются для продолжения квалификации. Следующий recovery-этап проверил transport failure matrix и early reclaim; [отдельный parser корпус](external-parser-http.md) и [live DNS/HTTPS](external-live-dns.md) также прошли. Полная цель ещё включает остальные adapters/источники, capacity, exact deployment/backup/restore/rollback и client pilots.
