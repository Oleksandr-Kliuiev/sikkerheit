# Постоянные лимиты и managed receipt

Состояние на 29 октября 2026 года: реализовано и проверено транзакционное ядро managed DNS execution. Оно продолжает [broker/socket boundary](external-dns-broker.md) и [полный план](security-tooling-integration-plan.md). Публичный createExternalRun остаётся operator-only. Managed HTTP endpoints, отдельная external lane/handler, config/key/socket factory и HMAC final transaction подключены; по умолчанию выключены. Полный HTTP→job→signed result→БД путь проверен synthetic runner. Native parser/coordinator, [separate UID и Host HTTPS/job/scanner/БД/cancel/Host restart](external-native-host.md) проверены в изолированной lab. Normalizer failure matrix/early reclaim/live/deployment ещё нужны; production approvals не включены.

## Состояние и происхождение

Миграция 0017_external_execution.sql добавляет immutable executionMode к external_run и две таблицы владельца ExternalChecks под FORCE RLS.

| Режим | Состояния | Допустимое подтверждение |
| --- | --- | --- |
| operator | awaiting_report → completed/partial/failed/cancelled | Только operator_provided; report обязателен |
| managed | queued → running → completed/partial/failed/cancelled | managed_runner только после проверки HMAC/context/output/facts |
| managed без доказательства | queued/running → failed/cancelled | completedAt/reasonCode, но sourceKind/receivedAt/reportSha256/report/manifest = null |

ExternalRun.executionMode возвращается в текущих read/list API. Клиент не может выбирать его в существующем create body. Даже побайтный operator upload для managed run отвергается; обратная смена режима запрещена БД. Терминальные run/execution не переписываются и не открываются заново.

external_execution хранит server-approved runner/image/approval hash, exact job ID/token, первый start/deadline, counters, stop reason и terminal manifest. foreign key привязан к organization+run; удаление run удаляет execution cascade. external_budget хранит только organization/UTC hour/operation/count, без hostname, URL, запросов и ответов.

## Одобрение и резервирование

ExternalManagedRegistry не читает candidates.json и не доверяет портальному профилю. Он копирует server-owned allowlist, требует exact checkdmarc version, tool/rules hashes и check set; порядок checks не меняет identity, неоднозначный image match отвергается. Удалённое/изменённое одобрение не совпадает с сохранённым approval hash.

Managed create под organization lock проверяет активность и scope, резервирует start и атомарно создаёт run/execution/job. Повтор того же UUID не создаёт второй job или charge. Количество queued/running — не больше 20 на организацию.

| Operation | На run | На организацию за UTC hour |
| --- | --- | --- |
| start | Один idempotent create | 40 |
| dns | 256 | 1024 |
| policy | 1 | 20 |
| normalize | 32 | 128 |

Counters учитывают зарезервированные возможности эффекта; если процесс умер после commit reservation, charge не возвращается. Это консервативная защита от повтора I/O. Если сам reservation отклонён, run и organization изменения откатываются вместе. Counters не сбрасываются при restart/reclaim, БД не разрешает уменьшение. Новый UTC hour имеет отдельную строку. Первый deadline ≤90 s и не позже scope expiry; recapture сохраняет его.

Резервирование — точка допуска конкретного эффекта. Уже допущенный HTTP запрос может закончиться после отзыва; он ограничен broker deadline и не даёт права на следующий запрос или final receipt. Перед каждым следующим эффектом authority проверяется заново. Handler ограничивает coordinator token **сохранённым execution deadline**, не выдаёт новый 90-second budget после начала/retry и проверяет active authority с интервалом ожидания 500 ms во время I/O.

## Lease, блокировки и время

Порядок: exact fresh job row → organization → run → asset/scope → execution. JobLease.HoldActiveAsync проверяет ID, type, organization, inputId, periodKey, token, running и leaseUntil>now, включая отсутствие recapture. Scope/profile identity и registry approval проверяются через владельца.

Время перечитывается после получения блокировок. Одной проверки в начале транзакции недостаточно: ожидание organization row может пережить lease/deadline. Перед final effect/commit проверки повторяются. В integration test другая сессия действительно держит organization row; pg_blocking_pids доказывает ожидание, затем TestClock пересекает lease или execution deadline. Ни DNS charge, ни receipt после освобождения блокировки не проходят.

Отзыв/restore quarantine, retirement, inactive organization, withdrawal approval, expired deadline и stale/misbound lease не допускают следующий reservation или final report. Отсутствие разрешения не становится успешным отрицательным измерением.

## Подписанный контекст и final transaction

Execution binding — SHA-256 server-owned organization/run/asset/scope/profile approval/job/token/start/deadline. Private socket request и receipt включают его в HMAC. Сам parser получает только minimized snapshot stdin. .NET client сохраняет binding в проверенном proof; production collector должен передать вычисленный binding в ExternalDnsSocketNormalizer.

ExternalManagedEvidence повторно проверяет HMAC каждого output, managed mode, image/context, canonical unique request IDs и exact output bytes. Последний output обязан быть result, предыдущие — needs_input. Closed report валидируется с server binding/time; checks должны совпасть с последним подписанным output. Counts/proofs ограничены; source severity/assessment не принимаются.

Одна final transaction сохраняет normalized report, manifest с runner/image/approval/job/token/hashes/proofs/reserved counts, audit external.managed_report и job succeeded. Ошибка не оставляет частичный receipt. Нормализация не получает DB/Graph/HMAC credentials. Без доказательства CloseWithoutEvidence сохраняет failed/cancelled с закрытым reasonCode, audit external.managed_stop и завершает job; provenance остаётся null. Queue/start имеют свои system audit events, replay не создаёт их повторно.

## Lifecycle и доказательства

Export/delete включают все шесть external tables. Execution удаляется с run; budget rows включены в 90-day retention и retention.purge_summary. Exact cutoff сохраняется, следующий microsecond удаляет run/execution и budget; history asset/scope/profile остаётся. Restore quarantine уже запрещает продолжение execution через scope guard; provider-specific restore и полный job replay остаются отдельными gates.

Проверено локально: 227 unit, 24 contract. Основной integration прогон: 107 passed, 1 opt-in capacity skipped, 0 failed; тот же capacity case отдельно включён и passed — 108 уникальных cases подтверждены. Integration: 36 ExternalChecks, 44 managed core, 14 managed API/worker, 2 external lane, 7 existing job concurrency, 4 migration upgrade и 1 capacity. Managed cases используют synthetic HMAC key/output и настоящий PostgreSQL; они не являются native rootless managed-scanner qualification. INV-289/290 имеют negative contract cases; INV-287 расширен на execution/budget RLS, INV-291/292 покрывают shared external admission и cancel roles.

CTRF/logs: .dev/external-checks-20261029/dispatch-{unit,contracts,integration,capacity}.ctrf.json; стандартный validator — dispatch-validation.log (88 operations, 292 invariants, 0 errors). Private phase manifest — dispatch/source-manifest.json. Первый нулевой discovery run старой DLL и ошибка старого ожидания четырёх export tables не учтены как успешные доказательства; приведены результаты исправленных актуальных сборок.

Domain controls/subjects/finding/report/UI/SPF/DMARC facts и явные schedules добавлены следующими этапами. Native Host path проверен отдельно; следующий результат — оставшаяся normalizer failure matrix, early reclaim, live и deployment. Ключи/approvals на VPS не установлены; в текущем live сервисе scanner jobs не включены.


## Подключённый worker и HTTP API

Новые операции (всего external API 19): getExternalManagedProfiles, createExternalManagedRun, getExternalExecution, cancelExternalRun. Managed create использует прежний closed ExternalRunCreate; workflow/body не принимает ключи, command, image или qualification flag. Reader читает capabilities/execution; mutations — Admin/Technician со штатным CSRF. Replay UUID не создаёт job/charge/audit второй раз. Старый UUID не переиспользуется после report retention, пока сохранилась job identity.

Миграция 0018 добавляет cancelRequestedAt/cancelRequestedBy с pair/time/monotonic guards. Marker записывается только для pending run, повтор сохраняет первый actor/time; terminal receipt не переписывается. Worker до старта и между эффектами проверяет marker; отдельный monitor прерывает caller I/O при cancel/revoke/disable/lease loss. После lease loss прежний worker не завершает run, reclaim сохраняет deadline и не повторяет I/O после его истечения. Отмена socket caller не означает мгновенного убийства remote parser: network-none child ограничен 15-second controller deadline и независимым 20-second watchdog; native disconnect/kill acceptance остаётся открытым.

ExternalDnsSessionFactory читает только purpose-specific binary key file при начале job. Отсутствующий/неправильный key даёт terminal normalizer_failed без вызова сети и без paths в API. Session ограничивает число/объём outputs и очищает key при Dispose. Production client всегда отвергает qualification mode. Testing bypass Linux check применяется только к host startup; runtime fake runner устанавливается исключительно test DI.

Jobs:ExternalConcurrency по умолчанию 2, допустимо 1–4. Admission координируется общей PostgreSQL advisory transaction и считает external separately от collection/maintenance. Все экземпляры используют одинаковые значения; одновременно допускается один external_dns на организацию. JobMonitor/JobMetrics имеют bounded lane=external без новых hostname/user/path labels. Hosted test подтвердил одновременный progress Graph/report при занятом external slot. Capacity compatibility: 100 collection +1000 maintenance jobs, два экземпляра, 1100 succeeded/attempts=1; максимумы 6/8 collection и 2/2 maintenance, synthetic handler elapsed ≈8.54 s. Это Debug queue profile, без real Graph, agent HTTP/assessment, external scanner load и без AT-17/Azure/40-org/400-device квалификации.

Конфигурация задаётся владельцем deployment; candidates.json не включает исполнение автоматически:

```json
{
  "ExternalChecks": {
    "Managed": {
      "Enabled": false,
      "RunnerId": "dns-runner-01",
      "SocketPath": "/run/sikkerheit-normalizer/runner.sock",
      "AuthenticationKeyFile": "/run/sikkerheit-secrets/dns-normalizer.key",
      "Profiles": []
    }
  },
  "Jobs": { "ExternalConcurrency": 2 }
}
```

Перед Enabled=true нужны native-qualified exact image/rules/tool hashes и checks в Profiles (ExternalDnsApproval), private key copies/socket permissions и service preflight по DNS broker runbook. Web-only instance может ставить jobs без чтения runner key; при Jobs:Enabled=true worker должен иметь доступ к private material. Не добавлять qualification bypass ради локального positive test: HTTP/job tests используют clearly synthetic signed factory, реальная сеть не вызывается.
