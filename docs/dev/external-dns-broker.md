# DNS/HTTPS broker и граница исполнителя

Состояние на 29 октября 2026 года: локально реализованы .NET broker/coordinator и отдельный authenticated Unix normalizer service. Реальный C# → Python → checkdmarc путь проверен с синтетической сетью на ARM64 и emulated AMD64. [Persistent authority/registry/managed DB intake](external-managed-execution.md) и managed HTTP/job/socket wiring подключены с default disabled; Assessment controls/UI/расписания добавлены; native parser/coordinator/Host HTTP-job-DB и transport recovery проверены на AMD64; HTTP cancellation при активном parser и live остаются следующим этапом [полного плана](security-tooling-integration-plan.md). managedExecutionApproved=false сохраняется.

## Сетевые возможности

ExternalDnsNetwork получает только типизированные ExternalDnsQuestion и canonical asset domain. Сеть открывает доверенный ExternalPublicHttps, а parser container остаётся network=none.

| Запрос | Разрешённое назначение | Границы |
| --- | --- | --- |
| DNS wire POST | https://cloudflare-dns.com/dns-query, pinned 1.1.1.1/1.0.0.1 | 3 s, ≤65535 bytes, application/dns-message, zero DNS ID, точный question/name/type/class/QR/opcode и отсутствие TC |
| MTA-STS policy GET | https://mta-sts.ASSET_DOMAIN/.well-known/mta-sts.txt | 5 s, ≤65536 bytes, text/plain, strict UTF-8; 404/410 = not_found, пустой 200 = available с невалидной пустой policy |

Формат wire POST и zero ID соответствуют [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484.html); fixed resolver endpoint — [Cloudflare DoH](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/). DNS HTTP cache не используется: Cache-Control no-cache/max-age=0, положительный Age отклоняется. Это консервативное ограничение collector, а не утверждение, что recursive resolver никогда не использует собственный DNS cache.

Перед policy HTTP system resolver возвращает один bounded набор IP: любой private/link-local/loopback/metadata/IPv6-equivalent среди ответов блокирует запрос целиком. Соединение создаётся с конкретным адресом из набора; фактический RemoteEndPoint проверяется повторно. TLS использует исходный hostname/SNI и системную проверку сертификата. Смена destination host/port отклоняется до connect. DNS ответы с private IP могут оставаться данными snapshot; MX connections этот адаптер не открывает.

HTTP/1.1 exact исключает обход ConnectCallback через HTTP/3. Разрешены TLS 1.2/1.3; proxy, redirects, cookies, credentials, decompression и connection reuse отключены. HTTP status/media/encoding/body не превращаются в произвольный текст ошибки. Timeout/transport/malformed wire не становятся отсутствующей DNS записью. Caller cancellation передаётся вызывающему коду.

## Coordinator и authority

ExternalDnsCoordinator выполняет адаптивный цикл needs_input → snapshots → normalizer → result. Hard caps: 90 s или оставшееся время scope, 32 normalization rounds, 256 DNS questions, 1 policy fetch, input/output ≤1 MiB. Повторный вопрос или повторная policy request после полученного snapshot означают отсутствие прогресса и завершают сбор. Вход каждого round — независимая копия snapshot list.

IExternalDnsAuthority обязателен; его AssertActiveAsync вызывается перед каждым round, DNS/HTTP эффектом и финальным результатом. ReserveAsync обязателен перед normalizer/DNS/policy. В reservation identity DNS name заменяется SHA-256. Тесты подтверждают: отказ бюджета предотвращает соответствующий I/O; expiry/revocation после запроса останавливает дальнейшую нормализацию; caller cancellation останавливает цикл.

Реализация ExternalPersistentAuthority теперь проверяет OrganizationLifecycle, active asset/scope/profile, exact fresh job lease token и atomic DB budgets. Final managed receipt проверяется и записывается под тем же fencing; подробности — managed core. Handler/factory/HTTP подключены с default disabled; перед production ещё нужна native full qualification. Ни in-memory test authority, ни operator profile не дают managed permission.

## Частный normalizer service

- Host: ExternalDnsSocketNormalizer и ExternalNormalizerAuthentication. Только Unix socket и 32-byte HMAC key; Docker API/CLI отсутствуют.
- Отдельный процесс: tools/external_checks/normalizer_service.py. Один execution slot, backlog 4, bounded frame/read/response. Web/Graph/DB credentials в его environment не передаются.
- Image registry в private config содержит 1–4 exact local sha256 IDs; runtime не скачивает image и не принимает command/mount/env/URL от клиента.
- В production startup требует Linux, non-root UID, явно заданный DOCKER_HOST=unix:///…, Unix Docker socket текущего UID без доступа others и name=rootless в daemon info. Remote/context/TLS overrides исключены. Эта ветка дополнительно проверена настоящим managed startup на native AMD64 VPS, см. [native lab](external-native-lab.md). Full HTTP/job/DB/cancel/restart gate открыт.
- Private durable ownership state и автоматическое восстановление только своих container/socket inode — [recovery runbook](external-normalizer-recovery.md); default state рядом с config должен переживать restart.
- Local qualification включается одновременно через --qualification и config mode=qualification. Config managed при таком flag и qualification config без flag отклоняются. Ответ навсегда сохраняет executionMode.
- Key/config — regular files текущего UID, без group/other permissions и final symlink; FIFO открывается неблокирующе и отклоняется. Socket parent принадлежит service UID, не допускает group write/others; socket=0660. Неизвестный existing path не удаляется и не заменяется; записанный own inode восстанавливается только под private ownership lock. Host может состоять в выделенной группе socket directory, без членства в группе Docker daemon.
- Для разных OS users нужны отдельные private copies одного purpose-specific HMAC key. Это будущая deployment операция, а не предоставление Host доступа к private key directory runner. Ключ не попадает в parser stdin, argv контейнера, receipt или журналы.

Framing: 4-byte unsigned big-endian length, затем один JSON, максимум 1,500,000 bytes; один запрос на соединение. Request TTL ≤30 s, read deadline 5 s; клиент ограничен 30 s. Весь Docker invocation ограничен общей execution deadline 15 s с отдельным bounded cleanup. Exact image запускает независимый timeout --signal=KILL 20s, чтобы потеря controller не оставляла бессрочный процесс. SIGTERM разворачивает finally и cleanup; transport SIGKILL/restart/watchdog/orphan сценарии проверены в [native recovery](external-normalizer-recovery.md); HTTP cancellation при parser и live gates ещё открыты.

| Envelope | Поля, связанные HMAC-SHA256 |
| --- | --- |
| Request v1 | protocol, canonical requestId, integer expiresAt, exact imageId, executionBinding, SHA-256 input bytes |
| Receipt v1 | protocol, requestId, SHA-256 **точных request envelope bytes**, imageId, executionBinding, SHA-256 output bytes, executionMode |

Input/output передаются canonical base64 и проверяются по digest. Signed fields соединяются LF без завершающего LF; это только ASCII protocol tokens/UUID/integer/hashes. Signature сравнивается constant-time. Unknown/duplicate fields, некорректные snapshots и expiry отвергаются до запуска. Последние ≤1024 request IDs сохраняются до expiry; повтор не выполняется, valid nonce не вытесняется ради нового. Это process-local replay window, не persistent exactly-once guarantee после restart.

Child получает только валидированный input snapshot, не envelope/HMAC key. Его nonzero exit, stderr или неизвестный output schema не подписываются как результат. Socket error всегда статический rejected. C# проверяет envelope, exact request/image/output binding, HMAC, TTL и mode. По умолчанию qualification receipt отвергается; разрешение на него явно задано только QualificationProbe. Затем coordinator отдельно проверяет closed checks/facts и строит server-owned report. HMAC доказывает обмен с владельцем purpose-specific key, а не истинность DNS или стороннюю аттестацию времени.

Новый receipt может быть принят внутренним managed DB core после проверки executionBinding (run/scope/asset/approval/job/token/deadline), signatures и совпадения final facts с output. Этот путь связан с HTTP/job/socket factory и проверен synthetic signed runner. Operator-report intake остаётся operator_provided; private factory/managed route не принимают qualification replies. Native Host/scanner/socket/DB и transport recovery проверены отдельно; HTTP cancellation при активном parser/live/deployment gates ещё открыты.

## Воспроизведение

Сначала собрать и квалифицировать exact images по [DNS worker](external-dns-worker.md). Здесь используется существующий .NET SDK и зависимости Host; qualification executable не входит в deployed service и не обращается к реальной сети:

```bash
dotnet build tools/external_checks/QualificationProbe/QualificationProbe.csproj
python3 -I tools/external_checks/tests/test_normalizer_service.py
python3 -I tools/external_checks/tests/test_containers.py
python3 -I tools/external_checks/qualify_coordinator.py \
  --image sha256:ACTUAL_IMAGE_ID \
  --probe tools/external_checks/QualificationProbe/bin/Debug/net10.0/QualificationProbe.dll \
  --dotnet /ABSOLUTE/PATH/TO/dotnet --output .dev/dns-coordinator-qualification
```

Harness создаёт собственный temporary socket/key/config, запускает и останавливает конкретный process handle. Container ownership дополнительно связан с UUID controller instance, поэтому соседние parser qualifications не считаются orphan этого сервиса. Key удаляется с temporary directory; evidence содержит только synthetic reports и public receipt fields, не ключ.

## Проверенные результаты

- 247 .NET cases: 228 ExternalChecks, 3 architecture, 8 contract-unit и 8 Jobs; 0 failed/skipped. Включены real loopback post-connect rejection, SSRF/mixed resolution, redirects/encoding/limits, timeout facts, auth tamper, coordinator budgets/revocation/cancel/progress и 20 checks совместимости новых/прежних SPF/DMARC facts с обоими validators. Fake HTTP handler tests не доказывают живое соединение с Cloudflare или реальной policy.
- 15 Python cases: HMAC/request replay/expiry/capacity, exact child input, unknown/duplicate/raw output rejection, private files, managed rootless startup guards и настоящий Unix framing. Rootless guards проверены mocked daemon metadata.
- По 3 coordinator cases на обеих архитектурах: обычные policy (10 DNS/4 rounds), permissive include/pct=25 (13 DNS/4 rounds) и network timeout (5 DNS/2 rounds). C# проверяет новый authorization/legacyPercentage, exact receipt hashes/mode и coverage. Default production client отклоняет qualification receipt; неверный key отклоняется реальным Python сервисом. Это synthetic DNS, не живые resolver/HTTPS endpoints.
- Service SIGTERM exit=0, собственный socket удалён, controller-owned containers remaining=0 на обеих архитектурах.

Evidence: .dev/external-checks-20261029/dns-policy-unit.ctrf.json, normalizer-python-tests.log, coordinator-arm64-06 и coordinator-amd64-04. Первый coordinator-arm64-01 ошибочно посчитал контейнер одновременно выполнявшегося AMD64 corpus своим orphan; raw run сохранён. Проверка исправлена на exact controller label; повторные изолированные и параллельные прогоны прошли. Это не доказательство native AMD64, реального DNS, полного managed job/native qualification, Assessment или capacity для 40 организаций.
