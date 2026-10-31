# Локальный HTTPS intake для будущей Windows x64 VM

Это BCL-only лабораторный сервер для **одной явно выбранной свежей синтетической установки** Windows0.3.13. Не production intake и не готовый11-сценарный fault driver. Он не устанавливает/не контролирует службы, не меняет агентскую БД, OS clock, hosts/firewall/trust и не обращается к внешним адресам. Существующие release/pilot gates не меняются. Нет новых NuGet или production dependencies; signed strings/base64url переиспользуются из двух BCL-only protocol sources агента.

`TcpListener` слушает только127.0.0.1 на OS-assigned ephemeral port. TLS1.2+ и HTTP/1.1; одновременно≤4 соединений, timeout10s/connection, headers≤16KiB, body≤262144B, один POST на соединение, без chunked/content encoding/duplicate headers. Content-Type — ровноapplication/json с допустимыми параметрами. Никакого HTTP admin endpoint: закрытые команды поступают в stdin процесса. Certificate/key подаются владельцем; normal run сам сертификаты/CA не создаёт и OS trust не меняет.

## Что подготовлено

Реальные HTTP routes: challenges, pending-registrations/claim, enrollments (только при явном внутреннем lab-key hash; основной CLI использует pending flow), sessions, check-ins, scans. ECDSA P-256/P1363 и signed strings соответствуют источникам frozen0.3.13; nonces одноразовые и имеют срок, bearer tokens ограничены сроком. Pending identity требует отдельной командыapprove_pending, чужой installationId отвергается. Этот сервер не поддерживает смену идентичности/ключа или клиентов других платформ.

Для scans проверяются transport framing, основные wire fields, заданная identity, idempotency key, sequence и Windows check IDs. **Полную production JSON Schema/evidence validation этот BCL server не заменяет**; snapshot явно содержит fullProductionSchemaValidation=false. Whole configuration/receipt в локальной проверке дополнительно сверяются стандартным валидатором по frozen13 schemas.

`accepted.jsonl` содержит только scanId/sequence/exact-body-SHA256/число байтов/времена. Raw scan bodies, authorization, signatures, nonces и private keys не записываются. Весь Handle и durable commit→ACK выполняются под одним gate. `Flush(true)` предшествует ACK и deliberate loss; одинscanId с теми же байтами получает matching duplicateACK, с другими —409. Accepted≤1000; ledger≤2MiB, отдельный journal≤4MiB, controls≤1000/requests≤10000. Переполнение не объявляется успешным приёмом. Resume восстанавливает минимальный индекс; частичный ledger tail останавливает запуск и требует отдельного разбора, автоматически не исправляется.

`identity.private.json` — внутренний **синтетический** public JWK/installation/device metadata для возобновления sessions после перезапуска сервера. Это не export/proof: наружу выходят только identity/body/token hashes и счётчики. TLS private key никогда не копируется в output. На Windows требуются SYSTEM/Administrators owner и allow-only ACL родителя/каталога/PEM inputs; новый scope получает закрытый ACL до lock/ledger. На POSIX output directory0700. Других операторов нужно отдельно проектировать/согласовывать, текущий код не выдаёт им права.

## Команды controller

Одна JSON-строка≤4096 символов; stdout содержит минимизированный ответ:

```json
{"command":"snapshot"}
{"command":"approve_pending"}
{"command":"offline_scans"}
{"command":"pass"}
{"command":"drop_committed_receipt_once"}
{"command":"expire_session"}
{"command":"request_scan"}
{"command":"set_retention_days","days":1}
{"command":"set_server_clock_offset","seconds":3600}
{"command":"stop"}
```

offline_scans закрывает настоящий TLS connection без HTTP ответа и без commit для scans; auth/check-in остаются доступны. Это отказ loopback endpoint, не выключение NIC. drop_committed_receipt_once сначала сохраняет accepted row и только потом обрывает HTTP body; повтор возвращает ACK именнотогоscanId/sequence. expire_session делает известные server sessions просроченными; новый challenge/signature получает новую сессию. Controls не меняют Windows, агентскую БД/очередь или реальные часы.

retention/clock/request_scan задают **ответ конфигурации сервера**, не ускоряют настоящий4h sampler и не доказывают expiry/weekly jobs/DST на установленном агенте. Нужен отдельный будущий approved driver с actual client observations; никакая команда не выдаёт pilot-run.json или passed scenario proof.

## Будущий native запуск — пока не выполнялся

Нужна отдельная disposable/persistent laboratory Windows x64 VM с собственной synthetic identity; физическая установленная `.12` не используется. Supplied certificate/key и все inputs должны быть проверены и находиться в private scope. Normal CLI принимает толькоWindowsAMD64 и новый путь `C:\ProgramData\SikkerheitLabAccess\pilotnetwork-<runId:N>`:

```text
Sikkerheit.PilotNetwork.exe --run-root OWN_PATH --run-id UUID --installation-id FRESH_LAB_UUID --certificate-pem PRIVATE_CERT_PEM --private-key-pem PRIVATE_KEY_PEM --certificate-sha256 EXACT_CERT_FILE_SHA
```

Процесс foreground, EOF/stop завершает его; default maximum1800s, допустимы30…21600s через--maximum-seconds. `--resume true` требует прежние run/installation/certificate bindings и пытается занять **тот же** сохранённый localhost port; при конфликте не выбирает незаметно другой. Root controller должен сохранять exact own PID/StartTime, bounded I/O и cleanup; этот компонент сам не регистрирует задачи/автозапуск/reboot.

Exact MSI13 содержит production HTTPS origin в service arguments. Для сохранения **этого же MSI** будущая VM потребует отдельно одобренные: single-FQDN hosts mapping→127.0.0.1, fresh VM-only trusted CA/leaf SAN этого origin, outbound deny и соединение production443 с ephemeral listener (отдельный VM-only port forward/proxy либо отдельно рассмотренный listener443). **Одной hosts mapping недостаточно для смены порта.** Здесь нет команд или полномочий применять эти изменения; никакие изменения trust/hosts/firewall ещё не выполнены. TLS validation off/accept-all callback и подменаMSI ради origin не используются.

## Проверка и её пределы

Private SDK10.0.402 offline build проходит без warnings/errors. Portable self-test использует synthetic model client с настоящими signatures/HTTP/TLS и **in-memory model CA**, CustomRootTrust только этого test client, без X509Store/trust writes. Это не AgentEngine, не установленный агент и не native Windows. First Mac run отказал на AppleCrypto ephemeral import (exit134) до listener; его failed receipt сохранён отдельно.

Повтор выполнен в уже существующем **локальном** Docker Desktop image7765c883… на LinuxAMD64 с эмуляцией на MacARM64: pull=never/network=none/nonroot501:20/read-only root+tool/собственный proof bind/caps0/no-new-privileges/tmpfs/memory512MiB/CPU1/PIDs128/deadline120s. Все24 проверки модели/реального loopbackTLS прошли; контейнер удалён. Проверены default trust refusal, actual truncated response after durable commit, exact duplicateACK, concurrent accept-once, expired session/renewal, foreign identity/media refusal, resume/partial-tail refusal и cancellation/double-dispose/owned endpoints cleanup.

Source/proof manifests в `.dev/pilotnetwork-build-20261030-01/`; private public-identity state и owner.lock в публичный handoff не включать. installedAgentQualified/nativeFaultMatrixQualified/resourceFourHoursQualified остаютсяfalse. Полные11 actual scenarios, настоящий4h installed-agent ресурсный прогон, persistent VM lifecycle, ordinary OS-default client trust и actual `.13` ingestion остаются отдельными этапами.
