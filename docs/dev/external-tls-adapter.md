# TLS, HTTPS и STARTTLS adapter

30 октября 2026, рабочие исходники 0.3.3. Продолжение [TCP tunnel](external-transport-tunnel.md), [SSH adapter](external-ssh-adapter.md) и [полного плана](security-tooling-integration-plan.md). Реализован и native проверен отдельный TLS qualification runner. Production authority/lease/session, controls/findings/reports и activation ещё нужны.

## Закреплённый профиль

Основа — testssl.sh3.2.4, source archive SHA `98528f8a0ac07f1e226efaa8ead438247df8efcb8fee4e056a937ab82a305490`. Runtime variant `3.2.4+sikkerheit.1` включает небольшой [GPL patch](../../tools/external_checks/patches/testssl-3.2.4-no-dns.patch): upstream требует resolver binary даже при отключённом DNS. Пропускается только проверка наличия resolver для точной комбинации `--nodns none --ip 127.0.0.1`. Другие режимы сохраняют исходный guard; поведение проверено отдельными shell tests. Это не отключение IP/scope enforcement: назначение задаёт внешний immutable broker, сеть контейнера остаётся none.

Fixed argv включает protocol/server-defaults/full cipher enumeration, numeric loopback pin, original hostname для SNI, connect/openSSL timeouts, private JSON/debug staging. HTTPS явно использует assume-http; SMTP/IMAP — соответствующий STARTTLS. Произвольные flags/URLs, phone-out, vulnerabilities/stress profile, client simulation, proxies, credentials и mass target lists не передаются.

Используется системный OpenSSL3.0.22 из прежнего фиксированного Python/Debian base. Из signed Debian bookworm repository добавлены только нужные runtime files hexdump/ps/kill/libproc2: bsdextrautils2.38.1-5+deb12u3, procps/libproc2-0 версии2:4.0.2-3. Deb hashes и hashes четырёх binaries закреплены `locks/tls-runtime-amd64.json`; runtime проверен внутри image. Дистрибутивные copyright notices и полные GPL/LGPL тексты включены. Соответствующие source archives util-linux/procps сохранены; их hashes сверены с .dsc. Upstream bundled OpenSSL binaries, client simulation и Java не используются. Новых production dependencies на хосте приложения не устанавливалось.

## Факты и частичные данные

`transport_adapter/tls.py` выдаёт только пять действующих check groups: certificate_chain, certificate_hostname, certificate_expiry, tls_protocols и tls_ciphers. Каждая measurement row связана с точными host/pinned IP/port. Единственное исключение — точная известная startup metadata `engine_problem` с ещё не установленным target; она не становится evidence и не ослабляет binding других rows. Ошибки, truncated JSON, interrupted footer и nonzero exit не дают observed.

Hostname/chain не выводятся из общего severity. Разбираются только известные строки данного release; CN-only/unknown/ambiguous results остаются error. Несколько certificate variants агрегируются консервативно: все должны иметь достаточные доказательства; expiry выбирается минимальный. Missing/duplicate/unknown protocol results не становятся false. Cipher enumeration должна действительно исполниться; неизвестный cipher ID/classification или подмена RFC name не превращаются в weak count0.

Upstream cert_notAfter округлён до минуты. `certificate_dates.py` читает только bounded regular files из собственного private staging, извлекает DER, получает точный UTC expiry через OpenSSL и связывает его с SHA-256 certificate. Timestamp принимается только для того fingerprint, который присутствует в scanner JSON, и при совпадении минутной части. Секунды не выдумываются. Raw certificates, subjects, serial numbers, DNS/HTTP fields, cipher names и fingerprints за пределы worker не выходят; staging находится в ограниченном tmpfs и уничтожается вместе с container.

`generate_tls_cipher_map.py` из exact source/mapping генерирует372 version-bound cipher records. Классификация вычисляется функцией закреплённого upstream, а не severity INFO из enumeration rows. Quality1…4 считается weak,6/7 — не weak по этому источнику,5 и четыре записи без RFC name остаются unknown. Generated `locks/testssl-cipher-map.json` вручную не редактируется.

GOST engine в этом image не поддерживается и явно указан в worker `unsupportedEngineFeatures`; неизвестные найденные suites дают error. Этот qualification proof не является доказательством отсутствия всех криптографических рисков, поддержкой GOST или окончательной оценкой Sikkerheit. Capability gap необходимо сохранить при managed integration и в provenance/report basis; активация broader assessed control без достаточного coverage не допускается.

## Native corpus

Все scans выполнялись как UID65532 в rootless AMD64 image: network=none, read-only root, caps0/no-new-privileges/seccomp,256 MiB, CPU0.5, pids32, nofile64 и единственный read-only Unix socket mount. Broker UID60050 привязан только к собственной loopback fixture; другой host UID не проходит private parent. Во всех случаях проверены direct TCP denial к public IPv4/IPv6, metadata, gateway и loopback хоста. Никаких клиентских или внешних service scans не выполнялось.

Для TLS профиля заданы256 connection attempts, broker90 seconds, relay85, scanner80 и отдельный image watchdog95. Counts в пределах одного экземпляра не возвращаются после эффекта; persistent restart/lease budgets по-прежнему не подключены. В наблюдавшемся corpus понадобилось88…126 broker connections и около59…128 KiB bytes; это лабораторные измерения, не capacity40/400.

Attempt05 прошёл семь случаев; для IMAP обнаружена ошибка самой fixture на пустой строке после handshake. Она исправлена, и attempt06 отдельно повторил IMAP и добавил явный HTTPS. Итог —8 разных сценариев,9 executions одного и того же image:

| Сценарий | Подтверждённые факты |
| --- | --- |
| Modern TLS и явный HTTPS | trusted/matching certificate, exact expiry, TLS1.2/1.3 enabled,1.0/1.1 disabled, weakCipherCount0 |
| Weak TLS | TLS1.0/1.1/1.2 enabled,1.3 disabled,16 weak suites |
| Hostname mismatch | chain trusted, hostname matches=false |
| Expired certificate | chain trusted=false, точный expiry2021 года, hostname отдельно совпадает |
| Untrusted issuer | chain trusted=false при не добавленном lab CA; hostname/expiry отдельно подтверждены |
| SMTP и IMAP STARTTLS | успешный STARTTLS, original SNI, те же пять минимизированных groups |

Reference не ограничивается ожидаемой конфигурацией сервера: отдельный системный OpenSSL3.5.5 проверяет chain, hostname и handshake каждой из четырёх TLS versions; x509 независимо читает expiry. Совпадение с конфигурацией самой fixture также обязательно. Native IMAP followup не содержит прежних thread errors.

19 TLS tests прошли на Mac и native Linux: strict binding/partial/duplicates, exact fingerprint/time, multiple certs, cipher class mismatch, no-DNS variant и реальные PEM/date probes. Ещё3 baseline tests прошли на обеих платформах. 40 actual minimized check instances из восьми разных сценариев прошли стандартный JSON Schema validator с проверкой форматов по текущему OpenAPI. Backend/контракты/Portal не менялись; прежние большие прогоны не объявляются новыми тестами.

## Evidence, соседние сервисы и остаток

Image `sha256:da2296142761d843b7f4e90414466e4cc8153ea66e0df7811c127f91a275f197`, config digest `sha256:16665884bc7146617459f5cbbbdd324060f0970259fb075eca1e03b35870cc55`. Export archive SHA `bb98bdcd5dcb2bbcb1b0d288ee7b6359d3358888aec0b65377503822e0756817`. Exact inputs/runtime hashes, version-specific executed sources, native results, source archives и cleanup — `.dev/external-checks-20261030/tls-adapter/source-manifest.json`. Build snapshot — `build-context-04/`, final evidence — `evidence/native-05` и `native-06`.

Первый guard остановил запуск до TLS containers: у собственного `sikkerheit-test-app-1` изменился startedAt на02:00:34UTC при прежних ID/image/restartCount. Наша последовательность его не перезапускала; причина не установлена. Исторический baseline сохранён. Новый root controller записывает отдельный текущий snapshot до/после каждого прогона; default bootstrap guard по-прежнему сравнивает исторический. В обоих успешных TLS прогонах31 соседний container сохранил exact ID/image/start/restart. Другие ранние отказы — обязательный DNS utility и неподдержанная startup metadata — сохранены отдельно и не считаются passed.

Cleanup независимо проверен для успешных и неуспешных попыток: private fixture keys и broker sockets отсутствуют, UID60050/60051 processes0, rootless containers0, engine/normalizer sockets отсутствуют, user manager inactive. Public lab CA files, locked images и minimized evidence сохранены. Entra/Atera, production grants/approvals и frozen package не менялись; приложение не развёртывалось и не перезапускалось нашими командами.

Следующий шаг: authenticated transport session и отдельный Host/runner capability handoff, persistent connection/byte quotas и exact lease/reclaim/cancel, transport crash/watchdog corpus, TLS/SSH controls/findings/immutable reports. Nuclei/KEV/CI/Maester/reference OS, exact deployment/backup/restore/rollback, capacity и client pilots остаются в полной цели.
