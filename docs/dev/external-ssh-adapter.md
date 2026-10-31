# SSH: фиксированный профиль и нормализация

30 октября 2026, рабочие исходники 0.3.3. Продолжение [полного плана](security-tooling-integration-plan.md) после [DNS live](external-live-dns.md). Реализован и native проверен output adapter; production SSH runner, controls и activation ещё нужны.

## Версии и лицензии

`tools/external_checks/transport-candidates.json` закрепляет [ssh-audit 3.9.0](https://github.com/jtesta/ssh-audit/releases/tag/v3.9.0), MIT, wheel SHA-256 `3dad48d4678e0de31f6332cc7674f9d7dd1805f86babf3796f41c2fd879cb812`. Wheel требует Python≥3.10/<4 и не объявляет внешних Python runtime dependencies. Полный MIT notice сохранён рядом с уже существующими notices.

Также загружен и зафиксирован source archive [testssl.sh 3.2.4](https://github.com/testssl/testssl.sh/releases/tag/v3.2.4), GPL-2.0-only: SHA-256 `98528f8a0ac07f1e226efaa8ead438247df8efcb8fee4e056a937ab82a305490`, annotated tag object и commit `97763a411c525720a5f9bd9d2cded416b10f210a`. GPL notice сохранён. Это source candidate: bundled OpenSSL/client simulation dependencies, их лицензии, TLS adapter/fixtures и distribution ещё не квалифицированы. Ни один из этих tools не установлен в production приложение; managedExecutionApproved=false.

## SSH профиль и минимизация

`transport_adapter/ssh.py` строит только fixed argv: JSON, no colors, `--skip-rate-test`, timeout3, integer port и canonical numeric IP. Нельзя передать hostname, shell fragments, дополнительные flags, target list, policy generation, client audit, DHEat или connection-rate mode. Стандартный upstream аудит включает небольшой connection-rate test; наш skip обязателен. Numeric IP/argv validation сами по себе не разрешают цель и не ограничивают сетевой egress — это задача будущего scoped runner.

Нормализатор принимает только bounded UTF-8 JSON точной ожидаемой структуры и совпавший target IP:port. Duplicate keys/categories/algorithms, truncated/overlarge/deep/nonfinite JSON, SSH1, неверные types и unknown fields отвергаются статическим сообщением без raw output. Exit0/2/3 означает успешное измерение с возможными предупреждениями источника; connection failure1, timeout/kill/unknown exit не дают observed.

Выход совпадает с действующим OpenAPI `ssh_algorithms`: только `weakAlgorithmCount` и `hostKeyMinimumBits`. Считаются уникальные category+algorithm с upstream fail/warn, без удвоения алгоритма за два уровня. Это классификация данной версии источника, а не окончательный pass/fail Sikkerheit. Unknown algorithm делает count=null; это не ноль. RSA key size сохраняется только когда измерен каждый объявленный host key. Для Ed25519/ECDSA upstream JSON не сообщает size: minimum остаётся null, RSA-equivalent strength не выдумывается. Banner/software/comments, fingerprints, recommendations, CVE/version guesses и raw notes наружу не выходят.

## Native loopback corpus

`qualify_ssh_loopback.py` работает только root на существующей закрытой лаборатории. Два собственных временных `sshd` слушают только 127.0.0.1 на новых портах с новыми host keys; password/keyboard/public-key authentication выключены. Системный SSH config/service не меняется. Scanner работает как nobody с очищенным environment и limits CPU/address space/files/core; проверяется exact wheel. Guard делает вызов upstream DHEat/rate methods ошибкой квалификации. Это instrumentation лаборатории, не production sandbox.

Финальный attempt02:

| Случай | Фактический результат |
| --- | --- |
| DH group14 SHA1 / ssh-rsa2048 / AES128-CBC / HMAC-SHA1 | exit3, observed, weakAlgorithmCount4, hostKeyMinimumBits2048; bits независимо совпали с ssh-keygen |
| ML-KEM768+X25519 / Ed25519 / AES128-GCM / SHA2-256 EtM | exit0, observed, weakAlgorithmCount0, hostKeyMinimumBits null |
| Настоящий connection refused на loopback | exit1, observed result отвергнут; около0,15 с |
| Own loopback listener без SSH banner | настоящий трёхсекундный read timeout, exit1, observed result отвергнут; около3,18 с |

Все четыре случая passed; 31 соседний container сохранил baseline ID/image/start/restart. Собственные listeners/master sshd отсутствуют при независимой повторной проверке, временные private/public host keys удалены. System OpenSSH10.2p1/OpenSSL3.5.5 использовался только как fixture; hashes системных бинарных файлов сохранены. Production app/approvals, Entra/Atera и frozen package прежние.

11 offline tests покрывают binding, exit semantics, coverage/type/duplicate/size limits, unknown algorithms, missing/mixed key sizes, fixed argv и отсутствие raw данных. Два actual minimized native результата дополнительно прошли стандартный JSON Schema validator по текущему OpenAPI. Контракт не менялся. Evidence — `.dev/external-checks-20261030/transport-tools/native-02/`, source/artifact/evidence hashes — `transport-tools/source-manifest.json`. Attempt01 — предыдущие два positive fixtures до добавления двух network failures.

## Следующий шаг полного runner

[Per-job loopback relay/Unix broker](external-transport-tunnel.md) реализован и native проверен в network-none image: семь isolation/limits/revoke/deadline/SSH cases и14 socket tests прошли. Сеть ограничена одним numeric endpoint; fixed CLI больше не является единственной лабораторной границей. Production scope/lease/persistent budgets, отдельный Host/runner capability handoff, authenticated receipt и TLS/STARTTLS ещё нужны. Для testssl при дальнейшем подключении original hostname должен сохранить SNI при отключённом DNS.

[TLS/HTTPS/STARTTLS output adapter и vulnerable/fixed corpus](external-tls-adapter.md) проверены следующим этапом. Далее — managed HMAC/session/DB quota wiring для обоих adapters, cancellation/lease/recovery, controls/findings/immutable reports, capacity/deployment/restore/rollback/pilots и остальной выбранный стек. Успешный SSH corpus не включает эти требования автоматически.
