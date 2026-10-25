# macOS network qualification — 2026-10-19

Рабочие исходники 0.3.3. Владелец разрешил продолжать автономные/network/TLS/proxy проверки без reboot/sleep. На его ARM64 Mac выполнен нативный лабораторный прогон без root, установки службы, внешнего сервиса, изменения OS trust/proxy/DNS/firewall. Реальные клиентские credentials не использовались.

## Итог

Финальный `run-05/result.json`: 33/33 checks passed, keychainCleanup=true. Это 32 функциональные проверки и один диагностический TLS 1.3-only capability probe. Последний дал connected=false: поддержка TLS 1.3-only не заявляется. Native production agent transport должен использовать TLS 1.2-capable endpoint.

| Область | Доказательство | Результат |
| --- | --- | --- |
| Native runtime | Настоящие MacIdentity/8 collectors/Keychain/SQLite/AgentEngine через loopback HTTPS | регистрация, session и полный скан приняты fixture, schema violations отсутствуют |
| TLS chain/hostname/validity | неизвестный CA с default OS trust, неверное имя, expired и future certificate с process-local CA | handshake отклонён до отправки HTTP |
| Proxy transport | HTTP CONNECT и HTTPS CONNECT | TLS к origin проходит, Authorization в CONNECT отсутствует |
| Proxy failures | 407, 502, drop, stall, недоверенный intercept certificate | fail closed, прямого fallback нет |
| Default environment proxy | новый native child, HTTPS_PROXY/NO_PROXY только его environment | CONNECT подтверждён локальным proxy |
| HTTP guards | redirect, gzip и stalled TLS | redirect не пройден, gzip не становится JSON, timeout ограничен |
| Rate limit | Retry-After seconds/date и штатный engine | значение прочитано, до 120-секундного deadline нет сетевых запросов |
| Автономность | 100 часов accelerated offline | 4 native пакета в SQLite, прежние байты/identity после runtime restart, FIFO delivery после reconnect |
| Ограничение очереди | 250 часов accelerated offline | 7 пакетов сохранено, 3 устаревших удалены с dropped telemetry, retained backlog доставлен |
| Потерянный ответ | сервер принял скан и оборвал тело HTTP-ответа | batch остался в очереди, повторены те же байты, accepted ровно один раз |
| Восстановление proxy | runtime restart с explicit proxy, затем 407 → tunnel | очередь сохранена и доставлена без обхода proxy |
| TLS minimum | независимые OpenSSL legacy servers, предварительно проверенные OpenSSL client | после исправления TLS 1.0/1.1 отклоняются; TLS 1.2 проходит |
| TLS 1.3-only | отдельный OpenSSL server, тот же certificate/CA | connected=false, AuthenticationException/SslException: ограничение проверенного runtime |

## Найденный дефект и исправление

Первые 27/27 и расширенные 31/31 проверки не включали legacy protocol downgrade. В `run-04` независимый тест показал фактическое соединение штатного macOS/.NET default transport с TLS 1.0 и TLS 1.1: итог 31/33. Production composition теперь вынесена в `src/Agent/Sikkerheit.Agent/MacOS/MacHttpTransport.cs`; SslOptions.EnabledSslProtocols явно ограничена Tls12 | Tls13. Проверка OS chain/name/expiry сохранена, accept-all callback отсутствует. Proxy URI с credentials/path/query/fragment отвергается. MacAgentHost использует эту же factory.

Повторный `run-05`: обе legacy версии отклоняются, остальная матрица остаётся успешной. Исходные прогоны сохранены, старые PKG из `.dev/macos-agent/final/` заменены новыми unsigned кандидатами в `.dev/macos-network/packages/`; это не публикация релиза. Прежние SHA-256 в первом macOS протоколе остаются историческими доказательствами, а не текущим допуском дистрибутива.

## Проверки и артефакты

- NetworkLab build: 0 warnings/errors, существующие dependencies, отдельные cohesive модули < 500 строк.
- Agent.Tests: 182 total, 177 passed, 5 ожидаемых Windows-only skips, 0 failed. Новые transport tests запрещают URL credentials, redirect, decompression, certificate bypass и TLS downgrade.
- Source-text/generated catalog/defaults/package standard validators и git diff --check проверены отдельно; manifest 0.3.2 намеренно не пересобирался.
- Фактические network результаты: `.dev/macos-network/run-05/result.json`, stdout `.dev/macos-network/run-05.log`.
- Hash manifest исходников и реально загруженных DLL: `.dev/macos-network/run-05-provenance.json`.
- Прошлые неуспешные/промежуточные результаты сохранены в run-01…04. В run-01 последняя proxy-проверка не вызвала check-in из-за предусловия расписания; тест исправлен принудительным наступлением check-in, production proxy дефект не обнаружен.

Точная команда воспроизведения, модель CA/ключей и границы — [runbook](../dev/macos-network-lab.md). Существующий OpenSSL на управляющем Mac использован только как lab tool; в production dependencies он не добавлен. Временные синтетические PEM/private-key файлы OpenSSL удалены, Keychain device/AES записи удалены. Private SQLite evidence в папке 0700 оставлено для воспроизводимости, файлы 0600. Native hardware UUID и credentials не выводились в stdout/result.

## Допуск к пилоту

Локальный ARM64 network gate закрыт для TLS 1.2, проверенных HTTP/HTTPS CONNECT, environment proxy, native offline/FIFO/retry/duplicate и очереди. Это реальный Mac network stack; API-сервер здесь synthetic fixture, не production backend. Положительный TLS использует CustomRootTrust только в lab-процессе; отдельно доказан отказ недоверенному CA с неизменённым production OS trust. Это не проверка внешнего публичного сертификата, корпоративного CA или System Configuration proxy под launchd.

Reboot/autostart до login, sleep/wake, реальное длительное наблюдение, Intel hardware, Developer ID/notarization и установка замороженного подписанного кандидата остаются открытыми. Также нужны внешний test endpoint, реальная компания/test customer и Atera rollout. Для TLS 1.3-only требуется отдельное решение по runtime/transport; отключение проверки сертификатов или допуск TLS 1.0/1.1 запрещены. Реальная корпоративная PAC/authenticated proxy сеть квалифицируется отдельно.

Согласование владельца нужно только для оставшихся системных/внешних действий и их условий; в этом прогоне они не выполнялись. Ничего платного, новых production credentials или массовой установки не создавалось.

Для process-local chain policy использован штатный [SslClientAuthenticationOptions.CertificateChainPolicy](https://learn.microsoft.com/en-us/dotnet/api/system.net.security.sslclientauthenticationoptions.certificatechainpolicy?view=net-10.0). Ни одного certificate-validation callback, безусловно принимающего сертификат, в production или стенде нет.

## Замещающие PKG 0.3.3

| Архитектура | SHA-256 |
| --- | --- |
| ARM64 | `2f0076192542592d2bb3215f9b52c5078d9b6f63e2b79ad28f68c8cac9b4268a` |
| Intel | `90e7d55d31180e443dd9dea185dcfb15f77e4a162ca957268367c3b4bc552030` |

Кандидаты unsigned/not notarized. Обе упаковки распакованы; ARM64 и x86_64 Mach-O проверяются отдельно. Intel сборка не засчитывается как запуск на Intel hardware. На момент сетевого прогона новые PKG не устанавливались. Последующий [системный lifecycle 17/17](2026-10-19-macos-tls-pkg-lifecycle.md) квалифицировал указанный ARM64 0.3.3 и синтетическое обновление 0.3.4; прежний install/upgrade/rollback протокол остаётся историческим для старых хэшей.

## Проверка фактического ARM64 package transport

После сборки и распаковки заменяющего ARM64 PKG матрица повторена через reflection-loaded `MacHttpTransport.CreateHandler` непосредственно из его `Sikkerheit.Agent.dll`. `run-06-payload/result.json`: 33/33 checks passed, TLS 1.3-only=false, keychainCleanup=true. Новый child для environment proxy загружает ту же package factory. Runtime/collectors/Keychain/SQLite — лабораторная сборка текущего кода; установленная launchd-служба в этом прогоне не запускалась. Таким образом, минимальный TLS проверен и в реальном Release package assembly, без утверждения о полном системном lifecycle новой упаковки.

Result SHA-256: `c395cd4e848fd12ca0969a9ca3c03d95179402f21656c1ad051d870799d6f5b5`.
Provenance SHA-256: `4058dfab9f893908d0deae2fd6b4c454eea50f69732ca7e10d72f8e80e4acf59`.
Пути: `.dev/macos-network/run-06-payload/result.json`, `.dev/macos-network/run-06-payload.log`, `.dev/macos-network/run-06-payload-provenance.json`.
