# Native live DNS и MTA-STS HTTPS

30 октября 2026, рабочие исходники 0.3.3. Продолжение [native Host](external-native-host.md), [отмены при parser](external-parser-http.md) и [полного плана](security-tooling-integration-plan.md). Две явные публичные DNS references проверены в отдельной временной лаборатории. DNS records, production app, Entra и Atera не менялись.

## Настоящий путь и охват

`NativeLive.cs` допускает только `vardahei.tech` и `gmail.com`, проверяет конкретные production `ExternalDnsNetwork`/`ExternalPublicHttps` в DI и оставляет настоящую сеть вместо synthetic override. Через HTTPS создаются отдельные lab organization/asset/profile/scope/run; настоящий JobRunner использует production broker, private Unix session, managed HMAC и network-none parser. Результат читается из PostgreSQL и HTTP run/execution endpoints.

WebApplicationFactory под Testing запускает настоящий loopback Kestrel/TLS и штатный Program/DI. Staff auth здесь лабораторная; реальный Entra login/MFA не квалифицируется. PG использует private Unix socket без TCP и TLS; проверены отдельные maintenance/app roles, FORCE RLS и OS permissions, но этот корпус не подтверждает production PG TLS.

| Reference | Финальный attempt | DNS / policy HTTPS / normalizations | Сохранённый результат |
| --- | --- | --- | --- |
| `vardahei.tech` | 08 | 6 / 0 / 3 | partial, managed_runner; SPF/DMARC/TLS-RPT records и MTA-STS policy отсутствуют на момент наблюдения |
| `gmail.com` | 09 | 16 / 1 / 4 | partial, managed_runner; SPF/DMARC/TLS-RPT присутствуют, DMARC p=none/sp=quarantine, MTA-STS mode=enforce |

Это временные наблюдения, а не постоянная характеристика доменов. Gmail используется как публичный DNS/MTA-STS reference; network discovery, password attempts или проверка уязвимостей сервиса не выполняются. DNSSEC остаётся unsupported, DKIM не проверяется; `partial` не превращается в общий pass безопасности.

## Независимая сверка

`qualify_live_reference.py` не импортирует scanner library. Он сохраняет bounded `dig` answers, query/resolver/exit code и время наблюдения. Сначала используется Quad9, Cloudflare — fallback при недоступности. MTA-STS policy запрашивается отдельным `curl` к фиксированному well-known URL с проверкой сертификата, TLS≥1.2, public IP pinning, без proxy/redirect и с time/body limits. Публичные DNS answers и policy остаются в private lab evidence; в продукте сохраняются минимизированные факты.

Обе сверки прошли. Явно сравниваются presence SPF/DMARC/TLS-RPT, DMARC p/sp при наличии, наличие MTA-STS policy и её mode. Проверяется, что DNSSEC не заявлен observed. Полная SPF lookup/authorization expansion, синтаксическая validity всех записей, DMARC legacy percentage, полный MX matching и DNSSEC этим независимым observer не подтверждаются. Synthetic corpus остаётся отдельным доказательством этих ветвей и не подменяет live reference.

Шесть offline reference tests проверяют TXT chunks, различение нескольких записей, duplicate tags, отсутствие записей и обнаружение подмены presence/policy/mode/status/DNSSEC. Шесть packaging negatives прошли на текущем wrapper. Backend/contract sources и шесть ранее проверенных DLL не менялись; 706 unit/157 integration/48 contract — сохранённый предыдущий прогон. Portal соответствует отдельному accepted UI manifest.

## Артефакты и cleanup

Native bundle SHA-256: `796bfe54055da6fba9f5d81d231fedf7c17f96f4b0f4882188903ee3bef8b834`. Parser image прежний: `sha256:23071599c0dee78798b16b39420f96384eced1d16c120d147be9dcbb6ba49e28`. Изолированная build-source copy, текущие executed controller sources, minimized stored report/run/execution, независимые answers/policy/comparison и hashes — `.dev/external-checks-20261030/live-dns/`, `source-manifest.json`.

Attempt07 — исторический первый live Gmail: вложенный результат был верен, но outer wrapper ошибочно оставлял network=synthetic_only. Метка исправлена, финальные 08/09 повторены с network=live_dns_https. Хэши шести critical binary files на каждый bundle сверены с VPS, normalizer runtime не менялся. Финальные normalizer exit0, 31 соседний container сохранил baseline.

Cleanup независимо проверен после всех попыток: Host/runner processes=0, owned PG/rootless containers=0, sockets отсутствуют, user manager inactive, HMAC/DB credentials удалены. Lab identities/bundles/journals сохранены. Production managed approvals остаются выключенными. TLS/SSH/Nuclei, KEV/CI/Maester/reference OS, нагрузка 40 организаций/400 устройств, exact deployment/backup/restore/rollback и pilot acceptance ещё входят в полную цель.
