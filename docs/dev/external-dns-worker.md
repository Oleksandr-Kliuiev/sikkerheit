# Изолированный DNS-парсер

Состояние на 29 октября 2026 года: реализована и локально квалифицирована парсерная часть первого внешнего адаптера. Текущее API имеет 23 операции и работает без M365 connection. [DNS/HTTPS broker и authenticated Unix service](external-dns-broker.md), persistent budgets/jobs/leases и [managed intake/API/worker](external-managed-execution.md) подключены с default disabled и проверены с синтетическими inputs. Добавлены дополнительные SPF/DMARC policy facts; независимые Assessment controls/subjects, UI и явные расписания уже добавлены следующими этапами, native full qualification ещё нужна. Это продолжение [полного плана](security-tooling-integration-plan.md), [прогресс](security-tooling-progress.md); наличие image не даёт допуска к клиентскому запуску.

## Компоненты и фиксация

- [checkdmarc 6.0.4](https://pypi.org/project/checkdmarc/6.0.4/) — Apache-2.0, wheel SHA-256 `5b17606aea365bbc52498b3e1c2705d3fdcd6ef5c8952b7fcab3bd61dc428bc2`.
- Python 3.13.18 slim-bookworm; OCI index `sha256:281d39ff02e3b389401586134ff9e6572954687822a58055ec07a60ded4e0b7f`. Во время client job изменяемые tags не используются и image не скачивается: execute сначала требует локальный immutable image ID.
- 27 пакетов зафиксированы в tools/external_checks/locks/requirements-{arm64,amd64}.lock: одинаковые версии, отдельные hashes platform wheels. Проверка --require-hashes и установка --no-index --only-binary исключают зависимость сборки от нового latest и выполнение sdist build hooks.
- Версии, объявленные лицензии и hashes notice files — licenses-{arm64,amd64}.json. Набор: Apache-2.0, MIT/MIT-0, BSD-3-Clause, ISC, MPL-2.0, PSF-2.0 и соответствующие dual licenses. Лицензии остаются внутри установленных distributions; в wheel dnspython 2.9.0 текст отсутствует, поэтому добавлен неизменённый [ISC notice из официального тега](https://raw.githubusercontent.com/rthalley/dnspython/v2.9.0/LICENSE), SHA-256 `c3ea3ff5654b329c19d3bc5f7481af623c3dded4a6145585499f843ad3d741cd`.
- Кандидаты и runtime budgets — tools/external_checks/candidates.json. managedExecutionApproved=false; Host этот файл пока не использует для запуска. Offline artifact export/load, native AMD64 parser и managed coordinator проверены в [отдельной lab](external-native-lab.md); full HTTP/job/DB/cancel/restart и exact deployment остаются gates.

| Платформа | Проверенный image ID | Среда |
| --- | --- | --- |
| linux/arm64 | sha256:6185add8855bfa3a872fad56ee04cc016f275d1d899d350ba6229ff38880d903 | Docker Desktop, нативный ARM64 |
| linux/amd64 | sha256:23071599c0dee78798b16b39420f96384eced1d16c120d147be9dcbb6ba49e28 | Docker Desktop, эмуляция AMD64 |

## Граница исполнения

Worker tools/external_checks/dns_adapter получает один закрытый JSON через stdin. Вход содержит canonical ASCII domain, явные checks и DNS wire snapshots; MTA-STS policy передаётся отдельно. Вход не содержит organizationId, staff/tenant identity, Graph/RMM keys или произвольного URL. Bytes ≤1 MiB, depth ≤12, до 256 DNS rows; question/name/type/class/QR/opcode и отсутствие truncation проверяются, duplicate keys/rows/checks отклоняются. Policy ≤64 KiB. Один процесс обслуживает один запрос; DNS cache очищается для его snapshot context.

SnapshotResolver не открывает sockets. Недостающие вопросы возвращаются как needs_input; checks тогда пусты, ошибочная отрицательная оценка из неполного snapshot не выдаётся. Broker выполняет только типизированные DNS вопросы через фиксированный resolver и чтение единственного разрешённого MTA-STS URL с IP pinning/redirect checks и обязательным persistent authority/budget interface. Tool container остаётся без сети.

containers.py создаёт только собственные контейнеры с уникальным ownership label: network=none, user=65532:65532, rootfs read-only, cap-drop ALL, no-new-privileges, default seccomp, 256 MiB без swap, 0.5 CPU, 32 PID, nofile 64, /tmp tmpfs 16 MiB с nosuid/nodev/noexec. Граница процесса ограничивает суммарный stdout/stderr до 1 MiB и deadline; stdin передаётся без блокирующего ожидания чтения. finally удаляет собственный контейнер, включая неизвестный исход create по уникальному label. Docker daemon и соседние контейнеры не меняются. Image entrypoint дополнительно ограничен независимым timeout --signal=KILL 20s; controller instance имеет отдельную метку владения.

CLI остаётся qualification harness. Отдельный Unix normalizer service и .NET client реализованы: managed startup требует rootless daemon, qualification mode не принимается клиентом по умолчанию. Для production ещё нужны native runner qualification и deployment; основной web/jobs процесс не должен получать общий privileged Docker socket. Scope expiry/revoke, organization disable, lease fencing/cancel и отсутствие повторных сетевых probes после потери lease должны проверяться отдельным слоем.

## Семантика фактов

Вызываются отдельные [публичные parser API checkdmarc](https://domainaware.github.io/checkdmarc/api.html). Общий check_domains с MX/BIMI и сетевыми загрузками не вызывается. Raw records, report addresses, IP lists, response bodies и scanner assessments не выходят в normalized facts.

- SPF valid означает валидность разбора, allAction — протокольное действие завершающего механизма с учётом разобранного redirect; это не pass/fail Sikkerheit. Например, +all синтаксически valid=true и allAction=pass. Дополнительный authorization анализирует valid AST закреплённой библиотеки по [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208.html): lower/upper pass sets, порядок и квалификаторы, вложенные include/redirect, ip4/ip6, A/MX dual CIDR, static exists. После объединения диапазонов наружу выходят только минимальные CIDR prefix lengths для гарантированно разрешённого множества, без IP/records. /0 означает всё семейство. complete=true с null prefix означает пустое множество; complete=false с null не доказывает отсутствие разрешений. Dynamic macros/ptr и возможная ошибка child не дают фиктивной полноты; поздний +all после uncertain include не становится гарантированным разрешением. Есть пределы 2048 обработанных terms суммарно по двум семействам, 4096 диапазонов, depth 32; превышение даёт incomplete. Это статический разбор snapshot, собственная оценка безопасности ещё нужна.
- DMARC policy отражает нормализованную запрошенную политику для target с учётом sp/np и t=y по [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html); это не подтверждение поведения получателей. legacyPercentage отдельно сохраняет pct из выбранного record по [прежнему RFC 7489](https://www.rfc-editor.org/rfc/rfc7489.html#section-6.3): default 100 при отсутствии, значение 0–100 либо valid=false/value=null при некорректном tag. RFC 9989 validity не подменяется legacy sampling validity. Это не полная эмуляция всех прежних receivers. Оба новых факта optional для совместимости со старыми receipts; отсутствие новых полей не доказывает безопасную политику.
- В 6.0.4 courtesy TXT query apex с NXDOMAIN прерывает parent discovery. DmarcDiscoveryResolver позволяет публичному API продолжить исходный полный tree walk, сохраняя raw NXDOMAIN для выбора np. Проверены и промежуточный parent с другим sp, и Organizational Domain; DNS response не переписывается.
- MTA-STS требует валидный TXT, отдельно полученную policy, разбор и покрытие MX patterns. Отсутствие MX даёт valid=null; timeout/ошибка сети не становятся malformed/missing policy. Прямых MX connections нет.
- DNSSEC пока unsupported: ни флаг AD, ни локальный digest не превращаются в доказательство полной цепочки доверия. DKIM этот профиль не проверяет.
- Профиль, состоящий только из skipped/unsupported, может завершиться partial с executed=0 и complete=false; выдуманный tool error для такого исхода не требуется. HTTP intake по-прежнему назначает только operator_provided.

## Воспроизведение

Для первого получения wheels нужен сетевой packaging шаг только к публичному PyPI. Запускать в отдельном каталоге, используя нужную архитектуру и существующий pinned base image:

```bash
scanner_arch=amd64
mkdir -p ".dev/external-wheels/$scanner_arch"
docker run --rm --platform "linux/$scanner_arch" \
  --mount "type=bind,src=$PWD/tools/external_checks/locks,dst=/locks,readonly" \
  --mount "type=bind,src=$PWD/.dev/external-wheels/$scanner_arch,dst=/wheels" \
  python@sha256:281d39ff02e3b389401586134ff9e6572954687822a58055ec07a60ded4e0b7f \
  python -m pip download --require-hashes --only-binary=:all: --index-url https://pypi.org/simple \
  --dest /wheels -r "/locks/requirements-$scanner_arch.lock"
```

Проверить lock, подготовить **новый** build context, собрать offline. Stage/tag выбирать уникальные; после сборки image ID читать через docker image inspect и передавать qualify_dns как sha256:…:

```bash
python3 -I tools/external_checks/lock_wheels.py --wheels .dev/external-wheels/amd64 --architecture amd64 --output tools/external_checks/locks --check
python3 -I tools/external_checks/prepare_build.py --wheels .dev/external-wheels/amd64 --architecture amd64 --output .dev/dns-build-amd64
docker build --network none --platform linux/amd64 --file .dev/dns-build-amd64/Checkdmarc.Dockerfile --tag sikkerheit-dns:qualification .dev/dns-build-amd64
python3 -I tools/external_checks/qualify_dns.py --image sha256:ACTUAL_IMAGE_ID --output .dev/dns-qualification-amd64
python3 -I tools/external_checks/tests/test_containers.py
```

## Проверенное состояние

На каждой архитектуре: 31 real-library/packaging case без skips; прежний corpus дополнен SPF include/redirect/qualifiers, union/difference, A/MX dual CIDR и exists, dynamic child failure/bounds и analysis budget, DMARC pct/default/invalid/inherited. Независимый address-by-address oracle сверяет 24 SPF policies × 256 IPv4 addresses с результатом диапазонного анализа. Exact installed versions/notice hashes/worker bytes проверены. Активные probes подтвердили UID/caps/seccomp, реальные cgroup limits, read-only payload, блокировку public/metadata IPv4/IPv6 и direct execution с /tmp. Проверен независимый watchdog: timeout завершает процесс через SIGKILL. Положительный контроль проверяет читаемый корректный shell script; noexec запрещает прямое исполнение, а не чтение файла интерпретатором. Под эмуляцией отказ direct exec приходит exit 127 вместо EACCES, marker не исполняется; mount flags проверены.

Ресурсные значения актуального корпуса сохранены в result.json/resources; это измерение конкретного небольшого запуска, не capacity benchmark. Это небольшой hermetic corpus, не capacity proof для 40 клиентов. Четыре host subprocess tests проверяют backpressure stdin, deadline, общий output budget и exit/streams. Private evidence: .dev/external-checks-20261029/checkdmarc-linux/qualification-arm64-08 и qualification-amd64-05; build-arm64-07 и build-amd64-05 inputs рядом. Прежние fixtures/probes сохранены, актуальны только указанные прогоны.

DNS controls/subjects с происхождением, freshness и scope-aware findings, UI/i18n, immutable report snapshots и явные расписания реализованы следующими этапами — см. [текущий журнал](security-tooling-progress.md). Следующий результат полной цели: native full qualification, load/exact deployment и реальные согласованные pilots. DNSSEC, provider-specific restore и native AMD64 VPS не считаются закрытыми этим corpus.
