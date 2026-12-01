# Изолированный TCP-канал TLS/SSH

30 октября 2026, рабочие исходники 0.3.3. Продолжение [SSH adapter](external-ssh-adapter.md) и [полного плана](security-tooling-integration-plan.md). Реализована и native проверена сетевая граница отдельного qualification runner. Подключение к постоянным Host authority/lease/budgets, managed receipt и production deployment ещё требуется.

## Как ограничивается назначение

```mermaid
flowchart LR
    subgraph Container["Rootless container, network=none, UID65532"]
        Scanner["Фиксированный scanner"] --> Relay["TCP loopback relay"]
    end
    Relay --> Capability["Один смонтированный Unix socket"]
    Capability --> Broker["Per-job broker вне контейнера"]
    Broker --> Endpoint["Один закреплённый IP:port"]
    Authority["Обязательные authority/reservation hooks"] --> Broker
```

`transport_tunnel/broker.py` получает immutable numeric `Endpoint` и `Limits` от доверенного caller. На wire нет команд выбора hostname, IP, port или proxy destination: каждый новый Unix connection соединяется с тем же endpoint. Payload `CONNECT другой-IP:port` остаётся данными для первоначального сервиса. DNS resolution внутри broker отсутствует; фактический connected peer сверяется с закреплённым адресом/портом.

Default endpoint допускает только консервативный public unicast. Исключены private/link-local/metadata/multicast/reserved, mapped/scoped IPv6 и специальные диапазоны Host, включая protocol assignments, 6to4 и documentation. Явный `qualification_loopback=True` разрешает только 127.0.0.1/::1 для собственных fixtures; это не внутренний production scope и не разрешение на произвольный LAN.

`transport_tunnel/relay.py` слушает только TCP127.0.0.1 внутри network-none контейнера и передаёт bytes в один фиксированный mounted Unix socket. Сам scanner может подключиться к этому socket напрямую, но получит тот же endpoint и те же broker limits. Остальных host sockets/directories в контейнере нет.

## Владение, лимиты и завершение

Broker требует собственный directory0700, не принимает существующий path/symlink и удаляет только свой совпавший socket inode. Для container capability socket имеет mode0666 внутри owner-only parent: это позволяет mapped UID65532 использовать единственный явно смонтированный файл. На хосте другой UID не проходит через parent; настоящий отказ nobody проверен в каждом native case. Это лаборатория, где broker и rootless daemon работают как UID60050. Передача capability между production Host UID и runner UID отдельно ещё не реализована.

Authority и reservation callbacks обязательны, разрешение требует точного True; ошибки закрывают канал и не отражают содержимое исключения. Fresh check выполняется перед reservation/connect, после connect, при forwarding и в accept monitor. Проверки и callback должны быть bounded; текущая лаборатория использует синхронные локальные callbacks. Это не доказательство производственного DB fencing.

Стандартные лимиты экземпляра: 30 секунд общего deadline, 32 connection attempts, concurrent2, 1 MiB на соединение и8 MiB суммарно по обоим направлениям, idle3 секунды. Допустимые верхние границы закрыты. Reservation вызывается до TCP effect; локальные counters не возвращаются после отказа/завершения. Half-close сохраняется; backpressure buffers ограничены. Отзыв authority, deadline или общий byte limit прекращают активные потоки. Первый наблюдатель deadline устанавливает stopped синхронно.

Эти counters принадлежат экземпляру broker. Новый экземпляр без persistent authority не сохраняет budget старого: retry/reclaim/restart ещё требуют интеграции с execution/organization budget tables. Нельзя объявлять этот prototype готовой заменой ранее реализованного persistent DNS execution core.

`transport_container.py` допускает только owned non-root rootless Unix daemon. Проверяет immutable image, network=none, user65532, read-only root, capsALL dropped/no-new-privileges/seccomp, 256 MiB RAM+swap, CPU0.5, pids32 и единственный read-only bind socket. `/tmp` —16 MiB noexec/nosuid/nodev, nofile64. Cleanup удаляет только container с точным image/unique ownership label. Image содержит отдельный35-second watchdog; его самостоятельный SIGKILL/orphan corpus для нового transport runtime ещё требуется.

## Проверенные результаты

Финальный native attempt05 прошёл семь случаев:

| Случай | Доказательство |
| --- | --- |
| Echo и подмена destination в payload | Bytes вернулись от закреплённого peer; отдельный canary endpoint получил0 соединений |
| Connection budget1 | Первое соединение прошло; второе закрыто до нового reservation/TCP effect; remote/reservation counts1 |
| Byte cap4 | Ни одного payload byte не переслано; channel закрыт, counters0, error recorded |
| Authority revoke | Активный канал закрылся, active0; новых эффектов нет |
| Global deadline2 секунды | Канал закрылся по сроку broker, раньше relay idle; deadline не продлевался |
| Weak SSH fixture через relay/broker | Actual ssh-audit exit3, weakAlgorithmCount4/RSA2048; два TCP connections, два reservation hooks |
| Current SSH fixture через relay/broker | Actual exit0, weakAlgorithmCount0/key size null; один TCP connection/reservation |

Во всех семи контейнерах настоящие direct TCP attempts к public IPv4/IPv6, двум metadata addresses, Docker gateway и loopback хоста были недоступны. Проверены UID/caps/no-new-privileges/seccomp/read-only root и отсутствие Docker socket. SSH stress/rate methods защищены qualification guard и не вызывались. Это собственные loopback fixtures без клиентских паролей или внешних scans.

14 реальных TCP/Unix tests прошли на Mac и native Linux: half-close/backpressure, bytes/connections/concurrency/idle/global deadline, второй connection без продления срока, authority/reservation negatives, адресные ограничения, private paths и сохранение чужого replacement inode. Ещё11 SSH adapter negatives прошли; два actual tunnel SSH результата соответствуют действующему OpenAPI по стандартному JSON Schema validator. Backend/контракты не менялись.

Дополнительный C# oracle вызывает реальный `ExternalNetwork.IsPublicUnicast` из прежней проверенной Host DLL. На23 133 детерминированных random/prefix-boundary IPv4/IPv6 cases Python broker совпал с Host; false allow0, stricter deny0 на этом corpus. Это проверка перечисленных и выбранных случайных значений, не формальное доказательство всех IP addresses. Host DLL SHA `bd661acba4b1816f6318f2cdd15fe25a6549892e645a2529f4530603c397608f`.

## Артефакты и границы допуска

Native image ID: `sha256:f730ef9af80a03d48ffdc3a97da034e9135ec3a6da3bd103b1efe04fb415cde8`; config digest `sha256:26128e80ccf55f6c391d29fbce58b3741e6fde9e62bac6a3327d305658e23970`. Export archive SHA `ce2a48b566e235693c73317a0e08059f282a43df5829530dba2b077bfeffdba0`. Source/binary/image/evidence manifest — `.dev/external-checks-20261030/transport-tunnel/source-manifest.json`; final results и executed source snapshots — `native-05/`, immutable build context — `build-context-04/`.

Ранние попытки сохранены отдельно:01 остановилась на неверном использовании config digest как image ID;02 выявила конкурирующий relay idle в deadline harness;03 прошла исходный corpus до усиления IP-policy/deadline state;04 остановилась до контейнеров из-за прав чтения нового archive. Финальный05 использует текущие code/image и не учитывает эти отказы как passed. Native image ID берётся из digest export index, а не из config digest.

Независимый final cleanup подтвердил: UID60050/60051 processes0, rootless containers0, broker/normalizer/engine sockets отсутствуют, own sshd listeners/master processes и временные host keys отсутствуют, rootless manager inactive.31 соседний container сохранил ID/image/start/restart. Lab identities, artifacts и minimized evidence оставлены. Production app/approvals, Entra/Atera и frozen package не менялись.

[TLS/HTTPS/STARTTLS adapter и fixtures](external-tls-adapter.md) реализованы и проверены следующим этапом. Следующая работа: production Host/runner capability handoff, authenticated job/session binding, persistent connection/byte quotas и exact lease cancellation/recovery; transport crash/watchdog acceptance, controls/findings/immutable reports. Остальные Nuclei/KEV/CI/Maester/reference OS, capacity40/400, exact deployment/backup/restore/rollback и клиентские pilots остаются в полной цели.
