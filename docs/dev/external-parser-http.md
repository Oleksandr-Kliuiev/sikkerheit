# Отмена при активном native parser

30 октября 2026, рабочие исходники 0.3.3. Продолжение [recovery](external-normalizer-recovery.md) и [native Host](external-native-host.md). Проверен настоящий HTTP → JobRunner → Unix/HMAC → rootless parser путь на отдельной AMD64 VPS identity. Production deployment и approvals не менялись.

## Сценарии и результат

`NativeParserFaults.cs` создаёт отдельные organization/asset/profile/scope/run через настоящие endpoints. Root-only `native_parser_driver.py` подтверждает exact controller/image/container/cgroup и останавливает через pidfd/SIGSTOP только Python child. PID1 watchdog продолжает работать. Handshake гарантирует, что fault вводится до первого receipt: execution running, normalizations=1, DNS=0.

| Fault | Подтверждённый результат | Удаление parser container |
| --- | --- | --- |
| HTTP cancel | Worker прекращается, execution cancelled, report/provenance отсутствуют | 14,71 с |
| HTTP scope revoke | Worker прекращается, execution cancelled, report/provenance отсутствуют | 14,81 с |
| Потеря exact job lease через явную DB fault injection | Worker прекращается; execution остаётся running со старым lease и без report/provenance | 14,87 с |

Удаление проверяет отдельный controller через Engine API с границей 20 секунд. После него Host повторно читает БД: поздний output не закоммичен, нормализация не повторилась, DNS/policy counters остались нулевыми. `running` в lease case не объявляется терминальным успехом: reclaim и deadlines проверены отдельными предыдущими сценариями; временная БД этого корпуса затем удалена.

`native_engine_probe.py` содержит общий Engine client для этого корпуса и recovery harness. Сигналы адресуются проверенному Python child; Docker pause/cgroup freeze не используется. Тесты не добавляют fault endpoints в продукт и не меняют backend/contracts.

## Точные артефакты

Финальный native attempt06 прошёл все три случая; normalizer exit0, 31 соседний container сохранил ID/image/start/restart. Bundle SHA-256: `c02088598b7de43b6d0672319a96fbed6efae6c2687f27043c6d1c0c9dac3e1c`. Parser image: `sha256:23071599c0dee78798b16b39420f96384eced1d16c120d147be9dcbb6ba49e28`.

Evidence: `.dev/external-checks-20261030/parser-http/`. В `source/` сохранена отдельная точная build-source copy, в `executed-controller/` — действительно выполненные Python sources. Последний wrapper затем получил live mode; более новый рабочий файл не выдаётся за исполнявшийся в attempt06. Хэши шести critical binary files сверены с установленным native bundle; пять normalizer runtime files — с рабочими исходниками. Состав/результаты закреплены `source-manifest.json`.

Независимый cleanup после attempt06/08/09: Host/runner processes=0, owned PG/rootless containers=0, оба sockets отсутствуют, rootless user manager inactive, HMAC/DB credential files удалены. Lab identities, private ownership journals и bundles оставлены для дальнейшей квалификации. Новых Graph grants, изменений Atera или frozen package нет.

Это дополняет transport disconnect/SIGTERM/SIGKILL/restart и early reclaim; capacity, production deployment/backup/restore/rollback и клиентский pilot остаются отдельными требованиями. Следующий результат — [live DNS/HTTPS](external-live-dns.md).
