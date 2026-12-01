# Восстановление отдельного transport runner

30 октября 2026, рабочие исходники 0.3.3. Продолжение [TCP tunnel](external-transport-tunnel.md), [TLS adapter](external-tls-adapter.md) и [полного плана](security-tooling-integration-plan.md). Проверен журнал владения ресурсами и аварийный lifecycle отдельного qualification runner. Постоянные transport authority/lease/quotas и передача capability между Host/runner ещё не подключены.

## Владение ресурсами

[transport_state.py](../../tools/external_checks/transport_state.py) использует существующий private journal/lock механизм normalizer с отдельной схемой `sikkerheit-transport-owner-v1` и label `sikkerheit.transport.owned`. Исходная normalizer schema/label сохраняются; эти два вида журнала не могут восстанавливать ресурсы друг друга.

State directory принадлежит runner и имеет0700, journal/lock —0600. Lock исключает второй контроллер до любых Docker effects. Socket inode сначала записывается в journal через fsync/atomic replace, затем публикуется rename; создание контейнера разрешается только при удержанном owner lock и совпадении image/path/inode. Отдельный lock в экземпляре запрещает одновременные execute с одним owner.

Broker принимает optional owner; обычные прежние вызовы сохраняют поведение. Container создаётся с ранее записанным уникальным ownership label. Это позволяет найти результат create, даже если ответ потерян или контроллер погиб до записи container ID. Для cleanup/recovery проверяются label, exact image, UID65532, network=none, read-only root и отсутствие privileged. Более одного совпавшего container останавливает recovery без удаления.

Recovery сначала проверяет socket paths/inodes. Подменённый файл/socket сохраняется, удаление containers при такой неоднозначности не начинается. После проверки удаляется только записанный container, затем повторно проверяются и удаляются собственные socket inodes. Новый capability публикуется после этого. Terminal journal сохраняется для следующего восстановления.

Этот journal хранит владение ресурсами, а не разрешение на scan. Новый owner instance не должен создавать новый persistent deadline или возвращать connection/byte budget. Перед production activation остаются обязательными authenticated execution binding, fresh lease/scope checks, сохранённые reservations и отдельный Host/runner handoff.

## Native проверки

[qualify_transport_recovery.py](../../tools/external_checks/qualify_transport_recovery.py) запускает собственный loopback peer и driver под UID60050 на прежней изолированной rootless лаборатории. Root controller проверяет принадлежность child/cgroup и останавливает Python child внутри container через SIGSTOP; PID1 watchdog остаётся runnable. Затем посылает SIGTERM/SIGKILL только своему driver. Шесть сценариев прошли:

| Сценарий | Наблюдение |
| --- | --- |
| Штатное выполнение с durable owner | Echo совпал; собственные container/socket удалены |
| SIGTERM при frozen worker | Container/socket удалены примерно за0.22 секунды |
| SIGKILL SSH driver, independent watchdog, restart | Worker остановлен через35.06 секунды, exit137/OOM=false; restart удалил container/socket |
| SIGKILL TLS driver, independent watchdog, restart | Worker остановлен через95.04 секунды, exit137/OOM=false; restart удалил container/socket |
| Немедленный restart после SIGKILL | Работающий frozen worker удалён примерно за0.27 секунды, до watchdog |
| Обычный запуск после recovery | Новый echo завершился, cleanup прошёл |

Watchdog cases не создали qualification success result. Это fault injection в Python worker до результата, в том числе возможно до первого TCP effect; отдельное доказательство остановки зависшего bash/OpenSSL child во время настоящего TLS handshake этим corpus не заявляется. Rootless images неизменны: SSH `sha256:f730ef9af80a03d48ffdc3a97da034e9135ec3a6da3bd103b1efe04fb415cde8`, TLS `sha256:da2296142761d843b7f4e90414466e4cc8153ea66e0df7811c127f91a275f197`. Изменён внешний controller, а не эти ранее проверенные images.

Текущие64 целевых теста прошли на Mac и native Linux:16 ownership/state,14 TCP/Unix,15 normalizer service/authentication,19 TLS. Два прежних service test fixtures использовали только macOS path `/private/tmp`; путь исправлен на portable fallback `/tmp`. Первая native regression попытка с прежним path сохранена как failed, не как passed. На Mac socket tests запускаются вне sandbox; ограничение sandbox также не считается дефектом runner.

## Доказательства и границы

Source/image/controller/evidence hashes — `.dev/external-checks-20261030/transport-recovery/source-manifest.json`. Native corpus исполнялся из `transport-recovery-tools-01`; текущая unit regression — из `tools-02`. Их различия ограничены временными путями в двух test modules. Оба executed snapshots сохранены. Предыдущий TLS manifest остаётся историческим снимком своего этапа и не перезаписан новым controller code.

Независимая проверка06:25:56UTC повторно запустила только owned rootless engine для наблюдения, обнаружила0 containers и остановила manager. UID60050/60051 processes0, private broker sockets отсутствуют, engine/normalizer sockets отсутствуют, manager inactive.31 соседний rootful container сохранил ID/image/start/restart на всём этом этапе. Backend/контракты/Portal, production approvals, Entra/Atera и frozen package не менялись; deploy приложения не выполнялся.

Следующий обязательный шаг — production transport authority/session и persistent connection/byte/time reservations с exact lease/reclaim/cancel fencing, затем Host/runner capability handoff и TLS/SSH controls/findings/immutable reports с capability gaps. Crash matrix при таком handoff и при фактически активном scanner subprocess, остальные Nuclei/KEV/CI/Maester/reference OS этапы, capacity и deployment/backup/restore/rollback/pilots остаются открытыми.
