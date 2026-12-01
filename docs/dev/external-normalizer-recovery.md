# Восстановление normalizer и ранний reclaim

30 октября 2026, рабочие исходники 0.3.3. Продолжение [native Host](external-native-host.md) и [полного плана](security-tooling-integration-plan.md). Изменён runtime normalizer; HTTP API, контракты, Graph grants и production approvals прежние.

## Durable ownership

`normalizer_state.py` добавляет private directory 0700, lock/journal 0600 и неблокирующий эксклюзивный flock. Directory и regular files должны принадлежать service UID; symlink/FIFO/group/other access отвергаются. Повреждённый/неизвестный journal или другой endpoint не разрешают cleanup. Второй процесс не получает lock и не трогает активный экземпляр.

Journal хранит только schema version, controller UUID, exact images, endpoint и socket device/inode/temporary path. В нём нет HMAC key, credentials, DNS snapshots, scope или job tokens. Запись atomic replace + fsync file/directory. Сначала socket связывается с временным именем в том же защищённом directory, затем inode попадает в durable journal, затем atomic rename публикует endpoint. После crash до/после rename восстанавливается только совпавший inode.

`normalizer_service.py` принимает `--state /PRIVATE/PERSISTENT/DIRECTORY`; по умолчанию это `.normalizer-state` рядом с private config. Для разных сервисов нужны разные private state directories. State должен переживать restart процесса/контейнера; нельзя располагать его в общем writable каталоге или удалять ради обхода failed ownership check. Изменение endpoint требует отдельного проверенного переноса/state. Старт без доказательства владения существующим socket остаётся запрещённым.

Перед публикацией нового endpoint controller ищет не более одного container с **предыдущим записанным** controller label. Проверяет exact ID/image/user65532, network=none, read-only и отсутствие privileged, затем удаляет только этот orphan. Другой image/label, неоднозначное множество или неизвестный socket inode дают отказ. Blanket prune/cleanup соседних controller instances отсутствует. Правила HMAC/replay/budget не ослаблены: journal отвечает за OS ownership и не делает process-local nonce cache постоянной exactly-once гарантией.

## Native failure matrix

`qualify_normalizer_recovery.py` работает root только на отдельной согласованной лаборатории и запускает managed service под UID60050. Для контролируемой задержки через pidfd/SIGSTOP останавливается только Python child внутри точного owned container. PID1 `timeout --signal=KILL 20s` продолжает исполняться; cgroup/Docker pause не используется. Container/image/controller/cgroup проверяются до сигнала. Сеть parser=none; вход только synthetic example.test.

Пять проверенных случаев:

1. Настоящий managed receipt проверен по request/output hashes и HMAC.
2. Клиент разрывает Unix connection при активном parser. Результат не становится receipt, controller deadline и отдельный cleanup ограничивают container; сервис принимает следующий корректный запрос. Весь сценарий disconnect/cleanup/следующий receipt занял 16,44 с; отдельно проверено, что удаление container укладывается в 20 с (15-second execution deadline + bounded cleanup).
3. SIGTERM при активном parser: штатный exit0, container/socket удалены.
4. SIGKILL normalizer: оставшийся независимый watchdog завершает parser с exit137 за 20,04 с. Restart удаляет записанный stopped orphan и stale socket, следующий receipt валиден. Отдельное восстановление/receipt — 1,84 с.
5. Немедленный restart после SIGKILL при ещё работающем parser удаляет live orphan и восстанавливает receipt за 1,76 с. Предыдущие controller containers не остаются.

Attempt04 — финальный; ранние попытки выявили ошибки самого harness: PATH без runuser и чтение `/proc` до подтверждения асинхронного SIGSTOP. Они исправлены без замены parser image или weakening runtime guards. Watchdog/restart timings разделены. Evidence — `.dev/external-checks-20261030/normalizer-recovery/`, source/binary/runtime hashes — `source-manifest.json`.

## Native early reclaim

NativeHostProbe получил `prepare-early`/`resume-early`; native_host_lab — `--scenario early` и явный `--normalizer-runtime`. Первый Host проходит реальный parser round и блокируется на synthetic network wait. Controller останавливает точный дочерний Host PID/UID60051 через SIGKILL. Новый Host меняет только job lease для fault injection, не execution deadline/startedAt/budgets, и reclaim завершается **до** исходного deadline с partial/managed_runner.

Native attempt04 подтвердил сохранность startedAt/deadline, накопленных execution counters и суммы organization budget rows. Normalizations выросли с 1 до 5 (четыре новых rounds), DNS/policy увеличились только на новые эффекты; start budget не заряжается повторно. Это не rollback counters или выдача нового 90-second окна. Положительный partial по-прежнему не означает полный pass: DNSSEC unsupported, DKIM not_checked.

## Воспроизведение и границы

Runtime входит в offline scanner artifact вместе с `normalizer_state.py`; старый bundle без этого module не является новым runtime. Expected manifest digest передаётся отдельно. New runtime проверяется auth/framing/private files, ownership negatives, artifact import dependency check и native corpus. Оригинальные Host/Contracts источники не менялись; backend tests прошлого этапа не объявляются новым прогоном.

Native Host full regression attempt05 на новом runtime прошёл: прежние семь HTTPS/job/БД/cancel/revoke/lease cases и Host restart после deadline. Parser failure matrix использует настоящий Unix/HMAC/parser. Следующим этапом проверены [HTTP cancel/revoke и DB lease loss при активном parser](external-parser-http.md), затем [live DNS/HTTPS с независимой сверкой](external-live-dns.md). Capacity, exact deployment/backup/restore/rollback, остальные adapters/источники и client pilots остаются частью полной цели. Production approvals не включаются из-за одного успешного лабораторного корпуса.
