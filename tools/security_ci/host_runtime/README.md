# Actual Host image: локальная квалификация

`run.py` запускает неизменённый image entrypoint `dotnet Sikkerheit.Host.dll` от UID1654 на read-only rootfs. Harness использует только явно выбранный local `desktop-linux` Docker context с Unix endpoint, локальные exact image IDs, собственную internal network, labels/names и volumes. Новые образы не скачиваются. PostgreSQL — точный образ из `infra/vps/compose.yml`, его загружают заранее. PostgreSQL и Host не публикуют Docker ports: Docker Desktop не публикует их из internal network. Локальный listener на случайном `127.0.0.1` port через bounded stdio relay/`docker exec` существующего BusyBox `nc` передаёт TLS в закреплённый IP собственного Host:8443. TLS завершается только в Host; сертификат проверяют реальные HTTPS clients. External DNS/egress, Production/VPS configuration, Entra, S3 и клиентские адреса не используются.

Проверяются actual `migrate` и его повтор, отказ incomplete managed configuration, запуск в `Testing` с managed disabled, HTTPS development login/CSRF, две synthetic организации, новая policy revision с WIN-025 assessed, реальный report job, FORCE RLS и cross-organization report denial. BCL helper добавляет подписанные Windows enrollment/session и session-bound scan. Он передаётся через `--agent-helper`; enrollment secret передаётся только по stdin. Независимые SQL assertions проверяют правильную организацию/device/platform, один full batch после двух posts, exact payload SHA/sequence и collected/unavailable IDs. Полный сценарий требует хотя бы одно critical WIN-025 finding и связанный history event.

После остановки Host создаётся настоящий custom-format `pg_dump`. Он восстанавливается через `pg_restore` в отдельный новый PostgreSQL с теми же restricted roles. Проверяются migration hashes и fingerprints бизнес-строк, включая device/observation/assessment/finding/finding_event/scan batch/report. Новый Host получает пустой files volume: report должен восстановиться из immutable DB snapshot с прежним SHA. Затем реальные PostgreSQL restart и Host restart должны сохранить тот же business fingerprint, authenticated API access и bytes отчёта.

Пример финального запуска:

```bash
python3 tools/security_ci/host_runtime/run.py \
  --image sha256:EXACT_FINAL_IMAGE \
  --candidate-record .dev/security-ci-20261030/host-candidate-build-NN/candidate.json \
  --work .dev/security-ci-20261030/host-runtime-final-NN \
  --agent-helper /absolute/path/to/HostRuntimeAgent.dll \
  --dotnet /absolute/path/to/dotnet --final
```

`--final` требует matching candidate record; предварительный образ не становится финальным proof. Общее время ограничено300секундами, cleanup имеет отдельные process bounds. Результат и private synthetic diagnostics остаются в новом `--work`. Raw dump, secrets и private certificate не включаются в proof. `finally` удаляет только recorded resources с точными labels/image identity и private certificate/key. Все постоянные neighboring containers защищены строгим сравнением ID/image/start/restart; изменение ранее распознанных `org.testcontainers=true` ресурсов другого локального теста отмечается отдельно. `originalNeighborsUnchanged` не подменяется в таком случае на true; protected neighbors остаются строгим gate. Новая чужая activity также отмечается отдельно. Relay counters разделяют normal EOF, readiness retry, intentional cancellation, peer disconnect и unexpected forwarding error; последний блокирует proof. Успех business HTTP проверяется независимо точными status/receipt/SQL assertions.

Финальный enriched actual-image прогон05 на image `sha256:7765c883e7a5f43c85e9b3faaa0590707a804bb8c476cd7c803833cc252fa4c4` прошёл; SHA результата `00e3fd179f749fc16822f198bbf87e5621a55a4038d0748d459e68d4d1c6d3d6`. Шесть executed Python sources сохранены в `.dev/security-ci-20261030/host-runtime-final-05/harness-source/`. Сводный proof — `.dev/security-ci-20261030/host-runtime-final-05-proof.json`: actual dump224687bytes,22 migration rows,34 observations/assessments,1 critical finding и1 opened event сохранились; исходные22 neighbors не изменились, own resources/key files отсутствуют. Более ранний04 проверял пустые finding/history tables и не заменяет enriched05. Все предыдущие image/harness failures сохранены отдельно.

Этот тест подтверждает локальный database-only backup/restore и Testing availability. Он не заменяет Production `/ready`, immutable offsite/WORM storage, security-log restore replay, Entra consent/MFA, сетевую/нативную Windows квалификацию или настоящий disaster recovery.
