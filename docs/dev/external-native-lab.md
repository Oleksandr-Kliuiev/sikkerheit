# Native rootless лаборатория внешних проверок

30 октября 2026, рабочие исходники 0.3.3. Продолжение [DNS broker](external-dns-broker.md), [расписаний](external-schedules.md) и [полного плана](security-tooling-integration-plan.md). Это квалификация parser/coordinator на согласованном Linux AMD64 VPS, без deployment приложения и без клиентских probes.

## Границы лаборатории

`tools/external_checks/native_lab_bootstrap.py` создаёт отдельную locked/nologin identity `sikkerheit-scanlab`, UID/GID 60050. Проверяется отсутствие числовой identity в passwd/group и среди UID/GID всех текущих процессов: rootful containers могут использовать UID без host passwd entry. Subuid/subgid выделяются отдельно без пересечения зарегистрированных диапазонов. Docker socket доступен только этой identity. Host app Docker API не получает.

Используются уже установленные Docker/rootless extras 29.8.1. Добавлены только distro prerequisites `uidmap`/`libsubid5` 1:4.17.4-2ubuntu3, без upgrades/recommended packages и перезапуска соседних services. `user@60050` имеет отдельный drop-in с MemoryMax=2 GiB, CPUQuota=100%, TasksMax=512 и delegation cpu/cpuset/io/memory/pids. Общие user@ defaults, rootful daemon, proxy, firewall, sysctl, Entra и Atera не меняются.

Rootless user unit не имеет Install target; lingering не включается. RootlessKit использует network=none без detached netns, dockerd — bridge=none/iptables=false/ip6tables=false. Offline image load не требует registry network. Parser по-прежнему network=none, UID 65532, caps=0, no-new-privileges, seccomp, read-only, noexec tmpfs, 256 MiB/0.5 CPU/32 PID.

AppArmor у rootless Docker [не поддерживается](https://docs.docker.com/engine/security/rootless/troubleshoot/#known-limitations). Controller задаёт apparmor=unconfined только после определения rootless daemon с Linux/cgroup v2/systemd и проверяет effective profile; rootful path эту настройку не получает. Остальные ограничения проверяются внутри реального контейнера. Это не AppArmor qualification. Cgroup requirements соответствуют [Docker resource limits](https://docs.docker.com/engine/security/rootless/tips/#limiting-resources).

## Offline artifact

`scanner_artifact.py export` принимает architecture и build-inputs существующего кандидата. Он сверяет pinned build/image identity, сохраняет exact image и runtime protocol/controller вместе с requirements/licenses/candidate metadata. Import использует отдельный доверенный verifier и ожидаемый SHA-256 manifest, переданный независимо от bundle.

`verify` проверяет closed manifest, duplicate keys, фиксированный набор files, SHA-256 каждого файла, image/build/locks binding; symlinks, missing/extra/modified files отклоняются. `load` сначала выполняет verify, затем требует native rootless/cgroup v2/systemd, выполняет offline Docker load и повторно сверяет image ID/platform/entrypoint. Profile activation и Host approvals не меняются.

Текущий AMD64 image: `sha256:23071599c0dee78798b16b39420f96384eced1d16c120d147be9dcbb6ba49e28`. Успешный artifact revision 03: manifest SHA-256 `749212ce6af118676e2dda8ab4da565b57080555cede3147f12f530c97096a4b`. Scanner image bytes прежние; изменён rootless controller. Artifact не подписан третьей стороной: доверие к ожидаемому digest и исходному verifier обязательно.

## Воспроизведение

Подготовка выполняется root только на выбранной лаборатории; скрипт не является production installer:

```bash
python3 -I native_lab_bootstrap.py prepare --install-uidmap
```

Последующий `start` завершает собственную partial preparation или запускает сохранённую лабораторию. `status` читает собственную identity и baseline, `stop` останавливает только её user manager. Не выполнять prepare на произвольном клиентском сервере.

Экспорт — на packaging машине с существующим exact image и build context:

```bash
python3 -I tools/external_checks/scanner_artifact.py export \
  --architecture amd64 --build-inputs /ABSOLUTE/BUILD/build-inputs.json \
  --output /ABSOLUTE/NEW/artifact
```

Передать bundle по согласованному SSH, проверить его независимым verifier с `--expected-manifest-sha256`, затем `load` под lab UID с явным DOCKER_HOST. Qualification tools/tests передаются отдельно с проверяемыми hashes; произвольный код из непроверенного bundle не запускать.

`qualify_dns.py --image sha256:… --output NEW` запускает parser corpus и isolation probes. `qualify_coordinator.py --managed --probe /ABSOLUTE/QualificationProbe --image sha256:… --output NEW` запускает self-contained Linux C# executable, настоящий managed normalizer и exact scanner. При framework-dependent probe передать также `--dotnet`. Managed mode не использует qualification flag/receipt bypass. Сеть и authority этого coordinator остаются синтетическими, поэтому это не HTTP/job/DB acceptance.

## Доказательства и остаток

Evidence — `.dev/external-checks-20261029/native-rootless-lab/`, source/binary/artifact hashes — `source-manifest.json`. Срез UID 60050 является финальным; первоначальные результаты UID 1000 и неуспешные попытки сохранены только для диагностики. Первоначальный UID совпал с уже работающими rootful container processes; их cgroups проверены, сигналы им не отправлялись. Удалена только созданная disposable account definition; её home/state архивированы отдельно. Повтор выполняется под явно свободной identity.

[Native Host](external-native-host.md) следующим этапом проверил separate UID/socket permissions, HTTPS→job→lease→scanner→БД, cancel/revoke и Host restart после deadline. Остаются normalizer disconnect/SIGKILL/restart во время parser, early reclaim, независимая live DNS/HTTPS сверка, capacity, exact deployment/backup/restore/rollback и client pilots. Native parser/coordinator доказательства не закрывают эти пункты и не включают managed approvals.
