# Linux: ACL и запуск локального мастера

Рабочие исходники 2026-10-25. Linux-ветка локального password audit проверяет ACL открытого файла и контекст пользовательского терминала. Сервер, установленная служба агента и browser/vault API этим механизмом не используются. [Общий мастер](password-audit-session.md), [протокол](../reports/2026-10-25-password-audit-linux.md).

## Запуск от пользователя

Открыть обычный терминал целевого пользователя, перейти в рабочую копию проекта и запустить в foreground:

```bash
sh tools/password_audit/run-linux.sh \
  --organization-id 00000000-0000-4000-8000-000000000001 \
  --language nb
```

UUID — пример; техник берёт точный ID клиента из портала. Python3.10+, POSIX shell и системная libc уже должны быть доступны. Wrapper устанавливает `umask077` и выполняет Python с `-I` в том же сеансе. Он не запускает sudo, не переключает пользователя и не создаёт PTY вместо существующего пользовательского терминала. Разрешения на исходные файлы не меняются. Языки мастера:nb/nn/en.

Перед запросом аккаунтов и повторно после RUN, до открытия data inputs/outputs, проверяется:

- UID/GID положительные; real/effective/saved IDs совпадают. Четыре UID/GID из `/proc/self/status`, включая filesystem IDs, совпадают с текущими.
- Inheritable/permitted/effective/ambient Linux capabilities равны0. Ошибка/неполные kernel metadata означают отказ. Capability bounding set не является текущей привилегией и не используется как запрет обычного запуска.
- stdin/stdout/stderr — один character TTY, принадлежащий этому UID. Чтение для группы и доступ для остальных закрыты; штатный mode0620 с group-write допустим.
- `tcgetsid` каждого FD совпадает с текущим SID; foreground process group терминала совпадает с текущей группой процесса. Поэтому отдельный PTY без controlling session и background job отклоняются до ввода аккаунтов.

root, retained capabilities, несовпадающие IDs, чужой/другой терминал, pipe/redirection и непроверяемое состояние закрыты. Мастер не переходит к менее строгому режиму и не выдаёт fallback к echo. Это проверка kernel-контекста запуска, не аттестация личности или согласия клиента. Мастер использует готовый OS-сеанс и сам не выполняет SSH/PAM authentication; обычный SSH login на x64 дополнительно проверен ниже. systemd-logind/graphical desktop не квалифицированы, администратор хоста остаётся вне этой границы защиты.

## Проверка файлов

Действуют общие owner-only/mode/regular-file/no-link/size guards. Дополнительно `linux_privacy.py` использует `fstatfs` на **открытом descriptor**, проверяет Linux64 ABI (`x86_64`/`aarch64`) и известную POSIX ACL-модель. Реализованы семейство ext (`0xef53`), XFS, Btrfs, overlay и tmpfs. NFS/CIFS/FUSE/virtiofs/9p и неизвестные типы отклоняются: отсутствие одного POSIX xattr не доказывает отсутствие ACL иной модели.

Только `ENODATA` для `system.posix_acl_access` на допустимой модели означает отсутствие extended ACL. Любое значение атрибута, даже с полностью закрывающей named-user права маской, означает отказ. EACCES/EIO/ENOTSUP/другие ошибки также означают отказ. ACL-флаги и permissions исходника не исправляются автоматически.

На выходе тот же guard проверяет уже созданный файл, поэтому унаследованный default ACL каталога также блокирует запись, даже при mode0600. При отказе writer удаляет только созданный им файл с прежним device/inode; исходные exports и существующие outputs сохраняются.

Среди допустимых моделей **нативно подтверждены overlay/ext на ARM64 и ext на x64 в настоящем SSH-сеансе**. XFS/Btrfs требуют отдельного native прогона. Поддержка ACL у tmpfs зависит от ядра: на локальном Docker Desktop Linuxkit запрос даётENOTSUP, поэтому чтение/запись отказали. Это проверенный отказ, не положительная квалификация tmpfs. Выбирать нужно согласованный локальный каталог с работающей ACL inspection; проверку не ослаблять.

Область данных прежняя: весь явно выбранный CSV читается в память, затем scope ограничивает анализ/вывод. Только согласованные рабочие экспорты; MFA/свежесть/полный парк браузеров не подтверждаются. Произвольный result v2 не становится authenticated finding.

Повтор после усиления каталога результата: [протокол](../reports/2026-10-28-password-output-directory.md). ARM64 overlay/ext и отказ tmpfs прошли в контейнере; предыдущая x64 SSH-проверка выполнялась до изменения output writer и не подтверждает новую версию.

## Воспроизводимая изолированная проверка

`qualify_linux.py` принимает **уже имеющийся локальный образ** с `/usr/bin/python3` по полному image ID. Контекст Docker должен указывать на локальный Unix socket; remote endpoint и pull исключены. Нужен новый абсолютный work-каталог внутри `.dev`. Переменные Docker endpoint/TLS не используются для скрытого перенаправления вызовов.

```bash
python3 -I tools/password_audit/qualify_linux.py \
  --image sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948 \
  --work /absolute/project/.dev/password-linux-new-run
```

ID выше — использованный локальный Playwright Ubuntu-образ; runner ничего не скачивает и не устанавливает. Он замораживает только свой код/синтетические fixtures, монтирует их read-only и создаёт собственные контейнеры:UID1000/GID1000 на overlay, отдельном local volume, tmpfs query/refusal probe и отдельный root-refusal. Network=none, cap-drop=ALL, no-new-privileges, ограничены память/CPU/PID. Сокет Docker/пользовательские каталоги/exports в контейнер не монтируются. Анонимный volume и контейнеры удаляются по собственным IDs.

Настоящие Linux PTY тесты создают новый controlling session стандартным `setsid`/`TIOCSCTTY` для своего терминала, как терминальный launcher. Отдельно проверяются PTY без такой связи, реальный background process и root с controlling TTY. Это не подмена production guard и не обход через env flag.

Локальная среда:Ubuntu24.04/Python3.12.3, Linuxkit6.12.76, aarch64. Успешны два полных прогона по66применимых tests/3платформенных skips; tmpfs-refusal1иroot-refusal1 отдельно. macOS regression:59пройдено/10Linux skips. CI discovery уже запускает native Linux tests на существующем Ubuntu job, без новых packages. Итоговые артефакты и SHA — в протоколе.

Первичные источники: [`fstatfs` и FS types](https://man7.org/linux/man-pages/man2/statfs.2.html), [Linux POSIX ACL, маска и default ACL](https://man7.org/linux/man-pages/man5/acl.5.html), [UAPI ACL xattr](https://github.com/torvalds/linux/blob/master/include/uapi/linux/posix_acl_xattr.h), [`tcgetsid`](https://man7.org/linux/man-pages/man3/tcgetsid.3.html).

## Настоящий SSH на Linux x64

[Финальный протокол](../reports/2026-10-25-password-audit-ssh-x64.md): `hermes`, Pop!_OS24.04LTS/x86_64/Python3.12.3/kernel6.18.7, ext, UID/GID1000 и audit login UID1000.74ran/71passed/3explicit platform/root skips,10настоящих SSH cases,3result JSON→Portal проверки. Статус включает foreground en/nb/nn, input/output ACL отказ, сохранность existing file, cancel/Ctrl+C, background/no-TTY отказ и независимую cleanup сверку.

Повторяемый helper использует заранее согласованный SSH alias с существующим обычным пользователем и уже доверенным host key:

```bash
python3 -I tools/password_audit/qualify_ssh.py \
  --host hermes \
  --work /absolute/project/.dev/password-ssh-new-run
```

Он переносит только frozen tool code и artificial fixtures в свой private0700 каталог, выполняет общий suite, затем9cases через `ssh -tt` и1через `ssh -T`. В положительных SSH cases PTY выделяет sshd; никакой локальный TIOCSCTTY wrapper не имитирует SSH. sudo/root install, SSH configuration/credentials/grants не меняются. Используются host-key checking, запрет client forwarding/password fallback/автообновления trust и key cache. Существующий доступ не расширяется.

Все ответы мастеру — искусственные и отправляются после no-echo prompts. Helper сохраняет результаты и kernel/session contexts, сверяет source/input/system hashes, проверяет завершение своих процессов и удаляет только свой staging по owner marker. Cleanup с exit0 и `stageAbsent=true` обязателен вместе с `qualification.json`; при ошибке смотреть локальный `recovery.json` и не удалять сторонние каталоги. Server audit logs нормальных SSH-входов остаются на месте. Новые пакеты не требуются.

Подтверждение относится к этому host/OS/FS/SSH способу входа. Другие дистрибутивы, graphical desktop, XFS/Btrfs и реальные browser exports не становятся квалифицированными автоматически. Первичные сведения о SSH TTY и host-key checking — [OpenSSH ssh](https://man.openbsd.org/ssh), [ssh_config](https://man.openbsd.org/ssh_config).
