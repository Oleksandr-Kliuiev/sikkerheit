# Linux ACL и пользовательский терминальный запуск

2026-10-25. По прямому указанию владельца: «Продолжаем с linux: реализуй проверку ACL и запуск мастера в пользовательском сеансе». [Runbook](../dev/password-audit-linux.md), [предыдущий этап](2026-10-25-password-audit-session.md).

## Результат

Linux-ветка реализована и нативно проверена на искусственных данных в локальном LinuxARM64. `linux_privacy.py` определяет FS открытого descriptor через `fstatfs` и проверяет POSIX ACL. Unknown/remote ACL models и ошибки inspection не становятся успехом. `linux_session.py` проверяет непривилегированные UID/GID/capabilities, владельца/единство терминала, controlling SID и foreground process group. Проверка выполняется до отбора и повторно после RUN, до открытия inputs/outputs. `run-linux.sh` запускает мастер в существующем сеансе с umask077 и Python-I, без sudo/смены пользователя/создания служебного PTY.

Действительный named-user ACL, masked ACL при mode0600, inherited default ACL у output, root, background и PTY без controlling session дают отказ. Обычный foreground пользователь получает закрытый result v2 и optional scope; скрытый ввод и отмена работают. На Linuxkit tmpfs без поддержки ACL также подтверждён отказ — проверка не ослаблена.

## Точная проверенная среда и результаты

Образ уже находился локально: `sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948`, Ubuntu24.04/Python3.12.3, aarch64, kernel6.12.76-linuxkit. Ничего не скачивалось/не устанавливалось. Код/fixtures заморожены по SHA в `.dev/password-linux-20261025-final/frozen/` и монтировались read-only. Контейнерные данные/пользователи искусственные, UID/GID1000:1000; существующие user accounts/credentials не менялись.

| Профиль | Ran | Passed | Skipped | Результат |
| --- | ---: | ---: | ---: | --- |
| Обычный пользователь, overlay | 69 | 66 | 3 | Полный suite, настоящий launcher/TTY и ACL |
| Обычный пользователь, отдельный local volume, FS семействаext | 69 | 66 | 3 | Полный suite, настоящий launcher/TTY и ACL |
| tmpfs probe | 1 | 1 | 0 | Native ENOTSUP → refusal для чтения/записи, собственный output удалён |
| root с настоящим controlling TTY | 1 | 1 | 0 | Отказ до запроса аккаунтов |
| macOS regression | 69 | 59 | 10 | Общий код и прежний Mac flow сохранены;10Linux-only cases пропущены явно |
| Portal interoperability | 8 | 8 | 0 | en/nb/nn + launcher JSON с каждой положительной Linux FS приняты существующим TS validator |

По3skips в полных Linux suite:2Darwin-only ACL cases и root-only case, который выполнен отдельно. Mac skips — Linux ACL/TTY/root/probe cases. Это не69положительных native cases на каждом Linux, а66применимых из69 с указанными исключениями.

Проверены настоящие процессы/FD, а не только mocks:

- File0600/no ACL → чтение. `system.posix_acl_access` с named UID и mask0 сохраняетmode0600, но guard отказывает; после удаления ACL чтение возвращается. Эффективный read ACL/mode0640 отклоняется также прежним owner-only guard.
- `system.posix_acl_default` собственного каталога наследуется новым mode0600 file; output writer отказывает до записи и удаляет только свой файл.
- Неквалифицированная FS proc отклоняется. Неподдерживаемые NFS/CIFS/FUSE/9p magic values проверены моделями; неизвестная FS не проходит через ENODATA POSIX attribute.
- User PTY с настоящим `setsid`/`TIOCSCTTY`, stdin/out/err одного владельца и foreground group: seances nb/nn/en и явный Linux launcher,2выбранных exports →2reuse entries, corpus null/MFA not_checked, private outputs owner1000/mode0600.
- Отдельный PTY без controlling session, настоящий background child с другой process group, root с controlling TTY, pipeline и cancel/SIGINT: отказы/отмена до отбора или чтения. Retained IDs/capabilities, foreign/mixed TTY и неполные proc metadata дополнены негативными моделями. Изменение session state после RUN проверяется повторно до data access.
- В transcript нет synthetic account/password canaries или полных paths. Читается весь согласованный CSV; scope фильтрует анализ/вывод, не физическое чтение остальных байтов.

Native ACL fixtures используют документированный UAPI xattr формат напрямую на собственных файлах. `setfacl`/libacl production dependencies не добавлены. Текущий ABI ограничен Linux64 `x86_64`/`aarch64`; отдельный x64 native прогон не выполнялся.

## Изоляция и артефакты

`qualify_linux.py` работает только с локальным Unix Docker context, full existing image ID/pullnever, свежим `.dev` каталогом и собственными container IDs. Networknone, capdropALL, no-new-privileges, resource limits. Единственный host bind — frozen code read-only; host homes/exports/Docker socket не подключались. Анонимный volume и контейнеры удалены `docker rm --force --volumes` по собственным IDs; итоговый read-only поиск по qualification label вернул0контейнеров. VPS и прочие приложения не затрагивались.

Итог: `.dev/password-linux-20261025-final/qualification.json`, `*-user.log`, `tmpfs-probe.log`, `root-refusal.log`, copied synthetic transcripts/results, `portal-contract.log`, `mac-regression.log` и `verification.json`. Qualification содержит source SHA и подтвердил неизменность исходников за время native прогонов.10Portal files совпали с SHA предыдущего этапа. Временный Vitest spec удалён.

Промежуточные `.dev/password-linux-20261025-attempt01…04/` сохранены как диагностические данные. Первый helper потерял stderr unittest, затем исправлен; следующие прогоны выявили настоящий ENOTSUP tmpfs и невозможность копировать его данные после остановки контейнера. Синтетические proof перенесены в отдельный container `/var/tmp`, tmpfs выделен в явный native refusal probe. Итоговый final прогон прошёл на прежнем строгом ACL guard. Неудачные попытки не выдаются за положительную квалификацию, их собственные контейнеры также удалены.

## Изменения и остаток

- Новые `tools/password_audit/linux_privacy.py`, `linux_session.py`, `run-linux.sh`, `qualify_linux.py`, `tests/test_linux_guards.py`, `tests/test_linux_native.py`.
- Изменены свои `privacy.py`, `session.py`, `session-messages.json`, `tests/test_privacy.py`, `tests/test_session.py`, `tests/test_session_terminal.py`. Мастер повторно проверяет сеанс после RUN; Linux test harness создаёт настоящий controlling session только для своего PTY.
- В существующем Ubuntu CI job уточнено имя password-audit step; native tests обнаруживаются прежним unittest discovery. Hosted CI ещё не запускался. Прежние изменения Windows release сохранены.
- Добавлен Linux runbook, обновлены session/password docs, roadmap/README/context map. Source-text check, shell syntax и whitespace проходят. Нового web UI нет; backend/agent/frontend suites и прежние UI layouts повторно не запускались. Все новые modules/tests существенно меньше500строк.

XFS/Btrfs и x64 имеют код/модели, но отдельного native подтверждения здесь нет. Desktop/PAM/systemd-logind/SSH login и реальные browser exports/клиентские машины не квалифицированы. Контроль kernel terminal context не аттестует личность и не защищает от администратора хоста. Windows остаётся закрытым; гарантированное обнуление памяти, crash recovery и атомарная публикация двух outputs прежними шагами не закрыты.

Серверная history/provenance/RLS/retention, официальные findings, MFA и export freshness не добавлены. Credentials, tenant grants/подписки, Atera/Acronis/Graph, установленный agent, VPS candidate08/schema0010 и company cutoff5ноября09:30Осло не менялись. Frozen package0.3.2/manifest/ZIP/tag, commit/push не выполнялись.
