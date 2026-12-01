# Linux x64: ACL и мастер в настоящем SSH-сеансе

2026-10-25. Выполнено по прямому запросу владельца: «Продолжаем с Linux x64: проверь ACL и запуск мастера в реальном пользовательском SSH-сеансе». Цель — существующая лаборатория `hermes`, Pop!_OS24.04LTS, x86_64, Python3.12.3, kernel6.18.7-76061807-generic, файловая система семействаext. Подключение по сохранённому ключу к действующему SSH-серверу; обычный пользователь UID/GID1000. sudo, установка агента и изменение SSH-настроек не выполнялись.

## Подтверждённый результат

**Мастер работает в реальном пользовательском SSH-сеансе на Linux x64.** Для положительных сценариев терминал выделял SSH-сервер через `ssh -tt`; qualification wrapper не создаёт PTY, не вызывает setsid/TIOCSCTTY и не меняет UID перед запуском. Он записывает kernel-контекст и делает exec обычного `run-linux.sh`. Все значения вводились в тот же SSH channel после появления соответствующего no-echo prompt.

Native context подтвердил: четыре UID/GID равны1000, inheritable/permitted/effective/ambient capabilities0, владельцем всех трёх TTY descriptors является UID1000, controlling SID и foreground group совпадают с процессом. `SSH_CONNECTION`/`SSH_TTY` присутствуют, `/proc/self/loginuid=1000`. В background та же SSH identity сохранялась, но foreground group отличалась — guard отказал. Без SSH TTY guard отказал до запроса аккаунтов.

Данные полностью искусственные: выбранные рабочие account/service `example.test`, два локальных CSV с тремя записями, один короткий и один повторяющийся пароль. В английском success дополнительно переданы artificial blocklist и SHA1 corpus. Реальные browser profiles, vaults и пользовательские пароли не читались. Как и в продукте, выбранный CSV читается целиком в память; filters ограничивают анализ/вывод.

## Финальные проверки

| Проверка | Результат |
| --- | --- |
| Native password suite на hermes | **74ran /71passed /3explicit skips**,0failures. Skips:2Darwin ACL и отдельный root-only profile; root-права для этого этапа не запрашивались |
| Настоящие SSH cases | **10/10** с ожидаемыми exit codes, receipt и отсутствием echo private inputs |
| en/nb/nn foreground success | Exit0;3checked entries,1policy-flagged entry,2reuse entries. Corpus matches2 вen, null/not_checked вnb/nn. MFA not_checked |
| Private outputs | Result owner1000/mode0600. Optional scope только вen, mode0600 и ровно выбранный synthetic username |
| Cancel после preview | Exit2, exports указаны несуществующие; result/scope не созданы |
| Ctrl+C в первом prompt | Настоящий control character через SSH TTY, exit2, без traceback/output |
| Masked input ACL при0600 | Реальный kernel named-user ACL → ожидаемый отказ1, result отсутствует |
| Default ACL output directory | Унаследованный ACL → отказ1, свой partial output удалён |
| Existing output | Отказ1; прежний synthetic canary сохранён побайтно |
| Background в том же SSH-сеансе | Настоящий fork/setpgid, отказ1 до отбора аккаунтов |
| SSH безTTY | `ssh -T`, отказ1 до отбора аккаунтов |
| Portal interoperability | **3/3** реальных SSH result JSON (nb/nn/en) приняты существующим TS validator; summary/client/schema/MFA совпали |
| Mac regression | **74ran /64passed /10Linux skips**. Проверки source text и whitespace проходят |

Native suite дополнительно подтвердил на x64 descriptor-based filesystem guard, no-ACL control, effective/masked/default ACL, links/owner/size/output rollback и foreground context. X64 ABI `fstatfs`/`tcgetsid` проверен настоящими syscall/libc calls. Это не только прежний ARM64 container model.

В interactive transcript отсутствуют synthetic usernames, значения password columns, полный hash из corpus и paths выбранных файлов. Фиксированные имена приложений и счётчики допустимы. Следующие шаги реальные scope/retention/provenance этим тестом не подменяются.

## Изоляция, сохранность и очистка

Только новый private0700 staging под home текущего SSH-пользователя, с marker identifier/UID и read-only frozen inputs, проверенными по SHA перед запуском и после всех cases. Baseline включает boot SHA, SHA `/etc/passwd`, `/etc/group`, `/etc/ssh/sshd_config` и отсутствие прежних agent program/data. Они совпали до/после; перезагрузки, account/credential changes, service install/restart не выполнялись.

SSH использует BatchMode/StrictHostKeyChecking, без password/kbd-interactive fallback, agent/X11/port forwarding и local commands. В финальном helper также явно запрещены UpdateHostKeys и AddKeysToAgent, отключён multiplexing. Новые ключи, trust exceptions или доступы не создавались. Реальные SSH authentication/session audit records — обычный результат запрошенных входов; они не удалялись.

После сбора proof все процессы cases завершились сами, `ownedProcessesStopped=0`. Staging удаляется только при точном совпадении private directory/owner marker; cleanup не затрагивает чужие пути и умеет останавливать только свои PID с совпадающими start-time/UID/argv. В этом прогоне такая остановка не понадобилась. Независимое последующее read-only SSH-подключение подтвердило отсутствие обоих собственных staging-каталогов (первый и final), прежний boot/config hashes и отсутствие агента. Неактивная историческая systemd запись предыдущей Linux agent lab не сбрасывалась.

Private evidence — `.dev/password-ssh-x64-20261025-final/`: `qualification.json`, `native-tests.log`,10case transcripts, `remote/evidence/*-context.json`, actual result/scope, `cleanup.json`, `independent-postflight.json`, `portal-contract.log`, `mac-regression.log`, `verification.json`. Предыдущий `attempt01` также прошёл, final добавляет явные SSH client flags против фоновых trust/key-cache updates. Итоговая квалификация относится к final frozen SHA; счётчики не суммированы с повтором.

## Изменённые файлы и остаток

- Новые QA helpers: `tools/password_audit/qualify_ssh.py`, `ssh_probe.py`; safety tests `tests/test_ssh_qualification_safety.py` (strict aliases/options, owned stage/marker, archive traversal/symlink/foreign-path refusal, scoped cleanup).
- Обновлены Linux/session/password runbooks, roadmap/README/context map и этот протокол. Производственные Python modules анализатора/ACL/session/launcher, backend/agents и Portal не менялись.10Portal files совпали по SHA с предыдущим этапом. Временный TypeScript QA spec удалён.
- Новых production dependencies/пакетов/credentials нет. Hosted CI, full frontend/backend/agent suites и visual layouts здесь не запускались: проверялись native password runtime, SSH и его result contract.

Закрыт пробел native Linux x64 + обычный пользовательский SSH-сеанс на этой лаборатории. Другие дистрибутивы, XFS/Btrfs, graphical desktop/logind, password/MFA методы других SSH deployments и реальные browser exports остаются отдельными квалификациями. Проверка kernel/session context не аттестует личность и не защищает от администратора хоста. Windows gate и серверные provenance/RLS/retention/официальные findings остаются прежними.

VPS candidate08/schema0010, company cutoff5ноября09:30Осло, Graph/Atera/Acronis и клиентские подключения не затрагивались. Frozen package0.3.2/manifest/ZIP/tag, commit/push не выполнялись.
