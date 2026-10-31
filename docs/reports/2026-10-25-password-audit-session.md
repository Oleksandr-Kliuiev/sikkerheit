# Локальный мастер выбора scope и экспортов

2026-10-25. Продолжение по указанию владельца «продолжаем». [Предыдущий этап](2026-10-25-password-audit-multi-browser.md), [инструкция мастера](../dev/password-audit-session.md). Только локальные исходники и собственные искусственные файлы. VPS candidate08/schema0010, company collection window и установленные агенты не менялись.

## Реализованный результат

- `tools/password_audit/session.py`: операторский terminal flow nb/nn/en. Точные рабочие accounts/services, каждое ожидаемое browser profile/vault отдельно, существующие экспорты или явный missing/unsupported, length policy и необязательные local blocklist/corpus. Scope v2 создаётся в памяти; ручной JSON не нужен.
- Все ответы через no-echo `getpass`, включая usernames, пути и RUN. Полные paths/usernames не попадают в preview/receipt/error, в shell arguments только organization UUID и язык. Pipe/redirect, отсутствие TTY, fallback к echo и UID/EUID0 дают отказ. Windows user flow пока закрыт. Эта проверка не является полной аттестацией OS session/всех служебных аккаунтов.
- Перед чтением CSV — обзор scope и строгий RUN. Иной ответ/EOF/Ctrl+C до запуска не открывает экспорты и не создаёт outputs. Это локальное подтверждение выбранных файлов, а не доказательство согласия клиента или подписанный результат.
- По умолчанию сохраняется только result v2. Private scope с рабочими usernames сохраняется лишь по отдельному выбору и явно обозначен в подтверждении. Итог совместим с прежним локальным viewer; в result нет значений password columns/usernames/имён файлов/полных путей. Пароли мастер не запрашивает, экспорты не создаёт, не копирует и не удаляет.
- В подтверждение добавлена существенная граница: **весь выбранный CSV читается в память**. Account/service filters ограничивают анализ/вывод, не чтение остальных байтов. Это важно при смешанных рабочих/личных профилях; для настоящего пилота нужен согласованный экспорт рабочей области.
- `local.py` объединяет batch processing scripted CLI и мастера. Полный список source IDs/adapters/minimum проверяется до открытия data inputs. Проверка device/inode не даёт одним физическим CSV через разные parent aliases закрыть два источника. Она не доказывает native profile provenance и не обнаруживает отдельные скопированные файлы.
- `private_output.py` резервирует все новые destinations до чтения экспортов, проверяет owner/mode/regular-file/link/ACL, использует exclusive creation и fsync. Унаследованный macOS ACL также блокирует запись. Writer применяется к прежнему `audit.py --output`; Windows output закрыт, demo stdout доступен. При ошибке/перехваченном interrupt удаляются только собственные новые файлы с совпадающими device/inode; подменённый файл не удаляется, cleanup failure имеет отдельное статическое сообщение.

## Проверки

Точная локальная среда: **macOS26.6.2, Python3.14.5, обычный пользователь**. Новые production dependencies/OS tools не устанавливались.

- **50/50 Python tests**, без пропусков на этом Mac: прежние25 и новые selection/consent/TTY/output/local-run проверки. Socket/DNS calls запрещены в native дочернем Python process; экспортные данные полностью искусственные. Native macOS input ACL и новый inherited output ACL отказ подтверждены реальными временными файлами.
- **5 настоящих PTY processes**: success en/nb/nn, отказ до чтения несуществующих exports, SIGINT во время отбора. Дополнительно1 настоящий process с piped input даёт отказ без запроса/echo аккаунта. В transcript отсутствуют synthetic account/password canaries и paths; positive result/readable scope по отдельному выбору, default no-scope и mode0600 проверены. Все собственные временные каталоги удалены тестами.
- **3 TypeScript interoperability checks**: JSON, полученный из каждого настоящего терминального success, прочитан существующим `parsePasswordAudit`; v2/client binding,2reuse entries, corpus null и MFA not_checked совпали. Временный QA spec удалён; постоянного теста с зависимостью от `.dev` не добавлено. Первоначальное расположение temporary spec вне Vitest `src/**/*.test` не было найдено; повтор в разрешённом source subtree прошёл3/3, оба временных каталога удалены.
- Tests проверяют no-read/no-write до RUN, zero-echo fallback refusal, private optional scope, отказ до CSV при занятом output, malformed-export cleanup, preservation исходника/существующего файла, подмену output/cleanup error и повторную подачу физического export. Неизвестные/отсутствующие источники не превращаются в успешные проверки.
- Source-text check и `git diff --check` проходят. Backend/agent/Portal production files на этом этапе не менялись. **10 Portal files** из source-proof предыдущего этапа совпали по SHA256;164 frontend и40 UI layouts относятся к предыдущему этапу и не выдаются за новый полный прогон. Новые web UI не добавлялись, visual audit повторно не запускался. .NET/native agent suites не повторялись.

Private evidence: `.dev/password-session-20261025/verification/python.log`, `portal-contract.log`, `source-proof.json`; `.dev/password-session-20261025/terminal/terminal-{en,nb,nn}.txt` и `result-{en,nb,nn}.json`. Transcript и JSON содержат только искусственный сеанс/тестовые metadata; настоящие пользовательские файлы/пароли/хранилища не читались.

## Изменённые файлы

- Новые `tools/password_audit/session.py`, `session-messages.json`, `local.py`, `private_output.py`.
- Изменены `audit.py` (общий batch loader/secure writer), `readers.py` (optional duplicate physical-file guard), свой прежний `tests/test_audit.py` (закрытый Windows output).
- Новые tests: `test_session.py`, `test_session_terminal.py`, `test_private_output.py`, `test_local.py`.
- Инструкция `docs/dev/password-audit-session.md`, обновления password-audit/roadmap/README/context map и этот протокол. Все активные modules/tests существенно меньше500строк. Прежние dirty изменения Windows release/первых двух пакетов сохранены; CI уже обнаруживает новые tests через существующий password-audit step.

## Что остаётся

Реальные browser/version exports, Windows ACL/user-session isolation и упаковка компонента, native Linux/filesystem path, гарантированное обнуление памяти/crash dumps/swap не квалифицированы. SIGKILL/power loss может оставить закрытый пустой/частичный output; crash recovery и атомарная публикация двух файлов не реализованы. Проверка permissions не защищает от администратора хоста или владельца, целенаправленно меняющего свои файлы.

Серверная доставка, история/retention/RLS и официальные findings требуют подтверждения происхождения и отдельного контракта; RUN и UUID не заменяют его. Обновление файла не подтверждает исправление, MFA и export freshness не оцениваются. Автоматическое чтение browser/vault storage отсутствует.

Deployment, credential changes, tenant grants/подписки, Atera API/заявки/Acronis, реальные клиентские подключения не выполнялись. Company cutoff5ноября09:30Осло не продлён. Package0.3.2/manifest/ZIP/tag, commit/push не менялись.
