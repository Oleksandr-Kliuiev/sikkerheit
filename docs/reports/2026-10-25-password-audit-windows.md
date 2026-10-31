# Windows ACL и пользовательский мастер — 2026-10-25

## Результат и допуск

По запросу владельца реализован Windows-слой локального password audit: native owner/DACL, приватное чтение/создание файлов и проверка существующего пользовательского console-сеанса. **Реальный Windows-прогон не выполнен**: сохранённый windows-tailscale не ответил на read-only SSH probe; владелец подтвердил, что лаборатория сейчас недоступна. VM не включали, reboot/recovery и системные изменения не выполняли. Клиентский Windows-пилот не допущен.

Это локальные рабочие исходники, без установки новых зависимостей. Package0.3.2, MSI/RMM/служба, серверные контракты и доставка результатов не менялись. Существующие несвязанные изменения рабочего дерева сохранены; commit/push/build/tag не выполнялись.

## Что изменено

- `tools/password_audit/windows_api.py`: lazy ctypes/64-bit Windows ABI, ограниченные размеры буферов, системные handles и освобождение native allocations.
- `windows_acl.py`: owner SID текущего пользователя; простой DACL allowlist для пользователя/SYSTEM/Builtin Administrators. NULL/общие/посторонние/неизвестные ACE закрыты; права WRITE_DAC/DELETE также учитываются как опасный доступ.
- `windows_files.py`: fixed local NTFS с persistent ACL, нормализованный DOS path, запрет ADS/device/traversal/reparse/offline/multiple links; удержание родителей без share-delete. Вход без share-write/delete; size/identity/ACL проверяются на исходном handle.
- `windows_output.py`: CREATE_NEW с атомарно заданной protected DACL, предварительное резервирование всех outputs, проверки до/после записи, flush, откат по оригинальному handle. Существующие результаты не перезаписываются.
- `windows_session.py`: запрет thread impersonation, elevated/restricted/service/session0 и неподходящих logon типов. Primary Medium token, собственный LSA authentication LUID/SID/session, WTSActive, WinSta0/Default и console handles; мастер вызывает guard перед вопросами и после RUN.
- `readers.py`, `private_output.py`, `session.py`: dispatch в Windows-слой, с сохранением POSIX-пути. `run-windows.ps1`: существующий 64-bit Python с `-I` в той же пользовательской консоли, без elevation/identity switch/policy bypass.
- `session-messages.json`: статические ошибки en/nb/nn без SID/пути/данных экспорта. Result v2 не расширялся полями Windows identity.
- `tests/test_windows_guards.py`:19проверок логики/ABI/границ API и adversarial handles на Mac. `tests/test_windows_native.py`:10подготовленных opt-in сценариев для настоящей Windows-консоли, только собственные искусственные fixtures. Старые POSIX-тесты больше не утверждают, что Windows-путь отсутствует.
- Инструкции: [Windows runbook](../dev/password-audit-windows.md), актуализированы общие password audit/session документы и навигация.

## Выполненные проверки

| Проверка | Наблюдаемый результат |
| --- | --- |
| `python3 -I -m unittest discover -s tools/password_audit/tests -q` |103ran,83pass,20explicit skips:10Linux native +10Windows native; macOS regression и19новых Windows models проходят |
| PowerShell AST parser на текущем Mac | `run-windows.ps1` разбирается без ошибок; это не исполнение в Windows PowerShell5.1 |
| `python3 -I tools/lint/check_source_text.py` |exit0, невидимых/bidi символов в исходниках не найдено |
| `git diff --check` |exit0 |
| Нативный Windows Win32/ACL/desktop/getpass | **Не запускался**, лаборатория недоступна |

Приватный локальный proof текущего source snapshot и результатов — `.dev/password-windows-20261025/verification.json`. Это запись о локальной проверке, не native evidence и не серверное подтверждение происхождения результата. Предыдущие Linux/macOS квалификации остаются историческими; текущий Windows-код ими не квалифицируется.

## Остаточные ограничения

Следующий допуск — реальный opt-in набор, затем мастер nb/nn/en с no-echo/cancel/Ctrl+C/RUN/result/scope и отрицательными elevated/redirect/locked/disconnected сценариями. Отдельно нужны x64 и ARM64, Windows Terminal/обычная console и разрешённые реальные браузерные экспорты. Перед использованием служебного lab launcher для session0 negative потребуется отдельное согласование; старые SYSTEM механизмы не переиспользовались.

Администраторы/SYSTEM и другой процесс того же пользователя вне границы приватности. Сеанс проверяется дважды, постоянного lock monitor нет. Чтение всего выбранного CSV в память, неподписанный result, отсутствие полного strength model/MFA verification, crash recovery/zeroization/provenance/retention/RLS остаются как в общем runbook. Серверные findings и отчёт клиента этим локальным результатом автоматически не заполняются.
