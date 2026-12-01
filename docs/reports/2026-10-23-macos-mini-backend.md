# Регистрация и доставка установленного macOS-агента — 2026-10-23

**Подтверждено: 16/16 native lifecycle checks и 1/1 backend integration test.** Агент 0.3.3 из unsigned ARM64 PKG работал под UID0/system launchd на macOS 26.6.2, Mac mini. Настоящий API и PostgreSQL с миграциями/RLS работали на отдельном лабораторном backend через tailnet HTTPS с обычной проверкой сертификата и DNS имени. VPS, рабочие клиенты, Graph и Atera не использовались. [Воспроизведение и границы](../dev/macos-installed-backend-lab.md).

## Проверенные результаты

| Проверка | Доказательство |
|---|---|
| Fresh install и происхождение | Предыдущих directory/job/plist/receipt и default Keychain items нет; установленный payload совпал с frozen PKG; реальный launchd UID0 |
| Регистрация | Ровно один macos device, один enrollment request, P-256 software key, штатный enrollment inbox; plaintext inbox удалён, защищённый ciphertext хранится с root/0700/0600 |
| Конфигурация | Настоящий check-in, schema v2, declared capabilities MAC-001…010; сохранённая конфигурация содержит ровно эти 10 checks |
| Native сбор | MAC-001…010 имеют `collectionStatus=collected` в сохранённом первом batch установленного агента |
| Потеря ответа | Первый успешный ответ намеренно оборван HTTPS bridge после commit в API/PostgreSQL; batch сохранён агентом в Backoff |
| SIGKILL и повтор | Launchd восстановил процесс; новая подписанная сессия подтверждает прежний ключ; installation identity, encrypted-token SHA и sequence сохранились; serviceStarts вырос, lastCrashAt установлен |
| Идемпотентность | Три успешных scan attempts: sequence 1, повтор того же sequence 1 с `duplicate=true`, sequence 2. У первого и повтора совпадают scanId и SHA тела; SHA совпал с локальным native batch |
| Доставка и оценка | Ровно 2 ScanBatch, 20 agent observations и 20 MAC assessments; lastAcceptedSequence=2; 3 успешные session rows |
| Сетевой отзыв | Настоящий Admin revoke endpoint → `device_revoked` при следующем session flow; локальные deviceId/configuration/buffer/default keys удалены, устройство на backend revoked |
| После отзыва | Счётчики запросов не менялись в течение 20 секунд при работающем агенте |
| Очистка | Удалены собственные установка/data/job/plist/receipt/default Keychain items/root directories/stages/launchers; baseline definitions/receipts/proxy/boot совпал |

Второй скан ускорен только удалением `lastScanAt`/`lastCheckInAt` в собственной свежей DB при остановленной службе. Перед проверкой сетевого отзыва сброшен только свой `lastCheckInAt`. Время ОС, серверное расписание и production policy не менялись. Это короткая функциональная квалификация, не суточное расписание или soak.

Backend test XML: total=1, passed=1, failed=0, errors=0, skipped=0; 21:11:22–21:25:38 UTC, включая ожидание локального запуска владельцем. Backend использует production API/protocol/evaluator и отдельную PostgreSQL; staff identity и организация — test fixtures, реальный SSO/MFA не утверждается.

## Ошибки лабораторного helper и восстановление

Первый запуск остановился **до установки**: helper ожидал exit code 44 у обеих metadata-команд Keychain. На этой ОС `find-key` при отсутствии записи возвращает 1, а `find-generic-password` — 44. Исправленная проверка требует правильный код, пустой stdout и точный ответ API «item not found»; запрет доступа или другой ответ прекращает тест. Старый stage/launcher удалён.

Второй запуск действительно зарегистрировал устройство, доставил 10 observations и получил duplicate receipt, но отдельный диагностический executable завис при чтении enrollment secret. Его аварийная очистка удалила P-256 key, но не смогла удалить AES item. Прогон сохранён как failed; на его основании не объявлялась полная квалификация. Проблема затрагивала внешний probe лаборатории; код production-агента не менялся.

Старое лабораторное устройство отозвано. С согласованным локальным sudo `enrollment_recover.py` сверил root proof, ownership marker и точный установленный payload, пометил **только собственный локальный state** Revoked и дал оригинальному executable удалить его оставшийся Keychain item. Эта аварийная очистка не считается сетевым отзывом. Baseline восстановлен; первоначальный failed result сохранён вместе с доказательством успешной очистки. Затем отдельный fresh-install прогон выполнил все 16 проверок, включая настоящий сетевой отзыв.

Внешний EnrollmentProbe удалён из рабочих исходников. Связность ключа проверяется новой подписанной сессией штатного агента; приватные Keychain данные не читаются другой программой. ACL и trust не ослаблялись.

## Артефакты и проверки

Приватные исходные доказательства: `.dev/macos-enrollment-20261023/`, окончательные `frozen-03` и `remote-03`. Native inventory и идентификаторы установки не публикуются.

- PKG 0.3.3 ARM64 SHA-256: `42fc8ed4092957f7e1bcfd0618d39ce8735a6dbae89918cea04200501ce1aa1e`.
- Frozen bundle SHA-256: `5214bb4784e80bd0566b196f2a69edaa4e7aae337184fca771123cf7fa3bb333`.
- Return evidence archive SHA-256: `fa92cc1b2987c5bae53642f5cfac7a551b161b4548ae563d3e3ee05859f4fd03`.
- Первый native batch и его retry SHA-256: `bb9cedb3b9552d1c58c95b8b688834328631926a0705f9141089a83e441f9cbc`.
- Backend test build: 0 warnings/errors; Python helpers 10/10; source text check и syntax check проходят; 8 рабочих lock files совпали с исходным baseline.
- После завершения test fixture собственные Docker containers отсутствуют, HTTPS listener закрыт, Tailscale Serve остался `{}`. Отдельный metadata-only postflight подтвердил отсутствие всех собственных mini artifacts и default Keychain items. Локальные fixture secrets и копия TLS private key удалены; управляемая Tailscale identity не менялась.

Изменённый код: `tests/Sikkerheit.IntegrationTests/MacInstalledBackendTests.cs`, `tools/macos/{prepare_launchd_lab,launchd_remote,enrollment_lab,enrollment_recover,test_enrollment_lab}.py`; добавлены runbook/протокол и навигация. Production source/dependencies, замороженный Development Package 0.3.2, Git commit/tag/push и deployment не менялись.

## Оставшиеся границы

Этот результат подтверждает регистрацию и доставку из установленного ARM64 launchd-агента на лабораторный backend. Production VPS/reverse proxy, реальный Entra SSO/MFA, Developer ID/notarization, Intel, MDM, reboot/prelogin/sleep/logout, корпоративные proxy и длительные offline/soak сценарии остаются отдельными gates. Семидневный прогон для этой проверки не выполнялся и не нужен.
