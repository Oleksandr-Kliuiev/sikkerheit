# Регистрация и доставка из установленного macOS-агента

Короткий профиль для ARM64 Mac mini без MDM. В отличие от offline launchd-профиля, агент получает настоящую конфигурацию из API и доставляет native observations в отдельную PostgreSQL. Production/VPS, Graph и существующие клиенты не используются. Статус исполнения фиксируется в отдельном протоколе после получения исходных доказательств.

## Изоляция и предварительные условия

- Fresh install: Agent directory, launchd job, plist и package receipt отсутствуют. Обе штатные записи агента в System Keychain должны отсутствовать; наличие записи или ошибка проверки прекращает тест до установки.
- Временный API слушает только Tailscale IP MacBook и принимает только IP выбранного mini. HTTPS использует сертификат существующего tailnet DNS имени с обычной проверкой цепочки/имени. CA, trust, Serve routes, DNS и OS proxy не меняются.
- `MacInstalledBackendTests` включает настоящий API, миграции, RLS и evaluator с отдельной PostgreSQL. Staff identity, организация и enrollment key — лабораторные fixtures; реальный SSO/MFA этим профилем не проверяется. Планировщик, Graph jobs, Assurance и Atera отключены.
- Enrollment/control secrets передаются отдельным файлом 0600 и сверяются по SHA. Их нет в PKG, аргументах команд, evidence summary или stdout.
- Root launcher запускает владелец локально. Helper проверяет manifest, копирует комплект в root-only временный каталог, устанавливает только свежий собственный PKG и использует штатный enrollment inbox. System Keychain namespace агента допускается только после доказанного отсутствия прежних записей.

## Проверяемый сценарий

1. Установка unsigned ARM64 0.3.3, сверка payload hash и root/system launchd. Штатная регистрация с подписью P-256, защищённый enrollment key, session challenge-response, capability negotiation и реальная конфигурация v2 для MAC-001…010.
2. Первый native batch проходит API validation, transaction и evaluator. HTTPS bridge намеренно теряет успешный ответ после commit. Агент сохраняет batch и входит в Backoff.
3. SIGKILL и автоматическое восстановление launchd; identity, System Keychain key, sequence и telemetry сохраняются. Повтор передаёт тот же scanId и SHA тела; API возвращает duplicate receipt, новых строк batch/observations не появляется.
4. Для второго короткого сбора служба останавливается; helper удаляет только `lastScanAt`/`lastCheckInAt` в собственной временной DB, затем запускает службу. Это ускорение лаборатории, не проверка суточного расписания или soak. Backend должен иметь ровно 2 batch, 20 observations и 20 MAC assessments, sequence 2 и новую session.
5. Через настоящий Admin endpoint отзывается лабораторное устройство. После короткого stop/start с удалением своего `lastCheckInAt` агент получает `device_revoked`, удаляет device identity/configuration/buffer и собственные default Keychain items, прекращает запросы.
6. Backend подтверждает SHA всех повторов, уникальность batch и числа строк. Helper удаляет свою установку/состояние/ключи, сравнивает launchd definitions, receipts, boot time и proxy. На ошибке очистки сохраняет root proof для восстановления. После выгрузки evidence удаляются только собственные staging directory и launcher.

## Подготовка

`tools/macos/prepare_launchd_lab.py --enrollment --server HTTPS_ORIGIN --output NEW_DIRECTORY` замораживает исходники и собирает PKG/TLS probe без новых production dependencies. `tools/macos/launchd_remote.py stage --scenario enrollment` размещает комплект. `tools/macos/enrollment_lab.py` выполняет owner-operated root lifecycle. Сохранность P-256 identity подтверждает новая подписанная сессия того же device после SIGKILL; дополнительно сравниваются installation/sequence и SHA защищённого enrollment ciphertext. Другой executable не расшифровывает и не удаляет записи агента: он не владеет их Keychain ACL.

Отсутствие Keychain items проверяется metadata-only командами: `find-key` возвращает 1, а `find-generic-password` — 44. Требуются также пустой stdout и точный ответ соответствующего API «item not found»; неизвестный ответ, запрет доступа или найденные metadata прекращают тест. Ни одна ошибка доступа не интерпретируется как отсутствие ключа.

На аварийной ветке только для свежей собственной установки helper может пометить локальный state `Revoked`, чтобы установленный executable удалил собственные ключи, после чего удаляются payload/data. Эта очистка не считается доказательством сетевого отзыва. `enrollment_recover.py` ограничен восстановлением известного неуспешного прогона: проверяет root proof, owner marker, исходный payload и manifest, запускает тот же executable для очистки, сверяет исходный baseline, сохраняет первоначальный failed result и лишь затем допускает новый fresh-install тест.

Backend test включается только через `SIKKERHEIT_MAC_INSTALLED_ROOT` с отдельным private каталогом, `listener.json` и `tls/server.pem`/`server.key`. Он ждёт явного `/lab/finish` не более 25 минут, затем останавливает listener; fixture удаляет свои Docker containers. Тестовые `/lab/*` маршруты существуют только в integration test, требуют control token и IP mini; в production API они не добавляются.

После появления нового `backend-ready.json` команда `launchd_remote.py attach --work STAGING_PROFILE --secrets PRIVATE_BACKEND/secrets.json` размещает динамические ключи, обновляет SHA в profile и проверяет обычный TLS с mini. Только после этого владелец запускает выданный staging-командой launcher. Перезапуск backend до регистрации создаёт новые fixture keys: необходимо повторить `attach`; старый readiness-файл нельзя считать доказательством готовности нового процесса.

Evidence и секреты остаются в игнорируемом `.dev/macos-enrollment-20261023/`. Для возврата результатов используются проверка SHA архива и строгий список JSON-файлов. Нельзя публиковать raw enrollment/installation identifiers, native inventory или private keys.

Не закрываются: production deployment, reverse proxy/real SSO, Developer ID/notarization, Intel, MDM, reboot/sleep/logout, продолжительный offline/soak и корпоративные proxy.
