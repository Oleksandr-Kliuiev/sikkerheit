# Установленный агент под launchd на Mac mini

2026-10-23: по запросу владельца подготовлен временный системный прогон без MDM. Read-only preflight подтвердил отсутствие Agent directory, plist, launchd job и package receipt; macOS 26.6.2 / ARM64, console UID501. Первый запуск выявил различие MAC-009 между system launchd и console user; после исправления bootstrap/audit context повтор прошёл 28/28 checks, все 10 MAC checks collected, baseline и cleanup подтверждены. [Протокол](../reports/2026-10-23-macos-mini-launchd.md). Прежний root CLI не заменяет эту проверку.

## Состав короткого прогона

Регистрация и доставка позже подтверждены отдельным [installed-backend профилем](macos-installed-backend-lab.md): 16/16 checks + backend 1/1, два native batch, точный retry после lost receipt/SIGKILL и сетевой revoke. Это отдельное доказательство, не часть описанного ниже offline PKG lifecycle.

- Установка свежего unsigned ARM64 PKG 0.3.3, проверка всех payload hashes, receipt и реального UID службы. Конфигурация пакета указывает только loopback `https://127.0.0.1:9/`.
- Права root/0700/0600 и отказ второго экземпляра.
- System Keychain: подпись, nonextractability и AES-GCM через временный **system launchd job**, запускающий установленный бинарный файл; отдельная GUID identity сохраняется и проверяется после обновления/возврата PKG. Используются только временные лабораторные теги.
- Все MAC-001…010 собирает настоящий AgentWorker под system launchd по синтетической сохранённой конфигурации. Нет deviceId, enrollment token и подключения клиента; это не квалификация регистрации/доставки на backend. Сохраняются batch и collectionStatus/reasonCode по каждой проверке; MAC-009 сверяется с console-user read ОС.
- SIGKILL, автоматическое восстановление launchd, serviceStarts/lastCrashAt, побайтовые hashes очереди, installation identity и монотонный sequence.
- Чистый stop/start; временный BSD `UF_IMMUTABLE` только на собственном каталоге данных, подтверждение отказа старта и восстановления после снятия флага. Это отказ изменения файловой системы, не OS ACL и не SQLite FULL.
- Реальный install 0.3.3 → синтетический upgrade 0.3.4 → возврат 0.3.3. На каждом этапе payload/receipt/TLS factory; очередь и собственная System Keychain identity сохраняются.
- Uninstall сохраняет состояние; затем helper удаляет только созданное им состояние при доказанном отсутствии прежней установки. Сверяются launchd definitions, boot time, proxy и receipts. Перезагрузка, sleep, logout, CA/trust, настройки блокировки/обновлений и MDM не меняются.

## Подготовка и запуск

Новые production dependencies не нужны; используются существующие .NET runtime packs и Apple pkgbuild. `prepare_launchd_lab.py` копирует исходники и helpers до сборки, работает в новом каталоге, сохраняет source/bundle manifests и SHA архива. Рабочие lock files не меняются. Development Package 0.3.2 не пересобирается.

```sh
python3 -I tools/macos/prepare_launchd_lab.py --output .dev/launchd-lab-NEW/frozen
python3 -I tools/macos/launchd_remote.py stage --frozen .dev/launchd-lab-NEW/frozen --work .dev/launchd-lab-NEW/remote
```

Владелец выполняет напечатанный короткий sudo launcher **в Terminal Mac mini**, пароль только локально. Root helper повторяет preflight, проверяет manifest и копирует файлы в собственный root-owned GUID-каталог. Существующую установку/receipt он отвергает. При ошибках выполняет scoped cleanup и сохраняет failed result; неполный cleanup нельзя считать успехом или удалять оставшийся staging без проверки.

```sh
python3 -I tools/macos/launchd_remote.py fetch --work .dev/launchd-lab-NEW/remote
python3 -I tools/macos/launchd_remote.py cleanup --work .dev/launchd-lab-NEW/remote
```

`fetch` проверяет SHA возвращённого архива. Перед cleanup нужно проверить все cases, очередь, реальные MAC statuses, baseline и удаление установки/root-каталога. Controller удаляет только свой проверенный staging и launcher. Если был установлен какой-либо реальный агент, этот сценарий не применять: нужен отдельный план сохранения/возврата существующей identity.

## Что ещё возможно без MDM

| Проверка | Условие |
| --- | --- |
| Перезагрузка до входа | Отдельное окно и локальная помощь при FileVault unlock; текущий прогон не перезагружает mini |
| Sleep/wake | Отдельное окно с возможностью локально разбудить Mac и восстановить SSH |
| Logout / fast user switching | Согласованное окно и второй тестовый пользователь; fixtures уже покрывают потерю/смену console owner |
| Настоящий ограниченный disk-full | Отдельный малый тестовый том для собственных данных; нельзя заполнять системный диск |
| Положительные XProtect receipts | Реально присутствующие Apple receipts; отсутствие на этом mini нельзя заменять синтетической установкой receipts |
| Developer ID / notarization | Подписанные кандидаты и доступ владельца к Apple программе |
| Управляемая блокировка/MDM precedence | Нужен настоящий MDM профиль на управляемом тестовом Mac |
| Физический Intel | Нужен отдельный Intel Mac; ARM64 mini его не квалифицирует |

Семидневный прогон для этого короткого профиля не требуется. Пройти доступные строки не означает закрыть полный macOS release gate.
