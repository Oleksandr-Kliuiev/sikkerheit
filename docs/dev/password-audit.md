# Локальный прототип аудита паролей

Состояние на 2026-10-25: `tools/password_audit/` реализует локальный анализ явно переданных CSV-экспортов. Это отдельный инструмент, без интеграции с установленной службой агента, Graph или живыми vault API. В исходниках портала есть локальный просмотр закрытого результата v2; загрузки на сервер и сохранения истории нет. Пользовательские пароли в этой сессии не читались; проверка выполнена на искусственных данных.

Для выбора scope/источников без ручного JSON добавлен [локальный терминальный мастер](password-audit-session.md). Он вызывает общий анализатор после явного RUN, скрывает ввод, по умолчанию сохраняет только result. Optional scope содержит рабочие usernames и хранится отдельно. Читается весь выбранный CSV; scope ограничивает анализ/вывод, а не чтение остальных байтов файла.

[Linux-слой](password-audit-linux.md): descriptor-based filesystem/ACL guard и настоящий foreground controlling terminal. ARM64 overlay/ext и x64/ext через действующий SSH-сервер hermes проверены. Tmpfs без ACL даёт явный отказ. Реальные browser exports, другие desktop/SSH deployments и FS требуют отдельной квалификации.

## Подтверждённые возможности

- Форматы `chromium` (колонки `url`, `username`, `password`, опциональные `name`, `note`, `notes`), `firefox`, `apple` и `bitwarden` CSV. Apple: `URL` либо `Url`, `Username`, `Password`, опциональные `Title`, `Notes`, `OTPAuth`; одновременные URL/Url отклоняются. Проверены структуры на искусственных файлах, а не реальные экспорты из каждой версии приложения. Другие структуры отклоняются.
- Явный scope: точные рабочие usernames и канонические имена сервисов. Запись должна соответствовать обоим спискам. Личные записи вне scope исключаются до анализа. Имена и заметки из CSV, URL paths/query и TOTP secrets не попадают в результат.
- Проверка минимальной длины по заданной политике, по умолчанию 15 символов; при переданном локальном blocklist — точное совпадение. Это ограниченная проверка требований, а не оценка энтропии или универсальной надёжности пароля.
- Повторное использование одинакового пароля у разных выбранных account/service. Дубликаты одного account/service не увеличивают число других аккаунтов с тем же паролем. Сравнение использует случайный HMAC-ключ текущего процесса; ключ и хеши не выводятся.
- Точное сравнение с явно переданным локальным корпусом `SHA1:count`. Совпадение означает наличие пароля в этом корпусе, не взлом конкретного аккаунта. Отсутствие совпадения не доказывает отсутствие утечки. Без корпуса `exposedEntries=null`, у записей `breachStatus=not_checked`.
- Пустой password означает недоступное значение: это может быть passkey/SSO/неполный экспорт. Он не считается слабым паролем или доказательством отсутствия защиты.
- MFA не оценивается: `mfaStatus=not_checked`, в том числе при заполненном `login_totp`.
- Выход содержит только номер записи, ссылку на позицию аккаунта в scope, hostname сервиса, результаты и полноту. При нулевой выборке `assessmentStatus=no_scoped_entries`; при недоступном пароле/непонятном сервисе — `partial`. Значения `passed` или `secure` отсутствуют.
- `observedAt` — время локального анализа. Свежесть самого экспорта не подтверждена: `sourceFreshness=not_verified`. Старый экспорт не доказывает текущее состояние аккаунта.

## Запуск без секретов

```bash
python3 -I tools/password_audit/audit.py --demo
python3 -I -m unittest discover -s tools/password_audit/tests -v
```

Демо полностью строится в памяти, показывает один короткий пароль, повтор на двух сервисах, два совпадения с искусственным корпусом, исключённую личную запись и недоступный пароль. Никакие browser profiles, Keychain/DPAPI, пользовательские файлы или внешние сервисы не читаются.

## Явный локальный экспорт

Этот режим нужен только для отдельно согласованной проверки выбранного экспорта. File-privacy квалифицирован на перечисленных POSIX-средах. Windows ACL/NTFS и пользовательский console-слой реализованы; нативный синтетический прогон на Windows x64 выполнен 26 октября, а ARM64, реальные экспорты и прочие среды отдельно не квалифицированы. Клиентский пилот ещё не допущен; [Windows runbook](password-audit-windows.md). Режим `--demo` остаётся доступным.

Пример scope, создаваемого оператором в закрытом локальном каталоге:

```json
{
  "schemaVersion": "password-audit-scope-v1",
  "accounts": ["worker@example.test"],
  "services": ["app.example.test", "mail.example.test"]
}
```

```bash
python3 -I tools/password_audit/audit.py \
  --input /private/operator/export.csv \
  --scope /private/operator/scope.json \
  --format chromium \
  --output /private/operator/audit-result.json
```

Входы должны быть обычными файлами текущего пользователя, без symlink/hardlink и без прав группы/остальных (`0600` или `0400`). Проверяются дополнительные ACL на открытом descriptor: macOS через системный `acl_get_fd_np`, Linux через `system.posix_acl_access` только на допустимой локальной модели FS. Любой extended ACL, включая masked named-user ACL, отклоняется; невозможность проверки также означает отказ. Другие POSIX-платформы закрыты. На этом Mac подтверждён реальный случай: `0600` без ACL читается, после `everyone allow read` чтение отклоняется, после удаления ACL снова разрешено. Native Linux aarch64 ACL/TTY прогоны — в отдельном runbook; границы FS/x64 там же. Инструмент сам не меняет permissions/ACL исходников и не создаёт копии. CSV ограничен 4 MiB/5000 записей, scope — 64 KiB, blocklist — 1 MiB, корпус — 16 MiB. Это небольшой corpus для прототипа; полный многогигабайтный HIBP dump не поддерживается. Опции: `--minimum-length`, `--blocklist`, `--pwned-corpus`.

Каталог назначения на POSIX открывается по файловому дескриптору; он должен быть обычным каталогом владельца или root без записи для группы/остальных и без дополнительных ACL. Символическая ссылка на сам каталог отклоняется. Если каталог результата заменён во время операции, программа сообщает об ошибке и очищает только свой файл в первоначально открытом каталоге. Эти усиления проверены локально на macOS и в synthetic Linux ARM64 контейнере на overlay/ext; Linux x64 SSH и другие файловые системы после изменения требуют повторной квалификации.

Результат создаётся как новый приватный файл: POSIX `0600` с проверкой owner/link/ACL, Windows `CREATE_NEW` с protected DACL и проверками handles. Существующий файл не перезаписывается. Отказ privacy guard запрещает запись; demo в stdout остаётся доступным. При ошибке writer пытается удалить только собственные outputs (POSIX device/inode; Windows исходный handle) и отдельно сообщает о неудачной очистке. Windows x64 synthetic qualification выполнена; ARM64 и реальные экспорты остаются открыты. Пароли и полные хеши отсутствуют в выводе, сообщениях об ошибках и результате. Программа обрабатывает секреты в памяти Python; гарантированное обнуление памяти, защита от OS crash dumps/swap и native lifecycle этим прототипом не подтверждены.

Обычный browser CSV содержит открытые секреты. Реальные экспорты не помещать в Git, общие папки, синхронизацию или backup. Политика его создания, локального хранения и удаления должна быть согласована до пользовательского пилота. [Проект порядка для согласования](password-audit-retention-draft.md) подготовлен, но ещё не является утверждённой политикой. Прототип не создаёт экспорт и не удаляет исходник автоматически.

## Матрица способов подключения

| Источник | Сейчас | Следующий проверяемый шаг |
| --- | --- | --- |
| Chromium/Firefox/Apple CSV | Локальный parser и общий screening на fixtures | Свежий разрешённый экспорт из каждой версии браузера; scope/OS privacy/native QA |
| Bitwarden CSV | Локальный parser; заметки и TOTP не выводятся | Подтверждение реального формата и разрешённой рабочей области |
| 1Password Business Watchtower | Проверена документация административных отчётов | Проверить поддерживаемую передачу сводки без раскрытия секретов; наличие отчёта не доказывает наличие API |
| Автоматический browser/vault connector | Не реализован | Выбрать один продукт, проверить официальный механизм и участие пользователя |
| Windows пользовательский компонент | ACL/NTFS/handle IO и existing user console реализованы в локальном мастере | Windows x64 synthetic ACL и hidden input проверены; ARM64, реальные экспорты, упаковка и lifecycle остаются открыты |
| Локальный операторский мастер | Terminal flow nb/nn/en, native PTY Mac и Linux ARM64/x64 SSH; Windows-модели проходят | Реальные версии/разрешённые экспорты, Windows native qualification и упаковка отдельно |
| Портал | Локальный просмотр v2 в исходниках, без отправки файла/сохранения | Live qualification отдельно; это не источник authenticated findings |
| Sikkerheit API/отчёт | Не подключены | Серверный контракт, provenance, RLS/retention/export/delete только после квалификации источников |
| Entra MFA/risk | Существующие проверки MFA отдельно | Новые разрешения и лицензии для risk/sign-in API, отдельная квалификация |

Новые production libraries, подписки, права и подключения этот прототип не добавляет. Наличие кода не является допуском чтения реальных пользовательских хранилищ.

## Первичные источники

- [Google: импорт/экспорт и проверка сохранённых паролей](https://support.google.com/chrome/answer/13068232).
- [Mozilla: экспорт паролей Firefox](https://support.mozilla.org/en-US/kb/export-login-data-firefox).
- [Bitwarden: документированные CSV-структуры](https://bitwarden.com/help/condition-bitwarden-import/).
- [1Password: административные отчёты и ограничения доступа/свежести](https://support.1password.com/reports/).
- [HIBP: форматы и смысл Pwned Passwords](https://haveibeenpwned.com/API/v3#PwnedPasswords).

## Несколько браузеров и профилей: v2

По указанию владельца учитываются все браузеры, а не один выбранный продукт. Это реализовано как открываемая для расширения матрица адаптеров и **явный список ожидаемых источников**. Наличие общего движка не доказывает совместимость конкретной версии браузера. Автоматического поиска установленных браузеров, профилей, аккаунтов и расширений нет. «Все заявленные источники предоставлены» не означает «все источники на компьютере найдены».

Общий `catalog.json` читают Python и портал:

| Продукты | Адаптер CSV | Уровень подтверждения |
| --- | --- | --- |
| Chrome, Edge, Brave, Opera, Opera GX, Vivaldi, Chromium, Arc | `chromium` | Только соответствующая структура CSV на synthetic fixtures; конкретный браузер/версия не квалифицированы |
| Firefox, LibreWolf, Waterfox | `firefox` | То же; производные требуют отдельной реальной проверки |
| Safari, Apple Passwords / iCloud | `apple` | Структура по открытому importer Bitwarden, без чтения Keychain; реальный export ещё нужен |
| Bitwarden | `bitwarden` | Структура CSV, не live vault API |
| Tor Browser, Orion, Samsung Internet, DuckDuckGo, Yandex Browser, другие браузеры | Нет | Явный `unsupported`, не нулевая успешная проверка |
| 1Password, KeePassXC, Dashlane, NordPass, Proton Pass, другие менеджеры | Нет | Явный `unsupported`; это состояние нашего адаптера, не утверждение, что продукт не умеет экспорт |

Мобильные варианты, portable builds и каждый профиль — отдельные источники и квалификации. Неизвестный браузер включается как `other_browser`, неизвестный менеджер как `other_manager`. Новый формат не угадывается по значениям секретных колонок. Список предлагаемых адаптеров: `python3 -I tools/password_audit/audit.py --list-sources`.

Для v2 scope добавляет `organizationId`, `scopeId` и `sources`. UUID задаёт оператор; это маршрутизация локального результата, а не подтверждение подлинности или согласия клиента. Один scope — до 32 источников для выбранной рабочей области. Один профиль/хранилище — одна позиция, даже если несколько позиций имеют одинаковое приложение.

```json
{
  "schemaVersion": "password-audit-scope-v2",
  "organizationId": "00000000-0000-4000-8000-000000000001",
  "scopeId": "00000000-0000-4000-8000-000000000042",
  "accounts": ["worker@example.test"],
  "services": ["app.example.test", "mail.example.test"],
  "sources": [
    {"sourceId": "source-1", "application": "chrome"},
    {"sourceId": "source-2", "application": "firefox"},
    {"sourceId": "source-3", "application": "safari"},
    {"sourceId": "source-4", "application": "other_browser"}
  ]
}
```

```bash
python3 -I tools/password_audit/audit.py \
  --scope /private/operator/scope-v2.json \
  --export source-1=/private/operator/chrome.csv \
  --export source-2=/private/operator/firefox.csv \
  --output /private/operator/audit-result-v2.json
```

В этом примере Safari останется `not_provided`, неизвестный браузер — `unsupported`. Этот режим использует те же native privacy/session guards; он не заменяет Windows-квалификацию. Необъявленная/повторная позиция и файл для unsupported-адаптера отклоняются до чтения этого файла. На файл действуют прежние 4 MiB/5000 строк, на весь запуск — 20 MiB/5000 строк. Scope и output сохраняют прежние локальные guards; v1 CLI продолжает работать отдельно.

Пароли из переданных источников сравниваются в одном процессе с новым случайным HMAC-ключом. Повтор — одинаковый пароль в разных `(accountRef, service)` среди выбранных записей. Копии одного аккаунта/сервиса в нескольких браузерах не считаются разными аккаунтами для этой проверки. Счётчики результата считают **записи**, включая копии, а не уникальных пользователей; одна запись может иметь несколько причин.

Результат `password-audit-local-v2` содержит прежние policy/summary/scope/entries/limitations, `organizationId`, `scopeId` и `sources` вместо одиночного `source`. У записи добавлен `sourceId`; `entry` — строка внутри данного экспорта. У источника есть приложение, формат, статус и собственная coverage. `not_provided` и `unsupported` имеют нулевые счётчики. Общая coverage — точная сумма источников; при неполном наборе источников и ненулевой выборке статус `partial`. Полные username, пароли, password hashes, имена файлов, пути, заголовки, заметки и TOTP в результат не включаются. Hostnames и aliases всё равно следует считать клиентскими данными.

## Локальный просмотр в портале

Вкладка клиента **Password audit / Passordrevisjon** открывает только закрытый result v2 JSON до 4 MiB. CSV, старый unbound v1, неизвестные поля на любом уровне, неверные типы/enum/счётчики, повтор записи, будущая/невозможная дата и UUID другого клиента отклоняются. Ошибки статические; содержимое/имя файла не выводится. V2 fixture совместно проверяется Python и TypeScript.

Результат остаётся в памяти вкладки: нет fetch/upload, localStorage/sessionStorage, серверной записи и автоматического создания findings. Смена клиента, уход со страницы и Clear удаляют отображаемое состояние; позднее завершение file read не возвращает старый результат. Это не гарантированное обнуление памяти браузера. Файл не подписан; проверка формата/UUID не превращает его в аутентифицированное доказательство.

Показаны приоритеты, заданная минимальная длина/наличие blocklist, пробелы по источникам, недоступные пароли и действия в исходном сервисе. MFA всегда `not_checked`, свежесть экспорта всегда `not_verified`. Пустой результат/отсутствие флагов не получает зелёный «безопасно». Изменившиеся файлы не сравниваются как подтверждённое исправление. Серверная история, связи с устройством/пользовательским согласием и проверка исправления остаются следующими этапами.

Демо для просмотра без секретов: кнопка **Show synthetic example** либо CLI с UUID выбранного клиента:

```bash
python3 -I tools/password_audit/audit.py --demo \
  --organization-id 00000000-0000-4000-8000-000000000001 \
  --output /private/operator/synthetic-result-v2.json
```

### Дополнительные первичные источники

- [Microsoft: desktop CSV export, ограничения мобильного Edge](https://support.microsoft.com/en-us/edge/export-passwords-in-microsoft-edge).
- [Brave: встроенный manager и CSV export](https://support.brave.com/hc/en-us/articles/360018185951-How-do-I-use-the-built-in-password-manager).
- [Opera: CSV import/export](https://help.opera.com/en/latest/Web-preferences/).
- [Vivaldi: экспорт паролей](https://help.vivaldi.com/desktop/privacy/password-management/).
- [Apple: CSV export и исключённые виды аккаунтов](https://support.apple.com/en-gb/guide/passwords/mchl35b12625/3.0/mac/27).
- [Открытый код Bitwarden: поля Safari CSV](https://github.com/bitwarden/clients/blob/main/libs/importer/src/importers/safari-csv-importer.ts).
- [Apple: получение ACL по descriptor и освобождение результата](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/acl_get_fd.3.html). Обработка NULL/ENOENT дополнительно проверена на текущем APFS, как описано в протоколе.
