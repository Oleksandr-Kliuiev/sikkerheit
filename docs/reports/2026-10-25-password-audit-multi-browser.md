# Общий анализ браузерных экспортов и локальный просмотр результатов

2026-10-25. Продолжение [первого пакета](2026-10-25-customer-value-first-increment.md) по указанию владельца «Продолжаем» и уточнению «возьми во внимание все браузеры». Изменения локальные; текущий VPS candidate08/schema0010 не изменялся.

## Результат

- В scope v2 задаются клиент, отдельная рабочая область, рабочие аккаунты/сервисы и ожидаемые браузеры/профили/хранилища. До 32 позиций. Источники не обнаруживаются автоматически. Неизвестные браузеры/менеджеры можно заявить отдельно; неподдерживаемые источники остаются видны как `unsupported`, отсутствующие экспорты — `not_provided`.
- Общий каталог из 26 приложений/вариантов используется Python и TypeScript. Для 14 позиций предложен один из четырёх CSV-адаптеров: Chromium, Firefox, Apple, Bitwarden. Это совместимость проверенной структуры, а не native qualification всех 14 продуктов. Остальные 12 позиций явно не поддержаны. Полная [матрица и ограничения](../dev/password-audit.md).
- В одном процессе анализируются несколько явно переданных CSV. Повтор пароля определяется между разными выбранными account/service, в том числе между браузерами. Копии одного account/service не увеличивают число других аккаунтов. Случайный HMAC-ключ и password hashes не сохраняются. Общие лимиты 20 MiB/5000 строк не обходятся несколькими файлами.
- Добавлен Apple/Safari CSV `URL` либо `Url`/`Username`/`Password`; Notes/OTPAuth/Title не возвращаются. Заполненный TOTP не подтверждает MFA. Подтверждены только синтетические структуры, опирающиеся на открытый importer Bitwarden.
- Закрытый result v2 содержит source coverage, aliases вместо usernames, hostnames вместо полных URLs и результаты проверок. UUID связывает файл с выбранным клиентом для просмотра, но не доказывает происхождение/согласие. V1 CLI сохранён отдельно; портал принимает только v2.
- Вкладка клиента Password audit / Passordrevisjon показывает итог, неполные источники, причины и следующие действия. Файл обрабатывается только в памяти браузера: без upload, persistence и автоматических findings. Есть искусственное демо. Clear/переход к другому клиенту/уход со страницы удаляют отображение; поздние reads не возвращают прежний результат. Список действий ограничен 20 на странице и прокруткой внутри блока.
- Валидатор отклоняет неизвестные поля на каждом уровне, чужого клиента, неверные enum/типы/счётчики/дубли записей/hostnames, невозможную или будущую дату, неподдерживаемую версию и файл свыше 4 MiB. Лимит вмещает проверенный случай 5000 записей с hostname до 253 символов. Ошибки не содержат raw JSON, имён файлов или секретов.
- Никаких `passed`/«аккаунт безопасен» по пустому файлу/отсутствию флагов. Свежесть экспорта не подтверждается, MFA не оценивается, совпадение с корпусом не объявляется взломом аккаунта. Изменение файла не считается подтверждённым исправлением.

## Устранённый пробел file privacy

Прежнего owner/mode/link guard недостаточно для macOS: реальный файл может иметь mode0600 и дополнительный ACL на чтение. Добавлена проверка ACL по открытому descriptor до чтения содержимого. macOS использует системную libc, Linux — `system.posix_acl_access`; production libraries не добавлены. Любой extended ACL отклоняется консервативно, ошибка проверки означает отказ. Windows и неизвестные POSIX-платформы остаются закрытыми.

На этом Mac выполнен native контроль на собственном временном файле с искусственным содержимым: mode0600/no ACL → чтение; `chmod +a everyone allow read`, mode по-прежнему0600 → статический отказ; `chmod -N` → чтение. Временный каталог удалён. Выявленная особенность APFS: отсутствие extended ACL даёт NULL/ENOENT у `acl_get_fd_np`; она подтверждена отдельным контролем и не приравнивает EACCES/другие ошибки к успеху. Изначальная реализация, ожидавшая непустой указатель даже при отсутствии ACL, отказала на положительном контроле; исправлена до успешного итогового прогона. Linux ACL ветка проверена на mock; её native/filesystem qualification отдельно. ACL/permissions существующих пользовательских файлов не менялись.

## Изменённые файлы этого этапа

- `tools/password_audit/`: `catalog.json`, `batch.py`, `privacy.py`, расширения `audit.py`, `engine.py`, `readers.py`; `tests/test_batch.py`, `tests/test_privacy.py`; общий `examples/multi-browser-demo.json` без секретов.
- Портал: `lib/password-audit.ts`/`.test.ts`, `PasswordAuditTab.tsx`/`.test.tsx`, `password-audit.css`, маршрут в `App.tsx`, вкладка в `OrganizationLayout.tsx`, строки nb/nn/en.
- QA: `tools/portal/audit_password_audit.mjs`. Использован skill [ui-layout-audit](/Users/oleksandr/.agents/skills/ui-layout-audit/SKILL.md); новых production dependencies нет.
- Документация: `docs/dev/password-audit.md`, `customer-value-roadmap.md`, README, карта контекста и этот протокол. Прежние изменения Windows release/первого пакета сохранены.

## Проверки

- **164 frontend tests /39 files**: весь портал, включая закрытый parser, shared engine fixture, чужого клиента, raw CSV/лишние поля, отсутствие network/storage, сброс/старый async read и pagination/no-corpus. `npm run lint`, TypeScript и production build проходят. Промежуточная ошибка типов Testing Library в новых тестах исправлена; зависимости/lock-файлы прежние.
- **25 password audit tests** на Mac, без пропусков: прежние13 + multi-source8 + privacy4. Сеть запрещена в engine tests; CLI subprocess использует только собственные искусственные файлы. Настоящие browser profiles, Keychain, vault API и аккаунты не читались.
- Source-text check и `git diff --check` проходят. .NET/backend/agent код на этом этапе не менялся, серверные и native agent suites повторно не запускались; предыдущие257 unit относятся к первому пакету.
- **40 UI layouts** в изолированном headless Chrome:24 результата (nb/nn/en × light/dark ×1440/768/390/320),8 пустых состояний и8 соседних Overview. На каждой комбинации проверен настоящий File API: wrong-client отказ, unknown secret field отказ без echo, valid local JSON, Clear; списки прокручиваются клавиатурой End до последней записи. В localStorage только язык/тема, внешних запросов/API mutations0, runtime/console errors0.
- Итоговый measurable audit: **0errors/0warnings**,40 прежних spacing-info просмотрены.100 icon-off-center hits штатных mobile bottom tabs отдельно проверены по реальной column-геометрии, не скрыты общим фильтром. Сервисные hostnames намеренно видимы и отмечены `data-raw="service-hostname"`: это данные для поиска сервиса, а не internal IDs. Первые48 ложных raw-id предупреждений сняты этой явной маркировкой; скрывать сами hostnames не стали.
- Скриншоты всех24 результатов просмотрены в контактных листах по трём языкам, крупные desktop/mobile изображения проверены дополнительно. Код CSS ограничен `.password-audit`; соседний Overview проверен в8 вариантах. Firefox/WebKit UI на этом этапе не прогонялись; слово «все браузеры» относится к матрице источников, не к результату такого прогона.

Private QA: `.dev/password-audit-20261025/visual/`, `audit.json`, `visual-run.json`, `verification/`. Синтетический пример: `visual/result-en-light-1440.png`; результат движка — версионируемый fixture. Инструкция воспроизведения в `docs/dev/password-audit.md`; визуальный runner требует существующие Playwright и Chromium, ничего не устанавливает.

## Остаток и границы допуска

Следующий шаг — квалификация реальных экспортов по семействам и пользовательского компонента/Windows ACL, затем подтверждённое происхождение результата, серверная изоляция/retention и история. До этого локальный viewer не является источником официальных findings/weekly report и не подтверждает исправления. Гарантированное обнуление памяти Python/браузера, crash dumps/swap, мобильные/portable профили и реальные версии приложений не квалифицированы. Проверка локального ACL не заменяет общий native privacy review.

Deployment, клиентские/личные vaults, новые Graph grants/подписки, tenant connections, credentials, Atera API/заявки и Acronis не затрагивались. Company cutoff5ноября09:30Осло прежний. Новые API, миграции, agent installation, frozen package0.3.2/manifest/ZIP/tag, commit/push не выполнялись.
