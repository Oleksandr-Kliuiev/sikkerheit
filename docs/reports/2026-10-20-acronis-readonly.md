# Acronis через Atera: подготовка API — 2026-10-20

## Запрос и результат

Владелец выбрал Acronis через Atera и поручил подготовить API только для чтения, без активации платной подписки. Добавлен локальный exporter на Python standard library; новые production dependencies не добавлены. [Настройка и ограничения](../dev/acronis-readonly.md).

Изменения:

- `tools/acronis/settings.py`: закрытый config, явная карта organization/Atera/Acronis/resource, private regular files и output без overwrite, UTC/JSON/лимиты.
- `tools/acronis/client.py`: OAuth client_credentials только в token endpoint; фиксированная allowlist GET resource/tasks, viewer/read scopes, TLS 1.2+, без redirect/retry/proxy discovery; bounded pages/requests/bytes/deadline.
- `tools/acronis/collect.py`: scoped task states/times, failed/warning/cancelled handling, exact restore task + подтверждение проверки данных → существующий AssuranceSnapshot для BackupSnapshotFile. Raw context, имена и секреты не экспортируются.
- `tools/acronis/save_credentials.py`: будущий owner-local hidden input существующего client ID/secret, новый файл 0600; без сети или создания client.
- `tools/acronis/config.example.json`: синтетические ID, все три flags false, credentials отсутствуют.
- Следующим запросом владелец поручил добавить и запустить offline tests: добавлены `tools/acronis/tests/acronis_support.py`, `test_client.py`, `test_collection.py`, `test_settings.py`, `test_cli.py`. Команда запуска добавлена в существующий job atera-offline в `.github/workflows/ci.yml`.
- Документация: новый runbook, обновлены organization assurance/context map/workflow/dev README и статус предыдущего пакета.

## Выполненная проверка

| Проверка | Результат |
| --- | --- |
| Python AST / JSON syntax | 4 Python файла и example JSON разобраны без ошибок |
| Acronis adapter unittest | 68/68, без пропусков; `.dev/acronis-tests.log` |
| Assurance source regression | 6/6; `.dev/acronis-assurance-regression.log` |
| Atera regression | 34/34; `.dev/acronis-atera-regression.log` |
| Source text lint | Успешно |
| git diff --check | Успешно |
| Credentials exclusion | `.dev/acronis/credentials.json` покрыт существующим gitignore |
| Frozen manifest/VALIDATION/REVIEW-BUNDLE | Diff отсутствует; сборка/tag/ZIP не запускались |

На первом этапе выполнялись только статические проверки; по следующему запросу владельца добавлены и запущены тесты выше. Предыдущие 302/200/63 результатов организационного пакета к ним не относятся. Новые тесты используют Python standard library, synthetic API replies/config/credentials и отдельные временные каталоги. На каждом тесте DNS и socket connections запрещены через mocks с проверкой отсутствия попыток. Реальный HTTPSConnection заменён fake transport; полный CLI flow проходит OAuth/resource/paginated backup/restore/export без сети. Temporary credential fixtures не являются рабочими API clients и удаляются после тестов. CI step добавлен, удалённый запуск CI не выполнялся.

Проверены: wire format OAuth и проверка TLS certificates; запрет операций записи/чужих endpoints и broad token scopes; корректность прямых/вложенных cursors, duplicate/page/request/byte/time limits; 3xx/401/403/429/5xx без redirect/retry; malformed JSON и private file guards; строгие tenant/resource/type/time и legacy identity mappings; failed/running/unknown backup, warnings и late failure; только конкретный restore task с проверкой содержимого; соответствие output закрытой AssuranceSnapshot schema. Unknown retention/immutable не берутся из произвольных context полей. Секреты/PII не появляются в stdout/snapshot, ошибка/interrupt не сохраняет частичный output, существующие файлы не заменяются, token/client secret очищаются из объекта клиента.

Production код адаптера в этом запросе не менялся: сценарии прошли на подготовленной реализации. Существующие пользовательские изменения сохранены. Прохождение mocks не подтверждает работоспособность конкретного Atera reseller account, read-only inheritance или фактических API responses.

## Что не активировано и остаётся на квалификацию

Ни trial, ни paid subscription не активированы. API clients/credentials, backup plans, restore jobs, customer provisioning и новые права не создавались. Acronis/Atera live API не вызывался, source files не публиковались, Assurance/Jobs/deploy не включались. Внешний доступ использовался только для чтения публичной документации.

До будущего подключения: согласованный customer/region и договор, существующий read-only client, точный mapping и task type qualification, реальные ответы и pagination/throttle/ACL, проверка восстановления содержимого. Scope параметр token не заменяет проверку inherited roles.

Task/resource feed не доказывает фактические retention/immutability; exporter сохраняет null, поэтому полный SYS-005 остаётся unknown без квалифицированного archive/storage источника. Обычный успешный restore не становится restore test: нужен exact task и подтверждение техника. Статический список mappings не доказывает полный парк: expectedWorkloadIds и coverage сверяются отдельно. Ошибка будущего fetch не перезаписывает live input; старый snapshot становится unknown по maxSnapshotAgeHours, немедленную недоступность должен отражать процесс доставки.

Итог: интеграционный код и процедура подключения подготовлены, подписка и рабочее подключение не активированы; production qualification остаётся открытой.
