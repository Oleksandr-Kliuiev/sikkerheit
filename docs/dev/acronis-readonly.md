# Acronis Cyber Protect Cloud через Atera: подготовка API

**2026-10-21: владелец отложил Acronis.** Код и offline tests сохранены, интеграция остаётся выключенной; активацию/trial и live API не продолжать без нового запроса. Текущий первый пилот — [M365 tenant компании](company-m365-pilot.md).

Состояние на 2026-10-20: владелец выбрал Acronis через Atera и разрешил подготовку API только для чтения, без активации платной подписки. Реализован локальный exporter в `tools/acronis/`, использующий существующий вход [organization assurance](organization-assurance.md). Подписка/trial, API client, credentials и задания не создавались; live API не вызывался. Конфигурация выключена.

## Что делает адаптер

Собирает статусы **явно сопоставленных** workloads одного Acronis customer: дату последнего успешного backup, последнюю попытку и её результат. Полностью прочитанный набор mapped tasks даёт complete=true; это не утверждение полного охвата всех объектов клиента. Область expectedWorkloadIds в SYS-005/SYS-006 назначается отдельно. Пустые task feeds дают неизвестную дату, а не успешное резервирование.

Выход — `AssuranceSnapshot` / assurance-v1, provider=acronis-atera, mail=null. Он подключается через существующий `Assurance.Customers[organizationId].BackupSnapshotFile`; UI, новые HTTP endpoints, миграции или production dependencies для этого не нужны.

| Факт | Правило |
| --- | --- |
| lastSuccessAt | completedAt только завершённого backup task с result.code=ok без warnings |
| lastAttemptAt/status | Для завершённой попытки completedAt, для незавершённой startedAt/enqueuedAt; warning/cancelled/error/abandoned/timedout не считаются успехом |
| retentionDays, immutable | null: Task Manager не подтверждает эти свойства архива. Значения политики не подменяются гарантией неизменяемости хранилища |
| lastRestoreTestAt/result | Только конкретный taskId из restoreTests, совпадающие tenant/resource/type, завершённая операция и подтверждение техника verifiedAt/verificationResult. Дата результата остаётся completedAt, чтобы ручное подтверждение не обновляло возраст старого восстановления |

Неизвестный retention не позволит SYS-005 подтвердить полное соответствие SLA. requireImmutable не включать на основании названия продукта. Полную проверку хранения нужно дополнить квалифицированным источником реальных archive/storage facts после появления tenant/API. Общий `backup_import.py` остаётся входом для полного нормализованного provider evidence; текущий exporter не объединяет его с неподтверждёнными метаданными.

## Граница API и права

Операции жёстко ограничены кодом, произвольные endpoints/HTTP methods не принимаются:

| Метод | Путь | Назначение |
| --- | --- | --- |
| POST | /api/2/idp/token | Только client_credentials authentication; не активация и не изменение подписки |
| GET | /api/resource_management/v4/resources/{mappedResourceId} | Проверка resource ID и tenant_id |
| GET | /api/task_manager/v2/tasks | Backup tasks с resourceId и явными типами; bounded cursor pagination |
| GET | /api/task_manager/v2/tasks/{confirmedRestoreTaskId} | Только перечисленные проверочные восстановления |

OAuth запрашивает `urn:acronis.com::task_manager::viewer` и `urn:acronis.com::resource_management::read`. Если token response содержит scope, дополнительные права отклоняются. Если scope опущен, он не выдумывается: обязательное readOnlyAccessConfirmed задаёт владелец после сверки реальных ролей. Acronis API client наследует access policies создавшего его пользователя; получение токена и фильтр GET сами по себе не доказывают ограничения credential. При возможности использовать отдельную read-only identity и минимальный customer scope; права reseller account через Atera ещё не проверены. Нет автоматического создания client, изменения ролей, fallback на admin или расширения scopes при 403.

Data center URL берётся из подтверждённых параметров API client. Допускается один HTTPS host под acronis.com/acronis.cloud, без custom port, userinfo, пути, query или fragment; redirect запрещён. Пример eu2-cloud.acronis.com — из документации, он не назначает регион аккаунта. Atera API key для Acronis не используется, Atera subscription/billing API не вызывается.

Tenant/resource проверяются в каждом ответе. Современный UUID обязателен в mapping. Старый numeric tenant ID допустим только как дополнительная явно подтверждённая привязка acronisLegacyTenantId: задачи старого API иногда возвращают numeric identity. Если пришли и UUID, и numeric ID, оба должны совпадать. Объекты без tenant identity не принимаются. Нельзя выбирать клиента по имени или считать совпадение имени машины доказательством scope.

Типы backup tasks задаются точно: документированные M365 UserMailboxBackup, SPBackup, ODBackup; типы native Windows/Mac нужно подтвердить на фактическом tenant (встречаются UUID command types). Нет угадывания типа по названию, context.title или policy name. M365 workload нужно сопоставить на нужной гранулярности mailbox/site/drive; aggregate tenant task не доказывает backup каждого mailbox. mappingConfirmed разрешается только после этой сверки. Разные restore и backup types обязательны.

## Подготовка локальных файлов без сети

Только macOS/Linux POSIX exporter. На Windows закрытый ACL и запуск exporter требуют отдельной квалификации; Windows backup агенты Acronis от этого ограничения инструмента не зависят. Все пути должны быть без symlinks, входные файлы 0600 в папке 0700 того же владельца. Нельзя класть секреты в аргументы CLI, tracked JSON или журнал.

```bash
mkdir -m 700 -p .dev/acronis
cp tools/acronis/config.example.json .dev/acronis/config.json
chmod 600 .dev/acronis/config.json
python3 -I tools/acronis/collect.py --config .dev/acronis/config.json
```

Это offline plan: не читает credentials и не делает API запросов. Все ID в example синтетические; enabled/readOnlyAccessConfirmed/mappingConfirmed=false. Сначала заменить organizationId, Atera customer ID, Acronis UUID и resource IDs на согласованную карту. Один запуск — одна организация/customer, несколько организаций не смешиваются. Server mapping AteraCustomerId должен соответствовать тому же клиенту.

## Когда будут существующие доступы и разрешение на подключение

До включения сверить region/DPA/договор, read-only inheritance, scope и task types на согласованном test customer. Если для получения API нужен trial или подписка, остановиться до отдельного согласования: Atera предупреждает об автоматическом переходе trial на платный тариф. Подготовка кода не является разрешением его активировать.

Сохранение уже существующего client ID/secret выполняется владельцем в интерактивном терминале, ввод скрытый:

```bash
python3 -I tools/acronis/save_credentials.py
```

Создаёт только новый `.dev/acronis/credentials.json` (0600), не заменяет существующий файл, не регистрирует приложение. После квалификации выставить три flags в приватном config. Будущая команда чтения:

```bash
python3 -I tools/acronis/collect.py --config .dev/acronis/config.json --fetch --credentials .dev/acronis/credentials.json --output .dev/acronis/backup-draft-new.json
```

Эта команда **не выполнялась**. Она сохраняет новый private draft, не публикует его в сервис и не перезаписывает live source. Владелец проверяет organization/workload scope, затем доставляет snapshot в BackupSnapshotFile атомарно с private permissions. Assurance.Enabled остаётся отдельным opt-in. При ошибке запроса draft не создаётся, live snapshot не меняется; старые данные остаются допустимы только до maxSnapshotAgeHours, затем правило даёт unknown. Немедленное отражение transport failure требует от процесса доставки пометить источник недоступным, а не переиздавать старый pass с новой датой.

Для verified restore task запись внутри workload.restoreTests выглядит так (синтетический пример формы, не реальный proof):

```json
{
  "taskId": "123456789012345678",
  "taskType": "UserMailboxRestore",
  "verifiedAt": "2026-10-20T12:00:00Z",
  "verificationResult": "success"
}
```

Техник подтверждает фактическую проверку восстановленного содержимого. Обычный успешный restore без такого подтверждения не становится restore test. Нельзя добавлять taskId заранее или использовать дату подтверждения для повторного продления старого теста. Полученные через API raw context/payload, имена, UPN и error messages не сохраняются. Конфигурация с proof — доверенный private вход владельца, не доказательство с цифровой подписью.

## Лимиты и откат

До 2000 mappings, 20 backup types и 20 restore proofs на workload; не более 100 страниц × 100 tasks на workload, 500 запросов и 32 MiB за один запуск. Ответ ≤2 MiB, private JSON ≤8 MiB, timeout запроса 20 секунд, общий budget около 240 секунд с остановкой чтения. На большом scope нужно заранее проверить вместимость; усечённый набор не сохраняется как complete. Повторяющийся cursor/task ID, отсутствующая pagination metadata, неверные даты, чужой tenant/resource, 401/403/429/5xx останавливают сбор. Нет автоматических retry, redirect, установки агента, запуска backup/restore или изменения retention/тарифов. TLS минимум 1.2 с системной проверкой сертификата, без OS proxy discovery и TLS bypass.

Откат: enabled=false, отключить будущий локальный запуск exporter; при необходимости Assurance.Enabled=false. Исторические observations не удалять. Секреты создаются и отзываются владельцем отдельно. Пакет 0.3.2 не пересобирается.

## Проверка без реального подключения

По отдельному запросу владельца добавлены и выполнены 68 unittest tests в `tools/acronis/tests/`. Только synthetic config/credentials, API responses в памяти и временные private files. Каждый тест блокирует DNS, socket.connect/connect_ex и create_connection и проверяет, что блокировки не вызывались. HTTP подменяется до обращения к сети. Реальные сохранённые credentials не читаются; example config остаётся выключенным.

```bash
python3 -I -m unittest discover -s tools/acronis/tests -v
```

Покрыты OAuth request/TLS, allowlist GET и token POST, scope/tenant/resource/type, пагинация и лимиты, ошибки без retry, backup/restore semantics, closed AssuranceSnapshot, unknown retention/immutable, отсутствие секретов и частичных outputs, private file permissions/symlink/hardlink/FIFO и hidden credential input. Команда добавлена в существующий CI job atera-offline. Локально также прошли 6 assurance и 34 Atera regression tests. [Точный протокол и границы](../reports/2026-10-20-acronis-readonly.md).

Эти тесты подтверждают локальную реализацию на заданных имитациях; реальная доступность API, inherited roles и особенности reseller account остаются на квалификацию после разрешения подключения.

## Первичные источники

Сверены 2026-10-20; реальная доступность в Atera account ещё не подтверждена.

- [Acronis authentication](https://developer.acronis.com/doc/account-management/v2/guide/getting-started/authenticating.html): client_credentials, data center URL, token endpoint.
- [Access model](https://developer.acronis.com/doc/introduction/access-model.html): наследование access policies и read-only administrator.
- [Task Manager reference](https://developer.acronis.com/doc/tasks/v2/reference/index.html): viewer, task/result/resource/tenant, query и cursors.
- [Pagination](https://developer.acronis.com/doc/tasks/v2/guide/overview/pagination.html): opaque after token, только локальное формирование URL.
- [M365 task types](https://developer.acronis.com/doc/tasks/v2/guide/tasks/fetching-office365-tasks.html).
- [Resource API reference](https://developer.acronis.com/doc/resource-policy-management/v4/reference/index.html): GET resource, tenant_id и read scope.
- [Atera Acronis FAQ](https://support.atera.com/hc/en-us/articles/23238424715292-Acronis-FAQ): интеграция/биллинг и автоматический paid transition trial.
