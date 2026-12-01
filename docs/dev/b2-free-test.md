# Бесплатная проверка Backblaze B2 EU

## Независимое восстановление B2 — 2026-10-18

Отдельный read-only key только на Mac, 10 pinned versions/2936 bytes, настоящий offline Restic 6/6, оба payload совпадают; `independentRecoveryVerified=true` на синтетике. Production backup/escrow/DR и журнал ещё не допущены. Среди проверенных провайдеров постоянный бесплатный совместимый журнал не подтверждён; выбран кандидат AWS S3 Free plan для временной квалификации, без создания аккаунта/ресурсов. Владелец подтвердил отсутствие прежнего AWS аккаунта; Free plan eligibility, MFA и последующее согласование COMPLIANCE нужны отдельно. [Протокол и следующий шаг](../reports/2026-10-18-independent-recovery.md). 66/66 Python tests; guards, web/jobs и другие VPS приложения сохранены.

**Актуальный результат:** [реальный Restic backup/restore и version-history recovery прошли](../reports/2026-10-18-b2-restic-live.md). Отказ удаления версии и записи вне prefix — 403; полный check/restore исторических файлов и repair исходного repository прошли. Все uploaded versions test prefix — 4133 bytes. **Conditional PUT журнала — 501 NotImplemented**, production guard сохранён. Независимый recovery, настоящая offsite-копия и backend журнала ещё нужны; productionReady=false. Ниже сохранены план/история подготовки; прежние отметки «ещё не запускался» описывают соответствующий этап.

Состояние на 2026-10-18: владелец создал аккаунт `oleksandr@vardahei.no`. В Chrome подтверждены **EU Central, email verified, Two-Factor Verification On**, включён только B2 Cloud Storage. Billing предлагает Enter Payment Method, estimate $0.00. Caps: storage $0.00 / 10 GB, download $0.00 / 1 GB/day, Class B/C по 2500/day; email alerts включены. Эти фактические ограничения UI имеют приоритет над общими рекламными тарифами для данного аккаунта; лимиты не повышались.

Создан **пустой** bucket `sikkerheit-test-backup-20261018`, ID `d2130a7ba86b520ba8130118`, endpoint `s3.eu-central-003.backblazeb2.com`: Private, Encryption Enabled, Keep all versions, Object Lock enabled. После локального создания владельцем правильного Master и запуска API helper получен **Inventory passed**, отчёт от 2026-10-18 20:42:09 UTC. Точный metadata key проверен, private credential file 0600; Master не сохранялся. Консольный Read Only key с `shareFiles` не использовался для квалификации. S3 GET нашим production signer подтвердили Object Lock/versioning/ACL HTTP 200, publicGrant=false; lifecycle GET 404 соответствует отсутствию lifecycle в Native inventory. Default retention не задан — backup bucket не является настроенным COMPLIANCE-журналом. Записи в B2/Restic ещё не выполнялись. Этот документ не разрешает включение web/jobs или замену защищённого журнала обычным хранилищем.

## Выполненный этап: отдельный ключ и синтетический Restic test

Владелец создал key, живой прогон и history recovery выполнены. Команды ниже сохранены для воспроизведения дизайна; не повторять создание/initialization поверх действующей лаборатории. Для нового полного прогона подготовить новый согласованный lab prefix и новые work roots. Следующие открытые этапы — независимый recovery и отдельный реальный backup profile, см. актуальный протокол.

Metadata key не имеет права читать/писать файлы и не расширяется. Подготовлен `tools/vps/b2_restic_lab_setup.py` для **одного нового** ключа на 86400 секунд: только bucket выше и prefix **`restic-lab-20261018/`**, ровно `listBuckets`, `listFiles`, `readFiles`, `writeFiles`. Нет `deleteFiles`, `shareFiles`, `listAllBucketNames`, изменения bucket/retention/keys. По документации S3 Delete без versionId требует writeFiles (marker), удаление конкретной версии требует deleteFiles; фактическое поведение locks и отказ удаления версии ещё нужно испытать. [B2 S3 rights](https://www.backblaze.com/docs/cloud-storage-s3-compatible-app-keys).

Просмотреть план без сети/секретов можно запуском без `--apply`. Владелец локально подтверждает **новый доступ для записи синтетических данных**:

```bash
python3 -I tools/vps/b2_restic_lab_setup.py --apply
```

После проверки плана ввести `CREATE RESTIC LAB KEY` и существующую **правильную Master-пару** в скрытые prompts. Master остаётся только в памяти локального процесса. Дочерний key сохраняется в `.dev/b2-20261018/restic-lab-key/credentials.json` (0600/0700), права/prefix/expiry проверяются после create и новой авторизации. Helper не запускает backup, не меняет bucket и не подменяет metadata key. При ошибке сохраняет sanitized stage/code, create автоматически не повторяется.

После owner-run ключ предназначен для временного использования только в лаборатории выбранного Hostinger KVM 2; туда переносится **только дочерний** prefix-scoped key в private lab root, никогда Master. Production backup config/timer не меняются. `tools/vps/b2_restic_probe.py` принимает fixed prefix/endpoint/bucket и проверяет actual child scope до сети Restic. Создаёт отдельный случайный **лабораторный** Restic password, repository v2, передаёт через stdin 7936 bytes синтетики, делает два snapshot, `check --read-data`, restore обоих со сравнением содержимого, проверяет отсутствие locks. Никаких `--no-lock`, fallback к broader rights, prune или загрузки файлов компании. В отчёте только фазы/exit codes/snapshot IDs, raw output с возможными секретами не сохраняется.

Успех этого прогона будет лишь `basicResticPassed`: до полной квалификации ещё нужны scope/version-delete deny, overwrite/hide/version recovery, независимое восстановление, реальная offsite копия и capacity guard. `resticQualified`, `journalQualified`, `productionReady` остаются false.

Команды/restore уже репетированы **на настоящем Restic 0.19.1 KVM 2 с LOCAL repository**: 8/8 фаз, оба payload восстановлены, locks освобождены. B2 traffic и настоящих credentials в этой репетиции не было; это не live B2 test. Источник — `tools/vps/tests/restic_local_rehearsal.py`, отчёт `.dev/b2-20261018/restic-local-rehearsal.json`; источник инструментов на VPS изолирован в `/srv/sikkerheit-test-artifacts/b2-probe-tools-20261018/`. 47/47 Python tests, build B2MetadataProbe без warnings/errors, source-text и diff check проходят. Новых production dependencies не добавлено.

## Создание аккаунта владельцем

1. Открыть [бесплатную регистрацию](https://www.backblaze.com/sign-up/cloud-storage) в Chrome. При пустой форме проверить её вручную; не обходить CAPTCHA или ограничения сайта автоматическими запросами.
2. Указать `oleksandr@vardahei.no`. Выбрать **EU Central** до окончательного создания аккаунта: регион привязан к аккаунту. Если выбор появляется после проверки email, проверить его до подтверждения. Не соглашаться на US по умолчанию. [Регионы](https://www.backblaze.com/docs/cloud-storage-data-regions).
3. Подтвердить email в том же браузере, задать уникальный пароль локально. Включить MFA; recovery codes сохранить в независимом менеджере паролей. Пароль, коды и application keys не отправлять в чат. [Порядок регистрации](https://www.backblaze.com/docs/en/cloud-storage-enable-backblaze-b2).
4. В My Settings проверить EU Central. Не добавлять карту, не подключать Enterprise, подписку Computer Backup или платные опции.
5. Проверить Caps & Alerts: установить нулевые допустимые платные расходы там, где UI это допускает, уведомления на email владельца. Записать фактические значения. Caps действуют с задержкой до 10 минут и не заменяют контроль размера. Не повышать лимит ради продолжения теста. [Caps](https://www.backblaze.com/docs/cloud-storage-create-and-manage-caps-and-alerts).

Первые 10 GB хранения бесплатны; это суммарный объём аккаунта, включая старые версии и незавершённые загрузки, а не размер одной копии. Внутренний ориентир — максимум **8 000 000 000 bytes**, запас 2 GB; это организационный порог, автоматический account-wide byte guard пока не реализован. В квалификации использовать только несколько KB синтетических данных, без циклического backup/timer. Egress и отдельные виды API также имеют ограничения. Никакой гарантии нулевого счёта только по размеру bucket нет. [Тариф](https://www.backblaze.com/cloud-storage/pricing).

## Совместимость журнала: допуск закрыт

| Требование текущего кода | Результат проверки документации |
| --- | --- |
| Object Lock COMPLIANCE, default 30 дней | B2 имеет Object Lock; фактическое поведение с нашими headers и ограниченным writer ещё не испытано |
| Versioning и replay всех версий | B2 возвращает Enabled; настоящие версии/метаданные и повтор журнала не испытаны |
| Условная запись `If-None-Match: *`, SHA-256 и HEAD по versionId | Документация PutObject не подтверждает весь наш протокол; нужны синтетические положительные и отрицательные запросы |
| Запрет записи без conditional headers, слабого/чрезмерного retention и удаления истории для runtime key | AWS bucket policy нельзя считать перенесённой: B2 IAM API пока ограничен Enterprise; enforcement bucket policies заявлен только с 2026-11-05 |
| Точный lifecycle 45 дней / noncurrent 1 день | B2 преобразует hide/delete в несколько S3 rules, текущий код ожидает один rule с фиксированным ID; без адаптера проверка откажет |

Источники: [Object Lock](https://www.backblaze.com/docs/cloud-storage-object-lock), [versioning](https://www.backblaze.com/apidocs/s3-get-bucket-versioning), [PutObject](https://www.backblaze.com/apidocs/s3-put-object), [IAM availability/enforcement](https://www.backblaze.com/apidocs/introduction-to-the-iam-sts-api), [lifecycle mapping](https://www.backblaze.com/apidocs/s3-get-lifecycle-configuration).

Таким образом, **бесплатный B2 сейчас не квалифицирован для существующего журнала**. Наступление 5 ноября само по себе ничего не квалифицирует: доступны не все AWS condition keys, нужны отрицательные live-тесты и проверка доступности для конкретного аккаунта. Не ослаблять `S3SecurityLog.CheckPolicyAsync`, не удалять conditional/retention headers и не заменять COMPLIANCE на GOVERNANCE ради прохождения startup guard. Не включать Object Lock с длительным удержанием до согласованного ограниченного эксперимента: удержание нельзя отменить ради освобождения места.

## Restic: отдельная квалификация

Restic 0.19.1 официально рекомендует для B2 **S3 backend**, а не `b2:`. Кандидат repository: `s3:https://s3.eu-central-NNN.backblazeb2.com/BUCKET/restic`, где endpoint берётся из самого аккаунта. Это шаблон, в действующий backup config его пока не переносить. [Restic B2](https://restic.readthedocs.io/en/stable/030_preparing_a_new_repo.html#backblaze-b2).

Отдельный private bucket с SSE-B2, включённым Object Lock и **Keep all versions**, без lifecycle удаления. Не переносить lifecycle журнала и не включать «Keep only last version»: удалённый старый pack может требоваться свежему snapshot. В UI Object Lock есть предупреждение о несовместимости произвольного bucket default retention с backup software: срок не устанавливать вслепую и не загружать рабочие копии до проверки взаимодействия Restic/locks/COMPLIANCE. Шифрование обеспечивает Restic; password хранится отдельно от bucket и имеет независимую копию вне VPS. Главный и cleanup keys также остаются вне VPS.

Для будущего writer проверить bucket-scoped `listBuckets`, `listFiles`, `readFiles`, `writeFiles`, без `deleteFiles`, изменения buckets/keys/retention и bypass. Это **кандидат набора прав**, не проверенная рабочая конфигурация. Обычный S3 DELETE создаёт marker, DELETE с versionId удаляет версию; native `deleteFiles` даёт удаление версий. Нужно подтвердить, что Restic может создавать/удалять locks с ограниченным writer. Если потребуется расширение destructive прав, остановиться, сохранить local backup и выбрать другой защищённый профиль. [DeleteObject](https://www.backblaze.com/apidocs/s3-delete-object), [capabilities](https://www.backblaze.com/docs/cloud-storage-application-key-capabilities).

После аккаунта выполнить только на синтетическом отдельном repository:

1. Проверить private/SSE/EU/Keep all versions и права writer; проверить отказ обращения к другому bucket.
2. `init`, маленький `backup`, `check --read-data`, восстановление в новый каталог, SHA-256 сравнение; проверить удаление штатного lock без `--no-lock`.
3. Скомпрометированным writer попробовать удалить точную старую версию, изменить lifecycle/retention, удалить bucket и создать key: все операции должны отказать. Удалять/портить только синтетические объекты.
4. Проверить overwrite/delete marker синтетического pack. Независимым recovery key восстановить исходную версию в отдельный repository и повторить `check`/restore. Обычный `restic restore` из повреждённого current view не является восстановлением истории B2.
5. Только после этого переносить зашифрованную настоящую копию, проверить её offsite restore и полный размер всех версий; согласовать независимый cleanup. До этого offsite и pilot gates открыты, local snapshot сохраняется.

## Подготовленный безопасный inventory

`tools/vps/b2_preflight.py` использует только stdlib и две read-only операции Native API v4: authorize + list buckets. Он не создаёт/меняет ресурсы, не загружает данные, не сохраняет секреты, не меняет профиль Restic. HTTPS с проверкой сертификата, без redirect; ответы ограничены 1 MiB. В отчёт выводятся только разрешённые поля, без account token и API keys.

После создания private backup test bucket нужен временный inventory key, ограниченный ровно этим bucket, без prefix. Консольная форма Read Only оказалась **неподходящей**: созданный владельцем `sikkerheit-test-inventory-24h` включает `shareFiles`. UI readback подтвердил один bucket, отсутствие prefix, истечение 2026-10-19 22:17 Oslo. Секрет не читался: прочитана только строка metadata в списке ключей, вне панели одноразового секрета. Не повторять создание Read Only через ту же форму и не расширять allowlist ради `shareFiles`. Существующие ключи не удалялись/не перевыпускались.

Обязательные read capabilities — `listBuckets`, `readBuckets`, `readBucketEncryption`, `readBucketRetentions`. Разрешены дополнительные известные read/list capabilities консольного Read Only key только в этом bucket (включая чтение файлов/retention/lifecycle); любые write/delete/share/unknown capabilities и `listAllBucketNames` отклоняются. Inventory также отказывает, если Object Lock не включён или Keep all versions не подтверждён. Отсутствие default retention само по себе не выставляет production-ready: все квалификационные флаги остаются false.

### Точный ключ через Native API: подготовлено, ещё не выполнено

`tools/vps/b2_inventory_setup.py` по умолчанию только печатает план, без сети/секретов/изменений. В owner-local режиме создаёт **один** key для фиксированного bucket выше: пять metadata-only прав (`listBuckets`, `readBuckets`, `readBucketEncryption`, `readBucketRetentions`, `readBucketLifecycleRules`), без `shareFiles`, чтения содержимого, записи, удаления и других buckets; срок 86400 секунд. `readBucketLifecycleRules` наблюдался в текущем UI B2; доступность точного набора через API ещё требует live-проверки, fallback на более широкие права не предусмотрен.

Для API нужен уже существующий owner credential с `writeKeys`; Read Only key не подходит. Owner/master key вводится локально скрыто, не сохраняется, не отправляется в чат и не переносится на VPS. Если сохранённого owner/master секрета нет, **не нажимать Generate New Master Application Key без отдельного решения владельца**: это отменяет старый master key. Подготовка скрипта сама по себе не является разрешением на перевыпуск master.

Владелец уточнил, что сохранён только key из Your Application Keys, и явно попросил помочь создать правильный Master. Перевыпуск теперь авторизован, но по правилам управления браузером сам шаг смены credential завершает владелец локально. В [Application Keys](https://secure.backblaze.com/app_keys.htm), верхний раздел Master Application Key, нажать **Generate New Master Application Key**, подтвердить замену прежнего Master, если сайт спросит, сохранить **оба** значения новой пары в менеджер паролей и скрыть панель с secret. Код/secret в чат не передавать. Затем выполнить `b2_inventory_setup.py --apply`, ввести `CREATE INVENTORY KEY` и новую пару в скрытые prompts. Пока генерация/успех setup владельцем не подтверждены, Master не считать перевыпущенным и точный child key не считать созданным.

**Диагностика получена: введённый ключ действителен, но `ownerCanCreateKeys=false`.** EU/bucket/private/SSE/Object Lock/Keep all versions подтверждены, но этот credential не имеет `writeKeys`; это не полноправный Master Key. Вероятно, использован UI Read Only key, однако конкретный key ID отчёт не сохраняет. В свежем UI подтверждён Master ID **`23ab8b2b8318`** в верхнем разделе Master Application Key. Нужен именно его ранее сохранённый secret; secret из Your Application Keys к этому ID не подходит. Generate New Master не нажимать без отдельного решения владельца.

После read-only проверки старый пустой credentials file обратимо архивирован как `credentials.empty-before-owner-fix-*.json` без перезаписи/удаления данных. Новых API create не было. Setup теперь выдаёт точный `owner_missing_write_keys`; до проверки прав и bucket резервирующий файл не создаётся. С новым корректным owner credential пользователь может выполнить `--apply` по плану ниже; если master secret не сохранён, сначала решить вопрос доступа, не повторять ввод Read Only key.

Для выяснения причины запустить локально:

```bash
python3 -I tools/vps/b2_inventory_setup.py --diagnose
```

Ввести ID/secret существующего ключа скрыто. Этот режим делает только authorize/list bucket metadata; не вызывает create/update/delete, не требует фразы CREATE, не сохраняет credential и не трогает `credentials.json`. Owner/master с прежнего шага подходит; также можно использовать существующий read-only key для чтения доступных ему настроек, но `ownerCanCreateKeys` у него будет false. Диагностическое чтение через ключ с `shareFiles` не квалифицирует его как безопасный inventory/runtime key: факт права фиксируется boolean, все production/qualification флаги остаются false.

Sanitized JSON сохраняется под уникальным именем `exact-inventory-key/diagnostic-*.json`, 0600, каталог 0700. В отчёте stage, безопасные HTTP status/operation/errorCode, boolean проверки EU/owner rights/private/SSE/lock/lifecycle, форма lifecycle без имён файлов/prefix; raw API responses, токены, owner ID/secret не сохраняются. Новые ошибки `--apply` тоже сохраняют stage/HTTP, включая `b2_create_key`, без автоматического retry. Пока не разобран отчёт, не повторять `--apply`.

Просмотр точного плана:

```bash
python3 -I tools/vps/b2_inventory_setup.py
```

Только владелец после проверки плана и наличия сохранённой правильной пары Master ID/secret запускает создание:

```bash
python3 -I tools/vps/b2_inventory_setup.py --apply
```

Требуется локально ввести `CREATE INVENTORY KEY`, затем existing owner/master ID и secret скрыто. До создания проверяются аккаунт/EU/точный bucket/private/SSE/Keep all versions/Object Lock. Повторные/неопределённые create не выполняются автоматически. Дочерний key сохраняется только локально в `.dev/b2-20261018/exact-inventory-key/credentials.json` (0600, каталог 0700, без symlinks/overwrite). Права и срок из ответа проверяются; дочерним key сразу выполняется строгий inventory. Санитизированный результат — `inventory.json` рядом. При частичном результате остановиться, не удалять резервирующий файл вслепую и не запускать автоматический retry. Этот helper не создаёт writer, не загружает копии и не открывает pilot gate. [Native create key](https://www.backblaze.com/apidocs/b2-create-key).

### Безопасная диагностика отказов

`b2_preflight.py` теперь пишет санитизированный JSON также при ошибке: `errorCode`, при HTTP-отказе ещё `httpStatus` и одна из двух read-only operations. `key_grants_sharing` означает наличие `shareFiles`, `key_permissions` — иной неподходящий набор, `key_scope` — неверную привязку, HTTP 401 — отказ авторизации. DNS/TLS/timeout различаются; raw provider response и текст исключения никогда не печатаются. Старое общее сообщение не доказывало, на каком именно этапе остановился пользовательский запуск. Прямой probe с Mac без credentials подтвердил DNS/TLS и ожидаемый HTTP 401; это не проверка ключа.

Запустить локально в интерактивном терминале из корня проекта:

```bash
python3 -I tools/vps/b2_preflight.py --bucket ИМЯ-СУЩЕСТВУЮЩЕГО-BUCKET
```

Оба поля ключа вводятся скрыто. Код 0 означает лишь успешный ограниченный inventory. `productionReady`, `journalQualified` и `resticQualified` остаются false даже при хорошем inventory. Account-wide bytes/caps/MFA, conditional write и атаки на историю этот инструмент не проверяет. CLI отклоняет broad/mutating keys до второго запроса. [Authorize v4](https://www.backblaze.com/apidocs/b2-authorize-account), [List buckets](https://www.backblaze.com/apidocs/b2-list-buckets).

Локальная проверка: `python3 -I -m unittest discover -s tools/vps/tests -p 'test_*.py'`. Результаты и границы — [протокол](../reports/2026-10-18-b2-qualification.md).
