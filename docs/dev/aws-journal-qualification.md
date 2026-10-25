# Квалификация журнала AWS: подготовка без постоянных ключей

Состояние на 2026-10-19: настоящий production roundtrip, duplicate 412, IAM-запреты, отдельный read-only replay и COMPLIANCE DELETE с разрешающей IAM policy прошли. Все три лабораторные роли удалены, старые сессии получают 403, STS-файлы удалены и owner CLI logout выполнен. В bucket одна синтетическая версия 409 bytes. [Точный протокол и доказательства](../reports/2026-10-19-aws-journal-live.md). Эксплуатационный `journalQualified=false`: полный DR, отрицательные policy conditions и мониторинг ещё нужны. Production probe не создаёт доступ, не настраивает bucket и не развёртывает сервис; IAM setup вынесен в отдельный инструмент.

## Что подготовлено локально

`tools/vps/tests/AwsJournalProbe` использует настоящий `S3SecurityLog` из Host: policy check, conditional append/HEAD, replay, ожидаемый 412 при повторе того же record. До PUT сохраняется новый synthetic receipt без перезаписи существующего; recovery mode восстанавливает именно эту запись и сохраняет отдельный receipt. Target фиксирован: согласованный test bucket Stockholm. CLI принимает только **временные** credentials с session token и явным сроком: осталось больше 5 минут, срок не дальше 2 часов. TLS включён, redirects запрещены, общий timeout 2 минуты. Provider errors/подписи/токены в output не попадают; автоматического retry нет.

Сборка и просмотр плана (без обращения к AWS):

```bash
dotnet restore tools/vps/tests/AwsJournalProbe --locked-mode
dotnet build tools/vps/tests/AwsJournalProbe --no-restore
dotnet tools/vps/tests/AwsJournalProbe/bin/Debug/net10.0/AwsJournalProbe.dll --plan
```

CI только собирает probe и запускает `--plan`. Облачные тесты в CI автоматически не выполняются.

## Повторный запуск: только после отдельного согласования доступа

1. Согласовать минимальные writer/recovery роли только для bucket; исходные scoped политики — `infra/vps/s3/`. Разрешения записи условные, DeleteObject/DeleteObjectVersion/изменение bucket исключаются. Browser login не считается созданием такого доступа. Root keys и постоянный administrator key для probe не использовать. Лабораторное разрешение 19 октября не выдаёт бессрочного доступа.
2. Официальный CLI 2.38.1 распакован в `.dev/aws-20261019/awscli-expanded/aws-cli.pkg/Payload/aws-cli/aws`, подпись проверена. Owner login/MFA выполняется владельцем с отдельными `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_LOGIN_CACHE_DIRECTORY` под private `.dev/aws-20261019/`. Профиль `sikkerheit-owner-setup` имеет существующие права владельца только на этапе настройки; его credentials **никогда не экспортируются probe или на VPS**. После настройки/очистки выполнить logout этого профиля.
3. До запросов проверить actual Free plan, credits и дату окончания в Console Home. Короткая сессия ограничивает длительность доступа, **не ограничивает permissions автоматически**. Проверить её IAM scope отдельно. Test сохраняет `journalQualified=false` даже при успехе: отрицательные IAM tests ещё необходимы.
4. `tools/vps/aws_temporary_access.py` по умолчанию выводит offline plan. `--apply --output <новый private каталог внутри .dev/aws-20261019>` проверяет точный owner/account, создаёт две уникальные роли, читает обратно trust/policies и получает **их** STS-сессии (3600 секунд) с дополнительной session policy. Allow и trust ограничены часом абсолютного времени; файлы Version=1/AccessKeyId/SecretAccessKey/SessionToken/Expiration имеют 0600. Секреты/ошибки провайдера не печатаются. IAM использует глобальный регион подписи `us-east-1`, S3/STS — `eu-north-1`.
5. После частичной ошибки проверить private plan/created/attempt markers. `--resume --output <тот же каталог>` проверяет уже созданные роли; неоднозначный CreateRole не повторяется. STS может кратковременно отказать до распространения IAM — не создавать из-за этого новые роли и не расширять trust.

## Режимы после согласования доступа

Read-only metadata check:

```bash
dotnet tools/vps/tests/AwsJournalProbe/bin/Debug/net10.0/AwsJournalProbe.dll --credentials /absolute/private/session.json
```

Синтетический roundtrip (одна запись, duplicate не должен создать вторую версию):

```bash
dotnet tools/vps/tests/AwsJournalProbe/bin/Debug/net10.0/AwsJournalProbe.dll --credentials /absolute/private/writer-session.json --write-synthetic --receipt /absolute/private/synthetic-receipt.json
```

Независимое восстановление без VPS и writer-сессии:

```bash
dotnet tools/vps/tests/AwsJournalProbe/bin/Debug/net10.0/AwsJournalProbe.dll --credentials /absolute/private/recovery-session.json --restore-synthetic /absolute/private/synthetic-receipt.json
```

`aws_journal_denials.py` жёстко привязан к согласованной лаборатории `.dev/aws-20261019/temporary-access-live/`, автоматически в CI не запускается. `plan` — без сети; `verify-access` — HEAD, writer/recovery DELETE (с/без versionId), запрещённый recovery PUT с корректными headers и сравнение receipt. Он не создаёт объекты при ожидаемом отказе и сохраняет частичный результат без автоматического retry.

`prepare-lock` **требует отдельного явного согласия на delete-разрешение**: создаёт 15-минутную роль GetObjectVersion/DeleteObjectVersion только одной точной синтетической версии. `verify-lock` читает policies, требует IAM simulation Allow с реальным S3 region/principal/account/HTTPS/time, затем положительный HEAD, ожидаемый DELETE AccessDenied и контроль сохранности. Без simulation Allow не заявляет доказательство COMPLIANCE и не делает DELETE. SCP/защита не ослабляются.

После теста: `cleanup-lock` удаляет только verifier; `aws_temporary_access.py --cleanup --output <каталог>` — две роли из private плана. Прочитать обратно отсутствие ролей, проверить отказ старым сессиям, удалить созданные STS credential-файлы и выполнить owner CLI logout. Для HEAD отказ — HTTP 403 без XML error body; 404/ExpiredToken не считать доказательством нужного запрета. Retained synthetic object досрочно не удалять.

Только согласованный synthetic bucket; данные компании не используются. Успешная запись останется защищена COMPLIANCE примерно 30 дней; досрочной очистки нет. При сбое после PUT результат может быть частичным: сначала исследовать версии, не запускать автоматический retry с новым record. Read-only identity не должна выполнять write mode.

Probe подтверждает фактическую policy/read/write/replay совместимость, но **не доказывает** scope ключа, независимость администратора, все deny conditions, expiry Free plan, физическое удаление lifecycle, восстановление БД или допуск пилота. Отдельно проверить отсутствие delete/изменения policy у runtime, невозможность записи recovery identity, отказ неправильных headers и границы retention. Потенциально успешная отрицательная запись с более длинным retention требует отдельного согласования: текущий план не разрешает продлевать удержание произвольно.

## Изменения production кода — без deployment

- `S3LogOptions.SessionToken` и `CredentialsExpireAt`; SigV4 подписывает `x-amz-security-token`. ASIA без token, token без expiry, expiry без token и небезопасные header values отклоняются.
- Срок проверяется **перед каждым** HTTP запросом через TimeProvider; после expiry ограничивающие действия блокируются, секреты не логируются. Автоматического обновления/продления доступа нет.
- Runtime private files: `SecurityLog__S3__SessionToken`, `SecurityLog__S3__CredentialsExpireAt`. Token требует тех же private permissions, что остальные secrets.
- Restore получает **свои** `Restore__S3__SessionToken`/`Restore__S3__CredentialsExpireAt` из отдельного `Secrets:RestoreDirectory`; не наследует runtime session/expiry. Отсутствующие optional поля в dedicated restore directory очищают ambient fallback.
- В VPS новые credentials/config не установлены. Для постоянного сервиса требуется отдельно согласованный процесс ротации; нельзя считать часовой тестовый token долговременным решением.

Официальные источники сверены 2026-10-19: [S3 SigV4 и session token](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sig-v4-header-based-auth.html), [AWS CLI export-credentials](https://docs.aws.amazon.com/cli/latest/reference/configure/export-credentials.html).
