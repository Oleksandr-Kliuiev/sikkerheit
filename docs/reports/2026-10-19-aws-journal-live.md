# AWS S3: временный доступ и настоящий тест журнала — 2026-10-19

## Итог

В единственном согласованном private bucket `sikkerheit-test-journal-20261018-926804199556`, Stockholm `eu-north-1`, проверены production запись/HEAD/replay, conditional duplicate, IAM-запреты и удаление защищённой версии при разрешающей IAM policy. Независимая read-only роль восстановила запись на Mac без VPS. Это квалификация синтетического журнала, **не полный DR БД и не допуск пилота**.

Постоянные access keys, новый bucket, KMS или платный тариф не создавались. Использован существующий Free plan; S3 requests/storage расходуют его credits. Его ограниченный срок и необходимость дальнейшего выбора хранения сохраняются. Production конфигурация VPS, web/jobs, DNS и другие приложения не менялись.

## Авторизация и доступ

Владелец запросил временный доступ только к test bucket; вход и MFA выполнил сам. Дополнительную роль для теста COMPLIANCE отдельно явно разрешил после отклонения автоматической проверкой. До этого отклонённая команда не запускалась.

Официальный AWS CLI 2.38.1 ARM64 распакован в `.dev/aws-20261019/` без системной установки. `pkgutil --check-signature` подтвердил AMZN Mobile LLC и Apple notarization. Toolkit/MCP/steering files не устанавливались.

Owner bootstrap использовал отдельные config/login-cache и существующую `role/managed/AccountFullAccessRole` аккаунта `926804199556`. Пробы не получали owner credentials. Созданы:

- Writer: только bucket metadata/ListBucketVersions, условная запись и чтение объектов; явный Deny удаления и изменения bucket.
- Recovery: только bucket metadata/ListBucketVersions и чтение объектов/версий/retention; явный Deny записи и удаления.
- Lock verifier: только `GetObjectVersion`/`DeleteObjectVersion` **одного точного key и versionId**, на 15 минут. Другие версии, delete markers и настройки недоступны.

Trust только к указанной owner-role с `DateLessThan`; максимальная role session 3600 секунд. Writer/recovery AssumeRole session policy повторяет bucket scope; Allow statements прекращаются в `2026-10-19T08:24:27Z`, даже если STS token живёт дольше. Lock verifier session — 900 секунд, Allow/trust до `07:43:20Z`. Файлы credentials были 0600 в private каталоге, без вывода токенов в чат или журналы.

Первичные безопасные остановки: STS/локальный bootstrap до IAM; ошибочный регион подписи глобального IAM исправлен на `us-east-1` до создания ролей. После создания IAM потребовалось распространение политик перед STS. Существующие роли не создавались повторно; продолжение проверяло trust/inline policy/отсутствие attached policies. Никакие более широкие разрешения для обхода отказов не выдавались.

## Настоящие результаты

| Проверка | Результат |
| --- | --- |
| Production `CheckPolicyAsync` | COMPLIANCE 30 дней, versioning, lifecycle и private ACL прошли |
| Production `AppendAsync` | Conditional PUT, versioned HEAD, AES256, retention и SHA-256 прошли |
| Production `ReadSinceAsync` | Синтетическая запись прочитана и совпала |
| Повтор той же записи | HTTP 412; дополнительная версия не создана |
| Writer: DELETE без versionId / с versionId | Оба AccessDenied |
| Recovery: DELETE без versionId / с versionId | Оба AccessDenied |
| Recovery: PUT с If-None-Match/SSE-S3/COMPLIANCE headers | AccessDenied; запись не создана; явный IAM Deny подтверждён readback |
| Независимый production replay | Отдельная recovery роль, без VPS/writer, receipt совпал побайтно |
| Lock verifier IAM simulation | `allowed`, включая Organizations, для точной версии |
| Lock verifier настоящий DELETE | AccessDenied; версия сохранилась и прочитана recovery ролью |
| Финальный inventory | **1 версия, 409 bytes, 0 delete markers** |
| Очистка доступа | Все 3 роли отсутствуют; старые writer/recovery сессии получают HEAD 403 |
| Локальная очистка | 3 STS credential-файла удалены; owner CLI logout выполнен, login-cache JSON: 0 |

IAM simulation сначала вернул Organizations deny при неполном контексте. Добавлены реальные `aws:RequestedRegion=eu-north-1`, principal/account, HTTPS и текущее время; получен Allow. До Allow DELETE не выполнялся. SCP/bucket policy/защита не изменялись. Поэтому результат отделяет IAM-запрет от отказа защищённой версии. HEAD после отзыва возвращает 403 без XML body; инструмент не ошибочно требует строку `AccessDenied` и не принимает 404 за доказательство запрета.

При финальном ревью инструмента retention header отрицательного PUT изменён на новый `now+30 days+1 minute`: повторное использование прежнего HEAD retain-until со временем могло выйти за нижнюю границу 30 дней. Это укрепление будущих повторов; повторного облачного запуска после отзыва доступа не было. Выполненный recovery PUT доказывает отказ; отдельное покрытие всех bucket conditions им не заявляется.

Защищённая версия: `Gz_LzzOTgv5M_Tx73fTmtwEcbWcq1YSV`; retention до **2026-11-18 07:27:11 UTC** (08:27:11 Oslo). Она остаётся в bucket; преждевременная очистка не делалась. Lifecycle задаёт последующее истечение, не обещает физическое удаление точно в указанную минуту.

SHA-256 payload, подтверждённый production HEAD/replay: `3a3b68644af9e86b2528f576e336668ffdc0d351efed08373354017ea98a7e79`.

Оригинал и восстановленный JSON receipt (включает wrapper/поля record): оба `bb4275d2ac7e8d4be6662f2a1ef550d1840787b728ea4f2dee27d93ce5d41b08`. Это другой формат, поэтому его hash отличается от S3 payload.

## Воспроизведение и доказательства

Инструменты: `tools/vps/aws_temporary_access.py`, `aws_journal_denials.py`, `tests/AwsJournalProbe/`. Инструкция — [квалификация AWS](../dev/aws-journal-qualification.md). По умолчанию setup — offline plan. Частичные CreateRole не повторяются автоматически; `--resume` делает readback, не перезаписывает неизвестные роли. AWS raw errors и credentials подавляются, TLS проверяется.

Private evidence: `.dev/aws-20261019/temporary-access-live/`. `evidence-manifest.json` закрепляет 12 безопасных файлов: планы, фактические IAM policies, результаты production probe/denials, точную версию/HEAD, IAM simulation и cleanup/revocation. SHA-256 manifest: `b4bd1c266f72a5ccb2c9dd216b122d1c221197fb596d723fa85663349df1e040`. Credentials в manifest не входят и удалены.

Локальные проверки: **85/85 VPS Python**, из них 14 AWS tooling; probe build — 0 ошибок/предупреждений, offline plan и неверный CLI/отсутствующий credential file проверены. Production .NET код этой работой не изменён; предыдущие 187 UnitTests остаются отдельным результатом. Замороженный пакет 0.3.2 не пересобирался.

## Остаётся до эксплуатации

- Тест всех отрицательных bucket conditions и границ retention; истечение lifecycle в реальном времени.
- Согласованный долговременный доступ с ротацией, независимость recovery и администрирования, контроль Free plan/credits и переход после его окончания. Часовая лабораторная сессия не устанавливается как постоянная конфигурация сервиса.
- Настоящий offsite backup БД/сертификатов, новый restore в независимом окружении и replay с проверкой бизнес-инвариантов перед открытием web gate.
- DNS/TLS, вход портала и настоящий M365 сбор, подписанный агент/x64/Atera и новый непрерывный семидневный run. `journalQualified=false` для полного эксплуатационного допуска сохраняется.

Официальные справки: [временные STS credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_request.html), [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html), [IAM simulation](https://docs.aws.amazon.com/cli/latest/reference/iam/simulate-principal-policy.html), [изолированный login cache](https://docs.aws.amazon.com/sdkref/latest/guide/feature-login-credentials.html).
