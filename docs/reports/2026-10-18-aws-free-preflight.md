# AWS Free plan / S3 Object Lock: preflight — 2026-10-18

**Владелец зарегистрировал AWS; Free plan подтверждён до и после настройки S3. По отдельному разрешению создан один закрытый тестовый bucket в Stockholm, versioning и Object Lock COMPLIANCE / Fixed retention / 30 days сохранены и считаны в UI. Lifecycle и запрещающая bucket policy применены. Объектов нет; production signer, IAM deny tests и replay ещё не проверены: `journalQualified=false`.**

## Согласование и границы

Первоначально разрешена только регистрация/read-only проверка без ресурсов. После показа доступной настройки владелец отдельно ответил «Разрешаю тестовый bucket и COMPLIANCE 30 дней» на конкретный план: один private bucket `sikkerheit-test-journal-20261018-926804199556`, Stockholm `eu-north-1`, versioning, SSE-S3, default COMPLIANCE 30 дней, lifecycle 45 дней, только синтетика до 1 MiB. Объяснены расход credits и невозможность досрочно удалить защищённые объекты.

Paid plan, другие ресурсы и создание ключей доступа **не входят** в разрешение. IAM users/roles/access keys, Agent Toolkit, CloudShell, CloudWatch/CloudTrail/replication/другие сервисы не создавались и не активировались агентом. VPS/Entra/B2 и web/jobs не менялись. MFA выполнена по сообщению владельца, отдельно состояние MFA не инспектировалось. Пароли/OTP/access keys не считывались и не сохранялись.

## Проверено в live UI

| Проверка | Результат |
| --- | --- |
| Console Home до/после настройки | Явно Free plan; $100.00 credits; 183 days (Apr 18, 2027) |
| Текущая месячная стоимость после настройки | Отображается $0.00; forecast Data unavailable, cost breakdown без данных. Учёт может запаздывать — это не независимая гарантия отсутствия расходов |
| CreateBucket | Success; создан только согласованный bucket, Stockholm eu-north-1 |
| Versioning | Enabled, не может быть suspended при Object Lock |
| Object Lock | Enabled |
| Default retention | Enabled, Compliance, Fixed retention, 30 days; Save + отдельное confirm завершились Success |
| Default encryption | Server-side encryption with Amazon S3 managed keys (SSE-S3) |
| Block Public Access | On, все четыре дочерние настройки включены |
| Ownership / ACL | Bucket owner enforced, ACLs disabled; у AllUsers/AuthenticatedUsers/LogDelivery нет grants |
| Lifecycle | `sikkerheit-journal-expiry`, Enabled, Entire bucket, без prefix/tags/size filters; current Day45; noncurrent Day1, без числа сохраняемых новых версий; incomplete multipart Day7 |
| Bucket policy | Save Success; прочитано сохранённое JSON: шесть Deny statements из подготовленного шаблона; Allow grants отсутствуют |
| Объекты | 0; uploads/реальные данные отсутствуют |

Политика запрещает plaintext, PutObject без If-None-Match, без COMPLIANCE либо с неверным SSE и PutObjectRetention вне 30–31 дней. Она **сохранена**, но реальное применение каждого условия ещё требует негативных API tests. Lifecycle не обходит защищённые версии до окончания COMPLIANCE; физическое удаление асинхронно. Включение Object Lock само по себе ещё не квалифицирует production journal.

Первоначальная форма предлагала Variable retention / event hold; явно выбран **Fixed retention**, соответствующий текущему production контракту. Прежний Frankfurt был предложением; владелец согласовал фактический Stockholm. Никакого мигрирования других ресурсов не выполнялось.

## Артефакты и проверка подготовки

Private `.dev/aws-20261018/journal-plan/`: пять JSON из `infra/vps/s3/{object-lock,lifecycle,bucket-policy,runtime-policy,restore-policy}.json` с конкретным bucket name и `plan.json`, отражающий фактическое выполнение. Runtime/restore policy — пока **только локальные предложения**, не созданные IAM grants. JSON проверены стандартным parser, секретов нет.

Screenshots в `.dev/aws-20261018/aws-{compliance-created,lifecycle-created,bucket-policy-created,free-plan-after}.png` (0600, не git); временные копии в `/tmp/sikkerheit-aws-*.png`. Source-text и diff whitespace checks проходят; программный код на этом этапе не менялся. Предыдущие 66 Python tests не считаются live AWS тестами.

## Что ещё нужно

1. Согласовать конкретный минимальный runtime/test identity и отдельный read-only recovery identity. Новых постоянных ключей пока не создавать; предпочтительно ограниченный временный доступ, secret вводится/сохраняется только локально. Наличие браузерного доступа не доказывает подходящую модель вне VPS администрирования.
2. Выполнить production signer append/HEAD SHA-256/version/COMPLIANCE/retention, duplicate conditional PUT и replay. Негативные проверки: отсутствие обязательных headers, retention вне границ, попытки runtime DeleteObjectVersion/изменить policy/versioning/lifecycle; recovery не пишет. До этого backend не допущен и VPS config не переключается.
3. Повторно проверить actual Free plan/credits/expiry перед загрузками. Free plan конечен; для 45-дневного lifecycle должен оставаться такой срок плюс запас. Не переносить production журнал на временный план без согласованного продолжения/миграции.
4. Настоящий offsite backup/restore БД и software keys, capacity/monitoring/cleanup и M365/customer/Windows pilot gates остаются открыты. [Уже выполненный synthetic DR](2026-10-18-independent-recovery.md) не заменяет эти проверки.

Официальные источники: [AWS Free plan FAQ](https://aws.amazon.com/free/free-tier-faqs/), [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html). Документация и UI readback не заменяют фактическую квалификацию всех IAM/API гарантий.
