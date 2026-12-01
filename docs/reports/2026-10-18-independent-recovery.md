# Независимое восстановление и бесплатный журнал — 2026-10-18

**Синтетическое независимое восстановление B2 на Mac подтверждено. Постоянно бесплатный внешний журнал, соответствующий всем текущим требованиям, среди проверенных вариантов не найден. Для ограниченной квалификации выбран кандидат AWS S3 на Free plan; аккаунт/ресурсы не создавались.**

## Выполнено

- Экспортированы 10 pinned versions / 2936 bytes из уже проверенного synthetic repository. Манифест закрепляет size/SHA-256 и исходную историческую config. Только GET; current repository не изменялся.
- С отдельного разрешения владельца на Mac скопирован **только лабораторный** Restic password (0600), без чтения значения в модель/журналы. Production password/PFX/данные не переносились. Бинарник Restic 0.19.1 совпадает с VPS: SHA-256 `20d4142678d0d95ec11a4759def1b73fd9190abc9ca19e4b62d067c0b387e639`, закреплён verifier.
- Владелец локально запустил handoff: отдельный B2 recovery key, 24 часа, exact listBuckets/listFiles/readFiles, один bucket/prefix, без writer/delete/share/admin. Master не сохранялся; recovery key на VPS не передавался.
- **Независимый download на Mac: 10/10 файлов**, pinned version ID + size/SHA-256 сверены, `recoveryReadOnlyKeyVerified=true`.
- **Настоящий Restic на Mac: 6/6 фаз exit 0** — версия, check --read-data, snapshot set, restore первого, restore второго, отсутствие locks. Два payload совпадают побайтно. Контейнер без сети; VPS во время download/restore не использовался. `independentRecoveryVerified=true`.
- Отдельная более ранняя offline rehearsal также 6/6, но использовала подготовленную зашифрованную копию; её флаг independent остаётся false. Она не подменяет независимую проверку.

Доказательства (private, не git): `.dev/b2-20261018/independent-material/manifest.json`, `independent-recovery/{download-result,offline-result}.json`. Инструменты/команды/ограничения — [runbook](../dev/independent-recovery.md). Recovery credential/password не выводились. Автоматическая проверка сначала отклонила перенос password; после явного разрешения владельца на точные source/destination перенос выполнен. Обхода отказа не было.

Новые инструменты: `tools/vps/b2_recovery_setup.py`, `b2_recovery_bundle.py`, `b2_recovery_offline.py`, `b2_independent_recovery.py`; негативные проверки — `tests/test_b2_independent_recovery.py`. Общий набор VPS Python **66/66**, source-text и whitespace checks проходят. Новых production dependencies нет.

## Бесплатный защищённый журнал: выбор и ограничения

Текущий контракт: независимый от root VPS администратор, private bucket, versioning, COMPLIANCE default 30–31 дней, условная запись If-None-Match, SHA-256/SSE, проверка retention/version/checksum и replay всех версий. Lifecycle current 45 дней/noncurrent 1 день. Runtime без delete/изменения policy. Для допуска обязательны live positive/negative deny tests и production signer. Папка/контейнер на том же VPS этим требованиям не соответствует.

| Вариант | Бесплатность | Решение |
| --- | --- | --- |
| B2 EU | Первые 10 GB при заданных пределах аккаунта | Backup подтверждён; journal **не подходит**: live conditional PUT 501 |
| Cloudflare R2 | Бесплатные квоты есть | S3 API не реализует необходимые versioning/Object Lock операции; bucket locks не эквивалент текущему контракту |
| IBM COS | 5 GB Smart Tier, 12 месяцев, затем/сверх лимитов PAYG | Не постоянно бесплатный и не безопасный путь при запрете платных ресурсов; полная совместимость не квалифицировалась |
| Scaleway | Trial 90 дней; бесплатный egress не означает бесплатное хранение | Не выбран для текущего ограничения; API conditional/Object Lock документированы, live квалификации нет |
| AWS S3 / AWS Free plan | Только новый клиент, до 6 месяцев или исчерпания credits, что раньше | **Кандидат для ограниченного теста**, S3 документирует нужные протоколы. Доступность всех функций именно на аккаунте Free plan и live IAM ещё не проверены |

Владелец подтвердил: AWS аккаунта никогда не было. Это предварительно соответствует условию new customer, но не заменяет проверку AWS eligibility и фактического состояния аккаунта. Free plan не путать с Paid plan + free credits. По текущему FAQ большинство новых регистраций без payment method; если AWS требует карту/платный переход, **остановиться**, отдельно согласовать. Ни аккаунт, ни bucket, ни retention, ни IAM доступы в этом этапе не создавались.

AWS Free plan при окончании блокирует доступ к ресурсам; это неприемлемо как постоянная гарантия доступности журнала. Для синтетической квалификации установить срок, не записывать настоящие события, заранее выбрать перенос/продолжение. Перед последней записью должно оставаться не менее 31 дня бесплатного периода и достаточный credit balance; для полного lifecycle — 45 дней плюс запас. Эти проверки — условия будущего допуска, не уже реализованная защита расходов.

## Подготовленный следующий шаг для владельца

1. Отдельно согласовать **временную синтетическую квалификацию AWS Free plan**, не постоянный production backend. Владелец создаёт аккаунт, выбирает Free plan, проходит email/телефон/MFA локально. Если доступен только Paid — не продолжать. Root без access keys; отдельная owner/admin identity с MFA. Account plan/credits/expiry проверяются до создания bucket.
2. Подтвердить EU регион Frankfurt `eu-central-1`, независимого администратора журнала и имя нового private dedicated bucket. Не использовать B2 bucket или bucket других приложений.
3. Перед созданием отдельно проверить в Free plan доступность S3/Object Lock и права, определить срок теста, план миграции и согласовать **необратимую COMPLIANCE retention**. Согласование account не считается разрешением на любую retention/ресурсы.
4. Уже готовы шаблоны `infra/vps/s3/{object-lock,lifecycle,bucket-policy,runtime-policy,restore-policy}.json`. После появления account ID/bucket/principal ARN можно конкретизировать их без секретов. Настройки: Block Public Access all true, BucketOwnerEnforced, SSE-S3 AES256, versioning Enabled, default COMPLIANCE 30 дней, lifecycle из шаблона; отдельные runtime и read-only recovery.
5. Провести live synthetic gate: production signer append/HEAD checksum/retention/version/replay; duplicate PUT отвергнут; runtime не может DeleteObjectVersion, менять lifecycle/versioning/policy, ослаблять/растягивать retention или писать без обязательных headers; restore identity не пишет. Проверить повтор/replay после marker с независимым контролируемым оператором. Только после этого считать backend совместимым.
6. До решения о постоянном хранении, настоящей offsite-копии и M365 приёмки web/jobs остаются закрытыми. Security guards не менялись, deploy/timer/DNS/другие VPS приложения не затронуты.

Официальные источники сверены 2026-10-18:

- [AWS Free Tier FAQ](https://aws.amazon.com/free/free-tier-faqs/) — eligibility, Free/Paid, credits, окончание периода, payment method.
- [AWS Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html), [conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html) — протоколы; это не live подтверждение конфигурации аккаунта.
- [IBM актуальный FAQ](https://cloud.ibm.com/docs/cloud-object-storage?topic=cloud-object-storage-faq-provision) — 5 GB/12 месяцев/автоматический PAYG. Старый маркетинговый текст про 25 GB always-free не принят как подтверждение текущего плана.
- [R2 S3 compatibility](https://developers.cloudflare.com/r2/api/s3/api/), [bucket locks](https://developers.cloudflare.com/r2/buckets/bucket-locks/).
- [Scaleway storage](https://www.scaleway.com/en/object-storage/), [conditional writes](https://www.scaleway.com/en/docs/object-storage/api-cli/using-conditional-writes/), [Object Lock](https://www.scaleway.com/en/docs/object-storage/api-cli/object-lock/).

Открыты: настоящий test offsite backup/restore БД/ключей; account-wide capacity guard и мониторинг; independent cleanup; квалификация и постоянная судьба журнала; M365/customer/Atera/x64/подпись/остальные pilot gates. `resticQualified=false`, `journalQualified=false`, `productionReady=false`.
