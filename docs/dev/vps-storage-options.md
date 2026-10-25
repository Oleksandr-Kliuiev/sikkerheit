# Журнал и offsite backup: варианты и стоимость — 2026-10-18

## Независимое восстановление B2 — 2026-10-18

Отдельный read-only key только на Mac, 10 pinned versions/2936 bytes, настоящий offline Restic 6/6, оба payload совпадают; `independentRecoveryVerified=true` на синтетике. Production backup/escrow/DR и журнал ещё не допущены. Среди проверенных провайдеров постоянный бесплатный совместимый журнал не подтверждён; выбран кандидат AWS S3 Free plan для временной квалификации, без создания аккаунта/ресурсов. Владелец подтвердил отсутствие прежнего AWS аккаунта; Free plan eligibility, MFA и последующее согласование COMPLIANCE нужны отдельно. [Протокол и следующий шаг](../reports/2026-10-18-independent-recovery.md). 66/66 Python tests; guards, web/jobs и другие VPS приложения сохранены.

**Текущий выбор владельца — бесплатная квалификация B2 EU в пределах 10 GB.** [Инструкция](b2-free-test.md), [живой протокол](../reports/2026-10-18-b2-restic-live.md): basic Restic, защита версий и historical restore прошли; conditional PUT журнала возвращает 501 NotImplemented. Для реального offsite ещё нужны независимый recovery/password escrow, отдельный backup profile и полная приёмка. Платные ресурсы не создавались.

Ниже сохранён исходный расчёт платных вариантов, включая предложение AWS S3 Standard Frankfurt для двух отдельных buckets. Это сравнение для возможного будущего решения, а не согласованный заказ или текущий план покупки.

## Что сравнивается

Журнал требует отдельного от VPS контура: Object Lock **COMPLIANCE 30 дней**, versioning, conditional PUT, SHA-256/SSE, version-aware replay и ограниченные runtime/read-only restore keys. Текущий код проверяет также конкретный lifecycle 45 дней. [S3 conditional write enforcement](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html), [Object Lock COMPLIANCE](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html).

Offsite Restic хранит зашифрованные БД, файлы, PFX/password, HMAC и keyring. Ему нужны свои bucket/keys, защита истории от скомпрометированного VPS и независимый оператор удаления. Простое шифрование не запрещает удаление ciphertext. Главные/cleanup credentials и отдельная копия Restic password должны храниться вне VPS. Администратор облачного журнала должен быть независим от root Hostinger.

| Вариант | Журнал | Offsite backup | Оценка |
| --- | --- | --- | --- |
| A: AWS S3 Frankfurt | Object Lock COMPLIANCE, текущие S3/IAM templates | Отдельный versioned bucket, отдельный writer и cleanup operator | Предпочтительно для первого test: меньше расхождений API; реальная приёмка всё равно нужна |
| B: AWS + Backblaze B2 EU | AWS, как в A | B2 EU Central, Amsterdam | Дешевле хранение/восстановление; нужен отдельный проверенный профиль keys/locks/retention Restic |
| C: AWS + Wasabi | AWS, как в A | Wasabi EU | Минимум оплаты 1 TB делает маленький пилот дороже; досрочное удаление добавляет расходы |

Backblaze поддерживает COMPLIANCE Object Lock, но это не доказывает соответствие **всему** нашему протоколу журнала: conditional writes/IAM enforcement и точный lifecycle требуют отдельной проверки. Поэтому B2 пока предлагается как кандидат для backup, а не готовая замена журнала. [Object Lock B2](https://help.backblaze.com/hc/en-us/articles/360052973274-Object-Lock-FAQs), [S3 PutObject B2](https://www.backblaze.com/apidocs/s3-put-object), [API differences](https://www.backblaze.com/docs/cloud-storage-s3-compatible-api), [EU region](https://www.backblaze.com/docs/cloud-storage-data-regions).

Cloudflare R2 не выбран для журнала: его Bucket Locks управляются удаляемыми правилами, а S3 Object Lock API не эквивалентен реализованному COMPLIANCE-профилю. [R2 Bucket Locks](https://developers.cloudflare.com/r2/buckets/bucket-locks/), [S3 compatibility](https://developers.cloudflare.com/r2/api/s3/api/).

## Тарифы и допущения

AWS официальный price list Frankfurt опубликован 2026-10-15: Standard $0.0245/GiB-month, PUT/COPY/POST/LIST $0.0054/1000, GET/прочие $0.00043/1000. Выбраны именно первые 50 TiB Standard, не IA/Glacier/MRAP. [Прайс JSON региона](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonS3/current/eu-central-1/index.json), [S3 pricing и единицы GiB](https://aws.amazon.com/s3/pricing/).

B2 public PAYG — $6.95/TB за 30 дней; нет minimum storage duration, обычные Class A/B/C API calls бесплатны. Первые 10 GB и egress до 3× среднего объёма бесплатны; Class D и превышение egress оплачиваются отдельно. В таблице бесплатные 10 GB **не вычтены**, для сопоставления использовано 1 TB = 10¹² bytes. [B2 pricing](https://www.backblaze.com/cloud-storage/pricing).

Wasabi — минимум $7.99/месяц за 1 TB даже при нулевом объёме. В типовом PAYG применяется 90-дневная minimum storage duration: удалённые ранее данные продолжают тарифицироваться; конкретный договор может отличаться. Это срок оплаты, не обещание сохранности удалённого объекта. [Минимальный платёж](https://docs.wasabi.com/v1/docs/how-does-wasabis-monthly-minimum-storage-charge-work), [актуальный тариф](https://docs.wasabi.com/docs/may-2026-wasabi-pricing), [minimum duration](https://docs.wasabi.com/docs/how-does-wasabis-minimum-storage-duration-policy-work).

Курс расчёта: **1 USD = 9.441 NOK**, опубликован Norges Bank за 2026-10-16 (последний рабочий день перед воскресеньем 18 октября). Это справочный курс, не банковский курс оплаты. НДС, FX-комиссии, уже оплачиваемый Hostinger VPS, работа оператора и существующие Microsoft 365 лицензии не включены. [Norges Bank CSV](https://data.norges-bank.no/api/data/EXR/B.USD.NOK.SP?lastNObservations=1&format=csv&locale=en).

Модель месяца:

- 1 GiB среднего хранения журнала, 10 000 записей PUT и 100 000 GET/HEAD/config/replay requests.
- Backup — указанный **средний оплачиваемый объём после deduplication, включая сохранённые версии/retention**, а не размер одной live-БД. Для AWS ещё 20 000 PUT/LIST и 100 000 GET/HEAD.
- Без internet restore egress в основной таблице; без free-tier credits и дополнительных реплик. Requests для настоящей нагрузки ещё нужно измерить. Журнал — restrictive/security события, не выгрузка всех Windows observations.

## Расчёт ежемесячных расходов

| Средний backup объём | A: AWS для обоих | В NOK | B: AWS journal + B2 backup | В NOK |
| --- | --- | --- | --- | --- |
| 25 GiB | $0.89 | 8.36 | $0.31 | 2.91 |
| 100 GiB | $2.72 | 25.70 | $0.87 | 8.19 |
| 500 GiB | $12.52 | 118.22 | $3.85 | 36.37 |

Для A формула: `0.0245 × (backupGiB + 1) + 30000 × 0.0000054 + 200000 × 0.00000043` USD. Для B: AWS journal `$0.1215` + `backupGiB × 2^30 / 10^12 × 6.95` USD. Округление NOK выполнено до округления USD в таблице. B2 quote предполагает публичный базовый PAYG rate; перед покупкой подтвердить тот же тариф для EU аккаунта.

Вариант C при объёмах до 1 TB — **от $8.11 / примерно 76.58 NOK/месяц** вместе с AWS journal, до Timed Deleted Storage и иных превышений. Для короткой retention это не лучший начальный вариант.

AWS internet restore тарифицируется отдельно: **$0.09/GiB сверх доступной общей free allowance** на первом диапазоне. Прямое восстановление 100 GiB добавит до $9 / около 84.97 NOK; если бесплатный allowance доступен, сумма ниже. Проверен именно AWS Outbound, не S3 Transfer Acceleration или MRAP. [AWS Data Transfer price list](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AWSDataTransfer/current/index.json). У B2 один полный restore обычно укладывается в указанный 3× allowance при стабильном среднем объёме; в первый неполный месяц доступный allowance меньше.

Для A с 100 GiB и одним ежемесячным полным restore консервативный ориентир — **до 111 NOK/месяц без НДС** в этой модели. Предлагаемый запас бюджета — **150 NOK/месяц**, alert thresholds после согласования. Это не гарантия и не hard spending cap: дополнительные версии, ошибочные циклы запросов, рост данных и retained objects продолжают оплачиваться. Бюджет и платные сервисы пока не создавались.

## Защита backup: до покупки и допуска

Нельзя копировать journal lifecycle 45 дней в Restic bucket: старые deduplicated packs могут понадобиться новым snapshot. Простая Object Lock retention от даты создания pack также не доказывает защиту всех свежих snapshot на 14 дней. [Restic deduplication](https://restic.readthedocs.io/en/stable/040_backup.html), [append-only и независимый cleanup](https://restic.readthedocs.io/en/stable/060_forget.html).

Для A подготовить отдельный versioned backup bucket: worker на VPS не получает DeleteObjectVersion/изменение versioning/lifecycle/policy; для обычных restic locks отдельно разрешается нужное удаление только lock prefix. Перезапись/удаление current object не должно уничтожать старую версию. Cleanup credentials находятся только у независимого оператора; автоматический noncurrent expiry до проверки истории не включать. Это защита истории версиями/IAM, а не заявление о COMPLIANCE для каждого backup pack. Нужен drill восстановления после overwrite/delete marker, затем отдельное согласование сроков удаления старых версий и роста счета.

Для B 2026-10-18 подтверждён профиль сохранённых версий: отдельные bucket/prefix, Keep all versions, writer listBuckets/listFiles/readFiles/writeFiles без deleteFiles; штатные locks работают через markers, конкретные версии удалить нельзя (403), history restore настоящим Restic прошёл. Это version/IAM-профиль backup, не COMPLIANCE-журнал и не доказательство независимого disaster recovery. Не выдавать VPS deleteFiles ради cleanup; нужны отдельные recovery/cleanup operator и приёмка настоящей offsite-копии. Новых production-компонентов в этой квалификации не добавлено.

## Исходное платное предложение (не принято)

Предлагается **A для пилота**, два buckets в eu-central-1 и отдельное администрирование от Hostinger, ориентир 150 NOK/месяц для модели 100 GiB с drill. Экономия B около 18 NOK/месяц на 100 GiB не оправдывает дополнительные непроверенные настройки перед первым запуском. При росте до 500 GiB разница уже около 82 NOK/месяц; B стоит пересмотреть после квалификации backup backend.

От владельца нужны выбор варианта/бюджета, доступ к существующему AWS или B2 аккаунту либо решение о его создании, независимый администратор и защищённое место для отдельной копии Restic password. Учётные данные и MFA вводятся локально. До отдельного согласования расходов никаких buckets и удержаний COMPLIANCE не создавать.
