# Журнал и внешние копии внутреннего пилота на 14 дней

Первоначальная настройка хранения 2026-10-22 выполнена по разрешению владельца до запуска портала: [протокол и границы](../reports/2026-10-22-company-storage-pilot.md). [Первое восстановление](../reports/2026-10-22-company-full-restore.md) выявило дефект точности deletion deadline. Затем по отдельному разрешению [candidate03 установлен на VPS и восстановлен из новой копии](../reports/2026-10-22-company-restore-fix-deployment.md): приложение, DP/ключи, данные/RLS, настоящий AWS replay и ограничительные сценарии прошли, техническая проверка восстановления закрыта. M365 и расписание сохранены; последующие разделы описывают первоначальную настройку хранения.

## Срок и ресурсы

| Назначение | Ресурс | Ограничение |
| --- | --- | --- |
| Независимый журнал | AWS S3 `sikkerheit-company-pilot-journal-20261022-926804199556`, eu-north-1 | Private, versioning, SSE-S3, Object Lock COMPLIANCE 30 дней; lifecycle current 45 / noncurrent 1 день |
| Внешняя зашифрованная копия | B2 `sikkerheit-test-backup-20261018`, новый prefix `company-m365-pilot-20261022/` | Отдельный Restic repository, Keep all versions; writer без удаления версий |
| Окно записи | 22 октября → **5 ноября 2026, 09:37:31 Europe/Oslo** | AWS IAM policy + permissions boundary, B2 server-side expiry, guard и systemd end timer |
| Восстановление | До **31 декабря 2026, 09:37:31 Europe/Oslo** | Отдельные read-only AWS/B2 credentials только на Mac |

UTC cutoff записи: `2026-11-05T08:37:31Z`. В октябре Осло UTC+2, после 25 октября UTC+1; ежедневный backup в 02:00 UTC означает 04:00 Осло до перевода часов и 03:00 после него.

Новых подписок, платного плана, KMS или production dependencies не добавлено. Используются уже согласованный Restic 0.19.1 и Python standard library. На момент последней проверки AWS FREE/ACTIVE, $100 credits, expiry 2027-04-18. B2 caps не повышались: storage $0/10 GB, download $0/1 GB/day, Class B/C 2500/day, существующие email alerts сохранены. Эти условия проверены на момент настройки; это не бессрочная гарантия бесплатности.

## Доступы

- AWS API-only users `SikkerheitCompanyPilot-writer-20261022` и `SikkerheitCompanyPilot-recovery-20261022`: inline policy и отдельная permissions boundary, ровно новый bucket. Вне bucket — explicit deny; после cutoff — explicit deny всех действий. Writer не удаляет и не меняет bucket; recovery не пишет. Оба читают состояние Free plan.
- B2 writer: `listBuckets,listFiles,readFiles,writeFiles`, один bucket и новый prefix. Restic может скрывать собственные locks, но не удалять версии. Нет `deleteFiles`, bucket/key administration или sharing.
- B2 recovery: `listBuckets,listFiles,readFiles`, тот же bucket/prefix, только Mac.
- B2 monitor: metadata-only, `listBuckets,listFiles,readBuckets,readBucketEncryption,readBucketRetentions,readBucketLifecycleRules`, весь аккаунт для суммирования всех bucket/версий. Нет чтения содержимого, записи или удаления файлов.
- Master B2 использован только в памяти локального helper на Mac, не сохранён и не передан на VPS. Helper остановлен. Owner CLI AWS logout выполнен. Ограниченные pilot keys сохранены до согласованных сроков.

VPS: runtime AWS key files — root:1654, 0440; отдельные `backup-credentials/{config.json,pilot-plan.json,b2-writer.json,b2-monitor.json,aws-monitor.json}` — root, 0600. `aws-monitor.json` содержит тот же ограниченный writer, не recovery identity. Recovery credentials на VPS отсутствуют: в existing `restore-credentials/` только два нулевых placeholder 0440. Existing empty runtime AWS placeholders заменены; исходная конфигурация и backup script сохранены в `/srv/sikkerheit-test-artifacts/company-storage-pilot-20261022/`.

## Копирование и автоматическая остановка

Только `sikkerheit-test`, root `/srv/sikkerheit-test`, source `/opt/sikkerheit`. Три timer:

| Timer | Назначение |
| --- | --- |
| `sikkerheit-company-pilot-backup.timer` | Ежедневно 02:00 UTC: consistent PostgreSQL dump + config/files/certificates/software keys, encrypted Restic, полный `check --read-data` |
| `sikkerheit-company-pilot-watch.timer` | Каждые 15 минут: Free plan ACTIVE, credits ≥$90, plan expiry покрывает recovery tail, полный account-wide B2 inventory, свежесть verified backup ≤26 часов |
| `sikkerheit-company-pilot-end.timer` | 5 ноября 08:37:31 UTC: остановить только свои backup/watch и свой app; не запускать app автоматически |

Перед каждым backup guard повторяется. Верхние пределы: account ≤8,000,000,000 bytes с резервом 256,000,000 на загрузку; активный repository ≤128,000,000; tar payload ≤64,000,000. Считаются все версии всех B2 bucket. Любой unfinished multipart upload закрывает gate: metadata-only key не имеет права читать размеры частей. Не более 20 inventory calls за проверку; при полном объёме это <2,000/day, плюс остаётся запас в Class C. Неполный inventory, ошибка API или исчерпание лимита закрывают gate.

Watch останавливает только собственный Compose app при закрытии guard/неудачной или просроченной копии; повторный запуск вручную после устранения причины. Общий Caddy, соседние приложения и DB контейнер не останавливаются. Один maintenance lock исключает гонку с backup. End stop не зависит от действительности истёкшего writer key. Watch пишет приватный JSON и systemd journal; отдельные письма/Teams-оповещения об отказе пока не подключены.

Автоматические `forget/prune`, удаление версий, платное продление и повышение caps выключены. По окончании окна записи доступ recovery сохраняется для retention tail. После 31 декабря нужны решение о дальнейшем хранении и согласованный cleanup; IAM users/key metadata сами не удаляются. AWS lifecycle продолжает действовать независимо от пилота, B2 версии сохраняются.

## Проверка оператором

На VPS:

```bash
systemctl list-timers --all 'sikkerheit-company-pilot-*'
systemctl status sikkerheit-company-pilot-watch.service
python3 -I /opt/sikkerheit/tools/vps/check_backup.py --root /srv/sikkerheit-test
systemctl start sikkerheit-company-pilot-backup.service
```

Статусы: `/srv/sikkerheit-test/backups/status.json`, `pilot-guard.json`, `pilot-watch.json`. Ошибка watch даёт failed service и останавливает только app. Не использовать `systemctl restart docker`, общий Compose или Caddy reload для этих операций.

Установщик `tools/vps/pilot_install.py` намеренно однократный: проверяет hash исходной конфигурации и отказывается перезаписывать существующие доступы/доказательства. Повторно `configure`/создание ключей автоматически не запускать. Исходники unit генерируются `units()` этого инструмента; срок фиксирован в pilot plan и end timer.

## Независимое восстановление

Private root Mac: `.dev/company-storage-pilot-20261022/`, каталоги 0700, credentials/password 0600. `recovery/material/` содержит отдельную копию настоящего пароля pilot backup и закреплённый Restic binary, не лабораторный пароль. Пароль не входит в свой собственный snapshot. Доверенный Mac остаётся частью модели: одних прав файлов недостаточно для сохранности при потере самого Mac.

`tools/vps/pilot_recovery.py`:

1. Проверяет фактический scope отдельного recovery key, обнаруживает repository через read-only S3 version inventory.
2. Закрепляет version ID, размер и SHA-256. До 128 файлов, 16 MiB/file и 128 MiB суммарно; неожиданные пути/активные locks/пагинация сверх лимита дают отказ.
3. Скачивает точные версии без VPS и без cloud writes. Выбранный полный snapshot ID обязателен.
4. В существующем закреплённом Linux image без сети, облачных ключей, Docker socket/SSH mounts выполняет Restic full check, проверку набора snapshots, dump, безопасную распаковку и полный manifest verification. Исходные данные не перезаписываются.
5. `pilot_restore_database.py` проверяет payload ещё раз и импортирует дамп в временный PostgreSQL 17 без сети/портов/постоянного volume. Для первой копии ожидается пустая прикладная БД. Это не замена полного replay после реального M365 сбора.

Первичная копия/доказательства уже находятся в `recovery/`. Для нового восстановления выбрать **новый** target и сохранить туда `material/` из независимого escrow; SSH этап `material` при потере VPS не нужен:

```bash
python3 tools/vps/pilot_recovery.py download --snapshot <полный-ID> --target <новый-приватный-каталог>
python3 tools/vps/pilot_recovery.py offline --target <тот-же-каталог>
```

Результаты и существующие target не перезаписываются. При частичной ошибке сначала изучить safe code/private evidence. Manifest первой копии закреплён до возможного повреждения current state; при последующем hide/overwrite нужны заранее закреплённые исторические версии и отдельный разбор. Скрипт не выдаёт current discovery за автоматическое восстановление после компрометации writer.

## Что остаётся до M365 пилота

После этого storage этапа [выполнен deployment](../reports/2026-10-22-company-m365-deployment.md): кандидат/миграции/DNS/TLS/proxy применены, app открыт с Jobs/Scheduler=false; postdeployment offsite независимо восстановлен (53 файла/37 таблиц). Нужно пройти реальный вход владельца/MFA и Graph collection, восстановление уже заполненной прикладной БД с обязательным production journal replay и проверкой ключей/restore gate. Первый storage snapshot содержит predeployment набор, следующий — развёрнутую схему, но пока **не M365 данные**. G1/G2 не закрыты. Backup resume теперь запускает только запомненный app ID, обходя зависимости Compose.
