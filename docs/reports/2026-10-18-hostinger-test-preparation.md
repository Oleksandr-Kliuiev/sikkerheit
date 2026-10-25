# Hostinger KVM 2: закрытая подготовка test — 2026-10-18

**Закрытая основа test подготовлена; портал и пилот не запущены.** Владелец разрешил работу на `srv2003058.hstgr.cloud` без новых платных ресурсов и воздействия на другие приложения, подтвердил `sikkerheit.vardahei.tech` и `agent.sikkerheit.vardahei.tech`. Общий Caddy, существующие приложения, DNS, Entra и настройки SSH не менялись. Срез baseline: 21:01–21:13 Europe/Oslo (19:01–19:13 UTC).

## Выполнено на VPS

| Область | Результат |
| --- | --- |
| Размещение | Deployment checkout `/opt/sikkerheit`, private root `/srv/sikkerheit-test`, artifacts/evidence `/srv/sikkerheit-test-artifacts`, Compose project `sikkerheit-test` |
| Артефакт | Актуальный AMD64 candidate собран на Mac, перенесён через SSH с проверкой SHA-256, без registry push и сборки на общем VPS |
| Приватные материалы | На VPS созданы отдельные RSA 3072 Portal/Graph/Data Protection, зашифрованные PFX, CA/TLS БД, HMAC и Restic password; приватные материалы на Mac не выгружались |
| Permissions | Штатный `prepare-permissions.sh`: runtime UID/GID 1654, private root 700, secret files root:1654/440, files/keyring 1654:1654/600 |
| Нативный x64 probe | `KeyProbe` без сети, UID 1654, read-only rootfs, cap-drop ALL; подписи RSA-PSS всех трёх сертификатов проверены; новый процесс расшифровал сохранённое значение Data Protection |
| Keyring | Фактический XML содержит namespace-qualified encryptedSecret / EncryptedData; plaintext key material не выводился |
| PostgreSQL | Только отдельная DB и db-material, без published port. App connection по VerifyFull: ssl=true. App/owner без superuser, BYPASSRLS, CREATEROLE, CREATEDB |
| Ограничения | App/DB в overlay по 0.75 CPU / 1 GiB. App IP 172.30.42.3 зарезервирован в конфигурации; будущий Caddy IP 172.30.42.2, dynamic pool 172.30.42.128/25 |
| Restic | 0.19.1 установлен только в `/opt/sikkerheit/bin/restic`, архив проверен по опубликованному SHA256SUMS; системные зависимости других приложений не заменялись |
| Backup | Первый encrypted local snapshot: БД без прикладных миграций + файлы/certificates/keyring/config. Полный check --read-data прошёл; пароль Restic не входит в snapshot |
| Пробное восстановление | В новый private root извлечены manifest/dump/файлы/ключи, хэши проверены. Восстановленный keyring расшифровал синтетическое значение. Gate остался closed; временный root после проверки удалён |
| Конфигурация | Jobs.Enabled=false, DevelopmentLogin=false, MigrateOnStart=false, AgentHosts=disabled.invalid, AllowSoftwareKeys=false. Неполная production-конфигурация завершилась exit 1 |
| Proxy / timer | Подготовлены Hostinger overlay, Caddy fragment, отдельные systemd service/timer. Caddy validate и systemd-analyze verify прошли; файлы не применялись к действующему proxy/systemd |

Restic взят из [официального выпуска 0.19.1](https://github.com/restic/restic/releases/tag/v0.19.1); compressed binary SHA-256 `f415415624dcc452f2a02b8c33641791a8c6d6d3b65bbb3543fcf9a25151585c`, установленный binary SHA-256 `20d4142678d0d95ec11a4759def1b73fd9190abc9ca19e4b62d067c0b387e639`. Проверялась опубликованная checksum по HTTPS, отдельная GPG verification не выполнялась.

## Артефакты и backup

- Runtime image: `sikkerheit-vps:hostinger-test-20261018`, image ID `sha256:23ee89808f24b1607acd9600f11e720357c8508c1c46c43f9297c76f40378b22`; это local image ID, не registry pull digest.
- Переданный `image.tar.gz`: SHA-256 `5de5653c83a75ae9a85448faa5a7e74eba6de9800ede57c92a102718c1e3428d`.
- KeyProbe artifact: SHA-256 `f6751cd5c45ab54b9299710d9ffdca788bae16bbcff563d91ab22a033e14c967`.
- Source artifact: 390 выбранных deployment/build/test inputs текущего working tree и per-file SHA-256 `source-files.json`; все проверены на VPS. SHA-256 `source.tar.gz`: `fd59767f175e9d76a87441fd0584bba985085d07cdba1865bbde30d5b728bf4f`. Это не Git commit и не Development Package release. Итоговые checksums находятся также в `SHA256SUMS` artifacts на VPS и в локальной `.dev/hostinger-test-20261018`.
- PostgreSQL repo digest: `postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24`.
- Базовые manifests из Docker build: Node `sha256:a5f4366e834695d5f363b920c104953a535d3a9864d1bdf74566a0ebe01daee5`, SDK `sha256:0d99ebf1ccad15037b5c98c9fe8979d6b8dbac23812feae2277a0b277b5c5ffa`, ASP.NET `sha256:d5633778c754e89a386882eddf8dbee6942447a8a4b8267c19cf1e1158d0b0ac`.
- Restic snapshot: `f4effbf11caff4a9b65049bac934645c4bc473f60565e2b9ef9272694e221bf5`.
- Точка T: `2026-10-18T19:08:02.358928+00:00` / 21:08:02 Europe/Oslo.

Repository находится на том же VPS: это **локальная репетиция, не offsite disaster recovery**. Не выполнялись database import, прикладные миграции, real journal replay или открытие restore gate: реального журнала ещё нет. Пустая прикладная БД не доказывает FORCE RLS на развёрнутой схеме; эта проверка пока подтверждена локальными integration tests, не данным VPS-запуском.

## Проверки и сохранность соседних приложений

- Python backup/recovery tests: **9/9** локально и на Python 3.14.4 VPS.
- Offline KeyProbe build: успешно, 0 warnings / 0 errors, новых NuGet dependencies нет; locked-mode build добавлен в CI, GitHub Actions не запускались.
- Compose config и assertions: только loopback app port, отсутствие DB ports, internal DB network, CPU limits.
- Caddy fragment проверен существующим образом 2.10.2 в отдельном контейнере с network=none и без опубликованных портов. Источники синтаксиса: [reverse_proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy), [log_skip](https://caddyserver.com/docs/caddyfile/directives/log_skip).
- Изолированному Caddy validator потребовался NET_BIND_SERVICE из-за file capabilities бинарника; первоначальный запуск с cap-drop ALL не смог выполнить бинарник. Это не ошибка общего Caddy или попытка его перезапуска. Валидатор предупреждает об избыточном X-Forwarded-For; явная перезапись сохранена для заданной proxy-модели.
- Первая XML assertion probe не учитывала namespace encryptedSecret в .NET 10. После проверки только имён элементов исправлена; RSA и межпроцессное расшифрование прошли и до уточнения assertion. XML/key values не выводились.
- systemd verify успешен; предупреждения CPUAccounting относятся к существующим системным xfs units, они не менялись.
- **22 прежних контейнера** сохранили ID, image, StartedAt, состояние, health, restart count, сети и port bindings. Это сравнение состояния, не полный функциональный тест каждого соседнего продукта.
- Хэши `/etc/atlas-edge/Caddyfile` и `/opt/atlas/deploy/edge.compose.yaml` совпали с baseline. Новые контейнеры — только `sikkerheit-test-db-1` (running) и `sikkerheit-test-db-material-1` (completed). Нативные probe/validator контейнеры удалены через --rm.

Доказательства: `.dev/hostinger-test-20261018/{baseline,after,noninterference,keys-result,database-result,backup-result}.json`, build/validation logs; безопасные результаты и private logs также в `/srv/sikkerheit-test-artifacts`. Секреты и содержимое snapshot в Git не добавлены. Docker создал правила своих новых сетей; общая firewall policy и существующие сети вручную не менялись.

## Что нужно от владельца для следующего запуска

1. **Решение по software keys.** Принять, что root/Docker administrator общего VPS может извлечь ключи, либо выбрать отдельную HSM-модель. AllowSoftwareKeys не включён за владельца; подготовка test не трактуется как принятие этой модели для клиентских данных.
2. **Независимый журнал.** Выбрать S3 Object Lock COMPLIANCE backend и независимого администратора; runtime/restore credentials должны различаться. До возможных расходов — согласовать стоимость. Обычная папка/MinIO под тем же root не заменяют независимость.
3. **Offsite backup.** Указать существующее или отдельно согласованное место с append-only/retention защитой, а также защищённое место для отдельной копии Restic password и release artifacts. Пароль не присылать в чат. Подтвердить шифрование диска/снимков VPS у провайдера.
4. **Entra/M365.** Разрешить создание/настройку двух приложений Portal/Graph Reader в tenant компании с public certificates, MFA/roles и read-only Graph permissions. Вход/MFA выполняет владелец локально. Нужен тестовый M365 tenant и право admin consent; для завершения пилота нужна приёмка техника/владельца.

После этих решений можно завершить конфигурацию, миграции/readiness, подключить только новый сайт к Caddy, создать конкретные DNS записи, проверить внешний TLS/MFA/роли, выполнить database restore/replay и offsite drill, включить timer/мониторинг/jobs. Оба DNS-имени сейчас возвращают NXDOMAIN у публичного и authoritative resolver; NS зоны — `pixel.dns-parking.com` / `byte.dns-parking.com`. Никаких DNS-записей в этой работе не создавалось.

Полный [test-план](../dev/hostinger-test-plan.md) и [общая инструкция](../dev/vps-deployment.md). Пилот и G1/G2/G3 не отмечены пройденными. Frozen package 0.3.2, commit/tag/ZIP не менялись; новый commit, push и публикация Development Package не выполнялись.
