# Подготовка VPS без инфраструктуры Azure — 2026-10-18

**Локальная подготовка выполнена; реальный VPS и пилот не запущены.** Платные ресурсы, DNS, cloud buckets, Entra-регистрации и production credentials не создавались и не менялись. Restic как новая бесплатная production-зависимость явно согласован владельцем в этой сессии. Новых NuGet/npm production-зависимостей нет.

Инструкция для владельца и оператора — [vps-deployment.md](../dev/vps-deployment.md). Новая модель отражена в рабочих документах пакета и ADR-17; пакет 0.3.2 остаётся замороженным.

## Реализовано

| Область | Результат |
| --- | --- |
| Production-профиль | `Hosting:Profile=Vps`, отдельный от Azure default. Запуск в Development запрещён, небезопасные/смешанные настройки блокируются до HTTP/jobs |
| Ключи | Раздельные Portal/Graph/Data Protection RSA 3072, PKCS#12 AES-256-CBC/PBKDF2-HMAC-SHA256 200000 iterations, отдельные password files; Linux EphemeralKeySet. Приватные материалы вне Git/image/Compose environment |
| Data Protection | Персистентный зашифрованный keyring, roundtrip при readiness, сохранение после рестарта и поддержка старых сертификатов для расшифровки при ротации |
| Graph / вход | Общий client-assertion путь с FileCertificate PS256 и x5t#S256. Scope Graph, MFA, роли, сессии и CSRF сохранены; аутентификация на реальном Entra ещё нужна |
| PostgreSQL | TLS VerifyFull/SCRAM, отдельные runtime/owner роли, FORCE RLS; отдельный `migrate` command, owner запрещён в web даже с ошибочным MigrateOnStart |
| Файлы | Private filesystem с атомарной публикацией, проверкой traversal/symlink и отдельным деревом ключей. Карантин очищается через 30 дней после перемещения |
| Журнал | S3 path-style HTTPS/SigV4, conditional PUT, SHA-256, SSE AES256, versioning, COMPLIANCE, проверка policy/lifecycle/ACL и HEAD. Retention timestamp нормализован к секундам, чтобы ответы реального S3 с меньшей точностью не вызывали ложный отказ |
| Восстановление журнала | Read-only credentials отдельно от runtime; перечисление версий, включая версии под delete markers; ошибка checksum/дубликата прекращает replay |
| Контейнеры | Версионированные Node/.NET/PostgreSQL образы; build с lock-файлами; runtime UID/GID 1654, read-only image, без capabilities/diagnostics/core dump; БД без published port; доверие к одному конкретному proxy hop |
| Backup | Остановка app, согласованный dump/файлы/ключи, manifest SHA-256, зашифрованный Restic snapshot, полный `check --read-data`, статус и возобновление исходно работавшего app через finally |
| Restore | Новый private root/пустая БД, транзакционный import, запрет повторной перезаписи, выключенные jobs и закрытый web gate; открыть можно только после актуального успешного non-drill replay и подтверждения владельца |
| Эксплуатация | Compose, Nginx example, Linux permissions script, S3 policy templates, systemd backup timer/service, failed/stale backup checker, retention preview и явное применение expiry |
| CI | Python backup/recovery refusal tests добавлены в CI; компиляция локального HTTPS probe и новые unit tests. GitHub Actions не запускались |

## Реальная локальная репетиция

Docker Linux на Mac ARM64, отдельные `sikkerheit-vps-lab-20261018` и `sikkerheit-vps-restore-20261018`. Исходный demo/база длительного теста агента не использовались. PostgreSQL 17.11, .NET 10; два синтетических клиента и их политики/файлы. HTTPS-симулятор журнала проверяет SigV4 независимо на Python; его сертификат доверяется явно, production TLS verification не отключена.

1. Созданы приватные материалы, проверены split roles без superuser/BYPASSRLS. Миграции 0001…0004 выполнены отдельным контейнером. Подключение libpq по VerifyFull TLS вернуло `pg_stat_ssl.ssl=true`.
2. Production-контейнер прошёл readiness; анонимный запрос организаций — 401.
3. Restic создал snapshot с двумя клиентами, политиками, файлами, HMAC/PFX/keyring. `check --read-data` успешен. Snapshot ID: `e87f1ef1ecf1aaac248ae6e30ee2bdd2309b8af04475c96ed4626c89f2cc72e1`.
4. Точка T: `2026-10-18T11:38:26.885565Z` (13:38:26 Europe/Oslo). После T через настоящий HTTPS/SigV4 PUT/HEAD добавлена `organization.disable` для синтетического A, ID `9445278f-b32d-4612-9ccd-6c0d5b595c19`, occurredAt `2026-10-18T11:38:40.727999Z`.
5. Полный snapshot расшифрован в новый root, manifest проверен. Import в новую пустую БД завершён. До replay обычный `check-configuration` отказался с закрытым restore gate.
6. Реальный replay с отдельным read-only S3 ключом прочитал одну запись после T и применил её. Verification: passed, problems: []. Клиент A стал disabled, B остался active. У обоих next_policy_version = 10000 при maxVersion = 1. Файлы без строк перемещены в quarantine.
7. После проверки отчёта activation открыл gate, jobs сохранились false. Восстановленный портал прошёл `/ready`; анонимный API вернул 401. Окончательный ARM64-образ также проверяется на этом стенде.
8. Неверный Restic password: отказ (exit 12), без изменения настоящего пароля. В отдельной копии repository изменён байт encrypted pack: `check --read-data` обнаружил damaged pack (exit 1). Оригинальный repository не повреждался.
9. В отдельном Docker volume применён штатный `prepare-permissions.sh`: root:1654 secret mounts и UID 1654. ARM64 и эмулируемый AMD64 успешно загрузили новые AES-256 PKCS#12 и прошли `check-configuration` **без сети**. Это проверка Linux permissions/crypto, не подтверждение реального x64 VPS под нагрузкой.

Обнаруженные при репетиции дефекты устранены: SQL initialization вместо исполняемого bind-mounted sh, корректный output path Vite в Dockerfile, backup всех FORCE RLS таблиц через доверенного оператора, отсутствие owner/автомиграций в web, закрытый restore gate, защита от downgrade в Development и точность S3 retention. Полный dump обычным schema owner запрещён FORCE RLS; ограничение не отключалось, runtime полномочий не получил.

## Проверки

| Проверка | Итог |
| --- | --- |
| Полные .NET UnitTests | **175/175**, без пропусков |
| Полные IntegrationTests | **95 passed, 1 ожидаемый skip** отдельного capacity profile |
| Полные ContractTests | **236/236** |
| Python backup/recovery tests | **9/9**: порядок snapshot, восстановление app при отказе, hash/path/link проверки, gate и stale backup |
| Docker builds | `linux/arm64` и `linux/amd64`, оба локально, без push |
| Linux UID 1654 / AES PKCS#12 | ARM64 и AMD64 bootstrap успешны; AMD64 выполняется через эмуляцию Docker Desktop |
| S3 SigV4 | Совпадает с опубликованным AWS reference vector; отдельная реальная HTTPS PUT/HEAD/version replay проверка независимым Python verifier |
| Azure default regression | 7 bootstrap checks, 49 IaC checks: успешно; Azure API для этих проверок не вызывался |
| Стандартная проверка пакета | jsonschema 4.26.0 + openapi-spec-validator 0.9.0: standardValidation=true, errors=0; manifest stale ожидаемо |
| Source text / diff / Compose | Проверки исходного текста, `git diff --check`, Compose config и shell/Python syntax — успешно |

Один первоначальный integration subprocess не нашёл `dotnet` в PATH; с правильным PATH повторный полный прогон — 95 passed / 1 skip. Первоначальный macOS sandbox bootstrap timeout также перепроверен вне sandbox синтетическими настройками: 7/7. Эти условия среды не скрыты как успешные первоначальные запуски.

Локальные результаты: `.dev/vps-*.log`, `.dev/vps-replay.json`, `.dev/vps-https-probe-final.json`, `.dev/vps-image-identities.txt`, приватные root/repository в `.dev/vps-lab-*`. В Git нет паролей, токенов, приватных сертификатов или содержимого backup. После финальных проверок owned лабораторные контейнеры/сети/тома удалены, HTTPS listener остановлен; доказательства и зашифрованные snapshots сохранены локально. Старые негативные контейнеры, зависавшие после аварийного startup exception, удалены; окончательный код завершает отказ конфигурации штатным exit 1, что отдельно подтверждено.

Окончательные локальные image IDs (не registry pull digests): ARM64 `sha256:69955c3288febaec77a1ebe7fb63686ebcb59d6130ff45a35d4c6425a63d2a45`, AMD64 `sha256:8aaf0a6e5dfdb58100b10bc30e8fc72ae1f9963b4986bbfc9790e6e80cb9ff60`. Теги `sikkerheit-vps:lab` / `sikkerheit-vps:lab-amd64` не опубликованы. AMD64 native hardware и внешняя приёмка не подтверждены.

## Ограничения и участие владельца

- Выбрать VPS, регион/провайдера и подтвердить расходы; подготовить домены, DNS, TLS, SSH/firewall, зашифрованный диск и мониторинг. Реального сервера и native x64 нагрузочного теста ещё нет.
- Принять software-key модель либо выбрать отдельный HSM signer. Зашифрованные файлы и контейнерные права **не дают неэкспортируемость HSM** и не защищают от root/Docker администратора.
- Предоставить независимый реальный S3 COMPLIANCE backend; применить/проверить IAM и lifecycle. Симулятор и проверка заголовков подтверждают код протокола, но не физическую невозможность удаления. Хранилище на диске того же VPS не считается эквивалентом.
- Настроить offsite Restic repository/независимую реплику, отдельное хранение пароля, ограничение Delete и реальный offsite drill. Локальный encrypted snapshot сам по себе не защищает от потери VPS. Автоматические retention/alert delivery на сервере не включались.
- Создать/настроить Entra-приложения, загрузить публичные сертификаты, назначить роли, MFA, согласия и проверить лицензии/реальные Graph запросы. Платная Azure-инфраструктура не требуется, но Entra/M365 остаются внешними интеграциями.
- Приёмка VPS заменяет соответствующие Azure-specific процедуры в выбранном профиле, а не доказывает Azure PITR/Managed Identity/slots. G1/G2/G3, реальные клиентские пилоты, Atera, подпись и полный Windows-парк остаются отдельными условиями.

## Идентичность замороженного пакета

`package-v0.3.2`, коммит `2a16cb5`, не изменены. `manifest.json` SHA-256 `db85f508187f09889f77734f1cab4763a8e54b2f71501ecc377408433b7a8f35`; ZIP SHA-256 `f95f3d8bea159bf792bb6f5eccee153211ee5a466e3517d9c268bfedba63192c`. VPS — изменения рабочей копии 0.3.3, без новой сборки Development Package, коммита, тега или публикации.
