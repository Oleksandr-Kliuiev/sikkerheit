# VPS v2 и MAC-009/010 из установленного агента

2026-10-24. **Обновление backend и installed-agent v2 проверка завершены: 11/11 root checks, 20/20 OS comparisons, два пакета/20 collected observations/20 informational assessments.** [Полный протокол и SHA](../reports/2026-10-24-macos-v2-vps-backend.md). MAC-001…010, persisted capabilities v2, SIGKILL/recovery, сетевой revoke и очистка подтверждены. Mini установка/keys/stage/root удалены, ingress закрыт, lab org disabled; candidate05/schema0008 остаются установленными. Company/protected hashes совпали, один соседний lng-practice container сменился параллельно (26/27 совпали); drift сохранён. После отдельного разрешения владельца итоговый encrypted B2 backup verified в 08:21:47 Europe/Oslo, snapshot `2e65b28f…`; свежий backup baseline 27/27 соседей сохранён, company monitor issues=[]. Независимое полное восстановление этой копии не повторялось. Предыдущая [проверка VPS v1](../reports/2026-10-24-macos-mini-vps-backend.md) остаётся отдельным результатом.

## Установленный кандидат

- Image: `sikkerheit-vps:macos-v2-20261024-candidate05`, `sha256:289161cd6739b914fc03ac5333eb333a026c8206c8d44011f3fce42ba16e9412`.
- Предыдущий image/rollback: candidate04 `sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3`.
- Миграция `0008_agent_capabilities.sql`: nullable `device.supported_check_ids` и `capabilities_observed_at`, без переписывания прежних строк. Все 36 существующих data tables совпали до/после миграции; прежний device сохранил capabilities unknown. Checksums 0001…0007 совпали.
- Тот же базовый OS/runtime image и те же dependency locks; собраны текущие Host/Contracts DLL и поставляемый портал. Передаваемые archives, source manifest, реальные DLL и image проверены по SHA. Runtime Compose diff допускает только image для app/migrate.
- Штатные verified backup до и после обновления; post snapshot `d9faa86a3539016066a38104682e96a58002b789a507be0ec63734b2358f229c`. Это подтверждение штатного backup, не новое независимое полное восстановление.
- Jobs/Scheduler=true, MigrateOnStart=false, environment/mounts, Caddy, сети, protected files и 27 соседей сохранены. После backup company monitor issues=[], M365 informational сохранён; Graph вручную не запускался.

Исходники deployment helpers: `tools/pilot/macos_v2_release.py`, `macos_v2_release_remote.py`. Приватные evidence — `.dev/macos-vps-v2-20261024/`, VPS artifact `/srv/sikkerheit-test-artifacts/macos-v2-20261024`, release `/opt/sikkerheit/releases/macos-v2-20261024-candidate05`.

## Порядок обновления

1. Снять новый READ ONLY baseline. Заморозить source archive с manifest; сравнить dependency locks и hashes исторических миграций с точным предыдущим кандидатом. Не пересобирать Development Package.
2. Собрать кандидата offline поверх exact previous image. Проверить unit/contract/integration/frontend, typecheck/publish и исходники. Не вводить новые production dependencies.
3. Перенести immutable archives и deployment helper; сверить SHA. Подготовить исходную Compose-команду отката и nullable migration compatibility. При ошибке preflight не менять запущенный app.
4. Создать штатный verified backup. Под maintenance lock убедиться в отсутствии running jobs, остановить только app; сравнить digest всех существующих data tables при остановленном writer до/после `migrate`.
5. Переключить только app с `--no-deps --no-build --pull never`, проверить readiness, DLL hashes, environment/mounts/соседей. Одноразовый аварийный rollback timer ограничивает остановку; после успешной проверки он отключается. При откате старого image добавочные nullable колонки сохраняются; live DB restore не выполняется.
6. Включить source identity/manifest/overlay в offline-material и создать post-update verified backup. Дождаться окончания backup перед итоговым monitor snapshot: во время backup его status временно не verified.

## Короткий installed-agent прогон

`prepare_macos_v2_lab.py` готовит тот же согласованный временный tailnet-only ingress, что и v1: ephemeral userspace Tailscale, HTTPS Serve → loopback Caddy → обновлённый app/DB. Только agent API; portal/admin 404; автоматическое закрытие через 45 минут. Существующий company-scoped monitor сохраняется побайтно. AgentHosts возвращается к disabled.invalid после теста; сам candidate05 остаётся установленным.

Через настоящую Admin-сессию создаётся новая явно названная disposable организация, отдельный enrollment key и политика MAC-001…010 informational + обязательный WIN-011 sentinel, jitter=0. Активного tenant connection нет. Изначально предусмотрен обычный вход владельца для временного Tailscale-узла. Google-вход не завершался; по отдельному явному разрешению владельца создан single-use auth key: Reusable=false, Ephemeral=true, без tags, 1 день (минимум UI). Ключ передан только через FIFO → SSH stdin → tmpfs собственного контейнера, без постоянной записи секрета/argv; использован и сразу отозван через console UI. UI подтверждает отсутствие valid auth keys, временный tmpfs файл и FIFO удалены. API access token/ACL не создавались. Первый HTTPS timeout пришёлся на автоматический выпуск нового сертификата; после `got cert` повтор прошёл с обычным trust store. Владелец локально запускает точный SHA-проверенный sudo launcher mini.

Команды контроллера используют выбранный private workspace:

```sh
python3 -I tools/pilot/macos_vps_state.py first-vps --work .dev/macos-vps-v2-20261024
python3 -I tools/pilot/macos_vps_mini.py reference-first --work .dev/macos-vps-v2-20261024
python3 -I tools/pilot/macos_vps_mini.py second --work .dev/macos-vps-v2-20261024
```

Root helper `vps_enrollment_lab.py` проверяет fresh install, UID0/system launchd, exact payload, configSchemaVersion=2, все десять activeCheckIds и пустой unsupportedCheckIds. После первого доставленного пакета он ждёт независимой PostgreSQL сверки; затем выполняет SIGKILL/recovery и второй сбор. Второй сбор ускорен только сбросом due timestamps собственной остановленной DB.

Для v2 root helper сохраняет read-only источники ОС после каждого скана. `vps_collector_reference.py` независимо разбирает screenLock, screensaver, все power profiles, известные XProtect receipts и настройки security updates. Контроллер сравнивает десять полей этих источников с **реально сохранёнными VPS observations**. False/unknown и отсутствующие receipts не превращаются в положительное заключение о безопасности.

До продолжения должны быть подтверждены persisted v2 capabilities всех десяти MAC checks, capabilitiesObservedAt, ровно один macos device, по десять collected observations/assessments на пакет, стабильные identity/ключ и отсутствие Graph. После второго пакета Admin отзывает только lab device/key; PostgreSQL revoke должен предшествовать сигналу `revoke`. Оригинальный агент обрабатывает сетевой device_revoked и удаляет собственные Keychain keys. Внешние программы не читают/удаляют его AES secret.

## Очистка и границы

Забрать и сверить SHA root result; проверить baseline, отсутствие установки/job/receipt/keys/root/stage/launcher. Отключить только lab organization, сохранить audit/history; hard delete не выполнять. Закрыть Serve/logout/VPN container, удалить только свой точный Caddy fragment, вернуть исходный AgentHosts, остановить expiry timer, сверить компанию/соседей/readiness. Candidate05 и schema0008 сохраняются как запрошенное обновление backend.

Reboot/sleep/logout, MDM, signing/notarization, Intel, публичный agent DNS/ingress, длительный soak, capacity и новый Graph run не входят в профиль. Семидневный прогон не требуется.

## Повтор после ночного истечения окна

Первое окно ingress автоматически закрылось 2026-10-24 в 01:33 Europe/Oslo. VPN container/Serve/own Caddy fragment удалены, AgentHosts=disabled.invalid, image сохранён. Preservation assertion остановила оформление cleanup.json из-за внешней смены `/lng-practice-app-1` в 01:29:22; before/after-close доказывают совпадение protected files и company hashes, соседний проект не откатывался. Новый baseline фиксируется с его актуальным ID. В runtime helper исправлено оформление закрытия: timer останавливается и closure proof записывается даже при preservation drift; drift продолжает возвращать ошибку и требует рассмотрения.

Владелец запустил прежний root launcher в 07:36. Результат: passed=false, URLError на preflight, checks=[], enrolled=false, ownInstallationRemoved/rootDirectoryRemoved=true, baselineChanged=[], cleanupError=null. Нативной доставки v2 не было; этот failed artifact сохранён.

Retry02: private `.dev/macos-vps-v2-20261024-retry02/`, VPS artifact `macos-v2-agent-lab-20261024-retry02`. Сначала только upload/staging, без VPN/таймера. Root helper проверяет отсутствие прежней установки/default keys, пишет root_ready и до 300 секунд ждёт фиксированный owner-owned control/start.json. Оператор после подтверждения нового single-use ephemeral key открывает 45-minute ingress, проверяет обычный TLS с mini и только затем посылает start. Таким образом задержка владельца до запуска команды не расходует окно VPN. Остальные first/second/revoke checkpoints и очистка сохранены.

Retry02 завершён: root passed=true/11 checks/baselineChanged=[]/cleanupError=null, все 20 сравнений прошли; дальнейшее фактическое состояние и SHA — в итоговом протоколе выше.
