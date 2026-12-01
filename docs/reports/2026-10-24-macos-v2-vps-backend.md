# VPS обновлён: v2 и MAC-009/010 из установленного агента — 2026-10-24

**Подтверждено: 11/11 root checks, 20/20 независимых OS comparisons, 2 уникальных пакета, 20 collected observations и 20 informational assessments на действующем VPS.** Установленный unsigned ARM64 агент 0.3.3 работал на Mac mini/macOS 26.6.2 под UID0/system launchd. Проверены реальный протокол v2, MAC-001…010, SIGKILL/recovery, сетевой отзыв и очистка. [Воспроизведение и границы](../dev/macos-vps-v2-lab.md).

## Обновление backend

По прямому запросу владельца установлен `sikkerheit-vps:macos-v2-20261024-candidate05`:

| Артефакт | SHA-256 |
|---|---|
| Image ID | `289161cd6739b914fc03ac5333eb333a026c8206c8d44011f3fce42ba16e9412` |
| Host DLL | `eb359617565e846dbebe9695dfa4b27a22445a0d850e970c8c89dcba275a0c0b` |
| Contracts DLL | `cd58fbeb28134324d2b3630afe8581f3c60b311c39a1d9e23d158a2c01b46b9a` |
| Source manifest | `ed56430220193edf643ce30c80be1931c8476717c6893dfbb9d84ec053220978` |
| Migration 0008 | `3965dd5a38912c1f6e3863b993511ce55a8e51203ac30ebbd5c5fcdffab0398f` |

Кандидат собран из frozen текущих Host/Contracts/Portal sources поверх точного candidate04; базовый OS/runtime и dependency locks сохранены. Checksums миграций 0001…0007 совпали с действующей БД. `0008_agent_capabilities.sql` добавила только nullable `device.supported_check_ids` и `capabilities_observed_at`. При остановленном app digest всех прежних строк **36 data tables совпал до/после**; capabilities прежнего device остались unknown.

До переключения и после обновления выполнены штатные verified backup. Compose diff допускает только image app/migrate; переключён только app под maintenance lock, без пересоздания БД/Caddy/сетей. Реальные DLL/image проверены; Jobs/Scheduler=true и MigrateOnStart=false сохранены. При самом обновлении все 27 соседей совпали с baseline. Подготовлен rollback на candidate04 с сохранением добавочной миграции; откат не потребовался. Source identity/manifest/overlay включены в offline-material.

## Installed-agent и реальные данные

Использована отдельная организация `LAB macOS VPS v2 2026-10-24 — disposable`: MAC-001…010 informational, обязательный WIN-011 sentinel, jitter=0; активного tenant connection и Graph observations нет. Организация/политика/enrollment key/отзыв/отключение созданы настоящим Admin UI/API/CSRF, без SQL seed или live development login.

| Проверка | Доказательство |
|---|---|
| Fresh install | Отсутствие прежних installation/job/plist/receipt/default keys, exact frozen PKG payload, реальный launchd UID0, private data permissions |
| Регистрация | Ровно один macos device, software P-256 key, штатный enrollment inbox удалён, защищённый ciphertext сохранён |
| Протокол v2 | Локальная configSchemaVersion=2, activeCheckIds ровно 10 MAC checks, unsupportedCheckIds=[]; PostgreSQL device.config_schema_version=2, все десять supported_check_ids и capabilities_observed_at сохранены |
| Первый пакет | Sequence=1, 10 collected observations/10 informational assessments, queue пустая; rejected/dropped=0 |
| Сверка MAC-009/010 | По 10 отдельных полей сохранённого VPS evidence сравнены с независимыми root → console UID501 read-only источниками ОС после каждого скана; всего 20/20 |
| Перезапуск | SIGKILL → launchd recovery; serviceStarts 1→3, lastCrashAt установлен, installation/device ID/key thumbprint/sequence и ciphertext SHA сохранены |
| Второй пакет | Sequence=2; ровно два разных scanId, по два наблюдения каждого MAC ID, всего 20 observations/20 assessments; 2 настоящие signed sessions, lastAcceptedSequence=2, findings=0 |
| Сетевой отзыв | Admin API device/key revoke подтверждён PostgreSQL до сигнала mini; агент обработал device_revoked, удалил identity/config/queue/default keys; Revoked стабилен 20 секунд |
| Очистка mini | Root result passed=true, 11/11, baselineChanged=[], cleanupError=null; payload/job/plist/receipt/data/root/stage/launcher удалены, metadata postflight подтвердил отсутствие |

MAC-009 сохранил `passwordRequired=false`, `passwordDelaySeconds=null`, `maxDisplayIdleSeconds=0`, `powerProfilesComplete=true`, `screenSaverIdleSeconds=null`; независимые источники дали те же значения. Известные XProtect receipts на mini отсутствовали: MAC-010 сохранил оба version/installedAt=null, `automaticSecurityUpdatesEnabled=true`. Это квалификация корректного сбора и передачи, а не подтверждение наличия/актуальности XProtect или соответствия устройства политике.

Второй сбор ускорен удалением только due timestamps собственной остановленной DB. Потеря HTTP-ответа после commit здесь не инъецировалась; её отдельный результат относится к [изолированному backend](2026-10-23-macos-mini-backend.md). Внешняя программа не читала и не удаляла Keychain secrets агента.

## VPN, повтор и сохранность

Временный userspace Tailscale node → обычный HTTPS Serve → loopback Caddy → тот же обновлённый app/DB. Только agent API, без public DNS/Funnel/TUN/OS trust изменений. Google-вход не завершался. Владелец отдельно разрешил single-use ephemeral auth key; после ночного истечения окна отдельно разрешил новый такой ключ. Оба: Reusable=false, без tags, минимальный UI expiry=1 день, передача FIFO → SSH stdin → tmpfs собственного контейнера, немедленный отзыв после подключения. UI подтвердил отсутствие valid auth keys; FIFO/tmpfs secrets удалены, API token не создавался.

Первый root-запуск утром пришёл после закрытия ночного 45-minute окна и остановился на HTTPS preflight до установки: checks=[], enrolled=false, baseline совпал, очистка успешна. Failed proof сохранён. Для успешного retry02 helper сначала сообщил root_ready; ingress/таймер открыты после фактического запуска владельцем, обычный TLS проверен до operator start. Первоначальный handshake ждал автоматического ACME certificate issuance; успешный повтор не ослаблял trust.

После успешного теста VPN container/Serve удалены, собственный Caddy fragment снят с validate/reload, AgentHosts=disabled.invalid, expiry timer inactive, readiness=200. Candidate05/schema0008 остаются установленными. Лабораторная организация disabled, device/key revoked; 2 пакета и штатная audit/history сохранены без hard delete. Локальные копии enrollment secret удалены.

Fresh active-test baseline подтвердил совпадение company organization/policy/Graph/run hashes, 21 protected file и runtime flags. **26 из 27 соседних контейнеров совпали.** Во время теста `/lng-practice-app-1` сменил ID, новый StartedAt=2026-10-24 08:10:01 Europe/Oslo; наши операции выполнялись только над Sikkerheit app/своим VPN и общим Caddy fragment. Чужой проект не откатывался. Полная неизменность соседей за весь тест не заявляется; closure proof записал preservationDrift=[neighbors] и вернул ошибку при уже закрытом ingress. Аналогичная внешняя смена была зафиксирована ночью. Runtime helper исправлен так, чтобы при drift сохранять доказательство закрытия и останавливать timer, продолжая сообщать ошибку сохранности.

Итоговый read-only company monitor: issues=[], readiness200, M365 assessed rows=0, duplicate observations=0.

Ночные штатные M365 сборы между обновлением и утренним тестом учитываются свежим baseline; они не выдаются за изменения теста или неизменность данных за всю ночь.

## Проверки и доказательства

248 unit, 329 contract, 78 frontend, 126 integration passed; 8 opt-in integration skips явно учтены. Первый replay failure был вызван отсутствующим дочерним dotnet в PATH; после исправления окружения полный integration повтор прошёл. Typecheck/offline publish/image build, source text check и 8 unchanged packages.lock.json подтверждены. Python tooling: macOS13/13 и monitor13/13.

| Native артефакт retry02 | SHA-256 |
|---|---|
| Frozen bundle | `1e80cbfc6423ac22ca6fe61898f8977f4f6492cb22658094ce512d203160bda0` |
| Установленный unsigned PKG | `031abfe8f43705fab51d70fea9323fd7ef5f5d7ff483a9785ab684565a9858d8` |
| Root helper | `8c9da339a5b0bda4527593776277c306d26d3eac12ae64504b0be26b320732b9` |
| Return archive | `8db1915fa672ae10d16df0595adecb5486369876d5427a2d098e9ccf16c150f2` |

Private evidence: `.dev/macos-vps-v2-20261024/` — source/image/deploy/backup/failed native attempt; `.dev/macos-vps-v2-20261024-retry02/` — successful frozen/remote01, first/second/revoked/final-vps, 20 OS comparisons, root return, closure proof/drift, screenshots и postflight. На VPS — `macos-v2-20261024` и `macos-v2-agent-lab-20261024[-retry02]` в `/srv/sikkerheit-test-artifacts/`.

После отдельного явного разрешения владельца создана итоговая зашифрованная Restic-копия БД компании и теста, конфигурации, файлов, сертификатов и software keys из `/srv/sikkerheit-test` в существующее B2-хранилище `sikkerheit-test-backup-20261018/company-m365-pilot-20261022/` (Backblaze, EU Central). Статус **verified** от 2026-10-24 08:21:47 Europe/Oslo (06:21:47 UTC), snapshot `2e65b28ff250a42f7280689e1ef7759cf8ec87292d777440893d88d00ad12751`, restoreSince `2026-10-24T06:21:28.361501+00:00`, replayRequired=true. Штатный backup кратко остановил только app и возобновил его; readiness=200, image/Jobs/Scheduler, company/protected hashes и все 27 соседей сохранены относительно свежего baseline перед backup. Итоговый company monitor: issues=[], M365 assessed rows=0, duplicates=0. Новое независимое полное восстановление не выполнялось. Первоначальный отказ auto-review из-за отсутствия согласия на payload/destination не обходился; запуск выполнен после явного разрешения владельца.

Signing/notarization, Intel, MDM, положительные XProtect receipts, reboot/sleep/logout, публичный agent ingress, длительный soak и VPS capacity остаются отдельными gates. Сборка Development Package 0.3.2 и tag/commit/push не выполнялись; production dependencies не добавлялись.
