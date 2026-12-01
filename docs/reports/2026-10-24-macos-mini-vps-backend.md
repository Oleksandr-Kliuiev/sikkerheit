# Установленный macOS-агент → действующий VPS — 2026-10-24

**Подтверждено: 11/11 root checks, 2 уникальных пакета, 16 native observations и 16 assessments на действующем VPS backend.** Агент 0.3.3 из unsigned ARM64 PKG работал на Mac mini/macOS 26.6.2 под UID0/system launchd. Регистрация, подписанные sessions, check-in, native сбор, приём PostgreSQL, оценка и сетевой отзыв проверены независимо. [Runbook и границы](../dev/macos-vps-backend-lab.md).

Это отдельный прогон на VPS. Прежние [16/16 и 20 observations](2026-10-23-macos-mini-backend.md) относятся к лабораторному backend на MacBook.

## Среда и разрешённые изменения

Владелец выбрал Tailscale и явно разрешил временный ingress, app-only restart, scoped company monitor, отдельную лабораторную организацию/ключ и последующий отзыв/очистку. Владелец вошёл в Tailscale и локально запустил sudo на mini; пароль не передавался агенту разработки.

- Существующий VPS image `sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3`, schema 0001…0007. Image/схема не обновлялись; Jobs/Scheduler=true, MigrateOnStart=false сохранены.
- Временный официальный Tailscale userspace container: memory-only ephemeral identity, без auth key/TUN/Funnel/новых published ports. HTTPS Serve → новый loopback listener в namespace существующего Caddy → тот же app/DB. Разрешён только `/api/v1/agent/*`; portal/admin через этот вход отвечали 404. На mini использовалась обычная проверка TLS/имени без изменения trust store.
- Через настоящий Admin UI создана организация `LAB macOS VPS 2026-10-24 — disposable`, политика v2 с MAC-001…008 informational и обязательным WIN-011 sentinel, jitter=0. Tenant connection остался disconnected placeholder: активных подключений и Graph observations лаборатории нет.
- Текущий VPS поддерживает конфигурацию v1 и восемь MAC checks. Новый агент получил v1 configuration; MAC-009/010 и capabilities v2 этим прогоном не квалифицированы.

## Нативные и серверные доказательства

| Проверка | Результат |
|---|---|
| Fresh install | Прежние payload/job/plist/receipt/default Keychain items отсутствовали; установленный payload совпал с frozen PKG; реальный launchd UID0 |
| HTTPS и регистрация | Enrollment challenge 201 с mini; ровно один macos device, software P-256 key, plaintext enrollment inbox удалён, сохранён защищённый ciphertext |
| Конфигурация и права | Сохранённая configSchemaVersion=1, activeCheckIds ровно MAC-001…008; private root data permissions проверены |
| Первый сбор | PostgreSQL: 1 ScanBatch, sequence=1, 8 observations со статусом collected и 8 informational assessments/result=null; queue пуста, rejected/dropped=0 |
| SIGKILL/recovery | Launchd восстановил процесс; serviceStarts 1→3 после recovery/контролируемого рестарта, lastCrashAt установлен; installation identity и sequence сохранены |
| Второй сбор | Sequence=2, всего ровно 2 разных scanId, по два наблюдения каждого MAC check, 16 collected observations/16 informational assessments; findings=0 |
| Identity и sessions | Device ID, installation ID, key thumbprint и SHA защищённого enrollment ciphertext сохранились; 2 настоящие подписанные sessions; lastAcceptedSequence=2 |
| Реальный отзыв | Через Admin UI отозваны только свой device и enrollment key; PostgreSQL подтверждает revoked/revokedAt до сигнала mini |
| Обработка отзыва | Агент получил сетевой device_revoked: состояние Revoked, deviceId/configuration/queue/default keys удалены; Revoked и отсутствие ключей стабильны 20 секунд |
| Очистка mini | Result passed=true, baselineChanged=[], cleanupError=null; ownInstallationRemoved/rootDirectoryRemoved=true; stage/launcher удалены после SHA-проверки return archive |

Второй сбор ускорен удалением только собственных `lastScanAt`/`lastCheckInAt` при остановленном агенте. Перед сетевым отзывом сброшен только свой `lastCheckInAt`. Время ОС и расписание компании не менялись. Оператор продолжал root-helper только после независимых READ ONLY PostgreSQL snapshots первого пакета и реального API revoke. Внешняя программа не читала и не удаляла Keychain secrets агента.

В этом VPS-профиле потеря HTTP-ответа после commit не инъецировалась. Её отдельная квалификация находится в протоколе изолированного backend; отсутствие дублей здесь относится к двум штатным доставкам.

## Окончательное состояние

- Лабораторная организация disabled; устройство revoked, enrollment key revoked. Два пакета, наблюдения/оценки и штатная история аудита сохранены. Hard delete и планирование удаления организации не выполнялись.
- Mini: независимые postflight metadata подтвердили отсутствие своего job/plist/receipt/payload/root/stage/launcher. Root baseline definitions/receipts/proxy/boot совпал; ключи удалены оригинальным установленным executable до uninstall.
- VPS: Serve reset/logout, временный контейнер удалён, собственный Caddy fragment удалён с validate/reload. Исходный AgentHosts=`disabled.invalid` восстановлен app-only restart; expiry timer остановлен, readiness=200.
- До/после совпали image, Jobs/Scheduler, MigrateOnStart, 21 protected file SHA, ID/start/status всех 27 соседних контейнеров и hashes organization/policy/Graph observations/collection runs компании. Расписание и M365 informational режим сохранены. Итоговый read-only company monitor: issues=[], assessed M365 rows=0, duplicates=0.
- Постоянно оставлено только согласованное исправление operator SQL scope: данные конкретной компании вместо предположения об одной организации; global maintenance jobs остаются видимыми. Это необходимо и после отключения lab org, поскольку её история остаётся в БД. Timers/cutoff/actions не менялись.
- Локальная копия enrollment secret и её staging на mini удалены после подтверждённого revoke. VPN identity хранилась только в памяти; reusable auth key не создавался.

## Происхождение и проверки инструментов

Приватные доказательства: `.dev/macos-vps-20261023/`: preflight/proposal, before/after-close, first-vps/second-vps/revoked-vps/final-vps, mini-frozen-02/mini-remote-02, verified root result, postflight и UI screenshots. Доказательства содержат host facts и хранятся вне git. На VPS — `/srv/sikkerheit-test-artifacts/macos-agent-vps-20261024/`.

| Артефакт | SHA-256 |
|---|---|
| Frozen bundle | `2f2717c63621d2736d4e232695be58c4f37505c32c10ceb08fa36cf1ce24f446` |
| Установленный PKG | `c3b1d2b22e0c7f0c34dfb9aaae93560d41f8f61e4cb86166a577604ed267e5de` |
| Root helper | `f4beb0f9d9736d6a77826ce05f72eb1dd93a8c3744ee9d290526c23bec007c60` |
| Return archive | `728312ae7066ebdebf170f3251e5b2d8f6f6f3a625bae54f33a20046c58d01f4` |

Python macOS tooling: 12/12; company monitor: 13/13, включая вторую организацию и global maintenance jobs. Предварительные real READ ONLY PostgreSQL scope comparisons и Caddy semantic comparison/validate прошли; compatibility fixtures 5/5. Source text check прошёл, все 8 packages.lock.json совпали с baseline. Исправлен только лабораторный challenge helper: старый backend отвергает `deviceId:null`, поэтому отправляется минимальный `{"purpose":"enroll"}`; неиспользованный первый комплект удалён до root-запуска.

Production agent/app sources, image/DB schema и frozen Development Package 0.3.2 не менялись; Development Package build/tag/commit/push не выполнялись. Выпускался только согласованный временный unsigned PKG с лабораторным origin.

## Открытые границы

Публичный agent DNS/ingress, обновление VPS для MAC-009/010/v2, signing/notarization, Intel, MDM, reboot/sleep/logout, длительное расписание/soak и VPS capacity остаются отдельными gates. Короткий прогон подтверждает регистрацию и доставку именно через временный tailnet HTTPS к действующему backend. Informational assessments и collected evidence сами по себе не означают соответствие устройства политике безопасности.
