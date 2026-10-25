# Установленный macOS-агент → действующий VPS backend

Продолжение: [VPS обновлён для v2 и всех десяти MAC checks](../reports/2026-10-24-macos-v2-vps-backend.md). Ниже сохранён отдельный квалифицированный профиль v1 на candidate04.

Выполнено 2026-10-24 с явного разрешения владельца: **11/11 root checks, 2 уникальных пакета, 16 native observations и 16 assessments на действующем VPS**. [Итоговый протокол и SHA](../reports/2026-10-24-macos-mini-vps-backend.md). Проверены UID0/system launchd, регистрация, v1/MAC-001…008, SIGKILL/recovery и настоящий сетевой отзыв. Mini installation/keys/root/stage/launcher удалены; временный VPN ingress закрыт, AgentHosts возвращён к disabled.invalid, readiness=200. Image/schema, Jobs/Scheduler, компания и 27 соседей сохранены. Lab org disabled с сохранённой историей; согласованный company-scoped monitor fix остаётся.

Прежний [16/16 installed-backend прогон](../reports/2026-10-23-macos-mini-backend.md) использовал отдельный backend на MacBook. Его v2/MAC-009/010 и lost-response proof не переносится автоматически на этот VPS-профиль.

## Подтверждённое исходное состояние

Read-only SSH preflight: действующий image `sha256:c5773d6b844313a2539c525b7e0787e4a8206099eb8a221dd50e654973db43e3` (candidate04), Jobs/Scheduler=true, MigrateOnStart=false, schema 0001…0007. Одна M365-организация, agent devices/observations=0, backup verified, portal ready=200. AgentHosts=`disabled.invalid`. У `agent.sikkerheit.vardahei.tech` нет DNS; соответствующего Caddy site нет. Tailscale на VPS отсутствует.

Старый backend знает MAC-001…008 и конфигурацию v1. Новый агент поддерживает ограниченный fallback при schema_violation. MAC-009/010 и v2 capabilities этим прогоном на текущем image не квалифицируются. Обновление image/схемы не требуется и не входит в предложение.

## Применённая конфигурация

Приватные исходные baseline и подготовленные файлы: `.dev/macos-vps-20261023/proposal/`. `plan.json` содержит SHA всех inputs; `prepare_macos_vps.py` создаёт новый комплект, не обращается к VPS и ничего на нём не меняет.

| Изменение | Границы |
|---|---|
| Временный Tailscale-контейнер `sikkerheit-macos-vps-lab` | Официальный 1.104.1, immutable amd64 digest `99691662a2e82fbfd2bf55db0fd52bacd2f4664ce6fd1deca3746a024144a2b7`; userspace, cap_drop ALL, no-new-privileges, read-only rootfs, tmpfs, 256 MiB/0.5 CPU, без restart policy |
| Узел `sikkerheit-vps-mac-lab-20261024` | `--state=mem:`: ephemeral identity только в памяти, интерактивное подтверждение владельца без reusable auth key. Без TUN, системной службы, изменения DNS/маршрутов, Tailscale SSH и Funnel |
| HTTPS Serve на VPS | Обычная проверка сертификата/имени. Только tailnet. Serve → `http://127.0.0.1:18081` в общей network namespace с существующим Caddy |
| Caddy | Добавляется один listener `127.0.0.1:18081` **в контейнере Caddy**, без published ports/новых сетей. Разрешены только `/api/v1/agent/*`; portal/admin через него дают 404. Внутренний upstream остаётся `172.30.42.3:8080`; Host — имя временного узла, X-Forwarded-Proto=https |
| App runtime | Только `Hosting__AgentHosts__0=<temporary node DNS>` и краткий app-only restart. Тот же image/DLL/DB/certificates, Jobs/Scheduler и политики компании сохранены |
| Company monitor | Постоянное исправление operator SQL scope: только организация компании и её данные; global maintenance jobs по-прежнему видимы. Timers/cutoff/actions/расписание не меняются |
| Лабораторные записи | Отдельная явно названная организация без активного tenant connection, только MAC-001…008 informational и обязательный WIN-011 sentinel; отдельный enrollment key. Работа через настоящий Admin API/CSRF, без SQL seed/live development login |

Новый Tailscale node потребует подтверждения владельца в браузере. Документация [ephemeral nodes](https://tailscale.com/docs/features/ephemeral-nodes) подтверждает memory-only state и удаление ephemeral node при logout. [Serve](https://tailscale.com/docs/reference/tailscale-cli/serve) завершает HTTPS с автоматически полученным сертификатом. Это временный компонент теста, не новая постоянная зависимость приложения.

## Предварительные проверки

- Caddy 2.10.2 adapt/validate выполнены локально в контейнерах без сети. Adapt исходного файла совпал с действующим runtime JSON. Все существующие listeners и globals сохранены; добавлен только loopback `127.0.0.1:18081`.
- Compose временного VPN-компонента локально разбирается; published ports, TUN, privileged и reusable auth key отсутствуют.
- 13/13 Python tests: реакция monitor на failures, scoping при второй организации/отсутствующей компании и сохранение platform jobs. Предложенный SQL выполнен на действующей PostgreSQL только в READ ONLY; с текущей единственной компанией результат полностью совпал с прежним. Проверены также platform maintenance jobs.
- AST сравнение deployed `control.py` доказало: добавлены только SQL scoping helper и его вызов; остальная логика/таймер/cutoff не меняется.
- 5/5 unit compatibility tests нового агента: однократный fallback v2→v1, bounded rejection, отсутствие downgrade при transient failures. Это fixtures, не завершённая совместимость с действующим VPS.

## Порядок воспроизведения

1. Повторить свежий baseline, проверить exact image, отсутствие running jobs/backup lock и readiness. Сохранить текущие Compose command/файлы/хэши и состояние соседей. При смене baseline остановиться до изменения.
2. Применить только согласованные fragment/runtime overlay/scoped monitor. Caddyfile редактируется с сохранением inode bind mount; validate до reload. Соседние services/сети не пересоздаются. App-only restart под maintenance lock, затем readiness и readback неизменного Jobs/Scheduler.
3. Запустить только свой VPN container; владелец подтверждает новый ephemeral node. Сверить точный DNS tailnet, отсутствие route/SSH/Funnel advertisement, обычный TLS и 404 для portal/admin на agent ingress. Ограничить ingress 45 минутами с аварийным закрытием; не оставлять node после timeout/error.
4. Через настоящую Admin-сессию создать только laboratory org/policy/key. До и после сверить policy/data/hash M365-компании. Существующие cookies/ключи не публикуются; key передаётся mini отдельным private файлом с SHA.
5. На mini проверить отсутствие прежней установки и default Keychain items, установить fresh unsigned ARM64 PKG с новым HTTPS origin. Владелец локально запускает sudo. Проверить real registration/session/check-in v1, первый native batch и API/DB assessments. Затем SIGKILL/recovery, сохранность identity/sequence/подписанной сессии и второй native scan. Сверить PostgreSQL batches, MAC observations, оценки, queue drain и отсутствие дублей.
6. Настоящим Admin API отозвать только lab device и enrollment key. Это создаёт обычные restrictive записи существующего immutable журнала; новые credentials/bucket/grants не создаются. Агент должен обработать device_revoked и удалить собственные ключи/очередь. Удалить только свою установку/data/root/stage/launcher.
7. Лабораторную организацию отключить; её audit/history сохраняются по штатным правилам, SQL hard delete не выполняется. Company-scoped monitor нужен и после этого, поскольку disabled organization остаётся в БД.
8. Serve off/logout, удалить только свой VPN container; ephemeral node должен исчезнуть. Удалить только точный собственный Caddy fragment, сохранив любые параллельные изменения других routes; validate/reload. Убрать только свой app overlay с повторной проверкой текущего image. Не восстанавливать старый Caddy целиком. Сверить company policy/schedule, readiness, protected files, соседей и закрытие ingress.

Владелец отдельно разрешил перечисленные изменения: временное развёртывание/перезапуск приложения, reload общего proxy, node authorization, scoped monitor fix и лабораторные API-записи. Автоматическая очистка ingress ограничена 45 минутами; окончательная очистка и её readback обязательны независимо от результата mini.

Публичный agent DNS/production ingress, v2/MAC-009/010 на VPS, MDM, signing/notarization и длительный soak остаются отдельными проверками. Семидневный прогон не нужен для этого короткого профиля.
