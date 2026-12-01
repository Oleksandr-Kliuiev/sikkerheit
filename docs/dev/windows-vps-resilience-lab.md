# Windows x64: настоящая очередь, SCM, upgrade и потеря подтверждения

24 октября 2026 года владелец поручил выполнить оставшиеся короткие Windows x64 проверки и дал согласие на необходимые лабораторные действия. Target — прежний `windows-tailscale`, Windows10Pro22H2/19045.6466 x64; исполнение LocalSystem. Предыдущий [прогон 13/13](../reports/2026-10-24-windows-v2-vps-backend.md) проверял SCM с пустой очередью. Здесь проверяется установленный агент с настоящими native пакетами и регистрацией на том же VPS.

## Итог

**Все три сценария и19/19 checks прошли** в отдельно разрешённом retry02: SCM64,46s с двумя queued batch; registered MSI0.3.3→synthetic0.3.4 с сохранением их байтов/identity/keys; post-commit потеря receipt/exact duplicate retry→FIFO. PostgreSQL:3 unique batches/72 collected observations/72 informational assessments/5 signed sessions. Сетевой отзыв и cleanup без fallback, Windows baseline[], installation/keys/tasks/обе GUID staging удалены. Own VPN/Serve/Caddy/fault service/port/timer закрыты; company hashes/21protected files/27neighbors/Jobs+Scheduler/candidate05/schema0008 сохранены. [Полный протокол](../reports/2026-10-24-windows-x64-vps-resilience.md).

Первая попытка сохранена как failed: PS5.1 `@(ConvertFrom-Json)` завернул две SQL-строки во внешний массив, hex decoder получил коллекцию. Исправлен только lab reader; `Test-ResilienceJson.ps1` проверяет настоящий helper на nativePS5.1.19041.6456/pwsh7.6.5. Обе организации disabled/device+keyrevoked/historyretained. После auto-review отказа на вторую организацию владелец отдельно разрешил один retry02 org/enrollmentkey. Повтор использовал прежний VPN, новых auth keys не создавал; временное окно закрыто досрочно после успешного теста.

Точные MSI SHA:0.3.3 `b6d3737f9cfa0f491aa27c5ccd107a9dc9bd05a8fae8eed554ed9bb97ed87c04`, synthetic0.3.4 `43499c1706ceb8ece24b93aa6ef92a55b351f0eafae0d8fa28bd57262996253c`;490 входных файлов, повтор использовал те же MSI bytes. Private failed `.dev/windows-vps-v2-20261024-resilience/`, successful `.dev/windows-vps-v2-20261024-resilience-retry02/qualification-passed.json`. Ниже сохранена последовательность; новый запуск потребует отдельного разрешения на временные credentials/ingress.

## Согласованный объём

Первая организация `LAB Windows VPS resilience 2026-10-24 — disposable`, ID `01a16d6c-53db-7e9d-ab9f-53bd8cf09316`; успешный отдельно согласованный retry02 — ID `01a16d8c-219f-7816-8ab7-b0783b16e6be`. В обеих WIN-001…024 informational, M365 inactive, jitter0. Обычный Admin SSO выбранного владельцем оператора. Один scoped enrollment key и один single-use ephemeral Tailscale auth key (Reusable=false, Ephemeral=true, без tags, UI expiry1day), немедленный отзыв VPN key после подключения. Secrets не выводятся; VPN key только memory FIFO → SSH stdin → tmpfs. Транспорт enrollment — private0600 и защищённый собственный Windows staging.

Временный agent-only HTTPS origin `https://sikkerheit-vps-win-lab-20261024.tail12766b.ts.net/`, обычная проверка TLS. Caddy loopback18081 → отдельный fault proxy172.30.42.1:18082 в приватной Docker-сети → действующий app/PostgreSQL через host loopback18080. Proxy принимает TCP только от Caddy172.30.42.2; на публичных интерфейсах не слушает. Proxy не пишет authorization, тела запросов или enrollment secrets; только путь, scan ID/sequence/bytes/SHA, статус и duplicate receipt. Его unit ограничен45min, ingress также имеет45min cleanup timer. Backend candidate05/schema0008, company policies, Jobs/Scheduler и соседние приложения сохраняются. Изменяется только собственный Caddy fragment/agent hostname с app-only restart.

Пакеты unsigned0.3.3 и synthetic0.3.4 используют прежние замороженные payload/MSI authoring; реальные native MSI database checks и SHA обязательны до установки. Upgrade проверяет сохранность между версиями пакета; новых production features в0.3.4 нет. Точные SHA и receipts — private `.dev/windows-vps-v2-20261024-resilience/`.

## Порядок и независимые gates

1. Fresh Windows baseline/default CNG keys/service absent, проверка SHA490 входных файлов и LocalSystem/Tailscale preflight. Worker ждёт start до установки.
2. Применить подготовленный bounded ingress, подключить VPN одним согласованным ключом, немедленно отозвать ключ, проверить ordinary trusted HTTPS из Windows/LocalSystem.
3. Установить0.3.3, выполнить реальный enrollment и первый scan. PostgreSQL обязан подтвердить v2/24 capabilities, один пакет/24 collected observations/24 informational assessments, точную identity/CNG thumbprint.
4. Блокировать только `/api/v1/agent/scans`: proxy возвращает503/Retry-After120, не пересылая тело на backend. Два сброса только собственного `lastScanAt` формируют настоящие sequence2/3 в очереди; тела не синтезируются. PostgreSQL всё ещё имеет один пакет.
5. Kill только проверенного PID установленной службы; SCM сам восстанавливает её без Start-Service. Сверить реальное событие7031/7034 внутри UTC окна, новый PID/60s recovery delay, telemetry и неизменные bytes/SHA/FIFO обоих пакетов, device/installation ID, CNG и DPAPI. Очередь должна оставаться непустой.
6. При той же блокировке установить synthetic0.3.4. Проверить продукт/DLL version/payload hashes/LocalSystem/ACL и неизменные регистрацию, ключи, sequence и два пакета. Backend по-прежнему имеет один пакет.
7. Перевести proxy в drop_once. Только для ускорения удалить собственный `backoffUntil`, перезапустить свою службу. Первый успешный receipt sequence2 читается proxy после commit, фиксируется и не передаётся агенту. PostgreSQL должен иметь ровно два пакета/48 observations, локальная очередь — те же2/3; sequence3 ещё не отправлен.
8. После независимой сверки включить pass и ещё раз ускорить только собственный retry deadline. Повторsequence2 обязан иметь те же scan ID/bytes/SHA и `duplicate=true`; только затем sequence3 с `duplicate=false`. Итог — ровно3 unique batches/72 collected observations/72 informational assessments, очередь0, без dropped/rejected.
9. Отозвать lab device+enrollment key через UI, подтвердить PostgreSQL, дать оригинальному агенту выполнить сетевой Revoked и20sec terminal state. DPAPI enrollment material удаляется последующим MSI uninstall по контракту05.
10. Сохранить SHA-checked raw evidence, проверить baseline и независимый SYSTEM postflight, удалить собственные задачи/staging/установку/keys. Отключить lab organization с сохранением audit/history. Удалить только свои proxy/VPN/Serve/Caddy/AgentHosts overlay/timer, сверить компанию/protected files/соседей/readiness.

Контроллер не разрешает переход при чужой организации/identity, неверных v2/capabilities, неполных наблюдениях, смене bytes/FIFO, старом SCM event или неподтверждённом commit/duplicate. Fault bridge отдельно проверяется настоящими loopback HTTP listeners, включая отсутствие forwarding при block и отсутствие secrets в журнале.

Это короткие управляемые сценарии. Ускорение due/retry времени не подтверждает естественную длительность offline/backoff. Reboot/sleep, trust/CA/firewall, глобальный proxy/ExecutionPolicy, M365/Graph, TPM clear/клиентские настройки, offsite backup и семидневный soak не выполняются. Другие Windows releases/редакции и аппаратный TPM требуют отдельных стендов.

Инструменты: `tools/windows-lab/Run-VpsResilience.ps1`, `VpsResilience.Common.ps1`, `windows_resilience_{lab,proof}.py`, общие `windows_vps_*`; `tools/pilot/windows_vps_fault_proxy.py` и bounded ingress helpers. Начатый прогон нельзя объявлять успешным до проверки всех этапов и очистки.
