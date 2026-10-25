# Windows x64: непустая очередь, SCM, upgrade и потерянный receipt

24 октября 2026 года на `windows-tailscale` выполнены **три сценария и 19/19 проверок** установленного агента от LocalSystem: восстановление непустой очереди после SCM kill, MSI upgrade зарегистрированного устройства с этой очередью и точный повтор после потери успешного ответа действующего VPS. Итог — **3 unique batches, 72 collected observations, 72 informational assessments, 5 signed sessions**, очередь0, без dropped/rejected. Сетевой отзыв и очистка прошли без fallback.

Worker: **12:55:27–13:02:24 Europe/Oslo** (10:55:27–11:02:24 UTC). Среда: Windows10Pro22H2/**19045.6466**, native x64, PowerShell5.1.19041.6456/nb-NO, SID **S-1-5-18**, self-contained .NET10.0.13. [Runbook](../dev/windows-vps-resilience-lab.md), [предыдущий SCM/VPS прогон с пустой очередью](2026-10-24-windows-v2-vps-backend.md), [матрица Windows](../dev/agent-windows-verification.md).

## Точный комплект и изоляция

Использованы те же ранее квалифицированные frozen payload: unsigned0.3.3 и synthetic0.3.4. В0.3.4 меняется версия сборки/пакета; новых функций нет. Реальные MSI database checks прошли, **490 входных файлов** SHA-сверены. При повторе MSI не пересобирались: их точные байты перенесены из первого защищённого staging с повторной проверкой SHA.

| Артефакт | SHA-256 |
| --- | --- |
| MSI0.3.3 | `b6d3737f9cfa0f491aa27c5ccd107a9dc9bd05a8fae8eed554ed9bb97ed87c04` |
| MSI synthetic0.3.4 | `43499c1706ceb8ece24b93aa6ef92a55b351f0eafae0d8fa28bd57262996253c` |
| Успешный raw evidence archive | `de1b3909e2516c29c6c4f7db22f428aa60d33256509ea883648e4710110865a2` |

VPS остался на candidate05 `sha256:289161cd6739b914fc03ac5333eb333a026c8206c8d44011f3fce42ba16e9412`, schema0008. Временный ordinary trusted HTTPS Tailscale Serve/Caddy ingress направлял agent API в отдельный fault bridge, далее — в тот же настоящий app/PostgreSQL. Bridge слушал только приватный Docker address172.30.42.1:18082 и принимал TCP только от Caddy172.30.42.2. Он не записывал authorization, enrollment secrets или тела: только status/path, scan ID/sequence/bytes/SHA и duplicate receipt. TLS/CA/trust и firewall Windows не менялись.

Успешная организация: `LAB Windows VPS resilience retry02 2026-10-24 — disposable`, ID `01a16d8c-219f-7816-8ab7-b0783b16e6be`; device `01a16d8f-b30a-7054-9d32-45535c898592`. Policy2: все WIN-001…024 informational, M365 inactive, jitter0. В Windows-конфигурации v2 ровно24 capabilities/active checks, unsupported[]. Активных tenant connections, Graph observations и findings нет. Компания исключена из теста.

## Непустая очередь и SCM

После настоящего enrollment и принятия sequence1 proxy возвращал **503/Retry-After120 только для scan POST**, не пересылая их на backend. Два сброса только собственного `lastScanAt` запустили реальные native scans: sequence2/3, каждый16564bytes. PostgreSQL продолжал содержать только первый пакет. Пакеты не синтезировались, их тела/sequence не переписывались.

Завершён только PID проверенной собственной службы. SCM автоматически восстановил её: **1440 → 10820, 64.4559241s**. `Start-Service` в этом интервале не вызывался. Измеренный интервал включает3s стабилизации и получение snapshot после появления нового Running PID. Настоящий SCM7031 зафиксирован **10:59:29.6061678UTC** внутри точного UTC окна; serviceStarts/lastCrashAt подтверждают crash. Оба queued scan ID, bytes/SHA, порядок2→3, sequence3, device/installation ID, software CNG public thumbprint и DPAPI ciphertext hash остались прежними.

## Upgrade зарегистрированного агента

При той же блокировке выполнен **0.3.3 → synthetic0.3.4**, MSI exit0, PID **10820 → 2264**. Проверены фактический единственный MSI product, DLL FileVersion0.3.4.0, точные hashes установленного payload и automatic LocalSystem service. Сохранились настоящая регистрация, CNG/DPAPI и оба неизменных queued batch. Данные backend до release по-прежнему содержали только sequence1.

Версия0.3.4 подтверждена локальными MSI/payload/DLL proofs. В портале сохранилась версия0.3.3 последнего успешного check-in: обычный контактный интервал4h ещё не наступил, а последующий ускоренный check-in уже получил device_revoked. Обновление metadata портала после успешного check-in0.3.4 в этот сценарий не входило.

## Потеря ответа после commit и FIFO

После release оригинальный агент отправил sequence2. Bridge полностью получил успешный ответ настоящего backend, записал proof и разорвал соединение до передачи receipt агенту. PostgreSQL независимо подтвердил **ровно2 unique batches/48 observations**; sequence3 ещё не был принят. Затем разрешён повтор.

| UTC | Sequence | Duplicate | Receipt | Body SHA-256 |
| --- | --- | --- | --- | --- |
| 11:00:57.072377 | 2 | false | Скрыт после commit | `452ed0117795f7f81cac689449cd4fb64d76179ece1e9493a3ee9e026ff9f1e3` |
| 11:01:02.511831 | 2 | true | Доставлен | тот же scan ID,16564bytes и SHA |
| 11:01:02.625267 | 3 | false | Доставлен после receipt2 | `49cfbcf9a0b24eb1898cc95ee442f4344d383c818a5dd4730674a50dd3e371e9` |

Оба SHA совпали с native SQLite queue proofs до SCM/upgrade и с сохранёнными `scan_batch.payload_hash` на VPS. Итоговый guard потребовал wire порядок **2(false/lost),2(true),3(false)** и ровно3 unique batches/72 collected observations/72 informational assessments. Backend не создал повторных наблюдений. Device/installation ID, CNG и DPAPI сохранены, dropped/rejected0.

Для короткого профиля дважды удалён только собственный `backoffUntil`, с перезапуском своей службы. Поэтому5,44s между потерей ответа и повтором — ускорение лабораторного deadline, не естественный backoff. Системные часы не менялись. Блокировка scan API не равна полному отключению сети: challenge/session/check-in оставались доступны.

## Отзыв, очистка и сохранность

Lab device/enrollment key отозваны через штатный Admin UI, факт независимо подтверждён PostgreSQL до сигнала worker. Оригинальный агент0.3.4 получил сетевой device_revoked, очистил device/config/session/queue/CNG key и оставался Revoked20 реальных секунд. `keyCleanupFallbackUsed=false`, cleanupError=null. Защищённый DPAPI enrollment material сохранялся до MSI uninstall и удалён вместе с data directory по контракту05.

Независимый SYSTEM postflight подтвердил отсутствие default CNG keys и службы. Uninstall/итоговый baseline подтвердили отсутствие собственных MSI/payload/data/registry/processes; **baselineChanged=[]**. Собственные задачи и оба Windows GUID staging удалены — failed и retry02. Исходный Tailscale/MagicDNS, Root/CA stores, firewall, proxy и boot time сохранены.

Обе lab organizations disabled/device+key revoked; failed history и три успешных пакета оставлены в штатном аудите. Собственные Serve/VPN container/ephemeral node, Caddy fragment, fault service и listener18082 удалены; AgentHostsdisabled, expiry timer/fault service inactive, readiness200. Остались7 исходных Tailscale machines. Один VPN auth key был использован и сразу отозван ещё в первой попытке; повтор использовал то же45min окно, новых VPN keys не создавал.

Независимая VPS-сверка: **27/27 соседних контейнеров, 21/21 protected files и company organization/policy/Graph/run hashes сохранены**, тот же image/schema, Jobs/Scheduler=true. Production agent/installer/backend sources и зависимости не менялись; дополнительный offsite backup не запускался.

## Ошибка первой попытки и инструменты

Первая попытка остановилась в lab helper PS5.1 при чтении двух queued строк: `@(ConvertFrom-Json)` создал внешний массив, decoder получил коллекцию hex вместо строки. Она сохранена как **failed**, семь предварительных checks не засчитываются как три успешных сценария; её fallback cleanup удалил только собственный ключ после доказанного отсутствия до установки. MSI/данные/ключи/staging удалены, baseline совпал, отдельный SYSTEM postflightpassed. First org `01a16d6c-53db-7e9d-ab9f-53bd8cf09316` отключена. Failed archive SHA `bd87094e99ff571a425de116cdc08d37f68b9b3bb3dbcb7b71ee903c392b3429`.

Исправлен только reader helper: прямое присваивание JSON-массива. `Test-ResilienceJson.ps1` вызывает настоящий helper с двумя synthetic SQL rows: **PS5.1.19041.6456 и pwsh7.6.5 passed**, rows2/sequence2,3/точные SHA. После первоначального auto-review отказа владелец отдельно разрешил один retry02 org/enrollment key; это согласие получено до их создания. Весь повтор прошёл без участия владельца в командах.

Источники: `Run-VpsResilience.ps1`, `VpsResilience.Common.ps1`, `windows_resilience_{lab,proof,drive}.py`, `Test-ResilienceJson.ps1`, общие `windows_vps_*` и `tools/pilot/windows_vps_fault_proxy.py`. **9 proof tests +1 настоящий loopback proxy test** проходят; parser Python/PowerShell, source-text и scoped diff/link checks проходят. Gates отвергают смену queue/identity/key, старый SCM event, неполные наблюдения, неверный backend payload hash, отсутствие duplicate или нарушение FIFO; proxy test также отвергает чужого peer и проверяет отсутствие secrets в log.

Private receipts: `.dev/windows-vps-v2-20261024-resilience-retry02/qualification-passed.json`, `scm-backlog-verified.json`, `upgrade-verified.json`, `lost-verified.json`, `retry-fifo-verified.json`, `fault-events.jsonl`, independent VPS snapshots, `windows-evidence-review.json`, `system-postflight.json`, `windows-cleanup.json`, `vps-final-proof.json`, `vpn-ui-cleanup.json`; raw evidence `evidence-925d10602ce24c819b0abe083bce9c3a/`. Первая попытка — `.dev/windows-vps-v2-20261024-resilience/`. VPS receipts сохранены в `/srv/sikkerheit-test-artifacts/windows-agent-vps-v2-20261024-resilience`, без transport secrets.

Результат относится к одному Windows10Pro19045.6466 x64/software CNG и этому frozen payload. Другие Windows releases/редакции, аппаратный TPM, подписанный release/public ingress, полное отключение сети, естественные интервалы retry/offline, reboot/sleep и полный SP-04/SP-05 остаются отдельными проверками. Семидневный прогон не выполнялся. Development Package/tag/commit/push отсутствуют.
