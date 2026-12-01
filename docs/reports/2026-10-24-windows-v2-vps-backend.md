# Windows 10: SCM recovery и доставка v2 на VPS

24 октября 2026 года установленный Windows-агент прошёл **13/13 проверок** от LocalSystem на `windows-tailscale`: Windows 10 Pro 22H2, build **19045.6466**, native x64, PowerShell 5.1, UI culture nb-NO. После настоящего kill SCM самостоятельно восстановил службу за **64,09 секунды**. Действующий VPS принял два разных пакета v2: **48 collected observations, 48 informational assessments и две подписанные сессии**. Сетевой отзыв и полная очистка лаборатории подтверждены отдельно.

Worker работал **11:39:09–11:53:42 Europe/Oslo** (09:39:09–09:53:42 UTC). [Runbook и согласованный объём](../dev/windows-vps-v2-lab.md), [матрица Windows](../dev/agent-windows-verification.md). Предыдущие [260/260 native тестов и 6/6 MSI lifecycle](2026-10-24-windows10-msi-lifecycle.md) остаются отдельными прогонами.

## Среда и точный комплект

Unsigned лабораторный x64 MSI 0.3.3 собран активным Windows Installer COM API/makecab. Его payload повторно использует ранее замороженную квалифицированную сборку; изменён origin пакета. Проверены реальная MSI database, SHA и 249 входных файлов/helper. Production-код агента, сборщиков, установщика и зависимости в этой работе не менялись.

| Артефакт | Значение |
| --- | --- |
| MSI SHA-256 | `282a626d358ea757c381255eab223977cd19981190810310131c8849b33e6797` |
| ProductCode | `{439AF274-DF4C-C5AD-0EAC-A392B15E4069}` |
| Source manifest SHA-256 | `4e517102c5161fbaa0bc9ad797a09d1d3b9130020d6f1aa8635bc480388c195b` |
| Raw evidence archive SHA-256 | `e3d0dc9bde0962604d67ce50dc0fee37510ce9f492492bbcfbe25ca401ff4551` |
| VPS image | `sha256:289161cd6739b914fc03ac5333eb333a026c8206c8d44011f3fce42ba16e9412` — candidate05, schema0008 |

Backend image/schema не обновлялись. Обычный доверенный HTTPS проходил через временный agent-only Tailscale Serve → собственный Caddy loopback listener → тот же app/PostgreSQL. Новые CA, исключения проверки сертификата, публичные DNS/Funnel и изменения ACL не использовались. До установки независимый LocalSystem preflight подтвердил отсутствие агента и default CNG device keys.

Изолированная организация `LAB Windows VPS v2 2026-10-24 — disposable`, ID `01a16d2e-591c-7036-bf91-f54664dacf82`, создана через штатный Admin SSO выбранной владельцем учётной записи. Policy2 включает WIN-001…024 в informational, M365 inactive, jitter0; обязательный MAC-008 inventory sentinel отфильтрован из Windows-конфигурации. Активных tenant connections, Graph observations и findings нет. Учётная запись вошла обычным SSO; новый MFA challenge этим тестом не проверялся.

Владелец отдельно разрешил один новый single-use ephemeral Tailscale auth key, scoped enrollment key и временный ingress. Auth key передан через memory FIFO/SSH stdin/собственный container tmpfs, использован один раз и немедленно отозван. Enrollment key принадлежал только лаборатории; транспортные копии удалены. Назначение ключа одному устройству не означает ограничения MaxUses в UI.

## Регистрация, v2 и два native скана

Установленная automatic-служба работала как **LocalSystem, SID S-1-5-18**. Проверены точные payload hashes и SYSTEM-only data ACL. Оригинальный агент зарегистрировал устройство, защитил enrollment material через DPAPI и создал software CNG P-256 key с ExportPolicy=None; helper сверял только публичный ключ и возможность DPAPI roundtrip.

Конфигурация имела `configSchemaVersion=2`, ровно **24 активных WIN checks**, `unsupported=[]`. PostgreSQL независимо подтвердил platform Windows, все 24 `supportedCheckIds` и `capabilitiesObservedAt`, совпадение installation ID и CNG/JWK thumbprint. Первый пакет принят с sequence1; второй — с sequence2. Все WIN-001…024 в каждом пакете имеют `collectionStatus=collected`; сохранены 48 informational assessments с `result=null`.

Переходы crash/revoke разрешались только после сверки фактических строк PostgreSQL с локальными receipts. Два scan ID различны, последовательность непрерывна, лишних пакетов нет. Это проверка доставки реальных данных; положительные результаты политик безопасности из informational mode не выводятся.

## Настоящий SCM recovery

После принятия первого пакета helper проверил путь и PID собственной установленной службы и завершил только её процесс через `Stop-Process -Force`. В интервале восстановления **Start-Service не вызывался**.

| Признак | Фактический результат |
| --- | --- |
| PID | `6632 → 11076` |
| Автоматическое восстановление SCM | `64.0894999 s`, при настроенной задержке60s и лимите115s |
| System Event Log | SCM7031, `2026-10-24T09:46:20.5961607Z`, внутри точного UTC-интервала kill/recovery |
| Persisted telemetry | `serviceStarts: 1 → 2`, `lastCrashAt` заполнен |
| Сохранность | Те же device/installation ID, CNG/JWK thumbprint, DPAPI ciphertext hash и sequence1 |

Очередь на момент kill была пустой. Сохранность непустого offline backlog этим конкретным kill не проверялась. Второй scan ускорен уже после завершения SCM proof: остановлена только собственная служба, из её SQLite удалены только `lastScanAt`/`lastCheckInAt`, затем выполнен обычный старт. Это короткий профиль, не наблюдение за суточным расписанием.

PowerShell 5.1 вернул в Event Log query также старые записи установки. Они не приняты как доказательство: отдельная строгая UTC-проверка выбрала фактическое событие7031 внутри измеренного интервала. Этот guard добавлен в контроллер с регрессией и повторно применён к сохранённому фактическому receipt.

## Сетевой отзыв и очистка

Через настоящий Admin UI отозваны только lab device и enrollment key; PostgreSQL подтвердил оба отзыва до локального сигнала. Оригинальный агент получил сетевой `device_revoked`, удалил device/config/session/queue и собственный CNG device key, затем оставался в Revoked ещё20 реальных секунд. Число HTTP запросов в этом окне не измерялось.

DPAPI-файл ключа организации оставался до uninstall: контракт05/Revoked отличает enrollment material от device key. Перед запуском уточнено слишком строгое ожидание helper; production-код и MSI не менялись. Наличие защищённого enrollment material отдельно зафиксировано, затем файл удалён вместе с data directory при MSI uninstall.

Worker завершился без cleanupError, `keyCleanupFallbackUsed=false`. Сетевую очистку ключа выполнил оригинальный агент. Независимый LocalSystem postflight подтвердил отсутствие default CNG keys и службы; сверка uninstall/baseline — отсутствие собственной установки, продукта, payload/data/registry/processes. **baselineChanged=[]**, свои задачи и GUID staging удалены. Существующие Windows Tailscale/MagicDNS, Root/CA stores, firewall, proxy и boot time сохранены.

Лабораторная организация отключена, device/key revoked; два пакета и аудит сохранены. На VPS удалены собственные Serve/VPN container и Caddy fragment, `AgentHosts=disabled.invalid`, expiry timer inactive. Одноразовый auth key отозван, ephemeral node исчез, остались семь исходных Tailscale machines и ноль valid auth keys.

Итоговая VPS-сверка: readiness200, прежний image, Jobs/Scheduler=true; **27/27 соседних контейнеров, 21/21 protected files и company organization/policy/Graph/run hashes сохранены**. Company monitor: `issues=[]`, M365 assessed rows0, duplicates0. Дополнительный offsite backup в рамках этого теста не запускался.

## Воспроизведение и границы результата

Контроллеры: `tools/windows-lab/windows_vps_{package,lab,evidence,proof}.py`, `windows_remote.py`, `Run-VpsEnrollment.ps1`, `VpsEnrollment.Common.ps1`; VPS helpers: `tools/pilot/windows_vps_{ingress,state,key_login}.py`. Семь локальных positive/negative gate tests, Python syntax, PowerShell parser и source-text check проходят. Guards отвергают чужую организацию, неверные platform/capabilities/identity, недостающие или unavailable observations, duplicates, assessed results, преждевременный revoke и старое SCM event.

Private receipts: `.dev/windows-vps-v2-20261024/` — `qualification-passed.json`, `windows-evidence-review.json`, `scm-verified.json`, first/second/revoked/final VPS snapshots, `system-postflight.json`, `windows-cleanup.json`, `vps-final-proof.json`, monitor и SHA manifests. Исходный evidence — `evidence-6df617b1dfd4433e97508864235de7f1/`. Приватные сохранённые артефакты VPS: `/srv/sikkerheit-test-artifacts/windows-agent-vps-v2-20261024`. Транспортных enrollment secrets там нет.

Результат относится к одному Windows 10 Pro/build19045.6466 x64 и software CNG. Другие releases/редакции Windows, аппаратный TPM P-256, подпись/release, публичный agent ingress и полный SP-04/SP-05 требуют отдельных доказательств. На настоящем VPS в этом профиле не моделировались lost response после commit, offline backlog, reboot/sleep или многодневный soak. ESU этим прогоном не подтверждён. Development Package, tag/commit/push не выполнялись.
