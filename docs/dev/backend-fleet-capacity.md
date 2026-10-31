# Локальный backend-профиль: устройства и явные внешние активы

Профиль `WindowsFleetCapacityTests` запускается только по явным environment flags на отдельной локальной PostgreSQL. Он проверяет backend при синтетической нагрузке 40 организаций и 400 Windows-устройств через настоящий loopback HTTPS proxy. Базовые шесть волн, включая повтор, дают 2 000 уникальных batch и 50 000 agent observations при текущих 25 Windows-проверках. Исторические строки, отсутствие дублей и изоляция организаций проверяются запросами к БД.

`SIKKERHEIT_FLEET_EXTERNAL_PROFILE=1` добавляет в ту же БД **явно заданные** 120 внешних активов: один domain, один HTTPS и один SSH на организацию. Отдельные DNS/TLS/SSH/Nuclei profiles/scopes дают 160 заданий. Устройства не порождают внешние сканирования. При подготовке используется отдельный синтетический staff actor на организацию: 19 внешних writes на actor/org; действующие monotonic request limits не меняются. Это подготовка fixture, а не измерение массовых действий одного техника в UI.

Проверяются реальные API и PostgreSQL: повтор 160 queue requests не создаёт новые jobs, максимальный исходный backlog равен 160, штатный claim gate допускает два внешних задания и одно на организацию. Для busy checkpoint вручную создаётся третья lease в обход только test claim gate; синтетический handler откладывает её до `BeginAsync`. После deferral `startedAt/deadlineAt` отсутствуют, `normalizations/tcpConnections/transferBytes` равны нулю, `attempts=0`. Четыре `start` charges организации уже списаны при первоначальном queue и сохраняются. После освобождения слотов то же задание завершается.

Результаты адаптеров и HMAC receipts **синтетические**, с публичным test key. Выполняются настоящие authority reservations, проверки binding/lease/deadline/digest/HMAC и `ExternalManagedCompletion` с сохранением результатов. Внешние DNS, public HTTPS, resolver, DNS session, transport session и broker заменены fail-closed test doubles; любой вызов падает, итоговый счётчик должен быть нулём. CLI, Unix sockets, runner admission RPC и публичные подключения в этом профиле не выполняются. Отдельная native qualification двух долгих TLS workers проверяет scanner/runner capacity; этот backend-профиль её не заменяет.

Параллельно backlog обрабатываются дополнительные 1 200 agent batch и четыре weekly report. Две worker loops используют настоящий `JobRunner`. Проверяются 160 completed managed runs, по три актива и четыре результата в каждой org, отсутствие чужих assets под RLS и незавершённых внешних jobs. TLS сохраняет `gost_engine`, Nuclei — `positive_only`; синтетические положительные WEB observations не означают полный безопасный результат.

Измерения handler duration относятся к синтетическому backend пути. RSS/GC sampling каждые 100 ms относится к **одному процессу Host + xUnit + load driver**; PostgreSQL Docker RSS в эту величину не входит. Это локальный Mac, не sizing VPS и не throughput реальных сканеров. Изменения production dependencies, Entra/Atera, Windows-служб и production Host не требуются.

## Запуск

Собрать изолированную копию source и сохранить её hashes; стандартный test fixture создаёт собственные PostgreSQL/Ryuk containers и очищает их после завершения. До/после сохранить Docker inventory, runtime hashes и test XML. Общие `bin/obj` рабочего дерева не использовать. Все три opt-in flags обязательны:

```bash
SIKKERHEIT_WINDOWS_FLEET_PROFILE=1 \
SIKKERHEIT_WINDOWS_FLEET_NETWORK=1 \
SIKKERHEIT_FLEET_EXTERNAL_PROFILE=1 \
SIKKERHEIT_WINDOWS_FLEET_REPORT=/absolute/new-capacity-result.json \
dotnet /absolute/private-runtime/Sikkerheit.IntegrationTests.dll \
  -class Sikkerheit.IntegrationTests.WindowsFleetCapacityTests \
  -result-xml /absolute/new-tests.xml
```

`capacity-result.json` создаётся только после всех assertions. Отсутствие файла не означает успех. Первый запуск `fleet-external-capacity-01` остановился на настоящем staff write limiter (`429`) при подготовке одним actor; его log/XML/proof сохранены. Второй выявил дефект лабораторного proxy: upstream cookie jar сохранял сессии разных callers поверх forwarded Cookie и нарушал CSRF при возврате к первому actor. У proxy выключены upstream cookies и OS proxy; у callers отдельные cookie jars сохранены. Новый regression проверяет два actor: Admin сохраняет доступ до/после чужого запроса, Technician получает штатный `forbidden`, а не чужую сессию или CSRF error. Production auth и лимиты не менялись; оба исторических failure сохранены.

## Фактический результат 30 октября 2026

`fleet-external-capacity-03`: **2/2 passed, 0 errors/skips, 99,211 s** — полный профиль и отдельный regression proxy. 2 000 уникальных batch / 50 000 agent observations, 11 200 прежних observation rows побайтно сохранены; duplicate batch/observation/assessment = 0. 120 активов / 160 completed managed jobs, backlog 160 → 0, два concurrent handlers / один на org; 160 повторных queue requests не создали дублей. Busy checkpoint прошёл, external I/O boundary calls = 0.

Шесть волн по 400 HTTP requests дали p95 242,7–315,6 ms (concurrency 8), ошибок 0. Synthetic external handler p50 198,5 / p95 372,0 ms не характеризует CLI. Sampled peak RSS процесса Host+xUnit+driver = 1 014 677 504 bytes (~967,7 MiB), 953 samples / 100 ms; PostgreSQL и другие контейнеры исключены. `elapsedSeconds` внешнего helper включает весь профиль с onboarding; это не время 160 реальных сканирований.

В `.dev/nuclei-20261030/fleet-external-capacity-03/` сохранены JSON, xUnit XML/log, source/runtime manifests и `proof.json`. 416 frozen source files и 404 runtime files не изменились до/после запуска, рабочие source совпали с frozen copy. Docker cleanup: 27 соседних containers, 106 volumes, 11 networks остались; container ID/image/running/startedAt/restarts совпали. Ни production source, ни shared `bin/obj` не менялись.

Финальный `fleet-external-capacity-04` повторил оба теста на **точных 38 опубликованных DLL** образа `sha256:7765c883e7a5f43c85e9b3faaa0590707a804bb8c476cd7c803833cc252fa4c4`: новая копия runtime03 с overlay, без пересборки. Все 38 hashes проверены по `combined-host-image-02/image-publish-manifest.json`; Host SHA-256 `f8fa7cbe198a29a9d12b8264e28e1b94cb459778447f978fe1270d7d2dab9575`, Contracts `e660b63ac2ed3e6afd47c7dc0530ccf41f52edfa56de6c17a8bad7515f57d58b`. Результат: **2/2 passed, 0 errors/skips, 107,869 s**, те же 40/400/2 000/50 000 и 120/160, дедупликация/RLS/busy/counters прошли. HTTP p95 200,1–403,9 ms; synthetic handler p50 266,1 / p95 539,9 ms. Sampled process peak RSS = 1 307 983 872 bytes (~1 247,4 MiB), 1 039 samples. Это Mac ARM64 test driver и in-process Host с опубликованными DLL, а не запуск Linux image в production или оценка VPS RAM.

В `fleet-external-capacity-04/` frozen source 416 / runtime 404 unchanged, Docker 27/106/11 unchanged и container state совпал. `proof.json` SHA-256: `660e8db701f61e8e77674b852b47924960345b31479317d65cf34c28ea6fb7b5`. Этот итог связывает backend capacity с опубликованным артефактом; actual image entrypoint/backup/restore и native CLI capacity подтверждаются отдельными протоколами общего release proof. Исторические 01–03 не перезаписывались.

Исходники: `tests/Sikkerheit.IntegrationTests/WindowsFleetCapacityTests.cs` и небольшие `Infrastructure/FleetExternal{Capacity,Evidence,IoDenied}.cs`, `FleetProcessMemory.cs`. Нативная транспортная проверка и общий статус выпуска описаны в `security-tooling-progress.md`.
