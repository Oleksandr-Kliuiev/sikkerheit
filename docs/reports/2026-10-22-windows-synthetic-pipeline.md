# Windows: искусственные данные, сквозная проверка и нагрузка

## Результат и область

Владелец поручил проверить новые Windows-checks, сквозную работу и нагрузку в отдельной лаборатории, сохранив VPS/M365/соседей; затем отдельно попросил набор искусственных Windows-данных. Созданы **5 профилей × 23 checks = 115 наблюдений**. Регистрация/сеанс/приём, правила, исправление проблем, повторная отправка, запоздавшая история и HTML-отчёт прошли с искусственными организациями, настоящими ASP.NET API и PostgreSQL.

Итоговые выбранные проверки: **331 passed, 0 failed, 0 skipped** — 161 агентских, 123 контрактных, 45 интеграционных и 2 нагрузочных. Это выбранный набор, не полный регресс решения; повторные запуски не суммируются как дополнительные уникальные проверки.

**Рабочий VPS не использовался**, M365/Entra/Atera и реальные учётные записи не подключались. Рабочие grants, оценка, расписание, Caddy и соседние VPS-проекты не менялись. Assessed используется только в одноразовых тестовых организациях для проверки результатов правил; WIN-011/WIN-015 всегда informational. Отдельно проверено отсутствие results/findings при информационном режиме всех Windows checks.

## Искусственные профили

[Описание и применение](../../tools/windows-lab/synthetic/README.md), данные `tools/windows-lab/synthetic/windows-scenarios.json`, генератор `tools/windows-lab/synthetic_windows.py`. Генератор не читает настоящие устройства/внешние источники. Все batches проходят embedded scan-batch schema; `expectedResults` проверяется для каждого из 23 IDs.

| Профиль | Pass | Fail | Unknown | Informational |
| --- | ---: | ---: | ---: | ---: |
| healthy | 21 | 0 | 0 | 2 |
| risky | 3 | 18 | 0 | 2 |
| unknown | 10 | 0 | 11 | 2 |
| collector_errors | 0 | 0 | 21 | 2 |
| recovered | 21 | 0 | 0 | 2 |

Это результаты явно заданной **искусственной политики**, не безопасности компании. WIN-011/WIN-015 — инвентаризация без security result. Новый pending reboot в risky ещё не старше порога и сам по себе не даёт fail. Дата набора — 14 октября 2026, часы теста согласованы с UTC evidence. Synthetic Lab Browser/Vendor и CVE-2099-00001 вымышлены, не являются реальным каталогом уязвимостей.

## Сквозная проверка и найденное исправление

`SyntheticWindowsDatasetTests` — 9 cases: schema/полнота пяти fixtures; пять отдельных API-прогонов всех 23 ожидаемых результатов; цепочка risky→unknown→recovered с повтором и запоздавшим пакетом/отчётом; полностью informational policy; неверный тип evidence с атомарным 422/schema_violation, sequence=0 и отсутствием записанных наблюдений.

В цепочке сохранены ID и хеши прежних фактов: четыре уникальных пакета/92 Windows observations; late risky — historical, текущая проекция и события не откатываются. История читается со всей cursor pagination. HTML-отчёт создаётся и скачивается только в тестовой БД, часы искусственно перенесены за конец недели. Реальный недельный отчёт пилота этим не принимается.

Первый прогон выявил дефект: **`scope=all` скрывал historical assessments**, хотя пакет был сохранён в БД. CTE безусловно выбирал `assessment_scope='current'`. В `src/Sikkerheit.Host/Assessment/FindingEndpoints.cs` изменён один предикат: all выбирает обе области, current сохраняет прежний фильтр. Org predicate, RLS, roles, cursor ordering и DTO сохранены. Регрессия подтверждает 92 Windows rows во всей истории и отсутствие historical в current. **Исправление только локальное, на VPS не установлено.**

Другие ранние отказы были ошибками fixtures/assertions: assessed для inventory WIN-015, отсутствующий expectedTenantId, 09:00 Oslo ошибочно приняты за время после 08:00 UTC, ожидание 400 вместо контрактного 422. Исправлены тестовые входы/ожидания, контракт и production defaults не ослаблялись. Все неуспешные receipts сохранены.

Дополнительно прошли AgentApiTests (8), AgentLifecycleTests (13), RowLevelSecurityTests (9), FindingApiTests (3), ReportApiTests (3). Внешние Graph/Entra/Teams/MSRC обращения заменены фикстурами, реальных credentials нет; новые Windows cases отдельно проверяют отсутствие Graph requests.

## Нагрузка

Одноразовая PostgreSQL, ASP.NET TestServer, concurrency=8. 40 организаций по 10 устройств: первая волна по 100 healthy/risky/unknown/collector_errors, затем повтор всех 400 пакетов и 400 recovered. Подтверждены 800 уникальных batches, **18 400 агентских observations**, неизменность **10 400** прежних строк (включая SYS), нулевые duplicate batch/observation/assessment и отдельный RLS scope каждой организации.

| Волна | Запросов | Время, с | Запросов/с | p95, мс | Ошибок |
| --- | ---: | ---: | ---: | ---: | ---: |
| Первая смешанная | 400 | 16,79 | 23,82 | 686 | 0 |
| Повтор | 400 | 8,92 | 44,82 | 291 | 0 |
| Исправленные факты | 400 | 10,77 | 37,16 | 354 | 0 |

Onboarding вне измеренных волн: fixture clock сдвигается по минутам, сохраняя настоящие anonymous IP/key limits; это не замер массовой регистрации. Отдельный queue profile: два JobRunner, 100 synthetic collection jobs+1000 maintenance, **1100/1100 succeeded, attempts=1**, 7,65 с; max concurrency 6/2 в пределах 8/2. Настоящих Graph requests нет.

Это локальные измерения Mac/PostgreSQL на искусственных данных без сетевого RTT/WMI/клиентского AV. Они не подтверждают производительность VPS, 400 одновременных TCP-соединений или полный AT-17. Прежний простой synthetic профиль тоже прошёл; итоговые цифры выше относятся к новому смешанному набору.

## Нативная Windows-лаборатория

Нативный этап **не выполнен**: Fusion сообщила 0 running VMs, NAT interface отсутствовал, SSH не подключился; vmrun потребовал пароль шифрования. Владельцу предложено включить ВМ самостоятельно, секрет в чат не запрашивался. После просьбы об искусственных данных работа продолжена без ВМ.

Подготовлены `WindowsLabEvidenceTests`, `WindowsLabPipelineTests`, `WindowsNativeBridgeTests`, `Run-PipelineLab.ps1`, `native_pipeline.py`, self-contained ARM64 payload (338 файлов, PE apphost/SQLite проверены). Сценарий: LocalSystem/настоящие collectors, отдельные SQLite/CNG/DPAPI, Fusion-only HTTPS, потерянный ответ после commit, restart/идентичная повторная доставка, два скана и отчёт. Старые служба/key/данные/soak evidence сохраняются, CA доверяется только внутри тестового процесса. Пока подтверждены **сборка и parse**, не фактическое выполнение.

Для продолжения проверить ВМ/NAT/SSH и срок двухдневных staging TLS certificates; при истечении подготовить новый owned root. Затем `native_pipeline.py run`, анализ native/bridge receipts и `cleanup`. Старые MSI/soak setup поверх прежней установки не запускать. Нативные WMI/COM/SCM/MSI, x64, физический TPM/BitLocker/AV/proxy, подпись и семь непрерывных суток этим JSON-прогоном не закрываются.

## Сохранность и доказательства

Собственные PostgreSQL Testcontainers/reapers завершены, нового работающего стенда нет. Staging payload/source/evidence сохранены в `.dev/windows-pipeline-20261022/`, 0700/0600. Лабораторные staging TLS keys не устанавливались в OS trust и не давали доступ к рабочим сервисам; production secrets/бэкапы компании не копировались.

Из 29 исходных локальных контейнеров **27 сохранили ID/StartedAt/status/image**. `festive_torvalds` и `testcontainers-ryuk-a12cfcbc…` к концу отсутствуют; их IDs не входят в список созданных нами ресурсов. Причина завершения не установлена, доступные Docker events старые сведения не сохранили. Появился чужой `parasol-m42-e2e-sql`, который наши команды не меняли. Не заявляется неизменность всех 29; автоматического восстановления чужих ресурсов не было. CRM SQL сохранил прежнее exited.

Private receipts: source freeze/delta hashes, native transport/PE, XML и логи всех запусков, `fleet-synthetic-capacity.json`, `queue-capacity-final.json`, local before/after/preservation и перечень созданных Docker IDs. Сборки из отдельной копии, пользовательские изменения сохранены. AST/source-text/PowerShell parse/whitespace и воспроизводимость JSON проверены. Новых production dependencies, commit/push/deploy, подписок, публикации и сборки замороженного Package 0.3.2 нет. G1/G2 и допуск нативного пилота открыты.
