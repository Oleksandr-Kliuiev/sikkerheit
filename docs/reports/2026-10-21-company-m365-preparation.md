# Подготовка внутреннего пилота M365 — 2026-10-21

## Уточнение 2026-10-22

Профиль **ssh vardahei-vps** работает с существующим ключом: предыдущие попытки root@IP не выбирали нужный identity. Восстановление SSH не требуется. Выполнен свежий read-only inventory, подготовлены [точный deployment plan](../dev/company-m365-vps-deployment-plan.md) и [протокол/diffs](2026-10-22-vps-deployment-readonly.md); сервер не менялся. Ниже сохранён исторический срез подготовки 21 октября.

## Итог

Владелец выбрал tenant компании и поручил подготовить доступное самостоятельно, отдельно перечислив доступы/подтверждения. Подготовлены локальный launch bundle, начальная и последующая политики, Linux AMD64 image, source archive/SBOM, порядок приёмки и откат. **Реальный сбор M365 и пилот ещё не запущены; G1/G2 не закрыты.** [Порядок запуска и участие владельца](../dev/company-m365-pilot.md).

Acronis отложен по указанию владельца. Шесть активных M365 checks — 001…006; 007 deferred и выключена. Начальный режим informational; WIN-011 сохранён только как обязательный по контракту sentinel без устройства/enrollment. Дополнительные Graph modules, Assurance, AteraTickets и Teams outbound выключены. Внешние клиенты и агенты не подключаются. Существующие Entra registrations/шесть grants и принятая модель software keys не менялись.

## Новые инструменты и артефакты

- `tools/pilot/prepare_company_m365.py`: offline генератор нового каталога; defaults из действующей schema, шесть валидируемых API bodies, три стадии app configuration, portal-only Caddy fragment, план DNS, критерии приёмки, миграции и hashes.
- `tools/pilot/read_company_m365_state.py`: sanitized read-only snapshot существующего test VPS. Подготовлен, но **не выполнился на сервере из-за SSH**. Не читает значения credentials и не применяет конфигурацию.
- `tools/pilot/source_candidate.py`: freeze 272 public build/source files текущего working tree с per-file manifest; без Git mutations и private inputs. Это не commit/release.
- `.dev/company-m365-pilot-20261021/launch-final/`: 17 файлов, включая bundle manifest. SHA-256 manifest `d3d17f99e6a55405ec575029a59b4c72496a6b8d61e09313c3c78fe5b6e74af5`.
- Локальный образ `sikkerheit-vps:company-m365-pilot-20261021-candidate01`, Linux AMD64; digest `sha256:d278be1d65b94496ab221d20292369de8f615b17244763c7565f5a5dc099a1ac`. Он не опубликован в registry и не перенесён на VPS.

| Артефакт в .dev/company-m365-pilot-20261021/ | Bytes | SHA-256 |
| --- | --- | --- |
| image-candidate.tar.gz | 102246686 | 774b0c5115014a76610ab0054a878347ee7023df8ee3776e2c6ff7ab782ce97e |
| source-candidate.tar.gz | 525191 | 22d68c998c7e7d133ec82af5ae912770e5c8ecccfc5beba0cf3c2181e850b032 |
| service.cdx.json | 29836 | 942c10f580956ae7bdee5b5437341100cc81283490f473a798e50e829fa135ad |

Source manifest SHA-256: `987d9aaae449e7997ee9a9278094618b6d0bfeb4e6e0d4ea03f802fc46e74b53`. Git base `b3489f8fc87149de22fa8db07d19b131203f0088` не описывает dirty working tree; точное выбранное содержимое задано per-file hashes. Старый server image от 18 октября нельзя выдавать за текущий кандидат. Локальная упаковка исходников/образа — не сборка замороженного Development Package.

## Выполненная проверка

| Проверка | Результат |
| --- | --- |
| Portal typecheck/lint/build | Успешно; известное предупреждение chunk >500 kB, JS 534.92 kB/gzip 155.69 kB |
| Docker build текущих исходников | Успешно, --platform linux/amd64; portal build + locked .NET restore/publish в штатном Dockerfile |
| API bodies | 6/6 проходят встроенную и стандартную jsonschema-проверку существующим venv, без установки зависимостей |
| Compose | 3/3 штатно разобраны; проверены Jobs/Scheduler, закрытые extensions/PSA/Teams/agent host, UID/read-only/loopback/private DB |
| Caddy fragment | Valid configuration в одноразовом локальном Caddy 2.10.2 с network=none/без ports; остаётся предупреждение об избыточном явном X-Forwarded-For, сохранённом по принятой proxy-модели |
| Manifest/source hashes | 16 файлов launch bundle + manifest, 272 source files; hashes и отсутствие лишних файлов source archive подтверждены |
| SBOM | 45 service components из существующих lock-файлов; это не новый CVE scan и не доказательство отсутствия уязвимостей |
| Generated catalog/policy defaults | --check: актуальны |
| Standard package validator | 0 contract/docs errors, standardValidation=true; manifest stale ожидаемо для рабочих исходников |
| Source-text / git diff --check | Успешно |

Новые unit/integration/E2E suites в этом запросе не добавлялись и не запускались. Прежние результаты других блоков не выдаются за повторную приёмку текущего кандидата. Runtime readiness, реальный MFA, Graph collection, offsite restore и конечный proxy/TLS ещё не проверены. Локальный Caddy validator не выпускал внешний TLS certificate. Первая команда validator указала неверный executable `validate`; исправленный CLI `caddy validate` прошёл, формат fragment приведён к ожидаемому.

## Фактические блокеры и нужные действия владельца

1. **SSH.** Строгая проверка по имени srv2003058.hstgr.cloud отказала: нет доверенной записи этого имени. Ранее доверенный IP 179.198.210.22 отвечает, но root authorization возвращает Permission denied (publickey,password). Никакие host keys, SSH policy или credentials не менялись. Нужен существующий рабочий ключ/identity локально либо вход владельца. Поэтому текущие flags/БД/backup age VPS не подтверждены свежим снимком.
2. **DNS/deploy.** На 2026-10-21 системный resolver Mac возвращает 179.198.210.22 для VPS, но portal name не разрешается. Нужны authoritative zone/CAA/conflict readback, утверждение одной A записи портала и минимального diff общего Caddy/сети, затем разрешение deployment конкретного digest/миграций. Agent name не публикуется.
3. **Журнал и offsite.** Временные AWS laboratory roles были удалены 19 октября; они не являются runtime решением. Нужны согласованные runtime/recovery permissions/ротация/независимость, место offsite backup реальных БД/ключей и password escrow, затем настоящее restore/replay. Уже выполненный synthetic journal test не закрывает эти пункты.
4. **Entra/MFA.** Владелец выполняет интерактивный вход, сверяет текущие приложения/шесть grants и факты MFA/CA/ролей. Дополнительные grants в этот scope не входят; при необходимости consent/назначения staff roles — отдельные действия владельца. Существующие права автоматически не расширяются.
5. **Приёмка.** Нужны техник/ответственный за эксплуатацию, язык отчёта (предложен nb), канал оповещений и решение о переходе informational → assessed → scheduled. Реальный недельный отчёт принимается по наблюдавшемуся периоду, а не по шаблонному завершённому периоду без данных.

Развёртывание, DNS/Caddy/network/timer, миграции, новые secrets/keys/permissions, cloud write operations и отправка уведомлений не выполнялись. Из сетевых действий: DNS чтение, две неуспешные SSH попытки, загрузка необходимых официальных build/validator images и существующих locked packages при сборке. M365/Atera/Acronis API и AWS в этой сессии не вызывались. На Mac созданы только локальные артефакты/образы; одноразовые validator containers удалены через --rm.

Существующие пользовательские изменения сохранены. Commit/push/tag/registry publish и build_package.py не выполнялись; frozen manifest/VALIDATION/REVIEW-BUNDLE/ZIP 0.3.2 сохранены. Результат — проверяемый локальный кандидат и конкретный план запуска, не допущенный пилот.
