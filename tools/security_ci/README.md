# Бесплатные CI-проверки Sikkerheit

Это инструменты разработки, не зависимости установленного Windows-агента. Trivy0.76.1 (Apache-2.0) проверяет SBOM, Dockerfiles, точный Linux AMD64 Host image и [образ базы данных](#образ-базы-данных); Gitleaks8.30.1 (MIT CLI, без отдельного action) проверяет текущие tracked/nonignored файлы и достижимую Git-историю вместе с detached HEAD. Merge commits обрабатываются с first-parent diff, остальные родительские commits также входят в достижимую историю; merge-only introduction и последующее удаление квалифицированы отдельно. Fixed `--text` не позволяет `.gitattributes -diff` скрыть исторический текстовый секрет. Пароли клиентов не используются. Windows/MSI binary audit, эксплуатация уязвимостей и проверка действительности credentials сюда не входят.

## Закрепление и исполнение

`source-lock.json` содержит exact official release/archive/binary/license digests и SDK base digest. Перед сборкой Trivy проходит `gh attestation verify` с exact issuer, workflow identity/ref, source/signer commit и GitHub-hosted runner. Для Gitleaks publisher attestation не найдена: записана более слабая гарантия official release SHA/checksums. Источники: [Trivy0.76.1](https://github.com/aquasecurity/trivy/releases/tag/v0.76.1), [Gitleaks8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1). Известные скомпрометированные Trivy0.69.4–0.69.6 запрещены независимо от lock: [advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23), [incident](https://github.com/aquasecurity/trivy/discussions/10462).

Нужны существующие Python3.13+, Git, совместимый `gh` verifier и Docker с Linux AMD64. На Mac используется Linux-container emulation. Ничего не устанавливается в Python, Windows или службу. Бинарники сканеров на host не запускаются.

Public DB download имеет network и только отдельный cache mount, без кода, policy или credentials. Остальные scanner containers: network=none, read-only root/source/cache, nonroot, caps=none, no-new-privileges, CPU/memory/PID/deadline bounds; Docker socket не монтируется. Raw output остаётся bounded process memory. Нормализатор сохраняет только закрытые поля. Непонятная диагностика, неизвестный формат, неполный inventory, stale/changed DB или ошибка запуска блокируют допуск.

DB schema2 сохраняется immutable с release/retrieval timestamps и SHA; проверяется до/после использования. Источник `ghcr.io/aquasecurity/trivy-db:2`, максимум36часов и не позже NextUpdate. Это публичная загрузка OCI + локальная целостность, не signed publisher attestation базы. Сканы сами её не обновляют.

## Локальное воспроизведение

Все пути назначения должны быть новыми; staging приватный и находится вне source либо в ignored `.dev`. Команды выполняются от обычного пользователя с Docker access; root caller отклоняется.

```bash
python3 -I tools/security_ci/run.py prepare --output .dev/ci-context
python3 -I tools/security_ci/run.py build --context .dev/ci-context --output .dev/ci-build
python3 -I tools/security_ci/run.py database --image-record .dev/ci-build/image.json --cache .dev/ci-db --work .dev/ci-db-job
python3 -I tools/security_ci/run.py scan --root . --image-record .dev/ci-build/image.json --cache .dev/ci-db --work .dev/ci-scan --output .dev/ci-facts
python3 -I tools/security_ci/run.py build-candidate --snapshot .dev/ci-scan/source --output .dev/ci-host-build
python3 -I tools/security_ci/run.py scan-image --candidate-image from-record --candidate-record .dev/ci-host-build/candidate.json --image-record .dev/ci-build/image.json --cache .dev/ci-db --work .dev/ci-host-scan --output .dev/ci-host-facts
```

Только `prepare` получает временный GH_TOKEN, если он нужен `gh`; env credentials не передаются сканерам. `build-candidate` использует точный ранее проверенный source snapshot и существующий Dockerfile; сборка получает public registries, но не deployment credentials. Ничего не публикуется/не развёртывается.

`scan` возвращает0 только при полном заявленном охвате и отсутствии high/critical нерассмотренных findings;2 — замечания/неполнота,3 — отказ подготовки/целостности. Medium/low остаются видимыми. `scan-image` применяет такую же границу; image archive имеет отдельный SHA. Git shallow/alternates/symlinks/submodules/special files/изменяющиеся входы отклоняются. Reflogs/dangling objects и ignored files не входят в заявленный scope. Охват конфигурации — Dockerfiles; Bicep, Compose и application logic не объявляются проверенными. SBOM включает all service/agent/npm locks и development packages, но не Windows framework/binary inventory.

## Ежедневная проверка исправлений образа

После попадания [workflow](../../.github/workflows/security-ci.yml) в основную ветку GitHub запускает его ежедневно в 04:37 UTC. Ручной запуск, push и pull request тоже формируют сводку. Используются штатная загрузка базы Trivy, сборка Linux AMD64 и автономная проверка точного архива. Доступ к VPS и права записи не требуются. Автоматической выкладки нет.

Одно замечание соответствует паре «пакет и уязвимость». Повторные записи об одной паре не увеличивают счётчик, изменение версии само по себе не создаёт новую пару. В сводке запуска замечания разделены на три части:

- исправленная версия уже опубликована, нужна новая сборка;
- исправления нет, замечание требует разбора;
- исправления нет, замечание разобрано: сервис не использует уязвимый код, рядом указана причина.

Предупреждение появляется, только когда вышло исправление или есть неразобранное замечание. Новые и исчезнувшие пары перечислены отдельно. При неполном сканировании сравнение невозможно. Высокие и критические замечания по-прежнему блокируют проверку, разбор этого не отменяет.

Для сборки нужен Docker Buildx с поддержкой --no-cache-filter. Этап runtime каждый раз заново запрашивает подписанные индексы Ubuntu. Остальные этапы используют обычный кэш.

### Состав образа

В готовом образе остаются 17 пакетов Ubuntu, перечисленных в `RUNTIME_PACKAGES` [Dockerfile](../../infra/vps/Dockerfile): библиотеки для .NET, доверенные сертификаты, часовые пояса, а также find и sha256sum для контроллера выкладки. Обновления устанавливаются для этих же пакетов. Остальное удаляет [trim-runtime.sh](../../infra/vps/trim-runtime.sh), включая командную оболочку, perl, dpkg и apt.

Сборка останавливается, если оставленному пакету нужен удалённый, если пакета из списка нет в базовом образе или если программе не хватает библиотеки. Когда сервису понадобится новый пакет, добавьте его в `RUNTIME_PACKAGES`. Если его нет в базовом образе, сначала установите его отдельной командой. При выпуске оба файла нужно назвать через `--dependency-change`.

### Разобранные замечания

Решения записаны в [reviewed-vulnerabilities.json](reviewed-vulnerabilities.json). Каждое относится к одной CVE и перечисленным пакетам. В `unusedNames` указаны имена функций, без которых до уязвимого кода не дойти. [vulnerability_review.py](vulnerability_review.py) ищет их во всех файлах `/app` и `/usr/share/dotnet` каждого проверяемого образа. Если нашлось хотя бы одно, решение для этого образа не действует и замечание снова требует разбора. Вышедшее исправление показывается всегда.

Поиск видит только прямые обращения сервиса и .NET. Вызов через другую системную библиотеку он пропустит, поэтому при разборе такие связи проверяются вручную.

Порядок для нового замечания:

1. Прочитать описание на странице Ubuntu и у разработчика пакета.
2. Если пакет сервису не нужен, убрать его из образа. Это лучше, чем записывать решение.
3. Если нужен, найти, кто вызывает уязвимые функции: сервис, .NET и библиотеки, которые .NET загружает.
4. Если никто не вызывает, добавить запись с причиной и именами функций. Если вызывает, оставить замечание неразобранным и оценить риск отдельно.

### Сравнение с образцом

Новые и исчезнувшие пары считаются относительно [образца](host-patch-reference.json), с 14 декабря это [сборка с 17 пакетами](../../docs/reports/2026-12-14-host-image-findings.md). Образец не меняется сам и не скрывает замечания. Перед выводом об исправлении на сервере сверьте идентификатор и результаты сканирования фактического образа.

После локального scan-image сводку можно получить без GitHub. Архив образа обязателен, его SHA-256 должен совпасть с записью сканирования. Для смены образца сначала создайте новый файл из прошедшей проверку сборки, проверьте различия и только затем замените host-patch-reference.json. Опция --record отказывает при существующем пути или заблокированной сборке.

```bash
python3 -I tools/security_ci/patch_watch.py --facts .dev/ci-host-facts --image-archive .dev/ci-host-scan/input/image.tar
python3 -I tools/security_ci/patch_watch.py --facts .dev/ci-host-facts --record .dev/ci-host-reference.json
git diff --no-index tools/security_ci/host-patch-reference.json .dev/ci-host-reference.json
```

## Образ базы данных

Тот же запуск проверяет образ PostgreSQL из [compose.yml](../../infra/vps/compose.yml): точный архив Linux AMD64, та же база Trivy, отдельный раздел сводки и артефакт `security-ci-postgres-facts`.

`run.py acquire-postgres` берёт хэш из compose.yml, по нему узнаёт у Docker Hub образ для AMD64 и загружает именно его. Если выпуск в описании образа не совпадает с тегом, проверка останавливается. Сеть нужна только этому шагу.

Уязвимости самого PostgreSQL сканер не видит: в официальном образе он собран из исходного кода, и в списке пакетов Alpine его нет. Поэтому [postgres_watch.py](postgres_watch.py) сравнивает закреплённый выпуск с последним образом той же основной версии.

| Что найдено | Результат проверки |
| --- | --- |
| Вышел новый выпуск PostgreSQL 17 | Ошибка. Порядок обновления — [vps-database-update.md](../../docs/dev/vps-database-update.md) |
| Сканирование неполное или образ не тот | Ошибка |
| Образ того же выпуска пересобран, а в пакетах закреплённого есть высокие или критические уязвимости | Предупреждение |
| Уязвимости в пакетах Alpine и gosu | Только сводка: образ собирает Docker, другого исправления, кроме новой сборки, нет |

Что останавливает проверку, решил владелец 14 декабря 2026.

Программа gosu при запуске контейнера меняет пользователя root на postgres и запускает сервер. Trivy судит о ней по версии Go, которой она собрана, а не по её коду. Разбор 14 декабря 2026 (gosu 1.20, Go 1.24.6, 66 замечаний, одно критическое): замечания относятся к пакетам `net`, `crypto`, `encoding`, `html`, `mime`, `archive`, к `os.Root` и к Windows. В двоичном файле этого кода нет, поэтому базы они не касаются.

Локально, после шагов `build` и `database` выше:

```bash
python3 -I tools/security_ci/run.py acquire-postgres --compose infra/vps/compose.yml --output .dev/ci-postgres-image
python3 -I tools/security_ci/run.py scan-image --report-only --candidate-image from-record --candidate-record .dev/ci-postgres-image/candidate.json --image-record .dev/ci-build/image.json --cache .dev/ci-db --work .dev/ci-postgres-scan --output .dev/ci-postgres-facts
python3 -I tools/security_ci/postgres_watch.py --facts .dev/ci-postgres-facts --image .dev/ci-postgres-image/candidate.json
```

## Рассмотренные срабатывания и артефакты

`reviewed-nonsecrets.json` содержит 24 индивидуально рассмотренных записи (2 ноября добавлены 6 записей истории для тех же мест рабочего дерева, попавших в git снимком `07e92fb` 31 октября; 1 декабря — 7 записей истории для тех же строк, которые слияние `1140d86` снова показало сканеру: проверка истории смотрит diff слияния относительно первого родителя): публичный [Key Vault Secrets User role ID](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/security#key-vault-secrets-user), display labels, synthetic password fixture, public key thumbprint fixture и два SHA-256 замороженного OpenAPI агента0.3.12. Последние проверены вручную как контрольные суммы артефакта (`artifact_integrity_digest`), а не credentials. Нет rule/path-wide исключений. Location fingerprint, полные file bytes и точный line range должны совпасть; изменение байта отменяет классификацию. Findings остаются в JSON с reasonCode и счётчиком review. Новые/изменённые совпадения блокируют допуск, автоматически в этот список не добавляются.

Публиковать разрешены только перечисленные в `.github/workflows/security-ci.yml` facts, provenance и generated dependency inventory. Source snapshots, Git mirror, raw scanner streams, caches, archives и private build logs в artifacts не входят. Pipeline не читает secrets из ignored `.dev`/`.env`, не связывает findings с клиентскими assessments и не валидирует credentials.

Container ownership записывается до запуска. При сбое cleanup ищет exact owner label, сверяет name/image и удаляет только свой container. Принудительно завершённый controller восстанавливается командой `run.py cleanup --work <execution-directory>`; foreign identity приводит к отказу. Внутренний timeout330s остаётся при смерти controller.

```bash
python3 -I -m unittest discover -s tools/security_ci/tests
python3 -I tools/security_ci/qualify.py run --image-record .dev/ci-build/image.json --cache .dev/ci-db --work .dev/ci-faults
```

Qualification использует только synthetic SBOM: фактический deadline, SIGTERM, SIGKILL, exact cleanup и успешное следующее сканирование. Это не deployment/restore proof и не квалификация клиентского Windows MSI. GitHub workflow подготовлен локально; фактический remote run требует отдельного push, который не выполнялся.
