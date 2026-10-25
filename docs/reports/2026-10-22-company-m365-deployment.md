# Развёртывание внутреннего пилота M365 на VPS — 2026-10-22

## Продолжение после входа владельца

Вход/MFA, candidate02 с исправлением редактора, подключение tenant и ровно один разрешённый реальный сбор выполнены: [актуальный протокол](2026-10-22-company-m365-first-collection.md). Jobs/Scheduler снова false. Этот deployment report сохраняет факты первоначального candidate01; формулировки ниже «до входа» являются историческим состоянием.

**Выполнено по прямому разрешению владельца применить подготовленные DNS/Caddy изменения и подготовить пилот до его входа/MFA.** Портал: <https://sikkerheit.vardahei.tech/>. Задания/планировщик выключены, организаций и Graph collections ещё нет. Вход и MFA выполняет владелец.

## Артефакты и размещение

Развёрнут ранее подготовленный кандидат, без пересборки:

| Артефакт | Проверенная идентичность |
| --- | --- |
| Image | `sikkerheit-vps:company-m365-pilot-20261021-candidate01` |
| Linux AMD64 image ID | `sha256:d278be1d65b94496ab221d20292369de8f615b17244763c7565f5a5dc099a1ac` |
| Image archive SHA-256 | `774b0c5115014a76610ab0054a878347ee7023df8ee3776e2c6ff7ab782ce97e` |
| Source archive SHA-256 | `22d68c998c7e7d133ec82af5ae912770e5c8ecccfc5beba0cf3c2181e850b032` |
| Launch manifest SHA-256 | `d3d17f99e6a55405ec575029a59b4c72496a6b8d61e09313c3c78fe5b6e74af5` |

На VPS проверены все 272 source inputs и launch manifest/file hashes, затем выполнен `docker load`. Новые каталоги: `/opt/sikkerheit/releases/company-m365-20261021-candidate01` и `/srv/sikkerheit-test-artifacts/company-m365-20261021-candidate01`. Старые `/opt/sikkerheit` и DB bind paths сохранены. `vps-init`, общий Compose up/down, DB recreation, image build/pull не выполнялись.

Использованы base Compose, Hostinger overlay, `compose.deployment.json` для прежних DB mount paths и **closed** launch overlay. Раздельно прошли `check-configuration`, maintenance migrate и app-only `up --no-deps --no-build`. Web работает под UID 1654, read-only rootfs, 0.75 CPU / 1 GiB; host port только 127.0.0.1:18080. Owner/recovery/DB-admin secrets в app не смонтированы.

Private runtime appsettings не менялся после настройки хранения: SHA-256 `9bf42035558b981db474a4164383d18f407b02f04f6fd5a1accff72f86209ca7`. Jobs/Scheduler выключены launch overlay, AgentHosts=`disabled.invalid`, дополнительные Graph/Assurance/Atera/Teams integrations выключены. Исходные Entra registrations и шесть Graph grants не изменялись и заново в этой работе не запрашивались.

## DNS и Caddy

- Через существующую авторизованную Hostinger hPanel в Chrome добавлена ровно **A `sikkerheit` → `179.198.210.22`, TTL 300**. Callable Hostinger MCP tools в этой сессии отсутствовали; конфигурация MCP не менялась, hidden API/cookies не использовались.
- UI inventory: **18 → 19 записей**, удалённых/изменённых прежних записей нет. MX/AAAA/CNAME/NS сохранены, agent hostname не добавлен. Оба authoritative NS подтвердили новую A запись; публичный resolver Mac и Chrome разрешают тот же адрес. CAA-конфликта не обнаружено.
- Применены точные подготовленные patches. Caddyfile SHA-256 `bfb3df7e924b22ea884f97660d51348028bc8072789ca529a17a36c412252013` → `015f466f9808d30e4abec6580610d54178762975229ac8b4422fbba517174207`. Edge Compose `3501618e889c223fc9649a818cb7dae4b92dc26fcddb21ac8e12aa4820c0f276` → `32f627887819e20063a3e97cffa627e85137ceb642302c9d45961835d749b565`.
- Новый маршрут только `sikkerheit.vardahei.tech`; восемь прежних host rules семантически совпали. Caddy adapt перенумеровал два generated `group` references внутри admin route: сравнение сохранило отношения групп, нормализовав только эти автоматически созданные имена. Это не изменение правил admin.
- Сеть `sikkerheit-test_outbound` — 172.30.42.0/24, app .3, Caddy .2 с `gw_priority=-1`. Исходная сеть atlas_edge/IP/default route сохранены. Caddy к DB network не подключён.
- Выполнены `caddy validate`, проверка mounted file hash и graceful `caddy reload`. Bind-file обновлён с сохранением inode/владельца/прав. **Общий Caddy не пересоздавался и не перезапускался**, edge Compose up не выполнялся. Private исходные proxy файлы, adapted/runtime JSON и результаты лежат в artifact `proxy/`.

TLS: обычная проверка доверия/hostname успешна, TLS 1.3, Let's Encrypt YE1, SAN `sikkerheit.vardahei.tech`, срок до **2027-01-20 08:48:41 UTC**. Проверка сертификата не отключалась, browser warnings не обходились.

## Проверенная готовность до входа

| Проверка | Результат |
| --- | --- |
| `/`, `/health`, `/ready` по внешнему HTTPS | 200 |
| HTTP → HTTPS | 308 |
| `/api/v1/me`, `/api/v1/organizations` без cookies | 401 |
| `/api/v1/agent`, `/API/v1/AGENT/check-in` | 404 |
| Поддельные X-Forwarded-Host/Proto/For | Маршрут сохраняет правильный Host; `/health` 200, proxy удаляет/заменяет недоверенные headers |
| Миграции | 0001…0007, все SHA-256 совпали с candidate migration manifest |
| Схема | 37 application tables; 23 с RLS, все 23 FORCE RLS |
| Runtime DB role | Не super/BYPASSRLS/createRole/createDb, не owner member, не владеет таблицами/sequence |
| Runtime connections | TLS подтверждён через pg_stat_ssl; конфигурация требует VerifyFull |
| `/ready` | Live S3 policy/versioning/lifecycle/ACL и Data Protection roundtrip проходят |
| Организации | 0; tenant connection и Graph collection ещё не создавались |
| Browser | Видна штатная страница `Logg inn` / `Logg inn med Microsoft`, Bokmål; вкладка оставлена владельцу |

Реальный Entra token/MFA, app roles, session/CSRF после входа и Graph данные не объявляются проверенными до действий владельца. Флаг journalQualified/restore gate вручную не менялся, startup/MFA gates не ослаблялись.

## Сохранность соседей и найденная особенность backup

Baseline VPS `2026-10-22T09:36:27Z` → final `2026-10-22T09:56:51Z`: 26 исходных контейнеров → 27, добавлен только `sikkerheit-test-app-1`. Все соседние container ID/image/StartedAt/health/restart count/ports сохранились; у Caddy добавлена только согласованная сеть. Сам Sikkerheit DB контейнер не пересоздавался и не перезапускался, роли БД сохранены.

**Собственный exited one-shot `sikkerheit-test-db-material-1` при первом postdeployment backup был повторно запущен** штатным `docker compose start app` через зависимости; ID остался прежним, helper снова завершился. Это отдельное отклонение, не скрыто под утверждением «все 26 StartedAt неизменны». DB StartedAt остался 2026-10-18T19:06:49Z; соседние проекты не затронуты.

В `tools/vps/backup.py` исправлен restart: перед остановкой запоминается ровно один полный app container ID, после backup используется только `docker start <этот-ID>`. Старый server script сохранён в artifact `backup.before-app-resume-fix.py`. Реальный повторный backup подтвердил сохранность db-material ID/StartedAt и readiness приложения. SHA-256 активного backup script `0c7aa8dfbd88fb8a7dc36d0f43d2dfa46b7304320f451e34c6f7f7ed217606ef`.

Сравнение GET `/` с обычным TLS до/после: admin 302; ai/atera/crm.kunde/miljokalkulatoren/varde 200; kartlegging 404; muligheter 401. Все статусы совпали, включая прежние 404/401. Это проверка сохранности ответов, не функциональная приёмка каждого чужого приложения.

## Копии и восстановление

[14-дневный storage profile](../dev/company-storage-pilot.md) остаётся активным, cutoff **5 ноября 2026, 09:37 Осло**, recovery до **31 декабря, 09:37 Осло**. Новых платных ресурсов/подписок не создавалось.

Postdeployment snapshot **`d2855e32df6ea2a5b0a4ae3aec6f3dfc72e5cfd64be7d3a28e6527d5c69d11ca`**, restore point `2026-10-22T09:50:40.095298Z`: server full Restic read-data check прошёл. На Mac отдельным B2 read-only key скачаны **10 pinned versions / 617,699 bytes**; offline full check/dump/manifest подтвердили **53 файла**. Дамп успешно импортирован в одноразовый PostgreSQL 17 без сети/портов/permanent volumes: **37 таблиц**. Нет M365 данных или реального post-collection application replay.

Повторный snapshot после исправления app resume: **`f24afcdc93bfa7bc3ba11fc0fe6b8de55a7e9d59e8afe2e752808d7ffa242358`**, verified full read-data check; app вернулся в ready, db-material больше не запускался. Независимое восстановление относится к предыдущему точному postdeployment snapshot, а не автоматически ко всем следующим копиям.

В payload добавлены source archive, launch bundle, proxy proposals и artifact checksum manifest. Полный 98 MiB image archive сохранён на Mac и в server artifact directory; он не добавлен в B2 payload с лимитом 64 MB. Restic password/recovery credentials находятся независимо на Mac, не в собственном snapshot/VPS runtime. Сохранность самого Mac и отдельный долгосрочный escrow остаются ответственностью владельца.

Первое открытие браузера попало на краткий 502 во время собственного consistent backup/restart. После готовности вкладка обновлена: штатная страница входа, HTTPS/ready повторно 200. Это не перезапуск общего Caddy или соседних сайтов.

## Доказательства и следующие действия

Mac `.dev/company-m365-deploy-live-20261022/`: исходный/итоговый private inventory, phase stdout/stderr, DNS receipt, HTTP baseline/acceptance, SQL metadata, preservation reports, `postdeployment-recovery/`, `portal-login.png`. Предварительные неудачные проверки сохранены отдельно: IPAM=None, служебный log_skip matcher, generated group numbering и первоначальное обнаружение db-material restart; последние успешные receipts имеют отдельные имена. Secrets/cookies/OAuth query strings в итоговый протокол не выводились.

Новые helpers: `tools/pilot/company_deployment.py`, `company_deployment_proxy.py`, `company_deployment_acceptance.py`. В `pilot_restore_database.py` добавлены новый target и точное ожидаемое число таблиц для сохранения старой qualification evidence. Python AST 5 файлов, source-text lint, `git diff --check`, Caddy/Compose validation проходят. Unit/integration/E2E suites не добавлялись и не запускались. Frozen Development Package 0.3.2, Git commits/tags/push не менялись.

**Нужно от владельца:** нажать `Logg inn med Microsoft`, выбрать рабочую учётную запись компании и пройти MFA локально. Пароль/коды в чат не присылать. После входа можно штатным API создать одну организацию с подготовленной initial policy, проверить company tenant и шесть текущих read-only grants, выполнить один manual Graph collection и затем заполненную БД/replay приёмку. Jobs/Scheduler/дополнительные integrations включаются только отдельным следующим шагом. G1/G2 и полноценная приёмка M365 пока открыты.
