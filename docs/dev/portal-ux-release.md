# Обновление статики портала поверх candidate07

## Текущий образ — 2026-10-26

После отдельного разрешения владельца установлен **candidate09** `sikkerheit-vps:hourly-check-in-20261026-candidate09`, image `243490feff0f8530cbb0371e6f642e23230d353c4895e31a9b62b03d2a154768`. Он наследует candidate08 и меняет только embedded default связи в Contracts DLL:4→1час. Статика из23файлов и Host прежние. [Протокол и возврат](../reports/2026-10-26-agent-hourly-check-in.md); текущий overlay — `/srv/sikkerheit-test-artifacts/hourly-check-in-20261026-retry01/compose.image.json`. Для следующей выкатки baseline — candidate09; исторические команды ниже повторно не выполнять.

## Историческая выкатка candidate08

25 октября 2026 по запросу владельца установлен `sikkerheit-vps:portal-ux-20261025-candidate08`, image `ae105819c05128ecde0d061d4c2728f44dedf347b862e0907d66ac1ce18d0c37`. Портал собран из коммита main `79b02ba8fa51b02f5fc0d3daa601f147003b9f7b`. [Результат и проверки](../reports/2026-10-25-portal-ux-vps-deployment.md).

Это ограниченная процедура замены `wwwroot`. Backend DLL, Linux/v2, зависимости, схема 0010, mounts, env и entrypoint наследуются от проверенного candidate07. Новые ключи, migration, offsite backup и Caddy reload не выполняются. По [VPS runbook](vps-deployment.md#8-обновление-откат-и-ротация) проверяется уже существующий verified offsite snapshot и сохраняется digest прежнего образа; возврат требует только прежнего app, без восстановления БД.

## Код и доказательства

- `tools/pilot/portal_ux_release.py`: экспорт только закоммиченного портала и его OpenAPI test input, typecheck/lint/Vitest/build, child image, export/upload/SHA и запуск проверенного плана.
- `tools/pilot/portal_ux_release_remote.py`: безопасная распаковка, проверка базовых слоёв/config, app-only Compose diff, будущие команды оператора, maintenance lock, автоматический rollback и final.
- `tools/pilot/portal_ux_state.py`: read-only состояние, хэши строк только компании и собственной Linux-лаборатории; прочие организации не выгружаются. Отдельно сравниваются соседние контейнеры/сети, конфигурация, ключевые файлы, миграции и timer.
- `tools/pilot/tests/test_portal_ux_release.py`: отказ при изменении Jobs/соседа/данных/срока, unscoped operator, running jobs и отсутствии verified backup; проверка атомарной замены с сохранением прав.

Локальные артефакты: `.dev/portal-ux-release-20261025/`. Удалённые: `/srv/sikkerheit-test-artifacts/portal-ux-20261025`; публичные исходники портала — `/opt/sikkerheit/releases/portal-ux-20261025-candidate08`. Каталог артефактов, его `compose.image.json` и прежний образ сохраняются: на overlay ссылаются работающая установка и две будущие команды M365-пилота.

## Одноразовая последовательность

Эти команды относятся к завершённой выкатке; повтор не является обновлением на новую версию. Новый выпуск требует новых immutable work/target/tag, ожидаемого текущего image и проверки доступа к backup.

1. `python3 -I tools/pilot/portal_ux_release.py source` — отказывает при незакоммиченном портале, иной ветке или backend/agent drift относительно candidate07.
2. `… build` — использует локальный candidate07, Docker `--network=none --pull=false`, копирует только статику и сверяет прежние DLL.
3. `… export` и `… upload` — сравнивают SHA всех загруженных артефактов; работающий app пока не меняется.
4. `… plan` — загружает образ, сверяет baseline, проверяет изменения Compose и обеих будущих команд M365. Нужны готовый app, 10 ожидаемых миграций, Jobs/Scheduler=true, migrateOnStart=false, active cutoff timer и отсутствие running jobs.
5. `… deploy` — повторяет baseline под maintenance lock, ставит rollback на 10 минут, останавливает только app, атомарно обновляет image pin/overlay оператора и запускает только app с `--no-deps --no-build --pull never`. После ready сравнивает все protected данные, файлы, соседей и SHA 23 файлов статики. Ошибка возвращает старый app и исходные operator files; БД не восстанавливается.
6. `… final` — read-only проверка после обновления; затем обычный HTTPS и существующая авторизованная сессия портала: список/архив/фильтр, компания, Overview, Reports и Linux devices/policy.

После успешного deploy аварийный timer остановлен. Контроллер сохраняет старый Compose command и operator baseline. При необходимости согласованного возврата команда на VPS: `python3 -I /srv/sikkerheit-test-artifacts/portal-ux-20261025/portal_ux_release_remote.py rollback`. Она откажется перезаписывать чужой новый image или иной operator; после возвращения проверить ready и состояние оператора. Это возврат всего app на candidate07 при неизменной schema0010.

Для каждого следующего выпуска брать актуальный baseline из раздела «Текущий образ» выше. Новый image pin должен сохранять company scope, cutoff 5 ноября 08:30UTC, Jobs/Scheduler и все отличия closed/scheduled команд, кроме образа.
