# Linux hermes: реализация и проверка v2 — 24–25 октября 2026

Реализация и основной системный тест завершены. На Pop!_OS 24.04 x64 подтверждены установленная root/systemd-служба, 12 сборщиков, регистрация на VPS, два пакета v2, восстановление после SIGKILL, автозапуск после одной перезагрузки и сетевой отзыв. Пакет, данные, ключи, root-контроллеры и user staging удалены. В памяти systemd остаётся неактивная failed-запись контроллера. Отличие соседнего VPS-контейнера дополнительно исследовано по явному разрешению:26 соседей неизменны, lng-practice заменён отдельным релизом; признаков связи с тестом не найдено. Подробности ниже.

Runbook — [linux-agent.md](../dev/linux-agent.md). Private evidence — `.dev/linux-agent-20261024/qualification-20261025/`; исторические неуспешные попытки сохранены отдельно. Windows в этом прогоне не менялся; его прежняя offline-проблема остаётся отдельной задачей.

## Реализация

12 read-only LIN-сборщиков с закрытым перечнем команд и минимизацией данных; signed Linux enrollment/platform, v2 capabilities/configuration, общий SQLite FIFO/transport/session/revocation engine. P-256 PKCS8 и AES-GCM защищены root Unix permissions; это exportable software keys, не TPM/HSM. Добавлены systemd/DEB, Linux policy preset/редактор/coverage/оценка/отчёт nb/nn/en; старые политики не активируют Linux автоматически. Цели сборки — linux-x64/linux-arm64 с glibc. Реальная квалификация относится только к hermes: Pop!_OS24.04/x64/systemd, kernel6.18.7, корневой том LUKS.

Новых production NuGet-библиотек нет. Development Package0.3.2/manifest/архив/тег не пересобирались. Коммит/push не выполнялись; прежние пользовательские изменения сохранены.

## Итоговый системный прогон

Stage GUID `178e2cdad9304a398da25ab8ddac1ad0`; владелец запустил sealed launcher через локальный sudo. 481 входной SHA проверен. Standby24h не создаёт агент/credentials; активное окно2h начинается после operator start gate.

DEB SHA `bd30d8498de4468285554318624abdc47f04c3058f17b730573a0ce36a793928`.
Unit SHA `2b18e455d5eaf45c23fe1b9541cd71b9ce0f469db1a549fc07bb93a1b61967c8`.
Launcher SHA `40ba3ea8bb00a36d25fc06349c0a6c4f4359f0148a268d71c7819d3c63d16ccb`.

| Проверка | Результат |
|---|---|
| Native software crypto от UID0 | 7/7: P-256/P1363, reopen, AES roundtrip/tamper, broad permissions, no overwrite, удаление своих ключей |
| Независимая сверка с ОС | 12/12 вне службы и 12/12 с установленным service profile, по43 поля |
| DEB/systemd | Runtime0.3.3, UID0, enabled/active, 237 payload SHA и unit SHA совпали; data0700 |
| Block device protection | Actual cgroup: PrivateDevices=no, DevicePolicy=closed, DeviceAllow=block-*r; read-open разрешён, O_WRONLY запрещён, записано0bytes |
| Обычный пользователь | 4/4 реальных отказа: PKCS8/AES/SQLite read и config write-open; записи не выполнялись |
| Регистрация | Единственные согласованные lab organization/key; linux/config2/12capabilities; native installationId/keyThumbprint совпали с VPS |
| Доставка v2 | Два пакета sequence1/2, 24 collected факта; первые43 поля сверены с independent OS reference, freeBytes допуск1GiB |
| SIGKILL recovery | PID933154→933949, NRestarts0→1, serviceStarts1→2; identity/keyThumbprint/cipherSHA сохранены |
| Reboot/autostart | Один graceful reboot; новый boot ID, PID1441/UID0/enabled/active, serviceStarts3 до ручного restart; подпись/decrypt и identity сохранены |
| Postboot request | Настоящий запрос через портал completed; после него принят второй scan. BootDelay60m не изменён |
| Сетевой отзыв | Реальный CreateSession:401 device_revoked, состояние Revoked и завершение CleanUpRevoked в журнале установленного агента |

До и после reboot SSH/Tailscale enabled/active, Tailscale online; Wi-Fi systemWide/autoconnect, keyExpiry4декабря. После первоначального отсутствия SSH владелец подтвердил загрузку; затем связь восстановилась. Автоматическое прохождение локального экрана LUKS без владельца не заявляется.

Новый device `01a171d5-311d-745b-9511-ce1f2d519f2d`, installationId `7901d618-92c2-4508-b60c-4cf12a6c3019`. Portal показывает pop-os/Linux0.3.3. Policy2:12 LIN informational, Graph connections/observations=0, WIN/MAC/SYS002/003 assessments=0. Старый failed device `01a16ff2-99b2-729e-a4b9-27962b930b2e` остаётся revoked со своей историей. Всего в lab сохранены3 batches/36 observations: старые12 и текущие24; их результаты не смешиваются.

## Проверка отзыва: исправление лабораторного утверждения

Первоначальный controller ошибочно включал `enrollment.key.linux` в список оставшихся ключей и сразу после появления состояния Revoked завершился с `Network revocation left keys`. Этот файл содержит ciphertext; LinuxSecretProtector удаляет AES-ключ, LinuxDeviceKeyStore удаляет PKCS8. Журнал настоящей службы содержит сообщение о завершении CleanUpRevoked после удаления ключей/буфера и ответ401 device_revoked. Последующий purge удалил весь каталог данных, включая ciphertext.

Дополнительный native probe от UID1000 на hermes прошёл9/9: в том числе сохранённый ciphertext после удаления AES не расшифровывается, отсутствующий AES не создаётся заново, собственный каталог удалён. Production runtime не менялся. Controller теперь ждёт удаления реальных секретов и очистки deviceId, отдельно записывает наличие ciphertext; добавлены отрицательные проверки задержанной очистки и symlink.

Исправленный controller не повторялся под root: отдельная проверка наличия каждого файла непосредственно перед purge в исполненном прогоне не записана. Нельзя называть первоначальное финальное утверждение успешным или выдавать UID1000 контроль за повтор root lifecycle. Отзыв подтверждён реальным ответом сервера и журналом завершённого cleanup; окончательное отсутствие всех ключей подтверждено readback после purge.

## Очистка

Оба lab device и единственный enrollment key отозваны; организация disabled, её audit/history сохранены. Plaintext-копия отозванного enrollment key на Mac удалена.

Readback подтвердил отсутствие пакета sikkerheit-agent, `/var/lib/sikkerheit-agent`, `/opt/sikkerheit/agent`, файлов unit и четырёх root work directories. Четыре пользовательских GUID staging, layout fixture и проверенный короткий launcher удалены после архивации allowlisted evidence. `/opt`, `/usr`, `/usr/lib`, `/var/lib`: владельцы0:0 и mode0755 совпали с текущим baseline. SSH/Tailscale active, второй reboot не выполнялся.

В systemd остаётся только cached failed-запись удалённого controller `sikkerheit-linux-lab-178e2cdad9304a398da25ab8ddac1ad0.service`: MainPID0, LoadState=not-found, FragmentPath пуст. `reset-failed --no-ask-password` от SSH-пользователя получил Interactive authentication required. Файлов unit/службы/ключей нет; для удаления этой диагностической записи требуется локальный административный сброс:

```sh
sudo systemctl reset-failed sikkerheit-linux-lab-178e2cdad9304a398da25ab8ddac1ad0.service
```

## VPS

По явному согласию установлен `sikkerheit-vps:linux-v1-20261024-candidate06`, image `sha256:3c7f87b1f62604a2510dddd75e88018290f2fabfd88e86f57750f063e08fa72b`.
Host SHA `a91e7032a83ab5bedafc25e9e372c67822ea85b7c7317f6e0cc6519e479f9110`; Contracts SHA `344df82edae3ef9b189c0f63ea003777df97ce73c8f65cefe4c257f931d46192`.

Миграция0009 расширяет только device_platform. При развёртывании исторические0001…0008 и36 таблиц сохранены; локальный private pg_dump восстановлен во временную БД, row hashes совпали, временная БД удалена. Тогда27 соседей и protected files/env/mounts/networks были сохранены. Дополнительный offsite backup не запускался.

Итоговая узкая сверка: тот же image, schema9, ready200, Jobs/Scheduler=true, migrateOnStart=false. Company cutoff operator закреплён на candidate06 в обеих будущих Compose-командах, срок5ноября08:30UTC и active timer сохранены.

Повторная общая проверка обнаружила отличие `neighbors` от исходного снимка. Первоначальная диагностика была отклонена auto-review и тогда не выполнялась. После отдельного явного разрешения владельца25октября выполнена только read-only диагностика lifecycle/images/network metadata. Содержимое БД, env, credentials и пользовательские данные соседних приложений не читались; restart/rollback/config changes не выполнялись. Ранее отклонённая дополнительная выгрузка counts/hashes других организаций остаётся невыполненной.

### Соседние контейнеры: уточнение 25 октября

Снимок до deploy:24октября21:48:56UTC (23:48:56Осло). Снимок после deploy:21:49:05UTC (23:49:05Осло). Все27 соседей тогда совпали. На момент повторной диагностики25октября07:31UTC контейнеров также27;26 полностью совпадают по отслеживавшимся ID/image/StartedAt/status. Единственное отличие — `lng-practice-app-1`:

| Поле | Исходный снимок | После замены |
|---|---|---|
| Container ID | dff7dd26695e… | 76fee5eb2f33… |
| Image ID | a6d7f6b2fa51… | fe32f427f321… |
| Image tag | lng-practice:20261024-daily-speech-v1 | lng-practice:20261025-review-fixes-v1 |
| StartedAt |24октября21:42:51UTC |25октября05:48:02UTC (06:48:02Осло) |
| Status | running | running/healthy |

Новый image создан25октября05:47:09UTC. Compose labels указывают отдельный project `lng-practice`, service `app`, release `/srv/lng-practice/releases/20261025-review-fixes-v1` и его `compose.vps.yaml`; файлы release размещены около05:46UTC. Docker journal фиксирует остановку restart-manager старого ID и подключение нового endpoint `lng-practice-app-1` к `atlas_edge` в05:48:02UTC. Это замена контейнера новым образом, а не автоматический restart прежнего контейнера. Новый container RestartCount0/OOMKilled=false/error пуст; здоровье healthy при двух чтениях.

Определения сетей не изменились, новых/удалённых сетей нет. Единственное отличие endpoints соседей — удалён старый и добавлен новый lng-practice-app-1 в atlas_edge. Docker и containerd непрерывно active с17октября, NRestarts0; общая перезагрузка Docker/VPS не объясняет отличие.

Вывод по совокупности метаданных: выполнен отдельный деплой релиза языкового тренажёра, почти через8часов после завершённого deploy Sikkerheit. В коде нашего frozen deployment операции ограничены project sikkerheit-test/app и собственным timer; операции Linux-контроллера выполнялись на hermes. Признаков связи замены lng-practice с нашим тестом не найдено. Это вывод из сохранённых snapshots, labels, image timestamps и Docker journal, а не установленная личность инициатора. Исторический `docker events` для этих IDs/окна вернул пустой результат; доступные логи не позволяют надёжно назвать пользователя/процесс, отправивший deploy. Конфигурация/данные старого lng container не были частью исходного neighbor snapshot и побайтно здесь не сравнивались.

Private evidence: `.dev/linux-agent-20261024/neighbor-diagnostics-20261025/` — comparison.json, trace.json, release-notes.json, network.json, conclusion.json. Никаких изменений на VPS в ходе диагностики не выполнено.

## Найденные и исправленные дефекты

- LIN-004: OpenSSH `without-password` нормализован в `prohibit-password`; первый root collect остановился до установки.
- LIN-002: PrivateDevices=true скрывал block device от установленной службы. Профиль исправлен, actual cgroup и сравнение с ОС проверены в итоговом прогоне.
- Версия DEB0.3.3/runtime0.1.0: publish явно задаёт Version, упаковщик проверяет соответствие.
- Исходный DEB включал общие ancestor directories; при истечении первого fixture dpkg удалил пустой `/opt`. Архив фильтруется, native fake-root install/purge воспроизводит старую ошибку и подтверждает исправление. Recovery восстановил только отсутствующий `/opt` root:root0755; прежний gid/ACL не был записан, точное восстановление старого ACL не заявляется.
- Старая копия unit попала в один промежуточный DEB. Preflight остановился до enrollment и удалил установку. Builder теперь отказывает при старом профиле; unit SHA сверяется до упаковки, в архиве и после install.
- Лабораторная проверка отзыва путала ciphertext с ключом и могла читать промежуточное состояние до завершения cleanup; исправлена отдельно от production агента.

## Регрессии и границы

251 unit, 338 contract без пропусков;267 agent passed+9 platform skips на Mac; Linux focused14passed+1native-only skip. Актуальные Python tools27/27; native crypto7/7 от UID0 в основном прогоне и дополнительный9/9 от UID1000. Native layout positive/negative controls, 11 focused frontend,8 UI variants1440/768/390/320 light/dark без ошибок. Финальные source text и сборка native probe прошли.

Общая проверка Development Package ранее ошибочно называлась успешной по одному standardValidation=true при exit1. Исправлены INV243/247, coverage assessed LIN и заголовок таблицы; итоговый exit0, errors0, standardValidation=true,247 invariants. После VPS freeze изменились только не встраиваемые invariants metadata и tooling; дополнительный backend deploy не нужен.

Другие дистрибутивы, ARM64 hardware/lifecycle, RPM/musl/другие init, подпись, массовый клиентский выпуск и длительное наблюдение этим протоколом не квалифицированы. Семидневный прогон не выполнялся. Суточное расписание и длительный offline не подменяются лабораторным ускорением scan/check-in.
