# Linux-агент и лаборатория hermes

Пользовательская карточка и фирменный значок — [клиентский интерфейс](agent-desktop-ui.md), GTK3/StatusNotifierItem; опциональный `--desktop` при упаковке DEB. Headless/default пакет сохраняет прежний служебный состав.

Рабочая версия исходников — 0.3.3. Замороженный Development Package 0.3.2 не пересобирается.

Linux использует общий движок агента: signed enrollment с отдельным доменом подписи `sikkerheit-linux-enroll-v1`, сессии, конфигурацию v2, SQLite FIFO, идемпотентную доставку и обработку отзыва. Платформа записывается при регистрации и не меняется при повторном enrollment. Linux не использует v1-конфигурацию. Серверная миграция `0009_linux_devices.sql` расширяет только ограничение платформы; исторические миграции не меняются.

Нативные цели — `linux-x64` и `linux-arm64`, glibc. Первая лаборатория — Pop!_OS 24.04 / x64 / systemd на `hermes`. DEB требует Debian/Ubuntu-совместимых системных библиотек, systemd и util-linux; поддержка RPM, musl/Alpine, других init и фактический ARM64 lifecycle пока не квалифицированы. Пакет unsigned; клиентский массовый выпуск этим тестом не разрешается.

## Проверки

Все проверки имеют device subject. Сырые machine-id, имена членов sudo/wheel, ключи SSH, пароли, полный `sshd -T`, пути устройств и профилей AppArmor на портал не передаются.

| Проверка | Данные и граница |
|---|---|
| LIN-001 | Размер и свободное место корневой файловой системы |
| LIN-002 | Шифрование только корневого тома по цепочке lsblk; LUKS/dm-crypt; неизвестная топология остаётся unavailable |
| LIN-003 | Состояние UFW/firewalld; прямые nftables/iptables и эффективность правил не оцениваются |
| LIN-004 | Глобальные значения sshd; Match и параметры отдельного подключения не оцениваются |
| LIN-005 | APT periodic и таймер apt-daily-upgrade; не доказательство установки всех обновлений |
| LIN-006 | AppArmor/SELinux; число enforcing-профилей без имён |
| LIN-007 | Secure Boot из EFI-переменной; legacy/нечитаемый источник — unavailable |
| LIN-008 | NTPSynchronized из timedatectl; не измерение фактического смещения часов |
| LIN-009 | Пять параметров hardening ядра |
| LIN-010 | Дистрибутив, версия, ядро и архитектура; обязательна при включении других Linux-проверок |
| LIN-011 | Число прямых членов sudo/wheel; не полный анализ sudoers/LDAP/эффективных прав |
| LIN-012 | auditd и конфигурация хранения journald; не аудит полноты событий |

LIN-001/002/007/008 допускают assessed; остальные только informational. По умолчанию Linux не активирован в существующих политиках. В портале есть отдельный Linux preset, редактор, platform coverage и раздел отчёта. Неизвестные значения не превращаются в pass.

## Граница поддержки и сохранность конфигурации

Подтверждён только указанный Pop!_OS 24.04 x64 стенд; другие версии и ARM64 не считать поддержанными до нативной квалификации. При обновлении текущий DEB может заменить изменённый `appsettings.json`, в том числе proxy. Изолированный эксперимент dpkg показал, что исключение файла из следующего пакета само по себе удаляет его, а перевод в conffile без явной обработки конфликта может остановить автоматическое обновление. Результаты и открытая миграция — [протокол](../reports/2026-10-28-linux-package-config-migration.md). Обновление существующих устройств до исправления и lifecycle-теста не квалифицировано.

## Установка и ключи

Сборка: `dotnet publish src/Agent/Sikkerheit.Agent -c Release -r linux-x64 --self-contained true -p:Version=<version> -o <publish>`. DEB собирается на Linux: `python3 -I tools/linux/build_deb.py --publish <publish> --output <new-output> --version <version> --architecture amd64 --origin https://agent.sikkerheit.vardahei.tech/`. Версию необходимо задать явно и сопоставить с установленной: при сборке версия устройства не проверяется. Скрипт сверяет ELF64/архитектуру и версию бинарника из deps.json с версией DEB, затем только собирает пакет; установка отдельно через `dpkg --install`.

Путь программы — `/opt/sikkerheit/agent`, данных — `/var/lib/sikkerheit-agent` (root:root 0700, файлы 0600). После установки systemd включает и запускает `sikkerheit-agent.service` от root; Restart=on-failure с задержкой 60 секунд. Для lsblk видна настоящая /dev; `DevicePolicy=closed` и `DeviceAllow=block-* r` разрешают чтение block devices и запрещают их запись. Стандартные псевдоустройства сохраняются; [семантика systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html#DevicePolicy=auto%7Cclosed%7Cstrict). Core dumps отключены. Разрешены только фиксированные read-only команды. Нет shell-команд, исправления ОС, установки CA или повышения прав дочерним сборщиком.

Enrollment key доставляется административным каналом в `enrollment.key` внутри защищённого каталога. Агент шифрует его и удаляет открытый файл. P-256 PKCS8 и AES-GCM key защищены правами Unix; root может их экспортировать. Это software protection, не TPM/HSM. Небезопасные права, symlink и попытка затереть существующую identity отвергаются. HTTPS использует штатный trust, минимум TLS1.2, без redirect.

При `device_revoked` удаляются PKCS8 и AES-ключ, очищаются identity state/session/buffer, дальнейшие обращения прекращаются. Файл `enrollment.key.linux` содержит ciphertext и может оставаться до purge; после удаления AES он не расшифровывается. Лабораторная проверка должна дождаться завершения очистки после записи состояния Revoked и проверять реальные ключи отдельно от ciphertext.

Upgrade сохраняет identity/SQLite/ключи и прежнее состояние запуска. Remove останавливает службу, сохраняет данные; purge удаляет только известные файлы после проверки marker, владельца и отсутствия symlink. Неизвестный файл останавливает purge с сохранением данных. Семидневный прогон не требуется для этой лаборатории и не симулируется.

## Системный тест

`tools/linux/prepare_standby_lab.py` замораживает SHA входов и создаёт launcher; `prepare_lab.py` сохраняется как исторический подготовщик. Launcher переносит проверенную копию в собственный root-каталог, создаёт одну временную systemd-службу контроллера и отказывает при существующей установке. Standby24h не устанавливает агент и не создаёт credentials; operator start gate начинает активное окно2h, сохраняемое через reboot. Контроллер не выполняет пользовательский код из gate-файлов: принимает только заранее заданные переходы. Builder сверяет профиль до упаковки, manifest и установленный payload содержат unit SHA; общие ancestor directories исключены из data.tar.

Последовательность: root collect и независимая сверка 12 источников → native software-key checks → DEB/systemd/UID0/payload/права → повторная сверка с точным service profile и actual cgroup write-open denial → один lab enrollment key → v2 на существующий VPS → четыре реальных отказа обычному пользователю → SIGKILL/штатный systemd recovery → сверка identity/ключей → проверка системного автоподключения сети, SSH и Tailscale → одна согласованная перезагрузка → настоящий autostart/сохранность identity → свежий native scan → сетевой отзыв → purge и удаление собственных unit/root-каталога/staging. Для postboot scan после проверки native autostart создаётся настоящий portal scan request, затем открывается postboot-scan gate; запрос обходит штатную часовую задержку планового сбора после загрузки. Повторный check-in ускоряется удалением только lastScanAt/lastCheckInAt/backoffUntil в собственной лабораторной SQLite при остановленной службе; это не доказательство суточного расписания или offline-soak.

Перезагрузка блокируется до независимой сверки первого пакета в PostgreSQL. После загрузки проверка autostart выполняется до ручного stop/start агента. При сбое/таймауте контроллер пытается удалить только собственную установку и сохраняет evidence. Если исходный компьютер недоступен, успешная очистка не заявляется без readback.

Root-доступ требует ввода sudo-пароля владельцем в Terminal; SSH-учётная запись не имеет passwordless sudo. Не сохранять пароль, не менять sudoers, SSH/Tailscale/NetworkManager, CA, firewall и M365.

## VPS candidate06

Артефакты — `.dev/linux-agent-20261024/backend/`, инструменты `tools/pilot/linux_release.py` и `linux_release_remote.py`. По согласию владельца установлен candidate06/schema0009 (`3c7f87b1…`). Readback: ready200, 36 таблиц сохранены миграцией, 27 соседей и protected files/env/Jobs/Scheduler сохранены; cutoff operator обновлён на новый image без изменения срока. Новый образ включает Host/Contracts и портал, без новых production-библиотек. Compose меняет только image app/migrate; текущие env, Jobs/Scheduler, сети, соседние контейнеры и конфигурация сохраняются. На время миграции останавливается только Sikkerheit app.

Перед миграцией: локальный private pg_dump и configuration archive на том же VPS; восстановление во временную БД и сравнение всех таблиц/row hashes. Дополнительная offsite-копия не запускается. После миграции сохраняются строки и SHA миграций 0001…0008. Rollback возвращает прежний app/image без восстановления БД поверх работающих данных; аддитивное ограничение Linux остаётся. Обновляются две будущие Compose-команды company operator и закреплённый image, чтобы cutoff 5 ноября 08:30 UTC не вернул старый образ. Срок, policies, Jobs и company scope не меняются.

Для hermes создаётся только `LAB Linux hermes v2 2026-10-24 — disposable`, один enrollment key, Linux policy без M365 tenant connection. После теста key/device отзываются, организация отключается; её audit/history остаются.

## Выявленные нативным прогоном дефекты

Первый root collect остановился на LIN-004: OpenSSH выводит исторический `without-password`. Добавлена нормализация в канонический `prohibit-password` и регрессия. Остановка произошла до установки; root fixture полностью удалён.

Второй прогон зарегистрировал устройство и доставил v2, но обнаружил LIN-002 unavailable под исходным `PrivateDevices=true`, при том что вне unit источник доступен. Исторический repair `tools/linux/repair_installed_lab.py` не был выполнен успешно: прежний fixture успел истечь и очиститься. Исправления квалифицированы свежей установкой с actual cgroup read-open/write-open-denied без записи байтов. Ещё исправлено несоответствие DEB0.3.3/бинарник0.1.0: publish явно задаёт Version, упаковщик отказывает при несовпадении. Старый пакет и unavailable observation сохранены как failed/partial evidence.

Итоговый прогон25октября подтвердил 12/12 root и 12/12 service-profile сверок, два v2 пакета/24collected facts, SIGKILL recovery, один reboot/native autostart, completed portal scan request и сетевой отзыв. Пакет/ключи/стадии удалены, lab disabled. Исправленный финальный assertion controller не повторялся под root: отзыв подтверждён ответом401 и журналом завершённого cleanup, а окончательное отсутствие ключей — после purge. Оставшаяся failed-запись systemd не содержит unit-файла или процесса. Полный результат и ограничения итоговой сверки VPS — [протокол](../reports/2026-10-25-linux-hermes-v2-vps.md).
