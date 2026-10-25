# Подготовка агентов Windows macOS и Linux к пилоту

Состояние на 24 октября 2026 года. Постоянный вход `https://agent.sikkerheit.vardahei.tech/` включён и проверен с Windows 10 на штатном доверии сертификатам. Портал работает по `https://sikkerheit.vardahei.tech/`. Для клиентской установки ещё нужны доверенная подпись, проверенный канал enrollment key и приёмка точного дистрибутива. Доступа к Atera сейчас нет; задания на существующих клиентских ПК не создавались.

## Что подготовлено

| Платформа | Доступные компоненты | Следующий обязательный этап |
| --- | --- | --- |
| Windows 10 x64 | Native MSI authoring, RMM, 24 WIN-проверки, подтверждённая доставка v2 в VPS, отдельные System/обычный пользователь/GUI/RDP проверки | Доверенная подпись точного MSI и собственных бинарников, безопасная передача ключа, реальный запуск из Atera |
| macOS Apple Silicon | 10 MAC-проверок, root launchd/Keychain/PKG lifecycle и доставка v2 в VPS уже подтверждены; новый unsigned PKG с постоянным origin собран отдельно | Developer ID, notarization и повторный lifecycle именно итогового подписанного PKG |
| macOS Intel | Собран отдельный `osx-x64` PKG с постоянным origin | Нативная Intel-машина, системная матрица и подпись; cross-publish не подтверждает работу на Intel |
| Linux hermes | Pop!_OS 24.04 x64, SSH, read-only лабораторный сбор десяти источников | Реализация Linux-платформы, системной службы и контрактов; текущий backend принимает только `windows` и `macos` |

Локальный комплект `.dev/agent-distribution-20261024/` содержит macOS PKG, проверку их содержимого и регрессии. Он не является подписанным клиентским релизом. Полные SHA записаны в `macos-package-review.json` и соседних `.pkg.json`. Windows MSI reboot-лаборатории имеет только loopback origin и в клиентский комплект не входит.

Полный frozen ARM64 root-комплект подготовлен в `macos-root-lab/launchd-bundle.zip`: две версии PKG, native probe, launchd/Keychain/upgrade/crash/очистка, manifest исходников и файлов. Origin этого системного теста — loopback; регистрации на backend нет. На mini он пока не размещался и под root не запускался. 27 Mac-регрессий и проверка metadata двух PKG прошли; это отдельные результаты от будущего root lifecycle.

## Оператор завершения M365 пилота

Постоянный HTTPS-вход и исправление оператора применены. После отдельного согласия владельца в `control.py` закреплён текущий IMAGE candidate05, а в двух будущих closed/scheduled Compose-командах `context.json` добавлены image/agent-host overlays. Прежняя ошибка `new_release_requires_manual_review` из-за candidate04 устранена. Два Compose-сравнения перед записью и независимый readback подтвердили только согласованные изменения.

Текущий app не перезапускался: его ID, образ, Jobs/Scheduler=true, 27 соседей, 21 защищённый файл и данные компании сохранены. В будущей closed-конфигурации Jobs/Scheduler=false, в scheduled=true; обе сохраняют candidate05 и agent-host. Таймер активен, завершение пилота остаётся **5 ноября в 09:30 по Осло (08:30 UTC)**. Предложение/baseline и доказательства находятся в `.dev/windows-atera-pilot-20261024/operator-fix/`, `operator-approved-apply.stdout.private`, `operator-approved-postflight.json`; копия комплекта — в закрытом VPS artifact directory. Сам будущий cutoff сейчас не запускался.

## Подпись Windows

Рекомендуемый вариант — **Microsoft Artifact Signing Public Trust Basic**. Официальная цена — $9.99 в месяц за 5000 подписей, дополнительные подписи $0.005; перед созданием платного аккаунта проверить актуальную валюту, налог и биллинг. Организации в Норвегии входят в доступную географию Public Trust. Нужны Azure subscription, проверка юридического издателя и сертификатный профиль; существующий workflow уже предусматривает OIDC и подпись EXE/DLL перед упаковкой, затем MSI. Аккаунт и платные ресурсы пока не создавались. Источники: [цена Microsoft](https://azure.microsoft.com/en-us/products/artifact-signing), [география и настройка](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart).

Альтернатива — OV/EV Code Signing от доверенного Windows центра сертификации с аппаратным токеном или облачным хранением ключа. Выбор провайдера и его стоимость согласуются отдельно; сохраняются те же проверки CN/O, RFC3161 timestamp, SHA-256 и версии. Самоподписанный сертификат подходит для лабораторных отказов, но не закрывает клиентский допуск.

До подписи зафиксировать проверенные релизные входы в отдельном коммите. `Verify-Release.ps1` отвергает изменённые релизные исходники; обходить этот гейт или включать все накопленные изменения в случайный коммит нельзя. Процесс: [agent-release](agent-release.md).

## Готовые шаги для Atera

1. После восстановления доступа выбрать отдельный лабораторный customer/site и ровно один согласованный ПК. На `windows-tailscale` Atera Agent на момент проверки отсутствовал; его подключение ещё не выполнялось.
2. Загрузить `tools/rmm/Test-AteraPilotReadiness.ps1` как PowerShell и выбрать **System**. Скрипт ничего не устанавливает и не читает enrollment key: проверяет ОС/архитектуру, контекст, HTTPS и при переданном `MsiPath` подпись/метку времени/SHA. Сохранить Atera device/job ID и результат; собственная System task без записи Atera не доказывает выполнение через Atera.
3. Подготовить подписанный кандидат по [процессу выпуска](agent-release.md), закрепить реальный publisher CN/O, версию и полный SHA. Для установки использовать `tools/rmm/Sikkerheit-Rmm.ps1` с `Action=Install` и HTTPS `MsiUrl` либо защищённым `MsiPath`. Скрипт сам проверяет подпись, timestamp, точный publisher, архитектуру, SHA и версию; неподписанный MSI остаётся отказом32.
4. Отдельно подтвердить канал секрета. Обычные переменные Atera `{[name]}` подставляются в текст скрипта. **Enrollment key нельзя подставлять таким способом или передавать argv**: он может попасть в PowerShell4104/4688 и историю задания. Нужна подтверждённая подача только в process environment `SIKKERHEIT_ENROLLMENT_KEY` без логирования либо отдельно проверенный защищённый канал. При отсутствии такого канала установка возможна без регистрации, но end-to-end тест не закрыт.
5. Создать отдельную организацию лаборатории и её ограниченный enrollment key, установить агент на один ПК, сверить device/org/platform, protocol v2 и 24 WIN-факта в PostgreSQL и портале. Проверить второй скан, отсутствие дублей и правильную политику оценивания. Informational assessment с `result=null` не означает прохождение проверок безопасности.
6. На том же подписанном SHA провести install/upgrade/rollback/uninstall и [четыре реальных часа установленного агента](pilot-expansion.md#приёмка-без-семи-суток). Одиннадцать fault/lifecycle сценариев сохраняются отдельно от непрерывного ресурсного окна. Проверки reboot/sleep выполнять на доступной лаборатории с подтверждённым unattended-доступом.
7. После временного теста отозвать собственные key/device, отключить lab organization, сохранить audit/history, удалить собственную установку/ключи/staging. Клиентские ПК подключать только после проверки точного подписанного дистрибутива и выбранного кольца пилота.

[Atera подтверждает](https://support.atera.com/hc/en-us/articles/23346314457628-Scripts-FAQ) System/root по умолчанию, время выполнения скрипта1–60минут и отсутствие API запуска scripts; четырёхчасовое измерение запускается отдельным sampler, а не удерживает Atera script четыре часа. На Pro загрузка MSI/EXE ограничена20MB, поэтому для самодостаточного MSI нужен проверенный HTTPS download. [Формат подстановки переменных](https://support.atera.com/hc/en-us/articles/360017901673-Use-script-variables) не является доказательством секретной environment injection.

Windows10Pro22H2 фактически проверена в лаборатории. Матрицу официальной поддержки .NET10, где Windows10 перечислена с условиями LTSC/Enterprise, учитывать отдельно от успешного запуска на Pro: [Microsoft](https://learn.microsoft.com/en-us/dotnet/core/install/windows#supported-versions).

## macOS без MDM

Для публичного дистрибутива нужны Developer ID Application для исполняемого содержимого, Developer ID Installer для PKG, notarization и stapled ticket. Apple Developer Program стоит $99 в год; создание аккаунта, сертификатов и платёж не выполнялись. Подпись требует юридического издателя и роли владельца соответствующего Apple account. Источники: [сертификаты](https://developer.apple.com/help/account/certificates/create-developer-id-certificates/), [членство](https://developer.apple.com/programs/).

На mini без MDM доступны MAC001…010 с read-only сверкой ОС, настоящий root launchd, System Keychain с собственными ключами, singleton/ACL, process crash/recovery, SQLite fault matrix, install/upgrade/возврат/uninstall, обычный HTTPS/proxy, регистрация/v2/FIFO/lost-response/revocation и ресурсное окно. Ранее полученные результаты: [28 launchd checks](../reports/2026-10-23-macos-mini-launchd.md), [VPS v2](../reports/2026-10-24-macos-v2-vps-backend.md). Новый PKG имеет другой SHA и пока прошёл сборку/метаданные; прежние результаты не переносятся автоматически на его установочный цикл.

Reboot/sleep/logout mini и MDM-политики требуют отдельного согласованного окна; в текущем запросе reboot разрешён только Windows. SSH mini работает как UID501, `sudo -n` недоступен: root lifecycle запускается владельцем локально, пароль не передаётся в чат. Подключать платную Apple-программу или ослаблять Gatekeeper для завершения подготовки не требуется.

## Linux hermes

`tools/linux/readiness.py` выполняет десять фиксированных read-only запросов, не устанавливает службу и не регистрирует устройство. На hermes под UID1000 получены storage topology, root mount, состояния служб, time sync, apt periodic flags и kernel sysctl. Firewall требует root; Secure Boot tool отсутствует; AppArmor и sshd effective configuration завершились ошибкой. Эти четыре источника отмечены unavailable, их значения не превращаются в false или passed. Секреты SSH, `/etc/shadow`, процессы и окружение пользователей не читаются. На hermes файлы не оставлены: программа передана в stdin.

Для полноценного Linux-агента нужны отдельные изменения контракта: signed enrollment с `platform=linux`, capabilities/configuration v2, каталог LIN-проверок, policy templates и отчёт. Затем — native linux-x64 self-contained runtime, защищённые software keys с честным `keyProtection=software`, root systemd unit, пакет Debian-family, uninstall и nativе qualification. План проверок: encryption/root volume, firewall, SSH effective settings, automatic security updates, AppArmor/SELinux, Secure Boot, time sync, kernel hardening, local privileged groups и audit persistence. У каждого факта нужны supported/unavailable distinctions и негативные parser fixtures для разных дистрибутивов.

После root-сверки на hermes провести systemd kill/restart, reboot только при отдельном разрешении, очередь/identity/key continuity, storage faults, upgrade/rollback, TLS/proxy/offline/lost-response и delivery/revocation на изолированной организации. Pop!_OS основана на Ubuntu24.04; квалифицировать её отдельно, не выдавая проверку одного производного дистрибутива за поддержку всех Linux. [Матрица .NET для Ubuntu](https://learn.microsoft.com/en-us/dotnet/core/install/linux-ubuntu-install).

## Перезагрузка Windows

Единственная команда reboot для текущего теста отправлена24октября; до неё подтверждены System install, software CNG, DPAPI и две синтетические записи production BatchBuffer. Владелец подтвердил отсутствие физического и другого доступа; read-only SSH-проверка после ответа завершилась timeout. Результат и cleanup открыты до возврата доступа; исходные evidence находятся в `.dev/windows-vps-v2-20261024-power/`. Новые установки и повторный reboot на этой машине не выполнять.

До будущей перезагрузки обязательно отдельно проверить Tailscale `ForceDaemon=true`/`WantRunning=true`, действующий профиль и внешнее SSH-соединение. Automatic startup службы недостаточен: Windows Tailscale по умолчанию может зависеть от входа пользователя. Контроллер теперь запрещает reboot без этих проверок и запрещает второй reboot той же попытки. Источник: [Tailscale unattended](https://tailscale.com/docs/how-to/run-unattended). Зелёный System task без независимого возврата SSH не считается успешным reboot recovery.
