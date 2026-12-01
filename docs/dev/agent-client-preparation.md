# Подготовка агентов Windows macOS и Linux к пилоту

Состояние на 29 октября: точный внутренний MSI 0.3.12/x64 (SHA-256 `68ac54843622b2f0bd3e25e3b79f3cb05b2a10e9555455a5d5f2050ba66d4660`) загружен в частную библиотеку Atera как `Sikkerheit.Agent-0.3.12-win-x64-OPTIPLEX7040` (script ID `d8205c5e-1b3f-4ad4-9595-b73e8b329a52`). Run as System, `/qn /norestart`, 30 минут, без профилей автоматизации. Тот же точный MSI дважды успешно запущен из карточки **только OPTIPLEX7040**: обновление зарегистрированного агента и чистая установка после удаления тестового профиля. Сервер принял первый сбор новой регистрации; [полный протокол](../reports/2026-10-29-atera-install-registration.md#сквозной-тест-atera--заявка--admin--первый-сбор). Прежний MSI 0.3.11 остаётся историческим и не предназначен для новой регистрации.

По отдельному поручению владельца тот же MSI успешно установлен через Atera на **ADAL-DE-LA7430** (Windows 11 Pro x64) адресным скриптом `Sikkerheit.Agent-0.3.12-win-x64-ADAL-DE-LA7430`. Заявка сверена с proof script на этом ПК и подтверждена Admin для A Dale; первый полный сбор принят 29 октября в 13:55:34 по Осло, sequence 1. Служба Running/Auto/LocalSystem, точные DLL/EXE проверены. [Результат и preflight](../reports/2026-10-29-atera-install-registration.md#adal-de-la7430-первая-клиентская-установка-по-отдельному-разрешению). Этот адресный скрипт разрешён только для названного ПК.

Windows-агент без ключа отправляет подписанную заявку, а Admin выбирает организацию и подтверждает её в портале. До подтверждения устройство и сессия не создаются. Для защиты от подмены имени техник выполняет из частной библиотеки Atera read-only `Get-SikkerheitRegistrationProof.ps1` на том же ПК и вводит `verificationCode` в портал; сервер сверяет код с ключом заявки, полный код в портале не показывает. После подтверждения агент сам завершает регистрацию и начинает штатные check-in/сбор. На OPTIPLEX7040 29 октября этот путь проверен до принятого сервером скана; регистрация A Dale active, прежняя запись того же ПК revoked по отдельному решению владельца. Сервер использует миграции 0014–0015 и x64-образ с image ID `sha256:aed9c81e994528eb49d53c6e8353a667e452a30c651e9056a7048a9fd90cf980`.

Состояние на 24 октября 2026 года. Постоянный вход `https://agent.sikkerheit.vardahei.tech/` включён и проверен с Windows 10 на штатном доверии сертификатам. Портал работает по `https://sikkerheit.vardahei.tech/`. Обновление 25 октября: для внутренней установки подпись необязательна; нужны проверенный канал enrollment key и приёмка точного дистрибутива по SHA-256/версии/архитектуре. Доступа к Atera сейчас нет; задания на существующих клиентских ПК не создавались.

## Что подготовлено

| Платформа | Доступные компоненты | Следующий обязательный этап |
| --- | --- | --- |
| Windows 10 x64 | Native MSI authoring, RMM, 24 WIN-проверки, подтверждённая доставка v2 в VPS, отдельные System/обычный пользователь/GUI/RDP проверки; точный MSI 0.3.12, Atera install/upgrade, keyless approval и первый принятый сбор на OPTIPLEX7040 | Проверить следующий штатный сбор, затем отдельно выбрать клиентское кольцо пилота; не распространять тестовый MSI без нового решения |
| macOS Apple Silicon | 10 MAC-проверок, root launchd/Keychain/PKG lifecycle и доставка v2 в VPS уже подтверждены; новый unsigned PKG с постоянным origin собран отдельно | Квалификация точного внутреннего PKG на целевых Mac; Developer ID/notarization дополнительно для публичного выпуска или требований ОС |
| macOS Intel | Собран отдельный `osx-x64` PKG с постоянным origin | Нативная Intel-машина и системная матрица; cross-publish не подтверждает работу на Intel |
| Linux hermes | Pop!_OS 24.04 x64, root/systemd/reboot и регистрация/delivery v2 подтверждены 25 октября | Матрица других Linux и приёмка точного дистрибутива; см. [итог hermes](../reports/2026-10-25-linux-hermes-v2-vps.md) |

Локальный комплект `.dev/agent-distribution-20261024/` содержит macOS PKG, проверку их содержимого и регрессии. Он не является подписанным клиентским релизом. Полные SHA записаны в `macos-package-review.json` и соседних `.pkg.json`. Windows MSI reboot-лаборатории имеет только loopback origin и в клиентский комплект не входит.

Полный frozen ARM64 root-комплект подготовлен в `macos-root-lab/launchd-bundle.zip`: две версии PKG, native probe, launchd/Keychain/upgrade/crash/очистка, manifest исходников и файлов. Origin этого системного теста — loopback; регистрации на backend нет. На mini он пока не размещался и под root не запускался. 27 Mac-регрессий и проверка metadata двух PKG прошли; это отдельные результаты от будущего root lifecycle.

## Оператор завершения M365 пилота

Постоянный HTTPS-вход и исправление оператора применены. После отдельного согласия владельца в `control.py` закреплён текущий IMAGE candidate05, а в двух будущих closed/scheduled Compose-командах `context.json` добавлены image/agent-host overlays. Прежняя ошибка `new_release_requires_manual_review` из-за candidate04 устранена. Два Compose-сравнения перед записью и независимый readback подтвердили только согласованные изменения.

Текущий app не перезапускался: его ID, образ, Jobs/Scheduler=true, 27 соседей, 21 защищённый файл и данные компании сохранены. В будущей closed-конфигурации Jobs/Scheduler=false, в scheduled=true; обе сохраняют candidate05 и agent-host. Таймер активен, завершение пилота остаётся **5 ноября в 09:30 по Осло (08:30 UTC)**. Предложение/baseline и доказательства находятся в `.dev/windows-atera-pilot-20261024/operator-fix/`, `operator-approved-apply.stdout.private`, `operator-approved-postflight.json`; копия комплекта — в закрытом VPS artifact directory. Сам будущий cutoff сейчас не запускался.

## Подпись Windows

Для внутренней инфраструктуры обязательная подпись Windows отменена владельцем 25 октября. Покупать сертификат или подключать Artifact Signing не требуется: RMM закрепляет SHA-256, версию и архитектуру MSI, использует HTTPS/защищённый staging. Самоподписанный сертификат также не нужен; доверие ОС и антивируса не меняется.

При отдельной потребности доступен дополнительный режим Authenticode: Microsoft Artifact Signing либо OV/EV от доверенного центра, с CN/O и timestamp. `agent-release.yml` включает его только при `sign_artifacts=true`; по умолчанию Azure/signing credentials не используются. Проверенные релизные входы фиксируются перед `Verify-Release.ps1`. Процесс: [agent-release](agent-release.md).

## Проверенный порядок для OPTIPLEX7040 через Atera

1. В Atera открыть **Devices → OPTIPLEX7040 → Manage → Run script**. Выбрать частный `Sikkerheit.Agent-0.3.12-win-x64-OPTIPLEX7040` и нажать **Run**. Скрипт MSI уже содержит `/qn /norestart`, выполняется от System и не подключён к профилям автоматизации. Проверить в Activity log новое задание и exit code 0. Для других ПК использовать этот адресный скрипт нельзя.
2. Если у ПК ещё нет регистрации, в портале A Dale → **Devices** появится заявка с коротким префиксом. До её одобрения новых `device` и сессии нет. В карточке того же ПК в Atera запустить частный `Get-SikkerheitRegistrationProof` от System. Сверить `computerName` и префикс `verificationCode` с заявкой; полный код показывается только в выводе Atera. Не пересылать код в чат и не хранить его в документах.
3. Admin в портале выбирает **Review**, вводит полный `verificationCode` и нажимает **Approve registration** для правильной организации. Агент сам завершит claim; проверить Active/Identity OK, версию 0.3.12, check-in и первый принятый full scan. Если это переустановка, отдельно сверить прежнюю запись и решить, отзывать ли её: отзыв необратим и закрывает её проблемы.
4. Для проверки на OPTIPLEX7040 29 октября пройдены оба варианта: обновление с сохранением identity/proxy и чистая установка без ключа с новой заявкой. Записи Atera показывают System/exit 0; сервер принял новую запись и полный скан, прежняя запись отозвана. Локальный backup предыдущего ProgramData находится в закрытом stage на тестовом ПК, а серверный offsite snapshot сохранён. При переходе к другому клиенту требуются отдельный утверждённый дистрибутив и выбор пилотного кольца.

## Предыдущий план Atera с ключом регистрации

Ниже сохранён план до появления keyless approval. Его шаги про доставку enrollment key и недоступность Atera не описывают текущую установленную 0.3.12 на OPTIPLEX7040.

1. После восстановления доступа выбрать отдельный лабораторный customer/site и ровно один согласованный ПК. На `windows-tailscale` Atera Agent на момент проверки отсутствовал; его подключение ещё не выполнялось.
2. Загрузить `tools/rmm/Test-AteraPilotReadiness.ps1` как PowerShell и выбрать **System**. Для проверки MSI разместить рядом актуальный `Sikkerheit-Rmm.ps1` и передать `MsiPath`, `ApprovedVersion`, `ApprovedSha256`, `Architecture`. Preflight ничего не устанавливает и не читает enrollment key: проверяет ОС/архитектуру, контекст, HTTPS и те же pins MSI, что установщик. Результат schemaVersion=2/readyForArtifactTest; без MSI или точных pins готовность false. Подпись проверяется только при RequireAuthenticode. Сохранить Atera device/job ID и результат; собственная System task без записи Atera не доказывает выполнение через Atera.
3. Подготовить внутренний кандидат по [процессу выпуска](agent-release.md), закрепить версию, архитектуру и полный SHA из проверенного manifest. Для установки использовать `tools/rmm/Sikkerheit-Rmm.ps1` с `Action=Install` и HTTPS `MsiUrl` либо защищённым `MsiPath`. Скрипт проверяет архитектуру, SHA и версию; неподписанный внутренний MSI принимается без дополнительных флагов. Для необязательного строгого Authenticode режима добавить RequireAuthenticode и publisher CN/O.
4. Отдельно подтвердить канал секрета. Обычные переменные Atera `{[name]}` подставляются в текст скрипта. **Enrollment key нельзя подставлять таким способом или передавать argv**: он может попасть в PowerShell4104/4688 и историю задания. Нужна подтверждённая подача только в process environment `SIKKERHEIT_ENROLLMENT_KEY` без логирования либо отдельно проверенный защищённый канал. При отсутствии такого канала установка возможна без регистрации, но end-to-end тест не закрыт.
5. Создать отдельную организацию лаборатории и её ограниченный enrollment key, установить агент на один ПК, сверить device/org/platform, protocol v2 и 24 WIN-факта в PostgreSQL и портале. Проверить второй скан, отсутствие дублей и правильную политику оценивания. Informational assessment с `result=null` не означает прохождение проверок безопасности.
6. На том же утверждённом SHA провести install/upgrade/rollback/uninstall и [четыре реальных часа установленного агента](pilot-expansion.md#приёмка-без-семи-суток). Одиннадцать fault/lifecycle сценариев сохраняются отдельно от непрерывного ресурсного окна. Проверки reboot/sleep выполнять на доступной лаборатории с подтверждённым unattended-доступом.
7. После временного теста отозвать собственные key/device, отключить lab organization, сохранить audit/history, удалить собственную установку/ключи/staging. Клиентские ПК подключать только после проверки точного утверждённого дистрибутива и выбранного кольца пилота.

[Atera подтверждает](https://support.atera.com/hc/en-us/articles/23346314457628-Scripts-FAQ) System/root по умолчанию, время выполнения скрипта1–60минут и отсутствие API запуска scripts; четырёхчасовое измерение запускается отдельным sampler, а не удерживает Atera script четыре часа. На Pro загрузка MSI/EXE ограничена20MB, поэтому для самодостаточного MSI нужен проверенный HTTPS download. [Формат подстановки переменных](https://support.atera.com/hc/en-us/articles/360017901673-Use-script-variables) не является доказательством секретной environment injection.

Windows10Pro22H2 фактически проверена в лаборатории. Матрицу официальной поддержки .NET10, где Windows10 перечислена с условиями LTSC/Enterprise, учитывать отдельно от успешного запуска на Pro: [Microsoft](https://learn.microsoft.com/en-us/dotnet/core/install/windows#supported-versions).

## macOS без MDM

Для публичного дистрибутива нужны Developer ID Application для исполняемого содержимого, Developer ID Installer для PKG, notarization и stapled ticket. Apple Developer Program стоит $99 в год; создание аккаунта, сертификатов и платёж не выполнялись. Подпись требует юридического издателя и роли владельца соответствующего Apple account. Источники: [сертификаты](https://developer.apple.com/help/account/certificates/create-developer-id-certificates/), [членство](https://developer.apple.com/programs/).

На mini без MDM доступны MAC001…010 с read-only сверкой ОС, настоящий root launchd, System Keychain с собственными ключами, singleton/ACL, process crash/recovery, SQLite fault matrix, install/upgrade/возврат/uninstall, обычный HTTPS/proxy, регистрация/v2/FIFO/lost-response/revocation и ресурсное окно. Ранее полученные результаты: [28 launchd checks](../reports/2026-10-23-macos-mini-launchd.md), [VPS v2](../reports/2026-10-24-macos-v2-vps-backend.md). Новый PKG имеет другой SHA и пока прошёл сборку/метаданные; прежние результаты не переносятся автоматически на его установочный цикл.

Reboot/sleep/logout mini и MDM-политики требуют отдельного согласованного окна; в текущем запросе reboot разрешён только Windows. SSH mini работает как UID501, `sudo -n` недоступен: root lifecycle запускается владельцем локально, пароль не передаётся в чат. Подключать платную Apple-программу или ослаблять Gatekeeper для завершения подготовки не требуется.

## Linux hermes

Обновление 25 октября: полноценный Linux-слой уже реализован, проверен под root/systemd и после reboot на hermes с доставкой v2 на VPS; установка очищена. [Итог](../reports/2026-10-25-linux-hermes-v2-vps.md). Ниже сохранено первоначальное обследование 24 октября и его план, а не текущий блокер Windows-выпуска.

`tools/linux/readiness.py` выполняет десять фиксированных read-only запросов, не устанавливает службу и не регистрирует устройство. На hermes под UID1000 получены storage topology, root mount, состояния служб, time sync, apt periodic flags и kernel sysctl. Firewall требует root; Secure Boot tool отсутствует; AppArmor и sshd effective configuration завершились ошибкой. Эти четыре источника отмечены unavailable, их значения не превращаются в false или passed. Секреты SSH, `/etc/shadow`, процессы и окружение пользователей не читаются. На hermes файлы не оставлены: программа передана в stdin.

Для полноценного Linux-агента нужны отдельные изменения контракта: signed enrollment с `platform=linux`, capabilities/configuration v2, каталог LIN-проверок, policy templates и отчёт. Затем — native linux-x64 self-contained runtime, защищённые software keys с честным `keyProtection=software`, root systemd unit, пакет Debian-family, uninstall и nativе qualification. План проверок: encryption/root volume, firewall, SSH effective settings, automatic security updates, AppArmor/SELinux, Secure Boot, time sync, kernel hardening, local privileged groups и audit persistence. У каждого факта нужны supported/unavailable distinctions и негативные parser fixtures для разных дистрибутивов.

После root-сверки на hermes провести systemd kill/restart, reboot только при отдельном разрешении, очередь/identity/key continuity, storage faults, upgrade/rollback, TLS/proxy/offline/lost-response и delivery/revocation на изолированной организации. Pop!_OS основана на Ubuntu24.04; квалифицировать её отдельно, не выдавая проверку одного производного дистрибутива за поддержку всех Linux. [Матрица .NET для Ubuntu](https://learn.microsoft.com/en-us/dotnet/core/install/linux-ubuntu-install).

## Перезагрузка Windows

Единственная команда reboot для текущего теста отправлена24октября; до неё подтверждены System install, software CNG, DPAPI и две синтетические записи production BatchBuffer. Владелец подтвердил отсутствие физического и другого доступа; read-only SSH-проверка после ответа завершилась timeout. Результат и cleanup открыты до возврата доступа; исходные evidence находятся в `.dev/windows-vps-v2-20261024-power/`. Новые установки и повторный reboot на этой машине не выполнять.

До будущей перезагрузки обязательно отдельно проверить Tailscale `ForceDaemon=true`/`WantRunning=true`, действующий профиль и внешнее SSH-соединение. Automatic startup службы недостаточен: Windows Tailscale по умолчанию может зависеть от входа пользователя. Контроллер теперь запрещает reboot без этих проверок и запрещает второй reboot той же попытки. Источник: [Tailscale unattended](https://tailscale.com/docs/how-to/run-unattended). Зелёный System task без независимого возврата SSH не считается успешным reboot recovery.

## Обновление Windows x64 — 26 октября 2026

Доступ к Windows восстановлен. Старый reboot proof24октября независимо проверен и его собственная установка/ключ/задача/staging очищены. Прежний запрет новой установки из-за неизвестного состояния больше не является блокером; повторный reboot этим этапом не выполнялся.

Подготовлен MSI0.3.6/x64 и pinned Atera preparation ZIP; точные hashes, тесты и открытые условия — [финальный протокол](../reports/2026-10-26-windows-x64-delivery.md). Native lifecycle и настоящий System RMM install/uninstall проходят; Atera Agent на стенде отсутствует, выполнение задания самой Atera/secret channel/четыре часа/client pilot не закрыты. Новые offline preflight и диагностический wrapper входят в комплект. Массовый rollout не выполнялся.
