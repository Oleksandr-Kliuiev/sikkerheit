# Агент macOS

Пользовательская карточка и иконка строки меню — [клиентский интерфейс](agent-desktop-ui.md), AppKit/ICNS/template. Опциональный `--ui-app` при сборке PKG; служба и приватные данные отделены от UI.

Свежая изолированная приёмка установленного launchd на Mac mini без MDM — [runbook](macos-launchd-mini-lab.md), [статус 2026-10-23](../reports/2026-10-23-macos-mini-launchd.md). Использует текущие десять MAC-проверок; исторические восемь ниже относятся к исходной реализации.

Собранные кандидаты: `.dev/macos-network/packages/` (ARM64 и Intel, минимум TLS 1.2; прежние кандидаты заменены), точные SHA-256 в sidecar JSON и [сетевом протоколе](../reports/2026-10-19-macos-network-lab.md).

Рабочая версия 0.3.3; macOS 14+, нативные `osx-arm64` и `osx-x64`. PKG — unsigned лабораторный кандидат, не подписанный production-релиз. Пакет 0.3.2 не пересобирался.

## Что реализовано

Общий .NET runtime агента: регистрация, P-256 подписи, часовые сессии, конфигурация, SQLite-буфер, FIFO/retry/backoff, дедупликация и отзыв. macOS-сборщики выполняют только фиксированные команды без shell; таймаут 10 секунд, ограниченный вывод, stderr не передаётся в наблюдения. Восемь MAC-проверок описаны в `development-package/03-check-catalog.md`. Они относятся к устройству; Windows volume GUID, SID, Defender, BitLocker и SYS-002/003 к Mac не применяются. SYS-001 измеряет свежесть полного скана.

Платформа `macos` закрепляется при регистрации. Её изменение после подписи ломает подпись; смена платформы существующей installationId отвергается. Сервер выдаёт только MAC-проверки и не принимает Windows-факты от Mac. Миграция 0005 назначает существующим устройствам `windows`. Расчёт покрытия фильтруется по платформе, включая отозванные устройства в историческом отчёте.

В портале доступны macOS baseline, редактирование MAC-параметров, общие пользовательские macOS-шаблоны и существующий массовый preview/apply. Для старого клиента нужно предварительно сохранить новую ревизию с macOS baseline. Исторические политики не переписываются; их MAC-поля необязательны для обратной совместимости. Новые defaults включают MAC-проверки.

## Защита

Постоянный программный P-256 ключ находится в Keychain; запрет экспорта проверяется перед подписью. Ключ генерируется с `kSecAttrIsExtractable=false` на верхнем уровне и в private attributes, затем открывается из постоянного хранилища. Native тест проверяет readback атрибута. Закрытый ключ не экспортируется кодом агента. Это software key, не TPM/Secure Enclave; администратор/root остаётся в модели угроз.

Enrollment token на диске зашифрован AES-256-GCM с отдельным случайным ключом в Keychain. При недоступности Keychain нет fallback в файл с открытым ключом. Runtime launchd явно использует `/Library/Keychains/System.keychain`, пользовательский лабораторный тест — текущий Keychain. Доступ из headless root и сохранение ключей после лабораторного обновления/возврата PKG проверены на Mac владельца. Работа после reboot до входа пользователя и смена настоящей Developer ID подписи ещё требуют приёмки.

Data directory `/Library/Application Support/Sikkerheit/Agent/data` — root 0700, файлы 0600 и umask 077. Проверяются symlink и права предков. Payload находится отдельно в `.../bin`. Enrollment secret отсутствует в PKG, аргументах процесса и plist. Для initial enrollment владелец после установки локально помещает файл `data/enrollment.key` с root:wheel/0600 через доверенный механизм RMM/MDM; агент защищает и удаляет входной файл. Не вставлять секрет в shell history или публичную Automation Profile. `installation.id`, БД, Keychain и зашифрованный token должны сохраняться вместе при обновлении/возврате версии. Копирование identity на другую машину не допускается.

HTTPS с обычной проверкой сертификатов ОС; redirects запрещены, отключения TLS validation нет. Proxy настраивается через `Agent:Proxy` в root-owned appsettings; HTTP/HTTPS CONNECT и HTTPS_PROXY квалифицированы локально. Корпоративные CA/PAC/authenticated proxy и launchd system proxy требуют профильной приёмки. TLS 1.0/1.1 явно запрещены; TLS 1.3-only проверенный runtime не поддержал, нужен endpoint с TLS 1.2. FileVault recovery key, пароли, имена администраторов и сырой IOPlatformUUID не передаются: для identity используется installation-salted HMAC над каноническим UUID и `macos:<UUID>`.

## Воспроизведение без установки

Из корня проекта, .NET SDK из global.json и штатные Apple command line tools:

```bash
python3 -I tools/macos/build_pkg.py --rid osx-arm64 --server https://agent.sikkerheit.vardahei.tech
python3 -I tools/macos/build_pkg.py --rid osx-x64 --server https://agent.sikkerheit.vardahei.tech
```

Сборщик не устанавливает пакет, не создаёт credentials и не перезаписывает существующий кандидат. Рядом сохраняется JSON с SHA-256, RID и явными `signed=false`, `notarized=false`, `installed=false`. Нужен доступ к NuGet только для отсутствующих закреплённых runtime packs; новых production-зависимостей нет.

Диагностика локальных фактов после сборки:

```bash
dotnet src/Agent/Sikkerheit.Agent/bin/Debug/net10.0/Sikkerheit.Agent.dll --collect /абсолютный/новый/закрытый-файл.json
```

Файл создаётся 0600, сетевых запросов, регистрации и изменений Keychain нет. В нём синтетический fingerprint; это не зарегистрированный скан сервера. `--keychain-self-test <UUID>` создаёт две временные записи с собственным уникальным namespace; запуск требует согласия владельца по правилу credentials. При ошибке выводится только безопасный этап, записи удаляются в finally.

## Установка и системная приёмка

Лабораторный install/update/возврат/remove и launchd recovery на Mac владельца уже прошли; точные артефакты и границы — в [протоколе](../reports/2026-10-19-macos-agent.md). Для следующей установки выбрать тестовый Mac и сохранить его резервную копию. Убедиться, что на сервере применена миграция 0005, разрешены software keys и политика содержит MAC-008 со всеми нужными MAC-checkIds. Внешний test endpoint должен быть готов; закрытый VPS пока автоматически не развёртывается.

После проверки SHA-256 и отдельного разрешения на локальную установку:

```bash
sudo /usr/sbin/installer -pkg /абсолютный/путь/Sikkerheit.Agent-0.3.3-osx-arm64-unsigned.pkg -target /
sudo /bin/launchctl print system/no.vardahei.sikkerheit.agent
```

Пароль администратора вводится локально. Preinstall проверяет ОС, архитектуру и защищённость путей, останавливает только свою launchd-службу. Postinstall запускает только `no.vardahei.sikkerheit.agent`; unsigned пакет не обходит Gatekeeper и не отключает настройки macOS. При неудачной установке ранее запущенная служба может остаться остановленной: восстановить предыдущим проверенным PKG и проверить launchd. Автоматический транзакционный rollback PKG не заявляется.

Сначала проверить регистрацию на синтетическом клиенте/локальном HTTPS stand, затем перезапуск процесса/службы, SIGKILL и восстановление launchd, перезагрузку до login, sleep/wake, offline/reconnect/FIFO, lost response/duplicate, TLS отказ/expiration и proxy. Обновление и возврат предыдущего PKG должны сохранять installationId, public key, sequence и очередь. Проверить отзыв: очистка ключей/буфера и отсутствие дальнейших запросов. Повторить на физическом Intel Mac; эмуляция x64 на Apple Silicon не считается Intel-квалификацией.

Удаление после отдельного согласования:

```bash
sudo /bin/sh tools/macos/uninstall.sh
```

Удаляются только своя служба и payload; данные и Keychain сохраняются. Полное удаление identity и данных — отдельная процедура владельца после server revoke; автоматического массового удаления Keychain нет.

Для production нужны Developer ID Application/Installer, подпись вложенного native runtime, notarization/stapling и проверка обновления с сохранением ACL Keychain. Платная Apple-программа не подключалась. Распространение через Atera ещё требует отдельного разрешения; API Atera не запускает scripts, используется UI/Automation Profile. Не включать Rosetta для Sikkerheit ARM64: этот агент нативный.

## Воспроизведение системного теста

После согласования системной установки и подготовки PKG 0.3.3/синтетического 0.3.4 с публичным HTTPS origin (реальная регистрация не выполняется):

```bash
sudo python3 -I tools/macos/system_lab.py --baseline /путь/0.3.3.pkg --upgrade /путь/0.3.4.pkg --output /новая/закрытая/папка \
  --transport-probe "$PWD/tools/macos/NetworkLab/bin/Debug/net10.0/Sikkerheit.MacNetworkLab.dll" \
  --dotnet "$HOME/.dotnet/dotnet"
```

Нужны sidecar .pkg.json с совпадающим SHA-256 и предварительная сборка NetworkLab (`dotnet build tools/macos/NetworkLab`). Инструмент отказывается трогать существующую установку. При install/upgrade/возврате сравниваются хэши всех файлов установленного payload с распакованным проверенным PKG и версия receipt; probe загружает factory именно из установленной DLL и проверяет минимум TLS 1.2, обычный OS trust, запрет redirect/decompression. Также проверяются запрет второго экземпляра, launchd/root permissions/System Keychain/native collect/SIGKILL, сохранение installationId и синтетического SQLite-буфера, подписи/дешифрование существующими ключами после upgrade/возврата. Затем удаляются собственные тестовые записи, служба и созданное тестовое состояние. Перезагрузка, сон, внешняя регистрация и реальные клиентские ключи не используются. Python — только лабораторный инструмент на управляющем Mac; для установленного self-contained агента Python не нужен.

## Сеть без перезагрузки и сна

[Native network lab](macos-network-lab.md) подтвердил локальные offline/reconnect/FIFO/duplicate/Retry-After, TLS 1.2 и HTTP/HTTPS proxy через production transport factory. [Новый протокол](../reports/2026-10-19-macos-network-lab.md) содержит исправление обнаруженного TLS downgrade и ограничения TLS 1.3-only. Предыдущие unsigned PKG из `.dev/macos-agent/final/` не использовать: они собраны до исправления minimum TLS. Эта проверка не заменяет внешний клиентский pilot, reboot/sleep, Intel hardware и подпись/notarization.

Точные заменяющие ARM64 PKG прошли [системный lifecycle 17/17](../reports/2026-10-19-macos-tls-pkg-lifecycle.md): установка 0.3.3, синтетическое обновление 0.3.4, возврат 0.3.3, удаление, проверка установленного TLS transport на каждом этапе. Найденная гонка завершения launchd устранена в `uninstall.sh`; приватные данные сохраняются до отдельной очистки собственных данных стендом. Хэши артефактов и границы допуска — в протоколе.

## Проверка конфигурации при лабораторном обновлении

`system_lab.py` поддерживает `--verify-operator-config`: после установки baseline создаётся **только синтетический** операторский `appsettings.json` с локальным proxy и маркером; после upgrade и возврата версии проверяется его точный SHA-256, а остальные файлы сравниваются с соответствующим распакованным PKG. Исходный старый PKG может перезаписать настройки при откате — проверка обязана выявить это как отказ. Отсутствующий или изменённый файл не считается успехом. Настоящие значения в output не записываются. Это отдельный режим ранее ограниченного системного стенда: существующая установка по-прежнему запрещена, root-сценарий запускается только в согласованной чистой среде. Подготовка режима не является результатом теста и не разрешает использовать candidate на устройстве.

## Быстрая проверка через Atera — подготовлено 27–28 октября 2026

### Живая приёмка Mac mini — 28 октября

С разрешения владельца stage2 runtime patch установлен через Atera Terminal на `Vardaheis-Mac-mini` (A Dale). Сначала исходные две DLL/deps и шесть stage2 файлов совпали с pinned SHA, служба running. Первая отправка пришлась на разорванную сессию: повторное чтение подтвердило исходную DLL и running; установка не произошла. Первый фактический запуск остановился до `install.py`: x64 контекст Atera вызвал ошибку xcrun на ARM-only CommandLineTools. Старая DLL и running повторно подтверждены. `/usr/bin/arch -arm64 /usr/bin/python3 --version` вернул Python3.9.6; повтор той же pinned команды с `/usr/bin/arch -arm64 /bin/sh` успешно установил0.3.10, PID46552→62196, interval1h, configurationAndLibrariesPreserved=true, no new keys/registrations, receipt не обновлялся. Резервная копия создана установщиком; результаты инсталлятора видны в Atera terminal. Это адресный runtime patch, не полный PKG/fleet release.

Внеочередной вызов `verify-now.sh` 11:14:18 UTC: exit0, localScanCompleted=true, lastCheckIn 11:14:19.890 и lastScan 11:14:20.133 UTC, elapsedSeconds=3. В портале A Dale → Devices: Mini Active/identity OK, agent0.3.10, last seen/full scan 12:14 Europe/Oslo; Assessments: MAC-003 pass/Version1, observed12:14. Portal подтверждает принятие текущего scan и оценку, не отдельную подпись каждого observation; отдельные raw ingest/signature/key/DB доказательства этим UI-проходом не снимались. MAC-002 для Mini остаётся fail: это отдельная находка, шифрование не менялось. Скриншоты `.dev/quick-verification-20261027/atera-preflight-20261028.png`, `atera-install-verify-20261028.png`, `portal-assessment-20261028.png`. Временные root staging каталоги двух попыток и исходный пользовательский stage2 могли сохраниться; их очистка этим проходом не подтверждена. Часовой интервал сохранён; M365/Entra/server deployment не менялись.

Ниже историческая подготовка до установки.

Состояние: **код и проверенное обновление готовы, на Mac mini не установлены; живая приёмка не выполнена**. Сессия Atera в Chrome истекла. Владелец сообщил, что пока не может войти, поэтому установка и запуск через Atera отложены. Mac mini продолжает работать на прежнем агенте0.3.9. Не считать функцию принятой на устройстве и не заявлять измеренную задержку до возобновления проверки.

Механизм для macOS: Atera от root отправляет Darwin SIGUSR1 установленной службе `system/no.vardahei.sikkerheit.agent`. [Штатный PosixSignalRegistration](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.interopservices.posixsignalregistration.create?view=net-10.0) передаёт запрос в память AgentEngine. На следующем рабочем шаге (период15секунд) active-агент получает свежую конфигурацию, выполняет полный сбор и отправляет пакет прежним подписанным путём, с прежними identity/key/sequence. Если сервер уже выдал scanRequestId, он сохраняется в пакете. Ручной запрос не требует предварительного нажатия Request a new scan в портале. Нет нового listener/порта, API-ключа, скриптов из сетевого ответа или записи в SQLite извне. Часовой интервал, обычный scan interval/jitter и серверная политика не меняются.

Запросы ограничены одним в минуту и живут в памяти до5минут; повторные сигналы объединяются. Backoff/Retry-After, configuration retry, minimum version, suspended/revoked/identity conflict и проверка конфигурации сохраняются. При отказе сервера или неверной конфигурации ручной запрос не создаёт успешный результат. Обычный сбор вне ручного запроса работает по прежним правилам.

Исходники: `Runtime/AgentEngine.LocalVerification.cs`, узкая правка `RunActiveAsync`, `MacOS/MacVerificationSignal.cs` и регистрация обработчика в MacAgentHost. Runtime patch0.3.10 собран против точных уже установленных библиотек0.3.9: сборщики, Contracts, Status и остальные зависимости не заменяются. Меняются только `Sikkerheit.Agent.dll` и entry-version в `Sikkerheit.Agent.deps.json`; добавляется root-only host/DLL-pinned helper `verify-now.sh`. Это лабораторное обновление, не полный PKG/release: receipt исходного PKG остаётся0.3.9, fleetQualified=false. Для массового выпуска нужен отдельный полноценный пакет/приёмка.

Инструменты: `tools/macos/build_verification_patch.py`, `prepare_verification_patch.py`, `install_verification_patch.py`, `verify_now.sh`. Установщик проверяет hostname, ARM64 hardware, root ownership/permissions, старые и новые SHA, все библиотеки и активность службы; ждёт остановки процесса, сохраняет две старые версии файлов в закрытом backup, выполняет атомарную замену и bootstrap прежнего plist. Ошибка старта/дрейф конфигурации или checkInIntervalHours вызывает возврат старых файлов и запуск прежней версии. Ключи, identity/queue/state DB, appsettings, plist и desktop UI не заменяются. Это проверено mock-тестами контроллера; реальный rollback на Mac mini ещё не выполнялся.

Проверки:72 теста на точной DLL-кандидате и библиотеках устройства без пропусков (LocalVerification, настоящий SIGUSR1 собственному тестовому процессу на Mac, EngineHappyPath/Flow, MacEngine, StateMachine);5 тестов установщика (успех, отказ payload до stop, возврат после неудачного старта/изменения интервала, symlink refusal); shell syntax/source text. Все reference DLL побайтно совпали с установленными на Mini. Нормализованное IL-сравнение старой DLL:690прежних методов, ни один не удалён; изменения только ctor AgentEngine, RunActiveAsync и MacAgentHost.Run, добавлены8методов/сгенерированных callbacks. Нормализация убирает служебные номера async/closure/cache и имя-hash generated regex, а не инструкции. Обычный SSH-пользователь получает `root_required`/exit20 до сигнала; безопасный kill0 root-процессу отвергнут ОС. Это не живая приёмка Atera/root-службы.

Приватные артефакты: `.dev/quick-verification-20261027/`. Текущий кандидат — `candidate2`, DLL SHA `d87a025cc3a19da2c5a8097999d8d44a02c27702f7365b20a8ddf81d2063f14a`, deps SHA `f38518074843c8856cb1a8ee1d02d535f66f8c8a2a72d5d854a842be848139bc`. Актуальные6файлов размещены в закрытом пользовательском staging Mini; все SHA проверены. Профиль, точный путь и pinned команда установки — `stage2/stage.json`; использовать именно stage2, прежний stage устарел. Инструкция запуска после установки:

```sh
/bin/sh '/Library/Application Support/Sikkerheit/Agent/verify-now.sh'
```

Helper отказывает неверному host/build/version, нерутовому пользователю, неактивному агенту или несовпадению PID со службой. Ждёт до90секунд нового local lastCheckInAt/lastScanAt; его exit0 подтверждает локальный сбор, **не оценку pass на сервере**. Повторять не чаще минуты. При offline/backoff/задержке возможен exit27; не подменять этим состояние проверки. Подтверждение результата остаётся в Sikkerheit.

После восстановления входа: открыть в Chrome именно Atera Mac mini, проверить текущую DLL0.3.9/хэши, выполнить pinned установку из stage2 через root Terminal. Затем зафиксировать время/lastCheckInAt/lastScanAt/PID и вызвать helper через Atera. Доказать внеочередной check-in и новый подписанный scan_batch/observation/MAC-003 pass при прежних deviceId/key/policy1; проверить portal Last observed, прежний1hинтервал и baseline/cutoff. Не выключать firewall ради повторной демонстрации: он уже исправлен, достаточно свежего подтверждения. Отчёт, M365-003, Entra, принятый baseline и срок пилота этим не меняются. Сохранён hash baseline защищённых исходников; на VPS/в Entra в рамках подготовки записей не было.
