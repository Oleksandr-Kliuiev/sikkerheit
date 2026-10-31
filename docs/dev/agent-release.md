# Процесс выпуска агента

Ограниченный внутренний пилот может использовать [отдельную четырёхчасовую приёмку](pilot-expansion.md#приёмка-без-семи-суток). Это отдельная область допуска; требования полного выпуска ниже сохраняются.

Состояние: 2026-10-18, исходники 0.3.3. Упаковка не требует WiX, OSMF, платной лицензии или Azure. Сборку выполняют Windows Installer COM API и встроенный `makecab.exe`; код авторинга находится в `src/Agent/Installer/Native/` и сопровождается проектом. Поддержка компонентов Windows не означает сертификацию нашего MSI компанией Microsoft. WiX 5 больше не входит в активный конвейер; `Package.wxs` оставлен только как исторический эталон совместимости.

Первичные источники: [makecab для Windows 11](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/makecab), [Windows Installer database](https://learn.microsoft.com/en-us/windows/win32/msi/using-the-installer-database), [64-битные пакеты](https://learn.microsoft.com/en-us/windows/win32/msi/64-bit-windows-installer-packages), [MSI ACL](https://learn.microsoft.com/en-us/windows/win32/msi/msilockpermissionsex-table), [отложенные действия и SYSTEM](https://learn.microsoft.com/en-us/windows/win32/msi/custom-action-security). Сверено 2026-10-18. Поддержка ОС и .NET проверяется при каждом выпуске отдельно от выбора упаковщика.

## 1. Лабораторный кандидат без облачных доступов

В чистом checkout на Windows нужны .NET SDK из `global.json`, Windows PowerShell 5.1 для COM-упаковки, Git; publish и кроссплатформенные проверки также работают в PowerShell 7. Производственные зависимости не добавлены. Сборка не требует административных прав; установка требует. Собирать из пути с обычными латинскими именами; CI использует стандартный checkout GitHub.

```powershell
./src/Agent/Installer/build.ps1 -Version 0.3.3 -Manufacturer 'Sikkerheit Lab' -ServerUrl https://127.0.0.1:9 -Architecture arm64
./src/Agent/Installer/build.ps1 -Version 0.3.3 -Manufacturer 'Sikkerheit Lab' -ServerUrl https://127.0.0.1:9 -Architecture x64
```

Результат каждой архитектуры: `src/Agent/Installer/out/<architecture>/Sikkerheit.Agent.msi`, `publish/`, `Sikkerheit.Agent.msi.build.json`. Последний содержит SHA-256 исходного MSI и каждого вложенного файла. MSI включает самодостаточный .NET runtime и нативный SQLite. Собранный MSI проверяет `Native/Test-Msi.ps1`: архитектуру, версию, службу, ACL и транзакционный порядок. Это целевые проверки базы, **не полная ICE-сертификация**.

Ручной GitHub workflow `agent-candidate.yml` собирает обе архитектуры без Azure и отдаёт артефакты с явным именем `unsigned-lab-*`. Workflow подготовлен, его удалённый запуск не выполнялся. Это удобный лабораторный workflow. Для внутреннего выпуска без сертификата используется также `agent-release.yml` с `sign_artifacts=false`: он создаёт проверенный release manifest. Отсутствие подписи больше не вызывает отказ RMM.

Проверки исходников:

```bash
python3 -I tools/rmm/check_installer.py
python3 -I -m unittest discover -s tools/rmm/tests -p 'test_*.py'
python3 -m unittest discover -s tools/windows-lab/tests -v
python3 tools/release/agent_source.py > source.json
```

`agent_source.py` фиксирует содержимое исходников, тестов, упаковщика и лабораторных скриптов; допускает рабочее дерево с изменениями для локальной лаборатории. Воспроизводимость здесь означает закреплённые входы, команды и проверяемые результаты. Побайтовая идентичность MSI не обещается: PackageCode, CAB и подпись могут изменяться; дистрибутив всегда закрепляется собственным SHA-256.

## 2. Проверить установочный цикл на нативной Windows

Подготовить **две различные трёхчастные версии** одинакового издателя и origin; названия в лаборатории: `Sikkerheit.Agent-<version>-<architecture>.msi`, payload — `releases/<version>/publish/`. Результаты каждой версии должны происходить из отдельного publish; просто переименовать один MSI нельзя.

В новой защищённой папке `C:\ProgramData\SikkerheitLabAccess\...` должны лежать оба MSI, оба payload, актуальный `Sikkerheit-Rmm.ps1` и скрипты `Run-MsiLifecycle.ps1`, `Test-MsiLifecycle.ps1`, `MsiLab.Common.ps1`, `LabSsh.Common.ps1`.

```powershell
# Административный PowerShell; тест выполняется одноразовым заданием SYSTEM.
./tools/windows-lab/Run-MsiLifecycle.ps1 -LabRoot C:\ProgramData\SikkerheitLabAccess\native-msi -BaseVersion 0.3.3 -UpgradeVersion 0.3.4 -Architecture arm64
```

Нужна чистая одноразовая Windows: существующий агент или его данные останавливают тест. Проверяется установка → обновление с прокси → одобренное понижение → ошибка 1603 перед завершением транзакции → восстановление старой службы/версии/данных → удаление. Отдельно RMM должен вернуть 31/sha256_mismatch на изменённой копии MSI с pin исходного утверждённого файла; наличие подписи для этого не требуется. Оригинальные пакеты не изменяются. Результат содержит хеши обоих MSI, версии файлов, SYSTEM-only ACL, сохранность SQLite/sequence/DPAPI/CNG и итог очистки. Полное повторение на x64 обязательно; эмуляция x64 в ARM64 этого не подтверждает.

Два фиксированных действия агента принимают только известный verb и требуют SYSTEM. Они задают recovery (три restart по 60 секунд, reset 86400 секунд, включая non-crash failures) и удаляют стандартный каталог данных только при окончательном удалении, исключая `UPGRADINGPRODUCTCODE`. Путь или произвольная команда из свойств MSI им не передаётся. При удалении старого продукта во время обновления его MSI ставит в очередь rollback-действия с фиксированными командами системного sc.exe: они возвращают recovery/flag после восстановления службы. Поэтому обе проверяемые версии должны быть собраны текущим авторингом; более ранние лабораторные пакеты не являются допущенными релизами. Ссылки в родительском каталоге данных отвергаются.

## 3. Внутренний релизный кандидат без обязательной подписи

По решению владельца 2026-10-25 агент распространяется только внутри своей инфраструктуры через RMM компании. Платный сертификат и Artifact Signing не являются условиями выпуска. [Atera описывает загрузку MSI/EXE/PowerShell и запуск от System](https://support.atera.com/hc/en-us/articles/235215188-Create-upload-and-generate-scripts); в этом процессе обязательная сертификация издателя не указана. Реальный запуск через Atera остаётся отдельной проверкой, когда доступ вернётся.

1. Зафиксировать проверенные исходники. `Verify-Release.ps1` отвергает незакоммиченные входы релиза.
2. Выполнить `build.ps1` с нужными версией, архитектурой, изготовителем и HTTPS origin агента. Использовать новую трёхчастную версию при изменении выпуска.
3. Выполнить `tools/rmm/Verify-Release.ps1 -Version <version> -Architecture x64` (либо arm64). Он сверяет payload, native build provenance, исходный и итоговый SHA MSI, версию и архитектуру. Подпись не требуется. `release.json` содержит `distributionScope=internal`, `signaturePolicy=sha256`, точный SHA и sourceCommit; это manifest кандидата, не криптографическая аттестация и не команда массовой установки.
4. Передать проверенные manifest и RMM-скрипт в защищённую библиотеку компании. SHA в задании берётся из этого выпуска; не вычислять ApprovedSha256 из файла, который только что скачан для установки.
5. Провести нативный установочный цикл и [короткую приёмку без семи суток](pilot-expansion.md#приёмка-без-семи-суток) на точном MSI. `verify_pilot_acceptance.py` проверяет четыре часа и fault/lifecycle evidence. Дополнительный `verify_agent_acceptance.py` остаётся проверкой исторического семидневного профиля, но также допускает внутренний неподписанный выпуск; этот длительный профиль не становится условием текущего пилота.
6. В Atera выполнить preflight, установку и сверку доставки v2 на одном лабораторном ПК, подтвердить безопасный канал enrollment key и затем выбранное кольцо. [Шаги Atera](agent-client-preparation.md#готовые-шаги-для-atera). Массовое развёртывание этим изменением не выполняется.

Ручной `agent-release.yml` по умолчанию работает с `sign_artifacts=false`: publish → native MSI → Verify-Release → внутренний кандидат, без входа в Azure и без signing credentials. Доступ к защищённому GitHub environment и обычным build tools остаётся нужен; удалённый запуск workflow пока не подтверждён.

Дополнительный режим `sign_artifacts=true` сохраняет интеграцию Artifact Signing: подпись собственных EXE/DLL до упаковки, подпись MSI после неё, SHA-256/RFC3161 timestamp и проверка точных CN/O. Локальный эквивалент — `Verify-Release.ps1 -RequireAuthenticode -PublisherCommonName <CN> -PublisherOrganization <O> ...`; в RMM для такого дополнительного требования передаются те же параметры. Подписанный артефакт также закрепляется SHA-256. Политики WDAC/AppLocker/антивируса и проверка доверия HTTPS не отключаются.

## 4. Критерии сопровождения

При обновлении SDK/runtime или Windows повторять проверки обеих архитектур, реальное удаление и аварийный откат; изменения стандартных таблиц требуют негативных тестов и проверки произведённой базы. Полную ICE-проверку через официальные инструменты Windows SDK можно добавить как независимую проверку; сейчас она не заявляется выполненной. Сохранять архив исходников/хеши, исходные журналы msiexec, XML тестов и цепочку выбранного профиля приёмки. Подписанные MSI не перепаковывать. После распространения версии любое изменение кода, payload или авторинга требует новой трёхчастной версии; номер уже опубликованного агента повторно не использовать. Замороженный Development Package 0.3.2 не затрагивается этим процессом.

## Windows x64/Atera: подготовка комплекта — 26 октября 2026

Нативный lifecycle допускает `-ServerUrl <HTTPS origin>`: он сверяет ровно этот origin в фактически установленной службе. Это позволяет проверить тот MSI, который подготовлен для Atera, вместо переноса результата с loopback сборки. Без enrollment key агент не выполняет регистрацию; этот тест не закрывает доставку на сервер.

`tools/release/package_atera.py --msi <exact.msi> --build <msi.build.json> --lifecycle <result.json> --source <source.json> --rmm-proof <rmm-native-result.json> --output <new.zip>` создаёт офлайн-комплект подготовки. Обязательны native AMD64/System install/upgrade/downgrade/1603 rollback/uninstall/tampered refusal на том же SHA, сохранность/ACL/recovery и cleanup; при RMM-proof дополнительно сверяются реальный install/uninstall, diagnostic wrapper SHA и refusal online/ошибочному pin. Внутри MSI, минимизированное evidence, RMM/preflight/diagnostic scripts, инструкция, manifest и SHA256SUMS. Секреты, exports, Python и синтетический upgrade MSI не включаются. ZIP воспроизводим для одних входов и не перезаписывает существующий файл.

Это **preparation**, не обход `Verify-Release.ps1`: clean committed inputs, четыре реальных часа, Atera job/device proof, безопасный канал ключа и утверждённый клиентский пилот остаются явными gates. readyForFleetDeployment=false. Frozen Development Package0.3.2 не пересобирается. [Результат/оценка](../reports/2026-10-26-windows-x64-delivery.md).
