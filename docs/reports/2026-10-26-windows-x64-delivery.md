# Windows x64: улучшения, нативные тесты и комплект Atera — 26 октября 2026

## Результат и степень готовности

**Windows-ядро и установочный цикл подтверждены на лаборатории; подготовлен комплект для передачи в Atera. Допуска массового развёртывания пока нет.** Это проверка конкретной Windows10Pro19045/x64, а не всех выпусков Windows или полного коммерческого сервиса. Финальные MSI/SHA и ссылки на комплект приведены ниже.

| Область | Состояние | Что остаётся |
| --- | --- | --- |
| Агент Windows x64, 24 WIN-проверки | Нативные факты и schema validation подтверждены; исходный source/payload закреплены | Windows11x64 и другие конфигурации/оборудование, актуальный runtime после его изменения |
| MSI и RMM | Native install/upgrade/downgrade/1603 rollback/uninstall, сохранность identity/SQLite/DPAPI/CNG, ACL/recovery и hash refusal подтверждены | Clean committed release gate и приёмка конкретного пилотного кольца |
| Установленное ПО и версии | Реальный registry export, общий серверный matcher, проверенный снимок Google/Microsoft, private explicit-ID importer | Каталог остальных продуктов, vendor/channel qualification, реальные связи клиентского парка и production policy |
| Недостающие Windows updates | Команда агента и RMM wrapper; cached повтор на финальном payload | Регулярный серверный сбор/история/findings; WSUS/proxy и другие Windows. Новый online search в этом этапе не выполнялся |
| Мастер паролей Windows x64 | Native ACL/ordinary desktop/hidden console nb/nn/en/cancel/Ctrl+C подтверждены на синтетике | Production упаковка пользовательского runtime, реальные браузерные exports, серверная provenance/history. В MSI службы Python/мастер не включены |
| MFA/2FA и компрометация всех аккаунтов | Универсального достоверного офлайн-результата нет; не показывается фиктивный pass | Интеграции конкретных провайдеров и согласия. Локальный corpus применяется только если пользователь его явно предоставил |
| Доставка Atera | Проверяемый офлайн-комплект, точные pins и реальный System RMM install/uninstall | На стенде нет Atera Agent; нужны реальные customer/device/job, безопасный канал enrollment key, четыре реальных часа и клиентский пилот |
| Весь Sikkerheit | Рабочая инженерная основа для контролируемого пилота; коммерческий запуск условный | Внешние M365 tenants/consent, backup restore, real reporting/service loop и G1/G2/SP04/SP05 по их собственным критериям |

Процент готовности не вычисляется из числа зелёных тестов: недоступная Atera и отсутствие подтверждённого канала ключа блокируют следующий реальный шаг независимо от количества unit tests. Владельцу следует принимать отдельно готовность Windows-ядра, пользовательского аудита и эксплуатации сервиса.

## Изменения исходников

- `Agent/Windows/SoftwareDiagnosticsCommand.cs`, ранний dispatch в `Program.cs`: явный `--diagnose-software` до инициализации службы/identity. Тот же WIN-015 reader, ограниченный source scope, collected/error/unavailable, static error codes и отсутствие выдуманной привязки к устройству.
- `Collectors/Windows/SoftwareInventory.cs`: обе registry views дают architecture=unknown. Запись в WOW6432Node не доказывает разрядность бинарника; в реальном списке Edge зарегистрирован там. Прежний вывод x86 исправлен.
- `tools/atera/import_software.py`: только явные organization/device IDs из проверенного normalized scope, active/identityState=ok, private files, возраст факта сохраняется; один экспорт не становится полным парком. Дальше используется существующий общий C# matcher.
- `tools/rmm/Test-AteraPilotReadiness.ps1 -Offline`: проверка OS/System/точного MSI без внешнего HTTPS; artifact.approved=true возможно при readyForArtifactTest=false. Пропущенная сеть не превращается в успех.
- `tools/rmm/Invoke-AgentDiagnostics.ps1`: Software/UpdatesCached, отдельно UpdatesOnline с явным AllowOnlineSearch. Exact installed EXE SHA/version, System, убраны секреты окружения из child, deadline/own-process-tree termination, static refusal и bounded output. Offline diagnostic не регистрирует/не обновляет агент.
- `tools/windows-lab/{Run-MsiLifecycle,Test-MsiLifecycle,MsiLab.Common}.ps1`: параметр HTTPS ServerUrl позволяет проверить фактический service origin дистрибутива вместо переноса результата с другого loopback MSI.
- `tools/release/package_atera.py`: воспроизводимый preparation ZIP с точным MSI, RMM/preflight/diagnostic scripts, минимизированным native evidence, source snapshot, README, manifest и SHA256SUMS. Блокирует mismatch/неполный native lifecycle/неподтверждённые ACL/cleanup/continuity и неправильный RMM proof. readyForFleetDeployment=false, официальный release gate не обходится.
- `tools/password_audit/windows_{api,session}.py`: для restricting SIDs используется документированный IsTokenRestricted, с fail-closed на ошибке. TokenHasRestrictions не подходит как запрет обычного UAC Limited сеанса и на этой Windows возвращал однобайтовое значение. Elevation/Primary/Medium/LSA/SID/WTS/input desktop/console guards сохранены.
- `tools/password_audit/{qualify_windows,windows_probe}.py`: reproducible owned synthetic qualification; existing trusted SSH, source/archive hashes, официальная подпись portable Python, Limited/Interactive task для уже вошедшего оператора, вывод без секретов, scoped cleanup. Default — только план; автоматического скачивания нет.

## Пользовательский сеанс и ACL

Оператор отдельно разрешил официальный portable Python и подтвердил разблокированный Brukar. Подтверждены session1/Interactive2, Primary Medium S-1-16-8192, elevated=false, native AMD64/Python3.14.5. Проверка System/SSH/Batch/elevated не отключалась; новые пользователи, пароли и desktop ACL не создавались.

Финально **10/10 native ACL tests без пропусков** и **5/5 console cases**: success nb/nn/en, cancel и Ctrl+C. Synthetic username/password/path canaries отсутствуют в console buffer и result; cancel/interrupt не создали result. Проверены private DACL/null/broad grants, hard link/junction, удержание handle от подмены/удаления, existing output preservation, rollback partial batch, redirected child refusal. WriteConsoleInput направлялся только в собственную QA console.

Private evidence: `.dev/windows-x64-readiness-20261026/windows-password-eedc1765e0a049688f1d35223bcfba56/`. Исходники, context, tests, result и cleanup сохранены. Remote task/stage/portable Python удалены. Это подтверждение синтетического механизма, не анализ реальных клиентских секретов и не аттестация всех браузеров.

## Перезагрузка предыдущего стенда

После возврата SSH обнаружена собственная установка теста24октября: совпали owner GUID, MSI hash, product code и installed DLL hash. Сохранены новые postboot evidence и независимо проверены новый boot, автоматический System start, та же installation identity, DPAPI cipher/decrypt, CNG public key/sign и две точные FIFO batch записи. `windows_power_proof.verify` прошёл с независимым sshConnected/tailscaleOnline.

Только после доказательства выполнены старый guarded cleanup и uninstall своего product/key, затем удалены собственная startup task и staging. Исходные журналы сохранены в `.dev/windows-x64-readiness-20261026/power-recovery/`. **В этом этапе не было нового reboot/sleep/logout.** Старый успешный reboot другого SHA не закрывает reboot gate финального MSI.

## Проверки и фактические данные

Native System agent suite: **302 total / 300 passed / 0 failed / 2 skipped**. Пропуски: native Linux provider и прежний отдельный pipeline test, требующий локального backend192.168.32.1:55463. Его отсутствие не скрыто. Реальный WIN collector run: **24 collected / 0 abandoned / 0 schema guard replacements**; collected не означает passed security policy.

Native RMM model suite38/38, payload PE9/9, release verifier8/8. MSI lifecycle: install → synthetic upgrade → downgrade → намеренный1603 после RemoveExistingProducts → восстановление старого продукта → uninstall; identity/sequence/queue marker/DPAPI/CNG сохранены. Неподписанный изменённый MSI отвергнут кодом31; никаких trust/AV exclusions не добавлялось. Отдельно настоящий RMM выполняет install/uninstall и diagnostics; online без разрешающего switch и неверный agent pin отвергаются. Atera execution остаётся false.

Реальный software inventory:31 program entries из machine/loaded users, registry read complete. Все architecture unknown после исправления. По отдельному разрешению прочитаны [Google Version History](https://versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions?pageSize=1) и [Microsoft Edge enterprise metadata](https://edgeupdates.microsoft.com/api/products?view=enterprise). Перед reviewed-any mapping сверено равенство latest stable версий x86/x64/arm64. Chrome155.0.8059.85 старее полученной157.0.8103.15; Edge156.0.4314.42 совпадает с каталогом. Остальные29 продуктов остаются unmapped/unknown, CVE/vendor support не оценивались. Каталог остаётся локальным проверенным снимком, не production policy; обновления не устанавливались.

Cached Windows Update diagnostics возвращают прежнюю найденную Defender definition KB2267602; sourceFreshnessVerified=false, unknown reboot и ограничения источника сохраняются. Единственный онлайн-поиск был ранее отдельно разрешён/выполнен в этапе Windows Update. В этом этапе onlineSearches=0; NVD/установщики/Graph/Atera/VPS не вызывались.

Локально: agent302 total/293passed/9явных platform skips; password107total/87passed/20nativeplatformskips; Atera82/82; release32/32; Windows-lab tooling35/35; RMM Python guards5/5. PowerShell parse5/5, active installer checks, source text и git diff --check проходят. Неуспешные подготовительные attempts сохранены отдельно; они не считаются успешными. Предварительный MSI0.3.4 после исправления архитектуры ПО заменён новым0.3.6;0.3.5/0.3.7 используются только как synthetic upgrade.

## Доставка и оставшиеся условия

Комплект предназначен для внутренней подготовки. Не размещён на внешнем URL, не загружен в Atera и не установлен клиентам. Self-contained MSI может превышать лимит прямой загрузки Atera: используйте согласованный HTTPS download либо защищённый локальный staging с точными pins. Ключ нельзя подставлять в текст/argv/Atera template variables; нужен подтверждённый process environment либо отдельно проверенный защищённый канал.

Перед pilot: зафиксировать проверенные release inputs и пройти Verify-Release; подтвердить Atera job/device и канал ключа на одном согласованном ПК; зарегистрировать изолированное устройство, сверить v2/history/политику; провести четыре реальных часа и обязательные fault/lifecycle сценарии. Реальные browser exports, regular missing-update findings и пользовательский production runtime остаются дальнейшей реализацией, а не скрытыми свойствами MSI службы.

Существующие изменения владельца/других этапов сохранены. Frozen Package0.3.2, manifest/bundle/ZIP/tag, production dependencies, credentials, tenant permissions, VPS и client fleet не менялись. Commit/push/tag/публикация не выполнялись.

## Финальный комплект и очистка

- Версия **0.3.6**, native **win-x64**, self-contained runtime; MSI30 953 472байта.
- MSI SHA-256: `afbada9468b838f3172dcf97f2aec326c3e33447f882a72316732e0551014e19`.
- ZIP SHA-256: `9e963865f34cf8cceb68f7950247f5c0bc1a595aa5906bb958dc5e82ea5caa7b`.
- Frozen native input snapshot: `2d5501541ecdd34227c57e142d0a9ef8f72af132e8d8d5fe96422d5771e19a0f`; production Agent/Contracts source hashes сверены повторно после всех прогонов. Это snapshot исходников, не clean-source release.json.
- [Atera preparation ZIP](/Users/oleksandr/sikkerheit-development/.dev/windows-x64-readiness-20261026/delivery/Sikkerheit-Atera-0.3.6-win-x64.zip), [инструкция](/Users/oleksandr/sikkerheit-development/.dev/windows-x64-readiness-20261026/delivery/review/README.md), [manifest](/Users/oleksandr/sikkerheit-development/.dev/windows-x64-readiness-20261026/delivery/review/atera-manifest.json).

Private final native evidence — `/Users/oleksandr/sikkerheit-development/.dev/windows-x64-readiness-20261026/native-1dde410a0fdd444b868b370204191e8b/`: raw archiveSHA6d99163363a76672df3250bce42f1498c9f0de3120b90ea55a3693aa4f2c2e60; `evidence-normalized/` сохраняет WindowsZIP paths с нормализованными разделителями; XML/исходные msiexec logs/MSI/diagnostics/proofs сохранены. Предыдущие0.3.4 и failed preparation retained как superseded, в доставку не включены.

Независимая финальная очистка подтверждена: **5 своих native/RMM tasks удалены, остаток0; три native stages удалены; agent service/program/data отсутствуют**. Первая cleanup проверка обнаружила оставшиеся задачи из-за PowerShell array-expression в одноразовом контроллере; после точного сопоставления action/path они удалены отдельной проверкой. Не скрывать initial tasksRemoved=false; финальный источник — `tasks-cleanup-independent.json`. Boot, build/UBR, Windows Update policy hash, startup/status sshd/Tailscale/wuauserv/BITS и отсутствие установки совпали с baseline. Старый reboot и оба password stage также очищены. Company/VPS/Atera/клиентские данные не затронуты.
