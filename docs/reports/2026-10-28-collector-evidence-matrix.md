# Поля evidence и границы подтверждения для 67 проверок — 28 октября 2026

Это сверка рабочего каталога 0.3.3, схем и сохранённых свидетельств; живые системы в этом шаге не опрашивались. Список полей — **контракт собранного evidence**, не утверждение, что конкретное поле имело значение: обязательное поле тоже может быть `null`, а `collected` не означает `pass` или полноту. Наборы могут содержать вложенные объекты/массивы; приведены только верхние поля. Для SYS-001…003 указаны входы и основные производные поля, не полный контракт. Идентификаторы лиц, устройств и значения evidence намеренно не публикуются.

Колонка «Сохранённое подтверждение» относится только к названному стенду и времени из источника; это не действующий режим всех клиентов и не независимая сверка каждого поля. Для проверки отображения каждого ID в реальном готовом отчёте доказательства пока нет. Локальный код candidate19 поддерживает информационные разделы WIN/MAC/LIN/M365/SYS при наличии активной пары и сохранённого результата; на VPS candidate16 отдельного информационного SYS-раздела нет. Assessed отображается по результату и состоянию: находки и неопределённые случаи, но не обязательно отдельной подробной строкой для каждого pass; CSV — открытые findings, не реестр всех проверок.

Режимы компании ниже основаны на сохранённом снимке policy v4 27 октября в 13:09 UTC ([протокол](2026-10-27-m365-assessed-activation.md)); шесть M365 active/assessed, 007…012 inactive. В этом снимке среди Windows активен WIN-011. Другая организация с OPTIPLEX и Mini имеет свою политику; её конкретные режимы построчно здесь не подтверждены.

| ID | Источник / default | Поля evidence (обязательные; после `+` опциональные) | Сохранённое подтверждение |
| --- | --- | --- | --- |
| LIN-001 | agent / assessed | `totalBytes`, `freeBytes` | hermes x64 lab: collected; ARM64 и режим организации отдельно |
| LIN-002 | agent / assessed | `enabled`, `coverage`, `technology` | hermes x64 lab: collected; ARM64 и режим организации отдельно |
| LIN-003 | agent / informational | `ufwEnabled`, `firewalldRunning`, `coverage` | hermes x64 lab: collected; ARM64 и режим организации отдельно |
| LIN-004 | agent / informational | `permitRootLogin`, `passwordAuthentication`, `publicKeyAuthentication`, `permitEmptyPasswords`, `maxAuthenticationTries`, `coverage` | hermes x64 lab: collected; ARM64 и режим организации отдельно |
| LIN-005 | agent / informational | `periodicEnabled`, `updatePackageListsDays`, `unattendedUpgradeDays`, `upgradeTimerActive`, `upgradeTimerEnabled` | hermes x64 lab: collected; ARM64 и режим организации отдельно |
| LIN-006 | agent / informational | `apparmorEnabled`, `apparmorEnforcingProfiles`, `selinuxMode` | hermes x64 lab: collected; ARM64 и режим организации отдельно |
| LIN-007 | agent / assessed | `enabled`, `source` | hermes x64 lab: collected; ARM64 и режим организации отдельно |
| LIN-008 | agent / assessed | `enabled`, `source` | hermes x64 lab: collected; ARM64 и режим организации отдельно |
| LIN-009 | agent / informational | `kernelPointerRestriction`, `dmesgRestricted`, `ptraceScope`, `protectedHardlinks`, `protectedSymlinks` | hermes x64 lab: collected; ARM64 и режим организации отдельно |
| LIN-010 | agent / informational | `distributionId`, `versionId`, `kernelRelease`, `architecture` | hermes x64 lab: collected; ARM64 и режим организации отдельно |
| LIN-011 | agent / informational | `count`, `membershipScope`, `sudoGroupPresent`, `wheelGroupPresent` | hermes x64 lab: collected; ARM64 и режим организации отдельно |
| LIN-012 | agent / informational | `auditdRunning`, `journalStorage`, `persistentJournalDirectory`, `coverage` | hermes x64 lab: collected; ARM64 и режим организации отдельно |
| M365-001 | graph / assessed | `accountEnabled`, `userType`, `directorySyncAccount`, `methodKinds` | company: active, assessed; сохранён Graph run |
| M365-002 | graph / assessed | `accountEnabled`, `userType`, `roleTemplateIds`, `assignment`, `methodKinds` + `temporaryRoleTemplateIds` | company: active, assessed; сохранён Graph run |
| M365-003 | graph / assessed | `securityDefaults`, `conditionalAccess`, `mfaPolicies`, `perUserMfa` | company: active, assessed; сохранён Graph run |
| M365-004 | graph / informational | `securityDefaults`, `conditionalAccess`, `legacyBlockPolicies` | company: active, assessed; сохранён Graph run |
| M365-005 | graph / assessed | `globalAdminUserIds`, `disabledGlobalAdminUserIds`, `unresolvedGroupAssignments` + `uncoveredRoleTemplateIds` | company: active, assessed; сохранён Graph run |
| M365-006 | graph / assessed | `permissionGrantPolicies` | company: active, assessed; сохранён Graph run |
| M365-007 | graph / informational | `accountEnabled`, `userType`, `directorySyncAccount`, `lastSuccessfulSignInAt`, `createdAt` | company: inactive; сбор отложен и не реализован, sign_in_activity всегда skipped; assessed запрещён |
| M365-008 | graph / informational | `complete`, `devices` | company: inactive; внешний источник/tenant не квалифицирован |
| M365-009 | graph / informational | `complete`, `devices` | company: inactive; внешний источник/tenant не квалифицирован |
| M365-010 | graph / informational | `createdAt`, `currentScore`, `maxScore` | company: inactive; внешний источник/tenant не квалифицирован |
| M365-011 | graph / informational | `observedAt`, `complete`, `applications` | company: inactive; внешний источник/tenant не квалифицирован |
| M365-012 | graph / informational | `observedAt`, `complete`, `applications` | company: inactive; внешний источник/tenant не квалифицирован |
| MAC-001 | agent / assessed | `totalBytes`, `freeBytes` | Mini/lab: collected; полнота и режим организации отдельно |
| MAC-002 | agent / assessed | `enabled` | Mini/lab: collected; полнота и режим организации отдельно |
| MAC-003 | agent / assessed | `enabled` | Mini/lab: collected; полнота и режим организации отдельно |
| MAC-004 | agent / assessed | `enabled` | Mini/lab: collected; полнота и режим организации отдельно |
| MAC-005 | agent / assessed | `enabled` | Mini/lab: collected; полнота и режим организации отдельно |
| MAC-006 | agent / informational | `automaticCheckEnabled`, `automaticDownloadEnabled`, `criticalUpdateInstallEnabled` | Mini/lab: collected; полнота и режим организации отдельно |
| MAC-007 | agent / informational | `count`, `membershipScope` | Mini/lab: collected; полнота и режим организации отдельно |
| MAC-008 | agent / informational | `productVersion`, `buildVersion`, `architecture` | Mini/lab: collected; полнота и режим организации отдельно |
| MAC-009 | agent / informational | `scope`, `passwordRequired`, `passwordDelaySeconds`, `maxDisplayIdleSeconds`, `screenSaverIdleSeconds`, `powerProfilesComplete` | Mini/lab: collected; полнота и режим организации отдельно |
| MAC-010 | agent / informational | `configurationVersion`, `configurationInstalledAt`, `payloadVersion`, `payloadInstalledAt`, `automaticSecurityUpdatesEnabled` + `configurationBundleVersion`, `payloadBundleVersion` | Mini и MacBook: saved native probes с bundle fields; передача этих полей установленной службой не подтверждена |
| SYS-001 | server / informational | lastFullScanAt, lastSeenAt | серверный расчёт; live входы и отдельная строка отчёта не подтверждены |
| SYS-002 | server / assessed | WIN-011 + OS support catalog → product, family, displayVersion, build, architecture, servicingEndsAt | Windows-only расчёт; live применимость/отчёт отдельно |
| SYS-003 | server / assessed | WIN-011 + release catalog + qualification → branchBuild, ubr, deviceSecurityMonth, expectedSecurityMonth, monthsBehind, missingKb, verifiedThroughMonth | Windows-only расчёт; live применимость/отчёт отдельно |
| SYS-004 | server / informational | atera, agent, intune, defender, unmatchedAgentCount, ambiguousBindings, devices; excludedDevices (опционально) | серверный расчёт; live входы и отдельная строка отчёта не подтверждены |
| SYS-005 | server / informational | provider, observedAt, complete, workloads (backup, retention, immutable) | серверный расчёт; live входы и отдельная строка отчёта не подтверждены |
| SYS-006 | server / informational | provider, observedAt, complete, workloads (lastRestoreTestAt, lastRestoreTestResult) | серверный расчёт; live входы и отдельная строка отчёта не подтверждены |
| SYS-007 | server / informational | tenantId, observedAt, complete, mailboxes (forwardingExternal, externalInboxRules, suspiciousInboxRules) | серверный расчёт; live входы и отдельная строка отчёта не подтверждены |
| SYS-008 | server / informational | tenantId, observedAt, complete, smtpAuthDisabled, mailboxes (smtpAuthDisabled) | серверный расчёт; live входы и отдельная строка отчёта не подтверждены |
| SYS-009 | server / informational | tenantId, observedAt, complete, domains (spf, dkim, dmarc) | серверный расчёт; live входы и отдельная строка отчёта не подтверждены |
| WIN-001 | agent / assessed | `totalBytes`, `freeBytes` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-002 | agent / assessed | `volumeStatus`, `protectionStatus`, `encryptionPercentage` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-003 | agent / informational | `products`, `defender` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-004 | agent / assessed | `signatureLastUpdatedAt` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-005 | agent / assessed | `domainEnabled`, `privateEnabled`, `publicEnabled`, `firewallProducts` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-006 | agent / informational | `lastSearchSuccessAt`, `lastInstallSuccessAt`, `wsusConfigured` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-007 | agent / assessed | `rebootRequired`, `lastBootAt` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-008 | agent / informational | `members`, `membershipScope` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-009 | agent / assessed | `enabled`, `platform` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-010 | agent / informational | `joinType`, `tenantId`, `entraDeviceId` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-011 | agent / informational | `editionId`, `displayVersion`, `build`, `ubr`, `architecture` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-012 | agent / informational | `present`, `enabled`, `activated`, `specVersion` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-013 | agent / informational | `rdpEnabled`, `nlaRequired` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-014 | agent / informational | `smb1ServerEnabled` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-015 | agent / informational | `products`, `complete`, `scope` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-016 | agent / informational | `inventoryCheckId` | OPTIPLEX: collected; требуется серверный каталог и сопоставление ПО |
| WIN-017 | agent / informational | `tamperProtected`, `cloudProtection`, `blockAtFirstSeen`, `puaProtection`, `exclusionCount`, `asrRules` | OPTIPLEX: saved collected; exclusionCount=null, остальные пять верхних полей non-null; полнота ASR и текущий режим отдельно |
| WIN-018 | agent / informational | `inactivitySeconds`, `uacEnabled`, `minimumPasswordLength`, `lockoutThreshold`, `scope` | OPTIPLEX: 5 полей сохранённого агентского batch совпали с предыдущим probe; актуальность и отчёт отдельно |
| WIN-019 | agent / informational | `subcategories`, `complete` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-020 | agent / informational | `accounts`, `complete` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-021 | agent / informational | `policySource`, `backupDirectory`, `passwordAgeDays`, `lastBackupAt`, `backupEventId` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-022 | agent / informational | `vbsRunning`, `hvciRunning`, `credentialGuardRunning` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-023 | agent / informational | `smb1ClientEnabled`, `services` | OPTIPLEX: collected; режим организации и поля отдельно |
| WIN-024 | agent / informational | `scope`, `rulesInspected`, `broadManagementAllowCount`, `unresolvedRuleCount`, `complete` | OPTIPLEX: collected; режим организации и поля отдельно |

## Company M365: сверка сохранённого черновика

Локально повторно прочитаны сохранённые `recalc-after-fresh.json` и `draft-report.private.json` от 27 октября, без обращения к Graph/VPS. Черновик с policy v4 охватывает 25 октября 23:00 — 27 октября 13:02 UTC; это не завершённый недельный отчёт. Агрегаты результатов каждой из шести проверок в snapshot совпали с сохранённой выборкой после контрольного сбора; сравнение не сверяет строки по идентичности или evidence каждого пользователя. Проверено наличие буквального ID в трёх HTML; отсутствие ID для pass не означает отсутствие пары в coverage.

| ID | Результаты в snapshot | Открытые находки | ID в HTML nb/nn/en |
| --- | --- | --- | --- |
| M365-001 | 5 fail, 6 pass, 41 not applicable | 5 | Да |
| M365-002 | 2 fail, 3 pass, 2 not applicable | 2 | Да |
| M365-003 | 1 unknown | 0 | Да, раздел неопределённости |
| M365-004 | 1 pass | 0 | Нет отдельного ID |
| M365-005 | 1 fail | 1 | Да |
| M365-006 | 1 pass | 0 | Нет отдельного ID |

Видимость буквального ID не доказывает корректность всех формулировок и не является проверкой готового отчёта. Переиспользуемый локальный [агрегатор](../../tools/pilot/audit_saved_m365_coverage.py) выводит только результаты и счётчики, не имена/evidence; отдельный тест проверяет отсутствие идентификатора и отказ считать два пустых набора совпадением. Текущую политику других организаций, реальный недельный отчёт и отдельное значение каждой пары эта сверка не устанавливает.

## Company M365: готовый W43 и исходные факты

Повторно сверены локальные сохранённые файлы фактического ready-отчёта W43 и выборки его исходных фактов, без нового обращения к Graph/VPS. Период 18 октября 22:00 — 25 октября 23:00 UTC; HTML на nb, SHA-256 совпадает с сохранённым hash. Coverage относится к policy v2, все шесть M365 проверок были informational, поэтому результаты нельзя смешивать с более поздним assessed v4.

| ID | Исходные collected facts | Детали snapshot | ID в HTML |
| --- | --- | --- | --- |
| M365-001 | 52 | 52 | Да |
| M365-002 | 7 | 7 | Да |
| M365-003 | 1 | 1 | Да |
| M365-004 | 1 | 1 | Да |
| M365-005 | 1 | 1 | Да |
| M365-006 | 1 | 1 | Да |

Для каждого ID наборы subject type/key и времени observation совпали между выборкой и деталями snapshot; идентификаторы и фактическое evidence не выводились. Это подтверждает связь сохранённых 63 строк с готовым отчётом для одного исторического периода и одной политики, не точность всех значений evidence или текущее состояние. Сравнение сохраняется в воспроизводимом локальном [агрегаторе](../../tools/pilot/audit_saved_weekly_coverage.py), два focused unit tests для обоих агрегаторов прошли, включая проверку недопустимости пустого совпадения и отсутствия имени в выводе.

## Company W43: неполные серверные источники

В том же сохранённом готовом W43 для каждого SYS-004…009 есть по одной informational паре в coverage и по одному `partial_data` в unavailable; буквальные ID присутствуют в nb HTML. При этом отдельных записей в `informationalChecks` нет. Следовательно, отчёт уже показывал отсутствие полных данных в разделе неопределённости, но не содержал отдельного информационного блока с деталями этих шести проверок. Это уточняет формулировку о пробеле candidate16: не следует понимать её как полное отсутствие IDs в HTML. Значения клиентских backup/mail/Atera источников этим не подтверждаются.

Локальный агрегатор W43 дополнен подсчётом SYS-004…009; оба focused unit tests прошли. Другой найденный сохранённый W40 был до появления данных и не содержит coverage pairs, поэтому не подтверждает Windows/macOS/Linux отчёт.

## MAC-010: сохранённые native probes

Сверены уже сохранённые локальные private результаты отдельных probes Mini и MacBook от 28 октября; новый запуск или запрос не выполнялся. Оба сообщили collected, две receipt-версии и даты отсутствовали, настройка автоматических security updates — true, оба optional bundle fields присутствовали. Значения probes совпадают с ранее записанными значениями последних событий установки двух семейств в Atera/InstallHistory (5368 и 170); это сопоставление источников, а не доказательство актуальности защиты. Для Mini evidence указывает `agentUnchanged=true` и `privileged=false`.

Эти результаты получены отдельным новым collector probe. Они не доказывают, что установленная служба отправила bundle fields на сервер, что данные Mini свежие сейчас или что другие устройства покрыты. [Исходный протокол](../dev/atera-responsibility-plan.md) описывает границы версии файлов; [Atera inventory](../dev/atera-inventory.md) отдельно ограничивает значение истории установок.

## OPTIPLEX WIN-018: сохранённый probe и серверный batch

Сверены два локальных private артефакта от 28 октября: отдельный native probe и последующий принятый полный batch sequence 4 с policy v1. Все пять полей WIN-018 присутствуют в серверном evidence, не null и совпадают с предыдущим probe; серверный `source=agent`, `collectionStatus=collected`. Отдельный сохранённый read-only registry read подтверждает для `inactivitySeconds` доступный ключ без значения и результат 0. Probe и batch используют один collector, поэтому совпадение остальных полей не является независимой проверкой правильности их системных источников. Между двумя наблюдениями настройки могли измениться; значения других полей здесь не публикуются.

Сверка не опрашивала устройство или сервер и не подтверждает актуальную политику, поведение блокировки экрана или попадание в готовый клиентский отчёт. [Локальный агрегатор](../../tools/pilot/audit_saved_win018.py) выводит только наличие/null/совпадение и безопасные batch metadata; focused unit test проверяет отсутствие значений в выводе и отказ принимать неизвестный source.

## OPTIPLEX WIN-017: скрытые исключения

В сохранённой серверной проекции WIN-017 от 27 октября 19:10 UTC `collectionStatus=collected`, все шесть верхних полей присутствуют: `exclusionCount=null`, остальные пять не null. Непустое или non-null `asrRules` само по себе не подтверждает полноту его элементов. Позднейший сохранённый probe 28 октября получил успешное чтение WMI и Defender cmdlet, четыре массива исключений были null, `HideExclusionsFromLocalUsers=true`. Это согласуется с неизвестным счётчиком, но наблюдения сделаны в разное время и не доказывают наличие или отсутствие исключений. Содержимое исключений не запрашивалось и не выводится.

Сверка выполнялась только по локальным сохранённым файлам; свежий опрос, изменение Defender и проверка клиентского отчёта не выполнялись. [Агрегатор](../../tools/pilot/audit_saved_win017.py) выводит только наличие/null и счётчики скрытых массивов; focused test проверяет, что содержимое evidence не раскрывается и неоднозначное устройство отклоняется.

## OPTIPLEX: 24 Windows evidence на дату сохранённого снимка

Проверен сохранённый серверный полный batch sequence 2, завершённый 27 октября 19:10 UTC, policy v1. У всех 24 WIN ID указан `collected`; список исходных ключей содержит все обязательные верхнеуровневые поля. **23 evidence** проверены стандартным JSON Schema validator, ошибок нет. Для WIN-015 сохранённый локально снимок намеренно заменяет список программ счётчиком: наличие исходного ключа `products` подтверждено метаданными, но содержимое и полная схема WIN-015 этой сверкой не проверены. `collected` и отсутствие ошибок не означают pass, полноту вложенных источников или актуальность сегодня.

| ID | Верхнеуровневые обязательные поля со значением null в этом снимке |
| --- | --- |
| WIN-010 | `tenantId`, `entraDeviceId` |
| WIN-017 | `exclusionCount` |
| WIN-018 | `inactivitySeconds` — в этом старом batch до исправления; позднее проверенный batch sequence 4 содержит 0 |
| WIN-021 | `passwordAgeDays`, `lastBackupAt`, `backupEventId` |
| WIN-001…009, WIN-011…014, WIN-016, WIN-019…020, WIN-022…024 | Нет null на верхнем уровне; вложенные null/состав не проверялись отдельно |
| WIN-015 | Локально сокращён; null внутри списка программ не проверялся |

[Локальный агрегатор](../../tools/pilot/audit_saved_windows_fields.py) использует существующий временный `jsonschema`, выводит только имена полей/счётчики; focused test проверяет, что сокращённый WIN-015 не считается валидированным, ошибки схемы и null различаются, значения evidence не выводятся. Устройство и сервер повторно не опрашивались; готовый клиентский отчёт и текущая проекция не проверены.

## Mini и MacBook: сохранённые 10 MAC evidence

Сверены два сохранённых серверных пакета 27 октября: Mini завершён в 22:23 UTC, второй Mac — в 19:28 UTC, оба с policy v1. Для каждого MAC-001…010 указан collected, все обязательные верхнеуровневые поля присутствуют и все **20 evidence** прошли стандартную проверку соответствующего JSON Schema. Это не проверка актуальности, правильности системного источника или оценки pass.

| Поле со значением null | Mini | Второй Mac |
| --- | --- | --- |
| MAC-006 `automaticCheckEnabled` | null | null |
| MAC-009 `passwordDelaySeconds`, `screenSaverIdleSeconds` | null | не null |
| MAC-010 версии и даты двух receipts | все четыре null | все четыре null |

Для остальных MAC ID обязательные верхние поля в обоих снимках не null; внутреннюю полноту отдельных массивов эта таблица не утверждает. Optional `configurationBundleVersion` и `payloadBundleVersion` отсутствуют в обоих сохранённых пакетах службы: отдельные позднейшие probes с этими полями не заменяют серверную доставку. Сверка выполнена без повторного опроса устройств; готовый клиентский отчёт и текущие значения не проверялись.

[Локальный агрегатор](../../tools/pilot/audit_saved_macos_fields.py) использует имеющийся временный `jsonschema` и выводит только статусы/имена полей; focused test проверяет отсутствие частных значений и отказ при неоднозначном наборе устройств. Оба теста Windows/macOS агрегаторов прошли.

## hermes: сохранённые 12 LIN evidence

Дополнительно сверена сохранённая лабораторная policy v2: все LIN-001…012 перечислены активными и имеют режим informational. В той же сохранённой выборке **36 assessment rows** (по три на ID) также informational с `result=null`. В сохранённой проекции этих assessment rows нет ссылок на конкретный batch/observation, поэтому совпадение количества не доказывает отдельную привязку каждой оценки к выбранному sequence 2; результаты не являются pass/fail. Проверка относится к лабораторной policy hermes, а не A Dale или другим организациям. Локальный агрегатор дополнен проверкой режима; focused test прошёл.

В сохранённой серверной выборке `fresh-second.json` выбран последний по времени получения batch: sequence 2, policy v2, 25 октября 07:03 UTC. Все LIN-001…012 имеют `collected`, обязательные верхнеуровневые поля присутствуют, **12/12 evidence** прошли стандартную JSON Schema проверку. Это пакет конкретного лабораторного устройства, не текущее состояние hermes и не проверка всех клиентов.

| ID | Верхнеуровневые обязательные поля со значением null |
| --- | --- |
| LIN-003 | `firewalldRunning` |
| LIN-005 | `periodicEnabled`, `updatePackageListsDays`, `unattendedUpgradeDays` |
| LIN-012 | `auditdRunning` |
| LIN-001…002, LIN-004, LIN-006…011 | Нет null на верхнем уровне |

Значения `null` не означают false; `collected` и schema-valid не доказывают соответствие политике или полноту вложенных источников. Устройство не опрашивалось повторно, готовый клиентский отчёт для этого пакета не сверялся. [Локальный агрегатор](../../tools/pilot/audit_saved_linux_fields.py) использует существующий `jsonschema`, не выводит evidence и отказывает при неоднозначном последнем batch; три focused tests Linux/macOS/Windows агрегаторов прошли.

## Company M365: структура 63 сохранённых W43 evidence

Сохранённая выборка исходных фактов W43 для M365-001…006 сопоставлена с текущими evidence-схемами через стандартный JSON Schema validator: все **63 evidence** прошли, обязательные верхнеуровневые ключи присутствуют. Проверялись структура и ограничения вложенных значений, не корректность самих ответов Graph или текущее состояние.

| ID | Количество | Обязательные верхнеуровневые поля null |
| --- | --- | --- |
| M365-001 | 52 | `methodKinds`: 41; `userType`: 3 |
| M365-002 | 7 | `userType`: 2 |
| M365-003…006 | по 1 | Нет |

В сохранённом W43 все указанные null-пары относились к informational coverage; сам `null` не означает, что метода нет или проверка пройдена. Период W43 и policy v2 предшествуют assessed v4. [Локальный агрегатор](../../tools/pilot/audit_saved_m365_fields.py) использует имеющийся временный `jsonschema` и выводит только счётчики/имена полей; focused test проверяет различие missing/null/ошибки и отсутствие персональных значений в выводе. Graph и VPS повторно не опрашивались.

## A Dale: сохранённая policy v1 и режимы устройств

Сохранённый read-only снимок 27 октября 23:26 UTC содержит policy v1 и три batch той же версии: OPTIPLEX с 24 WIN observations, Mini и второй Mac с 10 MAC observations каждый. Все 44 observations в этих снимках имеют `collected`; это не означает pass или отсутствие null. Режимы ниже относятся к данной организации и моменту снимка, не ко всем клиентам.

| Группа | Активные assessed | Активные informational | Не активны |
| --- | --- | --- | --- |
| Windows | WIN-001, 002, 004, 005, 007, 009 — 6 | WIN-003, 006, 008, 010…024 — 18 | Нет |
| macOS | MAC-001…005 — 5 | MAC-006…010 — 5 | Нет |
| Linux | Нет | Нет | LIN-001…012 |
| M365 | M365-001, 002, 003, 005, 006 — 5 | M365-004 и M365-007 — 2 | M365-008…012 |

Отдельно важно: M365-007 перечислена активной в этой сохранённой policy, но её сбор `sign_in_activity` отложен и всегда skipped. Само наличие ID в policy не означает, что проверка собирается или даёт результат. Наличие tenant connection и результат M365 этой организации этим снимком не подтверждены. В policy у SYS-002/003 режим assessed, у остальных SYS информационный; серверные правила производные, поэтому отсутствие SYS ID в `activeCheckIds` нельзя трактовать как отключение.

[Локальный агрегатор](../../tools/pilot/audit_saved_adale_policy.py) выводит режим каждого из 67 ID и только псевдонимы трёх устройств; focused test проверяет, что SYS не ошибочно помечается выключенной, а данные устройства не раскрываются. Никаких новых опросов и изменений policy не было. Актуальные режимы и отображение в готовом отчёте остаются открыты.

## Источники и ограничения

- Каталог: [check-catalog.json](../../development-package/specs/check-catalog.json); контракт полей: [агент](../../development-package/specs/observation.schema.json), [Graph](../../development-package/specs/graph-observation.schema.json), [assurance inputs](../../development-package/scripts/contract_assurance.py). Для значений `null`, вложенных структур и причин недоступности требуется проверять полную схему.
- Реализация: [Windows](../../src/Agent/Sikkerheit.Agent.Collectors/Collectors.cs), [Windows 015–024](../../src/Agent/Sikkerheit.Agent.Collectors/Windows/WindowsSecurityFactsReader.cs), [macOS](../../src/Agent/Sikkerheit.Agent.Collectors/MacOS/MacCollectors.cs), [Linux](../../src/Agent/Sikkerheit.Agent.Collectors/Linux/LinuxCollectors.cs), [Graph](../../src/Sikkerheit.Host/M365/M365Collector.cs), [server device](../../src/Sikkerheit.Host/Assessment/ServerChecks.cs), [server assurance](../../src/Sikkerheit.Host/Assessment/OrganizationAssuranceInputs.cs).
- Сохранённые результаты: [OPTIPLEX](../dev/atera-responsibility-plan.md), [macOS v2](2026-10-24-macos-v2-vps-backend.md), [Linux v2](2026-10-25-linux-hermes-v2-vps.md), [company M365](2026-10-27-m365-assessed-activation.md), [SYS локальный отчёт](2026-10-28-sys-informational-report.md). Результаты macOS и Linux относятся к конкретным лабораторным запускам, не доказывают содержимое каждой строки текущей клиентской проекции.
- Точный локальный тракт отчёта: [InformationalReportData](../../src/Sikkerheit.Host/Reports/InformationalReportData.cs), [HTML](../../src/Sikkerheit.Host/Reports/ReportHtml.cs), [поля Windows/macOS](../../src/Sikkerheit.Host/Reports/NativeReportFacts.cs), [поля Linux](../../src/Sikkerheit.Host/Reports/LinuxReportFacts.cs). Они отображают лишь разрешённое подмножество evidence; Graph и SYS в `NativeReportFacts` не получают такой детализации.

Открыто: отдельное подтверждение режимов A Dale/устройств и сохранённых значений (с учётом null), проверка каждой строки в реальных отчётах и принятие server candidate19 в согласованной среде. Такой аудит без этих шагов не закрывает пункт 1 плана.

## Локальный сквозной путь Linux в отчёт

В [интеграционном тесте](../../tests/Sikkerheit.IntegrationTests/NativeInformationReportTests.cs) синтетический Linux-агент регистрируется и отправляет контрактный пример всех LIN-001…012; после обработки и сохранения в PostgreSQL формируется weekly snapshot и HTML на nb, nn и en. Для каждого ID проверены наличие строки, непустые факты и локализованный заголовок; отдельно проверены размер свободного места, различие true/false/null, отсутствие оценки у informational и неизменность сохранённого отчёта при повторной выдаче. Тест использует изолированную временную БД и не подключается к Graph. По усиленному тесту **3/3**, ранее весь класс **8/8**, без пропусков.

Этот первый прогон подтвердил рабочий исходный код на синтетическом контрактном примере; реальный отчёт клиента и реальный сбор Linux он не проверял.

Повтор на точных DLL локального candidate20: **3/3**, без пропусков. Текущий интеграционный runner скопирован в отдельный каталог, Host и Contracts заменены опубликованными DLL; их SHA-256 сверены также с `/app` в самом локальном образе candidate20. Тест использовал временную PostgreSQL и синтетический Linux batch, а не запущенный целиком VPS image или реальный клиентский отчёт. Значения evidence других ID, живые политики и приёмка остаются открытыми.

## Отсутствующие источники SYS-004…009

Новый integration test запускает штатный assurance worker для синтетической организации без настроенных источников. Для каждого из шести ID в PostgreSQL подтверждены `unavailable`, `partial_data` и отсутствие evidence; weekly snapshot/HTML содержит соответствующий заголовок и объяснение неполноты, а информационный coverage не выдаёт результат pass/fail. Тест прошёл на рабочих исходниках и отдельно на точных Host/Contracts DLL candidate20, по 1/1 без пропусков; PostgreSQL была временной. Первая версия теста ошибочно ожидала в английском объяснении слово `unavailable`; фактическое сообщение говорит о неполных данных, проверка исправлена и повторена.

Этот сценарий не доказывает обработку конкретных частичных snapshot, наличия реального backup/mail/Atera или их фактических значений в отчёте. Внешние источники не подключались; candidate20 на VPS не устанавливался.

## Неполный backup snapshot: SYS-005 и SYS-006

Добавлен сквозной synthetic test снимка `complete=false` с успешными отдельными backup и restore событиями. Worker принимает данные как `collected`, но обе проверки сохраняют `partial_data`: в assessed режиме результат `unknown`, в informational режиме результат отсутствует и weekly отчёт объясняет неполноту. Проверяются запись evidence и assessments в PostgreSQL и coverage отчёта. Оба режима прошли **2/2** на рабочих DLL и **2/2** на точных DLL candidate20, без пропусков. Это один вид частичного backup snapshot; фактическое состояние резервных копий и остальные частичные источники не проверены.

## Неполный Atera inventory: SYS-004

Синтетический inventory с `complete=false` и одним несопоставленным устройством прошёл worker → PostgreSQL → weekly coverage. Evidence сохраняет и неполноту списка, и `unmapped` для устройства; в assessed режиме оценка `unknown`/`partial_data`, не pass и не окончательный fail. Тест прошёл 1/1 на рабочих DLL и 1/1 на точных DLL candidate20 с временной PostgreSQL. Это не запрос реальной Atera, не проверка полного парка или других причин неполноты.

## Пустой список служб WIN-023

Image `3294bb91…48f046f` прошёл повторный synthetic 0013→0014 rehearsal и Testing runtime smoke: сохранены прежние hashes и две организации, FORCE RLS и четыре политики ESU, повтор миграции не изменил реестр; API после dev-login отвечает, без сессии возвращает 401. На точных DLL также **9/9** integration `PatchQualificationFlowTests`/`DeviceCheckReviewTests`. Контейнеры и internal network удалены; доказательство `.dev/xprotect-label-candidate-20261028/runtime-results.json`. Проверка не подтверждает VPS readiness, production конфигурацию или безопасный rollback.

Подготовлен локальный image с уточнёнными receipt/bundle подписями: `sikkerheit-vps:xprotect-label-20261028-local`, SHA-256 `3294bb916dfcc04812024efaf91e87a02467d62909b59c27665b13bf848f046f`. В отдельном source snapshot относительно image `f39d5c14…` изменён один `NativeReportTexts.cs`; publish `--no-restore`, из 109 файлов `/app` отличаются только Host/Contracts DLL и PDB, настройки и базовые слои совпали. На точных DLL нового image прошли **410/410 unit** и **13/13** synthetic report integration. Это локальная сборка, не развёртывание; полный VPS runtime, актуальные клиентские отчёты и безопасный откат не проверены.

Уточнены подписи локального отчёта MAC-010: версии receipts теперь названы отдельно от bundle versions, чтобы два источника не выглядели одним показателем. Ранее сохранённая история установок Atera не подставляется вместо текущего bundle evidence и не доказывает актуальную защиту. **6/6 unit** и **3/3** synthetic mixed-report integration на рабочих DLL прошли на трёх языках. Предыдущий image `f39d5c14…167a740` содержит bundle facts, но не это уточнение подписей; VPS и Mini не изменялись.

Точный image `f39d5c14…167a740` повторно прошёл synthetic rehearsal candidate22/0013 → новый image/0014: прежние 13 hashes и две организации с политиками сохранены, две таблицы добавлены, ESU FORCE RLS и 4 политики подтверждены, повтор миграции не изменил реестр. После этого image запущен в Testing с jobs/browser refresh off: health, dev-login, список организаций, me и пустой Windows releases — 200; без сессии организации — 401. Временные контейнеры и internal network удалены; сценарий и агрегат `.dev/xprotect-combined-candidate-20261028/runtime_probe.py` и `runtime-results.json`. Это не VPS профиль/readiness, не миграция реальной базы и не rollback.

На точных DLL нового image `f39d5c14…167a740` дополнительно прошли **17/17** M365 integration (synthetic Graph/Defender, временная PostgreSQL) и **4/4** opt-in native security/pipeline replay сохранённых Windows/macOS snapshots 23 октября. Факты снимков остаются приватными; свежий сбор на устройствах, реальные tenant и отложенная M365-007 не проверялись.

Для image `f39d5c14…167a740` полный unit runner на точных Host/Contracts DLL прошёл **410/410 без пропусков**; `PatchQualificationFlowTests` и `DeviceCheckReviewTests` на тех же DLL — **9/9** с synthetic PostgreSQL. Это дополняет 13 отчётных integration tests; live VPS, реальные устройства и безопасный rollback этим не проверялись.

Подготовлен отдельный локальный image `sikkerheit-vps:xprotect-report-20261028-local`, SHA-256 `f39d5c1480c87b64a75da5789630b9491b82dbfc1f5047460de541dfd167a740`: из изолированного снимка combined candidate изменены только два source файла `NativeReportFacts.cs`/`NativeReportTexts.cs`, publish выполнен `--no-restore`. Относительно прежнего image проверены 109 файлов `/app`: отличаются только Host/Contracts DLL и PDB; runtime config и базовые слои совпадают. Внутри image DLL имеют mode 0444 и root ownership. На точных DLL нового image прошли **13/13** `NativeInformationReportTests` и `MonthlyReportFlowTests` с synthetic PostgreSQL, включая значения bundle в HTML на трёх языках. Первая попытка сборки образа использовала неверную ссылку `FROM sha256:...` и была остановлена при попытке Docker разрешить её как registry; повтор на локальном теге потребовал явного amd64 и прав файлов без BuildKit, затем прошёл. Образ лабораторный, без установки; миграция/rollback, полный runtime и реальный отчёт после этого изменения не квалифицированы.

Локально исправлен пробел отображения MAC-010: optional `configurationBundleVersion` и `payloadBundleVersion`, ранее видимые в карточке и сохранённом observation, добавлены в факты новых отчётов с отдельными подписями на nb/nn/en. Старые observations без этих полей не получают дополнительных строк; null показывается как unknown. **6/6 unit** и **3/3 synthetic mixed-report integration** на рабочих DLL прошли; в последнем проверены значения в snapshot и HTML на трёх языках и неизменность уже сформированного отчёта. Первоначальный запуск `dotnet test` не обнаружил тесты из-за несовместимого фильтра; повтор через vstest прошёл. Это изменение не входит в ранее собранный combined image и не установлено на VPS; оно не подтверждает наличие полей в службе Mini.

Усилен mixed native report integration для новых полей: synthetic WIN-024 со значениями inspected=41, broad=2, unresolved=1 проверяется по локализованным фактам snapshot; synthetic MAC-010 со значением configurationVersion=5300 — в фактах отчёта, а optional bundle versions 5368/170 — в сохранённом observation за соответствующий период. Проверка на точных DLL объединённого image прошла **3/3** на nb/nn/en; это synthetic evidence и не утверждение, что bundle versions показаны в HTML или уже установлены на Mini. Снимки native replay 23 октября содержат только WIN-001…023 и MAC-001…008; их успешный replay не подтверждает WIN-024/MAC-009/010.

На точных Host/Contracts DLL объединённого SYS-003/candidate22 image `sha256:275610dafda05bff78a1cce247f783908d0fe18303824cdd5ae2dee4d41131fa` повторно прошли **13/13** интеграционных тестов `NativeInformationReportTests` и `MonthlyReportFlowTests`, без пропусков. В них synthetic Linux и смешанные Windows/macOS данные проходят в локализованные immutable отчёты; проверяются пустой WIN-023, отсутствие/неполнота SYS-источников и отдельный месячный сценарий. SHA библиотек сверены с опубликованным image. Использовалась временная PostgreSQL; это не проверка live устройств, фактического содержимого клиентского отчёта или работающего VPS.

Схема допускает пустой `services`; прежний `NativeReportFacts` выводил для него пустую строку. В рабочих исходниках такой список выводится как локализованное неизвестное значение, а не как подтверждённое отсутствие служб. Новые тесты проверяют nb/nn/en; весь класс `NativeReportFactsTests` прошёл **17/17**, без пропусков, сборка без предупреждений. Изменена только детализация отчёта, сбор/оценка не менялись. Локальный candidate20 и VPS не обновлены и не содержат это исправление; реальный отчёт ещё нужен.

Подготовлен локальный candidate21 поверх точного candidate20: из 469 файлов сохранённого снимка изменён только `Reports/NativeReportFacts.cs`, manifest и базовый image SHA сверены, locked restore использовал локальный кэш и пустой список сетевых источников. Image SHA-256 `de1adec75c0a1d77884ebdb11bf6405e5865146422342db10eface77b79c2eee`. Сравнены 106 файлов `/app`, конфигурация и базовые слои; отличаются только Host/Contracts DLL и PDB. На точных DLL candidate21 прошли 17/17 unit и 12/12 PostgreSQL integration в `NativeInformationReportTests` без пропусков. Это проверка библиотек и синтетических данных, не live развёртывание или приёмка; VPS остаётся на прежнем кандидате. Артефакты `.dev/windows-report-candidate-20261028/`.

Сквозной mixed Windows/macOS тест дополнен валидным `WIN-023 services=[]` и проверкой факта в сохранённом weekly snapshot. На точных DLL candidate21 **3/3 языковых прогона** прошли. Отрицательный контроль на точных DLL candidate20 ожидаемо дал 3/3 отказа: вместо локализованного неизвестного значения была пустая строка. В обоих случаях использованы synthetic batch и временная PostgreSQL; клиентские системы не опрашивались.

## Сопоставление сохранённых режимов политик по всем проверкам

Снимки: компания v4 — 27 октября 2026, 12:54 UTC; A Dale v1 — 27 октября 2026, 23:26 UTC; отдельная лаборатория hermes v2 — пакет от 25 октября 2026, 07:03 UTC. Это исторические конфигурации разных сред, не подтверждение их текущего состояния или фактического сбора. «Оценка» и «инфо» означают включённую проверку в соответствующем режиме; «выкл.» — ID отсутствует в списке активных. В снимке компании 52 из 67 записей настроек; остальные 15 отсутствуют и в списке активных, поэтому помечены «выкл.; нет записи». Это подтверждает отсутствие включения в сохранённой политике, но не устанавливает режим оценки или режим по умолчанию. Для SYS показан сохранённый режим серверного правила: его доступность зависит от источников, а список activeCheckIds не определяет его работу.

\* M365-007 указан в политике, но его сбор отложен и модуль пропускается; включение не доказывает наличие данных. Режимы лаборатории не являются настройками компании или A Dale.

| Проверка | Компания v4 | A Dale v1 | hermes v2 |
|---|---|---|---|
| M365-001 | оценка | оценка | оценка |
| M365-002 | оценка | оценка | оценка |
| M365-003 | оценка | оценка | оценка |
| M365-004 | оценка | инфо | инфо |
| M365-005 | оценка | оценка | оценка |
| M365-006 | оценка | оценка | оценка |
| M365-007 | выкл. | инфо* | инфо* |
| M365-008 | выкл. | выкл. | выкл. |
| M365-009 | выкл. | выкл. | выкл. |
| M365-010 | выкл. | выкл. | выкл. |
| M365-011 | выкл. | выкл. | выкл. |
| M365-012 | выкл. | выкл. | выкл. |
| WIN-001 | выкл. | оценка | оценка |
| WIN-002 | выкл. | оценка | оценка |
| WIN-003 | выкл. | инфо | инфо |
| WIN-004 | выкл. | оценка | оценка |
| WIN-005 | выкл. | оценка | оценка |
| WIN-006 | выкл. | инфо | инфо |
| WIN-007 | выкл. | оценка | оценка |
| WIN-008 | выкл. | инфо | инфо |
| WIN-009 | выкл. | оценка | оценка |
| WIN-010 | выкл. | инфо | инфо |
| WIN-011 | инфо | инфо | инфо |
| WIN-012 | выкл. | инфо | инфо |
| WIN-013 | выкл. | инфо | инфо |
| WIN-014 | выкл. | инфо | инфо |
| WIN-015 | выкл. | инфо | инфо |
| WIN-016 | выкл. | инфо | инфо |
| WIN-017 | выкл. | инфо | инфо |
| WIN-018 | выкл. | инфо | инфо |
| WIN-019 | выкл. | инфо | инфо |
| WIN-020 | выкл. | инфо | инфо |
| WIN-021 | выкл. | инфо | инфо |
| WIN-022 | выкл. | инфо | инфо |
| WIN-023 | выкл. | инфо | инфо |
| WIN-024 | выкл.; нет записи | инфо | инфо |
| MAC-001 | выкл. | оценка | оценка |
| MAC-002 | выкл. | оценка | оценка |
| MAC-003 | выкл. | оценка | оценка |
| MAC-004 | выкл. | оценка | оценка |
| MAC-005 | выкл. | оценка | оценка |
| MAC-006 | выкл. | инфо | инфо |
| MAC-007 | выкл. | инфо | инфо |
| MAC-008 | выкл. | инфо | инфо |
| MAC-009 | выкл.; нет записи | инфо | инфо |
| MAC-010 | выкл.; нет записи | инфо | инфо |
| LIN-001 | выкл.; нет записи | выкл. | инфо |
| LIN-002 | выкл.; нет записи | выкл. | инфо |
| LIN-003 | выкл.; нет записи | выкл. | инфо |
| LIN-004 | выкл.; нет записи | выкл. | инфо |
| LIN-005 | выкл.; нет записи | выкл. | инфо |
| LIN-006 | выкл.; нет записи | выкл. | инфо |
| LIN-007 | выкл.; нет записи | выкл. | инфо |
| LIN-008 | выкл.; нет записи | выкл. | инфо |
| LIN-009 | выкл.; нет записи | выкл. | инфо |
| LIN-010 | выкл.; нет записи | выкл. | инфо |
| LIN-011 | выкл.; нет записи | выкл. | инфо |
| LIN-012 | выкл.; нет записи | выкл. | инфо |
| SYS-001 | сервер: инфо | сервер: инфо | сервер: инфо |
| SYS-002 | сервер: оценка | сервер: оценка | сервер: оценка |
| SYS-003 | сервер: оценка | сервер: оценка | сервер: оценка |
| SYS-004 | сервер: инфо | сервер: инфо | сервер: инфо |
| SYS-005 | сервер: инфо | сервер: инфо | сервер: инфо |
| SYS-006 | сервер: инфо | сервер: инфо | сервер: инфо |
| SYS-007 | сервер: инфо | сервер: инфо | сервер: инфо |
| SYS-008 | сервер: инфо | сервер: инфо | сервер: инфо |
| SYS-009 | сервер: инфо | сервер: инфо | сервер: инфо |

Таблица воспроизводится скриптом `tools/pilot/audit_saved_policy_matrix.py` из трёх сохранённых снимков; он выводит только ID и режимы без идентификаторов субъектов или evidence.

## LIN-012: разбор настроек journald

В рабочих исходниках исправлен разбор явного `Storage = …` с пробелами вокруг знака равенства. Если явного значения нет или оно не распознано, агент теперь возвращает `unknown`: значение по умолчанию зависит от версии и сборки systemd. Сборка агентских библиотек и тестового проекта прошла без ошибок и предупреждений; локальный VSTest с разрешённым loopback прошёл **14/14** LinuxCollectorsTests, без пропусков. Обычный sandbox запрещал сокет тестового раннера. Исправление не упаковано и не установлено на hermes. Настройка описывает конфигурацию, не гарантирует фактическую запись журнала на диск.

Для локальной проверки собран unsigned Linux x64 DEB `.dev/linux-lin012-20261028/out/package-x64/sikkerheit-agent_0.3.3_amd64_unsigned.deb`, SHA-256 `dfa3af1192ae44087d25a8aa68cac1f5663719e0f9407b60044695d57cedc681`. Publish `--no-restore`, сборка в локальном контейнере без сети; `dpkg-deb` подтвердил amd64/0.3.3, SHA библиотеки `Sikkerheit.Agent.Collectors.dll` непосредственно из архива совпал с publish (`4cf68636213dda2390d1d030b699cc6445dfff5c78e66ed6823704d151081847`). Пакет не установлен и не подписан, обновление существующих устройств и реальный systemd lifecycle остаются неквалифицированными. Дополнительно собран unsigned ARM64 DEB `.dev/linux-lin012-20261028/out/package-arm64/sikkerheit-agent_0.3.3_arm64_unsigned.deb`, SHA-256 `938e2353f8a8a37e799a7dbc2d31837236f720890c4c5b7cdabb700d50e1ee07`. Проверка архива подтвердила arm64/0.3.3 и совпадение SHA библиотеки с ARM64 publish (`4cf68636213dda2390d1d030b699cc6445dfff5c78e66ed6823704d151081847`). Нативный запуск ARM64 и lifecycle этого пакета не проверены.

Сравнение контрольных полей DEB выявило различие: LIN-012 candidate имеет версию **0.3.3**, а ранее объединённый x64 candidate — **0.3.11**. Поэтому LIN-012 DEB нельзя представлять как обычное обновление поверх 0.3.11; это понижение версии, причём сохранность настроек и lifecycle отдельно не квалифицированы. Версия установленного на конкретном устройстве не проверялась. Сборщик `build_deb.py` теперь требует явный `--version`, сверяет его с опубликованным бинарником как прежде; CI и инструкция обновлены, **8/8** адресных тестов прошли. Это не замена проверки версии на целевой машине и не новый пакет.

Оба точных DEB дополнительно распакованы в одноразовых Ubuntu-контейнерах с `--network none`, read-only root и временным `/tmp`; запущен штатный `--collect`. Для каждого архитектурного образа результат self-reported schemaValid=true: 6 collected, 6 unavailable, 0 сетевых запросов, регистрация и изменение key store отсутствуют. Linux ARM64 запущен в ARM64-контейнере на ARM64-хосте; x64 — в эмулируемом контейнере. Контейнер ограничен и не моделирует реальную систему, поэтому 6 unavailable нельзя переносить на устройства. Установка DEB, systemd и обновление/откат не проверялись. Первоначальный запуск с noexec /tmp отказал до запуска агента; повтор с временным exec /tmp успешен.

Две попытки тестирования release DLL в скопированных тестовых каталогах зависли на обнаружении и были прерваны. После сборки тестового проекта в Release с `Version=0.3.3` SHA его библиотеки сборщиков совпал с обоими DEB (`4cf68636213dda2390d1d030b699cc6445dfff5c78e66ed6823704d151081847`); на штатном пути проекта **14/14 LinuxCollectorsTests** прошли без пропусков. Это проверка точной библиотеки с синтетическими источниками на macOS, не нативная проверка реальных systemd и устройств.

Точный ARM64 DEB дополнительно запущен в трёх отдельных контейнерах с синтетическим `systemd-analyze`: `Storage = volatile` дал LIN-012 `collected/volatile`, отсутствие Storage и неизвестное значение — `collected/unknown`. Проверены готовые observations после штатного `--collect`, сеть отключена; это проверка разбора и формирования данных, а не реальной настройки journald или службы systemd.

## Нейтральные пояснения macOS/Linux в отчёте

Дополнительно обнаружены policy-формулировки в `mac.pass`, `linux.pass` и трёх исходах `pilot.lock.*`. Для информационных строк новых отчётов они заменяются нейтральным текстом; для экранной блокировки отдельно сохраняется оговорка, что реальная блокировка не проверена. Фактические значения и причины отсутствия данных не удаляются. **3/3** unit и **3/3** сквозных теста Linux с PostgreSQL на nb/nn/en прошли. Это не полный аудит всех остальных пояснений и не изменение портала или готовых отчётов; новый image не собран.
