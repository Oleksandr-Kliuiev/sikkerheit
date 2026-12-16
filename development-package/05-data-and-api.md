# Модель данных и HTTP API

Организация, объект проверки и облачная идентичность имеют разные ключи. Пользователь Microsoft 365 определяется object id в tenant клиента, устройство — `deviceId`, который создаёт сервер при регистрации агента. Имя ПК и UPN уникальными ключами не служат. Контракт — 45 операций (29 для P1, 16 для P2) в [specs/openapi.json](specs/openapi.json); этап операции задаёт расширение `x-phase`. Правила, которые не выражаются JSON Schema, перечислены в разделе «Инварианты вне JSON Schema» и в реестре [specs/invariants.json](specs/invariants.json).

## Сущности и ограничения

Регулярный read-only импорт Atera по умолчанию отключён. Явная конфигурация связывает organization/device с CustomerID/AgentID/DeviceGuid/platform; имена не устанавливают identity. До двух patch GET проверяются все внешние ID и platform, а локальное устройство должно быть active с identityState=ok. Один `atera_inventory_run` на организацию и временной период хранит отдельный снимок, не меняющий observation/assessment/finding/policy и не исполняющий команды. Source timestamps сохраняются отдельно от importedAt: null не равен пустому массиву; неизвестное/старое время означает partial/stale. Optional `Device.atera` показывает источник и качество, не оценку безопасности. Таблица под FORCE RLS, включена в экспорт/удаление организации, срок — 90 суток. API key поступает из приватного файла; redirects запрещены, только GET api.atera.com с ограничением размера и количества строк.

| Сущность | Ключевые данные | Ограничение |
| --- | --- | --- |
| organization | id, name, timezone, reportLanguage (nb, nn, en), status (active, disabled, deletion_scheduled), deletionDueAt, nextPolicyVersion, createdAt | Клиентский контекст. `timezone` — зона IANA, обязательна при создании; неизвестная зона — 422 `validation_failed`. `deletionDueAt` заполнено только в `deletion_scheduled`. Удалённая организация оставляет tombstone (id, deletedAt) и в API не отдаётся |
| staff_user | entraUserId, displayName, roles, lastSignInAt, active | Платформенная таблица: сотрудники, входившие в портал; роли берутся из app roles токена при входе и обновлении сессии. `active` — вход за последние 30 дней и последнее обновление сессии не отклонено Entra. Ответственным можно назначить только активного сотрудника с ролью Admin или Technician |
| policy_revision | organizationId, version, effectiveFrom, createdAt, createdBy, configuration | Неизменяема; хранится, пока на неё ссылаются сохраняемые записи, но не меньше 12 месяцев. Номер следующей версии хранит организация; после восстановления базы он переходит на следующую эпоху (`06`, «Резервное копирование и восстановление»). Структура — подраздел «Политика клиента» |
| tenant_connection | organizationId, status (not_connected, consent_pending, active, disconnected), entraTenantId, tenantDisplayName, primaryDomain, pendingTenantId, pendingExpiresAt, entraP1, connectedAt, connectedBy, disconnectedAt, lastCollectedAt, lastCollectionState | Одна на организацию. `entraTenantId` уникален среди подключений `active` всех организаций (частичный уникальный индекс). Автомат — раздел «Подключение M365 и сбор» |
| idempotency_record | organizationId, operationId, key, requestHash, responseStatus, resultId, createdAt, expiresAt | Повтор операций портала с `idempotencyKey`: тот же ключ и `requestHash` в течение 24 часов возвращают прежний результат, тот же ключ с другим телом — 409 `idempotency_conflict`. Удаляется через 7 суток |
| collection_run | organizationId, id, trigger (scheduled, manual), state (queued, running, completed, partial, failed), queuedAt, startedAt, completedAt, failureCode, capabilities, usersComplete, progress | Не больше одного запуска в `queued` или `running` на организацию (частичный уникальный индекс). `progress` есть только в `running`: выход из него обнуляет поле триггером базы |
| subject | organizationId, id, type (tenant, user, device, volume, organization, domain), key, displayName, deviceId, firstSeenAt, lastSeenAt, retiredAt | Unique(organizationId, type, key). Domain key — UUID внешнего asset, displayName — canonical hostname, deviceId=null. Остальные ключи — подраздел «Субъекты и идентичность устройства». displayName — недоверенная строка |
| device | organizationId, id, displayName, status (active, revoked), installationId, machineFingerprintHash, publicKeyJwk, keyThumbprint, keyProtection, identityState, identityConflictAt, conflictKind (fingerprint, key), conflictFingerprintHash, conflictPublicKeyJwk, conflictDisplayName, clockStatus, enrollmentKeyId, enrolledAt, lastSeenAt, lastFullScanAt, lastAcceptedSequence, projectionSequence, projectionCompletedAt, agentVersion, configSchemaVersion, supportedCheckIds, capabilitiesObservedAt, telemetry, rebootEpisodeSince, rebootEpisodeBootAt | P2. `installationId` уникален среди неудалённых устройств организации, включая отозванные; `keyThumbprint` уникален глобально. Строка устройства — точка сериализации приёма пакетов и заданий по субъектам устройства (`SELECT … FOR UPDATE`). `telemetry` — счётчики последнего check-in. Признак `dormant` в API вычисляется: последний check-in старше 14 суток |
| external_asset | organizationId, id, target (kind, host, service, port), revision, status, createdAt, updatedAt | P2. IDNA/canonical domain/service; до 2000 active assets на клиента; retirement увеличивает revision; FORCE RLS |
| external_profile | organizationId, id, revision, adapter, toolVersion, toolSha256, rulesRevision, checks | P2. Immutable operator-intake profile; SHA-256 engine/rules, закрытые checks; не разрешает managed execution |
| external_scope | organizationId, id, revision, assetId/assetRevision, profileId/profileRevision, authorizedFrom, expiresAt, authorityReference, revokedAt, quarantinedAt | P2. Immutable scope до 366 суток; terminal revocation; составные organization-bound FK |
| external_run | organizationId, id, scopeId/scopeRevision, executionMode, createdAt, state, completedAt, receivedAt, sourceKind, reportSha256, report | P2. Operator: awaiting_report → terminal receipt; managed: queued/running → terminal. Provenance задаёт отдельная граница. 90 суток от createdAt, FORCE RLS |
| external_execution | organizationId, runId, runnerId, imageId, approvalSha256, state, jobId/leaseToken, startedAt/deadlineAt/finishedAt, reasonCode, dnsRequests/policyRequests/normalizations, manifest | P2. Server-approved managed execution; immutable identity, monotonic budgets, terminal manifest. FORCE RLS; cascade с run при retention/delete |
| external_budget | organizationId, windowStart, operation, used | P2. Persistent UTC hour budgets start/dns/policy/normalize; counters не сбрасываются update/retry; FORCE RLS, 90 суток от windowStart |
| external_schedule | organizationId, id, scopeId/scopeRevision, cadence, firstDueAt/nextDueAt, createdAt/createdBy, disabledAt, quarantinedAt, lastDueAt/lastRunId/lastOutcome | P2. Явное immutable расписание daily/weekly UTC; monotonic slots, terminal disable/quarantine, FORCE RLS; история до удаления организации |
| atera_inventory_run | organizationId, id, periodKey, startedAt, completedAt, state (collecting, completed, partial, failed), document | P2. Unique(organizationId, periodKey), FORCE RLS. Отдельный внешний снимок по проверенным ID-связям; не observation/assessment/finding. Начатый run сохраняется до завершения, повтор периода не запускает HTTP снова. Срок 90 суток от startedAt; экспорт и удаление организации включают таблицу |
| device_presence | organizationId, deviceId, day | P2. Unique(deviceId, day): сутки UTC, в которые был check-in или принятый пакет. Основа знаменателя покрытия Windows за период и NFR-02 |
| revoked_installation | organizationId, installationId, keyThumbprint, deviceId, revokedAt, source (revoke, restore_replay) | P2. Unique(organizationId, installationId). Создаётся при каждом отзыве устройства, а при повторе журнала безопасности — и тогда, когда строки устройства в восстановленной базе нет. `enrollAgent` отклоняет такой `installationId` |
| agent_pending_registration | id, requestHash, installationId, machineFingerprintHash, displayName, publicKeyJwk, keyThumbprint, keyProtection, platform, status, organizationId?, deviceId?, createdAt, expiresAt, decidedAt?, decidedBy?, claimedAt? | Платформенная заявка без клиентского доступа. Только Windows; Admin назначает организацию, агент доказывает владение тем же ключом при claim. До claim нет устройства и сессии. Просроченные записи удаляются через 30 суток |
| enrollment_key | organizationId, id, keyHash, keyPrefix, label, createdAt, createdBy, revokedAt, lastUsedAt | P2. Хранится SHA-256 ключа; активных (без `revokedAt`) не больше двух на организацию — для ротации |
| enrollment | organizationId, id, registrationRequestId, enrollmentKeyId, deviceId, requestHash, response, createdAt | P2. Unique(organizationId, registrationRequestId); основа идемпотентного повтора регистрации в течение 24 часов |
| agent_challenge | nonceHash, purpose (enroll, session), deviceId, expiresAt, usedAt | P2, платформенная: только погашенные nonce, unique(nonceHash); строка удаляется через сутки после `expiresAt`. Выдача nonce в базу не пишет (подраздел «Регистрация и сессия») |
| agent_session | tokenHash, organizationId, deviceId, expiresAt | P2, платформенная: SHA-256 сессионного токена на 60 минут. При замене ключа устройства все его сессии удаляются |
| scan_batch | organizationId, deviceId, id, scanId, sequence, agentVersion (null у старых пакетов), policyVersion, startedAt, completedAt, sentAt (заголовок принятой попытки), receivedAt, payloadHash, clockInconsistent, full | P2. Unique(deviceId, scanId), unique(deviceId, sequence). Тело пакета не хранится: сохраняются наблюдения |
| scan_request | organizationId, id, deviceId, requestedBy, createdAt, expiresAt, state (requested, delivered, completed, expired) | P2. Не больше одного незавершённого запроса на устройство |
| observation | organizationId, id, subjectId, checkId, source (agent, graph, server), scanBatchId, collectionRunId, inputObservationId, observedAt, receivedAt, collectionStatus, evidence, reasonCode | Evidence — только по закрытой схеме проверки: агента, M365 или серверной (`evidenceSchema` проверок SYS-* в `specs/check-catalog.json`). У `agent` заполнен `scanBatchId`, у `graph` — `collectionRunId`, у `server` — ни одно из них; `inputObservationId` у SYS-002 и SYS-003 ссылается на наблюдение WIN-011, по которому они вычислены |
| assessment | organizationId, id, observationId, subjectId, checkId, ruleId, ruleVersion, sourcePolicyVersion, evaluatedPolicyVersion, assessmentScope (historical, current), assessmentMode, result, severity, reasonCode, evaluatedAt, basisSnapshot, evidenceAvailability, sourceBinding | Исходное измерение пересчётом не переписывается. Свежесть вычисляется при чтении и при формировании отчёта. sourceBinding — nullable SHA-256 контекста внешнего контроля |
| finding | organizationId, id, subjectId, checkId, technicalState, workflowState, severity, assigneeId, dueAt, workflowReason, reviewAt, workflowDecidedBy, ateraTicketUrl, ateraTicketLinkedAt, ateraTicketLinkedBy, revision, openedAt, resolvedAt, sourceBinding | Unique(organizationId, subjectId, checkId). Создаётся только для режима assessed. sourceBinding сохраняет контекст последнего подтверждённого fail через последующие unknown; pass другого контекста не закрывает finding |
| finding_event | organizationId, findingId, id, eventType, cause, assessmentId, actorId, fromWorkflowState, toWorkflowState, occurredAt | Неизменяемы: UPDATE у роли приложения отозван. Допустимые сочетания — подраздел «Допустимые сочетания eventType и cause»; `actorId` не null тогда и только тогда, когда `cause=manual_action` |
| risk_decision | organizationId, id, findingId, decision (risk_accepted, suppressed, withdrawn), reason, reviewAt, decidedBy, decidedAt, findingEventId | Неизменяемая запись каждого решения `decideFindingRisk`, созданная в одной транзакции с его событием `workflow_changed`/`manual_action`; UPDATE у роли приложения отозван. Подраздел «Автомат workflowState» |
| report | organizationId, id, kind (weekly, monthly), periodStart, periodEnd, timezone, language, format, state, failureCode, blobKey, policyVersions, snapshot, summary, version, replacesReportId, composition | Unique(organizationId, kind, periodStart, language, version); `version > 1` только с replacesReportId и автором. При переходе в `ready` записываются неизменяемый снимок и `summary`, и строку `ready` изменить нельзя: UPDATE отклоняет триггер базы. Опубликованный отчёт не пересчитывается. Подраздел «Отчёт и покрытие» |
| organization_export | organizationId, id, state (queued, ready, failed, expired), blobKey, createdAt, expiresAt, requestedBy | Файл хранится 7 дней и выдаётся только через сервис |
| audit_event | organizationId, id, occurredAt, actorType (staff, device, system), actorId, action, targetType, targetId, outcome, correlationId, details | Клиентская таблица под RLS; UPDATE у роли приложения отозван. `details` — закрытая структура для трёх действий (`organization.lifecycle_change`, `finding.assignment_change`, `retention.purge_summary`), для остальных null |
| job | id, type, organizationId, inputId, periodKey, state, leaseOwner, leaseToken, leaseUntil, attempts, nextAttemptAt | Платформенная таблица. Unique(type, organizationId, coalesce(inputId, periodKey)) NULLS NOT DISTINCT: задания без организации тоже уникальны. Раздел «Фоновые задания и планировщик» |
| windows_release | product (client), branchBuild, ubr, kb, releaseAt, kind (security_monthly, security_oob, nonsecurity_oob, preview, hotpatch), securityMonth, autoOffered, state (draft, verified), source, importedBy | P2, платформенная: каталог выпусков Windows для SYS-003. Unique(product, branchBuild, ubr). Правило — `03`, «Правило SYS-003 и каталог выпусков» |
| windows_release_month | securityMonth, state (draft, verified), verifiedAt, verifiedBy, noNewReleases | P2, платформенная: сверка месяца каталога. `verifiedThroughMonth` — последний месяц, до которого сверены все месяцы подряд |

Сотрудник в модели и API определяется `entraUserId` — object id в Entra tenant компании. Это значения `createdBy`, `requestedBy`, `connectedBy`, `assigneeId`, `workflowDecidedBy`, `finding_event.actorId` и `audit_event.actorId` при `actorType=staff`; при `actorType=device` `actorId` — `deviceId`, при `system` — null.

Ссылки между клиентскими сущностями — составные внешние ключи (`organizationId`, id). Каскада от наблюдений к истории нет: `finding_event` и `assessment` переживают удаление наблюдений по сроку. Индексы: проблемы по организации, состоянию и severity; оценки по субъекту, проверке и `observedAt`; задания по состоянию и `nextAttemptAt`. Сроки хранения — `04`, раздел «Сроки хранения»: `retention_purge` удаляет данные в порядке `risk_decision` → `finding_event` → `assessment` → `finding` → `observation` → `collection_run` → `scan_batch` → `scan_request` → `atera_inventory_run` → `external_run` → `external_budget` → `subject` → `device_presence` → `device` → `revoked_installation`.

`basisSnapshot` неизменяем и содержит checkId, ruleId, ruleVersion, evaluatedPolicyVersion, result, severity, reasonCode, observedAt и минимальные поля для explanation; у SYS-003 — также `verifiedThroughMonth` каталога, ожидаемый месяц и число пропущенных месяцев. Через 90 дней evidence удаляется, остаётся `basisSnapshot`, `evidenceAvailability=expired`, `observationId=NULL`.

### Общая библиотека шаблонов и применение

`policy_template` и `policy_template_revision` — платформенные таблицы модуля Organizations, без RLS: содержат только переносимые настройки, доступные всем сотрудникам. Текущая версия задаётся заголовком; версии неизменяемы, содержат автора и время. История сохраняется без автоматического удаления. Создание и новые версии, включая архивирование и восстановление из архива, разрешены только Admin. `If-Match` проверяет текущую ревизию, устаревшая — 412 `revision_mismatch`; без заголовка — 428 `if_match_required`. Физического удаления через API нет. Все изменения библиотеки оставляют неизменяемую версию с автором и временем, без создания клиентской ревизии.

`PolicyTemplateContent` — закрытый объект `{scope, activeCheckIds, checks}`. scope=m365 включает M365-001…006 и дополнительные M365-008…010; windows — WIN-001…009, WIN-011…023 и SYS-001…003; macos — MAC-001…008; all — объединение областей. Новые WIN-012…023 и M365-008…010 необязательны для совместимости старых шаблонов; в all MAC-* также необязательны. Остальные checks области обязательны; сервер разрешает только переносимые параметры. scope=core — встроенный шаблон Kjerne: `activeCheckIds` и `checks` пусты, состав берётся из каталога при применении: активными остаются ровно ядро и его данные, записи серверных проверок вне ядра снимаются, недостающие записи проверок ядра получают значения по умолчанию, настройки проверок не меняются. Нет m365, agent, WIN-010, M365-007, notApplicableEditionIds; запрещены privilegedRoleTemplateIds, allowedPermissionGrantPolicies, approvedProviders, defenderApproved, approvedFirewallProviders, allowedDomainRids, allowedSids, WIN-016.catalog и M365-009.expectedEntraDeviceIds. Поэтому tenant ID, исключения, расписания, доверенные провайдеры, роли/согласия, SID/RID, каталог программ, ожидаемые ID и редакции клиента сохраняются. При создании шаблон проверяется на политике по умолчанию; каждый реальный результат снова проходит схему PolicyConfiguration и PolicyRules. Клиент с недостающими входными параметрами получает unavailable в просмотре, без записи.

Admin выбирает до 50 уникальных organizationIds явно. Предпросмотр читает каждого клиента в отдельной области REPEATABLE READ, ничего не пишет и возвращает before/after, policyVersion, status=ready|unchanged|unavailable, problemCode и previewToken. ready означает наличие изменений, но ещё не запись; unchanged не имеет token и новой ревизии не создаёт. Неактивный или недоступный клиент не мешает просмотру остальных. Снимки не сохраняются в общую платформенную таблицу. Token подписан ключом Cursors: связан с Admin, клиентом, версией шаблона, версией политики, хэшем результата, случайным nonce и сроком 30 минут. Чужой или изменённый token — 400 invalid_cursor; истёкший неприменённый — 422 validation_failed. Архивированный шаблон не допускает просмотра/применения. Смена шаблона, включая архивирование, или политики после просмотра — 412 revision_mismatch, требуется новый просмотр.

Массовое применение вызывает applyPolicyTemplate отдельно для каждого ready-клиента. Сервер блокирует организацию, проверяет её активность и исходный If-Match, блокирует заголовок шаблона от смены версии, сам повторяет слияние и сравнивает хэш. Тело не принимает конфигурацию от браузера. Одна транзакция создаёт policy_revision, recalculate_policy, аудит policy.revision_create и policy.template_apply и квитанцию policy_template_application. Квитанция содержит только хэш token, ссылки на версии, appliedAt/appliedBy; это клиентская таблица с принудительной RLS, входит в экспорт/удаление организации. Ссылка на policy_revision удаляется каскадом при её штатном удалении по срокам (не менее 12 месяцев). Повтор того же подписанного token тем же Admin возвращает исходную policyVersion с replayed=true, без новой ревизии, задания или аудита; одновременно отправленные повторы сериализуются. Успешный повтор доступен и после срока просмотра, пока хранится квитанция; клиент должен оставаться активным.

Групповой транзакции нет: возможен частичный результат. Портал показывает applied/failed/unknown/skipped отдельно. После потери ответа, 5xx, смены версии, потери прав или ограничения частоты новые записи останавливаются; неизвестный результат можно подтвердить только тем же token. Неприменённые клиенты требуют нового просмотра, без скрытого изменения состава группы и без автоматического повтора с новой версией. Библиотека и приложение шаблонов не обращаются к Graph, RMM или PSA и не меняют настройки Microsoft 365 либо Windows.

### Политика клиента

В портале Admin может заполнить черновик встроенным шаблоном версии 3: Kjerne (ядро и его данные, остальное выключено; он же есть в общей библиотеке), базовый Microsoft 365 (`M365-001`…`M365-006`), тот же набор без принятия телефонных методов для `M365-001`, базовый Windows (`WIN-001`…`WIN-009`, `WIN-011`…`WIN-014`). Значения по умолчанию берутся из схемы `PolicyConfiguration`; WIN-012…014 стартуют в informational. Шаблон действует только в указанной области; `M365-007`, `WIN-010` и `SYS-*` не меняются. Сохраняются расписания, `excludedUserIds`, `expectedTenantId`, перечни привилегированных ролей и согласий, доверенные антивирусы/межсетевые экраны, разрешённые SID/RID и исключения редакций. Предпросмотр сравнивает шаблон с текущим черновиком; применение заполняет только черновик. Отдельное сохранение создаёт обычную неизменяемую ревизию через `createPolicyRevision`, требует Admin и исходный `If-Match`, проходит прежние проверки и аудит. Шаблоны не изменяют настройки Microsoft 365 и не содержат идентификаторов других клиентов. Общая пользовательская библиотека и применение к выбранным клиентам описаны выше.


`policy_revision.configuration` описывается закрытой схемой `PolicyConfiguration`. Поля:

- `activeCheckIds` — выбираемые Graph/agent/DNS controls. Начальный набор задают defaults схемы: проверки ядра и нужные ему проверки данных (`03`, «Ядро»); всё остальное включается явно, с причиной. DNS controls имеют source=server, но требуют activeCheckIds, в отличие от автоматических SYS-*.
- `m365` — `collectionHourLocal` 0…23 (по умолчанию 3) и `excludedUserIds` — до 50 object id учётных записей аварийного доступа и служебных; исключение действует на M365-001 и M365-007, на M365-002 — нет.
- `agent` — `scanIntervalHours` 1…168 (24), `checkInIntervalHours` 1…24 (1), `scanJitterMinutes` 0…60 (10), `maxBufferDays` 1…30 (7), `maxBatchAgeDays` 2…32 (9).
- `checks` — объект по каждой проверке каталога: `assessmentMode`, `freshnessWindowHours` 1…720 (48 для M365, 72 для Windows), `parameters`, для проверок Windows также `notApplicableEditionIds`, необязательный `enabledReason` — причина включения проверки вне ядра, до 200 символов. Проверка SYS-* включена, пока у неё есть запись в `checks`; записи SYS-007…012 в политику v1 не входят.

Значения по умолчанию используются для первой ревизии политики нового клиента. Сохранённые ревизии не меняются автоматически: для перехода на часовой check-in создаётся новая ревизия через `createPolicyRevision` с `agent.checkInIntervalHours=1`. Агент получает её при следующем check-in по прежнему интервалу; период полного сбора задаётся отдельно через `scanIntervalHours`.

| checkId | parameters (политика v1) | Что нужно для assessed |
| --- | --- | --- |
| M365-001 | `phoneMethodsAccepted` true | — |
| M365-002 | `privilegedRoleTemplateIds` — 18 встроенных ролей (`03`, «Правило M365-001 и M365-002»); пустой список отклоняет схема | — |
| M365-003 | `deviceAlternativeAccepted` false, `trustedLocationsExclusionAccepted` false | — |
| M365-004 | `{}` | — |
| M365-005 | `minGlobalAdmins` 2, `maxGlobalAdmins` 4 | — |
| M365-006 | `allowedPermissionGrantPolicies` [`ManagePermissionGrantsForSelf.microsoft-user-default-low`] | — |
| M365-007 | `inactiveDays` 90 | — |
| WIN-001 | `warnFreePercent` 10, `warnFreeBytes` 10737418240, `criticalFreePercent` 5, `criticalFreeBytes` 2147483648 | — |
| WIN-002 | `encryptionRequired` true; `notApplicableEditionIds` [Core, CoreN, CoreSingleLanguage, CoreCountrySpecific] | — |
| WIN-003 | `approvedProviders` [], `defenderApproved` true | Непустой `approvedProviders` или `defenderApproved=true` |
| WIN-004 | `warnDays` 3, `criticalDays` 7 | WIN-003 в `activeCheckIds` |
| WIN-005 | `requiredProfiles` [domain, private, public], `approvedFirewallProviders` [] | — |
| WIN-006 | `maxSearchAgeDays` 7 | — |
| WIN-007 | `warnDays` 3 | — |
| WIN-008 | `allowBuiltinAdministrator` true, `allowedDomainRids` [512], `allowedSids` [], `maxOtherLocalAccounts` 0 | — |
| WIN-009 | `secureBootRequired` true | — |
| WIN-010 | `expectedTenantId` null | `expectedTenantId` не null |
| WIN-011, SYS-001, SYS-002 | `{}` | WIN-011 и SYS-001 — всегда informational |
| WIN-012, WIN-013, WIN-014 | `{}` | Явный выбор assessed; по умолчанию informational, правила и границы в `03` |
| SYS-003 | `graceDays` 14, `criticalBehindMonths` 2 | — |
| SYS-010 | `rules` [] | assessed: WIN-015 в `activeCheckIds` и хотя бы одно правило |

`createPolicyRevision` возвращает 422 `policy_inputs_missing` в четырёх случаях: режим `assessed` без входных настроек; режим `assessed` для отложенной M365-007, которая не собирается (`03`, «Правило M365-007»); `activeCheckIds` без WIN-011; активна WIN-004 без WIN-003. Сочетания `maxBatchAgeDays` < `maxBufferDays` + 1, `minGlobalAdmins` > `maxGlobalAdmins`, порог warning WIN-001 ниже порога critical (`warnFreePercent` < `criticalFreePercent` или `warnFreeBytes` < `criticalFreeBytes`) и `warnDays` > `criticalDays` у WIN-004 дают 422 `validation_failed`. Значения вне диапазонов схемы — 422 `schema_violation`.

Новая ревизия, которая включает проверку вне ядра и его данных, не активную в предыдущей ревизии, несёт непустой `enabledReason` этой проверки, иначе 422 `validation_failed`. Проверка, активная в предыдущей ревизии, причины не требует, поэтому сохранённые политики продолжают работать без изменений. Шаблон при применении записывает своё имя в `enabledReason` каждой заново включённой им проверки вне ядра, а у выключенной снимает причину.

Политика v1 создаётся вместе с организацией; её значения — `default` схемы, режимы равны `defaultAssessmentMode` каталога. Новая ревизия создаётся только с `If-Match`, равным текущей версии; ревизии неизменяемы. Каждая новая ревизия ставит задание `recalculate_policy`.

WIN-012…014 добавлены в рабочую 0.3.3 как необязательные члены `checks`: старые ревизии и содержимое общей библиотеки остаются допустимыми. Если проверка включена в `activeCheckIds`, её конфигурация обязательна. Новая политика и встроенный Windows-шаблон получают informational defaults; Windows/all библиотека допускает новые проверки, но не требует их в старом шаблоне. Применение старого шаблона сохраняет неупомянутые новые проверки. Применение нового шаблона к старой политике добавляет отсутствующие конфигурации. Отправка новых проверок требует обновлённых сервиса и агента; старый агент с закрытым каталогом не принимает конфигурацию с новыми ID.

## Субъекты и идентичность устройства

Субъект — объект, к которому относится наблюдение. Его ключ:

| Тип | `key` | Источник |
| --- | --- | --- |
| tenant | `entraTenantId` | Подключение M365 |
| user | object id пользователя в tenant клиента | `/users` |
| device | `deviceId` | Регистрация агента |
| domain | UUID внешнего domain asset | ExternalChecks |
| service | UUID внешнего service asset | ExternalChecks; canonical service/host/port только атрибут displayName |
| volume | `<deviceId>/<volumeId>`, где `volumeId` — `\\?\Volume{GUID}\`; буква диска — только атрибут `mountPoint` | Пакет агента |

В API `subject` имеет вид `{type, key, displayName, deviceId}`. Внутри пакета агента уникален ключ (`checkId`, `subject.type`, `localKey`), где `localKey` = `device` для устройства и `volumeId` для тома; внутри запуска сбора M365 — (`checkId`, `subject.key`). Поэтому два ПК с томом C:, смена буквы тома ОС и повторная регистрация того же устройства не смешивают объекты.

Субъект выводится из учёта (`retiredAt`) только по положительному доказательству:

- пользователь — отсутствует в полном списке `/users` (`usersComplete=true`);
- том — полный пакет содержит наблюдения тома ОС с другим `volumeId` (переустановка ОС, замена диска). Агент определяет `volumeId` тома ОС функцией Win32 `GetVolumeNameForVolumeMountPoint` независимо от сборщиков, поэтому сбой сборщика даёт unavailable того же тома, а не его исчезновение;
- устройство — при отзыве и после 90 суток без check-in (задание `freshness_sweep`, событие `subject_retired`/`source_change`); тома устройства выводятся вместе с ним.

Если выведенный субъект снова появляется в источнике, `retiredAt` сбрасывается, и оценки идут обычным порядком: fail по закрытой проблеме даёт `reopened`.

Идентичность устройства (P2):

- `deviceId` создаёт сервер при первой регистрации.
- `installationId` — UUID, который агент создаёт при первом запуске и хранит в каталоге данных.
- `machineFingerprint` — HMAC-SHA256 в hex нижнего регистра. Ключ — 16 байт `installationId` в порядке RFC 4122. Сообщение — UTF-8 строка `Win32_ComputerSystemProduct.UUID` в нижнем регистре в виде 8-4-4-4-12 (пустая строка, если значения нет или оно состоит только из нулей или только из F), байт `0x00` и UTF-8 строка `MachineGuid` из `HKLM\SOFTWARE\Microsoft\Cryptography` в нижнем регистре без фигурных скобок. Сервер хранит SHA-256 строки признака; сырые идентификаторы не передаются. Канонизация меняется только новой версией признака с переходным периодом, в который сервер принимает обе версии.
- Тестовый вектор для контрактных тестов агента и сервиса: `installationId` `6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f`, UUID `4C4C4544-0042-3510-8058-B4C04F4E3732`, MachineGuid `{8C1F7A2E-3B4D-4E5F-9A6B-7C8D9E0F1A2B}` дают признак `150364374d6891dc5194327d8c0500ed000a876f0d7da212e8f1b67ae6a39bd9`.
- Признак передаётся при регистрации, в check-in и в пакетах. Несовпадение даёт 409 `identity_conflict`: сервер выставляет `identityState=identity_conflict`, `conflictKind=fingerprint` и сохраняет время, хеш несовпавшего признака и имя ПК из запроса как недоверенную строку, чтобы техник опознал ПК. Устройство с совпадающим признаком продолжает работу.
- Новый ключ устройства без подписи прежним ключом — тоже конфликт идентичности (`conflictKind=key`): `installationId` и признак машины копируются вместе с образом диска и владения устройством не доказывают. Сервер отвечает 409 `identity_conflict`, сохраняет новый публичный ключ и имя ПК, а прежний ключ продолжает работать.
- `identityState` возвращается в `ok` сам, если 7 суток не было несовпадений, или операцией Admin `resolveDeviceIdentity`: `accept_new_fingerprint` принимает последний несовпавший признак (замена материнской платы), `accept_new_key` — последний отклонённый новый ключ (очищенный TPM), оба с сохранением `deviceId` и истории; `keep` оставляет прежнее. Решения пишут аудит `device.identity_resolved`, а `accept_new_key` — также `device.key_replaced`.
- Агент не входит в golden image. Клон ПК разбирается по RB-11: на клоне агент удаляется вместе с каталогом данных через RMM и ставится заново (новый `installationId`, новое устройство). Оригинал не отзывается: клон и оригинал делят один `deviceId`.
- Клон с тем же SMBIOS UUID, MachineGuid и программным ключом признаком не отличается. Такие ПК по очереди получают `sequence_conflict`, и повторяющийся `device.sequence_resync` поднимает оповещение (`06`, «Наблюдаемость и оповещения»): законный откат ПК из checkpoint даёт один resync, а пара клонов — resync почти каждые сутки.

Повторная регистрация с тем же `installationId`, совпадающим признаком машины и прежним отпечатком ключа отвечает 201 без новых эффектов. Новый ключ заменяет прежний с сохранением `deviceId` и истории (аудит `device.key_replaced`), только если запрос подписан и прежним ключом (`previousKeySignature`) или Admin принял его решением `accept_new_key`. Подпись прежним ключом — путь для плановой смены ключа, который у агента ещё есть (например, перехода с программного ключа на TPM); агент P2 сам ключ не меняет и создаёт новый только при потере прежнего, поэтому на практике замена идёт через `accept_new_key`. При любой замене все сессии устройства удаляются: токен, выданный прежнему ключу, отклоняется со следующего запроса. Так агент восстанавливается после потери ключа (очищен TPM), а клон с копией диска и новым ключом идентичность оригинала не перехватывает. Отозванное устройство повторно не регистрируется: его `installationId` записан в `revoked_installation`, и нужна переустановка с новым `installationId`, которая создаёт новое устройство.

`sequence` пакетов монотонен для устройства; `lastAcceptedSequence` — наибольший принятый, пропуски допустимы. После 409 `sequence_conflict` (например, ПК восстановлен из checkpoint) агент получает в конфигурации `lastAcceptedSequence` и `lastAcceptedCompletedAt` (это `completedAt` пакета текущей проекции), удаляет из буфера пакеты с `completedAt` не позже `lastAcceptedCompletedAt` (они уже были приняты до снимка) и перенумеровывает остальные с `lastAcceptedSequence + 1` с новыми `scanId`. Это единственное исключение из правила неизменности пакета; сервер пишет аудит `device.sequence_resync`.

## Жизненный цикл организации

Переходы выполняет Admin операцией `changeOrganizationLifecycle` с `idempotencyKey` в теле: повтор с тем же ключом возвращает прежний результат, тот же ключ с другим телом — 409 `idempotency_conflict`. Обязательное поле `reason` — свободный текст до 1000 символов, недоверенная строка; оно сохраняется в аудите `organization.lifecycle_change`. Переходы `disable`, `schedule_deletion`, `cancel_deletion` и удаление сначала записываются в журнал безопасности (`04`, «Журнал безопасности»); если запись не создана, переход не выполняется и операция отвечает 503. Отмена удаления журналируется, чтобы восстановление базы не исполнило отменённое удаление.

| Из | Действие | В | Условие | Эффекты |
| --- | --- | --- | --- | --- |
| active | disable | disabled | — | Журнал безопасности, затем БД. Сбор M365 и приём пакетов прекращаются; ключи регистрации не отзываются |
| disabled | enable | active | — | Сбор и приём возобновляются |
| disabled | schedule_deletion | deletion_scheduled | Есть экспорт, созданный после перехода в `disabled`, в состоянии `ready` или `expired`, либо `exportWaived=true` | Журнал безопасности, затем БД. `deletionDueAt` = now + 30 суток |
| deletion_scheduled | cancel_deletion | disabled | До `deletionDueAt` | Журнал безопасности, затем БД. `deletionDueAt` = null |
| deletion_scheduled | Задание `organization_delete` при `deletionDueAt ≤ now` | удалена | — | Журнал безопасности (`organization.delete`), затем удаление данных БД и Blob, tombstone |

Остальные сочетания дают 409 `lifecycle_transition_forbidden`; `exportWaived` допустим только при `schedule_deletion`.

| Статус | Портал | Агент | Задания |
| --- | --- | --- | --- |
| active | Все операции по ролям | Все операции | Все |
| disabled, deletion_scheduled | Чтение; из изменений — только `changeOrganizationLifecycle`, `createOrganizationExport` и `disconnectTenant`, остальные — 409 `lifecycle_transition_forbidden` | 403 `organization_inactive` | Только `organization_export`, `retention_purge` и `organization_delete` |
| удалена | 404 `not_found` | `createAgentSession` — 401 `device_unknown`, регистрация — 401 `enrollment_key_invalid` | — |

После восстановления базы запланированное удаление выполняется не раньше чем через 7 суток, а удаление, которое уже состоялось до сбоя (запись `organization.delete` в журнале безопасности), повторяется сразу (`06`, «Резервное копирование и восстановление»). После удаления согласие приложения Graph в tenant клиента остаётся, пока его не удалит администратор клиента; процедура — RB-03. Срок между планированием удаления и удалением (30 суток) и порядок утверждения — вопрос 6 в `08`.

## Подключение M365 и сбор

Подключение связывает организацию с одним tenant клиента. Поля `tenant_connection`:

- `status` — `not_connected`, `consent_pending`, `active` или `disconnected`;
- `entraTenantId` — tenant действующего или последнего подключения;
- `pendingTenantId` и `pendingExpiresAt` — ожидаемый tenant consent, который ещё не проверен.

| Из | Действие | В | Условие |
| --- | --- | --- | --- |
| not_connected, disconnected | `startTenantConsent` | consent_pending | Ожидаемый tenant не подключён к другой организации |
| active | `startTenantConsent` с тем же tenant | active | Повторный consent при расширении прав; сбор продолжается |
| consent_pending | `verifyTenantConnection` с выданным consent | active | Токен для ожидаемого tenant выдан, `/organization` вернул тот же id |
| active | `verifyTenantConnection` | active | Повторная проверка; повтор после успеха возвращает то же подключение |
| active | `disconnectTenant` | disconnected | Журнал безопасности, затем БД |
| consent_pending | Истёк `pendingExpiresAt` | прежний статус | Статус вычисляется при чтении: `pendingTenantId` без проверки старше 7 суток не учитывается |

1. **`startTenantConsent` (Admin)** принимает `tenantHint` — tenant ID или проверенный домен клиента. Домен сервис переводит в tenant ID через OpenID discovery Microsoft (`/{domain}/v2.0/.well-known/openid-configuration`). Проверки по порядку:
   1. tenant компании без `allowCompanyTenant=true` — 422 `validation_failed`;
   2. tenant подключён к другой организации или отличается от `entraTenantId` подключения в статусе `active` — 409 `tenant_conflict`.

   Затем записываются `pendingTenantId` и `pendingExpiresAt` = now + 7 суток. Ответ содержит ссылку admin consent именно для этого tenant: `https://login.microsoftonline.com/{pendingTenantId}/v2.0/adminconsent?client_id=…&scope=https://graph.microsoft.com/.default&redirect_uri=…`.
2. **Consent.** Ссылку открывает Admin компании, если у него есть роль Global Administrator или Privileged Role Administrator в tenant клиента через GDAP. Иначе Admin пересылает ссылку администратору клиента. Microsoft возвращает браузер на публичную страницу портала, которая без запросов к API показывает только «consent получен» или «consent не выдан». Параметры адреса этой страницы не пишутся в журналы.
3. **`verifyTenantConnection` (Admin)** — единственный путь к `active`. Целевой tenant — `pendingTenantId`, а если его нет — `entraTenantId` действующего подключения. Проверки по порядку:
   1. целевого tenant нет — 409 `connection_state_conflict`;
   2. tenant подключён к другой организации — 409 `tenant_conflict`. Глобальная уникальность обеспечена индексом, нарушение тоже даёт 409;
   3. сервис получает токен client credentials для целевого tenant и читает `/organization`; отказ в токене или другой id — 422 `consent_not_granted`;
   4. иначе подключение получает `active`, `entraTenantId`, `tenantDisplayName` и `primaryDomain`, пишется аудит `m365.connect` и ставится внеплановый сбор.

   Если новый tenant отличается от прежнего `entraTenantId` (подключение после `disconnected`), субъекты прежнего tenant выводятся из учёта событием `subject_retired`/`manual_action`. Активный субъект tenant — тот, чей ключ равен текущему `entraTenantId`. Параметрам браузера сервис не доверяет: организацию и tenant определяют запись подключения и собственный токен.
4. **`disconnectTenant` (Admin).** Сначала журнал безопасности (`m365.disconnect`), затем `disconnected`; незавершённые запуски отменяются. Проблемы остаются и со временем становятся stale. Повтор идемпотентен. Удалить приложение из tenant клиента — RB-03.

Изменения подключения в организации не в статусе `active` дают 409 `lifecycle_transition_forbidden`, кроме `disconnectTenant` (раздел «Жизненный цикл организации»).

Запуск сбора (`collection_run`): `queued` → `running` → `completed`, `partial` или `failed`. `requestCollection` (Admin, Technician) при подключении не в статусе `active` — 409 `connection_state_conflict`; при незавершённом запуске возвращается он же. Плановое задание к незавершённому запуску не присоединяется: если запуск открыт меньше 6 часов, задание завершается без сбора, а запуск старше 6 часов (процесс упал во время сбора) оно закрывает `failed`/`run_timeout` без записи наблюдений и начинает новый. Модули и порядок вызовов — `02`, «Сбор данных Microsoft 365»; статусы модулей — `03`, «Возможности подключения».

- `completed` — все модули `available`, `license_missing` или `skipped`.
- `partial` — модули `tenant` и `users` получены, а хотя бы один модуль `partial`, `permission_missing` или `temporary_error`. Сюда же относится запуск, упёршийся в таймаут после чтения пользователей: незавершённые модули получают `temporary_error`.
- `failed` — модули `tenant` или `users` не получены. `failureCode`:
  - `consent_missing` — токен не выдан, потому что consent отозван или приложение удалено;
  - `tenant_mismatch` — `/organization` вернул другой id;
  - `credential_error` — сбой подписи Key Vault или сертификата приложения;
  - `cancelled` — во время запуска подключение отключено, tenant сменился или организация перестала быть `active`;
  - `run_timeout` — таймаут запуска (30 минут) до чтения пользователей или запуск, открытый дольше 6 часов и закрытый плановым заданием;
  - `temporary_error` — остальные сбои.

  Failed-запуск наблюдений не пишет и поднимает оповещение.

**Ход запуска.** `CollectionRun.progress` есть только у запуска `running`. Фаза `collecting` — читаются модули Graph, `module` — модуль, который читается сейчас; фаза `assessing` — модули прочитаны, идёт финальная транзакция. Пока запуск `running`, `capabilities` содержит модули, завершённые к этому моменту, каждый один раз, и в пределах попытки задания их число не убывает; повторный захват задания начинает ход заново с пустого списка. Ход пишется перед каждым модулем короткой транзакцией в области организации, только при удержании аренды задания и только для запуска в `running`: потеря аренды прерывает задание, а иной сбой записи хода сбор не прерывает. Итог запуска и `TenantConnection.capabilities` пишет финальная транзакция; отменённый запуск и запуск, закрытый как зависший, сохраняют модули, завершённые до этого. При выходе из `running` — итог, отмена, закрытие зависшего запуска — триггер базы обнуляет `progress`. Наблюдения и оценки ход не содержит: только имена и статусы модулей.

Наблюдения запуска:

- M365-001 — по каждому пользователю. Методы запрашиваются для включённых member-пользователей вне `excludedUserIds` и без роли синхронизации, а также для всех администраторов (`02`); у остальных `methodKinds` равен null, и правило даёт not_applicable. M365-007 отложена и наблюдений не имеет (`03`, «Правило M365-007»).
- M365-002 — по каждому пользователю с активной привилегированной ролью и по каждому, у кого в предыдущем полном сборе такая роль была (у него `roleTemplateIds` пуст).
- M365-003…M365-006 — по tenant.

Каждое наблюдение проверяется схемой `specs/graph-observation.schema.json` до записи. Оценка, обновление проблем и вывод субъектов из учёта выполняются в одной финальной транзакции. Эта транзакция блокирует строки организации и подключения и пишет данные, только если организация `active`, подключение `active` с прежним `entraTenantId`, а запуск всё ещё `running`; иначе запуск получает `failed`/`cancelled` без записи. Пользователь, которого нет в полном списке `/users`, выводится из учёта; при `usersComplete=false` никто не выводится, а пользователи вне полученных страниц сохраняют прежние оценки, которые со временем становятся stale.

## Состояния проблем

`technicalState=open|resolved`; `workflowState=new|in_progress|risk_accepted|suppressed`. Finding создаётся только для режима `assessed`; informational-оценка всегда имеет `result=null` и finding не создаёт. Пороги warn и critical дают `result=fail` и `Finding.severity` = `warning` или `critical`. `risk_accepted` означает, что риск реален и организация сознательно принимает его до `reviewAt`. `suppressed` означает, что срабатывание признано ложным или неприменимым для этой организации без изменения политики, до `reviewAt`.

Термины:

- **Правило** — глобальная логика проверки с `ruleId` и `ruleVersion`. Таблица жизненного цикла ОС и каталог выпусков Windows — данные правил SYS-002 и SYS-003.
- **Политика** — параметры клиента в `policy_revision`.
- **`rule_change`** пишется только при смене `ruleVersion`, **`policy_change`** — только при смене ревизии политики, в том числе окна свежести.
- **`source_change`** — изменились факты источника: настройка tenant или состояние устройства. Для SYS-002 и SYS-003 сюда же относится изменение положения устройства относительно времени и сверенного каталога: ОС вышла из обслуживания или наступил ожидаемый месяц, а устройство его не установило. Это реальное новое отклонение, поэтому оно попадает в «Новые проблемы».
- **`applicability_change`** пишется только с `resolved`, когда проверка стала not_applicable из-за фактов источника без смены ревизии (пользователь отключён, редакция Windows сменилась на Home).

Исправлением считается только `resolved` с `cause=source_change`. Событий задним числом нет: пакет с признаком часов событий не создаёт. События уровня устройства и подключения (`device.identity_conflict`, `device.key_replaced`, `device.sequence_resync`, `m365.connect`, `m365.disconnect`) пишутся в `audit_event`, а не в `finding_event`.

Свежесть задаётся `freshnessWindowHours` политики для каждой проверки: 48 часов для M365, 72 — для Windows. Она вычисляется при чтении (на текущий момент) и при формировании отчёта (на `periodEnd`). Check-in обновляет `lastSeenAt`, но не свежесть оценок. Задание `freshness_sweep` раз в час пишет `quality_changed` при переходе свежести открытого finding (идемпотентно) и записывает оценку SYS-001 при смене её значения.

### Таблица переходов finding

| Текущее | Свежий fail | Свежий pass | unknown или stale | not_applicable после смены ревизии политики | not_applicable по фактам источника | Субъект выведен из учёта |
| --- | --- | --- | --- | --- | --- | --- |
| Нет finding | Создать `open`, `new`, событие `opened` | Ничего | Ничего (видно в оценках и покрытии) | Ничего | Ничего | Ничего |
| open | Без события; `quality_changed`, если раньше качество было не свежий fail | `resolved`, `workflowState` не меняется | Остаётся `open`; `quality_changed` только при смене качества | `policy_changed`/`policy_change`, `resolved` | `resolved`/`applicability_change` | `subject_retired`, `resolved` |
| resolved | `reopened`; `workflowState=new`, если нет действующего решения (`reviewAt > now`) | Без события | Без события | Без события | Без события | Без события |

`cause` у `opened`, `resolved` и `reopened` соответствует триггеру: `source_change`, `rule_change` или `policy_change`; у `resolved` из-за неприменимости по фактам — `applicability_change`. Если проверка снова применима и даёт fail, пишется `reopened` с `source_change`. Причины вывода субъекта:

- отзыв устройства — `subject_retired`/`manual_action`;
- исчезновение пользователя или тома — `subject_retired`/`source_change`;
- исключение проверки из `activeCheckIds` или перевод в informational — `policy_changed`/`policy_change`.

Ни одна из этих категорий не считается исправлением; недельный отчёт показывает их отдельно.

`Finding.openedAt` — время первого открытия, `reopened` его не меняет. `Finding.reopenedAt` — время последнего события `reopened` этой проблемы по `finding_event`; `null` — повторных открытий нет. Последнее открытие открытой проблемы хранится всегда, а у закрытой проблемы событие старше срока хранения (`04`, «Сроки хранения») может быть удалено, и тогда поле равно `null`.

### Автомат workflowState

| Переход | Кто | Как |
| --- | --- | --- |
| new ↔ in_progress | Technician, Admin | patchFinding |
| new или in_progress → risk_accepted или suppressed | Admin | decideFindingRisk |
| risk_accepted ↔ suppressed | Admin | decideFindingRisk |
| risk_accepted или suppressed → new | Admin | decideFindingRisk `withdrawn` |
| risk_accepted или suppressed → new | Система | Задание `review_expiry` при наступлении `reviewAt`, `workflow_changed`/`review_expired`, идемпотентно |
| Resolve | Система | `workflowState` не меняется |

`patchFinding` (Technician, Admin; `If-Match` обязателен) меняет независимые поля: `workflowState` (`new` ↔ `in_progress`), `assigneeId` и `dueAt`. Все поля необязательны, но нужно хотя бы одно.

- `assigneeId` — `entraUserId` сотрудника из `listStaff` с ролью Admin или Technician; иное значение — 422 `validation_failed`; `null` снимает ответственного.
- В `risk_accepted` и `suppressed` меняются только `assigneeId` и `dueAt`, передача `workflowState` — 409 `workflow_transition_forbidden`.
- Значения `risk_accepted` и `suppressed` в PATCH отклоняются схемой с 422 `schema_violation`.
- Изменение ответственного или срока пишет аудит `finding.assignment_change` с изменившимися полями.

`getDeviceCheckReview` — read-only информационная сводка для техника. Не пишет observations, assessment, finding или policy и не формирует отчёт. Chrome/Edge Windows Stable сравниваются общим числовым matcher с отдельным публичным каталогом Google/Microsoft, обновляемым каждые6часов при активном scoped Atera import и Jobs; retry при ошибке5минут. Metadata retrieval старше24часов не используется как актуальная. Native inventory/reboot/MAC-010 читаются только из полной принятой проекции с согласованными часами и с текущим freshnessWindowHours проверки. Revoked/identity conflict/unavailable/stale сохраняют неполноту. Unknown architecture допускает reviewed-any только при равных версиях x86/x64/arm64 одного продукта; другие продукты, каналы, CVE и offline user profiles не покрыты.

При `listDevices?includeTimeoutHistory=true` для активных устройств с подтверждённой идентичностью и корректными часами сервис возвращает `timeoutHistory` по проверкам, у которых были тайм-ауты за последние семь суток. Без таких проверок поле отсутствует. Учитываются полные и частичные пакеты, завершённые и принятые в этом окне с допустимым временем. Попытка — проверка в одном пакете независимо от числа томов. Если у любого тома есть `collector_timeout`, это один тайм-аут. Результат `collected` требует данных по всем пришедшим строкам проверки. Остальные случаи — `unavailable`. Последний исход и длина непрерывной серии тайм-аутов определяются по времени завершения, при совпадении — по номеру пакета. Пропуск проверки не является попыткой. Версии агента при последнем тайм-ауте и последнем получении данных берутся из соответствующих пакетов. Если в истории у пакета нет версии, поле равно null. Текущая версия устройства не подставляется. Диагностика не меняет оценку проверки, полноту скана или подтверждение версии агента.

При том же параметре чтения `Device.latestCollection` доступно для активного устройства с подтверждённой идентичностью, корректными часами и пакетом текущей проекции. Сервис берёт `completedAt`, `agentVersion` (может быть null) и `policyVersion` именно из этого пакета. В `expected` входят проверки агента для его платформы из политики пакета. `reported` считает разные полученные идентификаторы, включая недоступные результаты. `missingChecks` — разность этих множеств. `matchesRequest` подтверждается при совпадении версии, политики, времени принятой для отображения сканировки и запрошенного набора с журналом агента. Значение false не устанавливает причину пропуска. Отдельно `unsupportedChecks` показывает разницу между требованиями действующей политики `currentPolicyVersion` и последними заявленными возможностями `capabilitiesAt`. При отсутствии явной декларации оба поля равны null. Полнота прежней сканировки от этого не меняется.

В `latestCollection.errors` попадают только полученные проверки пакета с недоступными данными хотя бы по одному объекту. Причины не дублируются. За то же окно семи суток, что и у `timeoutHistory`, `attempts` считает сканировки с такой проверкой, `failures` — попытки с недоступными данными, `consecutiveFailures` — число последних подряд таких попыток, `lastCollectedAt` — время последней попытки со всеми данными или null. Если пакет за пределами окна, история может содержать нулевые счётчики. В историю тайм-аутов проверка попадает только при наличии тайм-аута. Диагностика не создаёт наблюдений, не меняет результат оценки и не инициирует повторный сбор.

Необязательное поле Device.health содержит последнее состояние агента. Сервис сохраняет его с ограниченной историей в телеметрии устройства. При смене версии или полученной политики подтверждение сбрасывается. supportedScanAt означает, что агент передал все запрошенные наблюдения. verifiedAt дополнительно требует полного сбора своей версии без пропущенных проверок активной политики. Старый пакет, отклонённая конфигурация, конфликт идентичности или некорректные часы не подтверждают обновление. Неизвестный результат отдельной проверки допустим в полном сборе. Идентификаторы неподдерживаемых проверок находятся в missingChecks. Очередь, память, время процессора, суточные счётчики и тайм-ауты служат диагностике агента.

В signals используются максимум 14 последних суточных точек полных сборов по UTC. Учитывается последняя точка каждого дня. Для прогноза заполнения диска нужны непрерывно сопоставимые том и размер. Для динамики батареи, сбоев и выключений нужны минимум четыре точки за три суток или более, несколько изменений в одном направлении и свежее измерение. Сигналы не меняют результаты проверок. В diagnostics.correlations приводится до десяти совпадений изменения версии программы и роста числа её сбоев по двум полным сборам с интервалом до суток при однозначном совпадении имён. Причинная связь не устанавливается.

Необязательный блок diagnostics в DeviceCheckReview описывает текущий принятый полный сбор и до 89 предшествующих полных сборов за 14 дней. Только действующее устройство с подтверждёнными часами и идентичностью. Сравниваются соседние снимки одного субъекта с полными списками, возвращаются последние 60 изменений и общее количество. Изменение списка не доказывает удаление программы. Для прогноза диска нужны один том, постоянная ёмкость, минимум четыре суточных измерения на интервале от 72 часов и убывающая линейная зависимость с коэффициентом детерминации от 0,8. Показывается оценка на 1…365 дней при свежем сборе. Прогноз не создаёт отклонений.

Списки обновлений Atera не становятся CVE counts или pass: пустой свежий список — none_reported, отсутствие/ошибка/старое время — unknown. Альтернативные macOS Upgrades группируются как OS version choices, без команды установки или выбора версии за техника. Pending reboot берётся только из свежего WIN-007. У MAC-010 optional configurationBundleVersion/payloadBundleVersion — объявленные версии текущих Info.plist с точным bundle identifier, отдельно от receipts и installation history. Ни один из этих источников не подтверждает активную или последнюю защиту. В регулярном Atera snapshot сохраняются только последние недвусмысленные installation events двух семейств XProtect; CloudKit/полная история не копируются. Одинаковая дата с разными версиями, некорректная дата/формат остаются неполными; выбор по installDate, а не максимальной версии.

`changeFindingAteraLink` сохраняет ручную ссылку на существующую страницу заявки Atera в `Finding.ateraTicket` (url, linkedAt, linkedBy) или удаляет её при url=null. Допускается HTTPS на app.atera.com, без credentials/query/fragment; маршрут и клиент автоматически не проверяются. При добавлении/замене обязательна customerAndFindingConfirmed=true: техник сам проверяет клиента и соответствие находке. Роль Reader может читать ссылку. Запись требует активной организации, CSRF и текущего If-Match; повтор того же URL с текущей ревизией ничего не меняет. Изменение фиксируется аудитом finding.atera_link_change и увеличивает revision; техническое состояние, assessment, workflow, finding_event и отчёт не меняются. Ссылка сохраняется при resolved/reopened, при повторном появлении техник пересматривает её применимость. Хранение/экспорт/удаление наследуются от finding. Запросов в Atera и копирования переписки нет. При наличии ручной ссылки outbox не готовит и не получает новую pending delivery; уже отправленные/uncertain операции эта ручная связь не отменяет и не сверяет.

`decideFindingRisk` (Admin; `If-Match` обязателен) принимает `decision` (`risk_accepted`, `suppressed`, `withdrawn`), `reason` (1…1000) и `reviewAt`.

- `risk_accepted` и `suppressed` допустимы только при `technicalState=open` (иначе 409 `workflow_transition_forbidden`) и при `reviewAt` в (now, now + 365 сут] (иначе 422 `validation_failed`).
- `withdrawn` возвращает `new` и допустим только из `risk_accepted` или `suppressed`; при нём `reason` необязателен, а `reviewAt` запрещён.
- Каждое решение пишет `workflow_changed`/`manual_action` с `actorId`, заполняет `workflowDecidedBy` и в той же транзакции создаёт неизменяемую запись `risk_decision`: решение, причина, срок, исполнитель, время и ссылка на событие. `reason` сохраняется как `Finding.workflowReason`; при `withdrawn` оно очищается, а переданная причина остаётся в записи.
- Записи решений создаёт только `decideFindingRisk`; истечение `reviewAt` и сброс workflow при `reopened` видны по событиям. По записям решений восстанавливаются все прежние основания и сроки, в том числе после смены `risk_accepted` на `suppressed` и отзыва: они есть в экспорте организации и в снимке отчёта. API отдаёт текущее решение (`Finding.workflowReason`, `reviewAt`, `workflowDecidedBy`) и события перехода.

Ответ обеих операций — Finding с новым ETag. Оплаченный ESU Windows 10 оформляется решением `risk_accepted` по SYS-002 с `reviewAt` не позже окончания ESU.

### Допустимые сочетания eventType и cause

| eventType | Допустимые cause | assessmentId |
| --- | --- | --- |
| opened | source_change, rule_change, policy_change | обязателен |
| resolved | source_change, rule_change, policy_change, applicability_change | обязателен |
| reopened | source_change, rule_change, policy_change | обязателен |
| quality_changed | data_quality | может быть null (переход в stale без новой оценки) |
| workflow_changed | manual_action, review_expired | null |
| policy_changed | policy_change | может быть null (без пересчёта) |
| subject_retired | source_change, manual_action | null |

`fromWorkflowState` и `toWorkflowState` равны null, если workflow не менялся. Сочетание вне таблицы — дефект реализации.

### Выбор текущего состояния

1. Историческая оценка выполняется по версии политики источника (`sourcePolicyVersion`): для пакета агента — `policyVersion` пакета, для запуска M365 — ревизия, действовавшая при старте запуска.
2. Текущая проекция пары (субъект, проверка):
   - для агента — наблюдение из пакета устройства с `sequence` = `device.projectionSequence`;
   - для M365 — наблюдение последнего завершённого (`completed` или `partial`) запуска, в котором есть этот субъект. Наблюдение `unavailable` тоже становится проекцией и даёт unknown с причиной; прежний результат остаётся в истории и учитывается в `coveragePeriod` своего периода.

   Проекция оценивается по действующей политике (`evaluatedPolicyVersion`, `assessmentScope=current`).
3. Проверка, которой нет в источнике, даёт unknown/`missing_observation` только в режиме `assessed`. При пересчёте политики пара без наблюдения в режиме informational оценки не получает, а M365-002 пересчитывается только у пользователей, о которых сообщил сборщик (у них есть проекция). В запуске сбора M365 активные проверки tenant без наблюдения получают `missing_observation` в любом режиме; informational — с `result=null`.
4. Новая ревизия политики пересчитывает текущие проекции с `cause=policy_change`, смена `ruleVersion` — с `rule_change`. Пересчёт выполняет задание `recalculate_policy` по последней ревизии организации. После новой ревизии его ставит `createPolicyRevision` с `inputId` = `policy:<version>`. Новую `ruleVersion` приносит версия сервиса, и планировщик ставит задание с `inputId` = `rule:<ruleVersion>` каждой активной организации: пока строка задания хранится, уникальность `job` не даёт поставить его повторно, а повтор после её удаления по сроку хранения пропускает уже оценённые пары. `rule_change` получает пара, у которой с последней оценки сменилась только `ruleVersion`; если сменилась и ревизия, причина — `policy_change`. `recalculate_policy` обрабатывает субъекты организации пакетами по 200 в отдельных транзакциях. Каждая транзакция порции первой проверяет lease задания (строка `job` с прежним `leaseToken` в `running`, под блокировкой); без lease порция откатывается, а уже записанные порции остаются. Пары, уже пересчитанные по той же ревизии, правилу и наблюдению, повтор пропускает, поэтому эффекты идемпотентны.
5. Пакет агента заменяет проекцию устройства, если у него нет признака часов и его `completedAt` не раньше `completedAt` пакета текущей проекции (`projectionCompletedAt`). Иначе пакет пополняет только историю (`assessmentScope=historical`), событий не создаёт и эпизод WIN-007 не меняет. Так перенумерованные старые пакеты ПК, восстановленного из checkpoint, не откатывают проекцию.
6. История, от которой зависит правило (эпизод WIN-007), ведётся в порядке приёма пакетов и задним числом не меняется.
7. Серверные проверки: SYS-002 и SYS-003 вычисляются по последнему collected наблюдению WIN-011 устройства в окне свежести WIN-011 среди пакетов, которые могли менять проекцию (без признака часов и не старше проекции по `completedAt`), даже если в последнем пакете WIN-011 `unavailable`; SYS-001 — по `lastFullScanAt`. Их наблюдения `source=server` создаются при приёме пакета, заданием `patch_level_sweep` и после ввода месяца каталога выпусков в действие (`03`, «Поддержка ОС и уровень патчей»).

Текущее состояние не выбирается по `receivedAt` или `observedAt`. Порядок пакетов задаёт `sequence`, а пакет старше проекции по `completedAt` её не меняет; порядок запусков M365 — время их завершения.

## Организационные источники проверок

Subject.type=organization представляет клиента независимо от tenant и устройств. Ключ — organizationId, displayName — имя клиента. Новая миграция расширяет закрытый тип subject; RLS, findings/events, отчёты, экспорт и удаление используют прежние организационные scopes. SYS-004…009 имеют source=server и относятся к P1; device SYS-001…003 сохраняют P2. Эти правила не добавляются в agent configuration или Windows templates.

Серверный Assurance worker opt-in и запускается только вместе с Jobs. По явной карте Customers он раз в час читает приватные bounded snapshots (до 8 MiB), проверяет organizationId, закрытую AssuranceSnapshot schema, время и текущий tenant для mail. Источники не могут задавать чужой scope или произвольные URLs. BackupSnapshotFile и MailSnapshotFile раздельны; SnapshotFile — общий fallback. AteraInventoryFile — нормализованный полный read-only snapshot Customers/Agents; AteraCustomerId и Bindings заданы явно. Один customer не назначается двум организациям. Неподтверждённые/отсутствующие данные дают unavailable/partial_data. Источник старше последнего принятого наблюдения не возвращает проекцию назад.

AssuranceSnapshot={schemaVersion:assurance-v1, organizationId, revision, collectedAt, backup, mail}; backup/mail nullable. В evidence сохраняется закрытая минимальная часть, не весь файл провайдера. Результаты SYS-004…009 используют существующий assessment/finding workflow и могут участвовать в Atera delivery по явному CheckIds allowlist. Пересчёт политики повторно оценивает последние server facts с текущим временем; отсутствие источника не закрывает проблему. Реальный сбор запускается отдельно владельцем, worker не устанавливает внешние модули и не меняет credentials.

Поля expectedWorkloadIds, expectedMailboxIds, expectedDomains, allowedForwardingMailboxIds, allowedSmtpMailboxIds и allowedApplicationIds относятся к клиенту и запрещены в общих шаблонах. При применении optional check к старой политике сервер сначала восстанавливает полные defaults, затем накладывает переносимые настройки. Частный expected scope и исключения остаются у клиента. Пустые списки не подтверждают охват и не являются автоматическим разрешением всех объектов.

### Загрузка доказательств бэкапа

Кроме файлов на сервере, SYS-005 и SYS-006 читают документы `backup-evidence-v1`, загруженные `uploadBackupEvidence` с ключом загрузки организации (`04`, «Ключ загрузки доказательств бэкапа»). Для каждого ключа хранится последний документ (`backup_evidence_upload`, FORCE RLS, экспорт и удаление вместе с организацией); документ с более ранним `observedAt` не заменяет сохранённый. Источник оценки — объединение последних документов активных ключей: `observedAt` — самый ранний из них, `complete` — только если полны все. Если для организации задан файл BackupSnapshotFile, используется он.

Restore-тест записывает техник (`createBackupRestoreTest`, таблица `backup_restore_test`): по каждому заданию берётся самая поздняя запись, и она заполняет `lastRestoreTestAt`/`lastRestoreTestResult`, если источник их не сообщает или сообщает более раннюю дату. Свежесть снимка задаёт ежедневная загрузка, возраст теста — его дата, поэтому полугодовой тест не упирается в `maxSnapshotAgeHours`.

В журналах Windows нет срока хранения и признака immutable. Их задаёт техник параметром SYS-005 `declaredWorkloads`; заявленное значение дополняет только пустое значение источника. Без заявления задание из журнала даёт unknown, а не pass.

## Полугодовая ревизия

Ревизия (`revision`) — черновик, затем неизменяемая финальная запись; таблицы `revision` и `revision_recommendation` под FORCE RLS, экспортируются и удаляются только вместе с организацией (решение владельца 6: числа хранятся, пока клиент на обслуживании). Номер `N-ГГГГ` — порядковый в году окончания периода в timezone организации. Период следующей ревизии начинается в конце прошлой финальной; у первой начало задаёт техник. Одновременно у клиента один черновик.

Показатели — пары проверок `METRIC_CHECKS` на конец периода из того же покрытия, что и недельный отчёт: pass, fail и unknown отдельно; unknown (нет свежих, полных или вовсе нет данных) никогда не входит в pass. Черновик считает их при каждом чтении, финализация сохраняет их вместе со снимком отчёта (`snapshot`: ревизия, имя, язык и timezone организации, список проверок `METRIC_CHECKS`, которые политика на конец периода только показывала), и финальный отчёт строится только из снимка. Для первой ревизии техник может внести числа прошлой ревизии из прежней книги (`manual=true`).

`RevisionMetric.informational` отмечает проверку, которую политика клиента на конец периода только показывает (informational, без оценки): у черновика — по политике на `periodEnd`, у финальной ревизии — по списку её снимка (у снимка без такого списка — `false`), у ручных чисел прошлой ревизии — всегда `false`. Счёт признак не меняет: пары такой проверки остаются unknown, а признак лишь объясняет, что их не оценивали, а не что данных нет.

Рекомендации принадлежат организации и переходят в следующий черновик, пока они `open` или `in_progress`. Сохранение черновика без одной из них — 422: статус меняется только явно (`done`, `dropped`).

Ревизия также содержит `backups` и `directory`: итог заданий бэкапа на конец периода (та же оценка задания, что в снимке отчёта версии 8) и количества учётных записей AD без имён (`directory` — по последним документам каталога и `inactiveDays` SYS-011). У черновика они считаются при каждом чтении, при финализации сохраняются вместе с показателями (`summaries`) и не меняются при новых данных.

## Интеграция с Atera PSA

Интеграция опциональна, по умолчанию отключена. Настройки сервера `AteraTickets` задают Enabled, LiveWritesApproved, ApiContractApproved, защищённый ApiKeyFile и явное отображение organizationId → CustomerId/TechnicianId/CheckIds. Один CustomerId не может обслуживать две организации. Поля enum и прочие обязательные поля CreateFields проверяются по текущему API Atera; клиентские CustomerID/TicketTitle/TechnicianContactID/FirstComment нельзя переопределить. Только включённый jobs worker запускает цикл раз в пять минут.

Без LiveWritesApproved или ApiContractApproved выполняется локальное планирование без HTTP. При активной организации выбираются только свежие fail/open findings, не suppressed и не risk_accepted, из явного check allowlist. Таблица `atera_ticket_delivery` принадлежит Assessment, изолирована FORCE RLS и включена в экспорт; finding/opening event удаляются вместе с доставкой каскадно. Уникальный (organization_id,opening_event_id) ограничивает заявку одним эпизодом opened/reopened. Перед отправкой повторно проверяются организация, состояние и текущий opening event. Назначение техника берётся из явной серверной карты; имена, UPN и IP в заявку не копируются.

Автомат состояний: pending → sending (транзакция зафиксирована до POST) → created, failed либо uncertain. Отправка не повторяет POST после потери ответа, таймаута, 5xx или нераспознанного receipt; просроченный sending переходит в uncertain. Сверка использует GET страниц Atera и точный маркер `[Sikkerheit:<deliveryId>]` плюс CustomerID; только один найденный TicketID подтверждает created. Пустой, неполный или неоднозначный ответ оставляет uncertain. Failed/uncertain автоматически заново не отправляются. Состояния результата пишутся в аудит. Заявки не закрываются автоматически и не меняют finding.

API Atera не даёт подтверждённой здесь гарантии idempotency; это локальный outbox, а не обещание exactly-once между восстановлением БД и внешней системой. После PITR/restore LiveWritesApproved обязательно false до ручной сверки ранее отправленных заявок и opening events. Копия test не получает рабочий API key и не включает отправку. Перед реальным включением нужны актуальная спецификация tenant Atera, проверка прав ключа, обязательных полей, пагинации и назначения техника на согласованном test customer, затем отдельное разрешение владельца на внешние записи.

### Данные каталога AD

SYS-011 и SYS-012 читают документы `directory-evidence-v1`, которые `tools/assurance/Collect-DirectoryEvidence.ps1` на контроллере домена загружает `uploadDirectoryEvidence` тем же ключом загрузки организации, что и бэкап. Для каждого ключа и домена хранится последний документ (`directory_evidence_upload`, FORCE RLS, экспорт и удаление вместе с организацией); документ с более ранним `observedAt` его не заменяет. Цикл оценки строит из последних документов активных ключей evidence без имён и идентификаторов: вид, `enabled`, `lastLogonAt`, `createdAt` и `privileged` каждой учётной записи; `observedAt` — самый ранний из документов, `complete` — только если полны все. Имена хранятся только в загруженном документе и показываются технику (`listDirectoryAccounts`, роли Admin и Technician, аудит чтения); в отчёт клиенту попадают только количества (решение владельца 2026-11-03).

### Настройки расширенных проверок

WIN-015…023 и M365-008…010 необязательны для старых PolicyConfiguration. Для новых политик Windows включены informational; облачные расширения неактивны. Редактор клиента позволяет открыть настройки каждой проверки, импортировать проверенный WIN-016.catalog из JSON до 2 MiB и задать M365-009.expectedEntraDeviceIds. Полная закрытая схема и семантические ограничения проверяются сервером до сохранения ревизии. Импорт не запускает запросы и сам не сохраняет политику.

Встроенные presets версии 2: windows-baseline добавляет WIN-015…023 informational и сохраняет каталог клиента; m365-cloud активирует только M365-008…010 informational и сохраняет ожидаемые ID. Старые M365 presets ограничены M365-001…006. Общая библиотека не переносит каталог и список ожидаемых устройств между клиентами. Сначала информационный сбор и проверка фактов, затем явный assessed; WIN-015 остаётся informational всегда. Параметры и defaults заданы схемой; правила, ограничения и сроки — `03`.

## Фоновые задания и планировщик

Типы и расписание заданий — `02`, раздел «Фоновые задания». Состояния задания: `queued` → `running` → `succeeded` или `failed`.

- **Захват.** Задание захватывается через `FOR UPDATE SKIP LOCKED` с lease 5 минут. Захват увеличивает `leaseToken` и `attempts`; долгое задание продлевает lease.
- **Завершение.** Завершение и бизнес-эффект — одна транзакция с условием `id = ? AND leaseToken = ?`; при 0 обновлённых строк транзакция откатывается. Задание с истёкшим lease захватывается заново, а прежний владелец эффекта не получает. Задание, которое пишет эффект несколькими транзакциями (порции `recalculate_policy`), проверяет lease в каждой из них.
- **Область.** Обработка выполняется в области организации `job.organizationId` (`02`, «Разделение клиентов») и явно проверяет принадлежность входных сущностей организации. Задания без организации (`release_catalog_check`, `release_import`) работают только с платформенными таблицами или в области чтения всех организаций по закрытому перечню `02`.
- **Сериализация с приёмом.** Задания, меняющие проблемы субъектов устройства (`recalculate_policy`, `freshness_sweep`, `review_expiry`, `patch_level_sweep`), берут блокировку строки устройства, как приём пакета; для субъектов M365 точка сериализации — строка `tenant_connection`.
- **Ключ периода.** У периодических заданий `periodKey` — дата или час периода по времени организации; у `weekly_report` — завершённая ISO-неделя (`2026-W41`) по времени организации. Пропущенные недели догоняются не глубже 4 недель и не раньше недели, в которую создана организация. У `monthly_report` — завершённый календарный месяц (`2026-11`); пропущенные месяцы догоняются не глубже 2 и не раньше месяца, в котором создана организация. Уникальность (`type`, `organizationId`, `periodKey`) с `NULLS NOT DISTINCT` делает создание идемпотентным при нескольких экземплярах сервиса, в том числе для заданий без организации (`release_catalog_check`). Внеплановый `patch_level_sweep` после сверки месяца получает `periodKey` — сверенный месяц, поэтому не сливается с ежедневным за ту же дату.
- **Слоты.** Задания выполняет только production-слот: в слоте staging они выключены настройкой слота (`02`, «Развёртывание и окружения»).
- **Ошибки.** Повтор через 1, 5, 15 и 60 минут, затем раз в час; после 10 попыток — `failed` и оповещение (RB-04).
- **Один запуск сбора.** `m365_collect` одной организации не выполняется параллельно (частичный уникальный индекс `collection_run`): `requestCollection` возвращает незавершённый запуск, а плановое задание к нему не присоединяется и закрывает только запуск, открытый дольше 6 часов (раздел «Подключение M365 и сбор»).
- **Хранение.** Завершённые задания хранятся 30 дней, failed — 90.

## API агента

API агента (P2) обслуживается на hostname агента того же сервиса. Тела — `application/json` без `Content-Encoding`. Ответы об ошибках — Problem с кодом из каталога (подраздел «Ошибки и действия агента»). Таймаут HTTP-запроса агента — 100 секунд, с большим запасом сверх времени обработки (NFR-04).

| operationId | Метод и путь | Аутентификация | Повтор и конкуренция | Успех |
| --- | --- | --- | --- | --- |
| createAgentChallenge | POST `/api/v1/agent/challenges` | Нет; лимит частоты по IP | Каждый вызов — новый nonce без записи в базу | 201 Challenge |
| enrollAgent | POST `/api/v1/agent/enrollments` | `Authorization: Enrollment <key>` и подпись nonce новым ключом устройства | Идемпотентно по `registrationRequestId` 24 часа | 201 Enrollment |
| requestPendingRegistration | POST `/api/v1/agent/pending-registrations` | Подпись nonce новым ключом Windows-устройства; без ключа организации | Идемпотентно по `registrationRequestId` 24 часа; не создаёт устройство | 201 PendingRegistration |
| claimPendingRegistration | POST `/api/v1/agent/pending-registrations/{requestId}/claim` | Подпись ключом заявки строки с requestId, installationId и thumbprint | До одобрения 202; после одобрения создаёт устройство один раз | 201/202 PendingClaim |
| createAgentSession | POST `/api/v1/agent/sessions` | Подпись nonce ключом устройства | Каждый вызов — новый токен; прежний действует до срока | 201 AgentSession |
| agentCheckIn | POST `/api/v1/agent/check-ins` | Bearer-токен сессии | Последняя запись выигрывает | 200 Configuration |
| submitScan | POST `/api/v1/agent/scans` | Bearer-токен сессии | `Idempotency-Key` = `scanId`; повтор — те же байты с новым заголовком `Sikkerheit-Sent-At`, ответ — прежний receipt | 200 ScanReceipt |
| uploadBackupEvidence | POST `/api/v1/agent/backup-evidence` | `Authorization: BackupUpload <key>` — ключ загрузки организации, не ключ регистрации | Последний документ ключа заменяет прежний; документ со `observedAt` старше сохранённого его не заменяет | 204 |
| uploadDirectoryEvidence | POST `/api/v1/agent/directory-evidence` | `Authorization: BackupUpload <key>` — тот же ключ загрузки организации | Последний документ ключа и домена заменяет прежний; документ со `observedAt` старше сохранённого его не заменяет | 204 |

Анонимные операции `createAgentChallenge`, `enrollAgent`, `requestPendingRegistration`, `claimPendingRegistration` и `createAgentSession` ограничены 60 запросами в минуту с одного IP-адреса и 1 200 в минуту на сервис; регистрации ключом, кроме того, — 20 в час и 200 в сутки на ключ организации (`04`, «Ключ регистрации организации»). Заявки без ключа ограничены 120 в час с IP и 1 000 одновременно ожидающих. Превышение — 429 `rate_limited` с `Retry-After`, а полная очередь — 503 `temporarily_unavailable`.

Конфигурация версионируется. Check-in передаёт `configSchemaVersion` агента, и сервер отвечает формой этой версии, а для неизвестной ему более новой версии — формой наибольшей своей. Сервер поддерживает версии схемы конфигурации всех агентов не ниже `minimumAgentVersion`; новое поле появляется только с новой версией схемы. Внутри своей версии агент разбирает конфигурацию строго: поле вне схемы отклоняет её целиком, агент продолжает с прежней и сообщает `configRejected=true` в следующем check-in. Схемы пакета сервер поддерживает в версиях N и N−1, и агент со схемой N выпускается только после сервера, который её принимает. Контрактный тест проверяет конфигурацию и пакет каждой поддерживаемой версии их схемами.

Текущая версия конфигурации — 2, поддерживается также 1. Check-in версии 2 передаёт до 100 уникальных `supportedCheckIds` той же платформы. Будущие идентификаторы WIN/MAC/LIN допустимы в объявлении поддержки, но сервер выдаёт только известные ему активные проверки. Ответ версии 2 содержит `unsupportedCheckIds`; его `activeCheckIds` может быть пустым. Опубликованные агенты версии 2 имеют закрытый enum и для `unsupportedCheckIds`, поэтому сервер в совместимом ответе версии 2 передаёт этот список пустым: новый неподдерживаемый ID не должен приводить к отказу всей конфигурации старого агента. Полный policy-minus-capabilities список сохраняется в серверном `DeviceCompatibility` и coverage; политика не сужается до возможностей устройства. Новые агенты принимают в этом описательном поле до100 уникальных непрозрачных ID по `^(WIN|MAC|LIN)-[0-9]{3}$`; это не список команд или сборщиков. `activeCheckIds` и параметры сохраняют закрытую строгую схему; неизвестный ID из unsupported не становится Observation. Это заявление аутентифицированного агента, а не доказательство исполнения проверок. Для версии 1 сервер не добавляет поля и выдаёт консервативную опубликованную базу WIN-001…011 или MAC-001…008; версия development-бинарного файла сама по себе не подтверждает состав сборщиков. Неподдерживаемые проверки остаются обязательными в политике и видимыми как неполное покрытие.

Новый агент при `schema_violation` с HTTP 400 или 422 повторяет check-in один раз в форме версии 1. При повторном отказе выдерживает обычный интервал check-in; другие ошибки не вызывают downgrade. Сохранённые пакеты исходной версии политики не переписываются. Слишком большие числовые части `minimumAgentVersion` и значения вне диапазонов счётчиков отклоняют конфигурацию целиком с сохранением прежней. Целые значения JSON с десятичной точкой или экспонентой разбираются по числовому значению; check-in ограничивает `configSchemaVersion` диапазоном Int32, счётчики — неотрицательным Int64.

При обычной отправке и пробной отправке `submitScan` агент подтверждает пакет только после HTTP 200 и валидного `ScanReceipt` с совпадающими `scanId` и `sequence`. Подходит и квитанция повторной доставки. Пустой ответ, иной 2xx, ошибка схемы квитанции или несовпадение идентификаторов оставляют первый пакет в очереди до повтора с задержкой. Снятие пакета и время квитанции записываются вместе.

Время попытки сбора, постановки в очередь и получения квитанции хранятся раздельно. Успешное время сбора и снятие ручного запроса фиксируются вместе с записью пакета. Если пакет нельзя сформировать или записать, ручной запрос сохраняется, следующая попытка возможна через пять минут. Локальный статус сообщает `runtimeerror`. Счётчики агента в `CheckIn` накопительные. Сервис сохраняет образец под блокировкой устройства и учитывает положительную разность соседних значений. Первый образец и уменьшение счётчика задают базу для дальнейших разностей.

Для `submitScan` ответ HTTP 422 `schema_violation` сначала проверяется по встроенной в агент схеме `scan-batch.schema.json` на исходных байтах очереди. Если пакет локально невалиден, применяется `drop_batch + refresh_configuration`. Если он валиден, доставка остаётся неподтверждённой: агент удерживает голову FIFO без изменения байтов и счётчика отказов, использует сохраняемый `SubmitScan` exponential backoff и не обходит этот пакет. Успешный check-in, конфигурация без новой проверки и перезапуск не снимают блокировку доставки. Для её снятия нужен валидный `ScanReceipt` с совпадающими `scanId` и `sequence`; неверный или отсутствующий receipt не удаляет удерживаемый пакет. Локальный статус `deliveryblocked` предупреждает пользователя на nb/nn и не является новым полем или состоянием wire CheckIn. Остальные постоянные 4xx сохраняют прежние действия. Срок и byte quota очереди продолжают действовать даже без новых сборов; удаление по этим лимитам учитывается через `droppedBatchCount`. Очередь хранится в SQLite BLOB с системными ACL; DPAPI/CNG защищают ключи, шифрование тела очереди этим механизмом не заявляется. При выпуске также проверяется совместимый основной и резервный сервер: старая схема приёма не становится совместимой от одной смены active checks.

`previewPolicyImpact` проверяет If-Match и политику и использует read-only REPEATABLE READ снимок: обе политики, одно время и одна версия правил; никаких новых ревизий, заданий, оценок или finding events. Пары inactive/active и переходы считаются по действующим субъектам и текущим проекциям, поздние пакеты исключаются. Отсутствующие или устаревшие данные отдельно входят в `stalePairs`; это сравнение сохранённых фактов, не новый сбор и не гарантия будущего пересчёта. Лимиты — 5000 субъектов/устройств, 100000 пар, 10000 запусков проекций Graph и 16 Mi символов evidence; превышение даёт 422 без частичного ответа.

`getCollectionQuality` использует такой же ограниченный read-only снимок: collected/missing/unavailable, свежесть и причины неизвестности по проверкам, версии и объявленная поддержка устройств. Матрица квалификации описывает исторические проверенные артефакты и контексты ОС отдельно от подтверждения положительного, отрицательного и отсутствующего источника. Отсутствие записи не считается провалом теста или успешной квалификацией новой сборки.

### Регистрация и сессия

Ключ устройства — пара P-256, созданная агентом в TPM (Microsoft Platform Crypto Provider) или, если TPM нет, неэкспортируемым программным ключом CNG (`04`, «Ключ устройства и сессия»). Подпись — ECDSA P-256 SHA-256 в формате IEEE P1363, base64url. Подписываемые строки — UTF-8 с разделителем `\n`:

- регистрация: `sikkerheit-enroll-v1`, nonce, `registrationRequestId`, `installationId`, `machineFingerprint`, `keyProtection`, отпечаток JWK по RFC 7638;
- сессия: `sikkerheit-session-v1`, nonce, `deviceId`.

`keyProtection` — заявление агента без аттестации: портал его показывает, а решения доверия на него не опираются.

`createAgentChallenge` принимает `purpose` (`enroll` или `session`) и для `session` — `deviceId`; тело больше 1024 байт — 413. Nonce — 32 байта: 12 случайных, 4 байта срока (секунды Unix, через 5 минут) и первые 16 байт HMAC-SHA256 ключом сервиса от строки `sikkerheit-nonce-v1`, случайной части, срока, `purpose` и `deviceId`. Выдача nonce в базу не пишет. При использовании сервер проверяет HMAC, срок, `purpose` и `deviceId`, затем погашает nonce вставкой его SHA-256 в `agent_challenge` с уникальным ключом; повторное погашение — 401 `challenge_invalid`. Ключ HMAC — секрет Key Vault, который сервис читает при старте; смена ключа делает недействительными только уже выданные nonce, и агент повторяет запрос с новым.

`enrollAgent` выполняет проверки по порядку; первая сработавшая определяет ответ:

1. Тело больше 16384 байт — 413 `payload_too_large`, не JSON — 400 `invalid_json`, не по схеме — 422 `schema_violation`.
2. Ключ регистрации неизвестен — 401 `enrollment_key_invalid`. Отозванный ключ на этом шаге ещё принимается: он нужен для повтора.
3. Запись `enrollment` с тем же `registrationRequestId` в организации ключа: тот же `requestHash` (SHA-256 сырых байтов тела) в течение 24 часов — прежний ответ 201 без новых эффектов; иначе — 409 `idempotency_conflict`. Поэтому повтор после потерянного ответа проходит и тогда, когда ключ уже ротирован.
4. Ключ отозван — 401 `enrollment_key_invalid`.
5. Организация не `active` — 403 `organization_inactive`.
6. Nonce неизвестен, истёк, использован или не `enroll`; подпись не проверяется ключом `publicKey` — 401 `challenge_invalid`.
7. `installationId` есть в `revoked_installation` организации или устройство с ним отозвано — 401 `device_revoked`.
8. Устройство с этим `installationId` есть, а признак машины не совпадает — 409 `identity_conflict`; ключ не меняется, сведения о конфликте сохраняются.
9. Устройство есть и признак совпадает: отпечаток ключа равен сохранённому (в том числе принятому решением `accept_new_key`) — 201 с `reenrolled=true` без новых эффектов. Новый ключ с `previousKeySignature`, которая проверяется сохранённым ключом устройства, заменяет прежний (`device.key_replaced`, `reenrolled=true`), и все сессии устройства удаляются. Новый ключ без такой подписи — 409 `identity_conflict` с `conflictKind=key`: ключ не меняется, новый публичный ключ сохраняется для разбора.
10. Иначе создаются устройство и субъект `device`.

Шаги 7–10 выполняются под транзакционной advisory-блокировкой по (`organizationId`, `installationId`), поэтому два одновременных запроса одной установки не создают двух устройств. Nonce погашается, запись `enrollment` создаётся, `enrollment_key.lastUsedAt` обновляется в той же транзакции.

`createAgentSession`: тело больше 1024 байт — 413. Затем проверки по порядку:

1. Устройства нет — 401 `device_unknown`.
2. Устройство отозвано — 401 `device_revoked`.
3. Nonce не годится или подпись не проверяется сохранённым ключом — 401 `challenge_invalid`.
4. Организация не `active` — 403 `organization_inactive`.
5. Иначе выдаётся токен — 32 случайных байта, хранится SHA-256, срок 60 минут.

Запросы с токеном проверяют по БД на каждом запросе срок токена (401 `session_invalid`), статус устройства (401 `device_revoked`) и статус организации (403 `organization_inactive`), без кэша.

### Порядок приёма пакета

`submitScan` выполняет шаги по порядку; первый сработавший отказ определяет ответ:

1. Токен сессии и статусы — по правилам подраздела «Регистрация и сессия».
2. `Content-Type` не `application/json` или есть `Content-Encoding` — 415. Тело больше `maxBatchBytes` (262144 байт) — 413 до разбора.
3. Не JSON — 400 `invalid_json`.
4. `agentVersion` ниже `minimumAgentVersion` — 422 `agent_version_unsupported` с полем `minimumAgentVersion`. Версия проверяется раньше схемы, чтобы агент со снятой с поддержки схемой пакета перешёл в VersionBlocked и сохранил буфер.
5. Неизвестная `schemaVersion` — 422 `unsupported_schema_version`. Не по схеме, в том числе `freeBytes` > `totalBytes`, а также нет заголовка `Sikkerheit-Sent-At` или он не в формате date-time UTC — 422 `schema_violation`.
6. Пакет с этим `scanId` у устройства уже есть: тот же `payloadHash` — прежний receipt с `duplicate=true`; иначе — 409 `idempotency_conflict`.
7. Признак машины не совпадает — 409 `identity_conflict`.
8. `completedAt` < `startedAt` или `observedAt` вне [`startedAt`, `completedAt`] — 422 `batch_time_inconsistent`.
9. `Sikkerheit-Sent-At` − `completedAt` больше `maxBatchAgeDays` — 422 `batch_too_old`. Возраст считается по часам ПК, поэтому отстающие часы не делают свежий пакет старым.
10. `policyVersion` больше текущей версии политики или такой ревизии у организации нет (например, ревизия потеряна при восстановлении базы) — 422 `unknown_policy_version`.
11. Повтор ключа (`checkId`, `subject.type`, `localKey`) — 422 `duplicate_observation`. Наблюдение проверки, не активной в `policyVersion` пакета, или объект не того типа — 422 `unexpected_subject`.
12. Под блокировкой строки устройства шаг 6 повторяется: одновременный повтор того же `scanId` получает прежний receipt, а не `sequence_conflict`. Затем `sequence` ≤ `lastAcceptedSequence` — 409 `sequence_conflict`. Иначе в одной транзакции:
    - записываются `scan_batch` и наблюдения, вычисляется признак часов;
    - выполняется оценка: история, текущая проекция, серверные проверки SYS-*, проблемы и события;
    - обновляются `lastAcceptedSequence`, проекция (`projectionSequence` и `projectionCompletedAt`, если пакет её заменил), `lastSeenAt`, `lastFullScanAt` (если пакет полный) и строка `device_presence` за сутки;
    - `scan_request` с этим `scanRequestId` переходит в `completed`;
    - commit.
13. Ответ 200 ScanReceipt отправляется после commit.

Полный сбор — пакет, в котором есть наблюдение для каждой проверки агента (`source=agent`, WIN-*) из `activeCheckIds` своей `policyVersion`, которую поддерживает установленная версия агента (`supportedCheckIds` последнего check-in; для конфигурации v1 — WIN-001…011 и MAC-001…008), любой `collectionStatus`, без признака часов; проверки M365 и серверные SYS-* в пакет не входят. Задание агента уже ограничено этими проверками, поэтому расширение политики не лишает старую версию полного сбора; проверки, которых версия не умеет, показываются как неподдерживаемые, а оцениваемые из них получают unknown/`missing_observation`. Агент не отправляет частичных пакетов; повторную проверку он выполняет как полный сбор. Отсутствующая ожидаемая пара даёт unknown/`missing_observation`. `scanRequestId` чужого устройства или истёкшего запроса игнорируется с записью диагностики.

Агент проверяет каждое наблюдение встроенной схемой до отправки и заменяет не прошедшее проверку (в том числе неизвестное значение перечисления) на `unavailable/unsupported` с записью в свой журнал. Поэтому одно недопустимое значение не отбрасывает пакет целиком. Отказы 422 сервер считает по устройствам и кодам, а агент передаёт число удалённых пакетов `rejectedBatchCount` в check-in (`06`, «Наблюдаемость и оповещения»).

### Время и часы устройства

При приёме сервер сравнивает со своим `receivedAt` время отправки из заголовка `Sikkerheit-Sent-At` текущей попытки, а также `startedAt`, `completedAt` и каждый `observedAt`. Пакет принимается с признаком часов (`clockInconsistent=true`), если время отправки отличается от `receivedAt` больше чем на 5 минут в любую сторону, если `completedAt` позже времени отправки больше чем на 5 минут или если любая метка позже `receivedAt` + 5 минут. Время отправки в тело не входит: повтор отправляет те же байты с новым заголовком, поэтому пакет, принятый после паузы backoff, признака часов не получает.

- оценки assessed получают unknown/`clock_inconsistent`, informational — `result=null` и `clock_inconsistent`;
- все оценки пакета исторические, текущую проекцию и эпизод WIN-007 они не меняют;
- `device.clockStatus` становится `inconsistent` и возвращается в `ok` с первым пакетом без признака.

Check-in сравнивает `CheckIn.observedAt` со временем сервера по тому же правилу, обновляет `clockStatus` и без пакета и отмечает сутки в `device_presence`. SYS-002 и SYS-003 вычисляются по времени сервера: при приёме — на `receivedAt`, при пересчёте заданием — на время пересчёта; часы ПК не используются.

Метки внутри evidence при приёме не проверяются, их оценивает правило проверки (`03`). Аутентификация агента от часов ПК не зависит: nonce и срок токена задаёт сервер. В конфигурации передаётся `serverTime`, и агент пишет в свой журнал расхождение больше 5 минут. Признак `late` (`receivedAt − completedAt` больше 24 часов) показывается в оценках и на результат не влияет.

### Ошибки и действия агента

| code | HTTP | Операции | Когда | Действие агента |
| --- | --- | --- | --- | --- |
| invalid_json | 400 | Операции с телом | Тело не разбирается как JSON | submitScan: drop_batch; прочие агентские: skip_request |
| unsupported_media_type | 415 | Операции с телом | Content-Type не application/json или задан Content-Encoding | submitScan: drop_batch; прочие агентские: skip_request |
| payload_too_large | 413 | Операции с телом | Тело больше лимита: submitScan — 262144 байт, enrollAgent — 16384, createAgentChallenge и createAgentSession — 1024, agentCheckIn — 4096, портал — 65536 | submitScan: drop_batch; прочие агентские: skip_request |
| schema_violation | 422 | Операции с телом | Тело не соответствует схеме, включая межполевые правила; submitScan с локально валидными байтами удерживается по правилу совместимости выше | submitScan: drop_batch + refresh_configuration; прочие агентские: skip_request |
| unsupported_schema_version | 422 | submitScan | schemaVersion пакета не поддерживается сервером | stop_until_upgrade |
| unexpected_subject | 422 | submitScan | Проверка не активна в policyVersion пакета или объект не того типа | drop_batch + refresh_configuration |
| duplicate_observation | 422 | submitScan | Повтор ключа (checkId, subject.type, localKey) | drop_batch |
| unknown_policy_version | 422 | submitScan | policyVersion больше текущей или такой ревизии у организации нет | drop_batch + refresh_configuration |
| batch_too_old | 422 | submitScan | Время отправки `Sikkerheit-Sent-At` минус completedAt больше maxBatchAgeDays | drop_batch |
| batch_time_inconsistent | 422 | submitScan | completedAt раньше startedAt или observedAt вне [startedAt, completedAt] | drop_batch |
| agent_version_unsupported | 422 | submitScan | agentVersion ниже minimumAgentVersion | stop_until_upgrade |
| idempotency_conflict | 409 | enrollAgent, submitScan, портальные операции с idempotencyKey | Тот же ключ идемпотентности с другим содержимым | enrollAgent: reenroll; submitScan: drop_batch |
| sequence_conflict | 409 | submitScan | sequence не больше lastAcceptedSequence при новом scanId | resync_sequence |
| identity_conflict | 409 | enrollAgent, agentCheckIn, submitScan | Признак машины не совпадает с устройством; в enrollAgent также — новый ключ устройства без подписи прежним | identity_stop |
| organization_inactive | 403 | enrollAgent, createAgentSession, agentCheckIn, submitScan | Организация disabled или deletion_scheduled | suspend_until_active |
| enrollment_key_invalid | 401 | enrollAgent | Ключ регистрации неизвестен или отозван | await_enrollment_key |
| upload_key_invalid | 401 | uploadBackupEvidence | Ключ загрузки неизвестен или отозван, либо организация неактивна | — |
| challenge_invalid | 401 | enrollAgent, createAgentSession | Nonce неизвестен, истёк, использован, другого purpose или deviceId; подпись не проверяется | new_challenge |
| session_invalid | 401 | agentCheckIn, submitScan | Токен сессии неизвестен или истёк | renew_session |
| device_unknown | 401 | createAgentSession | Устройства с этим deviceId нет | reenroll |
| device_revoked | 401 | enrollAgent, createAgentSession, agentCheckIn, submitScan | Устройство отозвано | stop_until_reinstall |
| rate_limited | 429 | Все | Превышен лимит частоты; Retry-After | retry_after |
| temporarily_unavailable | 503 | Все | Временный сбой, в том числе недоступность журнала безопасности; Retry-After, если известен | retry_after; без Retry-After: retry_backoff |
| session_required | 401 | Портал | Нет действующей сессии сотрудника | — |
| csrf_failed | 403 | Изменения портала | Нет X-CSRF-Token или он от другой сессии | — |
| forbidden | 403 | Портал | Роли не хватает для операции | — |
| not_found | 404 | Портал | Сущности нет в организации пути, или организация удалена | — |
| invalid_cursor | 400 | Списки портала | Cursor другой операции, организации или фильтра либо изменён | — |
| revision_mismatch | 412 | patchFinding, changeFindingAteraLink, decideFindingRisk, createPolicyRevision | If-Match устарел | — |
| if_match_required | 428 | patchFinding, changeFindingAteraLink, decideFindingRisk, createPolicyRevision | Нет If-Match | — |
| workflow_transition_forbidden | 409 | patchFinding, decideFindingRisk | Недопустимый переход workflowState | — |
| lifecycle_transition_forbidden | 409 | changeOrganizationLifecycle и изменения в неактивной организации | Переход вне таблицы или изменение в disabled и deletion_scheduled | — |
| connection_state_conflict | 409 | requestCollection, verifyTenantConnection | Подключение не в статусе active, или нет tenant для проверки | — |
| tenant_conflict | 409 | startTenantConsent, verifyTenantConnection | Tenant подключён к другой организации или отличается от действующего подключения | — |
| consent_not_granted | 422 | verifyTenantConnection | Токен для ожидаемого tenant не выдан (consent нет) или /organization вернул другой id | — |
| resource_not_ready | 409 | downloadReport, downloadOrganizationExport | Файл не в состоянии ready | — |
| validation_failed | 422 | Портал | Значение по схеме верно, но нарушает правило: timezone, неделя отчёта (не ISO-неделя или не завершена), reviewAt, assigneeId, сочетания политики, третий активный ключ регистрации, запись каталога выпусков против сверенной, сверка пустого месяца без `noNewReleases` | — |
| policy_inputs_missing | 422 | createPolicyRevision | assessed без входных настроек; нет WIN-011; WIN-004 без WIN-003 | — |

Действия агента:

- `retry_after` — пауза по `Retry-After`; `retry_backoff` — экспоненциальная пауза от 1 минуты до 1 часа с джиттером. После паузы агент возвращается в состояние, из которого вошёл в Backoff, и повторяет запрос.
- `drop_batch` — удалить пакет из буфера, записать это в журнал агента и увеличить `rejectedBatchCount`.
- `refresh_configuration` — получить конфигурацию через check-in; `resync_sequence` — получить конфигурацию и перенумеровать очередь по подразделу «Субъекты и идентичность устройства»; `renew_session` — получить новую сессию. Эти действия и `drop_batch` состояние агента не меняют.
- `new_challenge` — один повтор с новым nonce. Второй отказ подряд при доступном локальном ключе ведёт к регистрации заново с тем же `installationId` не чаще раза в сутки; без локального ключа агент создаёт новый ключ и регистрируется заново. Если сервер помнит другой ключ (например, после восстановления базы на точку до прежней замены), регистрация получает `identity_conflict` вида `key`, и действующий ключ принимает Admin (`accept_new_key`).
- `reenroll` — регистрация заново сохранённым ключом организации с новым `registrationRequestId`.
- `skip_request` — пропустить запрос; плановые запросы повторяются по расписанию: check-in — через `checkInIntervalHours`, регистрация — раз в сутки и при запуске службы.
- Остальные действия переводят агент в состояние по подразделу «Конечный автомат агента».

Ответ без тела Problem или с кодом вне каталога (500, 502 и 504 фронтенда App Service, 404 при ошибке маршрутизации hostname, 401 без кода), сетевая ошибка и таймаут — `retry_backoff`. Для `submitScan` тот же пакет повторяется. Если на один пакет сервер 5 раз подряд ответил 500, а check-in между попытками проходил, пакет считается непригодным и удаляется как при `drop_batch`, чтобы очередь не остановилась.

### Конечный автомат агента

| Состояние | Что делает агент | Выход |
| --- | --- | --- |
| Unenrolled | Регистрируется сохранённым ключом организации сразу при входе в состояние, при запуске службы и при появлении нового файла ключа; после `skip_request` — через сутки; сбор в буфер продолжается | Нет сохранённого ключа — EnrollmentBlocked; 201 — Active; `enrollment_key_invalid` — EnrollmentBlocked; `organization_inactive` — Suspended; `device_revoked` — Revoked; `identity_conflict` — IdentityConflict; `idempotency_conflict` — повтор с новым `registrationRequestId`; `challenge_invalid` — один повтор с новым nonce, затем `retry_backoff`; 429, 503 и ответы вне каталога — Backoff |
| EnrollmentBlocked | Повторяет регистрацию раз в сутки, при запуске службы и при появлении нового файла ключа от RMM; сбор в буфер продолжается | Как у Unenrolled; `enrollment_key_invalid` — остаётся в EnrollmentBlocked |
| Active | Собирает факты по расписанию, выполняет check-in, отправляет пакеты по одному от старых к новым | Действия таблицы ошибок; `device_unknown` — Unenrolled; 429, 503 и ответы вне каталога — Backoff |
| Backoff | Ждёт по `Retry-After` или экспоненциально; сбор в буфер продолжается | Пауза истекла — возврат в исходное состояние и повтор запроса |
| VersionBlocked | Пакеты не отправляет; check-in раз в 4 часа; сбор в буфер продолжается | Новая версия агента от RMM — Active; конфигурация с `minimumAgentVersion` не выше своей версии — пробная отправка одного пакета, при успехе Active; `device_unknown` — Unenrolled; `device_revoked` — Revoked |
| Suspended | Пакеты не отправляет; раз в сутки выполняет check-in, а без `deviceId` — регистрацию; сбор в буфер продолжается | Успешный check-in или регистрация — Active; `device_unknown` — Unenrolled; `device_revoked` — Revoked; `enrollment_key_invalid` — EnrollmentBlocked |
| Revoked | Удаляет ключ устройства, сессию и буфер, прекращает сбор и обращения | Только переустановка с новым `installationId` |
| IdentityConflict | Пакеты не отправляет; раз в сутки выполняет check-in, а если подпись невозможна — регистрацию; сбор в буфер продолжается | Успешный check-in или регистрация после `resolveDeviceIdentity` — Active; `device_revoked` — Revoked; переустановка по RB-11 |

`device_unknown` из любого состояния, кроме Revoked, ведёт в Unenrolled: сервер не знает устройство, например после восстановления базы или удаления организации, и агент регистрируется заново без участия техника (`04`, «Отзыв и повторная регистрация»). Буфер в любом состоянии ограничен `maxBufferDays` и 100 МБ; при переполнении удаляются самые старые пакеты, а счётчик `droppedBatchCount` передаётся в check-in. Модельный тест автомата проходит каждую строку таблицы и каждый код каталога в каждом состоянии.

## API портала

Портал использует серверную сессию сотрудника (`PortalSession`) и CSRF-токен (`CsrfToken`) для изменений. Списки возвращают cursor pagination, максимум 100 записей. Cursor связан с операцией, организацией и фильтром; чужой или изменённый cursor — 400 `invalid_cursor`. Изменения finding и политики требуют `If-Match`: устаревшая ревизия — 412 `revision_mismatch`, отсутствующий заголовок — 428 `if_match_required`. Тело запроса портала ограничено 65536 байт. Префикс `{org}` означает `/api/v1/organizations/{organizationId}`. Роли: A — Admin, T — Technician, R — Reader (`04`, «Вход сотрудников и роли»).

Дополнительные фильтры списков finding: `assignedTo=me` выбирает назначения текущему сотруднику из серверной сессии; `overdue=true` выбирает `dueAt < now` по серверному времени. Оба ограничивают выборку состояниями `technicalState=open`, `workflowState=new|in_progress`, действующими субъектами (`retiredAt=null`) и активными организациями. Другие значения отклоняются как `schema_violation`. Фильтры пересекаются с остальными и применяются до пагинации. Cursor для `assignedTo=me` связан с Entra ID сотрудника. Время проверяется заново на каждой странице; очередь является живой выборкой, а не снимком.


| operationId | Метод и путь | Роли | Повтор и конкуренция | Успех |
| --- | --- | --- | --- | --- |
| getCurrentStaff | GET `/api/v1/me` | A, T, R | Возвращает роли и CSRF-токен сессии | 200 CurrentStaff |
| listStaff | GET `/api/v1/staff` | A, T, R | cursor | 200 StaffUserPage |
| listOrganizations | GET `/api/v1/organizations` | A, T, R | cursor; область чтения всех организаций; сводка: статус M365, открытые critical и warning, активные устройства, из них со свежим полным сканом, платформы и время последнего скана, `coverageAt` с числителем и знаменателем (`freshPairs`, `requiredPairs`) | 200 OrganizationOverviewPage |
| createOrganization | POST `/api/v1/organizations` | A | Создаёт политику v1 и `tenant_connection` в `not_connected` | 201 Organization |
| getOrganization | GET `{org}` | A, T, R | — | 200 Organization |
| updateOrganization | PATCH `{org}` | A | Хотя бы одно поле; последняя запись выигрывает, аудит | 200 Organization |
| changeOrganizationLifecycle | POST `{org}/lifecycle` | A | `idempotencyKey` в теле; раздел «Жизненный цикл организации» | 200 Organization |
| createOrganizationExport | POST `{org}/exports` | A | `idempotencyKey` в теле | 202 OrganizationExport |
| getOrganizationExport | GET `{org}/exports/{exportId}` | A | — | 200 OrganizationExport |
| downloadOrganizationExport | GET `{org}/exports/{exportId}/download` | A | Аудит каждого чтения | 200 `application/zip` |
| listAuditEvents | GET `{org}/audit-events` | A | cursor; аудит каждого чтения | 200 AuditEventPage |
| listPolicyRevisions | GET `{org}/policy-revisions` | A, T, R | cursor | 200 PolicyRevisionPage |
| createPolicyRevision | POST `{org}/policy-revisions` | A | `If-Match` = `"<текущая версия>"` | 201 PolicyRevision + ETag |
| previewPolicyImpact | POST `{org}/policy-impact` | A | PolicyRevisionCreate, If-Match; согласованный снимок без записи | 200 PolicyImpact |
| getCollectionQuality | GET `{org}/collection-quality` | A, T, R | Текущие данные, совместимость и матрица квалификации | 200 CollectionQuality |
| listPolicyTemplates | GET `/api/v1/policy-templates` | A, T, R | cursor; includeArchived=true | 200 PolicyTemplatePage |
| createPolicyTemplate | POST `/api/v1/policy-templates` | A | PolicyTemplateCreate | 201 PolicyTemplate + ETag |
| getPolicyTemplate | GET `/api/v1/policy-templates/{templateId}` | A, T, R | Текущая версия | 200 PolicyTemplate + ETag |
| listPolicyTemplateRevisions | GET `/api/v1/policy-templates/{templateId}/revisions` | A, T, R | cursor; новые первыми | 200 PolicyTemplatePage |
| createPolicyTemplateRevision | POST `/api/v1/policy-templates/{templateId}/revisions` | A | If-Match; PolicyTemplateRevisionCreate; включая archived | 201 PolicyTemplate + ETag |
| previewPolicyTemplate | POST `/api/v1/policy-templates/{templateId}/preview` | A | If-Match шаблона; PolicyTemplatePreviewRequest | 200 PolicyTemplatePreview + ETag |
| applyPolicyTemplate | POST `{org}/policy-template-applications` | A | If-Match политики; PolicyTemplateApplyRequest; token предпросмотра | 200 PolicyTemplateApplication |
| getTenantConnection | GET `{org}/m365-connection` | A, T, R | — | 200 TenantConnection |
| startTenantConsent | POST `{org}/m365-connection/consent` | A | Тело `tenantHint`; ссылка только для ожидаемого tenant, действует 7 суток | 201 ConsentStart |
| verifyTenantConnection | POST `{org}/m365-connection/verify` | A | Повтор после успеха возвращает активное подключение | 200 TenantConnection |
| disconnectTenant | POST `{org}/m365-connection/disconnect` | A | Идемпотентно; сначала журнал безопасности | 200 TenantConnection |
| listCollectionRuns | GET `{org}/collection-runs` | A, T, R | cursor; у `running` — `progress` и уже завершённые модули | 200 CollectionRunPage |
| requestCollection | POST `{org}/collection-runs` | A, T | `idempotencyKey`; незавершённый запуск объединяет запросы | 202 CollectionRun |
| listFindingsAcrossOrganizations | GET `/api/v1/findings` | A, T, R | cursor; область чтения всех организаций; фильтры как у listFindings; `Accept-Language` | 200 FindingPage |
| listVerifiedFindingEvents | GET `/api/v1/findings/verified` | A, T, R | обязательная ISO-неделя `week` не позже текущей, иначе 422 `validation_failed`; cursor связан с неделей; события `resolved/source_change` из показателя `verified` по убыванию времени и ID | 200 VerifiedFindingEventPage |
| getFindingWeeklySummary | GET `/api/v1/findings/weekly-summary` | A, T, R | `weeks` от 1 до 26, по умолчанию 8, иначе 422 `validation_failed`; область чтения всех организаций; только числа, подраздел «Сводка недель по всем клиентам» | 200 FindingWeeklySummary |
| listAssessments | GET `{org}/assessments` | A, T, R | cursor; фильтры `subjectType`, `subjectKey`, `deviceId` (UUID устройства, включает его диски), `checkId`, `scope` (current или all); `Accept-Language` | 200 AssessmentPage |
| listFindings | GET `{org}/findings` | A, T, R | Фильтры `technicalState`, `freshness`, `severity`, `checkId`, `workflowState` (несколько значений через запятую); `Accept-Language` | 200 FindingPage |
| getFinding | GET `{org}/findings/{findingId}` | A, T, R | `Accept-Language` | 200 Finding + ETag |
| patchFinding | PATCH `{org}/findings/{findingId}` | A, T | `If-Match` обязателен; `Accept-Language` | 200 Finding + ETag |
| changeFindingAteraLink | POST `{org}/findings/{findingId}/atera-link` | A, T | `If-Match`; `AteraFindingLinkChange`, ручное подтверждение клиента и находки | 204 + ETag |
| decideFindingRisk | POST `{org}/findings/{findingId}/risk-decisions` | A | `If-Match` обязателен; `Accept-Language`; запись `risk_decision` | 200 Finding + ETag |
| listFindingEvents | GET `{org}/findings/{findingId}/events` | A, T, R | cursor | 200 FindingEventPage |
| listReports | GET `{org}/reports` | A, T, R | cursor; `summary` у `ready` | 200 ReportPage |
| listReportsAcrossOrganizations | GET `/api/v1/reports` | A, T, R | cursor связан с периодом; ровно один из `week` (существующая ISO-неделя не позже текущей) и `month` (`YYYY-MM` не позже текущего месяца), иначе 422 `validation_failed`; область чтения всех организаций; активные клиенты по имени | 200 OrganizationWeekReportsPage |
| createReport | POST `{org}/reports` | A, T | Только завершённая неделя или календарный месяц; `composition` — состав блоков и комментарий (иначе состав по умолчанию), нарушенный состав — 422; `replacesReportId` — исправление готового отчёта (следующая версия); без него один отчёт на kind, период и язык: повтор возвращает существующую последнюю версию, `failed` ставит в генерацию заново, `ready` не меняет | 202 Report |
| downloadReport | GET `{org}/reports/{reportId}/download` | A, T, R | Аудит каждого чтения; `format=html` (по умолчанию) или `csv`, иное — 422 `validation_failed` | 200 `text/html` или `text/csv` |
| printReport | GET `{org}/reports/{reportId}/print` | A, T, R | Аудит каждого чтения; отдельный документ для печати исходного готового HTML, не генерация | 200 `text/html`, inline, собственная CSP |
| previewReport | POST `{org}/reports/preview` | A, T | Те же период, роли и проверка состава, что createReport; строка `report`, файл и задание не создаются; ответ — адрес HTML и состояние блоков | 200 ReportPreview |
| getReportPreview | GET `{org}/reports/preview?token=` | A, T | Токен из previewReport, связан с сотрудником, клиентом и сроком 30 минут; HTML строится из текущих данных, с пометкой «Utkast»; аудит `report.preview`; заголовки как у printReport | 200 `text/html`, inline, собственная CSP |
| listReportBlocks | GET `/api/v1/report-blocks` | A, T, R | Каталог блоков по видам отчёта: названия и описания на трёх языках, закрепление, варианты, состав по умолчанию | 200 ReportBlockCatalog |
| listReportTemplates | GET `/api/v1/report-templates` | A, T, R | `kind`, `includeArchived`, cursor; встроенные шаблоны на первой странице | 200 ReportTemplatePage |
| createReportTemplate | POST `/api/v1/report-templates` | A | Только блоки, порядок и варианты; комментарий схемой не принимается | 201 ReportTemplate + ETag |
| getReportTemplate | GET `/api/v1/report-templates/{templateId}` | A, T, R | Встроенный или сохранённый шаблон | 200 ReportTemplate + ETag |
| updateReportTemplate | PUT `/api/v1/report-templates/{templateId}` | A | Переименование, новый состав или архивирование; `If-Match`; встроенный — 409 | 200 ReportTemplate + ETag |
| getOrganizationReportSettings | GET `{org}/report-settings` | A, T, R | Шаблон недельного отчёта клиента; null — встроенный | 200 OrganizationReportSettings |
| updateOrganizationReportSettings | PUT `{org}/report-settings` | A | Только неархивный шаблон вида weekly; `null` — встроенный; аудит `organization.report_settings_change` | 200 OrganizationReportSettings |
| listRevisions | GET `{org}/revisions` | A, T, R | cursor; черновик и финальные ревизии | 200 RevisionSummaryPage |
| createRevision | POST `{org}/revisions` | A, T | Один черновик; periodStart только у первой ревизии; переносит открытые рекомендации | 201 Revision |
| getRevision | GET `{org}/revisions/{revisionId}` | A, T, R | ETag; у черновика показатели на periodEnd, у финальной — сохранённые | 200 Revision |
| updateRevision | PUT `{org}/revisions/{revisionId}` | A, T | If-Match; полная замена черновика; финальная — 409 | 200 Revision |
| finalizeRevision | POST `{org}/revisions/{revisionId}/finalize` | A, T | If-Match; сохраняет показатели и делает ревизию неизменяемой | 200 Revision |
| printRevision | GET `{org}/revisions/{revisionId}/print` | A, T, R | Аудит каждого чтения; финальная — из снимка финализации, черновик — с пометкой «utkast»; CSP как у printReport | 200 `text/html`, inline |
| createEnrollmentKey | POST `{org}/enrollment-keys` | A | Секрет показывается один раз; не больше двух активных ключей | 201 EnrollmentKey |
| listEnrollmentKeys | GET `{org}/enrollment-keys` | A | cursor, без секрета; число устройств по ключу | 200 EnrollmentKeySummaryPage |
| revokeEnrollmentKey | POST `{org}/enrollment-keys/{keyId}/revoke` | A | Идемпотентно; сначала журнал безопасности | 204 |
| createBackupUploadKey | POST `{org}/backup-upload-keys` | A | Секрет показывается один раз; не больше 20 активных ключей, обычно один на сервер с бэкапом | 201 BackupUploadKey |
| listBackupUploadKeys | GET `{org}/backup-upload-keys` | A | cursor, без секрета; время последней загрузки и число заданий по ключу | 200 BackupUploadKeySummaryPage |
| revokeBackupUploadKey | POST `{org}/backup-upload-keys/{keyId}/revoke` | A | Идемпотентно; сначала журнал безопасности; документ ключа больше не участвует в SYS-005/SYS-006 | 204 |
| listBackupWorkloads | GET `{org}/backup-workloads` | A, T, R | Задания из последних документов активных ключей и последний restore-тест по каждому; не оценка | 200 BackupWorkloadList |
| createBackupRestoreTest | POST `{org}/backup-restore-tests` | A, T | testedAt не в будущем; запись неизменяема; последняя по заданию — источник restore-полей SYS-006, если их не сообщает источник бэкапа | 201 BackupRestoreTest |
| listDirectoryAccounts | GET `{org}/directory-accounts` | A, T | Имена учётных записей AD только для техника; аудит каждого чтения; признак stale по inactiveDays текущей политики | 200 DirectoryAccountList |
| listPendingRegistrations | GET `/api/v1/pending-registrations` | A | Ожидающие заявки за 24 часа, `cursor` и `limit` до 100 на страницу | 200 PendingRegistrationList |
| approvePendingRegistration | POST `{org}/pending-registrations/{requestId}/approve` | A | `verificationCode` из read-only вывода Atera сверяется на сервере с ключом заявки; полный код в списке портала не раскрывается; аудит; одно решение | 204 |
| getDeviceCheckReview | GET `{org}/devices/{deviceId}/check-review` | A, T, R | Полная принятая agent projection, текущие timestamps, отдельные vendor/Atera источники | 200 DeviceCheckReview |
| listDevices | GET `{org}/devices` | A, T, R | cursor; фильтры `enrollmentKeyId`, `status`. Поле `latestScanRequest` показывает состояние последнего запроса к агенту и время его создания и истечения | 200 DevicePage |
| updateDevice | PATCH `{org}/devices/{deviceId}` | A | Только `displayName`; аудит | 200 Device |
| revokeDevice | POST `{org}/devices/{deviceId}/revoke` | A | Идемпотентно; сначала журнал безопасности, затем `revoked_installation` | 204 |
| resolveDeviceIdentity | POST `{org}/devices/{deviceId}/identity-resolutions` | A | `accept_new_fingerprint`, `accept_new_key` или `keep`; без конфликта этого вида — устройство без изменений; аудит | 200 Device |
| requestDeviceScan | POST `{org}/devices/{deviceId}/scan-requests` | A, T | `idempotencyKey`, срок 24 ч, один незавершённый запрос на устройство | 202 ScanRequest |
| listWindowsReleases | GET `/api/v1/windows-releases` | A, T, R | cursor; фильтры `securityMonth`, `state`; платформенные данные | 200 WindowsReleasePage |
| importWindowsReleases | POST `/api/v1/windows-releases/imports` | A | Записи месяца из MSRC CVRF или ручной ввод в состоянии draft; совпадающие со сверенными пропускаются, противоречащие им — 422 `validation_failed` | 202 WindowsReleaseMonth |
| verifyWindowsReleaseMonth | POST `/api/v1/windows-releases/months/{securityMonth}/verify` | A | Идемпотентно; вводит записи месяца в действие и ставит `patch_level_sweep` всех организаций; месяц без записей — только с `noNewReleases=true`, иначе 422 `validation_failed` | 200 WindowsReleaseMonth |
| listPatchBranchAttestations | GET `/api/v1/windows-releases/attestations` | A | История подтверждений веток с пагинацией | 200 PatchBranchAttestationPage |
| listPatchEsuEvidence | GET `{org}/devices/{deviceId}/esu-evidence` | A | История ESU этого устройства с пагинацией | 200 PatchEsuEvidencePage |
| createPatchBranchAttestation | POST `/api/v1/windows-releases/attestations` | A | Подтверждение ветки и месяца по источнику; запись сохраняет проверяющего и время | 200 PatchProofReceipt |
| revokePatchBranchAttestation | POST `/api/v1/windows-releases/attestations/{attestationId}/revoke` | A | Отзывает подтверждение без удаления истории; ставит пересчёт | 204 |
| createPatchEsuEvidence | POST `{org}/devices/{deviceId}/esu-evidence` | A | Подтверждение ESU для устройства и периода, аудит и пересчёт | 200 PatchProofReceipt |
| revokePatchEsuEvidence | POST `{org}/devices/{deviceId}/esu-evidence/{evidenceId}/revoke` | A | Отзыв в пределах клиента и устройства, аудит и пересчёт | 204 |

Аудит:

- policy.template_apply содержит templateId, templateRevision, policyVersion; повтор по квитанции не пишет событие повторно.

- **Изменения.** Каждое изменение портала пишет `audit_event` своей организации; `createOrganization` — в аудит созданной организации. Изменения каталога выпусков — платформенные: автор и время записываются в `importedBy`, `verifiedBy` и `verifiedAt` и в журнал запросов сервиса.
- **Чтения.** Выдача отчёта и экспорта и чтение журнала аудита пишут аудит при каждом обращении (расширение `x-audit-read`).
- **Прочие чтения** аудитом не сопровождаются: журнал запросов сервиса с `entraUserId`, операцией и организацией хранится 90 дней в Log Analytics (`04`, «Вход сотрудников и роли»).

Повтор с тем же `idempotencyKey` возвращает прежний результат, тот же ключ с другим телом — 409 `idempotency_conflict`.

Запрос повторной проверки (`requestDeviceScan`) хранится сущностью `scan_request`:

- состояния: `requested` после создания, `delivered` после выдачи `pendingScanRequestId` в конфигурации, `completed` после приёма пакета с этим `scanRequestId`, `expired` по истечении 24 часов;
- агент узнаёт о запросе при check-in и выполняет полный сбор без случайной задержки;
- офлайн-устройство немедленной проверки не обещает.

Языковые заголовки. `listAssessments`, `listFindings`, `listFindingsAcrossOrganizations`, `getFinding`, `patchFinding` и `decideFindingRisk` принимают необязательный `Accept-Language` (nb, nn, en; иначе nb, без ошибки) и отвечают с `Content-Language`. На выбранном языке отдаются `Finding.title`, `Finding.recommendation` и `Assessment.explanation`. Если перевода нет, API отдаёт текст на nb с `Content-Language: nb`, а портал помечает его «перевод отсутствует».

Выдача файлов:

- Отчёты и экспорт выдаются только через сервис; Blob-контейнер приватный, публичных ссылок нет.
- `downloadReport` принимает необязательный `format=html|csv` (по умолчанию `html`; иное значение — 422 `validation_failed`) и отвечает с заголовками `Content-Type: text/html; charset=utf-8` (для `csv` — `text/csv; charset=utf-8`), `Content-Disposition: attachment; filename="<kind>-<клиент>-<период>-v<версия>.html"` (для `csv` — `.csv`; только строчные ASCII-буквы, цифры и дефисы, имя клиента усечено до 40 знаков и опускается, если от него ничего не осталось, например `monthly-treverk-as-2026-10-v2.html`), `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:` и `Cache-Control: private, no-store`.
- `downloadOrganizationExport` отдаёт `application/zip` как attachment с `nosniff` и `no-store`.
- До состояния `ready` обе выдачи отвечают 409 `resource_not_ready`.

## Отчёт и покрытие

Отчёт формируется только в HTML: `ReportCreate.format` и `Report.format` принимают единственное значение `html`. Отчёт самодостаточен — без скриптов и внешних ресурсов, с print stylesheet; PDF клиент получает печатью из браузера: пункт «PDF» в меню скачивания открывает `printReport` (с аудитом) в скрытом same-origin фрейме с собственной CSP без скриптов и вызывает диалог печати; стили старого отчёта не зависят от текущего портала (INV-257); серверного PDF нет. Таблица CSV — не второй формат отчёта, а проекция того же снимка при выдаче: проблемы, открытые на конец выбранного периода, в языке и timezone отчёта, UTF-8 с BOM, разделитель `;`, потенциальные формулы, включая пробелы перед `=`, `+`, `-`, `@` и начальные табуляцию/CR/LF, получают ведущий апостроф; кавычки/разделители/переводы строк экранируются (INV-259). Проекция включает только OpenAtEnd исходного immutable snapshot, без закрытых находок других секций или новых live событий (INV-258). Отдельный файл не хранится; каждая выдача пишет `report.download`.

Язык отчёта — `Organization.reportLanguage`; `Report.language` фиксируется при генерации, смешения языков нет:

- нет перевода текста правила — `state=failed`, `failureCode=translation_missing`;
- иной сбой генерации — `failureCode=generation_error`;
- переход в `failed` поднимает оповещение; повторный `createReport` за тот же kind, период и язык ставит такой отчёт в генерацию заново (`failed` → `queued`), а отчёт `ready` не меняет;
- резервный язык не используется до ответа на вопрос 9 в `08`;
- новая `ruleVersion` вводится в действие только с текстами на nb, nn и en.

Для `kind=weekly` период — ISO-неделя с понедельника 00:00 по понедельник 00:00 в timezone организации; UTC-границы хранятся. `createReport` с `kind=weekly` принимает только такие границы и только завершённую неделю (`periodEnd` не позже текущего момента); иные границы, текущая и будущая неделя — 422 `validation_failed`. Свежесть и `coverageAt` в отчёте считаются на `periodEnd`. Задание `weekly_report` создаёт отчёт за завершённую неделю автоматически в понедельник 06:00 и догоняет пропущенные недели, не глубже 4 и не раньше недели создания организации. В P1–P2 отчёт выдаётся сотрудникам через портал, клиенту его передаёт техник.

**Снимок отчёта.** При генерации сервис один раз записывает неизменяемый снимок (`report.snapshot`), и HTML строится только из него:

- версии политики, действовавшие в периоде, состояние подключения Microsoft 365 на момент генерации и последний запуск сбора до конца периода. Метрики считаются на `periodEnd`, а состояние подключения при догоне пропущенной недели относится к моменту после конца периода;
- состав пар покрытия: субъект, проверка, категория (обязательная, informational, not_applicable), результат, severity, причина, `observedAt`, свежесть на `periodEnd`, определённость в периоде и активность субъекта на конец периода; счётчики и метрики покрытия;
- события периода, проблемы, открытые на конец периода, решения о риске и недоступные данные.

Поэтому смена ролей, исключений и политики, возврат субъекта и удаление evidence после генерации не меняют показатели закрытой недели. Строку `ready` изменить нельзя: UPDATE отклоняет триггер базы; исправление — новая версия отчёта за тот же период и вид (раздел «Состав, шаблоны и версии отчёта»), прежняя версия остаётся готовой и доступной. Если файл в Blob потерян, при выдаче он строится заново из снимка; заголовки и рекомендации берутся при этом из текстов текущей версии правил.

**Сводка отчёта.** В той же транзакции, что и переход в `ready`, сервис записывает `Report.summary` — числа карточек сводки HTML, посчитанные из снимка той же функцией, что строит HTML: открытые `critical` и `warning` на конец периода, события открытия и подтверждённого устранения (`opened`, `verified` с причиной `source_change`), `coverageAt`, compliance, число пар «Недоступных данных» и итог последнего завершённого запуска сбора M365 до конца периода. У `queued` и `failed` поле равно `null`. У отчёта `ready`, сформированного до появления поля, оно тоже `null`: строку `ready` не переписывают. Ограничение базы «`ready` только с `summary`» вводится отдельной миграцией после выкатки, когда предыдущая версия сервиса перестаёт быть целью отката: до этого правило держит сервис, и откат возвращает прежний сервис без восстановления базы.

С v18 карточка берёт итоги документа из `summary.period`. Повторная регистрация того же ПК учитывается по правилам документа. За неделю `newFindings` показывает новые отклонения по результатам проверок, отдельно указаны открытые из-за изменения проверок (`fromCheckChanges`). В v18–v20 за месяц последние уже включены в `newFindings`. С v21 изменения проверок всегда вынесены отдельно. В `confirmedFixes` входят подтверждённые проверкой устранения, включая автоматические. Прочие закрытия (`otherClosures`) учитываются отдельно. `freshDevices` из `devices` относятся к ПК с агентом. Для неполного месяца `partialFrom` указывает первый день наблюдения. Отдельно указываются ПК без подтверждённого агента из списка Atera (`missingAgents` из `ateraPcs`, оба поля равны `null` без данных Atera), отсутствие свежих ответов, пробелы в данных Microsoft 365 и резервных копий. Доля свежих результатов проверок по объектам не равна доле ответивших ПК. Если `period` отсутствует, портал явно подписывает счётчики событий и не восстанавливает итоги по текущим данным.

Содержание отдельно для Microsoft 365 и Windows:

- **Новые проблемы** — первые `opened` с `source_change`. До v21 сюда входили и `reopened`.
- **Исправленные** — `resolved` с `source_change`, с v21 только последнее закрытие для каждого закрытого на конец периода отклонения.
- **Продолжающиеся** проблемы.
- **Критические сейчас** — открытые `critical`.
- **Решения о риске** — «принятые риски» и «подавленные срабатывания» раздельно.
- **Отдельные категории без засчитывания как исправление** — изменения правил, изменения политики, «стали неприменимыми» (`resolved` с `applicability_change`) и выведенные субъекты.
- **Недоступные данные** с причинами и статусом модулей M365.
- **Счётчики** informational, not_applicable и «не настроено политикой».
- **Устройства** без свежего полного сбора (SYS-001) с `lastSeenAt` и отдельно — не выходившие на связь в периоде.
- **Покрытие** — `coveragePeriod`, `coverageAt` на `periodEnd`, доля stale и compliance; дата измерения и источник.

Отчёт, который впервые формируется за период старше 90 дней, строится из `basisSnapshot` и `finding_event`, а истёкшие подробности помечаются «подробности удалены по сроку хранения». Уже сформированный отчёт выдаётся из своего снимка.

Определения:

- **Обязательная проверка** — проверка с режимом `assessed` в действующей ревизии политики; собираемая проверка, кроме того, должна входить в `activeCheckIds`.
- **Применимая пара** — пара (субъект, проверка), у которой текущая оценка не not_applicable. Для M365-002 субъекты — только пользователи с привилегированной ролью.
- **Активный субъект.** Пользователь — присутствует в последнем полном списке `/users` и не выведен из учёта. Устройство на момент t — `status=active`, `enrolledAt` ≤ t и последний check-in не старше 14 суток (не dormant); в периоде — устройство с хотя бы одними сутками в `device_presence` внутри периода, то есть с подтверждённой доступностью. Остальные устройства показываются отдельным счётчиком «не выходили на связь». Tenant — подключение `active`; подключённый tenant до первого сбора тоже активен: его обязательные проверки дают пары без данных, и покрытие равно 0, а не «нет данных». У организации без подключения пар M365 нет, и покрытие — «нет данных».
- **Определённая оценка** — `result` pass или fail.
- **Покрытие для NFR-03** — `coveragePeriod`, из знаменателя которого исключены пары, у которых за период нет определённой оценки, а последняя оценка — unknown с причиной `license_missing` или `enforcement_unconfirmed` (ограничение tenant клиента или неподтверждённая семантика источника). Его считают по строкам снимка отчёта для критериев пилота (`01`, NFR-03); сам отчёт показывает `coveragePeriod` без исключений, а такие пары — с причиной в «Недоступных данных».
- **«Не настроено политикой»** — пары в режиме informational из-за отсутствующих входных настроек (WIN-010 без `expectedTenantId` и без активного подключения Microsoft 365, WIN-003 без одобренных продуктов).

Метрики:

- **Покрытие на момент t** (`coverageAt`) = свежие pass и fail обязательных применимых пар активных субъектов / все такие пары на момент t.
- **Покрытие периода** (`coveragePeriod`) = пары, у которых есть хотя бы одна определённая оценка с `observedAt` в периоде / обязательные применимые пары субъектов, активных в периоде, по политике на конец периода.
- **Compliance** = свежие pass / (свежие pass + свежие fail) на момент; при нулевом знаменателе выводится «нет данных».

Informational исключаются из числителя и знаменателя, not_applicable — из знаменателя; обе группы показываются счётчиками. Принятые риски остаются fail в compliance. Портал показывает `coverageAt` на текущий момент; сервис и отчёт используют одну функцию расчёта. Список клиентов отдаёт рядом с `coverageAt` его числитель и знаменатель: `freshPairs` — пары со свежим pass или fail, `requiredPairs` — все обязательные применимые пары активных субъектов. Это те же числа, что отчёт на тот же момент называет парами со свежим ответом из всех обязательных; при `requiredPairs` = 0 `coverageAt` равен `null`. Сводка готового отчёта `Report.summary` несёт те же два поля из снимка отчёта; у сводки, записанной до их появления, они равны `null`, потому что записанная сводка не пересчитывается.

Пример для Microsoft 365. В tenant четыре включённых member-пользователя U1…U4 и гость G; U3 — единственный глобальный администратор. Чтение методов U4 закончилось таймаутом. В последнем запуске модуль политики авторизации получил `temporary_error`, поэтому текущая оценка M365-006 — unknown. Pass M365-006 получен во вторник той же недели и остался в истории. Обязательные проверки: M365-001, M365-002, M365-003, M365-005 и M365-006; в политике этого клиента M365-004 переведена в informational, M365-007 — informational по умолчанию.

| Субъект | M365-001 | M365-002 | M365-003 | M365-005 | M365-006 |
| --- | --- | --- | --- | --- | --- |
| U1 | pass, свежий | — | — | — | — |
| U2 | fail, свежий | — | — | — | — |
| U3 | pass, свежий | pass, свежий | — | — | — |
| U4 | unknown (`temporary_error`) | — | — | — | — |
| G | not_applicable | — | — | — | — |
| Tenant | — | — | fail, свежий | fail, свежий | unknown (`temporary_error`); pass во вторник |

Знаменатель — 8 пар: M365-001 у U1…U4, M365-002 у U3 и три проверки tenant. Числитель `coverageAt` — 6 свежих определённых оценок, без двух unknown. `coverageAt` = 6/8 = 75,0%. Если все оценки таблицы получены в отчётной неделе, `coveragePeriod` = 7/8 = 87,5%: у M365-006 есть определённая оценка в периоде (pass во вторник), у M365-001 пользователя U4 — нет. Compliance = 3/6 = 50%. Счётчики:

- informational — 1: M365-004 у tenant (informational-оценка всегда `result=null` и not_applicable не бывает; M365-007 отложена и оценок не имеет, informational-пара без оценки не считается);
- not_applicable — 1: M365-001 у G;
- unknown — 2, stale — 0.

Informational, not_applicable и принятые риски не скрывают недостаток покрытия. Compliance не означает вероятность безопасности и не сравнивается между разными версиями политик без пояснения.

### Месячный период

`Report.kind` и `ReportCreate.kind` обязательны: `weekly` либо `monthly`. Месяц — с первого числа 00:00 до первого числа следующего месяца 00:00 в timezone организации; обе границы преобразуются в UTC независимо, включая DST. Поддерживаемые годы2000–9998. Только завершённый месяц: неверные границы/текущий/будущий месяц → 422 `validation_failed` (INV-260). Unique(organizationId, kind, periodStart, language): месяц с понедельника не конфликтует с неделей (INV-261). Повторный POST возвращает тот же ready, failed повторяется; Readers только читают (INV-262). Задание `monthly_report` создаёт месячный отчёт автоматически 1-го числа в 06:00 по времени организации встроенным составом «Månedsrapport», без предпросмотра и участия сотрудника; отчёт уже созданного месяца и языка не меняется (INV-347). Сотрудник может по-прежнему создать отчёт или его исправление через `createReport`.

Снимок версии5 сохраняет внешний source/execution basis и прежние Kind, PeriodKey (`YYYY-MM`, у недели ISO-неделя; прежнее внутреннее IsoWeek читается для совместимости), техническую часть за весь месяц, Monthly и `softwareRisks`. Последнее содержит сохранённый WIN-016 assessment при завершении периода: assessmentId, subject, observedAt, result/severity/fresh, локализованное объяснение, KEV status/revision/source SHA-256. Повторные текущие политики и live feed при генерации/восстановлении не читаются для обновления этих фактов. Неактивные/informational пары не получают assessed softwareRisks; устаревшее наблюдение помечается явно. SHA остаётся в машинном immutable basis, человеческий HTML показывает дату/версию и ограничения. Старые снимки версий1/2 читаются как weekly; версии3/4 продолжают читаться без softwareRisks. Ready неизменяем; потерянный HTML восстанавливается из его снимка, не из текущих данных (INV-263). Месячные отчёты не входят в `listReportsAcrossOrganizations` недели; сводка недель считает события, а не число месячных файлов (INV-271).

Новые недельные и месячные отчёты используют снимок версии6 с тем же составом фактов. Таблицы с тремя и более колонками на узком экране прокручиваются в собственной области с локализованной подсказкой и доступом с клавиатуры; ширина страницы не увеличивается. При печати область раскрывается, строки переносятся по ширине колонок. Изменение разметки применяется только к версии6 и последующим: восстановление снимков версий1–5 сохраняет прежние HTML и CSS, не переводя готовый отчёт на новый шаблон.

Начиная с версии7 снимок дополнительно содержит `monitoring` — источники клиента на periodEnd: подключение Microsoft 365 (статус, последний сбор, число учётных записей и администраторов, окно свежести — наименьшее из активных проверок M365, 48 ч по умолчанию) и каждое не отозванное устройство (имя, платформа, дата регистрации, время последних данных, состояние `fresh`, `stale`, `dormant` или `none`; окно — окно SYS-001, 72 ч по умолчанию). Устройство свежее, если его последний полный скан до periodEnd внутри окна и оно не dormant; серверные проверки данными устройства не считаются. Недельный отчёт показывает после «Kort fortalt» блок «Dette følger vi med på» только по источникам клиента, отсутствующие источники — одной строкой; технический раздел Microsoft 365 не выводится при `not_connected`, раздел платформы — без её устройств; пустые категории находок сводятся в одно предложение; устройства без свежих данных перечисляются по имени и никогда не показываются как исправные. В месячном отчёте устройство без данных больше 7 суток (или зарегистрированное больше 7 суток назад без данных) попадает в «Trenger svar fra dere», «Utenfor avtalen» перечисляет отсутствующие источники, показатели ПК и Microsoft 365 скрываются у клиента без этого источника; техническое приложение не повторяет «Kort fortalt». Снимки версии6 и раньше рисуются прежним кодом побайтно одинаково.

Начиная с версии8 снимок дополнительно содержит `backups` — задания резервного копирования из `expectedWorkloadIds` SYS-005 на periodEnd (не больше 50): продукт, сервер и имя задания, последний успех, состояние последней попытки, срок хранения, immutable, последний restore-тест и оценки задания `ok`, `fail` или `unknown` по тем же правилам, что SYS-005 и SYS-006 (restore — только для заданий из `expectedWorkloadIds` SYS-006). Если последний документ на periodEnd несвежий или неполный, все задания — `unknown`, никогда не «в порядке». Пути, файлы и тексты событий в снимок не попадают. Недельный отчёт и техническое приложение месячного показывают таблицу заданий, месячный — плитку «Sikkerheitskopi» на странице источников с числом заданий в порядке и названиями остальных. `backups` отсутствует, если SYS-005 на periodEnd не включена. Снимки версии7 и раньше рисуются прежним кодом побайтно одинаково.

Начиная с версии 9 недельный и месячный отчёт строятся из блоков состава, сохранённого в снимке (раздел «Состав, шаблоны и версии отчёта»); прежние разделы и абзацы выше относятся к снимкам версий 1–8, которые рисуются побайтно как раньше.

Для DNS снимок содержит externalEvidence: последние current assessments на periodEnd, последний подтверждённый fail каждой пары и assessments, связанные с событиями периода. Фиксируются режим/результат/reason, source/evaluated policy versions, ruleVersion, observedAt/evaluatedAt, сохранённые explanation/recommendation, sourceBinding и закрытый evidence envelope. ReportEvent.assessmentId связывает переход с basis. Исторический fail не выдаётся за текущую оценку. Snapshot хранит immutable scope/profile/asset revisions, ожидаемые checks, версии/digests tool/rules, report digest, source identity/kind/time, execution image/approval/budgets/deadline и request/output digests receipt. HMAC signatures, ключи и lease token не копируются. Несовпадение scope/profile/tool/sourceBinding прерывает построение (INV-295). Истёкшие execution details явно помечаются source_details_expired; отсутствующее evidence — no_evidence. Operator остаётся unverified, cancelled/failed без receipt не получает managed provenance. Ready basis сохраняется с отчётом по его сроку хранения, даже если исходные нормализованные runs удалены через90дней. HTML показывает provenance, измерение, версии и ограничения в assessed и informational режимах; raw, UUID и digests в человеческий вывод не попадают.


### Месячный отчёт: разделы и правила

Перед техническим приложением стоят три клиентские страницы: итог/решения/тренд, выполненные работы/открытые вопросы, охват/ежедневная сетка/границы подтверждения. HTML статичен, без скриптов и внешних ресурсов; клиентские страницы содержат имена ПК и счётчики аккаунтов, но не UPN, check IDs, процент безопасности или timezone. Недоверенные строки экранируются; заголовки download/print прежние (INV-273). Общий контакт берётся из `Reports:Contact` (Name, Phone, Email); пустая настройка не создаёт выдуманного контакта.

Только resolved/source_change — подтверждённое исправление; риск, ESU, policy_change и вывод устройства из учёта не считаются исправлением (INV-265). Три группы: automatic для SYS-003/WIN-004/WIN-007; technician для прочих при записанном сигнале между последним открытием эпизода и исправлением; иначе unattributed (INV-264). Сигналы — staff-переход в in_progress, созданная Atera delivery, сохранённая техником ссылка на заявку Atera (`finding.atera_ticket_linked_at`) либо записанный запрос перепроверки устройства. Наличие сигнала не заменяет новый технический результат. С версии 9 unattributed печатается отдельно («Rettet uten registrert arbeid»): только automatic называется «Løste seg selv». Текущие записанные assignee/due допускаются в снимке на момент формирования; пустые поля не показываются, ответственный читается через StaffDirectory (INV-268). Большие списки группируются; полный список остаётся в техническом приложении.

Сетка группирует WIN/MAC/LIN/M365/DNS по семействам: MFA enforcement, MFA регистрации, шифрование, firewall, Windows signatures/updates/support и прочие проверки каждой области. Доменная область domain_dns отделена от компьютеров. Семейство проверяется только на применимых парах: Mac не ожидает Defender. Хотя бы одна применимая пара без свежего/определённого assessed результата делает день unknown; отсутствие пары не доказывает ok (INV-266). Критичная ячейка отмечена точкой, unknown — штриховкой; справа текстовое состояние и периоды месяца. Дата siden не раньше доступной истории; при достижении нижней границы используется «minst siden» (INV-267).

История оценок/событий/отчётов ограничена12месяцами (в runtime365суток), raw observation/scan_batch/collection_run —90днями (INV-276/277). Ежедневная история использует сохранённые оценки; число дней сборов M365 — collection_run, completed/partial отдельно от отсутствия данных. Хотя бы начало месяца старше окна raw90дней → DetailsExpired, а не обещание полной evidence. Тренд содержит12 ISO-недель в timezone организации, последняя обрезана концом месяца; новые/исправленные — по INV-249 (INV-269). Все чтения по своей организации/RLS и API модулей-владельцев, без прямого доступа Reports к чужим таблицам (INV-270).

Язык отчёта фиксирован; отсутствующий перевод → failed/translation_missing, без fallback (INV-274). CSV — прежние10колонок/OpenAtEnd, ключ периода YYYY-MM, UTF-8 BOM/CRLF и защита от формул; новые live-события/закрытые строки не добавляются (INV-275). Файл `<organizationId>/<YYYY-MM>/<reportId>.html`; restore различает месяц/неделю и отмечает месячный orphan отдельно, не создавая weekly_report (INV-272). Расписание месячной генерации и отправка клиенту в текущий объём не входят.

### Сводка недель по всем клиентам

`listVerifiedFindingEvents` возвращает по одной записи на каждое подтверждённое исправление за выбранную неделю, учитывая только последнее закрытие каждого отклонения, которое осталось закрытым к концу недели. Границы периода и набор клиентов совпадают со сводкой.

`getFindingWeeklySummary` складывает недели клиентов в статусе `active`. Неделя клиента — ISO-неделя в его timezone с границами его недельного отчёта, поэтому числа завершённой недели сопоставимы с отчётами клиентов v21. Для каждой недели:

- `opened` — первые события `opened` с `source_change`. Возвраты `reopened` не прибавляются.
- `verified` — по одному последнему `resolved` с `source_change` для отклонений, закрытых на конец недели.
- `openedOther` — `opened` и `reopened` с `rule_change` или `policy_change`;
- `closedOther` — закрытия без засчитывания как исправление: `resolved` с `rule_change`, `policy_change` или `applicability_change`, `policy_changed` и `subject_retired`.

Последняя из `weeks` недель — самая поздняя текущая неделя среди клиентов; без клиентов недели считаются по UTC. `complete` истинно, когда неделя закончилась у всех учтённых клиентов. События хранятся 12 месяцев (`04`, «Сроки хранения»), поэтому 26 недель всегда полны. Ответ содержит только числа, без имён клиентов, субъектов и идентификаторов. Клиент, сменивший timezone, считается по новому: границы его прошлых недель в сводке могут отличаться от его прежних отчётов.

`listReportsAcrossOrganizations` отвечает на одну неделю `week` или один месяц `month` (ровно один из двух параметров): строка на каждого клиента в статусе `active`, по имени, с границами этого периода в его timezone — теми, что принимает `createReport`, и отчётами этого периода и вида (недельными для `week`, месячными для `month`), по одному на язык, новые первыми. Отчёт относится к неделе по своему timezone, поэтому смена timezone клиента его не теряет. Несуществующая неделя или месяц, период позже самого позднего текущего периода клиентов (без клиентов — по UTC), оба параметра сразу или ни одного — 422 `validation_failed`; cursor связан с периодом. Отчёт скачивается через `downloadReport` с аудитом, отсутствующий или упавший ставится через `createReport`.

### Состав, шаблоны и версии отчёта

Снимок версии 9 несёт `composition` — упорядоченный список блоков с вариантами и комментарий техника; недельный и месячный отчёт строятся только из него. Полугодовая ревизия сохраняет свой фиксированный состав. Состав хранится в снимке и после `ready` не меняется; строка `report.composition` — запрошенный состав до генерации и фактический после неё.

**Недельный отчёт — только изменения.** «Kort fortalt» — неделя одной фразой и четыре числа; «Nye problemer» — с тем, что сделать, и номером заявки Atera, если он есть; «Verifisert løst» — исправленное и подтверждённое новым сбором и исправившееся само, закрытия без исправления названы отдельно («Andre lukkinger») и улучшением не считаются; число «Ukjent» — контрольные точки без свежего ответа, та же единица, что «Dekning» в портале; «Fortsatt åpne» — прежние проблемы со следующим шагом; «Ukjent og datagrunnlag» — что неизвестно, поимённо, и на чём основаны числа; «Akseptert risiko»; «Hva rapporten ikke sier». Справочных и информационных разделов нет, кроме списка проверок «Hva vi sjekker» со снимка v12: факты по ПК остаются на странице клиента в портале. Пустых разделов нет; если за неделю ничего не изменилось и ничего не открыто, весь отчёт занимает одну страницу и говорит об этом. CSV открытых проблем остаётся. Со снимка v10 в отчёте видна каждая открытая проблема: открытая сменой политики или правил идёт отдельным разделом «Åpnet etter en endring» и в число новых не входит, одна такая неделя не называется неделей без изменений; задание резервного копирования не в порядке названо поимённо в «Ukjent og datagrunnlag» с датой последней успешной копии, а задание, которое нельзя оценить, — с причиной. Снимки v9 при повторном построении не меняются.

**Снимок v11 — отчёты без участия сотрудника** (решение владельца 2026-11-25, INV-348). Недельный и месячный отчёты создаются автоматически, поэтому не называют техника и заявку Atera: исправление, подтверждённое новым сбором, — «Rettet», исправившееся само — «Løste seg selv», колонки Atera в приложении нет, обращение — к Vardahei IT («ta kontakt med oss»). Месяц, наблюдение за которым началось не с первого дня (первый день с проверяемыми парами), прямо говорит об этом в «Kort fortalt», показатель критичных подписан «Overvåket fra …» вместо сравнения с началом месяца, дни MFA считаются от начала наблюдения. Проблема, открытая сменой политики при начале наблюдения, считается найденной в месяце. Переустановка агента — закрытие `subject_retired` и та же проверка с тем же именем субъекта, открытая на новой регистрации в том же периоде, — не показывается ни как новые проблемы, ни как закрытие; проблема считается с первого обнаружения. Подвал месячного отчёта называет статус на конец месяца и время создания. Снимки v9 и v10 при повторном построении не меняются.

**Снимок v12 — список проверок** (INV-349). Блок `checks` («Hva vi sjekker») перечисляет каждую проверку, которая включена у клиента и имеет хотя бы один субъект на конец периода, по областям ядра (Kontoer og pålogging, PC-er, Sikkerhetskopi, Synlighet), затем остальные включённые проверки и в конце проверки, которые только собирают данные. Для каждой — состояние на конец периода по парам покрытия: «Kritisk» или «Advarsel» с числом и именами ПК при свежем отклонении, «Ukjent» с числом субъектов без свежего ответа, «I orden» — только если у всех субъектов свежий pass; informational — «Registreres» без оценки; только not_applicable — «Gjelder ikke». Учётные записи называются числом, без имён; checkId на страницах клиента нет. Блок стоит перед limits в обоих отчётах по умолчанию и в шаблоне «Dokumentasjon til forsikring»; сохранённые шаблоны его не получают, пока Admin не добавит. В снимках v9–v11 блок не печатается и не называется убранным, их байты не меняются.

**Снимок v13 — данные informational-проверок** (INV-350). Informational-проверка, у которой ни один субъект не дал данных (у последней оценки есть `reasonCode`), показана в «Hva vi sjekker» как «Ingen data» с причиной: для проверок организации без фактов — «Ingen data er levert ennå», иначе текст причины. С данными — «Vurderes ikke» и число субъектов; если данных нет только у части, это названо числом и причиной. Informational-проверка ядра (кроме данных для ядра — WIN-011, WIN-015, MAC-008, LIN-010) стоит в своей области ядра, а не в конце; проверки без данных вне ядра — в группе «Slått på, men uten data». Над таблицами — пояснение «Vurderes ikke» и «Ingen data». Снимки v9–v12 не меняются.

**Снимок v15 — отчёты простым языком** (INV-355). Слово — «avvik», как в портале. Недельный отчёт: «Kort fortalt» — одна фраза о критических отклонениях и строка о том, что изменилось; если отклонения открыты изменением проверок, сказано, что рост вызван изменёнными проверками, а не изменениями у клиента. «Prioriterte tiltak» — до трёх мер по открытым отклонениям, одинаково у всех клиентов: сначала критические, затем постоянный порядок проверок (MFA Microsoft 365, шифрование, антивирус и брандмауэр, поддержка и обновления Windows, перезагрузка, затем права и усиление), при равенстве — больший охват. «Endringer i perioden» — числа закрытых после новой проверки, новых и открытых изменением проверок. «Åpne avvik» — одна строка на проверку: заголовок (у одного ПК — его имя), риск одной фразой и охват («5 av 7 PC-er», «2 kontoer», «Microsoft 365»), без checkId; принятые и подавленные отклонения остаются в wdecisions. «Lukket i perioden» отделяет подтверждённое закрытие от других закрытий (INV-265). «Ikke kontrollert» называет ПК клиента в Atera без агента Sikkerheit (по последним данным SYS-004 в снимке, поле AgentCoverage; SYS-004 тогда не строка таблицы), резервное копирование без источника, ПК без свежих данных и пункты без ответа. Блок appendix недельного отчёта («Tekniske detaljer per PC») стоит последним в составе по умолчанию и на отдельной странице перечисляет открытые отклонения по ПК и учётным записям с checkId. Месячный отчёт показывает открытые отклонения той же таблицей без имён учётных записей. Снимки v9–v14 не печатают недельное приложение, не называют его убранным и сохраняют байты.

**Снимок v21.** Сводка, документ, календарная динамика и график недель считают первое открытие по результату проверки отдельно от возврата. В `summary.period` поле `newFindings` исключает изменения правил в обоих видах отчёта, `returnedFindings` считает различные отклонения с повторным открытием по результату проверки, `fromCheckChanges` отражает открытые отклонения от изменений проверок. Одно отклонение может впервые появиться и вернуться в том же периоде. Подтверждённым исправлением считается только последнее изменение технического состояния `resolved` с `source_change`, если отклонение на конец периода закрыто. Исходные события сохраняются. Сравнение изменений с предыдущим периодом допускается при той же методике. Снимки v20 и старше сохраняют прежние значения.

`unconfirmedOpen` и `unconfirmedCritical` показывают открытые отклонения и их критическую часть без свежего `fail` для того же объекта и проверки на конец периода. Дата последней подтверждённой ошибки выводится при наличии наблюдения. Частичная проверка после полного скана видна даже при свежем полном скане. Подключение Microsoft 365 после конца периода не показывается. Для SYS-004 при наличии `ateraCustomerId` в политике единственный источник — прямой опрос Atera. Файл не заменяет его и при временной ошибке.

**Снимок v20.** Недельный и месячный отчёты определяют свежесть ПК по полному скану. Сервис учитывает только пакеты, которые завершены и приняты до исключающей границы периода `periodEnd` и у которых нет расхождения часов. Полноту определяет `isFull` при приёме по политике пакета. В `monitoring.devices` время последнего полного скана хранится в `lastDataAt`. Если свежего полного скана нет, время более позднего частичного скана сохраняется отдельно в `lastPartialScanAt`. Такой ПК в число ПК со свежим полным сканом не входит. Отчёт показывает недостающие проверки отдельно и при недавнем частичном ответе рекомендует ИТ проверить версию агента и повторить сбор. Для вопроса об использовании ПК учитывается последний ответ, в том числе частичный. Снимки версий 1–19 сохраняют исходные данные и формулировки.

**Снимок v19.** В insights при создании фиксируются доступные сопоставимые итоги предыдущего периода. Источник — готовый HTML-отчёт той же организации, вида и часового пояса с точными границами периода. Приоритет у языка документа и последней готовой версии. Для изменений используются newFindings и confirmedFixes из summary.period. Для сравнения открытых отклонений месячный документ показывает срезы 3, 6 и 12 месяцев назад, неизвестная полнота отмечается явно. Пропуски не заменяются нулями. События reopened с причиной source_change считаются по уникальным отклонениям за период. Показаны число всё ещё открытых и дата самого раннего открытия среди них. Рекомендации по накопителям и батареям опираются на открытое отклонение со свежей отрицательной оценкой той же пары, за неделю только на новые случаи. Раздельно показаны устаревшие, неопределённые и отсутствующие результаты обязательных проверок. Прогнозы и служебные сигналы в клиентский документ не входят. Ранее созданные снимки сохраняют прежнее представление.

**Снимок v18.** Сводка недели и месяца показывает открытые критические отклонения и предупреждения на конец периода, включая принятый риск. Отдельно показаны события за период и отклонения, выявленные после изменения состава проверок. Одно устройство может иметь несколько отклонений. В таблице открытых отклонений указаны риск и следующий шаг, принятые решения учитываются при выборе действия. Закрытие подтверждает свежая проверка. Отсутствие свежих ответов не считается успешной проверкой. Отчёт различает компьютеры с агентом, список устройств в Atera и область каждой проверки. Снимки до v18 сохраняют прежние тексты и вёрстку.

**Снимок v17.** Итоги SYS-005 и SYS-006 рассчитываются раздельно по полному множеству ожидаемых заданий. Сервис использует тот же расчёт для оценки и отчёта. Повтор идентификатора в источнике даёт неизвестный результат. Пропуск ожидаемого задания в свежем полном документе даёт отклонение. Отсутствующий ответ о восстановлении нельзя заменять данными проверки копий. В `backups` хранятся общие числа по состояниям и отдельный итог `restore`. В подробной части остаётся до 50 заданий с приоритетом отклонений, числом пропущенных строк, временем последнего запуска, последнего успеха и причинами. Для WIN-007, WIN-008, WIN-017, WIN-018 и WIN-020 в техническом приложении доступны причины по результату на конец периода с датой наблюдения и редакцией политики. Старые снимки читаются без новых полей, расчёт по сохранённым строкам остаётся для версий до v17.

**Дополнения к чтению данных.** `OrganizationOverview` разделяет `lastCollectionState`, время завершения последней попытки `lastCollectionAttemptAt`, время последнего полного сбора `lastFullCollectionAt` и ранее доступное `lastCollectedAt`. Для указанных пяти проверок Windows и двух проверок резервных копий `Assessment.reasons` содержит код, объект, фактическое и требуемое значения при наличии. Версия политики берётся из `evaluatedPolicyVersion`. При отсутствии подтверждённых подробностей список пуст. Продолжение `listFindingEvents` упорядочено по `occurredAt` и `id` по возрастанию, `listPendingRegistrations` по `createdAt` и `id` по убыванию. При повторном открытии отклонения старую ссылку Atera можно подтвердить той же операцией привязки. Время и ревизия меняются один раз для нового эпизода.

**Снимок v16 — одно число и одно название проверки** (INV-357). В пределах одного отчёта у проверки одно число и одно название. Охват проверки — её открытые отклонения на конец периода из числа ПК или учётных записей, к которым проверка применяется (субъекты её обязательных пар покрытия на конец периода, а также субъекты её открытых отклонений, которых ни одна пара уже не покрывает, например выведенный из работы ПК): «N av M PC-er», «N av M kontoer». Это число одинаково в приоритетных мерах, в «Åpne avvik» и в «Hva vi sjekker». Отклонения с решением (принятый риск, подавление) входят в число и указаны рядом («2 med akseptert risiko»); строка проверки, все отклонения которой имеют решение, в недельной таблице по-прежнему не выводится. Найденное и закрытое за период — количество отклонений («Utdatert programvare (7)»), а не второй охват; отклонения, открытые изменением проверок, считаются вместе с теми, по которым уже есть решение. Название отклонения одно во всём отчёте — в приоритетных мерах, «Åpne avvik», «Lukket i perioden», «Akseptert risiko» и техническом приложении: название во множественном числе, когда проверка в этом отчёте касается нескольких ПК или учётных записей, иначе название отклонения; закрытие, для которого есть текст о том, что исправлено, называется этим текстом. «Hva vi sjekker» в первом столбце называет контроль, а в «Hva vi fant» — отклонение под тем же названием и с тем же числом. Правило списка проверок уточняет INV-349: субъект с открытым отклонением на конец периода считается отклонением и тогда, когда его последний ответ уже не свежий; проверка без отклонений, у которой часть субъектов в порядке, а часть не дала свежего ответа, получает состояние «Delvis kontrollert» с обоими числами («6 av 7 PC-er i orden · 1 av 7 PC-er uten ferskt svar») — не «Ukjent» целиком и никогда не «I orden»; «Ukjent» остаётся проверке, по которой свежего ответа нет ни от одного субъекта. Сокращённая дата в конце предложения не даёт двойной точки; решение в техническом приложении названо так же, как в портале («risiko akseptert»). Отчёты, выпущенные как v15 и раньше, сохраняют прежний вид.

**Месячный отчёт — ответ на первой странице.** Порядок по умолчанию: guide, glance, asks, comment, done, open, held, evidence, checks, limits, appendix; дополнительно доступны trend, coverage и daily. На страницах клиента нет checkId, процентов, часового пояса и имён учётных записей; проблемы, найденные после конца месяца и ещё открытые на момент формирования, стоят в рамке «Etter månedsslutt» и не входят в числа месяца. Техническое приложение (`appendix`) необязательное и короткое: полный вариант — список проблем, изменения, принятый риск, резервные копии и источники, краткий — только список проблем.

**Каталог блоков** отдаёт `listReportBlocks`: для каждого вида отчёта названия и описания на nb, nn и en, закрепление, варианты и состав по умолчанию. Обложка всегда в отчёте и в состав не входит.

| Блок | Вид | Что показывает | Правило |
| --- | --- | --- | --- |
| guide | weekly, monthly | Как читать отчёт: слова и знаки | Убирается; в неделю без изменений не печатается |
| wsummary, glance | weekly, monthly | Неделя или месяц одной фразой и четыре числа | Всегда в отчёте; перед ним может стоять только guide |
| wunknown | weekly | Неизвестное поимённо и источники чисел | Всегда в отчёте |
| limits | weekly, monthly | Границы отчёта и убранные блоки | Всегда в отчёте, предпоследний |
| asks | monthly | Решения, которые может принять только клиент | Нельзя убрать, пока есть пункты |
| comment | monthly | Комментарий техника | Пустой не печатается |
| wnew, wfixed, wopen, wdecisions | weekly | Новые, улучшенные, оставшиеся проблемы, принятый риск | Без данных не печатаются |
| done (`groups`), open (`which`) | monthly | Что сделано, что осталось | Скрытое вариантом названо одной строкой |
| trend (`weeks`), held, coverage, daily, evidence | monthly | Дополнительные разделы | По выбору |
| checks | weekly, monthly | «Hva vi sjekker»: каждая включённая проверка и её состояние на конец периода | По умолчанию в обоих отчётах и в «Dokumentasjon til forsikring»; убирается |
| appendix (`size`) | monthly | Техническое приложение | Последним, с новой страницы |

**Правила, которые нельзя выключить** (INV-329…INV-345): закреплённые блоки всегда есть, их отсутствие в составе — 422 `validation_failed` (`createReport`, `previewReport`, шаблоны); блок asks возвращается сразу после итогового блока, пока в нём есть пункты; неизвестное никогда не показано как в порядке; «Verifisert løst» только после свежей проверки; убранный блок назван одной строкой в «Hva rapporten ikke sier», а фразы, ссылающиеся на него, меняются.

**Стандартный отчёт** (решение владельца 2026-12-01, отменяет выбор шаблона и состава в портале). Недельный и месячный отчёты у всех клиентов имеют один состав — состав по умолчанию из `listReportBlocks`. Портал не предлагает шаблонов, флажков, порядка и вариантов блоков: при создании отчёта или новой версии техник выбирает только период и для месячного отчёта пишет комментарий; страница шаблонов и настройка шаблона недельного отчёта клиента убраны. Задание `weekly_report` всегда берёт состав по умолчанию; сохранённый ранее `OrganizationReportSettings.weeklyTemplateId` больше не применяется. Готовые отчёты сохраняют свой состав в снимке и не меняются.

**Шаблоны (API, порталом не используются)** — именованные составы для вида отчёта (`report_template`). Встроенные живут в коде и не меняются: `Ukerapport`, `Månedsrapport`, `Kort ledelsesrapport`, `Dokumentasjon til forsikring`. Сохранённые создаёт, переименовывает и архивирует Admin, читают все сотрудники; данных клиента в шаблоне нет (нет поля комментария). Операции шаблонов, `OrganizationReportSettings` и поле `composition` в `createReport`/`previewReport` остаются в контракте для совместимости; правила закреплённых блоков выше действуют и для них.

**Черновик.** `previewReport` проверяет период, роль и состав, ничего не сохраняя, и отдаёт адрес HTML и состояние блоков; `getReportPreview` строит тот же HTML, что и готовый отчёт, из текущих данных, с пометкой «Utkast», с заголовками `printReport`. Токен ссылки зашифрован, связан с сотрудником, клиентом и сроком 30 минут. Сервис ничего никому не отправляет; отчёт появляется только после `createReport`.

**Версии.** Обложка версии больше первой называет номер, заменяемую версию и её дату (снимок v9, поле `replaces`), черновик исправления показывает то же. `createReport` с `replacesReportId` создаёт следующую версию того же kind, периода и языка из текущих данных; цель должна быть в `ready`, иначе 409 `resource_not_ready`. Прежняя версия остаётся неизменной и доступной, `Report.replacedByReportId` указывает на первую готовую замену. Задание `weekly_report` создаёт только первую версию и никогда — следующую; ограничение базы требует автора у версии больше первой (`report_correction_by_person`). `listReportsAcrossOrganizations` отдаёт по каждому языку последнюю готовую версию, а пока готовой нет — последнюю созданную.

### Стандартная политика

Версия 4 добавляет диагностику WIN-026…036 и MAC-011…016 и оценку MAC-006. Состав задания ограничивается возможностями устройства. Исторические ревизии политики и готовые отчёты сохраняются. Данные оборудования, перечни программ и история изменений доступны в портале. В отчёты попадают результаты оцениваемых проверок по общим правилам.

Решение владельца 2026-11-30 (отменяет ядро с включением остальных проверок по клиенту и причинами включения): агент собирает всё, что умеет, и каждая проверка оценивается по одинаковым правилам у всех клиентов. Политика клиента хранит только настройки и исключения — пороги, разрешённых администраторов, одобренные продукты, свой tenant, свежесть данных.

- **Сохранение** (INV-352). `createPolicyRevision` и применение шаблона сохраняют стандартный вид присланной конфигурации: в `activeCheckIds` все проверки агента (WIN, MAC, LIN) и M365-001…007, у всех серверных проверок `SYS-*` есть запись, режим каждой стандартной проверки — `assessed`. Без оценки (`informational`) остаются сведения (`WIN-011`, `WIN-015`, `SYS-001`, `MAC-006`…`008`, `MAC-010`, Linux-сведения), отложенная `M365-007` и проверки без собственных входных данных: WIN-003 без одобренного антивируса, WIN-010 без tenant (пустой `expectedTenantId` заполняется tenant активного подключения Microsoft 365), WIN-016 без каталога, SYS-010 без правил. Полный сбор агента — не реже раза в 4 часа: `agent.scanIntervalHours` больше 4 сохраняется как 4, меньшее значение клиента остаётся (версия стандарта 2). `enabledReason` не хранится. Проверки с собственным источником — облачные расширения Microsoft 365 (M365-008…012), внешние домены и сервисы — остаются, как их настроил клиент. Новая организация сразу получает стандарт.
- **Приведение существующих политик** (INV-353). Задание `recalculate_policy` сначала сравнивает текущую политику со стандартом и при отличии записывает новую ревизию от системы (`createdBy = null`, аудит `policy.revision_create` от system) со своим пересчётом. Новая `ruleVersion` (1.0.7) или новая версия стандарта (`inputId = standard:<версия>`, планировщик) ставит задание всем активным организациям, подключение tenant — своей организации (`inputId = tenant:<id>`).
- **Источник данных.** Серверная проверка организации (SYS-004…009, SYS-011, SYS-012), источник которой ни разу не дал данных, не оценивается: она ждёт источника, а не стоит «Ukjent» каждую неделю.
- **Отчёт.** Со снимка v14 «Hva vi sjekker» показывает только оцениваемые проверки; сведения и проверки, ждущие источника, в списке не стоят.
- **Портал.** Вкладка политики не включает и не выключает проверки и не выбирает режим: там только настройки и исключения.

Сервис включает стандарт по умолчанию (`Policy:Standard`); тесты прежних правил выключают его в тестовом хосте.

## Инварианты вне JSON Schema

JSON Schema и OpenAPI задают структуру; закрытые evidence каждой проверки записаны только в схемах наблюдений агента и M365. Правила, которые зависят от нескольких полей, состояния сервера, времени или нескольких наблюдений, проверяет сервис, и каждое записано в реестре [specs/invariants.json](specs/invariants.json).

Запись реестра содержит `id` (`INV-nnn`), `rule`, `sourceDoc` (файл и раздел пакета), `phase` (P1 или P2), `enforcement` и `negativeExample`, а также `expectedError` и `acceptance` (сценарий из `07`). Значения `enforcement`: `schema`, `agent_api`, `portal_api`, `collector`, `evaluator`, `worker`, `db_rls`, `agent`, `infra`.

`expectedError` описывает ожидаемый отказ или эффект в одной из форм:

- HTTP-статус и `Problem.code`;
- оценка — `assessmentMode`, `result` и при необходимости `reasonCode`. Режим указывается всегда: у pass и fail `reasonCode` нет, у informational `result=null`, а причина — переносимая или отсутствует;
- допустимая пара `eventType` и `cause`;
- действие аудита;
- повтор без второго эффекта;
- состояние автомата агента;
- для RLS и прав базы — 0 строк: чтение без области возвращает 0 строк, а изменение чужой организации, в области чтения all или таблицы истории затрагивает 0 строк либо отклоняется ошибкой PostgreSQL (`WITH CHECK`, `READ ONLY`, отозванное право); данные не меняются;
- статус модуля M365;
- эффект задания (`none` или `single`).

Fixture записи с оценкой задаёт режим проверки в политике явно. Число записей реестра не доказывает полноту правил; её подтверждают автоматические негативные тесты, которые пишет WP, реализующий правило, на инфраструктуре WP-01.

Каждое новое текстовое правило в `01`, `03`, `04` или `05`, которое не выражается схемой, получает запись в реестре; реестр подчинён этим документам, и расхождение с ними — дефект пакета. Встроенная проверка пакета поддерживает только используемое подмножество JSON Schema и не заменяет стандартные валидаторы; полная стандартная проверка, генерация клиентов C# и TypeScript и CI — первый результат WP-01.


## Расширение P2: платформа macOS

EnrollmentRequest дополняется необязательным platform (`windows` или `macos`, default windows); Device возвращает platform. Платформа неизменна для installationId и закрепляется отдельным domain prefix подписи `sikkerheit-macos-enroll-v1` вместо `sikkerheit-enroll-v1`; остальные поля строки не меняются. ScanBatch сохраняет schemaVersion=2.0; MAC-001…008 имеют device subject и отдельные evidence-схемы. Межплатформенные факты отвергаются как unexpected_subject. Полный скан определяется активными проверками только зарегистрированной платформы; clock flag по-прежнему запрещает полный/текущий скан.

MAC-поля PolicyConfiguration.checks необязательны, чтобы старые immutable revisions оставались валидными. Включённый checkId обязательно имеет конфигурацию; при включении MAC-проверок обязательна MAC-008. Для существующего клиента перед Mac enrollment создаётся новая macOS-ревизия через preview. Политики и шаблоны допускают scope=macos. Шаблон, добавляющий MAC-поля старой политике, создаёт их при merge; Windows inputs, расписания и исключения не изменяются. Покрытие device/check считает только соответствующую платформу; SYS-002/003 относятся к Windows, SYS-001 — к обеим платформам.

### Совместимые расширения параметров и evidence пилота

`checks.M365-002.parameters.phishingResistantRegistrationRequired` необязателен, default false; старые immutable revisions не переписываются. `M365-003.mfaPolicies[].scopeDiagnostics` необязателен; его закрытые поля — excludedPrivilegedRoleTemplateIds, includedGroupCount, emptyIncludedGroupCount, unresolvedIncludedGroupCount. Значения — диагностика области, не индивидуальное доказательство enforcement. `M365-003.whatIf` необязателен; закрытые поля — evaluatedUsers, uncoveredUsers, unconfirmedUsers, scenarios (целые 0…) и complete (boolean); отсутствие поля означает, что симуляция не выполнялась.

WIN-024, MAC-009 и MAC-010 имеют device subject; их policy entries необязательны для прежних revisions. Новые defaults включают их в informational. MAC-010 assessed запрещён схемой. MAC-009 parameters: maxLockSeconds (1…86400, default 900), maxPasswordDelaySeconds (0…86400, default 60). MAC-008 по-прежнему обязательна при включении любой MAC-проверки. Дополнительные свойства evidence закрыты отдельными схемами, platform binding/лимиты пакета/RLS/история применяются без исключений. Поля также доступны в переносимых platform templates и в сохранённом информационном отчёте.

## Расширение P2: платформа Linux

`platform=linux` закрепляется при enrollment и подписывается строкой `sikkerheit-linux-enroll-v1` с теми же порядком полей и алгоритмом P-256/P1363, что и прочие платформы. Замена platform после подписи отклоняется401 challenge_invalid; изменение платформы существующей installationId —409. Linux требует configSchemaVersion=2 и объявляет только поддерживаемые LIN checkIds. Windows/macOS facts и v1 capabilities Linux-устройству не принимаются; поле platform старых устройств не меняется.

LIN-наблюдения используют общий scan-batch2.0 и device subject, индивидуальные allowlisted evidence schemas, монотонную sequence/FIFO и идентичный повтор bytes. Для LIN-001 действует freeBytes<=totalBytes. Политики, template/preview, coverage, assessment, история и отчёт учитывают Linux отдельно. Старые политики без LIN-fields остаются валидны; новые поля не включают Linux автоматически. Миграция0009 расширяет только допустимые platform значения и не переписывает observations/policy/identity прежних устройств.

### Независимые внешние объекты и operator intake

Префикс `{ext}` ниже означает `{org}/external-checks`. Списки assets используют подписанный cursor и limit 1–100 (по умолчанию 50); неизвестные/повторные query parameters или недопустимый limit — 422 validation_failed. Cursor связан с клиентом/операцией, сортировка по id, включая retired assets. Reads разрешены и для disabled организации; изменения только для active.

| operationId | Метод и путь | Роли | Повтор и конкуренция | Успех |
| --- | --- | --- | --- | --- |
| listExternalSchedules | GET `{ext}/schedules` | A, T, R | cursor, limit | 200 ExternalSchedulePage |
| getExternalSchedule | GET `{ext}/schedules/{scheduleId}` | A, T, R | Чужой id — 404 | 200 ExternalSchedule |
| createExternalSchedule | POST `{ext}/schedules` | A | idempotencyKey 24 h, exact approved scope/profile, одна live запись на scope revision | 201 ExternalSchedule |
| disableExternalSchedule | POST `{ext}/schedules/{scheduleId}/disable` | A | Без тела; terminal disable, повтор без нового audit | 200 ExternalSchedule |
| listExternalAssets | GET `{ext}/assets` | A, T, R | cursor | 200 ExternalAssetPage |
| getExternalAsset | GET `{ext}/assets/{assetId}` | A, T, R | Чужой id — 404 | 200 ExternalAsset |
| createExternalAsset | POST `{ext}/assets` | A | idempotencyKey, 24 h; canonical identity unique среди active | 201 ExternalAsset |
| retireExternalAsset | POST `{ext}/assets/{assetId}/retire` | A | If-Match с revision, без тела; 428/412 | 200 ExternalAsset |
| listExternalProfiles | GET `{ext}/profiles` | A, T, R | cursor, optional adapter | 200 ExternalProfilePage |
| createExternalProfile | POST `{ext}/profiles` | A | idempotencyKey, 24 h; immutable revision 1 нового id | 201 ExternalProfile |
| getExternalProfile | GET `{ext}/profiles/{profileId}/revisions/{revision}` | A, T, R | Чужой id — 404 | 200 ExternalProfile |
| listExternalScopes | GET `{ext}/scopes` | A, T, R | cursor, optional assetId | 200 ExternalScopePage |
| createExternalScope | POST `{ext}/scopes` | A | idempotencyKey, 24 h; проверка asset/profile revisions и совместимости | 201 ExternalScope |
| getExternalScope | GET `{ext}/scopes/{scopeId}/revisions/{revision}` | A, T, R | Чужой id — 404 | 200 ExternalScope |
| revokeExternalScope | POST `{ext}/scopes/{scopeId}/revisions/{revision}/revoke` | A | Без тела; повтор возвращает прежнее revokedAt | 200 ExternalScope |
| listExternalRuns | GET `{ext}/runs` | A, T, R | cursor, optional scopeId | 200 ExternalRunPage |
| getExternalManagedProfiles | GET `{ext}/managed-profiles` | A, T, R | Server allowlist, ≤16, без key/socket paths | 200 ExternalManagedCapabilities |
| createExternalManagedRun | POST `{ext}/managed-runs` | A, T | Run UUID + scope revision, exact server approval, atomic queue; повтор без нового job/charge | 201 ExternalRun |
| getExternalExecution | GET `{ext}/runs/{runId}/execution` | A, T, R | Чужой/operator run — 404 | 200 ExternalExecution |
| cancelExternalRun | POST `{ext}/runs/{runId}/cancel` | A, T | Без тела; terminal cancellation marker, повтор без нового audit | 200 ExternalExecution |
| createExternalRun | POST `{ext}/runs` | A, T | id в теле; повтор того же scope возвращает прежний run, иной scope — 409 idempotency_conflict | 201 ExternalRun |
| getExternalRun | GET `{ext}/runs/{runId}` | A, T, R | Чужой id — 404 | 200 ExternalRun |
| importExternalOperatorReport | POST `{ext}/runs/{runId}/operator-report` | A, T | Exact bytes SHA-256 receipt; иные байты после commit — 409 idempotency_conflict | 200 ExternalImportReceipt |

Тела create — закрытые ExternalAssetCreate/ProfileCreate/ScopeCreate/RunCreate, до 65536 байт. Operator report — ExternalReport, до 1048576 байт, depth ≤12, schemaVersion=sikkerheit-external-result-v1. Intake проверяет organization/run/asset/scope/profile binding, pinned engine/rules digests, start/end и exact expected checks. Пропущенные/дублированные/чужие checks отклоняются. observed содержит только adapter-specific facts; skipped/unsupported/error — null facts и закрытый reasonCode. State и coverage согласованы, cancelled не означает complete. Заявленный sourceKind не принимается, сервер назначает operator_provided.

Мутации пишут audit actions external.asset_create/asset_retire/profile_create/scope_create/scope_revoke/run_create/report_import (prefix external. для каждого), details=null. Replay не создаёт второй audit event. Owner export/deletion охватывает все семь таблиц, включая execution/budget/schedule. Raw scanner output в этой модели не хранится. Это intake фактов, запуск scanner и оценка security control подключаются отдельными слоями.

После restore-replay все неотозванные scopes получают terminal `quarantinedAt`; первый импорт и новый run по ним запрещены. Старый receipt остаётся доступен и идемпотентен. Для возобновления Admin явно создаёт новый scope id после проверки разрешения, asset/profile revisions и срока. Очистка quarantine через API отсутствует; БД запрещает её сброс. Команда restore проверяет отсутствие незакрытых scopes и пишет audit `restore.external_scopes_quarantined` (details=null), если строки изменены. Повтор restore не переписывает прежнее время quarantine.

Регулярный scan требует отдельного `ExternalScheduleCreate`: точные scopeId/scopeRevision, cadence=daily/weekly и firstDueAt в UTC, не ранее создания и внутри разрешённого окна. Server-managed approval и active organization обязательны; само наличие scope ничего не планирует. Максимум 200 live schedules на организацию и одна на scope revision. Изменение cadence/anchor/scope требует отключить прежнюю запись и создать новую. Отключение прекращает будущие слоты; уже queued/running run отменяется отдельной операцией cancelExternalRun.

Scheduler после commit platform transaction вызывает владельца ExternalChecks в отдельных organization transactions. Не более 20 due schedules на организацию за tick; row/organization locks, atomic run+queue+progress и forward-only slot marker предотвращают повтор одного slot несколькими instances. Daily/weekly означает ровно 24/168 часов от UTC anchor, без сдвига на DST. После простоя выбирается только последний наступивший slot; более старые не воспроизводятся. Последний slot запускается лишь при опоздании строго меньше 30 минут, иначе записывается missed_window без run/evidence. Все future slots остаются привязаны к исходному anchor. Подтверждённый предыдущий результат не обновляется при skipped/missed; его freshness продолжает стареть.

Перед slot повторно проверяются active organization, authorization/revocation/quarantine/asset revision, exact registry и обычные persistent start/execution budgets. Уже queued/running managed execution того же asset, даже другого scope, даёт execution_active без нового start. Approval removed, scope inactive и quota failure записываются как причины пропуска; не создают pass. Global disabled не создаёт новых queue entries. Future schedule progress содержит lastDueAt/lastRunId/lastOutcome; lastRunId — идентификатор истории, не FK, поэтому 90-day evidence retention не ломает расписание. Audit external.schedule_slot сохраняет только dueAt/nextDueAt/skippedPeriods/runId/outcome. Создание/отключение имеет external.schedule_create/schedule_disable с details=null. Restore дополнительно ставит terminal quarantinedAt всем live schedules; сброс/возобновление прежней записи отсутствует, нужен новый Admin intent и новый проверенный scope.

Списки profiles/scopes/runs используют limit 1–100 (default 50) и подписанные cursors по убыванию id; для profiles/scopes позиция содержит также revision, по убыванию. Cursor связан с operation, organization и canonical filter. Profiles допускает adapter=checkdmarc/testssl/ssh-audit/nuclei, scopes — assetId, runs — scopeId; чужой или отсутствующий ID в фильтре даёт пустую страницу, не раскрывая наличие объекта в другом клиенте. Retired/revoked/quarantined история остаётся доступной. Неизвестные/повторные query keys, неверный limit/filter — 422 validation_failed; чужой operation/filter/org или повреждённый cursor — 400 invalid_cursor.

Первичные лимиты external API на один web instance: 240 reads/min и 60 writes/min на Entra staff id (общие для всех организаций), 120 writes/min на organization id, 1200 запросов/min на instance. Все окна проверяются атомарно до чтения тела и открытия БД; отказ даёт 429 rate_limited с Retry-After 1–60 секунд. Используется монотонное время; изменение UTC не сбрасывает окно. State ограничен 2048 buckets; активные окна не вытесняются, при исчерпании capacity — 429, idle windows очищаются. Состояние в памяти сбрасывается при restart; несколько web replicas потребуют общего rate store. Это HTTP budgets, не execution/network budgets scanners. Анонимный запрос по-прежнему требует staff session; CSRF проверяется общим middleware.

SPF allAction — протокольное действие завершающего all с учётом разобранного redirect (pass/fail/softfail/neutral либо null), не оценка Sikkerheit. valid описывает валидность разбора; синтаксически корректный +all может быть небезопасен. Состояние partial допускает executed=0 только при отсутствии ошибок и наличии skipped/unsupported; complete=false. Для нуля observed и хотя бы одной ошибки используется failed.

Новые SPF facts могут содержать authorization: null либо закрытый объект complete (boolean), ipv4PassPrefixMinimum (0–32 либо null), ipv6PassPrefixMinimum (0–128 либо null). PrefixMinimum — минимальная длина непрерывного CIDR-блока в гарантированно разрешённом множестве адресов после порядка механизмов, квалификаторов, include и redirect; /0 включает всё семейство. null при complete=true означает пустое разрешённое множество семейства. При complete=false это лишь подтверждённая нижняя граница; null не означает отсутствие разрешённых адресов. Sender-dependent macros/ptr, возможная ошибка вложенного include и предел анализа не превращаются в complete=true. Raw addresses/records в объекте запрещены. Отсутствие всего поля в прежнем report означает отсутствие этого доказательства.

Новые DMARC facts могут содержать legacyPercentage: null либо {valid:true,value:0…100} или {valid:false,value:null}. Это отдельный факт о прежнем pct из выбранного DNS policy record, который parser RFC 9989 игнорирует; отсутствие pct даёт valid=true/value=100. Некорректный pct не меняет валидность RFC 9989, но запрещает считать доказанной полную legacy sampling policy. Отсутствие поля в прежнем report не подменяется default=100. Ни percentage, ни policy не подтверждают фактическое поведение получателя или DKIM. Новые поля optional для чтения/повторного приёма сохранённых receipts, их вложенные формы остаются закрытыми.

Domain Assessment: DNS-001…005 используют отдельный subjectType=domain с key=external asset UUID, без M365 connection. SERVER_EVIDENCE и API components DNS001Evidence…DNS005Evidence описывают закрытый envelope с asset/run/scope/profile revisions, tool/rules digests, временами, sourceKind, checkStatus/reason, facts и dkimStatus=not_checked. sourceBinding — SHA-256 типизированного контекста organization/asset/revision/scope/revision/profile/revision/check; не caller-provided provenance. Внешние таблицы читает только owner ExternalChecks, а subjects/observations/assessments/findings записывает Assessment в той же транзакции receipt. Последний terminal attempt выбирается отдельно по каждому check по createdAt/run UUID; pending и late старые receipts не подменяют новую проекцию. Новые failed/cancelled без report сохраняют null provenance и дают unknown, а не прежний pass.

DNS controls optional для прежних policy, не входят в default activeCheckIds и включаются явно. Для них, в отличие от SYS-*, activeCheckIds обязателен; переносимый scope external содержит только DNS controls. Политика задаёт assessmentMode, freshness и пороги; semantics — 03. Recalculate policy и freshness sweep используют тот же current read model. Повтор receipt/recalculation не добавляет неизменившиеся observations/assessments. При изменении policy создаётся новая assessment со ссылкой на прежний source observation. Retired asset сохраняет subject/history и закрывает finding событием subject_retired; выключение DNS check — policy_changed. SourceBinding последнего fail хранится даже после unknown; повторный pass другого scope/profile остаётся unknown.

Managed core не используется текущим createExternalRun: HTTP create остаётся operator-only. Read-only поле ExternalRun.executionMode=operator/managed отделяет режимы; managed состояния queued/running означают ожидающее/начатое выполнение. Терминальные failed/cancelled без полученного доказательства имеют completedAt, но sourceKind/receivedAt/reportSha256 остаются null: отсутствие измерения не является managed receipt. Operator upload для managed run запрещён до разбора отчёта и не заменяет его даже при совпадении байтов.

Server-owned registry требует точного adapter/version/toolSha256/rulesRevision/check set и однозначного pinned image/runner. Портальный immutable profile не является одобрением исполнения. Managed create в одной транзакции проверяет active organization/scope/asset, резервирует start, создаёт run/execution и idempotent job. Не более 20 queued/running managed runs на организацию. Persistent UTC hour budgets: start 40, dns 1024, policy 20, normalize 128. На run: DNS 256, policy 1, normalizations 32; deadline фиксируется при первом старте, не позже scope expiry и 90 секунд. Restart/recapture не обнуляет counters и не переносит deadline. Ошибка любого reservation откатывает одновременно run и organization charge.

Перед каждым external effect и финальным receipt проверяются exact jobId/type/organization/inputId/periodKey/leaseToken, running и leaseUntil>now под job row lock, затем active organization, asset/scope/profile, approval и deadline. Новый владелец может получить тот же job с большим token, но старый token не пишет. Execution binding — SHA-256 server-owned organization/run/asset/scope/profile approval/job/lease/start/deadline. Он входит в HMAC normalizer request/receipt; подмена контекста, qualification mode, output bytes или final facts отвергается. В final transaction одновременно сохраняются normalized report, manifest с hashes/proofs/counters, audit external.managed_report и job succeeded. Без доказательства отмена/ошибка сохраняет только состояние и reasonCode, audit external.managed_stop, без выдуманных facts/provenance. Queue/start пишут external.managed_queued/managed_started (details=null). Managed HTTP/job/socket маршрутизация включается серверной конфигурацией, по умолчанию выключена; qualification receipt всегда отвергается production client. Native deployment/qualification и новые Assessment controls проходят отдельно.

ExternalChecks:Managed по умолчанию Enabled=false: managed-profiles возвращает enabled=false/profiles=[], createExternalManagedRun не создаёт run/job. Явное включение требует server-owned RunnerId/SocketPath/AuthenticationKeyFile/Profiles (≤16 exact approvals); в production Host нужен Linux, qualification bypass отсутствует. Ключ — binary 32 bytes в private file, нулевой/невалидный/доступный others key отклоняется до socket/network. В API возвращается только safe approval metadata; paths, key и raw outputs не выдаются.

Handler external_dns работает в отдельной shared PostgreSQL lane, получает saved execution deadline и purpose-specific session. Active guard проверяется не только между эффектами, но и каждые 500 ms во время I/O: cancellation, lifecycle/approval/lease loss прерывают caller token; receipt после них запрещён. Уже созданный network-none child ограничен собственным 20-second watchdog; native disconnect/kill/restart qualification остаётся обязательной. При shutdown/lost lease прежний worker не записывает final business effect; новый владелец сохраняет исходные deadline/counters.

ExternalExecution содержит cancelRequestedAt/cancelRequestedBy. Cancel записывает marker только для queued/running и не очищает его; completed result не переписывается. Reader не отменяет run. Worker подтверждает cancelled без report/provenance, job завершается; повтор не запускает normalizer. Старый run UUID после удаления report retention не переиспользуется, пока сохранилась identity job: 409 idempotency_conflict вместо зависшего нового run.

Для WIN-025 параметры политики — requireLsaProtection и requireWdigestDisabled (boolean, default true). В evidence обязательны scope=machine, lsaProtectionMode из closed enum и nullable boolean lsaProtectionRunning/wdigestUseLogonCredential. Настроенный режим не заменяет runtime fact; новая optional конфигурация получает defaults при чтении прежней policy, но её сохранённый activeCheckIds не расширяется автоматически.

Необязательный `WIN-016.catalog.kev` содержит `sourceUrl`, `catalogVersion`, `dateReleased`, `retrievedAt`, `sha256` и до500 `entries` с точными CVE `id`, `dateAdded`, `ransomwareCampaignUse` (`known`/`unknown`) и `forensicTriage` (`yes`/`no`/`unknown`). Старый каталог без KEV остаётся допустимым. Все entries должны быть уникальны по CVE ID и присутствовать среди CVE products; dateAdded не позже dateReleased, release не позже retrieval с допуском5минут, catalogVersion — действительная календарная дата. Новая/откаченная версия KEV входит в review и revision каталога, но не обновляет его vendor/NVD publishedAt. Поле целиком защищено от массовой перезаписи через shared policy templates вместе с каталогом клиента.

### Service assessment и immutable basis

TLS001Evidence…TLS005Evidence, SSH001Evidence и WEB001Evidence…WEB003Evidence используют отдельный закрытый service envelope: asset/revision, run, scope/revision, profile/revision, tool/rules digests, sourceBinding, server timestamps, sourceKind, run/check states, limitations и typed facts. SourceBinding связывает organization/asset/revision/scope/revision/profile/revision/adapter/sourceCheck. Limits refs закрыты: positive_only, gost_engine_unsupported, client_simulation_not_run; они не являются произвольным raw scanner текстом; positive_only остаётся только в исторических WEB evidence, новые WEB evidence его не несут. WEB facts.evidenceKind=response вместе с matched=false означает ответ сервера без признака. DKIM поле к сервисам не относится. Subject.type=service добавлен миграцией0022, существующие типы сохранены.

Assessment создаёт наблюдения/оценки/находки сервиса в той же транзакции terminal receipt; freshness/policy recalculation используют тот же read model. Аппликабельность определяется canonical service asset, а не отсутствием source output. Сохранённый activeCheckIds не расширяется при чтении старых optional defaults. WEB не принимает matched=false как подтверждение безопасности; operator provenance не становится managed при включении assessed.

Существующий ReportExternalEvidence в snapshot v5 расширяет перечень поддерживаемых control IDs и сохраняет тот же generic shape: exact assessment/source policy versions, ruleVersion, observed/evaluated times, sourceBinding и typed evidence/source manifest. Ready HTML не перерисовывается по свежим фактам. Source retention допускает source_details_expired при сохранении immutable assessment basis. Service facts/limitations выводятся отдельно от DNS/DKIM, во всех трёх языках; raw certificate/response/credential/repository names в отчёт не входят.
