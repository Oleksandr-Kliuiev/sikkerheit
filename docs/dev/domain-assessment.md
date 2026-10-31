# Независимая оценка доменов

Рабочие исходники 0.3.3, 29 октября 2026 года. Это следующий слой [полного плана](security-tooling-integration-plan.md) после [managed execution](external-managed-execution.md); точные прогоны — [журнал](security-tooling-progress.md). На VPS слой не установлен. Managed execution и approvals по умолчанию выключены.

## Контролируемое поведение

DNS-001…005 — SPF, DMARC, MTA-STS, TLS-RPT и DNSSEC. Отдельный subject type domain имеет key=UUID внешнего asset и displayName=canonical hostname, без deviceId или tenant ID. Настройки optional для прежних политик, informational и inactive по умолчанию. Каждый контроль включается явно; параметры и ограничения — 03 пакета и contract_domain.py. DNSSEC текущим parser не поддерживается, DKIM явно not_checked; оценки не доказывают mail delivery или проникновение.

ExternalDomainInputs — интерфейс владельца ExternalChecks. Он возвращает bounded read model последнего terminal attempt каждого ожидаемого check по server createdAt, затем UUID. Выбор не зависит от времени получения позднего отчёта. Pending/awaiting/running не вытесняют свежие данные. Новый terminal failed/cancelled без report даёт envelope с null provenance, а не прежний pass. Профиль только с SPF не маскирует DMARC другого запуска. Исторический receipt сохраняет происхождение даже после отзыва/истечения разрешения; новые запуски по-прежнему требуют действующий scope.

DomainAssessment владеет subjects/observations/assessments/findings. Общая organization row сериализует приём, пересчёт и retirement; другой модуль не обращается напрямую к его таблицам. Миграция 0019 добавляет domain и nullable source_binding к assessment/finding, а также индекс поиска terminal runs по scope. Existing FORCE RLS сохраняется. Изменения EF используют тот же DbScope/transaction, что receipt/job/audit. После записи managed assessments повторно проверяются свежесть lease и execution/scope deadline перед завершением задания.

Observation collectionStatus=collected означает наличие закрытого source envelope; исполнение конкретного контроля задаёт checkStatus внутри него. Error/unsupported/skipped/failed/cancelled не превращаются в безопасную конфигурацию. Operator imports дают unknown в assessed режиме. Свежесть проверяется на момент оценки, включая точную границу окна и будущее время. Старые SPF/DMARC reports без новых необходимых facts сохраняются, но не дают pass.

SPF требует valid record, допустимый fallback, lookup limit и complete authorization analysis для pass. Подтверждённая широкая сеть даёт fail даже при incomplete analysis. Для DMARC отдельно проверяются requested policy и legacy sampling; null не означает 100%. MTA-STS требует enforce и валидное MX coverage. Partial run может подтвердить конкретный fail или полный свежий результат выполненного контроля; ошибки остальных контролей не исчезают.

## Контекст findings и пересчёт

SourceBinding — SHA-256 версионированного типизированного контекста organization/asset/revision/scope/revision/profile/revision/check. Клиент его не назначает. Finding помнит binding последнего подтверждённого fail через любые unknown. Pass другого контекста остаётся unknown и при повторении: указатель на новое observation не стирает контекст старого риска. Новый подтверждённый fail фиксирует свой контекст, после чего полный свежий pass того же контекста может подтвердить исправление.

Policy impact preview использует тот же binding открытого finding. Изменение policy, informational/inactive и retirement сохраняют обычные причины закрытия: policy_changed либо subject_retired, а не подтверждённое исправление. Rule upgrade при неизменившейся policy имеет cause=rule_change. Общая RuleVersion повышена до 1.0.5; M365/Windows/macOS/Linux правила по существу не менялись.

RecalculatePolicyJob и FreshnessSweepJob обрабатывают домены отдельными организация-транзакциями с lease fencing. Проверка domains идёт отдельно от device locks. Неизменившиеся факты и оценки не дублируются; новая policy/rule assessment переиспользует исходное observation и sourcePolicyVersion. Истёкший или неудачный результат не обновляет observedAt до времени пересчёта.

## Портал и отчёты

- Политика и библиотека имеют отдельную область external; старый конфиг без optional DNS settings получает defaults только при редактировании. Есть nb/nn/en labels, режимы, freshness и числовые/boolean параметры.
- Domain finding не предлагает Graph collection или device scan как доказательство исправления. Есть переход к отдельному управлению внешними запусками; HTTP API умеет ставить managed run в очередь при exact server approval.
- Assessment list принимает subjectType=domain; проверка допустимых типов берётся из каталога. Список checks и subjects больше не привязан к прежним четырём типам.
- Informational report сохраняет минимизированные facts: provenance, check execution, tool version, protocol facts и DKIM not_checked. Raw DNS, hashes и scope UUID не показываются. DNS имеет отдельный раздел и отдельное monthly family domain_dns, не считается компьютером.
- Report renderer и built portal проверяются tools/external_checks/ReportPreview и audit_domain.mjs на synthetic данных. Аудит ждёт завершения конечных анимаций; имена доменов являются читаемыми subject names, а не opaque IDs. Известный tab-icon false positive принимается только после проверки реального выравнивания.

## Immutable source basis в отчётах

ReportSnapshot версии4 содержит ExternalEvidence в обоих режимах и для weekly/monthly. Assessment владеет выборкой latest current на periodEnd, последнего confirmed fail и оценок, связанных с finding events периода. ReportEvent.assessmentId указывает на сохранённую оценку. Нынешний unknown другого scope не стирает исходный fail; исторический fail не выдаётся за текущий результат.

ExternalReportSources — отдельный owner interface к архивным run/scope/profile/execution. Снимок сохраняет asset/profile/scope revisions, ожидаемые checks, adapter/tool/rules versions/digests, source/report identity и timestamps, execution image/approval/budgets/deadline, request/output digests. HMAC проверен на intake; snapshot не содержит HMAC signatures, ключей или lease token. Это сохранённая связь с принятой сервером записью, а не независимая криптографическая аттестация scanner. Несовпадение scope/profile/tool/sourceBinding прерывает генерацию; INV-295 имеет negative contract cases.

Версии source/evaluated policy и правила, mode/result/reason, observedAt/evaluatedAt, explanation/recommendation и закрытый evidence envelope сохраняются независимо от поздних запусков. После90дней исходный run может исчезнуть; готовый snapshot остаётся по обычному сроку отчёта. Если details уже исчезли до генерации, SourceDetails явно source_details_expired, а без evidence — no_evidence. Это не выдуманный managed receipt. Исторический operator source остаётся unverified; failed/cancelled не получают managed provenance.

Assessed HTML показывает provenance и ограничения вместе с оценкой. Stale pass/fail имеет отдельный заголовок и текст о невозможности подтвердить текущее состояние; сохранённое прежнее объяснение не выдаётся за свежий результат. Оpaque IDs, digests и raw остаются за пределами человеческого HTML. Версии1–3 читаются без ExternalEvidence. Ready HTML после удаления blob восстанавливается из snapshot, не из текущих данных; CSV остаётся прежней10-колоночной таблицей.

## Остаток полной реализации

[Assets/profiles/scopes/runs UI](external-management-ui.md) реализован и проверен локально; [API/БД/scheduler и Portal UI расписаний](external-schedules.md) реализованы локально; scope сам по себе не является заданием на recurring scan. DNS source/execution basis и E2E неизменяемости weekly/monthly реализованы локально; это не приёмка будущих TLS/SSH/Nuclei adapters. Точный deployment/restore/rollback ещё не квалифицирован. Native rootless HTTP→job→socket→scanner→DB с отменой/перезапуском и независимая live DNS/HTTPS проверка остаются открытыми. Базовые DNS parser/socket proofs предыдущего этапа не подменяют эту приёмку. Остальной стек TLS/SSH/Nuclei/KEV/CI/Maester/reference tools и согласованные pilots остаются частью активной цели.
