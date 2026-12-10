# Оценка внешних TLS, SSH и HTTP-сервисов

30 октября2026, рабочие исходники0.3.3. Продолжение [общего плана](security-tooling-integration-plan.md), [managed TCP runner](external-transport-recovery.md) и [Nuclei adapter](external-nuclei-adapter.md). Реализован отдельный assessment/report слой для service assets; старый DNS subject и M365 не используются как идентичность сервиса.

## Контракты и политика

Добавлены9 optional controls: TLS-001…005, SSH-001, WEB-001…003. Subject.type=`service`, key — stable external asset UUID, displayName — canonical service/host/port. Миграция0022 расширяет закрытый subject constraint с сохранением прежних типов. Контракты, generated C#/Portal schema/defaults/template metadata регенерированы штатными генераторами; frozen package0.3.2/manifest/ZIP не пересобирались.

У всех новых controls assessmentMode по умолчанию informational и freshness72h. Чтение прежней policy добавляет optional defaults, но не расширяет сохранённый activeCheckIds. Включение policy не создаёт scope/approval/schedule и не разрешает network scan. Shared template scope external содержит5 DNS и9 service controls без Microsoft365 идентификаторов.

| Контроль | Источник | Assessed семантика |
| --- | --- | --- |
| TLS-001 | testssl/certificate_chain | trusted=true → pass; false → warning fail; null → unknown |
| TLS-002 | testssl/certificate_hostname | matches=true → pass; false → warning fail; null → unknown |
| TLS-003 | testssl/certificate_expiry | notAfter строго позже now+minimumValidityDays(default14); граница в точных секундах |
| TLS-004 | testssl/tls_protocols | TLS1.0/1.1=false и TLS1.2 либо1.3=true; неизвестный обязательный legacy flag не даёт pass |
| TLS-005 | testssl/tls_ciphers | weakCipherCount0 в квалифицированном tested set → pass; positive count → warning fail; null → unknown |
| SSH-001 | ssh-audit/ssh_algorithms | weakAlgorithmCount0 → pass; positive count → warning fail; неизвестная классификация → unknown |
| WEB-001 | Nuclei/sikkerheit-directory-index | managed matched=true/content или protocol → warning fail; managed matched=false/response (сервер ответил, признака нет) → pass; без ответа, version-only и прочее → unknown |
| WEB-002 | Nuclei/sikkerheit-git-head | Та же семантика, один GET /.git/HEAD |
| WEB-003 | Nuclei/sikkerheit-docker-catalog | Та же семантика, без сохранения имён repositories |

WEB в этой версии не выдаёт pass, в том числе при matched=false. Version-only совпадение не считается подтверждённой экспозицией. No-match не закрывает прежний finding. Данные operator_provided отображаются с происхождением, но не становятся managed при смене assessmentMode. Stale/future/missing/failed/cancelled/non-observed и недостающие обязательные факты остаются unknown.

SSH hostKeyMinimumBits показывается только как измеренный факт. Для алгоритмов, у которых source не измерил size, остаётся null; RSA-equivalent strength или порог2048 для Ed25519 не выдумываются.

## Ограничения TLS

GOST engine gap приходит из server-validated execution.manifest.unsupportedCapabilities и сохраняется как закрытая limitation `gost_engine_unsupported` у TLS-005. Для точного известного scriptSHA/variant дополнительно известен `client_simulation_not_run`. Значения не берутся из произвольного raw scanner текста. Они не запрещают использование независимо измеренных certificate/hostname/expiry/protocol facts и не превращают tested-set pass в утверждение о всех TLS capabilities. Название и объяснение TLS-005 прямо ограничены квалифицированным набором.

## Проекция, применимость и finding lifecycle

`DomainAssessment.RefreshAsync` выступает общим existing intake hook: service asset направляется в отдельный `ServiceAssessment`. Managed completion, operator import, asset creation/retirement и policy/freshness recalculation используют ту же транзакционную проекцию. Source read model `ExternalServiceInputs` выбирает последний terminal attempt отдельно по adapter/check по server createdAt/runUUID. Pending и поздний старый receipt не заменяют более новый terminal attempt. Новый failed/cancelled не восстанавливает прежний pass.

Evidence сохраняет asset/scope/profile revisions, run, tool version/digests, rules revision, sourceKind, времена, execution status, typed facts и закрытые limitations. SourceBinding включает organization/asset/revision/scope/revision/profile/revision/adapter/check. Открытый finding хранит контекст последнего подтверждённого fail через unknown; повторный pass другого binding не подтверждает исправление. Retired asset закрывает как retired, отключённая policy — как policy change; это не доказательство устранения риска.

Применимость определяется server asset: HTTPS —5 TLS+3 WEB, HTTP —3 WEB, SSH —1 SSH, TLS/SMTP STARTTLS/IMAP STARTTLS —5 TLS. Coverage и policy-impact preview используют сохранённый server service kind, а не наличие scanner output. Asset kind lookup ограничен запрошенными subject UUID; накопление retired assets не создаёт искусственный2000-row отказ для текущего отчёта.

## Immutable reports и интерфейс

Существующий `ReportExternalEvidence` snapshot v5 содержит service assessment basis в том же generic shape. Сохраняются exact source/evaluated policy versions, ruleVersion1.0.6, assessment IDs, observed/evaluated times, sourceBinding, typed evidence и минимизированный source/execution manifest. Weekly и monthly technical appendix показывают service факты и ограничения отдельно от DNS/DKIM. Поздние live изменения не меняют сохранённый basis или повторный HTML render. Старые snapshot версии без новых optional данных продолжают читаться.

Policy editor, shared templates, review и finding verification guidance переведены на nb/nn/en. Изменение active checks в review показывает только реально включаемые/выключаемые controls с названиями; неизменный длинный список остальных IDs не заслоняет решение. Предложение policy сохраняется побайтно тем же структурным объектом; это только улучшение его отображения. Service finding ведёт к явно авторизованным external runs, не к agent scan или Microsoft365 collection.

## Проверка этого среза

Фактические журналы — `.dev/nuclei-20261030/`:

- 21 service contract tests, включая meaningful INV-299/300;8 registry coverage tests;
- 20 service coverage/report и прежних snapshot unit tests;
- 19 PostgreSQL integration:8 новых service cases и11 прежних transport authority cases;
- 15 Portal tests; typecheck/lint и isolated build;
- 96 UI states: nb/nn/en ×1440/768/390/320 ×light/dark ×4workflow views;24 exact synthetic impact proposals,0 persistence mutations,0 unresolved audit findings. Все96 screenshots просмотрены по6contact sheets. Изолированный build в `.dev/.../service-portal-assets-03` не заменял Host/wwwroot во время параллельных .NET квалификаций.
- 16 состояний actual synthetic report HTML на1440/768/390/320: weekly nb/nn/en иmonthly en,0 unresolved audit findings. Все16 screenshots просмотрены; report использует фиксированную светлую print palette. Weekly источник83часа старый и показан stale; monthly тот же источник59часов старый и показан как актуальный fail, согласно72h policy.

Service integration принимает настоящие synthetic HMAC receipts через persisted lease/budgets, пишет PostgreSQL projection/finding и строит weekly3languages/monthlyen snapshots/HTML. Это synthetic runner evidence, не новая сетевая квалификация TLS/SSH и не клиентский pilot. Проверены scope-change через repeated pass, cancelled terminal вместо старого pass, operator provenance/idempotency, service applicability и cross-organization reads. Nuclei positive-only rule проверен контрактными negatives; managed Nuclei dispatch в этом срезе ещё не подключён.

Первый .NET ContractTests build в sandbox завис до output; конкретный owned PID/stack sample сохранены, процесс осознанно остановлен и тот же command с разрешёнными IPC вызовами прошёл за3.8сек. Остановленный запуск не считается успешной сборкой. Первые UI harness attempts имели missing isolated assets и неоднозначный locator; исправления не ослабляли product checks. Generated-source checks и source-text lint проходят.

Исправление отчётности проверки: исторические `service-package-validation-01/02.log` и `managed-nuclei-contract-validation-01.log` имели `standardValidation=true`, но общий exit1 и `errors.contract=1`: exact-set проверка selectable IDs забыла service IDs. Ранее полный package pass был заявлен ошибочно по хвосту лога. В source validator добавлен точный перечень Service после Graph+Agent+Domain; SYS остаются исключёнными, новые Service по умолчанию inactive. `service-contract-validation-corrected-01.log` подтверждает настоящий overall exit0, `errors.contract=0`, `errors.docs=0`, standardValidation=true,82controls/92operations/300invariants. Negative corpus отвергает копии контекста с отсутствующим WEB-003, лишним SYS-001 и неизвестным WIN-999. Старые логи и source/runtime proofs сохранены без изменений; correction receipt лежит рядом.

Следующий этап — managed Nuclei capability dispatch и его authenticated/native fault corpus, затем общий exact Host/Windows agent/MSI acceptance, capacity/deployment/restore/rollback и пилот. Production approvals, Entra/Atera и установленная Windows-служба этим срезом не менялись.

Related source/runtime/evidence snapshot — `.dev/nuclei-20261030/service-assessment-phase/`; это review/replay proof данного среза, не clean-source release gate всего проекта.
