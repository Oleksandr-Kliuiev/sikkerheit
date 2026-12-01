# OPTIPLEX7040: настоящая доставка и policy WIN-025

Read-only helper выбирает только A Dale `01a1798b-6988-7927-ab5a-52506309858d`, device `01a18779-c2da-793a-9c85-01b3dec566ab`. Отдельная policy-фаза охватывает всю A Dale; company policy4 должна остаться прежней. Выполняет только root operator; скрипты подготовки не отправляют HTTP и не изменяют SQL.

## Согласованная policy1→2

Root-approved preview и отдельное разрешение владельца находятся в `optiplex-pilot-execution-01/adale-win025-policy-{preview,approval}.json`. Новый `optiplex_policy_request.py` проверяет их SHA, canonical configuration hash и единственный diff: добавить WIN-025 в activeCheckIds и exact defaults с `assessmentMode=informational`. Остальные поля, agent intervals и M365 должны совпасть по canonical JSON. Утилита создаёт private POST body и metadata sidecar, не применяет их.

Штатный контракт из OrganizationEndpoints/PolicyWriting/Portal PolicyTab:

1. После успешного server acceptance открыть существующую Admin-сессию портала и A Dale. Непосредственно перед сохранением получить `GET /api/v1/organizations/01a1798b-6988-7927-ab5a-52506309858d/policy-revisions?limit=1`. Ожидаются `items[0].version=1` и canonical configuration SHA `91bef855d3e327ebc26bf49f58475b1db6f4146af0d29acc5666970cc207b01d`. Отсутствие revision, иной hash/version — остановка и новое рассмотрение; не подгонять preview.
2. В UI сохранить только рассмотренный diff WIN-025 informational. Эквивалент API — `POST` на тот же `/policy-revisions`, `Content-Type: application/json`, **`If-Match: "1"`** и body **`{"configuration": EXACT_APPROVED_PROPOSED_CONFIGURATION}`**. Существующий клиент добавляет cookie и `X-CSRF-Token` из памяти текущей сессии. Cookies, CSRF и Entra tokens не экспортировать в файлы, args или чат. Корневой configuration без wrapper не является телом этого endpoint.
3. Ожидать **201**, ETag **`"2"`**, response.version **2** и canonical response.configuration SHA `b9aa7141dbe804573b42e05cab1be5cca7b5dfbea495535b6af93cecb90b4d20`. Сверить audit `policy.revision_create` и создание штатного `recalculate_policy`; database rows вручную не изменять. User-facing labels/per-device переключатель не подменяют org-wide область этого изменения.
4. При unknown response не повторять POST. Сначала новый GET: revision2 с тем же approved hash означает завершённую запись; другой результат требует расследования. `412 revision_mismatch`, `428 if_match_required`, 401/403/validation error останавливают действие, не дают разрешения менять version guard или права.
5. Отдельно сверить неизменность company policy4, A Dale agent/M365 параметров и других полей. Существующие два Windows0.3.12 будут получать только поддерживаемые IDs; это не делает их WIN-025 collected.

## Read-only metadata установленного агента

На VPS доступны уже рассмотренные `integration_release_io.py`, guards, pinned helper и `capture-scope.json` в private artifact target. Передать туда только новый `optiplex_acceptance_readonly.py`, сверив его точный hash. Scope SHA берётся из фактического capture этого target; helper проверяет root/Linux/hostname/work/db CID и жёстко фиксированные org/device.

```text
python3 -I TARGET/optiplex_acceptance_readonly.py baseline --work TARGET --scope-sha256 EXACT_CAPTURE_SCOPE_SHA

python3 -I TARGET/optiplex_acceptance_readonly.py scan --work TARGET --scope-sha256 EXACT_CAPTURE_SCOPE_SHA \
 --scan-id EXACT_PHYSICAL_SCAN_UUID --sequence EXACT_SEQUENCE --since-utc ACCEPTANCE_START_UTC \
 --baseline TARGET/EXACT_BASELINE_RECEIPT.json
```

`--payload-sha256` добавить, если exact body hash независимо получен на клиенте; helper не придумывает эту привязку. Не выбирать произвольный latest scan вместо scanId/sequence из наблюдаемого физического запуска.

SQL выполняется внутри read-only transaction. Выводит только статус/version/clock, identity hashes, timestamps/high-water, session counts/latest challenge time, один exact batch и минимальные WIN-025 facts/assessment metadata. Нет token_hash, JWK, сертификата, raw scan body, полного evidence или персональных имён. Неизвестные поля отбрасываются закрытым minimizer; вложенные/слишком длинные значения отвергаются. Public JWK hash здесь — SHA JSONB-текста; thumbprint hash — SHA UTF-8 RFC7638 thumbprint. Их нельзя приравнивать к SHA SPKI/DER из другого probe.

Scan mode требует1row scanId/sequence, policy2 informational, fresh full/replaced projection, same registered identity, agent13, active supported WIN-025, ровно одну collected observation и текущую informational assessment без pass/fail/severity. Hash клиентского ACK/duplicate-response этим SQL не наблюдается: `clientAckReceiptVerifiedByThisSql=false`, `duplicateAckResponseVerifiedByThisSql=false`. Единственная row после повторного запроса доказывает storage dedupe только вместе с отдельным фактом действительного retry/receipt. Наличие одной row само по себе не доказывает duplicate ACK.

## Проекция и ready report

Current device projection и источник informational report проверяются по exact batch/observation. Необязательный `--report-id` разрешает только readback уже существующего ready report с одной WIN-025 informational строкой этого device. Helper не создаёт и не перестраивает отчёт.

API отчётов принимает только завершённые периоды: ISO week Monday→Monday или полный calendar month, periodEnd≤now в timezone организации. Новая observation30октября не может появиться в настоящем ready weekly раньше2ноября или October monthly раньше1ноября по Europe/Oslo. До этого сохранять доказательство current projection/report-eligible facts; не объявлять ready report проверенным и не менять даты ради теста. Старые immutable snapshots не переписывать.

Эти proofs не закрывают fresh enrollment, четыре часа, все11 scenarios или production release; `fullPilotQualified=false` остаётся явным.
