# M365: применимость preview и формулировки MFA

27 октября 2026 года по разрешению владельца оба дефекта исправлены и установлены на закрытый test VPS. Принятый baseline, настройки Entra и срок пилота сохранены. Продолжение [включения assessed](2026-10-27-m365-assessed-activation.md).

## Исправления

В [SavedFacts.Applies](../../src/Sikkerheit.Host/Assessment/SavedFacts.cs) M365-002 применяется только к пользователям с соответствующим observation, как в реальном пересчёте и coverage. Обычные пользователи без такого observation больше не образуют искусственные пары с missing input. Наличие observation с `collectionStatus=unavailable` сохраняет применимость и настоящий unknown; сведения о роли не выводятся из имени или методов MFA. Логика оценщика, baseline и версия правил 1.0.3 не изменялись.

На реальных сохранённых данных company preview изменился с **114 пар / 46 unknown** на **69 пар / 1 unknown**, subjects=54, stale=0. Это 63 пары M365 и 6 информационных SYS. Прогноз:2critical/6warning/11pass/1unknown/43not_applicable/6informational. Для M365-002 теперь7пар:2critical/3pass/2not_applicable,0unknown. Оставшийся unknown относится к M365-003 (`enforcement_unconfirmed`) и сохранён.

В общих [Texts](../../src/Sikkerheit.Host/Assessment/Texts.cs) заголовки M365-001/002 говорят о регистрации методов, M365-003 — о требовании MFA при входе. Эти строки используются DTO портала, HTML и CSV. Нейтральный заголовок больше не утверждает отсутствие любого MFA у администратора с Authenticator и не выдаёт неизвестное принуждение за доказанный fail.

Рекомендации nb/nn/en различают регистрацию и принуждение при входе. Для администраторов оговорено условие phishing-resistant baseline, подходящие FIDO2/passkey, Windows Hello for Business или поддерживаемая platform credential; наличие обычного Authenticator/телефона само по себе не выполняет этот конкретный критерий. Для M365-003 предложена проверка фактического покрытия, условий и исключений с подтверждением независимого аварийного доступа перед согласованными изменениями. Автоматическое включение Security Defaults/CA не предлагается. Никакие настройки Microsoft этим не записываются.

## Проверки

- **73 модульных теста на точных DLL релиза:**70в пространстве Reports (включая3языковых MFA-регрессии),3применимости preview. Проверены обычные пользователи, известный администратор с недоступными данными, отсутствие ложных unknown/stale, HTML/CSV и прежние форматы отчёта.
- **14 интеграционных тестов на точных DLL:**M365CollectionTests,FindingApiTests,AnalysisAndCompatibilityTests. Новый сценарий проверяет read-only preview → штатный пересчёт и нейтральный заголовок/рекомендацию API. Preview не увеличивает число assessments; обычный пользователь не получает M365-002. До изолированной сборки те же проверки прошли на рабочих исходниках.
- **26 Python release guard tests** и source-text lint прошли. Отдельно проверены точный предыдущий образ, только два runtime source path, собственный entrypoint автоматического отката/escrow и отказ при drift версии, полного hash политики или cutoff.
- Настоящий ReportBuilder/ReportHtml/ReportCsv установленного образа повторно проверен в **read-only PostgreSQL snapshot**, без Graph requests, job runner или записи report row. Срез W44:26октября00:00–27октября14:36:06Осло; policyVersions2/3/4,8open,coverage95%,compliance57,9%,1unknown,0stale/noData. Это явно помеченный AUDIT DRAFT, не завершённый weekly report.
- HTML/CSV проверены на **nb/nn/en**. CSV:UTF-8 BOM,`;`,CRLF,10колонок/8строк. С предыдущим assessed-срезом отличаются только значения колонки названия проверки; идентификаторы, субъекты, severity, state и даты совпали.
- **38 layout-проверок:**HTML на3языках в Chromium и WebKit при1440/768/390/320px, print CSS при1440px; карточка портала с длинной MFA-рекомендацией на4ширинах в light/dark. Ошибок и горизонтального переполнения нет. Предупреждения о raw ID разобраны:30повторений настоящего UPN, который нужен для идентификации аккаунта; это не программный ключ.20срабатываний icon centering относятся к штатной вертикальной мобильной навигации; проверена `flex-direction:column`, они не являются дефектом. Информационные spacing notices относятся к прежним неизменённым стилям. Контраст проверен после завершения анимаций, предупреждений нет. WebKit здесь не считается реальной Safari-приёмкой.
- В **Chrome владельца** проверены новые заголовки и рекомендация администратора, штатный policy-impact API с неизменённым draft v4 (Apply disabled, сохранений нет), реальный HTML-срез. На1512px pageWidth=viewportWidth, ошибок console/CSP нет. Автоматические downloads, ранее заблокированные политикой Chrome, не повторялись. CSV проверен из точного server renderer; новых ручных браузерных скачиваний эта проверка не заявляет.

## Установленный релиз и сохранность

Образ `sikkerheit-vps:mfa-presentation-20261027-candidate13`:

`sha256:411870c7e315bbc383c06a9c4307818f23c2b08a07c237c38158ba17e0453eb4`.

Предыдущий образ: candidate12r1 `bb2e4c52…f48b`. Из его проверенного source archive взяты все исходники; overlay содержит только SavedFacts.cs,Texts.cs и3release-controller файла. Схемы, контракты, зависимости, lockfiles и миграции побайтно прежние. Все60static portal files совпали с candidate12r1; новые серверные строки видны через существующий API. Другие рабочие изменения main в релиз не включены.

Развёртывание — [локальный controller](../../tools/pilot/mfa_presentation_release.py), [scoped remote wrapper](../../tools/pilot/mfa_presentation_release_remote.py) и существующий image-only deploy/restore helper. До замены сделаны private local pg_dump/config archive и восстановление во временную БД на том же VPS: хэши строк **36таблиц совпали**, временная БД удалена. Migration step не изменил ни строк, ни колонок:10миграций,последняя0010. Readiness200,Jobs/Scheduler=true. Во время остановки приложения Chrome один раз получил502; после запуска штатный reload успешен. Автоматический rollback timer остановлен после успешных проверок; сохранён обратный compose command на candidate12r1.

Сохранены env/mounts, protected configuration/secret/certificate hashes,28соседних контейнеров и сеть. Пять ready HTML/snapshots/summaries совпали побайтно по контрольным хэшам. Все policy revisions совпали с состоянием до этого исправления; company остаётся **v4**, full canonical SHA-256 `b8686515967ee8bfa38b04ab63e52f4178f224066608fa086edde45e428c4d15`.10runs/630Graph observations/126исторических assessed строк не изменились, дубликатов нет. Монитор: **issues=[]**.

Cutoff **5ноября2026,09:30 Europe/Oslo (08:30UTC)** и активный systemd timer неизменны. В существующем cutoff operator обновлён только используемый image/compose overlay, чтобы завершение пилота не вернуло старый код; время, scope и состояния расписания сохранены. Heartbeat/expectation baseline не менялись. Entra, CA, grants, роли, credentials и параметры оценки не записывались. Новых production dependencies, commit/push/tag или сборки frozen Package0.3.2 нет.

Приватные исходные доказательства: `.dev/mfa-presentation-deploy-20261027/` — source/image identity, тесты, before/after, backup/deploy/final receipts, readonly probe, CSV proof, layout и Chrome screenshots. VPS artifact `/srv/sikkerheit-test-artifacts/mfa-presentation-20261027-c13/`; offline escrow `offline-material/mfa-presentation-20261027-c13/`. Disposable report probe и временный localhost viewer удалены/остановлены после проверки; материалы аккаунтов в tracked протокол не включены.

Оба дефекта закрыты. Настоящий W44 остаётся к проверке **2ноября06:00Осло**; месячный отчёт, другие роли, реальная Safari и внешний tenant этим исправлением не принимаются. Полная assessedW45 остаётся за прежним cutoff, пилот не продлевался.
