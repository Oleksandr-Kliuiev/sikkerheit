# Пользовательский password runtime Windows x64

## Назначение и статус — 30 октября 2026

`tools/password_audit/package_runtime.py` собирает отдельный переносимый кандидат для обычного пользовательского сеанса. Он не входит в MSI/службу агента, не запускается от SYSTEM, не устанавливает Python, не меняет PATH/ExecutionPolicy/учётные записи и не обращается к браузерам. Вход builder — заранее полученный публичный ZIP; сам builder ничего не скачивает и не исполняет. Новая production dependency этим изменением не активирована.

Выбран точный [официальный Python3.14.10 embeddable AMD64](https://www.python.org/downloads/release/python-31410/) от25октября. Старый лабораторный3.14.5 не принимается. [Embeddable distribution](https://docs.python.org/3.14/using/windows.html#the-embeddable-package) предназначен для включения в приложения; используется исходный `_pth` без `import site`, без pip/site-packages. Версия не выбирается через PATH/`py`/Microsoft Store и не обновляется скрыто.

`runtime-lock.json` закрепляет официальный archiveSHA,37 file hashes/размеров, точную архитектуру и исходный LICENSE.txt. ArchiveSHA3.14.10 — `90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159`; LICENSE SHA — `935cf13e19f8c31b497d20b05d73623431a226b230c3599bc30fa3348979bc68`. Значение archiveSHA независимо сверено с таблицей официального release и CPython entry официального [SBOM](https://www.python.org/ftp/python/3.14.10/python-3.14.10-embed-amd64.zip.spdx.json). Sigstore-подпись этим этапом не проверена: `publisherSigstoreVerified=false`.

Полный исходный LICENSE.txt сохраняется без изменений, включая имеющиеся условия Microsoft runtime и другие notices. Официальный SBOM сохранён как CC0 metadata с SHA `d448c78f5fae170303d3b022d61507155e4d30e541c32bff3a4edd2b1e8dbf47`. Многие его components имеют `NOASSERTION`; это не доказательство отсутствия лицензионных условий. SBOM также содержит компоненты общего build graph и не принят за точную binary-to-component карту. Перечень условий реально включённых DLL уточняется при согласовании распространения; `NOASSERTION` само по себе не вводит отдельную блокировку lab-команд или требование полной юридической экспертизы transitive dependencies.

Кандидат имеет `readyForRealExports=false`; команда RUN закрыта. Объективно ещё не подтверждены native console runtime, реальные форматы выбранных приложений, согласование production dependency и утверждённый процесс retention/consent. Они не становятся true после локальной проверки SHA или синтетического теста. Серверная аутентичность не является gate локального инструмента: result v2 остаётся unsigned operator-provided self-report с явно неподтверждёнными происхождением/свежестью CSV и MFA/remediation. Этот этап не закрывает общий goal готовности агента.

## Нативный launcher — локальная подготовка 31 октября

Обычный запуск PowerShell-кандидата на OPTIPLEX7040 остановлен политикой Restricted до выполнения кода. Отказ сохранён в `.dev/security-audit-feature-20261031/windows-lab-01/windows-attempt-acceptance.json`; политика и установленная служба не менялись. Повторный запуск этого способа, Bypass и прямой Python fallback не выполнялись.

Для отдельного следующего испытания реализован `Sikkerheit.PasswordAudit.exe`: консольный AMD64 host с embedded `asInvoker`, рассчитанный на Windows .NET Framework 4.8 с системным netstandard facade. Это требование ещё нужно проверить на настоящем Windows. Локальный build использует только уже установленный SDK, без restore/download или установки Framework. Проверка PE и исполнение чистых моделей на локальном .NET 10 не являются исполнением Windows host и не квалифицируют native API.

Host не вызывает PowerShell при старте. Он требует внешний manifest SHA, удерживает directory/file handles до выхода Python, проверяет private owner/DACL, точный inventory, hashes и настоящий Authenticode signer `python.exe` через WinVerifyTrust provider state. Как и прежний wrapper, host закрепляет обычные потоки файлов и запрещает ADS-синтаксис в путях; отсутствие всех дополнительных NTFS streams он не доказывает и не перечисляет их. Организация извлекается из leaf фактически проверенного подписанта, а не из произвольного вложенного сертификата. Проверка подписи/цепочки сохраняется; новая загрузка CRL не выполняется, свежесть отзыва сертификатов не квалифицирована. Флаги не заявляются побайтным эквивалентом Windows PowerShell Authenticode.

Сборка в новые локальные каталоги:

```bash
python3 -I tools/password_audit/build_native_launcher.py --output /absolute/new/native-host
python3 -I tools/password_audit/package_runtime.py \
  --python-archive /absolute/public/python-3.14.10-embed-amd64.zip \
  --native-launcher /absolute/new/native-host/Sikkerheit.PasswordAudit.exe \
  --native-launcher-sha256 <reviewed-exe-sha256> \
  --output /absolute/new/native-candidate --zip /absolute/new/native-candidate.zip
```

Опциональный EXE входит в manifest и source digest; build receipt, тестовый harness, `.config` и build tools в bundle не входят. Builder сохраняет все четыре gates=false, releaseReview=null и readyForRealExports=false. Старый ZIP не перезаписывается.

После отдельного согласования нового точного пакета испытание в обычной пользовательской консоли использует:

```powershell
.\Sikkerheit.PasswordAudit.exe --manifest-sha256 <published-manifest-sha256> --verify-only
.\Sikkerheit.PasswordAudit.exe --manifest-sha256 <published-manifest-sha256> --qualify-console
```

QualifyConsole вызывает прежние десять synthetic tests. Они создают новые собственные `%TEMP%\sikkerheit-password-native-*`, временно меняют DACL только этих фикстур, проверяют hardlink/junction и отказ перенаправленному дочернему Python, затем удаляют свои файлы. Один тест создаёт junction через штатный inline PowerShell `New-Item`, без ExecutionPolicy flags; это отдельная фикстура, а не запуск отказавшего PS launcher. Лабораторный предел 20 минут должен контролироваться извне: сам host использует `WaitForExit()` без таймаута. При остановке затрагиваются только доказанно собственные процессы этого прогона; после принудительного завершения cleanup не считается подтверждённым.

Native qualification требует фактических 10/10 без skips; VerifyOnly не подтверждает обычную интерактивную консоль. Wrong manifest digest и RUN с false gates возвращают одинаковый статический `password_runtime_failed: runtime_preflight_failed` и exit1. Для проверки именно readiness guard RUN передают полный валидный набор аргументов с искусственным organization UUID. RUN остаётся закрыт даже после успешной синтетики; реальные экспорты и wizard languages требуют собственных доказательств. Передача, native `--verify-only` и `--qualify-console` (по коду выхода, через одноразовую задачу в сессии Brukar) кандидата-02 выполнены 31 октября (ниже).

### Native `--verify-only` кандидата-02 на OPTIPLEX7040 — 31 октября

С разрешения владельца точный ZIP `7fd23191…172f` (manifest `43f39bc6…1749`, `Sikkerheit.PasswordAudit.exe` `9eb0cd45…0ff2`) передан в новый приватный каталог `SikkerheitPasswordNative-2a6630666f7d` пользователя Brukar; ZIP, 59 файлов и exe сверены с эталонными хэшами на самой машине. Доступ к Splashtop не получен (в приложении нет сессии, Atera недоступна), поэтому `--verify-only` запущен по SSH, не в консоли. Нативный exe вернул код 0 и пустой stderr: `verified=true`, 59 файлов, Python 3.14.10, `sourceDigest` совпал; все четыре gates=false, `readyForRealExports=false`, trust не изменён. Первый запуск не вернул код выхода из-за особенности `Start-Process` и сохранён как неполный; в повторе код снят (0).

Политика PowerShell (Restricted), служба агента (PID 7516) и остальные настройки не менялись, посторонних процессов в каталоге нет. Это запуск не в интерактивной консоли и не проверка ACL/handle/console: `nativeConsoleQualified` остаётся false. Доказательства — `.dev/security-audit-feature-20261031/native-windows-lab-03/` (`evidence.sha256`). Каталог на ПК и копия ZIP сохранены.

**`--qualify-console`, 31 октября 19:25 UTC.** По отдельному разрешению владельца (Splashtop/Atera недоступны) `Sikkerheit.PasswordAudit.exe --manifest-sha256 43f39bc6…1749 --qualify-console` выполнен одноразовой задачей планировщика `SikkerheitPwNativeQualify-2a6630666f7d` в интерактивной сессии Brukar: XML `qualify-task.xml` (SHA-256 `7455818a…5145`) без триггеров, `InteractiveToken`, `LeastPrivilege`, лимит 20 минут, с правами только самого пользователя, без пароля. Консольный вывод намеренно не перенаправлялся, потому что `require_user_terminal` требует консольные stdin/stdout/stderr. Поэтому результат прочитан только по Last Result задачи: **0** (запуск ≈6 с, `status=Ready`). Launcher возвращает код дочернего процесса, а `qualify()` возвращает 0 только при ровно 10 тестах без failures/errors/skipped. Сами строки отчёта, число тестов и вывод не наблюдались.

Это не интерактивная сессия человека за экраном: консоль создана Планировщиком, окно могло кратко появиться на рабочем столе Brukar. Политика Restricted, служба агента (PID 7516, LocalSystem, Running), планировщик агента не менялись; своя задача удалена и подтверждено отсутствие (`taskGone=true`), процессов в каталоге и `%TEMP%\sikkerheit-password-native-*` нет. Все gates в manifest остаются false: `nativeConsoleQualified` нужно решить отдельно (полный stdout отчёта и nb/nn/en мастер не наблюдались). Доказательства: `qualify.result.json` SHA `83cee4e8…4715`, `cleanup2.stdout` SHA `2c2d12cc…8962`, `evidence-qualify.sha256`.

## Проверка оснований требований

| Условие | Основание и реализация |
| --- | --- |
| Local unsigned workflow | [Существующий runbook](password-audit.md) описывает локальный просмотр v2, отсутствие upload/API/history; `src/Portal/src/lib/password-audit.ts` принимает только закрытый untrusted result. Сохранён этот trust model; server attestation не требуется. Прежний `serverProvenanceQualified` был лишним предположением и удалён |
| Windows native/console/NTFS | [Windows runbook](password-audit-windows.md) требует обычный Primary/Medium пользовательский desktop, точный source/runtime и native ACL/console проверки. Это реальный технический gate |
| Реальные форматы | Существующий [план](security-tooling-integration-plan.md) и password runbook требуют квалификации разрешённых экспортов. Release ограничивается явно проверенными applications/versions; не требует квалифицировать все браузеры ради одной рабочей области |
| Production dependency | AGENTS требует согласования до добавления production dependency. Согласие на лабораторный3.14.5 не является согласием распространять новый3.14.10 |
| Retention/consent | [Существующий проект порядка](password-audit-retention-draft.md) запрещает считать реальные экспорты допущенными до согласования. Release decision утверждает процесс; `-EngagementApproved` — отдельное утверждение оператора о согласовании текущего клиента/сеанса, не цифровое доказательство согласия |
| SBOM NOASSERTION | Точное содержимое LICENSE/notices и перечень компонентов сохраняются. Нового юридического veto или обязательной remote attestation из этого поля не выводится |

Bundle manifest v2 содержит закрытый `trust`: `operator_provided_local_self_report`, `unsigned`, CSV authenticity/export freshness `not_verified`, upload/assessment/remediation/MFA false. Даже выпущенный bundle сохраняет эти значения. Runtime metadata не добавляется в result v2: его закрытый Portal parser и существующий локальный просмотр остаются совместимыми.

## Воспроизводимая подготовка

Архив должен быть заранее получен и проверен ответственным оператором. Builder проверяет точный release/hash и не принимает альтернативный URL, старую версию, ARM64, повреждённый архив или symlink. Использовать новые пути:

```bash
python3 -I tools/password_audit/package_runtime.py \
  --python-archive /absolute/public/python-3.14.10-embed-amd64.zip \
  --output /absolute/new/password-runtime \
  --zip /absolute/new/password-runtime.zip
```

Печатается только минимальная JSON-квитанция: manifest/bundle/source digest, версия, число файлов и закрытый статус gates. Нет путей, исходных экспортов или их digest. ZIP детерминирован по содержимому с фиксированной metadata timestamp. Каждая повторная сборка использует новый output; существующий output/ZIP сохраняется. Ошибка записи удаляет только свежий собственный public candidate. При неудачной очистке выдаётся отдельный статический код.

Manifest включает37 исходных файлов runtime, закрытый набор Windows analyzer/session modules, native synthetic test, launcher и SBOM. В него не попадают developer `.dev`, реальные экспорты, blocklist/corpus, учётные данные, QA SSH-контроллеры и сборочные инструменты. Source и runtime проверяются до архивирования и повторно для каждого записываемого ZIP member. Неожиданные файлы/папки, hard links, symlinks, изменившиеся source bytes и регистр-дубликаты отклоняются.

## Проверка на Windows

Сначала сверить SHA всего ZIP с доверенным release channel, затем распаковать в новый локальный NTFS каталог. Хэш manifest также берётся из доверенного release channel, а не из соседнего изменяемого файла. Сам launcher пока не подписан; hash не заменяет доверенный способ получения launcher и digest.

В обычной Windows PowerShell console без elevation/policy bypass:

```powershell
.\Run-PasswordAudit.ps1 -ExpectedManifestSha256 '<published-64-lowercase-hex>' -VerifyOnly
```

До Python startup launcher:

1. Требует обычный локальный fixed NTFS path; удерживает ancestor directory handles без share-delete и все файлы без share-write/delete до выхода дочернего процесса.
2. Сверяет внешний manifestSHA, каждый source/runtime file и точный список файлов/каталогов; junction/reparse/offline placeholders/hard links и лишняя startup configuration закрыты. Проверяет owner/DACL: право изменять code/runtime только у текущего пользователя, SYSTEM и Administrators; ACL автоматически не исправляет. Перечисляет только удерживаемые ожидаемые папки, не обходит неизвестные junctions.
3. Проверяет Windows Authenticode `python.exe`: Valid и signer organization Python Software Foundation. Работа OS trust/revocation зависит от настроек Windows; это не offline Sigstore proof.
4. Создаёт child с очищенным environment, фиксированным executable/working directory и `-I -S -B -X utf8`. Не передаёт proxy/PYTHON/OpenSSL injection variables, не использует shell или произвольные flags.

Python повторно сверяет tree, exact CPython version/executable/flags и native AMD64 через IsWow64Process2. Эмуляция x64 на ARM64 не засчитывается. VerifyOnly не требует разрешения читать browser exports, не читает их, не создаёт пользовательский result и не запускает native fixtures. Успех выдаёт минимизированную JSON-квитанцию с `readyForRealExports=false`.

Из того же **обычного интерактивного desktop-сеанса** можно выполнить синтетическую квалификацию:

```powershell
.\Run-PasswordAudit.ps1 -ExpectedManifestSha256 '<published-64-lowercase-hex>' -QualifyConsole
```

Это ровно10 существующих native tests из `test_windows_native.py`: NTFS/ACL/input/output/rollback/redirected-child/synthetic bound batch. Они создают и удаляют только собственные временные искусственные файлы/ACL. Первым действует production guard token/LSA/WTS/desktop/console; SSH/SYSTEM/elevated/redirected session не превращается в успешный skip. Квитанция требует10 executed/0errors/0failures/0skips, связывает результат с manifest/source/runtime SHA и сохраняет `realExportsQualified=false`, `interactiveWizardLanguagesQualified=false` и исходный untrusted `resultTrust`.

Raw unittest traceback/exception text/locals/имена путей в квитанцию не попадают. Ошибки, EOF и Ctrl+C имеют статические коды. Дополнительно нужны реальные wizard flows nb/nn/en/cancel/Ctrl+C, квалификация разрешённых browser exports и сравнение immutable source/runtime hashes. Исторические10native+5console от26октября наPython3.14.5 не квалифицируют новый runtime или изменённый writer.

Наблюдение владельца/основной сессии по фактическому SSH около30октября10:59UTC: AMD64 лаборатория доступна, parent directory существует, ExecutionPolicy=Restricted. Launcher не выполнен, обычный пользовательский desktop не подтверждён. Это preflight observation, не native qualification. ExecutionPolicy/guards не менялись и не обходились. Для дальнейшей проверки нужен разрешённый действующей политикой способ выполнения launcher и обычный desktop; выдавать успешную квитанцию на основании SSH нельзя.

## Конкретный release handoff

Builder не имеет флага «считать готовым». `release_runtime.py` создаёт новые review templates, привязанные к точным candidate/source/runtime SHA, с нулевыми тестами и false approval flags:

```bash
python3 -I tools/password_audit/release_runtime.py --templates \
  --candidate /absolute/candidate --manifest-sha256 <candidate-sha256> \
  --output /absolute/new/review-inputs
```

Три закрытые записи заполняются ответственным оператором **после проверки исходных доказательств**, без CSV/паролей/имён пользователей/путей в них:

- `native-review.json`: точные SHA/version, actual preflight,10native/0failures/errors/skips, nb/nn/en/cancel/Ctrl+C, cleanup и SHA четырёх исходных evidence artifacts. Restricted/unrun/неподтверждённый desktop не удовлетворяют этому review.
- `format-review.json`: только applications/versions, для которых реальный разрешённый экспорт подтвердил формат колонок, scope counts и минимизацию вывода, с SHA отдельного evidence. Каждая запись содержит application, format, applicationVersion, qualification=`real_export_qualified`, columnsVerified/scopeCountsVerified/outputMinimized=true, evidenceSha256. Пустые/synthetic/неизвестные источники и дубликаты не принимаются.
- `owner-decision.json`: явное согласование точной production dependency, процесса хранения/удаления, обязательного согласия для каждого сеанса, дата и SHA evidence решения. Согласование не выводится из прошедших тестов и не распространяется автоматически на клиента.

Это локальные operator-reviewed receipts; программа проверяет их схему/согласованность/byte binding, а не криптографически доказывает правдивость оператора или CSV. Они не отправляются на сервер и не попадают в пользовательский bundle целиком. После независимого review:

```bash
python3 -I tools/password_audit/release_runtime.py \
  --candidate /absolute/candidate --manifest-sha256 <candidate-sha256> \
  --native-evidence /absolute/review/native-review.json \
  --format-matrix /absolute/review/format-review.json \
  --owner-decision /absolute/review/owner-decision.json \
  --output /absolute/new/released-runtime --zip /absolute/new/released-runtime.zip
```

Handoff не исполняет runtime и не читает экспорт. Он сохраняет каждый payload byte и source digest, создаёт новый manifest с digest review receipts/списком qualified applications и новый ZIP. Candidate не меняется. RUN достижим после этих условий:

```powershell
.\Run-PasswordAudit.ps1 -ExpectedManifestSha256 '<release-manifest-sha256>' `
  -Run -OrganizationId '<client-organization-guid>' -Language nb -EngagementApproved
```

Затем действуют прежние ordinary-user guards и ручной RUN в локальном мастере. Выбор supported applications ограничен квалифицированным списком; исходные unsupported варианты сохраняют видимую неполноту. Перед мастером выводится localized label untrusted/unsigned/no-upload и список источников. Это не подтверждение свежести, MFA или исправления. Исторический `run-windows.ps1 -PythonPath` — отдельный source development path, не release обход.

## Локальные доказательства и следующие shared изменения

Новая проверка — `tests/test_runtime_bundle.py`: external hash, altered code, лишний startup script, missing license, readiness coercion, path/PE/archive drift, дубликаты JSON, links, deterministic ZIP, отказ записи/сохранность чужих файлов, console refusal до fixtures и минимизация ошибочной native-квитанции. Локальная PowerShell parser/native C# helper compilation проверяют синтаксис и ABI-declaration, но не работу Windows API.

Локальные evidence — `.dev/password-runtime-20261030/` из корня: public archive/SBOM, immutable candidate manifests/ZIP и test logs. Нативная проверка metadata через direct Python добавлена ниже; console/PS launcher execution и реальные exports не выполнены. Установки runtime/MSI, изменений служб, Entra/Atera или credentials этим этапом не было.

Исторический candidate04 manifestv1/ZIP SHA `4ba91063d3e3a6e4b16ca5edf9531202d3973cb03d3f66537b6dff103bbcc5b8` и его `phase-source-manifest.json`/`proof.json` сохранены. Он содержит прежний лишний server gate и заменён manifestv2/handoff; старые17/134test counts относятся к тому срезу. Текущие v2 source/evidence сохраняются отдельно, без переписывания прежних manifests.

Текущий candidate05/manifestv2:57 payload files плюс manifest; ZIP SHA `a239b04eb7355e3c4067fffd407c3a0f6f5394b455b2d1d7ea0dd259cc600f27`, manifest SHA `7056e3c1a097d3ca906dde3150cc43f7f3f6079ca32175df857061ea430a4b2d`, source digest `01da9beff8e78d0a43ac56520b09afcbd74ee7717cebb425be6e9a12c244a639`. Повторный ZIP побайтно совпал. `review-inputs-05` созданы с false/0 approvals/qualification; реальный CLI handoff отказал `runtime_native_qualification_missing` и не создал release output. Временные положительные unit fixtures не являются реальными owner decisions или production release.

Полный password набор145executed/0failures/0errors/20явныхplatform skips наmacOS, включая17integrity/qualification и11handoff/trust tests; positive RUN→старыйv2wizard достигается только в mock-qualified unit case. PowerShell parser/native C# helper compilation, py_compile и source-text прошли. Handoff отдельно проверяет frozen candidate catalog, а не изменившийся каталог рабочего checkout. Windows observation/refusal и актуальные source/evidence — `v2-windows-preflight-observation.json`, `v2-missing-evidence-refusal.json`, `v2-phase/`; это локальный review snapshot, не native/signed/fleet-qualified release.

Перед эксплуатацией остаются разрешённый политикой способ доставки/запуска отдельного user bundle, точный native console run, qualified format matrix, согласованные dependency/retention/consent и пользовательский пилот. Серверный дизайн для текущего local-only workflow не требуется. Если впоследствии понадобится upload/history, это отдельная schema/RLS/retention задача с `operator_provided/unverified` происхождением; она не делает правдивость CSV обязательной remote attestation и не является gate локального RUN.

## Direct native VerifyOnly наWindows AMD64 — 30 октября

Root выполнил допустимый существующим [Windows runbook](password-audit-windows.md) direct interpreter path в SSH non-interactive контексте. Это отдельная проверка native runtime/manifest; Restricted policy не менялась, PS1 launcher/Bypass/UI/CSV не использовались. Точный candidate05 ZIP `a239b04e…600f27`/manifest `7056e3c1…30a4b2d` проверены перед распаковкой; все57 payload bytes сверены до/после, Python PSF AuthenticodeValid. Фиксированный bundled python.exe3.14.10 с очищенным environment и `-I -S -B -X utf8` выполнил `runtime_entry.py --verify-only`, exit0, native AMD64/version/manifest/tree checks passed. Это не проверка file-handle/ACL механизма PowerShell launcher и не доказательство интерактивного desktop.

Native receipt сохранил все четыре gates=false, `readyForRealExports=false` и исходный unsigned/operator-provided/not_verified trust. Установленный агент остался Running/Auto с PID6068 и прежними DLL hashes; payload не изменился, собственный staging удалён. Первый слишком длинный EncodedCommand не исполнился; terminal stderr сохранён, затем root использовал короткие команды без policy bypass. Ошибка первого вызова не выдана за успешный runtime test.

Исходные execute/post/cleanup и агрегат — `.dev/password-runtime-20261030/native-direct-verify-01/`; `proof.json` SHA `eb8a8cfdb6e870558f275915dd17d7ff989b1d7d5f9efb76c7ddfcef751f162a`. Исторический v2-phase proof не переписан. Native console nb/nn/en/cancel/Ctrl+C, реальный разрешённый format review и явные owner dependency/retention approvals по-прежнему нужны до release handoff.
