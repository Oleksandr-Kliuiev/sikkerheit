# Автономная подготовка к пилоту — 2026-10-19

**Выполнена локальная подготовка следующего этапа AWS, усилена проверка восстановления, возобновлена ARM64-ВМ. Выявлен и корректно отклонён сорванный семидневный прогон. Новые доступы, deployments, DNS, платные ресурсы и публикации не выполнялись. Пилот не допущен.**

## Выполненные изменения

1. **Временный AWS доступ без постоянных ключей.** S3Signing/S3Transport поддерживают подписанный session token с явным expiry; ASIA без token, некорректные headers и несогласованная пара token/expiry запрещены. Expiry проверяется перед каждым HTTP запросом, отказ не раскрывает секреты. Static credentials остаются поддержаны. PrivateMaterial загружает optional runtime/restore secrets из закрытых файлов, VpsHosting проверяет права token file. RestoreReplayCommand явно отделяет restore session/expiry от runtime.
2. **Готовый API probe.** `tools/vps/tests/AwsJournalProbe`: настоящий production policy/append/HEAD/replay/duplicate412, только утверждённый synthetic bucket, временная сессия максимум 2 часа; read-only default; явный флаг записи. Offline plan/ошибочные параметры/публичный credential file/expired/malformed JSON проверены без сети. CI дополнен только build/--plan, без обращения к AWS. [Команды, пределы и последующие действия](../dev/aws-journal-qualification.md).
3. **Восстановление БД.** Пять дополнительных тестов `tools/vps/tests/test_restore_database.py`: одна транзакция с TLS/owner, отказ не помечает импорт успешным, не перезаписываются заполненная БД/повторный restore, запрещены running web/изменённый payload/устаревшая или будущая точка. Replay gate не открывается успешным pg_restore. Это офлайн-проверка orchestration, не новый реальный restore компании.
4. **Семидневный тест.** Fusion была suspended, vmrun показывал 0 running VMs, существующий координатор ожидал SSH. ВМ возобновлена через Resume без пароля; SSH восстановлен. Агент Running, observer Ready. В исходных шести observations обнаружен разрыв **43970.69 секунды (~12 ч 13 мин)** вместо допустимых 1800. Независимый verifier ожидаемо отказал (gap/clock disagreement и незавершённый срок/сканы). Старый прогон не может быть допущен ожиданием до 25 октября.
5. **Исправлен координатор.** До истечения семи суток проверяет необратимые нарушения, сохраняет evidence и завершает проваленный run без backend/replay/очистки. Неполная последняя JSON-строка при параллельном SCP считается временным нестабильным чтением, не доказательством порчи. Добавлена поддержка isolated `python -I`, исправлены Windows paths для современного SFTP scp. Проверен только собственный ожидающий PID 58309, затем он остановлен; `--once` с исходными журналами завершился ожидаемым `failed_evidence_preserved`. Служба/очередь/observer и исходные доказательства сохранены; новый run не подменяет старый и ещё не начат. Новые runtime/наблюдатель/координатор не выдаются за исходный frozen source snapshot.
6. **Read-only VPS check.** Работает только Sikkerheit DB; остальные приложения сохранены. `Hosting.Profile=Vps`, Jobs=false, MigrateOnStart=false. AWS endpoint в runtime ещё не установлен. Local backup status verified от 2026-10-18T19:36:29Z. Это локальный backup, не подтверждение настоящего offsite restore.

## Проверки

- **187/187 .NET UnitTests**, без skips/failures; новые тесты signing/expiry/restore identity/private files.
- **71/71 Python VPS tests**, включая пять новых database restore tests.
- **9/9 Windows soak tooling tests**, включая permanent-gap stop, partial-copy retry и SFTP path/traversal.
- AWS probe build: **0 warnings / 0 errors**, locked dependencies existing Host; offline CLI smoke **5/5**, сеть и AWS writes не использованы.
- Source-text, YAML CI parse, diff whitespace: проходят. GitHub CI/remote build не запускались. Первоначальные неправильные команды dotnet test отклонены runner; успешный итог получен штатным `dotnet test --project tests/Sikkerheit.UnitTests`. Restore audit NuGet сначала недоступен в sandbox; затем выполнен штатно с сетью, аудит не отключался.

Private evidence: `.dev/continuation-20261019/soak/{plan.json,samples.jsonl,current-status.json,verification.json,windows-status.json}`, `aws-probe-smoke.json`, `fusion-resumed.png`; у исходного coordinator root `.dev/agent-soak-20261018/` — `results-final/verification.json`, `coordinator-status.json`. Во время read-only health получен status 4 (Running) агента и 3 (Ready) scheduled task. Credentials/DPAPI/PFX/user data не выводились. Семидневная проверка — **неуспех квалификации**, а не обнаруженный крах агента: suspend разрушил непрерывность наблюдения.

## Что требует владельца, среды или реального времени

| Остаток | Почему не закрыт самостоятельно |
| --- | --- |
| Минимальный AWS test/runtime и независимый recovery доступ | Создание/расширение доступа исключено предыдущим разрешением на bucket. Нужны отдельное согласование конкретной identity/permissions и локальный вход/MFA; постоянные/admin ключи не создавались |
| Live AWS deny tests и полный journal gate | Подготовленный probe не запускался без согласованной сессии; сохранённая bucket policy ещё не доказывает IAM/API enforcement |
| Настоящий test offsite backup/restore БД/keys + replay | Нужен согласованный профиль настоящих данных, credentials/password escrow и готовый независимый журнал; synthetic DR не подменяет его |
| Новый семидневный run | Нужны новый observation window и 604800 реальных секунд с работающими Mac/ВМ; владелец должен обеспечить питание/не suspend. Старые часы/журналы не переносятся и не ускоряются |
| DNS/внешний HTTPS и запуск web/jobs | Публичные изменения/развёртывание не согласованы; security gates ещё закрыты |
| M365/Atera/customer/x64/подпись | Tenant/licensing/consent, Atera test group и secret delivery, отдельный x64/физический стенд и издатель подписи; договоры и решение о клиентах/пилоте остаются у владельца |

Рабочие изменения не закоммичены, push/tag/release/deploy не выполнялись. Development Package 0.3.2 и его frozen artifacts не пересобирались. Состояние `journalQualified=false`, production/pilot gates закрыты.
