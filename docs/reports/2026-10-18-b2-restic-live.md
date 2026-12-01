# B2 EU: реальный синтетический Restic test — 2026-10-18

**Backup/restore, защита версий и восстановление истории подтверждены на синтетике. Production/offsite и пилот ещё не допущены. Для текущего журнала B2 несовместим: conditional PUT возвращает 501 NotImplemented.** Подготовка аккаунта/metadata key — [предыдущий протокол](2026-10-18-b2-qualification.md).

## Среда и границы

- Hostinger KVM 2, `/srv/sikkerheit-test-artifacts/b2-probe-tools-20261018/`, Restic **0.19.1**, GOMAXPROCS=1/nice15/ionice3. Test artifacts изолированы от production checkout/config/контейнеров/timers; другие приложения не перенастраивались.
- B2 EU Central: private `sikkerheit-test-backup-20261018`, только `restic-lab-20261018/`, SSE-B2, Keep all versions, Object Lock enabled, default retention не задан.
- Владелец создал key на 86400 секунд: listBuckets/listFiles/readFiles/writeFiles, точные bucket/prefix повторно проверены через authorize. Нет deleteFiles/shareFiles/writeKeys/изменения bucket. На VPS передан только child key в private file 0600 под root 0700. Master на VPS не передавался и помощниками не сохранялся.
- Payload первого snapshot — 7936 bytes синтетики, второго — тот же payload плюс строка. Файлы компании, настоящая БД/PFX/keyring и production Restic password не использовались. Лабораторный случайный password остаётся в private `live-restic/password`, его значение не выводилось в модель/протокол.

## Результаты

| Проверка | Результат |
| --- | --- |
| Init repository v2, два backup, full check --read-data | Все exit 0 |
| Restore обоих snapshot, сравнение payload | Совпадает; snapshot IDs в JSON |
| Штатные locks без --no-lock | Освобождены |
| Удаление конкретной версии canary ограниченным writer | HTTP **403** |
| Чтение исходного canary после overwrite и попытки удаления | Содержимое сохранено |
| DELETE без versionId / GET current canary | HTTP204 / HTTP404; старая версия доступна |
| Запись non-sensitive canary вне разрешённого prefix | HTTP **403**, объект не создан |
| Overwrite/hide config только disposable Restic repository | Изменение current view подтверждено; старые версии доступны |
| Все 10 исходных файлов скачаны по pinned version IDs в новый local repository | 2936 bytes, успешно |
| Настоящий Restic: полный check исторического repository, проверка snapshot set, restore обоих payload | Все exit 0, payload совпадают |
| Возврат original config в live repository, full check, отсутствие locks | Подтверждено |
| Duplicate PUT с If-None-Match: * | HTTP **501**, safe errorCode **NotImplemented** |

Basic Restic — 8/8 фаз, исторический repository/restore/live repair — 6/6 фаз. History storage gate прошёл 9 обязательных проверок. Conditional gate журнала считается отдельно и не прошёл. Production `S3SecurityLog` headers/guard/COMPLIANCE требования **не ослаблялись**.

Первая попытка history test остановилась на отдельном canary до изменения repository config; failed result сохранён в `live-history/`. В v2 лабораторный тест разделяет обычный backup PUT и conditional-журнал, фиксирует безопасные HTTP/provider codes без Message/headers. Finally repair прошёл. Подтверждённый 501 относится к повторному conditional PUT в v2; первая попытка ещё не сохраняла его HTTP-код.

## Объём и артефакты

После проверок: **20 uploaded versions, 4133 bytes**, 8 delete markers в test prefix. Это сумма всех uploaded versions, не только current view. Account-wide usage и постоянный hard quota guard этим измерением **не подтверждены**. Caps $0/10 GB storage и $0/1 GB daily download проверялись при создании аккаунта; лимиты не повышались. Длительных циклов/timer нет. Старые версии не очищались, права не расширялись.

Sanitized copies на Mac в `.dev/b2-20261018/` (не git): `restic-live.json`, `history-live.json`, `history-recovery-check.json`, `prefix-usage.json`. На VPS: `live-restic/result.json`, `live-history-v2/{result,recovery-check}.json`, `prefix-usage.json`. С VPS копировались только отчёты, не credentials/password/восстановленные данные.

Инструменты: `tools/vps/b2_restic_probe.py`, `b2_lab_s3.py`, `b2_history_probe.py`, `b2_verify_recovery.py`. Нельзя повторять init/history поверх существующего work root. History probe меняет только disposable lab repository, не делает автоматических retries, не меняет IAM/lifecycle/retention, восстанавливает original config в finally. Тестовый SigV4-клиент — только лаборатория; production signer отдельно проверен metadata probe.

**59/59 Python tests**: prefix/version deletion, unsafe XML/path/response/header, finally repair при исключении, разделение conditional/history gates, payload/snapshot set, private results/no overwrite/no secret logging. Source-text и diff whitespace проходят. Новых production dependencies, платных ресурсов, deployment, commit/tag/push или сборки замороженного 0.3.2 нет.

## Оставшиеся проверки и участие владельца

**Обновление:** [независимый synthetic recovery на Mac подтверждён](2026-10-18-independent-recovery.md): отдельный read-only key, 10 файлов, offline Restic 6/6. Описанный ниже пункт 1 отражает состояние до этой следующей проверки; production escrow/DR всё ещё открыты.

1. **Независимый recovery.** Сейчас использованы lab writer и password на VPS. Нужны независимые read-only credentials вне VPS, отдельная копия Restic password и restore при потере VPS; требуется локальное участие владельца. Секреты в чат не передаются. `independentRecoveryVerified=false`.
2. **Настоящая offsite-копия.** Lab key/prefix не переиспользовать для БД/ключей компании. Нужны отдельный согласованный backup profile, scoped writer/recovery, backup/restore настоящего закрытого test, мониторинг failures/capacity и независимый cleanup operator. Production backup/timer не переключались. `resticQualified=false`.
3. **Журнал.** 501 исключает использование существующего S3SecurityLog с B2. Дополнительно нужны COMPLIANCE retention bounds, policy enforcement и lifecycle. Требуется отдельный выбор совместимого backend либо отдельно спроектированный и проверенный адаптер с сохранением требований. Платные ресурсы и изменение security-контракта без решения владельца запрещены. `journalQualified=false`, web/jobs остаются закрытыми.

Это квалификация возможностей хранения на синтетике, не допуск пилота, customer restore или полная ransomware/DR приёмка.
