# CISA KEV для проверенного каталога программ

`software_kev.py` дополняет existing reviewed vendor/NVD catalog. Это бесплатные публичные данные CISA, [CC0 1.0](https://github.com/cisagov/kev-data/blob/develop/LICENSE); [официальный mirror и описание](https://github.com/cisagov/kev-data). Новая production library, ключ API или клиентская регистрация не нужны. В запросе нет inventory, имён клиентов, версий программ или паролей.

## Получение и review

```sh
python3 -I tools/atera/software_kev.py fetch --directory /absolute/new/immutable-snapshot
python3 -I tools/atera/software_kev.py enrich --snapshot /absolute/new/immutable-snapshot --catalog /absolute/reviewed-vendor-nvd.json --output /absolute/new/review-draft.json
```

Первый шаг — один явный HTTPS GET к фиксированному CISA endpoint, TLS≥1.2, без redirects/credentials. Ответ ограничен8MiB/20000 entries; при чтении body контролируется60-секундный deadline, connect/headers используют socket timeout30секунд, body — до10секунд за чтение. Неверный status, схема, duplicate JSON/CVE IDs, неверные даты/enum или counts прерывают операцию. Нормализация не исполняет и не переносит description/action/notes/URL из отдельных записей. Optional ransomware/forensic поля отсутствующих старых записей остаются unknown.

Новый каталог сохраняет исходные bytes `raw.json`, их SHA-256 и минимизированный `snapshot.json`. Оба сверяются при каждом чтении; старый retrieval timestamp не становится новым от одного повторного чтения. Каталог immutable: существующие directory/output не перезаписываются. Не завершившийся fetch/cache не становится принятым snapshot. Никакой общей mutable ссылки «latest» или фоновой записи policy нет.

Для регулярного контроля свежести есть `check`: он делает тот же один явный GET в **новый** каталог и сравнивает его с ранее принятым snapshot, ничего не публикуя:

```sh
python3 -I tools/atera/software_kev.py check --directory /absolute/new/candidate --previous /absolute/accepted-snapshot --max-age-days 14
```

Вывод — JSON: `changed`, `addedCves`/`removedCves`/`changedCves`, `catalogAgeDays`, `stale`, `olderThanPrevious`, `policyPublished=false`. Новый каталог остаётся кандидатом: он не становится «latest», не входит в policy и не заменяет принятый snapshot без явных `enrich` и review. Запуск по расписанию (cron/systemd) не развёрнут и требует отдельного согласования.

Второй шаг не обращается к сети и не меняет исходный каталог. Он связывает только точные CVE IDs, уже включённые в reviewed product advisories; не делает fuzzy product/CPE matching. До500 уникальных совпадений; переполнение отклоняется без усечения. Vendor/NVD `publishedAt` и диапазоны версий не меняются. Полный enriched content получает новую revision. Явный выбор прежнего snapshot воспроизводит прежний enriched draft и позволяет review отката; он не публикуется автоматически.

Импортировать новый draft в существующий клиентский редактор политики, проверить revision/source/retrieval/hash, impact и сохранить новую policy revision. Shared templates защищают весь клиентский catalog от массовой замены. Сервер повторно проверяет закрытую схему и семантику: KEV IDs уникальны и относятся к advisories, даты допустимы. Ни импорт, ни review сами не устанавливают обновления.

## Оценка и отчёты

WIN-016 сначала использует прежний matcher и reviewed диапазон версии. KEV дополняет только уже применимые CVE. Для future metadata дополнение не применяется; stale release/retrieval помечается историческим. Возраст проверяется отдельно от vendor/NVD по существующему `maxCatalogAgeDays`. Отсутствие KEV/записи не снимает critical CVE и не превращает неизвестную версию в pass. Нет второго finding на тот же WIN-016/subject. Ransomware/forensic сведения не утверждают компрометацию устройства; federal dueDate не становится клиентским SLA.

Новые weekly/monthly JSON snapshots версии5 сохраняют softwareRisks из последних current assessed WIN-016 на конец периода с source revision/hash и freshness. HTML показывает объяснение, дату и ограничения; digest остаётся в машинном basis. Report generation не обращается к live KEV и не пересчитывает исторический источник. Старые snapshots без softwareRisks продолжают читаться. Informational WIN-016 сохраняет прежние inventory details; assessed risk section появляется после явного выбора assessed и достаточных входных данных.

Проверки адаптера входят в существующий offline CI job:

```sh
python3 -I -m unittest discover -s tools/atera/tests -p 'test_software_kev.py' -v
```

Реальный public snapshot подтверждает формат/целостность источника, но не факт уязвимости клиентской программы. Для applicability нужны реальные inventory и reviewed vendor/NVD mapping. До допуска installed/runtime/pilot не считать этот модуль deployed.
