# Независимое восстановление B2 без VPS

Синтетическая проверка **успешна 2026-10-18**: [протокол](../reports/2026-10-18-independent-recovery.md). Это не восстановление настоящей БД и не допуск пилота.

## Проверенная схема

1. На VPS только читаются уже существующие версии лабораторного prefix `restic-lab-20261018/`. `b2_recovery_bundle.py export` закрепляет version ID, размер и SHA-256 каждого файла; config выбирается из **исторической**, а не только восстановленной current версии. Никаких PUT/DELETE.
2. На Mac вне VPS сохраняются манифест, отдельно разрешённая владельцем копия **лабораторного** Restic password и бинарник Restic 0.19.1. Каталог 0700, password 0600. Production password/БД/PFX не копируются. Хэш бинарника закреплён в verifier и сверяется перед запуском.
3. Владелец локально создаёт отдельный recovery key на 24 часа, только listBuckets/listFiles/readFiles, один bucket и один prefix. Нет writeFiles/deleteFiles/shareFiles/writeKeys. Ключ остаётся только на Mac. Master вводится скрыто, не сохраняется и не передаётся на VPS.
4. `b2_recovery_bundle.py download` повторно проверяет фактический scope ключа, скачивает только закреплённые версии и сверяет размер/SHA-256. Writer и Master в качестве recovery key отклоняются. Максимум 128 файлов, 1 MiB/file и 16 MiB суммарно; traversal/дубликаты/неожиданные пути запрещены.
5. `b2_recovery_offline.py` запускает настоящий Restic в **уже имеющемся** Docker-образе по digest: `--pull=never`, `--network=none`, read-only container root, cap-drop ALL, no-new-privileges, CPU/memory bounds. В контейнер не передаются B2 credentials, SSH agent или Docker socket. Доступны только лабораторные material, локальная зашифрованная копия и restore targets.
6. Full check, точные два snapshot, восстановление обоих payload и отсутствие locks. Штатные Restic locks включены; `--no-lock` не применяется. Версия Docker-образа относится к текущей лаборатории; для другой машины нужны отдельно проверенные binary/image и обновлённая квалификация.

## Команды владельца

План без сети и изменений:

```bash
python3 -I tools/vps/b2_independent_recovery.py
```

Первый запуск после подготовки material, **выполнен владельцем**:

```bash
python3 -I tools/vps/b2_independent_recovery.py --create-key
```

Подтверждение `CREATE RECOVERY KEY` и Master вводятся только локально. Команда сама выполняет download и offline restore. Сообщение `Recovery read-only key verified. Restore has NOT run yet.` относится к промежуточному этапу: итог нужно читать в `independent-recovery/offline-result.json`.

Если создание ключа уже завершилось, но download ещё не начался, отдельный `--run` использует существующий key. **Не запускать повторное создание автоматически.** Существующие recovery target/credentials/result не перезаписываются. После частичной ошибки сначала изучить безопасный отчёт; новая попытка требует нового явно выбранного target в инструментах, а не удаления старых доказательств.

## Артефакты и границы

Private Mac root: `.dev/b2-20261018/`:

- `independent-material/{manifest.json,password,restic-linux-amd64}` — подготовленные материалы;
- `recovery-key/credentials.json` и sanitized diagnostic — recovery key, только Mac;
- `independent-recovery/download-result.json` — 10 проверенных версий, exact read-only scope;
- `independent-recovery/offline-result.json` — шесть успешных фаз и `independentRecoveryVerified=true`;
- `independent-recovery/offline-work/restore-*` — только восстановленная синтетика;
- `offline-rehearsal/` — отдельная ранняя репетиция с подготовленной копией; independent=false, не смешивать с последующим независимым download.

Исторический список версий закреплён заранее; проверка не доказывает самостоятельное обнаружение snapshot без манифеста. Потеря VPS моделируется отсутствием его использования на этапах download/restore; VPS не выключался. Mac с password и recovery key доверенный: файловые права не заменяют отдельное защищённое хранилище/резервную копию самого Mac. Ключ истекает через 86400 секунд; автоматического продления нет. Старые credentials и B2 версии не удалялись.

Для настоящего DR ещё нужны отдельный production backup profile, защищённая независимая копия **его** password, реальный backup/restore БД и software keys, журнал/replay, мониторинг ёмкости/ошибок и cleanup operator. Лабораторный password/key/prefix для данных компании не использовать.
