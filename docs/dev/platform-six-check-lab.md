# Шесть проверок Windows/macOS в отдельных лабораториях

После первого прогона информационный отчёт расширен: [приёмка подробностей 23 WIN/8 MAC](../reports/2026-10-23-native-informational-report.md). Активные `NativePlatformPipelineTests` теперь требуют сохранённые explanations/facts и их наличие в HTML; исходный шестиступенчатый протокол остаётся историческим.

Разрешение владельца: 23 октября 2026, без изменения настроек ОС, соседних проектов, рабочего VPS и M365.

## Границы

- Windows: `windows-tailscale`, отдельный GUID-каталог под `C:\ProgramData\SikkerheitLabAccess`, временная задача LocalSystem для native collect/storage/resource. Переносимые регрессии запускаются по SSH от администратора.
- macOS: `vardahei-mac-mini`, отдельный каталог `/private/tmp/sikkerheit-six-<GUID>`, пользовательский процесс без launchd, PKG и Keychain.
- Ключи CNG/Keychain, системные сертификаты, службы, прокси, firewall и настройки питания не создаются и не меняются. Ранее разрешённые ключевые тесты в этот прогон не входят.
- Backend: TestServer с настоящим ASP.NET API, отдельная база на disposable PostgreSQL, приложение без BYPASSRLS. Идентичности тестовые; внешние клиенты заменены fixture-реализациями, background jobs/scheduler в native replay выключены.
- Нет подключения к production API, VPS, M365, Atera и облачным хранилищам. Факты устройств и журналы сохраняются приватно в `.dev/platform-six-20261023/`, не публикуются в отчётах.

## Матрица

| № | Проверка | Доказательство и граница |
| --- | --- | --- |
| 1 | Настоящие факты → API/БД/история/отчёт | Начальный и более поздний native snapshot, повтор без дублей, третий запоздалый пакет, сохранность исходных строк, pagination, informational и HTML download. Это replay фактов с отдельной тестовой идентичностью; native сетевой transport/OS key store этим не квалифицируются. |
| 2 | Повреждение/отказ записи/очередь | Повреждённая БД не заменяется и не остаётся открытой, duplicate атомарен, trigger имитирует отказ записи состояния с rollback пакета, порядок sequence монотонный, quota/reopen, read-only connection. Не заполняет физический диск. |
| 3 | Отказы API и изоляция | Подпись, подписанная platform, nonce replay, неверная evidence и другая платформа, изменённый повтор scanId, истёкшая сессия/новая сессия, чужой tenant/device/key/fingerprint. |
| 4 | Сверка ОС | 15 Windows checks в явно отмеченных полях, все 8 macOS checks. Отдельный parser; часть OS sources совпадает с источником коллектора. Не независимое доказательство состояния оборудования. |
| 5 | Реальные 30 минут | Native collectors примерно раз в минуту, SQLite synthetic packets по 4096 байт примерно раз в секунду; cap 1 MiB, drain после 15 минут. CPU/RSS/threads/handles/размер БД и учёт insert/remove/drop. Не полный production AgentEngine, не многосуточный soak и не нагрузка 400 реальных устройств. |
| 6 | Утечки | Только собственные worker/test logs/errors/argv; паттерны ключей/токенов и точное сравнение с временными backend enrollment/session/CSRF secrets. Не аудит чужих системных журналов. |

## Код и выполнение

- `tools/platform-lab/NativeProbe/`: native сбор и storage/resource harness с production collectors/SQLite classes.
- `tools/platform-lab/orchestrate.py`: новые payloads с manifest SHA-256, запуск, статус, приватное чтение native snapshots.
- `tools/platform-lab/remote_regression.py`: выбранные тесты на обеих настоящих ОС, без ключевых хранилищ.
- `tools/platform-lab/compare_native.py`: allowlisted read-only references и сравнение.
- `tests/Sikkerheit.IntegrationTests/NativePlatform*Tests.cs`: opt-in через `SIKKERHEIT_PLATFORM_SIX_ROOT` с native envelopes; без переменной эти конкретные тесты пропускаются.
- `tools/platform-lab/analyze_evidence.py`: только argv собственных PID и анализ своих сохранённых результатов.
- `tools/platform-lab/finish_lab.py`: сохранить SHA-проверенные архивы, проверить завершение собственных PID/задачи и удалить только каталог с совпавшим owner GUID.

Helper paths относятся к этому согласованному прогону. Новый прогон требует нового каталога/manifest/profile, нового разрешения на удалённый запуск и фактического ожидания 1800 секунд; завершённые receipts не перезаписывать и не выдавать старый результат за новый.

Публиковать только агрегаты. Проверять исходные соседние контейнеры по ID/image/state/StartedAt, Windows baseline по службам/задачам/trust/firewall/proxy/boot, macOS по service definitions/receipts/proxy/Keychain list/boot. Небольшой дрейф `kern.boottime.usec` при неизменном `sec` отдельно фиксировать; настройки времени не менять и чужой drift не откатывать.
