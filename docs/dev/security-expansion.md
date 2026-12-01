# Расширение проверок: 12 направлений

Рабочие исходники 0.3.3, 2026-10-20. Контракты, сборщики, серверные правила, редактор политики и тесты подготовлены локально. Новые native Windows readers и внешние API ещё не квалифицированы в рабочих средах. Package 0.3.2 не пересобирается.

## Соответствие согласованному списку

| № | Направление | Реализация | Граница |
| --- | --- | --- | --- |
| 1 | ПО и уязвимые версии | WIN-015/016, vendor/NVD importer | Только точные curated mappings и числовые версии; неполный каталог — unknown |
| 2 | Сторонние обновления | WIN-016 latestVersion | Сравнение стабильных версий, без установки и обещания доступности в RMM |
| 3 | Intune | M365-008, module intune_devices | Видимый парк, compliance/encryption/sync; не полный аудит всех Intune configuration profiles |
| 4 | Defender | WIN-017 + M365-009 | Локальные hardening/ASR, cloud health/risk/onboarding; не расследование инцидентов |
| 5 | TPM | WIN-012 | Наличие/enabled/activated/specVersion; без удалённой attestation |
| 6 | Блокировка/пароли | WIN-018 | Машинная inactivity/UAC и локальная account policy; без per-user Hello/domain resultant policy |
| 7 | Аудит/аккаунты | WIN-019/020 | System audit subcategories и локальные SID/флаги, без чтения событий/паролей |
| 8 | LAPS | WIN-021 | Policy + свежий успешный directory backup event; без секрета и проверки восстановления |
| 9 | Secure Boot / boot integrity | WIN-009/012/022 | Secure Boot flag + TPM + running VBS/HVCI/CG; без measured boot/проверки сертификатов |
| 10 | Дополнительные M365 | M365-010 | Secure Score как индикатор контролей; не вероятность компрометации |
| 11 | Legacy protocols/services | WIN-013/014/023 | RDP NLA, SMBv1 server/client, RemoteRegistry/TlntSvr/SNMP; без сетевого сканирования |
| 12 | PSA и назначение | AteraTickets worker/outbox | Явный CustomerID/TechnicianID/check allowlist; внешние записи выключены |

WIN-012…014 реализованы ранее; текущая работа добавляет WIN-015…023 и M365-008…010. Все новые Windows проверки активны в новых defaults, но informational; старые политики не переписываются. Cloud расширения неактивны и выключены на сервере. WIN-015 всегда informational.

## Источники версий и CVE

Дополнение2026-10-25: [локальное сопоставление installed inventory с reviewed catalog](software-version-audit.md). Общий `SoftwareProductMatching.cs` используется WIN-016 и локальным SoftwareProbe; отдельный приватный отчёт показывает программу/версию/причину unknown и предложения обновления. Свежие feeds автоматически не запрашиваются.

Предлагается NVD CVE API 2.0 для известных уязвимостей и официальные стабильные vendor feeds для версий: Chrome VersionHistory, Microsoft Edge enterprise updates, Mozilla Product Details. Начальный набор — Chrome/Edge/Firefox. Не использовать неофициальные агрегаторы, подбор CPE по похожему имени и строковое сравнение версий.

`tools/atera/software_catalog.py` работает без новых библиотек. Сначала проверить mapping по реальному inventory; example — заготовка, а не принятая политика. `architecture=any` — осознанное сопоставление владельцем для продукта, не определение архитектуры агентом. Chrome/Edge feed здесь относится к Windows x64 Stable; Firefox — обычный release, не ESR. Иные архитектуры/каналы требуют отдельного подтверждения или latestVersion=null. На ARM64 uninstall view не доказывает x64/ARM64; факт остаётся unknown.

План без сети:

```bash
python3 -I tools/atera/software_catalog.py --mapping tools/atera/software-mappings.example.json
```

После согласования исходящих запросов и проверки mapping создать новый локальный draft:

```bash
python3 -I tools/atera/software_catalog.py --mapping /private/path/reviewed-mappings.json --fetch --output /private/path/catalog-draft.json
```

Инструмент делает только bounded public HTTPS GET к allowlist vendor/NVD, не отправляет список ПО или tenant/device IDs. NVD без ключа, пауза 6.5 с, до 10 страниц и 500 нормализованных advisory на продукт. HTTP failure останавливает импорт без изменения политики. Неполная пагинация, условные AND/negated applicability, ESR/OS/arch qualifiers и неизвестные версии дают advisoriesComplete=false. Версии prerelease/даты/семантика иных схем остаются unknown. Неполный список CVE не означает отсутствие уязвимостей; NVD может задерживать анализ.

Просмотреть revision/publishedAt, exact name/publisher/channel, latestVersion, CPE и диапазоны. В портале открыть клиента → Policy → Additional security checks → Import a reviewed software catalog. Это меняет draft; новая ревизия сохраняется отдельно стандартной формой. Полная закрытая схема и порядок границ проверяются сервером. Источники не запускаются автоматически и не переписывают политику в фоне. Период сверки каталога — не реже maxCatalogAgeDays (default 7); устаревший снимок даёт unknown.

## Включение облачных источников

Отдельные согласованные application permissions:

| Проверка | Resource / право | Флаг |
| --- | --- | --- |
| M365-008 | Microsoft Graph / DeviceManagementManagedDevices.Read.All | M365:IntuneEnabled |
| M365-009 | Defender for Endpoint / Machine.Read.All | M365:DefenderEndpointEnabled |
| M365-010 | Microsoft Graph / SecurityEvents.Read.All | M365:SecureScoreEnabled |

Базовые шесть Graph grants не изменены. MDE запрашивает legacy audience `https://api.securitycenter.microsoft.com/.default`, читает `https://api.security.microsoft.com/api/machines`; токены раздельные. Все флаги false по умолчанию. Не устанавливать их до проверки лицензии, отдельного consent и test tenant.

1. В информационном режиме проверить реальные поля и пагинацию API, 403/429, отсутствующую лицензию и пустой парк.
2. Явно активировать M365-008…010 или применить preset m365-cloud версии 2 к draft.
3. Для MDE ввести ожидаемые Entra device IDs клиента; пустой список не доказывает покрытие. Не сопоставлять по hostname/UPN/IP.
4. Проверить свежесть и охват, затем отдельно перевести выбранные правила в assessed.

Intune оценка относится только к видимой выборке; MDE — к ожидаемым ID и доступному провайдеру retention. Для отсутствующей лицензии 403 не превращается в доказанный license_missing. Опциональные модули не мешают базовому сбору M365.

## Atera: настройка и допуск

Пользователь выбрал Atera. `AteraTickets` конфигурация читается сервером; ключ не попадает в браузер или политику. Нужен отдельный ключ с минимальными правами PSA, проверенными в панели владельца. Рабочий read-only inventory key не считается разрешением на ticket POST.

Пример ниже содержит только placeholders и сохраняет внешние записи выключенными:

```json
{
  "AteraTickets": {
    "Enabled": true,
    "LiveWritesApproved": false,
    "ApiContractApproved": false,
    "ApiKeyFile": "/run/secrets/atera-psa-key",
    "Customers": {
      "11111111-1111-4111-8111-111111111111": {
        "CustomerId": 42,
        "TechnicianId": 7,
        "CheckIds": ["M365-010"]
      }
    },
    "CreateFields": {}
  }
}
```

При Enabled=true и работающих Jobs локально планируется pending outbox. До LiveWritesApproved=true и ApiContractApproved=true worker не делает HTTP. Реальный Atera API contract требует авторизованного доступа к apidocs; публичный Swagger не подтверждён. До допуска проверить schema ticket POST/GET, required enum fields в CreateFields, пагинацию `items`, TicketID/CustomerID, TechnicianContactID и точный маркер в TicketTitle на согласованном test customer. Не угадывать поля Status/Priority/Type. Затем получить отдельное разрешение на внешние записи и включить флаги. В этой работе реальные заявки не создавались.

Доставка уникальна по организации/opening event. Перед POST состояние sending зафиксировано в БД; после потери ответа только GET reconciliation по точному маркеру и CustomerID. Неопределённость/двойной результат/неполная пагинация не разрешают повтор POST. Повторное планирование не дублирует эпизод; reopened — новый эпизод. Название проверки + маркер передаются без device/user details. Нет автоматического закрытия PSA, исправлений на ПК или обратной синхронизации workflow.

Просмотр оператором: scoped `atera_ticket_delivery` и системные события `atera.delivery.created|uncertain|failed` в существующем аудите, экспорт организации включает outbox. При failed проверить ответ и права; при uncertain найти маркер в Atera и подтвердить customer. Автоматического reset/retry нет. Перед ручным изменением состояния сохранить audit trail и проверить отсутствие заявки.

При восстановлении/PITR/клонировании обязательно отключить LiveWritesApproved: outbox и внешний мир могут разойтись. До повторного включения сверить все sending/uncertain и эпизоды из интервала потери БД. Восстановление старой БД не обеспечивает exactly-once Atera. Для отката отключить Enabled и cloud flags; сохранённые наблюдения и pending outbox не удалять. Миграцию назад на живых данных не выполнять.

## Нативная и внешняя квалификация

Новые readers проверены компиляцией и синтетическим pipeline на Mac, не нативным Windows запуском. Перед распространением нужны LocalSystem на Windows x64/ARM64 с независимой сверкой WMI/registry/Audit API/LAPS событий, negative cases/denied access и полный payload. Null/hidden Defender exclusion arrays не считаются нулём. Устаревшие агенты продолжают передавать старые наблюдения; отсутствующие новые данные не дают pass.

Реальные Intune/MDE/SecureScore, NVD/vendor fetch, Atera ticket writes, подпись/MSI и клиентский пилот не закрыты локальными тестами. Существующие ограничения SP-04/SP-05, soak и допуска из pilot-readiness сохраняются. Проверки и точные результаты — [протокол](../reports/2026-10-20-security-expansion.md).
