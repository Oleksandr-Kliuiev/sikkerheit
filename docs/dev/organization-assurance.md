# Охват, резервные копии, приложения M365 и почта

Рабочая версия 0.3.3, 2026-10-20. Новый пакет добавляет SYS-004…009 на уровне организации и M365-011/012 на уровне tenant. Все новые режимы informational; приложения неактивны и ApplicationGovernanceEnabled=false. Assurance.Enabled=false, Jobs по существующим настройкам. Ничего не развёрнуто и новые права не выдавались.

## Что реализовано

| Направление | Проверки | Источник |
| --- | --- | --- |
| Охват | SYS-004 | Полный scoped Atera inventory, явные bindings, активные устройства Sikkerheit и последние Intune/MDE observations текущего tenant |
| Backup SLA | SYS-005 | Provider-adapter export: last success/attempt, retention, immutable |
| Restore proof | SYS-006 | Отдельные время и результат подтверждённого restore test |
| Приложения | M365-011/012 | Graph service principals, local application registrations, assigned app roles, delegated grants, owner IDs и credential metadata |
| Почта | SYS-007/008 | Read-only Exchange metadata: forwarding, inbox rule counts, SMTP AUTH org/override |
| Домены почты | SYS-009 | Явные expected domains, SPF/DKIM/DMARC через bounded fixed-host DoH |

Результаты используют обычные assessments/findings, историю, отчёты, экспорт/удаление и, при отдельном включении, очередь Atera. Новый Subject.type=organization нужен для отсутствующих в Sikkerheit устройств: они не могут быть скрыты отсутствием device subject. Миграция 0007 только расширяет закрытый тип; прежний RLS применяется ко всем строкам.

## Охват устройств

Полный Atera Customers/Agents snapshot создаётся существующим read-only exporter. Новый --output позволяет выбрать новое имя; файл никогда не перезаписывается. Сам процесс Sikkerheit не делает Atera API запросов для охвата и не принимает произвольные URLs.

```bash
python3 -I tools/atera/read_inventory.py
# После согласования live read, с существующим private key:
python3 -I tools/atera/read_inventory.py --fetch --output /private/operator-dir/atera-new.json
```

AteraCustomerId назначается организации один раз и не может повторяться у другого клиента. Bindings — точные AteraAgentId → DeviceId → EntraDeviceId. Имена/UPN/IP/serial для сопоставления не используются. Полный snapshot с непривязанным агентом означает пробел подтверждённого охвата, а не доказанное отсутствие установленной программы. Зарегистрированные активные Sikkerheit устройства без Atera binding также учитываются как пробел. По умолчанию рассматриваются все агенты выбранного Atera customer; отдельной автоматической классификации PC/server/сети нет, область нужно сверить перед assessed.

Intune и Defender входят в обязательный охват только при requireIntune/requireDefender. Отсутствие прав/полных страниц/подключённого tenant, будущий timestamp, stale source и ambiguous bindings не дают pass. Atera source default max age 24 часа; AgentMaxAgeHours default 72 часа для успешного scan и cloud heartbeat. Unknown остаётся отдельным от известного пробела.

Для устройств вне согласованного scope в серверной карте допустимы ExcludedAteraAgentIds и ExcludedDeviceIds: dictionary ID → {Reason, ExpiresAt}. Причина обязательна, срок не более года вперёд. Когда устройство присутствует с обеих сторон, исключить явно обе соответствующие identity. Применённые исключения сохраняются в coverage evidence с причиной/сроком. Истёкшие исключения worker не применяет; cached snapshot с истёкшим исключением не даёт pass. Исключение всего парка не доказывает покрытие: пустая ожидаемая выборка unknown.

## Резервные копии: общий вход и отдельный адаптер


Правила, schema, private import и обработка результатов реализованы. После рекомендации владелец выбрал Acronis через Atera и поручил подготовить read-only API без платной активации. [Адаптер и инструкция](acronis-readonly.md) добавлены: OAuth, bounded GET resource/tasks, scoped AssuranceSnapshot. Конфигурация выключена; права/API/реальные backup facts ещё не квалифицированы. Retention/immutability не выводятся из Task Manager. Restic, используемый для самого сервиса, не подменяет клиентское резервное копирование.

### Рекомендация поставщика — 2026-10-20

Для текущей модели около 40 клиентов/400 ПК рекомендован **Acronis Cyber Protect Cloud через Atera**. Владелец затем подтвердил выбор; подписка/trial и клиентские подключения не активированы. Сравнение, на котором основан выбор:

| Вариант | Основание и ограничения |
| --- | --- |
| Acronis через Atera | Есть интеграция, customer tenants и биллинг; Windows, macOS и M365. Установка Mac требует отдельного script flow. Оплата per-workload или per-GB; точная сумма зависит от потребления. M365 раз в день без Advanced Backup. [Atera FAQ](https://support.atera.com/hc/en-us/articles/23238424715292-Acronis-FAQ). |
| N-able Cove | Альтернатива для облачного backup и автоматических recovery tests. Тест создаёт VM и screenshot; он доступен только Windows, с ограничениями workload/размера. Не подтверждает восстановление Mac/M365. [Recovery Testing](https://documentation.n-able.com/covedataprotection/USERGUIDE/documentation/Content/service-management/console-new/recovery-testing/recovery-testing-overview.htm). Есть management/reporting [JSON-RPC API](https://developer.n-able.com/n-able-cove/docs/getting-started). |
| Veeam | Вариант при готовности обслуживать backup infrastructure. Service Provider Console управляет Windows/Linux/Mac agents и M365; для описанной интеграции M365 нужен соответствующий backup server с REST API/PowerShell. [VSPC overview](https://helpcenter.veeam.com/docs/vac/provider_admin/about.html), [M365 management](https://helpcenter.veeam.com/docs/vac/provider_admin/manage_vbo_servers.html). |

Acronis публикует [европейские площадки](https://www.acronis.com/en/data-centers/) и [Task Manager API](https://developer.acronis.com/doc/tasks/v2/guide/index.html). Наличие площадки в каталоге не подтверждает регион конкретного Atera account. До активации подтвердить выбранный EU/EEA region для данных/копий, DPA, доступные услуги, минимальные API privileges и доступ reseller account к нужным endpoints. В [матрице Mac backup](https://www.acronis.com/en/support/documentation/AcronisCyberProtect_17_Cloud/supported-operating-systems-and-environments.html) указаны Intel/Apple silicon; восстановление disk image между этими архитектурами не поддерживается.

Предложенный пилот после отдельного разрешения: два клиента, несколько Windows ПК, один Mac и тестовые M365 mailbox/OneDrive/SharePoint. Проверить восстановление файла и целой Windows машины, отдельных M365 объектов, заявленный retention и защиту от удаления. Снять реальный объём хранения и рассчитать ежемесячную сумму с M365 seats, storage, recovery tests, DR/egress и минимумами договора. Trial Atera автоматически становится платным через 30 дней; сейчас он не активирован.

Для Sikkerheit подготовлен read-only vendor exporter с явной картой customer/workload IDs, pagination/freshness, backup tasks и отдельно подтверждёнными restore tasks. Отсутствующие retention/immutable остаются null/unknown; их архивный источник ещё нужно квалифицировать. Успешный backup task или проверка целостности архива не заменяет restore test. API capability и least-privilege доступ проверяются до подключения; production SDK не добавлен.

Вход адаптера backup-evidence-v1:

```json
{
  "schemaVersion": "backup-evidence-v1",
  "organizationId": "11111111-1111-4111-8111-111111111111",
  "provider": "provider-id",
  "observedAt": "2026-10-20T10:00:00Z",
  "complete": true,
  "workloads": [{
    "id": "opaque-workload-id",
    "lastSuccessAt": "2026-10-20T09:00:00Z",
    "lastAttemptAt": "2026-10-20T09:00:00Z",
    "lastAttemptStatus": "success",
    "retentionDays": 30,
    "immutable": null,
    "lastRestoreTestAt": null,
    "lastRestoreTestResult": "unknown"
  }]
}
```

Это пример формата, не свидетельство реального backup. Unknown поля сохраняются null/unknown. Provider adapter обязан доказать полноту списка, scope customer/workload и фактический retention/immutable; наличие опции в policy провайдера не всегда подтверждает блокировку удаления. Restore test должен иметь реальное доказательство и охват, согласованный владельцем, а не переименованный backup job.

```bash
python3 -I tools/assurance/backup_import.py --input /private/provider-export.json --organization-id ORGANIZATION_UUID
python3 -I tools/assurance/backup_import.py --input /private/provider-export.json --organization-id ORGANIZATION_UUID --output /private/backup-snapshot-new.json
```

Первый вызов только валидирует. Второй создаёт новый private AssuranceSnapshot с mail=null, без сети. До 2000 workloads/8 MiB, неизвестные поля (включая секреты), чужой org, дубликаты и будущие факты отклоняются. ExpectedWorkloadIds задаются отдельно для SLA и restore; пустая ожидаемая область не доказывает защиту. Default SLA 48 часов, retention 30 дней, restore test 90 дней. requireImmutable=false до подтверждения поставщиком.

## Приложения M365

Дополнительно к прежним Graph permissions нужны Application.Read.All и DelegatedPermissionGrant.Read.All, выдаваемые отдельно по процедуре consent. ApplicationGovernanceEnabled=true и active M365-011/012 обязательны до запроса. Коллектор делает только Graph GET, ограничивает pages/rows и использует существующие quotas/deadline/nextLink guards. Два правила используют один snapshot, а не два повторных сбора.

Permission идентифицируется как resource application UUID:permission value. Default риск-лист относится к Microsoft Graph; другие API добавляются явно. AllowedApplicationIds относятся к appId и защищены от переноса общими шаблонами. Даже disabled app с grants остаётся в проверке. Неизвестный resource/role, malformed grant, неполный список не позволяют доказать безопасный доступ.

Lifecycle проверяет только локально управляемые registrations: owner count, keyId/kind/endDateTime; default предупреждение за 30 дней. Внешние приложения не проверяются по неизвестным чужим секретам. Значения secretText, hint, display names и owner identities в evidence не сохраняются. При отсутствии локальных apps в полном списке lifecycle not_applicable. Регулярный M365 collection обновляет данные; policy recalculation использует текущее время для expiry/staleness.

## Почта и DNS

Graph не покрывает всю административную конфигурацию Exchange. Публичный Exchange Admin API находится в preview и предоставляет ограниченный набор cmdlets; недокументированный InvokeCommand здесь не используется. Подготовлен отдельный PowerShell 7 инструмент с Get-* командами. ExchangeOnlineManagement не устанавливается автоматически: при его отсутствии инструмент остановится; установка нового production dependency требует отдельного согласования.

Оператор заранее подключается к нужному tenant с read-only RBAC (минимальный custom role group для перечисленных Get cmdlets). Для unattended certificate flow отдельно нужны Exchange.ManageAsApp и соответствующий RBAC — это не новый Graph grant. Скрипт не создаёт подключения/ключи/права и требует единственное подключение с подтверждённым TenantID.

```powershell
./tools/assurance/Collect-ExchangeMail.ps1 -OrganizationId ORGANIZATION_UUID -TenantId TENANT_UUID -OutputPath /private/exchange-draft-new.json
```

До 2000 mailbox, 500 inbox rules на mailbox, 100 accepted domains. Нормализуются только ID, forwardingExternal, external/suspicious rule counts, SMTP AUTH и DKIM metadata. Ошибка или неизвестное свойство не становятся false/0. Эвристика suspicious — enabled delete+markAsRead, требует разбора техником. Адреса назначения, UPN, имена/условия правил и письма не записываются. На Windows выбирать закрытую операторскую папку с проверенным ACL; на Unix файл создаётся 0600.

```bash
python3 -I tools/assurance/mail_dns.py --input /private/exchange-draft-new.json
python3 -I tools/assurance/mail_dns.py --input /private/exchange-draft-new.json --fetch --output /private/mail-snapshot-new.json
```

Без --fetch — план без сети. --fetch делает bounded public GET к cloudflare-dns.com/dns-query, без redirect и передачи mailbox IDs/адресов. Запрашиваются только DNS names из явного Exchange draft, кэш и общий лимит 500 запросов. Свежесть mail snapshot остаётся временем Exchange collection, DNS-перепроверка не обновляет возраст старых mailbox facts.

SPF — поддерживаемое подмножество со строгим -all на корне, include loops/lookup budget; a/mx/exists/ptr/redirect/macros остаются unknown. DMARC — единственный явный record с quarantine/reject и pct=100, без вывода организационного наследования. DKIM — Enabled и оба ожидаемых selector CNAME с RSA SPKI >=2048 bits; не проверка подписи доставленного письма. Неподдерживаемые/неполные ответы и network failures не дают pass. Область намеренно строгая; перед assessed проверить её применимость у клиента.

## Настройка worker

Пример сохраняет worker выключенным и не содержит credentials:

```json
{
  "Assurance": {
    "Enabled": false,
    "Customers": {
      "11111111-1111-4111-8111-111111111111": {
        "AteraCustomerId": "42",
        "AteraInventoryFile": "/run/assurance/atera.json",
        "BackupSnapshotFile": "/run/assurance/backup.json",
        "MailSnapshotFile": "/run/assurance/mail.json",
        "AgentMaxAgeHours": 72,
        "Bindings": [{ "AteraAgentId": "123", "DeviceId": "22222222-2222-4222-8222-222222222222", "EntraDeviceId": "33333333-3333-4333-8333-333333333333" }]
      }
    }
  }
}
```

Файлы — доверенный вход владельца сервера. Отдельно с 2026-11-03 доказательства бэкапа можно загружать ключом загрузки организации (`uploadBackupEvidence`, [план](revision-report-plan.md)); если для организации задан файл бэкапа, используется файл. Монтировать read-only, приватные permissions, атомарно публиковать проверенные snapshots. organizationId должен совпадать с mapping; mail.tenantId — с текущим активным подключением. Один общий SnapshotFile поддержан как fallback, отдельные файлы предотвращают затирание backup при обновлении mail. При ошибке источника worker пишет unknown, а не повторно использует старый pass. Старый snapshot не откатывает проекцию.

Worker раз в час читает источники в отдельном organization scope и пишет стандартные observations/assessments. Включать только после проверки source scope, read-only доступа, mapping и тестового клиента. UI клиента → Policy содержит отдельные настройки coverage/backup/restore/mail, private expected lists/исключения; общие templates их не копируют. Сначала informational, затем явно assessed. Нельзя считать эти source snapshots доверенными, если они редактируются пользователями без права управления сервисом.

Откат: Assurance.Enabled=false, M365:ApplicationGovernanceEnabled=false, при необходимости informational; наблюдения/история сохраняются. Миграцию subject назад на живых данных не выполнять. Package 0.3.2 остаётся замороженным. Локальные результаты — [протокол](../reports/2026-10-20-organization-assurance.md).
