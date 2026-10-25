# Azure test: подписка, права и подготовка — 2026-10-18

**Вход и права подтверждены; облачное окружение не создано. Развёртывание блокирует квота Linux App Service B1. Расходы не согласованы.** Владелец выполнил `az login` и MFA самостоятельно. Проверка не закрывает SP-02/G1 и не подтверждает Microsoft 365 или Atera.

## Проверено в Azure

| Проверка | Результат |
| --- | --- |
| Подписка | Единственная, выбранная по умолчанию «Azure subscription 1», Enabled; ID заканчивается на `c6eb9c62` |
| Tenant | Vardahei IT; ID заканчивается на `cbf92fe4` |
| Azure RBAC | Активный Owner на подписку, без условия; ARM permissions содержат `actions: ["*"]`, без `notActions` |
| Entra | Активная роль Global Administrator в tenant компании; для регистрации приложений прав достаточно |
| Тип подписки | `PayAsYouGo_2014-09-01`, `spendingLimit: Off` |
| Валюта | Billing Property API: NOK, тип billing account — Individual |
| Группа test | `rg-sikkerheit-test` отсутствует |
| Policies / locks / deny assignments | В прочитанных назначениях на подписке и через применимые scope ограничений не обнаружено; фактическую проверку полного развёртывания это не заменяет |
| Norway East | Каталог Linux App Service включает B1; PostgreSQL Flexible Server включает Standard_B1ms, PostgreSQL 17 и диск 32 GiB |
| Квота Norway East | Usage API: B1 — usage 0 / limit 0; Linux B1 в серверном `deployment sub validate --validation-level Provider` отклонён: `SubscriptionIsOverQuotaForSku`, минимальный новый лимит 1 |
| Резервный Sweden Central | Каталог B1 включает регион, но Usage API вернул пустой список для выбранных SKU. Квота не подтверждена; переключение не выполнялось |

`Microsoft.Web`, `Microsoft.DBforPostgreSQL`, `Microsoft.KeyVault`, `Microsoft.ManagedIdentity`, `Microsoft.Authorization`, `Microsoft.Resources`, `Microsoft.Consumption` зарегистрированы. `Microsoft.Network`, `Microsoft.Storage`, `Microsoft.OperationalInsights`, `microsoft.insights` — **NotRegistered**. В этой работе они не регистрировались.

Читались только метаданные подписки, прав, ограничений, каталога, квот и публичные цены. Выполнен один серверный **validate**, без `deployment create`. Группы, App Service, базы, Entra-приложения, ключи, роли и обращения в поддержку не создавались. Токены и секреты в Git не сохранены.

## Конкретное предложение test

Регион Norway East, группа `rg-sikkerheit-test`, один Linux App Service B1 без staging. PostgreSQL 17 Standard_B1ms, 32 GiB, private VNet и вход Entra; PITR 14 суток. Storage Standard_ZRS, приватные контейнеры; Key Vault Premium с двумя RSA-HSM 3072 ключами (Data Protection и Graph). Log Analytics/Application Insights, почтовые оповещения и managed identities — по текущему `main.bicep`.

Адрес оповещений указан владельцем; локальные параметры находятся в игнорируемом `.dev/azure-preflight/target.json`. Предложенный порог — **600 NOK в месяц**, уведомления на 480 и 600 NOK. **Порог пока не согласован и не создан; это не предел оплаты.** Автоматической остановки инфраструктуры при достижении порога нет. P2 остаётся закрыт через `disabled.invalid`; immutable lock не включается на этапе подготовки, перед реальным пилотом его нужно согласовать отдельно. GitHub OIDC и подключение клиентского M365 не входят в эту первоначальную подготовку.

## Оценка расходов

Источник — публичный Azure Retail Prices API, Norway East, валюта NOK, consumption, получено 2026-10-18. Месяц для почасовых ресурсов — 730 часов; без налогов, скидок, кредитов и договорной цены. Это расчёт для планирования, не коммерческое предложение и не гарантия максимального счёта.

| Компонент | Тариф / предположение | NOK за месяц |
| --- | --- | ---: |
| App Service Linux B1 | 0.1685 NOK/час × 730 | 123.01 |
| PostgreSQL B1ms | 0.2084 NOK/час × 730 | 152.13 |
| PostgreSQL диск | 1.4376 NOK/GB-месяц × 32 | 46.00 |
| Два активных HSM advanced key | 47.6042 NOK/ключ-месяц × 2 | 95.21 |
| Три log alerts | Два правила каждые 5 минут и одно каждые 15 минут | 33.32 |
| Подытог перечисленных компонентов | Без переменного потребления и дополнительных начислений | **449.67** |

Дополнительно: Blob ZRS 0.2514 NOK/GB-месяц и операции, private DNS, Key Vault операции, журналы, retention, трафик, при превышении включённого объёма — резервные копии. Log Analytics ingestion — до 31.3141 NOK/GB по полученному тарифу; доступные бесплатные объёмы не гарантируются и могут использоваться другими ресурсами аккаунта. Первые бесплатные metric time series также зависят от общего потребления.

Плановый ориентир при небольшом тесте и до примерно 5 GB журналов в месяц — **500–650 NOK/месяц**. При первом семидневном тесте и до примерно 3 GB журналов — **200–300 NOK**: месячные единицы HSM не пропорционируются длительности теста. Ротация/дополнительные использованные версии ключей добавляют отдельные единицы. При ingestion около 1 GB/день один только ingestion может добавить примерно 940 NOK/месяц без льгот. Текущий daily cap 1 GB — ограничение телеметрии, а не общий денежный лимит; перерасход возможен.

Первый период предлагается ограничить планом на 7 дней с последующим решением владельца о продолжении или удалении. Автоматическое удаление и обязательство уложиться в сумму этим предложением не создаются. Нужен последующий контроль фактических расходов; остановка App Service сама по себе не прекращает оплату плана, дисков и остальных ресурсов.

## Исправление конфигурации бюджета

`monthlyBudget=50` ранее описывался как 50 USD; для этой подписки сумма бюджета трактуется в NOK. Исправлены описание Bicep и документация. `setup.sh` до облачных записей читает billing currency и существующую сумму бюджета:

- `SIKKERHEIT_MONTHLY_BUDGET` явно задаёт положительную целую сумму в валюте счёта;
- без переопределения существующий бюджет сохраняется, включая сериализацию целой суммы как `750.0`;
- новая non-USD среда без явной суммы останавливается до создания группы; USD сохраняет значения 200/50;
- ошибка/пустой ответ валюты или существующего бюджета останавливает установку;
- сумма передаётся в оба прохода Bicep.

Добавлен `infra/bicep/main.test.bicepparam`; test/prod parameter files требуют явный бюджет. Они не запускают установку; `setup.sh` передаёт параметры самостоятельно. Замороженный пакет 0.3.2, теги и архив не пересобирались.

## Следующие действия после согласования

1. Согласовать этот состав, оценку, адрес оповещений и порог в NOK. Дополнительно разрешить запрос квоты: Norway East, App Service, **B1, новый общий лимит 1**, non-zone-redundant Linux. Дорогой SKU автоматически не подставлять.
2. Azure Portal → Quotas → App Service (Public Preview) → выбранная подписка → Norway East → B1 → запрос нового лимита 1. Если self-service откажет — отдельное разрешение на отправку обращения Microsoft. До отправки можно подготовить текст: «One Linux App Service B1 instance for an internal Sikkerheit test. Norway East. Current B1 usage 0, limit 0; requested total 1. Provider validation returns SubscriptionIsOverQuotaForSku.» Полный ID и сырой текст ошибки взять локально. Платный support plan не приобретать.
3. После обновления квоты повторить серверную проверку и зарегистрировать четыре перечисленных провайдера в согласованном scope. Доступность реальной мощности PostgreSQL/App Service и остальные quotas окончательно подтверждаются provider validation/развёртыванием.
4. Перед первой установкой выполнить preview полного состава; после проверки изменений — `setup.sh test` с явными region/email/budget и зафиксированной подпиской. Эта команда создаёт платные ресурсы и Entra-регистрации, поэтому сейчас **не выполнялась**. Если preview требует уже существующую RG, её создание также выполняется только в согласованном этапе; нельзя подменять preview командой `create --confirm-with-what-if` без разрешения на deploy.
5. Развернуть приложение, проверить `/health`, managed identity/Key Vault/PostgreSQL, вход сотрудников и оповещения. Затем отдельные SP-02/PITR и M365 consent/лицензии/реальные Graph-проверки. Наличие Global Administrator не доказывает наличие нужных лицензий.

## Воспроизведение и проверки

Azure CLI 2.91.0; локальная компиляция установленным Bicep, без установки зависимостей. Локальные выводы и публичные тарифы — `.dev/azure-preflight/` (игнорируются Git). Raw quota failure — `quota-validation.stderr`. Команды чтения используют явный ID выбранной подписки; серверная quota validation компилировала отдельный минимальный subscription template с RG и одним Linux B1, затем вызывала **только `az deployment sub validate`**. Ошибка возвращена до создания ресурсов.

- Компиляция main Bicep и обоих parameter files: успешно.
- IaC на готовом ARM: 49/49; self-test: 62/62 испорченных шаблона отклонены.
- Azure script offline tests: 52/52, в том числе новый бюджетный блок. Сеть и настоящий `az` в тестах заменены заглушками.
- `bash -n infra/scripts/setup.sh` и проверка исходного текста: успешно.

Нулевая квота — реальный внешний блокер. Доступ и локальные проверки его не снимают; test и пилот не считаются запущенными.

## Источники

- [Azure Retail Prices API](https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices) — публичные тарифы, валюта, consumption.
- [Billing Property API](https://learn.microsoft.com/en-us/rest/api/billing/billing-property/get?view=rest-billing-2024-04-01) — billingCurrency подписки.
- [Azure budgets](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/tutorial-acm-create-budgets) — бюджет не останавливает расходы.
- [Key Vault pricing](https://azure.microsoft.com/en-us/pricing/details/key-vault/) — HSM advanced keys, отдельные версии и отсутствие пропорционирования по дням.
- [App Service regional quota troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/azure/app-service/troubleshoot-non-zone-redundant-quota-requests) — self-service для конкретного SKU/региона, total limit и ограничения capacity.
