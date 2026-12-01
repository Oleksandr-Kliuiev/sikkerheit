# Лаборатория Windows x64 через Tailscale

Стенд использует существующий SSH alias `windows-tailscale` и отдельные каталоги с GUID под `C:\ProgramData\SikkerheitLabAccess`. Native/loopback профиль проверяет рабочие исходники без установки службы; отдельный явно разрешённый [MSI-профиль Windows 10 прошёл 6/6 этапов](../reports/2026-10-24-windows10-msi-lifecycle.md). Оба профиля не обращаются к VPS/M365. [Повтор после исправления WIN-014](../reports/2026-10-23-win014-getconfiguration-fix.md) выполнил 211/211 тестов под LocalSystem и получил все 23 native checks collected. [Первый прогон](../reports/2026-10-23-windows-tailscale-lab.md) сохранён как история обнаружения пробела.

## Актуальный повтор Windows 10 — 2026-10-24

Владелец подтвердил прежний `windows-tailscale`. Свежая среда: Windows 10 Pro 22H2, build **19045.6466**, native x64, .NET 10.0.13, Windows PowerShell 5.1. SSH token административный; настоящий тестовый процесс отдельно подтверждает LocalSystem. Read-only профиль — `tools/windows-lab/Get-CompatibilityProfile.ps1`; он не устанавливает ESU как факт и не квалифицирует наличие классов как успешный сбор. [Матрица разных Windows](agent-windows-verification.md#приоритет-windows-и-совместимость-версий--2026-10-24) разделяет технический минимум, реальные результаты и обслуживание ОС/runtime.

Свежий frozen-source прогон: **260/260 тестов, 0 failed/skipped**, все **24 WIN checks collected**, 0 schema replacements/abandoned collectors. Три независимые сверки TPM/RDP/SMB и шесть loopback HTTPS cases прошли: native registration/DPAPI, software CNG P-256, offline/SQLite/identity, одинаковый retry после потерянного ответа, Retry-After, proxy 407/FIFO и отказ production HTTP factory от недоверенного CA. Ускоренное время не считается soak. Аппаратный TPM P-256 и installed-service/backend этим прогоном не подтверждаются.

Baseline служб/задач, Root/CA stores, firewall, WinHTTP proxy, отсутствующего агента и boot time совпал. Собственные CNG/runtime/TLS key, временная задача, процессы и GUID-каталог удалены; отдельный комплект подготовки MSI не является установленным агентом. Приватные source/transport hashes, XML/native/loopback receipts и cleanup: `.dev/windows-tailscale-20261024-compat/`; preflight: `.dev/windows-compat-20261024/`. Рабочие исходники и lock-файлы не менялись при сборке. Этот native прогон не устанавливал службу/MSI; отдельный последующий установочный результат приведён ниже. Reboot/trust/VPS/M365 не менялись.

## MSI-цикл Windows 10 — подтверждены 6 этапов

Собраны два **unsigned, только лабораторных** x64 MSI из тех же замороженных исходников: `0.3.3` и синтетический `0.3.4` для upgrade. Это не публикация новой версии. Каждый содержит self-contained runtime и native SQLite; внешний NuGet не использовался. На целевой Windows оба прошли `Native/Test-Msi.ps1` (версия/архитектура, служба, ACL, deferred SYSTEM actions, transactional upgrade), реальные DLL имеют версии `0.3.3.0`/`0.3.4.0`. **Цикл выполнен 2026-10-24 в 10:35 Europe/Oslo: 6/6 этапов прошли.** [Полный протокол](../reports/2026-10-24-windows10-msi-lifecycle.md).

| Лабораторная версия | SHA-256 MSI |
| --- | --- |
| `0.3.3` | `0b3dfbf0b8ffc160f868460c11b7a49c8533fc6525fbdaa70c54f872bf49de64` |
| `0.3.4` | `862d09ec0b92edc6557781773079a673136d2f742bc52b52aed5dab8484aa6f1` |

Использованный защищённый staging (после теста удалён): `C:\ProgramData\SikkerheitLabAccess\msi-compat-7dc1fa202386435da16d0b2c5165e4ea`; owner GUID `7dc1fa202386435da16d0b2c5165e4ea`, проверены SHA всех 488 переданных файлов. MSI/build provenance и frozen helpers сохранены приватно в `.dev/windows-tailscale-20261024-compat/`.

Владелец явно разрешил этот цикл 2026-10-24. Существующий `Run-MsiLifecycle.ps1 -Architecture x64` выполнил от LocalSystem:

1. Повторный clean-host preflight, затем установку и проверку automatic LocalSystem service, точных payload hashes, SYSTEM-only data ACL и настроек recovery (три restart/60000, включая non-crash failures).
2. На остановленной собственной службе создал synthetic SQLite/sequence marker, DPAPI marker и отдельный `Sikkerheit.MsiLab.<GUID>` software P-256 key с ExportPolicy=None; реальная регистрация и device key не используются.
3. Upgrade `0.3.3→0.3.4`, возврат `0.3.4→0.3.3`, deliberate failure отдельной копии MSI/1603 и transactional rollback. После каждого этапа сверил installation ID, sequence/маркер очереди, DPAPI hash/roundtrip и публичный ключ.
4. Удаление собственной установки, проверку отказа реального RMM от unsigned MSI, удаление собственного CNG key. Контроллер сохранил журналы/receipts; свежий baseline совпал. Независимый LocalSystem postflight подтвердил отсутствие synthetic CNG/default software key, службы, MSI-продукта, payload/data/registry и процессов. Собственный GUID-каталог, задачи и cleanup return удалены; чужие изменения не откатывались.

ServerUrl закреплён на `https://127.0.0.1:9`, реальный backend/VPS/M365 и enrollment не используются. Установка выполняется с `/norestart REBOOT=ReallySuppress`; reboot/sleep/trust/CA/firewall/постоянная ExecutionPolicy не меняются. Этот MSI-цикл проверял конфигурацию recovery и сохранность synthetic state. Последующий [отдельный VPS-прогон 13/13](../reports/2026-10-24-windows-v2-vps-backend.md) подтвердил настоящий SCM kill/recovery, enrollment/v2/24 capabilities, два пакета/48 observations и сетевой отзыв.

## Условия запуска

Требуются native Windows x64, существующие SSH и права администратора, .NET 10 runtime на Windows, локальный SDK из `global.json` и кеш существующих NuGet-пакетов. Новые зависимости и runtime не устанавливаются. Перед новым запуском нужны разрешение владельца на временную задачу LocalSystem и тестовые машинные ключи; такое разрешение получено для прогона 23 октября.

Сначала проверить по SSH ОС, архитектуру, права, runtime и состояние установленного Sikkerheit. Лаборатория не использует production identity: CNG-ключи имеют имена `Sikkerheit.Agent.Lab.*`, ключ регистрации создаётся synthetic fixture. Нужна новая приватная локальная рабочая папка; старые receipts не перезаписывать.

## Последовательность

Driver — `tools/windows-lab/tailscale_lab.py`. Для каждого шага указать одну и ту же новую папку, например `.dev/windows-tailscale-new-run`:

```bash
python3 tools/windows-lab/tailscale_lab.py freeze --work .dev/windows-tailscale-new-run
python3 tools/windows-lab/tailscale_lab.py build --work .dev/windows-tailscale-new-run
python3 tools/windows-lab/tailscale_lab.py prepare --work .dev/windows-tailscale-new-run
python3 tools/windows-lab/tailscale_lab.py transfer --work .dev/windows-tailscale-new-run
python3 tools/windows-lab/tailscale_lab.py run --work .dev/windows-tailscale-new-run
python3 tools/windows-lab/tailscale_lab.py evidence --work .dev/windows-tailscale-new-run
python3 tools/windows-lab/tailscale_lab.py cleanup --work .dev/windows-tailscale-new-run
```

`freeze` сохраняет исходники и хеши, включая общие loopback HTTPS fixtures. `build` публикует framework-dependent win-x64 из замороженных исходников и локального кеша. `prepare` проверяет PE x64, создаёт manifest и архив; `transfer` проверяет хеши архива, payload и скриптов. ExecutionPolicy Bypass применяется только к лабораторным процессам PowerShell; постоянная policy не меняется.

`Run-TailscaleLab.ps1` запускает отдельную задачу LocalSystem с пределом 15 минут, выполняет агентские тесты последовательно и удаляет завершённую задачу. Старый `WindowsLabPipelineTests` исключён явно: он закреплён за адресом Fusion и отдельным ASP.NET/PostgreSQL bridge. Вместо него здесь работает `WindowsLoopbackLabTests` с настоящим HTTPS и schema/signature-aware fixture. Это разные уровни проверки backend.

## Проверка результатов и очистка

До cleanup изучить `evidence/result.json`, `native-tests.xml`, `native-evidence.json`, `loopback-result.json` и `evidence-review.json`. Отсутствие skips в выбранном наборе не означает успешного сбора каждого факта: отдельно просмотреть collectionStatus/reasonCode всех 23 checks. Недоступная проверка никогда не превращается в отрицательное значение evidence или pass.

Для этой лаборатории WIN-012…014 должны вернуть collected и совпасть со штатными read-only средствами. WIN-014 читает фиксированный `GetConfiguration` вместо перечисления экземпляров; прежний coverage gap больше не принимается runner. Это не меняет контракт unavailable для реально недоступного provider на других устройствах.

Сравниваются службы, задачи, Root/CA stores, firewall, WinHTTP proxy, установленный агент и время загрузки. При расхождении сохранить исходные данные и системные события; автоматически не откатывать изменения пользователя или ОС. Очистка требует успешных receipts, одинакового baseline, отсутствия собственной задачи и процессов, подтверждённого удаления CNG/DPAPI/runtime и временного TLS-ключа. Удаляется только каталог с совпавшим lab owner GUID; родительский каталог удаляется лишь если создан этим прогоном и остался пустым.

При отказе сохранить результаты перед исправлением runner или новым payload. Не запускать заново тесты поверх существующих native-evidence/runtime; исходники, хеши и receipts предыдущей попытки сохранить отдельно. Блокер очистки не обходить удалением чужих ключей или изменением служб.

TLS-положительные сценарии доверяют синтетическому CA только в лабораторном HttpClient. Schannel получает временный provider-backed ключ сертификата через PKCS#12 в памяти, без добавления сертификата в store; тест проверяет удаление конкретного созданного key file. Production HTTP factory отдельно обязана отвергнуть этот недоверенный CA.

MSI lifecycle подтверждён только на указанном Windows 10 x64. Регистрация/v2-доставка и реальный SCM crash recovery впоследствии подтверждены отдельным VPS-прогоном; этим MSI-циклом они не проверялись. Reboot/sleep, наблюдение, аппаратный TPM P-256, подпись и внешняя корпоративная сеть остаются отдельными проверками.
