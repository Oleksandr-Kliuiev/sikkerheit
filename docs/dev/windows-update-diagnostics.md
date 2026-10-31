# Диагностика недостающих обновлений Windows

Состояние 2026-10-26: добавлена явная диагностическая команда агента. Она получает **применимые, неустановленные software updates** через Windows Update Agent (WUA), вместо вывода об их наличии по возрасту последней установки. Это отдельный запуск по запросу техника; обычный collector schedule, WIN-006/WIN-007, серверные контракты и weekly report этим изменением не расширяются.

На настоящей Windows 10 Pro 19045/x64 проверены compiled production agent, общий диагностический reader и независимое PowerShell-чтение. После явного разрешения владельца выполнен **один** online search: найдено обновление определений Microsoft Defender **KB2267602**, версия 1.461.209.0. Скачивание/установка/перезагрузка не выполнялись. Точные результаты — [протокол](../reports/2026-10-26-windows-update-diagnostics.md).

## Команды

На Windows из каталога согласованного агентского payload:

```powershell
.\Sikkerheit.Agent.exe --diagnose-updates --cached
```

`--cached` — default, поэтому допустимо и `--diagnose-updates`. Команда запускается до служебной конфигурации, enrollment, локальной БД и ключей устройства. Установка службы и отдельный SYSTEM launcher для неё не нужны. Используется текущий token процесса, без elevation, impersonation или изменения учётной записи. Требуется native Windows x64/ARM64; x64-on-ARM emulation этим режимом не квалифицируется.

Для актуального запроса к уже настроенному источнику **после отдельного согласия на внешнее обращение**:

```powershell
.\Sikkerheit.Agent.exe --diagnose-updates --online
```

Online search использует default configured Windows Update/Microsoft Update/WSUS, не задаёт другой ServiceID и не меняет политику. WUA auto-upgrade для этого searcher отключён. Команда не вызывает Download/Install/DetectNow/AcceptEula/Hide, не включает службы административно и не создаёт заданий. Активация WUA COM может запустить `wuauserv` по штатному demand-start Windows; после проверки служба не останавливается принудительно.

В текущем диалоге владелец разрешил ровно один online search 26 октября. Это разрешение не расширяется на повторные online запросы, другие ПК, установку или массовое включение. Cached-диагностика отдельного разрешения на Microsoft/WSUS запрос не требует: `Online=false` задаётся явно. Реальные запросы клиентских ПК и доставку команды через Atera согласовывать отдельно.

Результат — одна JSON-строка stdout. В нём нет enrollment credentials, device keys, WSUS URL, user SID/UPN или inventarized user profiles. Titles/KB и сведения об установленной среде могут быть внутренними; сохранять JSON только в согласованном приватном месте. Инструмент сам не создаёт export-файлы на клиенте и не отправляет report на Sikkerheit server. В лаборатории весь output сохранён в собственном каталоге с закрытой DACL, затем загружен в приватный `.dev/`.

## Что проверяется

Фиксированный Search criteria:

```text
IsInstalled=0 and IsHidden=0 and Type='Software' and DeploymentAction='Installation'
```

Нативный WUA определяет applicability для текущего компьютера. Не используются приблизительные KB-таблицы или предположение «давно не устанавливалось = есть недостающие патчи». Источник ограничен своей конфигурацией/approvals/products. Drivers, hidden и potentially superseded updates не включаются; отсутствие их в списке не означает отсутствия риска. Software может включать Microsoft applications/Defender согласно настроенному источнику, а не только OS cumulative updates.

| Поле | Значение |
| --- | --- |
| `mode`, `sourceSelection`, `searchCriteria` | Как и в какой области выполнен поиск |
| `searchStatus` | succeeded / succeeded_with_errors / failed / aborted / timed_out / unsupported |
| `searchComplete` | Успешный Search, нет warnings, потерь metadata, truncation или расхождения числа строк |
| `metadataComplete` | Полнота чтения проверенных metadata; не доказывает полноту всего каталога |
| `sourceFreshnessVerified` | true только для полного online search; cached всегда false |
| `assessmentStatus` | updates_reported_cached / updates_reported_online / updates_reported_partial / no_updates_in_selected_source / unknown |
| `reportedUpdateCount` | Count, сообщённый WUA; при ошибке может быть null. Это не выдуманный полный парк обновлений |
| `inspectedUpdateCount` | Реально прочитанные updates, до 200 |
| `inspectedSecurityUpdateCount`, `inspectedCriticalUpdateCount`, `inspectedOptionalUpdateCount` | Счётчики только по прочитанным строкам. Security/Critical — категории WUA, MSRC severity передаётся отдельно у строки |
| `updates[]` | UpdateID/revision, title, KB IDs, MSRC severity, classifications, downloaded/optional/rebootBehavior |
| `dataQualityReasons` | Статические причины: cached freshness не подтверждена, warnings, partial metadata, uninspected tail и другие gaps |
| `rebootRequired` | Отдельное WUA SystemInfo поле;null означает неизвестно, а не «перезагрузка не нужна» |
| `lastAutomaticSearchSuccessAt`, `wsusConfigured` | Контекст AU/реестровой WSUS policy. Не используется как доказательство свежести cached результата |
| `errorCode` | Только закрытый статический код или HRESULT hex; raw COM exception/URL не печатаются |

Пустой cached Search всегда `assessmentStatus=unknown`, `sourceFreshnessVerified=false`, `cached_zero_not_fresh` и exit 2. Даже если cached Search формально succeeded, он не устанавливает текущую полноту каталога. После успешного online Search нулевой результат называется только `no_updates_in_selected_source`, не «компьютер полностью защищён»: лицензии/ESU, поддержка Windows, WSUS approvals и excluded scope остаются отдельными проверками.

`downloaded=true` у update означает уже имевшееся состояние контента, а не действие Sikkerheit. `rebootBehavior` обновления не равен общему pending reboot устройства. В нынешнем живом прогоне `rebootRequired=null`; необходимость перезагрузки не установлена и не заменена false.

## Ограничения процесса

COM Search выполняется в STA **отдельного дочернего процесса**. Parent ограничивает cached search60 секундами, online120 секундами и подтверждает завершение собственного worker после kill, максимум5 дополнительных секунд. При зависании служба/collector thread не остаются занятыми. Это прекращает наш worker, но не обещает синхронную отмену внутренних операций WUA service; системные службы не убиваются.

До200 updates,16 KB IDs на update, bounded metadata/title, максимум 2 MiB stdout/stderr worker protocol. Количество больше лимита явно truncated; inspected counters не распространяются на непрочитанный хвост. Partial success с известными строками сохраняется как partial, ошибка не превращается в пустой успешный список. Parent пересчитывает counters/freshness и проверяет mode, scope, capturedAt и безопасные поля, не доверяя сериализованным claims worker.

Exit 0 — полноценная диагностическая выборка с известным результатом, в том числе с найденными updates.2 — unknown/partial/failed/timeout/unsupported;1 — неверные аргументы. Exit 0 не является оценкой безопасности или разрешением установки.

Новый missing-updates результат не поступает автоматически в scan-batch/официальные findings. Это предотвращает скрытый сетевой Search в штатном 30-second collector. Следующая интеграция с фоновым сбором/серверной историей потребует отдельного контракта, source policy и лимитов; WIN-006 по-прежнему оценивает только здоровье/время AU search, WIN-007 — штатную reboot episode.

## Сборка и воспроизведение

Framework-only probe компилирует **те же три production sources** без сторонних PackageReferences:

```bash
dotnet restore tools/windows-update/UpdateProbe/UpdateProbe.csproj \
  --configfile tools/windows-update/UpdateProbe/NuGet.offline.config
dotnet build tools/windows-update/UpdateProbe/UpdateProbe.csproj --no-restore
dotnet tools/windows-update/UpdateProbe/bin/Debug/net10.0/Sikkerheit.UpdateProbe.dll --self-test
```

`--self-test` запускает только synthetic child fixtures, без WUA: hang, bad JSON, exit error, oversized output, forged counters/freshness. Эти fixture flags есть только в lab probe, не в агенте. `--source-profile` возвращает embedded source SHA и runtime architectures; `--independent-powershell` выполняет отдельное cached COM-чтение под тем же supervisor. На macOS/Linux обычная диагностическая команда возвращает unsupported без запуска WUA.

Настоящий x64 payload собирается без installer/deployment:

```bash
dotnet publish src/Agent/Sikkerheit.Agent/Sikkerheit.Agent.csproj \
  -c Release -r win-x64 --self-contained false --no-restore \
  -o .dev/updates-agent-payload-new
python3 -I tools/windows-update/qualify_windows.py \
  --agent-payload .dev/updates-agent-payload-new
```

По умолчанию Python helper выводит **plan**, не обращается к лаборатории. `--run` использует только сохранённый windows-tailscale SSH, strict existing host trust/key и новый UUID-каталог текущего пользователя в Temp. Передача ZIP/всех файлов проверяется SHA; собственный marker и отсутствие работающих payload processes проверяются перед scoped cleanup. Системные tasks/accounts/service/installer/reboot/firewall/trust/proxy не меняются. `--online-approved` допускается только после согласия на один запрос данного запуска; обычный helper cached-only.

Реальная qualification подтверждает агентскую команду, probe и independent PowerShell; source/transport hashes, baseline и cleanup приватны. CI включает unit models и synthetic isolation; автоматических cached/online WUA scans на CI runner не добавлено. Native x64 подтверждён; ARM64, другие Windows, managed WSUS/corporate proxy, cache corruption и fault HRESULT paths в настоящих внешних средах остаются отдельными gates.

Первичные источники: [IUpdateSearcher.Online](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-get_online), [Search criteria](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-search), [CanAutomaticallyUpgradeService](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-put_canautomaticallyupgradeservice), [LastSearchSuccessDate UTC/AutomaticUpdates](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iautomaticupdatesresults-get_lastsearchsuccessdate), [classification GUIDs](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/ff357803(v=vs.85)).
