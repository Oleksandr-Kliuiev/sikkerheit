# Диагностика недостающих Windows updates — 2026-10-26

## Итог

Реализована и проверена на настоящей Windows x64 команда production agent:

```powershell
Sikkerheit.Agent.exe --diagnose-updates --cached
Sikkerheit.Agent.exe --diagnose-updates --online
```

Cached — default. Online выполняется только явно. Команда работает до service/config/enrollment/DB/key initialization, в изолированном STA worker с hard deadline. Это диагностика по запросу техника, без нового scheduled collector, scan-batch check ID и серверного finding. [Runbook](../dev/windows-update-diagnostics.md), [план](../dev/customer-value-roadmap.md).

В существующем windows-tailscale, Windows 10 Pro 19045.6466/x64/.NET 10.0.13, **cached search вернул 0 updates и корректный unknown**. После отдельного явного согласия владельца выполнен **ровно один online search через существующий default source**. Найдено:

| Поле | Факт |
| --- | --- |
| Update | Определения Microsoft Defender Antivirus, current broad channel |
| KB |2267602 |
| Версия в title |1.461.209.0 |
| UpdateID/revision | `a0e16a05-a19e-48dd-863d-488d71faf135` /200 |
| Classification / MSRC severity | definitions / unrated |
| Downloaded / optional |false / false |
| Installation reboot behavior |never |
| Search / completeness / freshness |succeeded / true / true в пределах default WUA source |
| RebootRequired |null — не установлен как false |

Контент обновления не скачивали/не устанавливали, EULA не принимали, hidden/source/политики не меняли. Не выполнялись DetectNow, service install, scheduled task, installer, enrollment или reboot. Это найденное Defender update, **не** подтверждение полноты OS security patches/ESU/поддержки Windows 10.

## Изменённые файлы

| Источник | Изменение |
| --- | --- |
| `src/Agent/Sikkerheit.Agent.Collectors/Updates/UpdateDiagnostics.cs` | Bounded report DTO и правила complete/partial/cached/online, счётчики по проверенным строкам, закрытые errors и data-quality reasons |
| `WindowsUpdateSearch.cs` | Нативный WUA Search/getters, фиксированный non-installed/non-hidden software scope, default source, запрет auto-upgrade, safe metadata и COM release |
| `src/Agent/Sikkerheit.Agent/Windows/UpdateDiagnosticsCommand.cs` | Explicit CLI, native platform guard, STA child,60/120 s deadline, bounded stdout/stderr, kill/exit подтверждение, проверка/rebuild claims |
| `src/Agent/Sikkerheit.Agent/Program.cs` | Ранний dispatch новых diagnostic flags до обычного Windows/macOS/Linux host |
| `tests/Sikkerheit.Agent.Tests/WindowsUpdateDiagnosticsTests.cs` |21 focused tests на policy-free pure models, unknown/partial/error/identity metadata/limits/reboot context |
| `tools/windows-update/UpdateProbe/` | Framework-only shared-source probe,5 synthetic child scenarios, independent cached PowerShell, embedded source hashes/runtime profile |
| `tools/windows-update/qualify_windows.py` | Default offline plan; opt-in saved SSH lab, private owned UUID stage, ZIP/file SHA checks, cached/optional-one-online protocol, baseline и scoped cleanup |
| `.github/workflows/ci.yml` | Synthetic isolation step, без WUA/network search; unit models входят в обычную discovery. Предыдущие workflow изменения сохранены |
| Документация | Новый runbook/этот протокол, навигация и roadmap актуализированы |

Новых production dependencies нет. Framework-only probe восстановлен с пустыми NuGet sources; агентский x64 lab payload опубликован из уже имеющихся assets через `--no-restore`, не является MSI/release package. Публичные контракты/WIN-006/WIN-007/collector schedule, portal/weekly report, VPS, credentials и frozen Package0.3.2 не менялись. Commit/push/deploy не выполнялись, предыдущие рабочие изменения сохранены.

## Проверки

| Проверка | Результат |
| --- | --- |
| Build probe / Agent.Tests / x64 framework-dependent agent publish |exit 0,0 warnings/0 errors |
| Focused WindowsUpdateDiagnosticsTests на текущем Mac |21/21, без skips |
| Process isolation fixtures на Mac |5/5: hang, bad JSON, nonzero exit/error canary, oversized output, forged counters/freshness |
| Те же реальные process fixtures на Windows x64 |5/5, все завершения ограничены; raw canary не вышел в report |
| Cached native probe → настоящая agent command → отдельный PowerShell COM |Все succeeded/searchComplete;0 updates, unknown/freshness=false, независимые ID/KB/count/status совпали |
| Online production agent, один разрешённый вызов |succeeded/searchComplete,1 update, sourceFreshness=true, dataQualityReasons[] |
| После online: independent cached PowerShell |Тот же UpdateID/revision и KB/count; сам cached report не присваивает freshness=true |
| Embedded source SHA, transport ZIP и каждый payload file |Совпали; native OS/process architectures X64 |
| Защищённый baseline |Boot/build/UBR, Agent services и program/data presence, Windows Update policy hash совпали |
| Cleanup |Каждый созданный stage удалён по своему marker; работающий payload не удалялся принудительно |
| Source text / whitespace |exit 0 |
| Hosted CI / ARM64 / managed WSUS / corporate proxy |Не запускались этим этапом |

Коды диагностической команды отражают результат, не security pass: cached 0 unknown возвращает2; known complete results —0, в том числе когда есть update; ошибки/partial/timeout —2. Внутренний worker protocol не доверяет сериализованным counters и freshness. Предельные/ошибочные metadata не становятся нулевым успешным поиском.

`wuauserv` перед финальной последовательностью была Stopped/Manual, после стала Running/Manual вследствие штатной COM/demand activation. sshd/Tailscale остались Running/Automatic, BITS Stopped/Manual; административного изменения startup/service policy не выполняли и Windows Update принудительно не останавливали. Не утверждается, что состояние системного service runtime осталось буквальным baseline: сохранены настройки/защищённые инварианты, observed state transition записан.

## Артефакты и неудачные попытки

Приватный корень: `.dev/windows-update-20261026/`. Финальная native qualification:
`native-2d47bed9edbd4cad847c39ef1f434a84/` — `qualification.json`, `online-agent.json`, `cached-after-online.json`, cached producer outputs, embedded source profile, native isolation results, transport hashes, before/after baseline и `cleanup.json`.

Первый подготовительный stage `native-450655590d584650ae5a76319166f88d` остановился **до upload/WUA**: PowerShell5.1 pipeline сериализовал пустую policy array как null, что отклонил GetBytes. Helper исправлен через `ConvertTo-Json -InputObject @($policy)`; failed logs сохранены, каталог удалён. Cached-only `native-5923fc31803443f5ad25cdad2e503e01` подтвердил native API и independent reads; он предшествовал уточнению quality/exit codes, не выдаётся за финальную версию. Онлайн-запрос был только в финальном stage по отдельному разрешению, retries online не выполнялись.

`verification.json` связывает финальные source/agent/probe hashes и точный native stage с локальными проверками. Это QA proof лаборатории, не authenticated evidence конкретного клиента и не upload в findings.

## Открытые условия

Результат ограничен offered software updates текущего источника. Hidden/drivers/superseded, vendor support/ESU и WSUS approvals отдельно. Native metadata positive path проверен на реальном Defender definitions update; другие update kinds, partial/warnings/HRESULT/timeout от настоящего WUA, ARM64/другие Windows/WSUS/proxy требуют отдельных сред. Unknown reboot context не исправлялся повышением привилегий или заменой false.

Регулярный background сбор/серверная history и клиентский отчёт потребуют отдельного контракта и source policy. Password Windows user-session/ACL qualification тоже остаётся отдельной задачей; доступная лаборатория и WUA proof не закрывают её автоматически. Установка найденного KB, перезагрузка и повторные online scans этим результатом не разрешены.
