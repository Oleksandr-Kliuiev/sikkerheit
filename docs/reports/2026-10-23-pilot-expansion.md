# Локальное расширение пилота после MFA — 23 октября 2026

Владелец возобновил весь план после прежней остановки на MFA. Оставшаяся реализация внесена в рабочие исходники 0.3.3. [Порядок использования и короткая приёмка](../dev/pilot-expansion.md). Это протокол локальной реализации и проверок, не допуска установки или полного выпуска.

После этого этапа [WIN-024 под LocalSystem и MAC-009/010 под root проверены отдельно](2026-10-23-privileged-new-collectors.md): 13/13 + 22/22 сравнений, baseline и cleanup подтверждены. Ниже сохранены исходные результаты реализации; их формулировки «ещё не подтверждено» относятся к моменту до этого прогона.

## Что изменено

- Добавлены WIN-024 (сетевые условия ActiveStore allow rules для административных портов), MAC-009 (настройки блокировки console user), MAC-010 (метаданные XProtect receipts/security updates). Новые defaults informational; MAC-010 всегда informational. Неполные данные не дают pass; registered MFA и CA diagnostics предыдущего этапа сохранены. RuleVersion=1.0.3.
- Контракты и сгенерированные каталоги/types/defaults расширены до 55 checks: 34 agent, 12 Graph, 9 SYS; инварианты INV-240…242 добавлены после MFA INV-238/239. Старые политики/templates без новых optional checks проходят. Windows synthetic dataset теперь 120 фактов в пяти профилях по 24 checks.
- Портал показывает новые checks/параметры, а HTML-отчёт — allowlisted facts и пояснения на nb/nn/en. Убрана устаревшая формулировка «восемь macOS checks» в описании baseline preset.
- Добавлены offline validator `internal-pilot-4h`, отдельный readonly PilotSampler установленного процесса, строгие hashes/run bindings/resource clocks и одиннадцать обязательных fault/lifecycle proofs. NativeProbe поддерживает явную длительность 30…14400 s; collector harness отклоняется как замена installed-agent acceptance. CI компилирует инструменты и уже включает offline release tests. Старый полный release validator не ослаблен.
- Актуализированы тесты количества по каталогу. Исторические native envelopes читаются со своим исходным набором checks: новые observations не дорисовываются. В mixed-report тесте ожидание timestamp теперь берётся из соответствующего Windows/macOS пакета: искусственный clock может продвинуться на секунду между submit, и это не дефект отчёта.

## Изменённые области

Контракты: `development-package/scripts/contract_pilot_expansion.py`, `contract_catalog.py`, `contract_schemas.py`, `contract_event_schemas.py`, `contract_policy_templates.py`, `generate_contracts.py`, `invariants_pilot_expansion.py`, `invariants_data.py`; соответствующие generated specs/examples, `03` и `07`. Event/audit schema branches вынесены в отдельный модуль: contract_schemas.py 685 строк, generated specs/examples после переноса побайтно совпали. Версионируемый пакет не собирался.

Агент: `SecurityFactsCollectors`, `FirewallManagementEvidence`, `Windows/FirewallManagementFacts`, `WindowsSecurityFactsReader`, `MacOS/MacSecurityFacts`, `MacCommands`, `MacCollectors`. Сервер: `Assessment/PilotExpansionRules`, `PilotExpansionTexts`, `WindowsRules`, `MacRules`, `Texts`, `Rules`; `Reports/NativeReportFacts` и `NativeReportTexts`. Портал: `SecurityExpansionFields`, `TemplateFields`, три перевода и generated API/policy metadata. Тесты: `PilotExpansionRuleTests`, `PilotExpansionCollectorTests`, `PilotExpansionReportTests`, `PlatformExpansionFields.test.tsx`, legacy/catalog/report/native replay fixtures. Инструменты: `tools/platform-lab/PilotSampler`, NativeProbe duration, `tools/release/verify_pilot_acceptance.py`, его негативные тесты, synthetic_windows и CI.

## Результаты

| Проверка | Результат | Ограничение |
| --- | --- | --- |
| Полная solution build | 0 ошибок / 0 предупреждений | Локальная Debug, без production package build |
| Contract/rule/MFA/registry/schema | 77/77 | Настоящий отдельный PostgreSQL; внешние API заменены |
| Agent tests | 236 passed, 8 skipped, 0 failed (244 total) | OS/LocalSystem/explicit labs ожидаемо пропущены на Mac; это не Windows qualification |
| M365 unit regressions | 79/79 | 48 collector + 31 rule tests, без внешних запросов |
| Report unit tests | 41/41 | Включены новые факты/тексты на трёх языках |
| Integration/API/report/native replay/fleet | 26/26, 0 skipped | Опциональные native replay и fleet профили явно включены |
| Portal tests | 25/25 в 7 файлах | MFA, legacy/new parameters, templates, review; typecheck/lint проходят |
| Offline release tooling | 26/26 | Включая отрицательные случаи четырёхчасового допуска; положительные fixtures синтетические |
| Standard contracts/package validation | 0 ошибок, standardValidation=true | manifest=stale ожидаем: frozen package 0.3.2 не пересобирается |
| Generated C#/policy defaults и synthetic dataset | current/reproducible | 5 × 24 = 120 synthetic observations |
| Portal visual audit | 24 варианта, 0 errors/warnings | 3 состояния × 1440/768/390/320 px × light/dark; только информационные off-scale-spacing findings |
| HTML report visual audit | 24 варианта, 0 errors/warnings | nb/nn/en × 4 ширины × light/dark, новые WIN/MAC blocks |
| Нативный read-only сбор на текущем Mac | 10 результатов: 8 collected, 2 permission_denied (MAC-002/007); 0 abandoned/replacements | Оба новых checks collected; обычный console user, не root/launchd; null receipts не означают отсутствующую защиту |
| NativeProbe short resource smoke | 30.25 реальных s, 6 samples, 30 inserts, accounting=true, storage 6/6 | SQLite/collector harness, не четыре часа installed AgentEngine |
| PilotSampler CLI | Сборка/help/отказ неверному target проходят | Реальный установленный процесс этим sampler ещё не измерялся |

Нагрузочная проверка: 40 организаций, 400 устройств, concurrency=8, по 24 Windows observations; 800 unique batches / 19 200 observations, 400 repeats. Проверены исходная история, scoped isolation и отсутствие duplicate batches/observations/assessments. Измеряется TestServer/PostgreSQL на Mac, не production throughput.

Private evidence: `.dev/platform-expansion-20261023/`: build/test XML/logs, `validation.log`, `mac-readonly`, `mac-short-smoke`, копии исходных native fixtures и новые replay receipts, mixed-report HTML/JSON, `ui/audit.json` и `audit-results.json`. Старые исходные native/MFA доказательства не перезаписывались. Собственные PostgreSQL testcontainers удалены fixture teardown; чужие контейнеры не администрировались. Локальный Vite и браузеры закрыты после проверки.

## Что ещё не подтверждено

Реальный четырёхчасовой профиль **не выполнялся**; reboot/sleep/crash/disk-full установленного агента не подменены synthetic proofs. WIN-024 не запускался на настоящей Windows/LocalSystem; root/launchd путь MAC-009, фактическое поведение блокировки/MDM и receipts на других версиях macOS ещё требуют квалификации. Не закрыты подпись/архитектурные и внешние OS/network gates, G1/G2/SP-04/SP-05.

Новые production dependencies не добавлялись. VPS, M365/Entra, Graph grants, cloud flags, задания/расписание/режимы, Atera/Acronis и настройки ОС не менялись; удалённых подключений и внешних записей не было. Коммиты, push, tags, deployment и build_package не выполнялись. Переход к установленному лабораторному агенту и системным fault/lifecycle действиям — отдельный согласованный этап.
