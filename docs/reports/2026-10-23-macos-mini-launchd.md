# Приёмка установленного macOS агента под launchd — 2026-10-23

Владелец запросил проверку установленного агента на Mac mini и доступных сценариев без MDM. [Подробный порядок и оставшиеся среды](../dev/macos-launchd-mini-lab.md). **Исправленный повтор прошёл: 28/28 checks, MAC-001…010 collected, headless System Keychain 6/6; baseline совпал, собственные установка/ключи/данные/staging/launcher удалены.** Первый запуск выявил дефект bootstrap context; история и исправление ниже. Успешный root CLI из [предыдущего протокола](2026-10-23-advanced-expansion.md) не засчитывается как launchd qualification.

## Подготовлено и проверено локально

Read-only preflight Mac mini: macOS 26.6.2 / ARM64, UID501 и console UID501; Agent directory, `/Library/LaunchDaemons/no.vardahei.sikkerheit.agent.plist`, system job и package receipt отсутствуют. Существующий агент не заменяется.

Собраны unsigned self-contained ARM64 PKG 0.3.3 и синтетический 0.3.4 из текущего замороженного кода с cached .NET runtime 10.0.13. Для TLS policy установленного payload используется существующий NetworkLab probe. Source/helpers копируются до сборки; зависимости не устанавливались, рабочие lock files не менялись. Первый комплект (frozen-03): archive SHA-256 `df5d4b506788153c8bf4cb65f070bb7bac77aab630a45af05010c5f3aa90645c`, bundle manifest SHA-256 `d0eebc093489a3ebfeb7fc9d2c58d9dce07e85b25dbf05de7d67f61dcf8cab84`.

Python macOS tools: **7/7**; проверены отказ изменённого/escaping bundle, инвариант identity/sequence/очереди, отсутствие credentials в синтетическом config; существующие PKG/TLS lifecycle safeguards сохранены. Сборка обоих PKG и probe, source-text и `git diff --check` прошли. Артефакты приватны: `.dev/launchd-mini-20261023/`; итоговый комплект `frozen-04`, запуск `remote-03`; неуспешные `frozen-03`/`remote-02` сохранены отдельно. Первая ещё не запускавшаяся remote stage удалена по GUID/hash до замены комплектом с headless Keychain jobs; native результатом это не считается.

Изменённые файлы: `tools/macos/prepare_launchd_lab.py`, `launchd_lab.py`, `launchd_remote.py`, `test_launchd_lab.py`; новый runbook и этот протокол. После native расхождения исправлен `src/Agent/Sikkerheit.Agent.Collectors/MacOS/MacCommands.cs`; регрессия — `tests/Sikkerheit.Agent.Tests/MacSessionContextTests.cs`.

## Системный результат

`remote-02` / `frozen-03`: 11 выполненных checks прошли — установка/root launchd, payload/receipt/TLS policy, права, singleton, **headless System Keychain 6/6**, persistent GUID proof, clean stop и фактический batch со всеми 10 MAC checks. Затем `launchd_MAC009_console_reference` не прошёл. Batch под system launchd содержит passwordRequired=true / delay=0, тогда как пользовательское чтение mini возвращает `screenLock is off`. Смена только UID через sudo сохраняла bootstrap/audit session системного daemon; прежний root Terminal CLI не выявлял этого различия.

В production `RunAsConsoleUser` добавлено принятие user bootstrap/audit session через фиксированный `/bin/launchctl asuser UID`, затем noninteractive sudo с понижением до того же console UID. Allowlist остаётся закрытым: только screenLock status и screensaver read, без shell/настроек; общий API не допускает launchctl. Локальная man page launchctl отдельно подтверждает, что asuser меняет bootstrap/audit context, но не UID/GID; поэтому оба шага нужны. Добавлена регрессия порядка аргументов и отказа UID0, shell и screenLock writes. После исправления build без warnings/errors, **253 agent tests passed / 8 OS/lab skips**, 7/7 Python tools tests. Новый комплект `frozen-04`, запуск `remote-03`, archive SHA-256 `1ca59a659983802c9d6748d9e437d956f5af35bfae18f575a5dd4b31c163ed14`. Исправление подтверждено повторным native запуском ниже.

Сохранены SHA-проверенный архив, `launchd-batch.json`, System Keychain result и baseline. Неуспешный запуск не засчитан целиком; SIGKILL/recovery/write fault/upgrade/rollback не дошли до исполнения. Установка/root-каталог/временные GUID keys удалены, baseline без изменений. Controller удалил staging и launcher, `remote-02/cleanup.json`. Повтор сохранён отдельным frozen/run, прежний evidence не перезаписывался.

## Успешный повтор: 28/28

`remote-03` / `frozen-04`, macOS 26.6.2 ARM64 / self-contained .NET 10.0.13:

| Область | Подтверждение |
| --- | --- |
| Настоящий установленный AgentWorker | system launchd / UID0; все 10 MAC checks collected, batch записан самой службой |
| MAC-009 | passwordRequired=false, delay=null; совпадает с console UID501 reference после принятия user bootstrap context |
| System Keychain | 6/6 из отдельного system launchd job установленного бинарного файла; persistent GUID proof сохраняется при upgrade/возврате |
| Защита данных | root 0700/0600, второй service instance отклонён |
| SIGKILL/recovery | новый PID и serviceStarts, lastCrashAt; installation hash, sequence и точные hashes имеющегося batch сохранены |
| Отказ изменения файлов | UF_IMMUTABLE на собственном data directory вызвал ненулевой exit службы; флаг снят, служба восстановлена, состояние сохранено |
| PKG lifecycle | 0.3.3 → синтетический 0.3.4 → 0.3.3; payload hashes, receipts и production TLS policy совпадают на каждом этапе |
| Uninstall и очистка | uninstall сохраняет identity/queue; затем удалены собственные данные/ключи/установка/root-каталог, controller удалил stage/launcher |
| Baseline | launchd definitions, boot seconds, proxy, receipts совпали |

Доказательства: `remote-03/qualification.json`, `verified.json`, `cleanup.json`, SHA-проверенный `return.zip`, `evidence/{result,launchd-batch,console-reference,system-keychain,snapshots,write-denied,before,after}.json`. Source manifest SHA-256 `1432173c1e54384975697d80a97aa4d883b58794dbe24ed02d35b2445bb76cd2`. PKG SHA-256: 0.3.3 — `c9d89995addb9101affb5ae7c4c00d892839aa3d0c0591fea35f8c2d1537d475`; синтетический 0.3.4 — `384439aefcc7aab7180cfa50d45cb068b69f4011f89d5496ef01c6d14f909ccc`. Проверено, что текущий `MacCommands.cs` побайтно соответствует frozen source manifest. После обновления матрицы сборка без warnings/errors и 4/4 analysis API tests (`analysis-final.xml`), Python 7/7 и source-text/diff checks проходят. Матрица квалификации портала дополнена этим контекстом для MAC-001…010; исторические артефакты сохранены отдельно.

MAC-010 collected с null для отсутствующих XProtect receipts; положительный receipt/актуальность защиты не утверждаются. В очереди был один настоящий native batch: этот прогон подтверждает его побайтовую сохранность, но не многопакетную FIFO-доставку. Synthetic saved configuration не является полученной от сервера политикой; регистрация, deviceId и backend delivery в этом прогоне отсутствуют.

## Границы

Выполнено: реальный установленный AgentWorker/system launchd, MAC-001…010 на синтетическом локальном config без enrollment, System Keychain из отдельного system launchd job, SIGKILL/recovery, чистый stop/start, временный BSD immutable flag на собственном data directory, upgrade/возврат/uninstall. Клиенты, VPS/M365/Atera, OS trust и настройки блокировки/обновлений не меняются.

Не является проверкой настоящего disk-full/OS ACL, backend enrollment/delivery, reboot/prelogin/sleep, смены console user, MDM precedence, Developer ID/notarization или физического Intel Mac. Все эти сценарии, кроме MDM и Intel на этом ARM mini, в принципе возможны без MDM при отдельной среде/окне; точные условия — в runbook. Семидневный прогон не добавлялся. Для указанных unsigned ARM64 PKG закрыта эта launchd/lifecycle квалификация; полный release gate сохраняет остальные ограничения. Production deploy/Development Package build/tag/commit/push не выполнялись.
