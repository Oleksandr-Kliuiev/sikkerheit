# Подготовка дистрибутивов и испытание перезагрузки Windows

24 октября2026. [Порядок продолжения](../dev/agent-client-preparation.md). Подготовлен постоянный HTTPS-вход и локальные комплекты для Atera/macOS; Linux прошёл первичный read-only сбор. **Windows reboot recovery и очистка остаются открыты: после одной разрешённой перезагрузки SSH не вернулся.** Клиентский rollout не допущен.

## Постоянный вход агента

В Hostinger добавлена ровно одна A-запись `agent.sikkerheit` → `179.198.210.22`, TTL300. Все20 исходных записей сохранены. Авторитетный NS и внешний resolver подтвердили адрес. В общий Caddy добавлен только agent-host: `/api/v1/agent/`, лимит тела1MB, без request logging; прочие пути404. Прежние host blocks сохранены, Caddy прошёл validate и graceful reload без пересоздания контейнера.

Перезапущен только Sikkerheit app с неизменным candidate05 `sha256:289161cd6739b914fc03ac5333eb333a026c8206c8d44011f3fce42ba16e9412`, схема0008 без миграций. Runtime `Hosting__AgentHosts__0=agent.sikkerheit.vardahei.tech`; Jobs/Scheduler=true сохранены. Проверены27 соседей, защищённые файлы, company org/policy/Graph/run hashes. Readiness200. Автоматический15-минутный rollback отключён после внешней проверки.

Windows10 Schannel и локальный Python с обычным доверием ОС приняли TLS: пустой `POST /api/v1/agent/challenges` даёт422 `schema_violation`; root/portal/health на agent-host404, agent API на portal-host404. С mini штатный curl также получил422. Первая локальная smoke-проверка ошибочно ожидала400; исходный failed result сохранён, ожидаемый422 подтверждён API schema/RequestBodies. Новых enrollment keys/device/org и Tailscale auth keys в этой работе не создавали. Offsite backup не запускали.

Доказательства: private `.dev/windows-atera-pilot-20261024/` — DNS before/after/screenshot, frozen ingress, Windows/default-trust HTTPS, committed receipt и preflight. Инструменты: `tools/pilot/agent_public_ingress.py`, `agent_public_runtime.py`; они используют frozen существующий runtime helper.

## Оператор завершения company пилота

Исправлен устаревший IMAGE candidate04 `c5773d6b…` в `control.py`; в `context.json` добавлены candidate05/image overlay и agent-host overlay для двух будущих Compose-команд. Это устраняет отказ `new_release_requires_manual_review` при текущем candidate05. Срок завершения остаётся **5 ноября в 09:30 по Осло (08:30 UTC)**.

Первое применение было отклонено автоматической проверкой одобрения; после отдельного явного согласия владельца исправление применено через frozen `public_agent_operator.py apply`. Перед записью повторены два Compose dry-run сравнения. Независимый readback подтвердил точные SHA одобренных файлов, сохранность app ID/образа, 27 соседей, 21 защищённого файла, company data/policy и активного таймера. Текущие Jobs/Scheduler=true сохранены; будущие closed=false/scheduled=true обе используют candidate05 и agent-host. Текущий app не перезапускался, readiness200. Будущий cutoff сейчас не исполнялся.

Предложение и baseline: `.dev/windows-atera-pilot-20261024/operator-fix/proposed.patch`, копия в `/srv/sikkerheit-test-artifacts/public-agent-20261024/operator-fix/`. Результат применения и независимая сверка: `operator-approved-apply.stdout.private`, `operator-approved-postflight.json`. Первоначальный отказ сохранён отдельно как история, открытого approval blocker для этого исправления больше нет.

## Atera и подпись

Вход Atera дошёл до MFA; владелец сообщил, что доступа сейчас нет. Atera Agent на `windows-tailscale` не обнаружен. Клиентские устройства, Atera scripts/jobs/profiles и credentials не менялись. Новый `Test-AteraPilotReadiness.ps1` подготовлен как read-only System preflight, разбирается PowerShell parser; реальное выполнение через Atera не заявляется.

Локальный архив `.dev/agent-distribution-20261024/atera-preparation.zip` содержит RMM, preflight, инструкцию и hashes. В нём нет enrollment key или MSI. Готового Code Signing сертификата у компании нет; варианты и актуальные первичные ссылки на цены/требования — в runbook. Подписанный клиентский кандидат и HTTPS download самого MSI ещё нужны. Подстановка обычной переменной Atera не считается безопасным environment channel для ключа.

## macOS

Собраны PKG0.3.3 для постоянного origin:

| Runtime | SHA256 |
| --- | --- |
| osx-arm64 | `5d63728e2c6648df63f0860426216a0f08707fec05ea38813ddb37852d739309` |
| osx-x64 | `6353e439576c5beb2482eae8df6031f4d63dc98ab6fb7742eaf43059a170d65c` |

Оба expanded PKG проверены: фактическая Mach-O architecture, HTTPS origin, root launchd plist. Они unsigned/notarized=false/installed=false. Для root mini подготовлен отдельный frozen loopback комплект с двумя ARM64 PKG/upgrade, native probe и existing launchd/Keychain/crash/cleanup matrix. ZIP SHA `1c65a39d42eb86de11e1f2a1ca17e440b153d6cb2bd89086411f9f5aaa34510c`; на mini не размещался и не выполнялся. Источники и binary manifests включены в комплект.

Свежие27 Mac unit/regression tests прошли без ошибок и skips. Это проверки collectors/context/engine/transport, а не запуск нового PKG из system launchd. Mini доступен по SSH: macOS26.6.2/25G83/arm64/UID501; sudo требует локальный пароль. Прежние root/VPS результаты относятся к прежним точным артефактам. Intel native, подпись/notarization, новый root lifecycle и четырёхчасовая приёмка остаются отдельными этапами.

## Linux hermes

Pop!_OS24.04 LTS, kernel6.18.7, x86_64, UID1000; `sudo -n` недоступен. `tools/linux/readiness.py` передан в stdin через SSH, файлов на hermes не осталось. Из десяти источников6 collected,4 unavailable: UFW требует root; mokutil отсутствует; aa-status/sshd -T завершились ошибкой. Stderr не включается в факты, unavailable не превращается в false. После фиксации системного PATH повторён только этот read-only сбор.

Это начальная лабораторная подготовка: Linux runtime/keys/systemd/пакет/enrollment/policy/check contracts не реализованы, backend platform enum остаётся Windows/macOS. Никакой Linux support или доставки Linux-агента в портал этот сбор не подтверждает. План реализации и нативной qualification — в runbook.

## Единственная перезагрузка Windows

Владелец отдельно разрешил reboot Windows10x64 в Tailscale, отменив прежнее ограничение для этой машины. Создана новая защищённая лаборатория `C:\ProgramData\SikkerheitLabAccess\vps-v2-30e6aebbd41548f899217973cde47279`. Установлен qualified payload0.3.3 с loopback origin `https://127.0.0.1:29845/`; MSI SHA `93305e71d7834f76bc310235be8590ea295f98149f3158acd8eb30d11eb52f68`, ProductCode `{ADA54920-D3FD-7CDF-ABEA-DFC7F576C55E}`. Новых пользователей, CA/trust/firewall/backend changes не было.

Перед reboot **5/5 System checks**: системный диск FullyDecrypted/ProtectionOff, sshd/Tailscale Running+Auto, собственная MSI installation и две synthetic queue bodies. Реальные production CNG/DPAPI/BatchBuffer: software key, cipher decrypts, две записи FIFO/sequence2. Это синтетические тела, не сканы клиента и не настоящая регистрация. До-boot proof получен на управляющий Mac. Старый boot `2026-10-23T08:01:06.5000000Z`.

Команда `shutdown.exe /r /t 0 /d p:4:1` отправлена один раз в19:56:23UTC, без `/f`. Собственное System startup-задание verifier вооружено. Windows имела pending CBS reboot. Проверки SSH после команды завершились timeout; Tailscale peer отмечен offline. Причина отсутствия связи пока не подтверждена: отдельно **не был проверен Run unattended до reboot**. Автозапуск службы этого режима не гарантирует. Этот пробел предзагрузочной проверки исправлен в исходниках: теперь требуются `ForceDaemon=true`, `WantRunning=true` и connected profile непосредственно перед shutdown. Исправленные guards не выдаются за проверки уже выполненной frozen попытки.

**After-boot evidence не получено; qualified=false; cleanup не подтверждён.** На Windows могут оставаться собственные MSI/agent/CNG/DPAPI/queue/staging и startup task. Ключ случайный и не действителен ни для одной организации; origin только loopback. Не начинать новую установку, не удалять неизвестные ключи и не отправлять второй reboot. Владелец подтвердил, что физического или иного доступа сейчас нет. Единственная read-only SSH-проверка после ответа также завершилась timeout; дальнейших действий на Windows в этом шаге не было. Recovery/cleanup ожидают возврата доступа. В прежнем baseline есть `SplashtopRemoteService`, но доступ через него не проверялся и не изменялся.

После возврата связи: сначала забрать `phase-verify.json`, before/after material/snapshot и power events, проверить новый OS boot и независимый внешний SSH/Tailscale recovery; затем выполнить owned System cleanup через `windows_power_lab.py cleanup`, сверить independent-postflight, сохранить evidence и удалить только собственные task/root. `windows_power_proof.py` отвергает зелёный System task при недоступном внешнем SSH. Если нужен новый reboot, сначала подтвердить unattended mode и отдельную свежую попытку с автоматической очисткой.

## Проверки подготовки

27 Mac regressions;13 Python tests (public ingress2, operator2, Linux3, reboot proof4, Mac package2); два PowerShell parsers; SecurityProbe native win-x64 self-contained build; metadata двух PKG; source text lint и targeted diff check прошли. Проверки установленного Windows reboot/cleanup, actual Atera и подписи не прошли квалификацию и не включены в эти числа. Frozen Development Package, tag, push и платные ресурсы не изменялись.
