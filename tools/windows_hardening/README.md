# Read-only квалификация Windows hardening

HardeningKitty здесь — независимый эталон для лаборатории, не production runtime dependency. Инструмент не устанавливается в PSModulePath и не запускается на клиентских устройствах автоматически. Разрешён только проверенный `Audit` для закреплённого machine profile Windows 10 22H2/build19045; `HailMary`, запись GPO/Intune, auto-update и фильтры не предоставляются. Источник и MIT notice закреплены в `source-lock.json` и `HardeningKitty-LICENSE.txt`.

## Локальная проверка адаптера

```sh
python3 -I -m unittest discover -s tools/windows_hardening/tests -v
```

`catalog.py` проверяет SHA исходных файлов и сохраняет все 388 строк, включая повторяющиеся source IDs. Внутренний ключ содержит номер вхождения. `normalize.py` выдаёт только ограниченные факты: неизвестные настройки, сообщения и unmapped raw values не переносятся. Полученный документ имеет `assessmentApplied=false`; число успешных строк upstream не становится оценкой Sikkerheit.

`DefaultValue=True` означает `defaulted`, не измеренный факт. Для `MpPreferenceAsr` upstream 0.9.4 способен вернуть default 0 без флага default: такой ноль остаётся `unverified`. Registry-конфигурация VBS/Credential Guard не сравнивается с состоянием работающей защиты. `compare.py` сравнивает только одинаковую область и тип, отдельные audit GUID и однозначные ASR GUID. Отсутствующее native evidence остаётся `native_unknown`.

## Запуск в уже разрешённой x64 лаборатории

`qualify.py` использует закреплённый SSH alias `windows-tailscale`, BatchMode и strict host checking. Нужны заранее разрешённый lab parent и право создать временную SYSTEM-задачу. Подготовка offline; start не является разрешением на другие компьютеры.

```sh
python3 -I tools/windows_hardening/qualify.py prepare --work /absolute/private/new-work --source /absolute/reviewed/HardeningKitty --native-probe /absolute/frozen/win-x64-payload
python3 -I tools/windows_hardening/qualify.py start --work /absolute/private/new-work
python3 -I tools/windows_hardening/qualify.py status --work /absolute/private/new-work
python3 -I tools/windows_hardening/qualify.py fetch --work /absolute/private/new-work
python3 -I tools/windows_hardening/qualify.py cleanup --work /absolute/private/new-work
```

Payload может содержать `Sikkerheit.HardeningReferenceProbe.exe` и `Sikkerheit.Agent.Tests.exe` с общими опубликованными сборками. Реальный SHA загруженного collector сверяется с transport manifest. V2 probe собирает WIN-014/017/018/019/022/023/025. Опциональные тесты требуют не менее33 выполнений без ошибок и пропусков; это проверка четырёх указанных классов, не всего агента.

До и после сверяются пять registry-настроек, audit policy, firewall profiles, boot и состояние/PID/файлы установленного агента. Временный каталог имеет ACL только SYSTEM/Administrators. Задача ограничена десятью минутами. Нельзя начинать повторный запуск или удалять каталог, пока task/worker живы. `fetch` проверяет хэши, хранит приватные исходные журналы локально; `cleanup` требует сохранённых результатов и удаляет только собственный UUID root/task. При неуспехе evidence сохраняется для разбора; не удалять его обходным широким cleanup.

## Новый сборщик WIN-025

Штатный агент читает `RunAsPPL`, `UseLogonCredential` и metadata процесса LSASS через `PROCESS_QUERY_LIMITED_INFORMATION`; память процесса не читается. Открытый handle дополнительно связан с `%SystemRoot%\System32\lsass.exe`. Только `LSA_LIGHT` доказывает ожидаемую работающую защиту, `NONE` означает выключенную; остальные уровни/ошибки неизвестны. Настроенный RunAsPPL не доказывает runtime-защиту.

WDigest — параметр конфигурации, не исследование паролей в памяти. На Windows8.1+ доступное отсутствующее значение соответствует документированному disabled default; отказ доступа и некорректный DWORD остаются unknown. Реально квалифицирован native x64; ARM64 и положительный PPL на защищённой машине требуют отдельного прогона. По умолчанию WIN-025 informational. Новую службу/MSI этим lab не устанавливают.

## Проверка интерфейса

`audit_ui.mjs <output-directory>` обслуживает текущий built portal на собственном loopback HTTP, использует изолированный headless Chrome и только synthetic APIs. Требуются `PLAYWRIGHT_MODULE`, `UI_AUDIT_MODULE`, `QA_CHROMIUM`. Проверяет policy editor/review, 3языка ×4ширины ×2темы, ровно24 impact previews и отсутствие policy/template mutations. Это не проверка deployed портала или live клиента.
