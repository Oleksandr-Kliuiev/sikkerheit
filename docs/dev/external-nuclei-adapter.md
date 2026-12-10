# Nuclei: ограниченные HTTP-проверки

30 октября 2026. Рабочие исходники 0.3.3; часть [плана интеграций](security-tooling-integration-plan.md). Добавлены отдельный JSON registry, фиксированный процесс, минимизация положительных результатов и изолированный лабораторный контур. Включение managed profile, policy/findings/report mappings и production deployment требует следующего этапа общего runner.

## Источник и лицензии

[Nuclei 3.11.1](https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.1), release от8 августа2026, source commit `a8c88feb4a1c8e961b7902534ce3af97e9d524a4`, лицензия MIT. Официальный Linux AMD64 ZIP46148343bytes проверен одновременно по GitHub release asset digest и release checksums: SHA-256 `ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6`. SHA извлечённого ELF `c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251`. Проверка `-version` в network-none image подтвердила v3.11.1.

Публичный GitHub SLSA attestation API для этого asset вернул404. Поэтому assurance — проверенные официальные release/checksum bytes, а не publisher-attested build. Source archive закреплён отдельно; `nuclei_source_lock.json` содержит hashes/URLs/commit/license, MIT notices сохранены. Статический Go build-info бинарника показывает Go1.26.5 и382 module dependencies; это inventory, не утверждение об индивидуальной проверке лицензии или отсутствии уязвимостей каждого модуля. Новый production package здесь не устанавливается.

Исходные образцы [nuclei-templates10.5.1](https://github.com/projectdiscovery/nuclei-templates/releases/tag/v10.5.1), commit `79fb682760ab3d5b0e22afbb44709353cbebf023`, MIT, сохранены для review. Их оригинальные подписи не приписываются нашим производным файлам. При review выявлены:

- `directory-listing`: JavaScript flow и переход по извлечённым ссылкам;
- `git-config`: извлечение credential-подобного содержимого;
- `http-missing-security-headers`: redirects и широкий список контекстных рекомендаций;
- `docker-registry`: redirects без обязательной проверки HTTP200.

В runtime image входят только три проверенных JSON template ниже. Исходные YAML и общий upstream templates repository туда не копируются. Новые templates имеют собственные IDs и byte hashes; они unsigned, целостность обеспечивает exact SHA registry в read-only image.

## Начальный allowlist

| ID | Единственный запрос | Положительное наблюдение |
| --- | --- | --- |
| `sikkerheit-directory-index` | GET `/` | HTTP200 + HTML content-type + directory-index title на корне утверждённого сервиса |
| `sikkerheit-git-head` | GET `/.git/HEAD` | HTTP200 + symbolic HEAD reference; repository/config/credentials не загружаются |
| `sikkerheit-docker-catalog` | GET `/v2/_catalog` | HTTP200 + JSON content-type + catalog-shaped repositories field; имена репозиториев отбрасываются |

Это конкретные признаки публичной экспозиции. Они не доказывают возможность эксплуатации CVE, доступ к содержимому репозитория или обход аутентификации. Значимость определяется назначением сервиса и правилами Sikkerheit. Directory index проверяется только на `/`; обход директорий и discovery отсутствуют. Изменение любого template меняет `rulesRevision`; перед добавлением нового варианта нужен собственный vulnerable/fixed corpus.

`registry.py` дополнительно ограничивает даже изменённый pin: один GET, один из трёх точных путей, status/word/regex matchers, no redirects. Code, JavaScript, flow, raw requests, extractors, payloads, DNS/TCP/file/headless и внешние URL отвергаются. Текущий rules revision: `sha256:3d1b328dbb0d49b679970de059ea459541baf07cf7ff116b5b772370a0c9993b`.

## Процесс и сеть

`nuclei_adapter.arguments` принимает canonical target `{host,service,port}` и один ID из registry. Schemes — только http/https; дополнительный path/query/headers/credentials/flags нельзя передать. Hostnames должны быть canonical ASCII; literal IP разрешён только для публичного unicast по уже существующему `transport_tunnel.broker.Endpoint`. Для домена реальный public DNS pin и авторизация остаются задачей managed broker.

Scanner получает numeric loopback URL внутри network-none namespace. Исходный approved Host (с правильным портом и IPv6 brackets) и TLS SNI передаются отдельно. Единственная транспортная возможность — loopback relay к смонтированному `/broker.sock`; сокет не принимает destination protocol. Scoped Host broker должен независимо связать этот capability с asset/scope/revision/lease, exact endpoint и connection/byte budgets.

Fixed CLI: explicit single template, empty config, no updates/OAST/redirects/httpx/stdin/clustering, JSONL без request/response/template, timeout3/retries0/concurrency1/rate1, response-read≤64KiB. Процесс получает полностью новое environment без cloud keys, proxies, secret config или inherited template locations. Public/GitHub/GitLab/AWS/Azure template downloads выключены; имена environment switches сверены с закреплённым `internal/runner/options.go`. Контейнерная сеть дополнительно запрещает их фактическое обращение наружу.

Runner допускает максимум3 templates,20секунд,3connections,concurrent1,128KiB/connection,384KiB total и idle4секунды. Каждый child bounded6секунд/256KiB combined output; outer image timeout25секунд. Ни stdout/stderr инструмента, ни исключения не передаются наружу. Внешний controller обязан управлять контейнером и удалять его при cancel/lease loss/restart.

## Результат: экспозиция, ответ без признака, нет ответа

Решение владельца 2026-12-08: отклонение WEB закрывает свежая managed-проверка того же сервиса, на которую сервер ответил без признака. Fixed CLI запускается с `-matcher-status`, поэтому nuclei выдаёт ровно одну JSONL-строку и при отсутствии совпадения.

`output.normalize` проверяет expected template ID/severity, HTTP type, exact numeric loopback host/scheme/port и булев `matcher-status`. Duplicate/nonfinite/overlarge/truncated JSON, лишние результаты и foreign endpoint отвергаются. Исходы:

- `matcher-status:true` с exact `matched-at` → `observed`, `{"matched":true,"evidenceKind":"content"}`;
- `matcher-status:false`, адрес собеседника `ip:127.0.0.1` и нет `error` → `observed`, `{"matched":false,"evidenceKind":"response"}`: сервис ответил на единственный запрос шаблона (200 с другим содержимым, 30x без перехода, 404, 503), matchers не совпали;
- `matcher-status:false` с `error` или без `ip` (закрытый порт, обрыв, таймаут, ошибка TLS, недоступный broker) и пустой вывод → `unsupported/unsupported/facts:null`;
- `matcher-status:false` вместе с `matched-at` и ошибка процесса/parser → отказ, `error/tool_error/facts:null`.

Проверено 2026-12-08 закреплённым ELF (`c4958814…`) с аргументами `nuclei_adapter.arguments.argv` в контейнере без сети: совпадение на `/.git/HEAD`, 404, 503 и обычная страница дали ожидаемые `true/content` и `false/response`; закрытый порт (`port closed or filtered`), сброс (`EOF`), зависание (`got err while executing`) и HTTPS к открытому HTTP-порту (`tls: first record does not look like a TLS handshake`) — `unsupported`. Полный `nuclei_native_probe.py` в собранном образе с broker/relay после этого изменения не запускался.

Ограничение: любой ответ без признака, включая временный 503, означает «не открыто в момент проверки». Если экспозиция вернётся, следующая проверка откроет отклонение снова. Никакие extracted results, response/request, repository names, credentials, authors, descriptions, URLs, timestamps или raw templates не копируются в facts.

## Внутренний adapter interface

Функции:

- `nuclei_adapter.arguments.validate_request(request, registry)` — чистый закрытый валидатор;
- `nuclei_adapter.registry.load()` — проверка registry/template bytes и revision;
- `nuclei_adapter.runner.run(request, socket_path='/broker.sock')` — исполнение через capability;
- `nuclei_adapter.output.normalize(...)` — минимизация одной raw JSONL строки.

stdin worker:

```json
{"schemaVersion":"sikkerheit-nuclei-request-v1","target":{"host":"service.example.invalid","service":"https","port":443},"checks":["sikkerheit-git-head"]}
```

stdout имеет `schemaVersion:sikkerheit-nuclei-output-v1`, `adapter:nuclei`, exact tool version/SHA/rules revision, `coverage:answered_negative` и `checks`. Поля scope/run/organization и авторитетный provenance добавляет authenticated controller по своей persisted execution binding. Worker не может объявить собственный managed provenance или выбрать другой scope.

## Управляемое подключение

Entrypoint образа — `nuclei_adapter/managed_worker.py`. Он принимает закрытый `sikkerheit-transport-worker-v1` с `adapter:nuclei`, `host`, `service:http|https`, обязательным целым `port` и выбранным подмножеством трёх reviewed `checks`. Перед запуском требуются Linux UID65532, нулевые effective capabilities, no-new-privileges и seccomp. CLI не принимает путь broker socket: установленный worker использует только `/broker.sock`.

Наружу выходит общий `sikkerheit-transport-output-v1` с `checks` и пустым `unsupportedCapabilities`. Host принимает observed только `matched:true/content` либо `matched:false/response` (INV-356) и отвергает version-only evidence, другие сочетания и прежнее ограничение `positive_only`: образ до 2026-12-08 не умеет сообщать ответ без признака и должен быть пересобран. Запрос без ответа остаётся unsupported, весь такой report имеет `state:partial`. Служба подписывает exact request bytes вместе с port; изменение port, подмена image/profile, непроверенный template или чужой broker path отвергаются до исполнения. Старые SSH/TLS requests не получают нового port-поля.

`ExternalNucleiProfile` закрепляет CLI version/SHA и rules revision независимо от настроенного image. Registry принимает лишь явно настроенный immutable image с exact metadata и reviewed subset1…3; наличие metadata в operator profile само по себе не разрешает запуск. HTTP/HTTPS asset, scope, run/lease, DNS pin и бюджеты остаются авторитетными серверными данными. Политики WEB-001…003 по умолчанию informational и не добавляются в `activeCheckIds` существующих политик.

## Воспроизведение лаборатории

Из корня репозитория, после получения exact официального ZIP из source lock:

```bash
python3 -I tools/external_checks/nuclei_prepare.py --archive /private/own/nuclei_3.11.1_linux_amd64.zip --output /private/own/new-context
docker build --platform linux/amd64 --iidfile /private/own/image-id.txt /private/own/new-context
python3 -I tools/external_checks/nuclei_qualify.py --image sha256:EXACT_IMAGE_ID --output /private/own/new-proof
```

`nuclei_qualify.py` принимает только exact image, свежий output и optional собственную папку с ровно двумя временными HTTPS fixture files `cert.pem`/`key.pem`; arbitrary target/command отсутствует. Контейнер non-root65532, network-none, read-only root, cap-drop ALL, no-new-privileges, bounded CPU/memory/PIDs/tmpfs; host mounts только read-only. Owner/name/image binding проверяется перед удалением; durable owner и cleanup receipt сохраняются отдельно. Нельзя выдавать output fixture за клиентский scan.

## Доказательства

Фактические логи и immutable build contexts находятся в `.dev/nuclei-20261030/`. Это Linux AMD64 binary/container на Docker Desktop Mac с эмуляцией CPU, не отдельный native AMD64 VPS proof. Финальный image `sha256:e4d000ae2503e3b6c317aa1e5c6d82282ed6781e4889528b43ffc59bd0b364a7` прошёл28 сценариев:14HTTP и14HTTPS/SNI. В каждом наборе3positive/3fixed/3redirect/3read-timeout/refused и полный3-template runner→relay→Unix broker→fixture. На каждый template ровно1GET; redirect canary requests0; approved Host/SNI сохранены; финальный broker3attempts/3connections/3reservations, active0/errors0; Unix socket удалён. Внешняя проверка owned container label не обнаружила оставшихся контейнеров; собственные временные HTTPS private keys удалены, OS trust store не менялся.

18 offline Nuclei tests и28 соседних transport tests (включая новые half-close negatives и появившийся managed service corpus) прошли. Первый transport run в sandbox имел18 bind permission errors; тот же локальный loopback corpus с разрешёнными системными вызовами прошёл28/28.28 actual minimized результатов (32check instances) валидированы стандартным jsonschema Draft202012 + FormatChecker по действующему `ExternalReport`. Только envelope IDs/периоды синтетически обёрнуты для schema proof; authenticated server intake этим не подтверждается. Raw Docker timestamps с8–9долями секунды сначала не соответствовали timestamp pattern контракта; schema-only envelope приведён к принятому UTC second format, фактические Docker timestamps сохранены в execution receipt.

HTTPS direct positive/fixed/redirect/timeout cases обнаружили настоящий edge общего TCP forwarder: `shutdown(SHUT_WR)` после TLS close давал ENOTCONN107. Добавлен узкий guard только для ENOTCONN/EPIPE при shutdown, прочие socket errors не подавляются. Regression использует реальные selectable socket pairs и проверяет оба допустимых errno и три ошибочных errno; предыдущие failed HTTPS attempts сохранены. Финальные results — `http-qualified-01/` и `https-qualified-01/`, schema proof — `external-report-schema-proof.json`, artifact/source/evidence hashes — `qualified-phase/`.

Первая квалификация image05 и `qualified-phase/` исторические: они предшествуют managed wrapper. Новый image06 — `sha256:bd674dad9f3feea4267a8b9c02723262e712d7c2209f462c0de5871ad5d5ed07`; `context-06/build-inputs.json` фиксирует точные bytes образа. На нём28/28 HTTP/HTTPS fixtures прошли с managed лимитами256MiB/0.5CPU/32PIDs/16MiBtmpfs/nofile64 (`http-managed-qualified-01/`, `https-managed-qualified-01/`). Оба broker завершили3connections/3reservations, active0/errors0, canary0; временные HTTPS keys удалены. Runtime-relay case вызывает настоящий managed validator/kernel guard/result fold с собственным временным socket вместо production mount; это не доказательство полного installed entrypoint→Host канала.

Managed source wiring проверен отдельно:21 Python Nuclei tests,6 существующих runner-service tests,31 C# unit и20 PostgreSQL integration tests (9 service +11 authority), без пропусков. Новая managed Nuclei integration использует честно синтетическую HMAC receipt: три content matches создают три WEB findings, последующий no-match делает оценки unknown и оставляет все три findings открытыми. Реальный CLI этими C# tests не запускается. Общие policy/findings/immutable reports описаны в `external-service-assessment.md`.

Следующий обязательный этап — общий two-slot admission/cancellation протокол и native AMD64 Host→runner→Nuclei повтор с реальным `/broker.sock`, receipt, cancel/lease/deadline/recovery. Согласованный deployment и клиентский пилот ещё нужны. Entra/Atera и установленный Windows-агент этой работой не менялись.
