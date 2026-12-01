# macOS: автономная работа, TLS и proxy

Сетевой стенд запускается на нативном ARM64/Intel macOS без root, установки службы, reboot/sleep и изменения сетевых настроек. Проверенный прогон на ARM64 Mac владельца — [протокол](../reports/2026-10-19-macos-network-lab.md). Первая матрица выявила допуск TLS 1.0/1.1 системными настройками .NET; production factory исправлена на TLS 1.2/1.3. TLS 1.3-only endpoint проверенный runtime не поддержал, поэтому пилотный endpoint обязан допускать TLS 1.2.

## Воспроизведение

Требуются установленный .NET SDK из global.json и OpenSSL с server TLS 1.0/1.1/1.2/1.3 для независимой проверки версии протокола. На Mac владельца использован существующий Homebrew OpenSSL, ничего не устанавливалось. Python для сетевого стенда не нужен. Build может обращаться к NuGet для восстановления существующих зависимостей и vulnerability audit; сам стенд обращается только к loopback.

```bash
/bin/sh tools/macos/run_network_lab.sh
```

Для проверки factory прямо из PKG распаковать его `pkgutil --expand-full <pkg> <новая-папка>` и передать скрипту один аргумент — её `Payload/Library/Application Support/Sikkerheit/Agent/bin`. Тогда transport загружается из package assembly в отдельном AssemblyLoadContext; дочерний environment probe использует его же. Без аргумента проверяются рабочие исходники. Runtime/collectors/Keychain/SQLite по-прежнему из лабораторной сборки текущего агента; это не установка/запуск launchd из пакета.

Скрипт создаёт новую закрытую папку `.dev/macos-network/run-*`, пишет безопасный result.json и не перезаписывает старые результаты. Нативность процесса проверяется. Запуск требует согласия владельца на временные Keychain записи: на этом Mac такое согласие ранее получено для namespace `no.vardahei.sikkerheit.lab.7b12a1903f494d8bb193fa6a94faed70`. Не запускать одновременно два экземпляра. Если namespace занят, автоматическая замена/удаление чужого ключа запрещены; сначала разобраться с предыдущим запуском.

## Что именно проверяется

Используются production `MacHttpTransport.CreateHandler`, `AgentApiClient`, `AgentEngine`, настоящий SQLite, MacIdentity, восемь native collectors и P-256/AES-GCM Keychain. Native hardware UUID остаётся только локальным входом HMAC; stdout/result не содержат сырого UUID, ключей, токенов или тел запросов.

Сервер — существующая schema/signature-aware synthetic fixture из Agent.Tests, подключённая через настоящий loopback TCP/SslStream. Это не production backend и не VPS: отдельные server/DB контракты подтверждаются своим набором тестов. Proxy умеет соединяться только с одним закреплённым loopback origin; внешним relay он не является.

TLS-положительные сценарии используют process-local CustomRootTrust только лабораторной сборки, без accept-all callback и без добавления CA в login/System trust. Проверка chain/name/expiry остаётся включённой. Default production trust отдельно отвергает недоверенный CA до HTTP. Независимый OpenSSL server нужен для различения возможностей клиента и .NET server; устаревшие серверы сначала проверяются собственным OpenSSL client. Слабые протоколы разрешаются исключительно на этих тестовых серверах. Экспортируются только синтетические RSA TLS certificate/key в закрытую временную папку, удаляемую в finally; закрытый P-256 ключ устройства не экспортируется.

Проверяются:

- Native registration/session/скан с восемью MAC-проверками через HTTPS.
- Отказы неизвестному CA, неверному hostname, expired/future certificate, MITM proxy; HTTP не отправляется до успешного TLS.
- Отказ TLS 1.0/1.1, успешный TLS 1.2; TLS 1.3-only — отдельный capability probe, connected=false является ограничением, а не успешным TLS 1.3 соединением.
- HTTP и HTTPS CONNECT, 407/502/drop/stall, отсутствие прямого fallback и Authorization в CONNECT.
- HTTPS_PROXY/NO_PROXY только в новом дочернем процессе; настройки macOS не меняются. PAC/System Configuration proxy не считается проверенным.
- Redirect запрет, gzip не принимается как JSON, timeout, Retry-After delta/date и отсутствие ранних запросов runtime.
- 100 часов simulated offline: native collection, четыре сохранённых пакета, перезапуск AgentEngine с новым HttpClient и чтением SQLite/Keychain, затем FIFO reconnect.
- 250 часов simulated offline: максимум семь дней буфера, droppedBatchCount, восстановление доставки оставшихся пакетов.
- Обрезанный ответ после настоящего приёма скана: сохранение его в очереди, повтор точных байтов, один accepted scan.
- Сохранение буфера при proxy 407 и доставка после восстановления туннеля.

Ускоренные часы относятся к расписанию агента и synthetic backend. TLS validity проверяется по реальным часам. Это не многодневное наблюдение. Перезапуск runtime здесь происходит в том же OS-процессе; настоящий процесс/launchd/PKG lifecycle подтверждён отдельно прежним системным тестом.

## Границы и следующий шаг

Не изменяются System Keychain trust, настройки proxy/DNS, firewall, VPN, другие приложения и службы. Временные lab device/AES keys удаляются в Dispose/finally, результаты содержат keychainCleanup=true. Private SQLite evidence остаётся в закрытой папке; реальные клиентские enrollment keys не используются.

Для Mac-пилота ещё нужны reboot до login, sleep/wake, длительное наблюдение, Intel hardware, проверка ровно подписанного PKG и внешний production endpoint с публично доверенным CA, допускающий TLS 1.2. Корпоративный TLS inspection/CA, PAC и аутентифицированный proxy требуют отдельной проверки на реальной сети. Успешный 407-denial не означает поддержку NTLM/Kerberos/Basic proxy authentication; credentials в URI запрещены.

Системный тест запускается отдельно по [macos-agent.md](macos-agent.md). Текущий сетевой прогон не устанавливает новую службу и не заменяет системную квалификацию конкретного подписанного релиза.
