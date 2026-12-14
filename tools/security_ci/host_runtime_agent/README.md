# Локальный synthetic Windows HTTP helper

Standalone .NET10 BCL-only CLI: нет project references, NuGet packages, Windows collectors, установки агента или записей в OS trust store. Общий Host и его исходники не меняет. Используется только с собственным disposable Testing HTTPS image.

Вход — один JSON объект через stdin, ровно четыре поля:

```json
{"baseUrl":"https://127.0.0.1:10443","organizationId":"00000000-0000-4000-8000-000000000001","enrollmentKey":"OWNED_SYNTHETIC_KEY_FROM_STAFF_API","caCertificate":"/absolute/owned/lab.crt"}
```

`baseUrl` допускает только numeric loopback HTTPS origin без пути/query/userinfo. Redirects, proxy и cookies выключены. `caCertificate` — exact self-signed leaf лаборатории с SAN IP loopback, а не произвольная CA: TLS1.2/1.3 проверяет имя и SHA256 DER этого сертификата. Ключ enrollment и bearer token не передаются в argv и не выводятся.

Сборка только этого helper, при необходимости с пустым локальным NuGet source:

```bash
dotnet restore tools/security_ci/host_runtime_agent/HostRuntimeAgent.csproj --source /absolute/empty-source -p:NuGetAudit=false
dotnet build tools/security_ci/host_runtime_agent/HostRuntimeAgent.csproj --no-restore -c Release -m:1
dotnet tools/security_ci/host_runtime_agent/bin/Release/net10.0/HostRuntimeAgent.dll --self-test
```

Основной режим запускается без аргументов. Caller передаёт JSON через `subprocess.run(..., input=..., capture_output=True)`; stdout — один минимизированный proof с `performed:true`. На ошибке exit1 и статический stderr без ответа сервера, URL, paths, ключей или токенов. Общее время ограничено90секундами, один HTTP request20секундами; response≤64KiB.

Последовательность соответствует `Infrastructure/FakeAgent.cs` и `Agents/AgentCrypto.cs`: enroll challenge → ECDSA P-256 enrollment с RFC7638 JWK thumbprint и P1363 signature → session challenge → ECDSA session → CheckIn schema2 → ScanBatch2.0 → byte-identical повтор scan. Действующий wire подписывает enrollment/session; scan связан с подписанной сессией через bearer, отдельной подписи batch в протоколе нет.

Тестовый агент 0.3.15 объявляет поддержку WIN-001…036 и отправляет по одной записи для каждой активной проверки из Configuration. WIN-011 содержит synthetic версию Windows, WIN-025 — synthetic machine LSA/WDigest facts, если проверка активна. Остальные строки явно `unavailable/unsupported`; это не успех collectors и не native Windows evidence. Обе volume проверки получают корректный synthetic OS volume subject. Timestamps — UTC с шестью долями секунды. Первый receipt обязан иметь `duplicate:false`, повтор — `duplicate:true`, те же scanId/sequence и `clockInconsistent:false`.

Proof содержит `organizationId`, deviceId/scanId, policy/sequence, sourceAgentVersion, CheckIn/scan counts, observed/unavailable IDs, batch SHA256 и certificate SHA256. `organizationId` — ожидание caller: соответствие enrollment ключа организации, `scan_batch.is_full`, точные observation rows и отсутствие дубликатов caller отдельно сверяет в своей БД. После backup/restore проверяются те же ids/digests; helper не подключается к PostgreSQL.

Source qualification отдельно от actual-image proof: `--self-test` проверяет подпись/tamper, пять отказов внешних или plaintext URL и формы synthetic observed/unavailable facts без сети. Только вызов CLI против финального image и независимые SQL assertions подтверждают runtime intake/restore.
