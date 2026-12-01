# macOS агент — реализация и лабораторная проверка

Дополнение: последующие TLS-исправленные ARM64 PKG прошли отдельный [системный цикл 17/17](2026-10-19-macos-tls-pkg-lifecycle.md), включая устранение гонки остановки launchd при удалении. Ниже сохранён первоначальный протокол и его исторические хэши.

Дата: 2026-10-19. Рабочие исходники 0.3.3. Выпущенный Development Package 0.3.2, manifest/VALIDATION/REVIEW-BUNDLE/ZIP и тег не пересобирались. Новые commit/tag/push/deploy не выполнялись.

Последующее продолжение: [network qualification](2026-10-19-macos-network-lab.md) выявила и исправила допуск TLS 1.0/1.1. PKG/хэши ниже — исторические артефакты этого первого этапа; текущие кандидаты находятся в `.dev/macos-network/packages/`. Локальные network/proxy/TLS гейты обновлены новым протоколом; TLS 1.3-only остаётся ограничением.

## Результат

Реализован нативный macOS 14+ агент для Apple Silicon/Intel: восемь MAC-проверок, Keychain P-256/AES-GCM, общий runtime регистрации/сессий/буфера, launchd и бесплатный штатный pkgbuild. Серверная платформа подписывается, неизменна, фильтрует конфигурацию, intake, оценки и coverage. Добавлены миграция 0005 и macOS policies/shared templates/bulk preview. Старые Windows enrollment/политики сохраняют совместимость.

Новых production-зависимостей нет. Python нужен только управляющим сборочным/лабораторным инструментам. Платные ресурсы и Apple Developer subscription не подключались; VPS, Entra, M365 и Atera при этой работе не изменялись.

## Реальные нативные проверки

1. Пользовательский ARM64 процесс на Mac владельца: все восемь native collectors вернули collected; итоговый ScanBatch прошёл реальную JSON Schema. Сети, регистрации, Keychain и службы в --collect нет.
2. Извлечённый из первого ARM64 PKG self-contained executable повторил native collect: 8 collected, 0 unavailable, schemaValid=true. После финальной пересборки native collect повторён и на итоговом ARM64 payload с тем же результатом. Исходники и опубликованный payload — разные реально запущенные пути.
3. С разрешения владельца выполнен временный пользовательский Keychain-тест. Шесть проверок: readback non-extractable, P-256/P1363 signature verification, reopen, AES-GCM roundtrip, tamper rejection и own-entry cleanup. Обнаруженный дефект key-generation attrs исправлен: запрет экспорта требуется на верхнем уровне запроса; одного private subdictionary на проверенном file-based Keychain недостаточно. Экспорт закрытого ключа не используется.
4. После отдельного разрешения владельца выполнен системный root-тест, пароль введён им локально в Терминале. `system-lab-20261019/result.json`: passed=true, 10/10:

| Проверка | Результат |
| --- | --- |
| Реальная установка PKG и стабильный PID launchd | passed |
| root 0700 data и root 0600 files | passed |
| System Keychain: шесть native crypto/cleanup проверок | passed |
| Native collect из установленного root payload | passed |
| Создание и независимое повторное открытие постоянных лабораторных ключей | passed |
| SIGKILL → автоматическое восстановление launchd, прежние installationId/буфер | passed |
| Установка синтетического обновления 0.3.3 → 0.3.4, сохранение state и Keychain signature/decryption | passed |
| Возврат PKG 0.3.4 → 0.3.3, сохранение state и Keychain signature/decryption | passed |
| Удаление службы/payload с сохранением private state | passed |
| Очистка созданного лабораторного state | passed |

Ни одна из этих операций не регистрировала устройство во внешнем сервисе. Буфер — синтетическая запись, исходная установка отсутствовала. 0.3.4 — только версия синтетического update-кандидата из того же кода, не релиз продукта. Системные Keychain записи были отдельными GUID-scoped lab entries, не клиентской identity. System test не подтверждает доступ после reboot до login.

Системный baseline: SHA-256 `a6114e2613b4fe6979c65139c8602dc56b2ed89c06fd99c4453651de988b8cd0`.
Системный upgrade: SHA-256 `87610ecfde2fad410402ecf8f9bc3fcb44d5e055547f88776d45d727493af0f9`.
Пути: `.dev/macos-agent/lifecycle-candidates/`. Raw results и crypto readback — `.dev/macos-agent/system-lab-20261019/`. После теста отсутствие Sikkerheit launchd job и Agent data directory перепроверено с Mac. Остальные приложения не останавливались.

## Автоматические проверки

| Набор | Результат |
| --- | --- |
| Agent.Tests | 170 total, 165 passed, 5 ожидаемых Windows-only skips, 0 failed |
| UnitTests | 188 passed, 0 failed |
| ContractTests | 246 passed, 0 failed; включая INV-208/209/210 coverage |
| IntegrationTests | 96 total, 95 passed, 1 ожидаемый отдельный capacity-profile skip, 0 failed |
| Portal Vitest | 56 passed |
| Portal TypeScript/build/ESLint | passed |
| macOS packaging safeguards Python | 2 passed |
| Package validate, jsonschema + OpenAPI standard validators | 0 contract/docs errors, standardValidation=true |
| C# catalog, policy defaults metadata, source-text lint, git diff --check | passed |
| plist/shell syntax, ARM64 и x86_64 Mach-O headers | passed |

Agent tests включают Mac signature platform binding, unknown/transitional/permission output, no account names in payload, read-only command allowlist; настоящий общий runtime с MAC-платформой проверен на mock server для registration/скана, offline-buffer/restart/FIFO и отказа Windows-конфигурации. Это автоматическая модель, не физический многодневный network test.

Backend тесты используют изолированные PostgreSQL контейнеры: Mac intake/full-scan/duplicate, неизменность platform, отказ фактов Windows и platform tampering, unknown при permission_denied, старые политики и merge macOS template. Исправлен знаменатель mixed-fleet coverage: Mac не получает ожидания WIN/SYS-002/003, Windows — MAC. Доступ Reports к device tables проведён через интерфейс Agents; architecture gate проходит.

Полный IntegrationTests skip относится к `JobCapacityTests.Two_instances_process_100_collection_and_1000_maintenance_jobs_with_shared_bounds`: он запускается отдельным tools/load профилем. Пять Agent skips относятся только к Windows APIs; native Mac crypto/collection подтверждены отдельно выше.

## Интерфейс

Применён `ui-layout-audit`. Policy macOS baseline preview, Devices и shared template editor с macOS scope просмотрены в отдельном локальном headless Chrome: 1440/768/390/320 px, light/dark. 24 page/width/theme combinations, механический аудит — 0 errors. Screenshots просмотрены; исправлены Windows-only заголовок устройств и `[object Object]` в preview новых Mac-полей. После исправления preview повторно проверен. Политики/библиотека при визуальной проверке не сохранялись. Raw screenshots/findings — `.dev/macos-agent/`.

## Кандидаты и границы

Итоговый ARM64 SHA-256: `00647b488c5e21fabdaf5f08e125600208586dea25b16367b0604b6e77957f79`.
Итоговый Intel SHA-256: `6684276d940fbd4225a0d8db5fa35824a4764b428048a11e0280c979f4f08f36`.

Итоговые PKG лежат в `.dev/macos-agent/final/`, sidecar `.pkg.json` содержит точный SHA-256/RID/version. Они unsigned/not notarized; pkgutil подтверждает отсутствие package signature, а apphost имеет только SDK ad-hoc integrity. Intel пакет собран и распакован, Mach-O x86_64 подтверждён; на Intel машине он не запускался. Системный lifecycle выше выполнен на отдельно закреплённых синтетических артефактах; это не подписанная release qualification последующих пересборок.

После системного теста добавлены отказ proxy URL со встроенными credentials, правильная assembly version в --collect и single-instance FileShare.None lock для службы. Их наличие проверено сборкой/автотестами; отдельный PKG install последней пересборки не заявляется. Для production требуется повторить системный run ровно на замороженном подписанном кандидате.

Не подтверждены: reboot/autostart до login, sleep/wake, физический Intel Mac, реальный Mac network/offline/proxy/TLS/lost-response end-to-end, длительное наблюдение, Developer ID signature/notarization, доступ Keychain после смены настоящей signing identity и rollout через Atera. Windows квалификация не засчитывается Mac. Инструкция — [macos-agent.md](../dev/macos-agent.md).

Для продолжения владелец выбирает окно reboot/sleep и Intel Mac, разрешает синтетический HTTPS network lab и последующий реальный клиентский pilot; отдельно решает вопрос Developer ID и массовой установки. Секреты остаются локально. [Apple Keychain TN3137](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains) объясняет выбор System Keychain; [Apple key attributes](https://developer.apple.com/documentation/security/ksecattrisextractable) — смысл export restriction. Подтверждение в этой работе основано на native readback и реальных подписях, а не только на переданных атрибутах.
