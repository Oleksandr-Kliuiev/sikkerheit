# macOS ARM64: системный цикл PKG после исправления TLS

Дата: 2026-10-19. По прямому разрешению владельца выполнены установка, обновление, возврат версии и удаление на его ARM64 Mac. Перезагрузка и сон не запускались. Итоговый прогон: **17/17 passed**, System Keychain — **6/6 passed**. Это квалификация конкретных unsigned лабораторных артефактов, не подписанного production-релиза.

## Артефакты

| Назначение | Версия | SHA-256 |
| --- | --- | --- |
| Исходный ARM64 PKG с исправленным TLS | 0.3.3 | `2f0076192542592d2bb3215f9b52c5078d9b6f63e2b79ad28f68c8cac9b4268a` |
| Синтетическое обновление из того же исправленного кода | 0.3.4 | `cd68503b72acc215852bf1af5ef5e60f08353cc2234a17f2f73d1425850adf37` |

Первый файл: `.dev/macos-network/packages/Sikkerheit.Agent-0.3.3-osx-arm64-unsigned.pkg`; второй: `.dev/macos-network/lifecycle-upgrade/Sikkerheit.Agent-0.3.4-osx-arm64-unsigned.pkg`. 0.3.4 здесь только проверка механизма обновления, новая версия продукта не выпускалась. Sidecar и фактический SHA-256 сверены; исходный 0.3.3 не пересобирался. Intel PKG в этом тесте не устанавливался.

## Что подтверждено

- Установка 0.3.3, запуск root-службы launchd, отказ второму экземпляру без остановки первого.
- При установке, обновлении до 0.3.4 и возврате 0.3.3: все установленные файлы payload побайтно соответствуют распакованному PKG; receipt содержит ожидаемую версию.
- На каждом из трёх этапов factory загружена из **установленной** `Sikkerheit.Agent.dll`: разрешены только TLS 1.2/1.3, штатный OS trust без certificate callback или подмены chain policy, redirect/decompression выключены. Это проверка политики; реальные TLS/CONNECT handshakes и отрицательный TLS 1.3-only capability зафиксированы отдельно в [сетевом протоколе](2026-10-19-macos-network-lab.md).
- Data directory root/0700, файлы root/0600, нативный root collect; System Keychain: P-256, запрет экспорта, подпись, повторное открытие, AES-GCM, отказ при подмене ciphertext и очистка собственных тестовых записей.
- После SIGKILL служба восстановлена launchd; installationId и точные bytes/sequence синтетической SQLite-записи сохранились.
- После обновления и возврата версии сохранены installationId, очередь и GUID-scoped System Keychain ключи; старые ключи выполняют подпись и расшифровку прежнего тестового ciphertext.
- Удаление останавливает службу, убирает payload/plist/receipt и сохраняет приватное состояние. Затем стенд удалил только собственные GUID-scoped ключи и данные, созданные при заведомо отсутствовавшей установке. Отдельный postflight подтвердил отсутствие Agent directory, launchd job, plist и receipt.

Обычный uninstall сохраняет Keychain и данные. Очистка тестового состояния в стенде не является общим purge-механизмом. Реальная регистрация, клиентские credentials и внешние запросы не использовались; системное доверие сертификатам и настройки прокси Mac не менялись.

## Найденный дефект и исправление

Первые два прогона прошли 15 проверок, но итог был `passed=false` на удалении. Расширенная диагностика второго прогона доказала: plist/payload удалены, identity и очередь полностью сохранены, однако `jobPresent=true`. `launchctl bootout` возвращал управление до завершения удаления job.

В `tools/macos/uninstall.sh` добавлено ограниченное ожидание исчезновения собственного launchd job до удаления payload/receipt. При превышении 30 секунд скрипт возвращает ошибку и сохраняет payload. Повтор тех же PKG с исправленным uninstall завершился 17/17; итоговая проверка выполняется сразу после возврата скрипта, без ослабления сравнения identity/очереди. Ранние отрицательные результаты сохранены, не заменены успешным.

## Проверки и воспроизведение

[Runbook](../dev/macos-agent.md#воспроизведение-системного-теста). Инструменты: `tools/macos/system_lab.py`, `tools/macos/uninstall.sh`, `tools/macos/NetworkLab/Program.cs` (`--transport-policy-probe`). Версии receipt берутся из проверенных sidecar, а не заданы в коде стенда. Добавлены две проверки отказа при подмене/неверной архитектуре PKG и изменения состава/содержимого payload.

- NetworkLab build: 0 warnings/errors; probe исходного распакованного ARM64 PKG passed.
- Python macOS tests: 4/4; shell syntax, source-text и `git diff --check` passed.
- Сырые итоги: `.dev/macos-network/tls-pkg-lifecycle-20261019-run03/result.json`, `system-keychain.json`, `postflight.json`; hardware evidence root collect хранится приватно и в отчёт не переносится.
- Отрицательные прогоны: `.dev/macos-network/tls-pkg-lifecycle-20261019/`, `...-run02/`; безопасная диагностика и очистка оставшихся собственных данных — `post-failure-diagnostic.json`.
- SHA-256 инструментов и артефактов: `.dev/macos-network/tls-pkg-lifecycle-provenance.json`. Файлы результатов 0600, папка 0700.

SHA-256 итогового `result.json`: `b2cbf552d2d2a7e8c34c9d968580397f9942ab2ec1fc7e1defd09a2631bf6227`; `postflight.json`: `c47267d22025cd90b5b7b71e0777e1f78fd5cb376300b09e5d6f3a2f924e3094`.

## Границы готовности

Гейт локального ARM64 lifecycle для указанных TLS-исправленных PKG закрыт. Открыты reboot до login, sleep/wake, физический Intel Mac, длительное наблюдение, Developer ID/notarization с проверкой доступа прежней identity после смены подписи, внешний backend и корпоративные CA/PAC/auth proxy. TLS 1.3-only на проверенном runtime не работает; endpoint должен поддерживать TLS 1.2. Полный macOS-пилот и SP-04/SP-05 не закрыты.

Новые production-зависимости, платные ресурсы, массовое развёртывание и внешние интеграции не создавались. Замороженный Development Package 0.3.2, ZIP, manifest и тег не менялись; commit/push не выполнялись.
