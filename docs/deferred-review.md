# Реестр отложенных замечаний до завершения финального цикла N10 + N11 + N13

Решение владельца от 2026-12-06: N10, N11 и N13 выполняются одним непрерывным циклом без отдельных приёмок и PR по этапам. N12 отменён; его удаление не является реализацией нового функционала. P0/P1 безопасности, потери данных/секретов, permissions и базовой работоспособности не откладывать. Не обходить CI и не менять пороги/таймауты ради PASS.

| ID | Замечание | Статус |
|---|---|---|
| D01 | ResourceWarning для mcp_audit.log в unit tests (исторический тест N01) | OPEN P2; проверить вместе с D07 |
| D02 | Реальные внешние SSH Windows/Linux, Tailscale и туннели; требуется live probe для N10 | NOT_RUN; использовать только заранее настроенные и разрешённые тестовые хосты/аккаунты; без discovery/scanning и изменений реальных устройств |
| D03 | IPv6 loopback WinError 10013 | SKIPPED; повторить только при наличии воспроизводимого сценария |
| D04 | Ручная OAuth авторизация SonarQube MCP | NOT_RUN; SonarCloud PR Quality Gate используется; не блокирует, пока gate доступен |
| D05 | Signing и криптографическая целостность signed Portable rollback / Installed recovery | VERIFIED для production Ed25519 trust и восьми Installed/Portable acceptance-сценариев v1.2.2; physical power-loss и отдельная native desktop проверка Windows 10/11 — NOT_RUN; повторить если затрагивается updater |
| D06 | tools/capture_ui_screenshots.py: QT_QPA_PLATFORM=offscreen на Windows подменяет часть glyphs tofu/fallback rectangles, хотя layout, contrast и DPI проверяются | OPEN P3; косметический headless-only дефект; не считать runtime UI дефектом без воспроизведения |
| D07 | backend/server.py: logging.basicConfig и открытый mcp_audit.log descriptor вызывает единичный ResourceWarning с -W always::ResourceWarning | OPEN P3; возможный дубль D01; установить одну первопричину и не дублировать исправление |
| D08 | security_page.py desktop_clients_table использует агрегированный статус и ClientPermissionsDialog вместо inline combo boxes | OPEN P3; проверить соответствие текущему компактному UI; не переделывать без подтверждённого UX-дефекта |
| D09 | GUI theme timing: transport run 46774988871 measured 369.5 ms при лимите 200 ms; independent Build 46774988863 passed на том же commit | OPEN; воспроизвести и диагностировать; не повышать acceptance threshold |
| D10 | Main push workflow run 47657714242 на 27af0f59 упал в test_full_wizard_server_drift_reapproval_cancel_and_relaunch при ожидании queued task completion (5 s) | OPEN P2 / CI reliability; root cause не доказан. Повторить только целевой N04 test с диагностикой signal/thread ordering; не увеличивать timeout и не маскировать FAIL |
| D11 | Tunnel EOF: A3.2 подтвердил три пары origin EOF; A3.3 фильтрует только соседний ingress EOF + идентичный wrapper в пределах 1 s, persistent tunnel.log сохраняет ERROR | OPEN; первопричина разрывов не доказана. Не расширять suppression и не менять proxy/TLS/timeout без воспроизведения |
| D12 | Кратковременное окно при запуске MCP App, которое пользователь ранее наблюдал | OPEN; воспроизвести на Windows и установить владельца процесса/источник окна до изменений |
| D13 | Внешний MCP E2E после Stage A3 | NOT_RUN; выполнять только с заранее подключёнными разрешёнными тестовыми серверами; иначе оставить BLOCKED/NOT_RUN |
| D14 | SolidWorks smoke / локальный COM | BLOCKED/NOT_RUN без установленного и запущенного SLDWORKS.exe; не блокирует desktop-only N10/N11, если не затронут |
| D15 | Официальный Build на точном post-A3.4 main SHA и physical installer lifecycle | NOT_RUN; текущий PR RC Windows Installer прошёл. Build workflow требует main SHA; запускать после merge approval, не в рамках текущей dev-only подготовки |

N13 использует Windows 10/11 CI. Linux нужен только как возможная удалённая SSH-цель N10; Ubuntu product-test CI не добавлять. N13 не означает включение production updater, signing или публикацию. Новые функции резервного копирования вне scope.
