# Реестр отложенных замечаний до N13
Решение владельца: N06–N12 feature-first, затем комплексная доработка N13. Не откладывать подтверждённые блокирующие P0/P1 безопасности, потери данных/секретов, разрешений и базовой работоспособности. Не обходить CI. Некритичные P2/P3 записывать с воспроизведением и влиянием.
| ID | Замечание | Статус |
|---|---|---|
| D01 | ResourceWarning mcp_audit.log (исторический тест N01) | OPEN P2; N13 |
| D02 | Реальные внешние SSH Windows/Linux, Tailscale и туннели | NOT_RUN; только разрешённые хосты/аккаунты |
| D03 | IPv6 loopback WinError 10013 | SKIPPED; N13 |
| D04 | SonarQube MCP ручная OAuth | NOT_RUN; SonarCloud CI используется |
| D05 | Signing и криптографическая целостность signed Portable rollback / Installed recovery | VERIFIED для production Ed25519 trust и восьми Installed/Portable acceptance-сценариев v1.2.2; физическое power-loss тестирование и отдельная нативная desktop-проверка Windows 10/11 — NOT_RUN (см. docs/releases/v1.2.2-updater-acceptance.md) |
| D06 | `tools/capture_ui_screenshots.py`: при рендере под `QT_QPA_PLATFORM=offscreen` на Windows текстовые глифы заменяются fallback-прямоугольниками (tofu), хотя разметка, контраст и DPI проверяются штатно | OPEN P3; N13 (воспроизведение: `QT_QPA_PLATFORM=offscreen python tools/capture_ui_screenshots.py`; косметический дефект headless-снимков без влияния на runtime UI) |
| D07 | `backend/server.py` (`logging.basicConfig` для `mcp_audit.log` на уровне импорта модуля): открытый файловый дескриптор провоцирует единичный `ResourceWarning` в unit-тестах при запуске с `-W always::ResourceWarning` (дополнение к `D01`) | OPEN P3; N13 (воспроизведение: `python -W always::ResourceWarning -m unittest discover -s tests/unit`; влияние: шум предупреждений в тестах, без потери данных в runtime) |
| D08 | `app/ui/pages/security_page.py` (`desktop_clients_table`): таблица клиентов на вкладке `Computer Use` показывает агрегированный статус и перенаправляет к `ClientPermissionsDialog` вместо встроенных inline-комбобоксов в ячейках таблицы | OPEN P3; N13 (воспроизведение: вкладка «Безопасность → Computer Use»; влияние: доступно полное редактирование через `Клиенты и права → Разрешения…`, без потери функций) |
| D09 | GUI theme timing: previous transport run 46774988871 measured 369.5 ms (limit 200 ms); independent Build 46774988863 passed on identical commit. Reproduce and diagnose before changing behavior; never increase the acceptance threshold simply to pass CI. | OPEN; not caused by this repository restructuring |
N13 не означает автоматическое включение production updater. Новые функции бэкапа вне scope.
