# MCP App — состояние и дорожная карта

## Текущий baseline (2026-12-02)
- Windows 10/11; Python/PyQt6/MCP SDK/SQLite/PyInstaller/Inno Setup; GPL-3.0-only.
- Публичный релиз [v1.2.2](https://github.com/SolasFor/MCP-app/releases/tag/v1.2.2), 2026-12-01 22:59:52 UTC, commit ecb4840b2bfaf5be8e92b343510723a6b4f3d250. PR #51–53 merged. Build 46756156153, transport 46756156242, verify-only 46762370098 и публикация 46764564406 SUCCESS. [Комплект поставки](docs/releases/v1.2.2-compliance.md), [приёмка updater](docs/releases/v1.2.2-updater-acceptance.md).
- PR #54 merged (917c4a7): актуализация документации, архивирование исторических промтов. Post-merge Build 46774988863 SUCCESS; transport 46774988871 FAIL: один GUI timing test, 369.5 ms при пороге 200 ms. Остальные результаты не заменяют этот FAIL. Порог не изменён.
- N08–N11 не начинать без отдельного разрешения владельца. N12 отменён. N13 — финальная регрессия.
- Полная история до реорганизации: [PROGRESS](docs/archive/PROGRESS-through-v1.2.2.md), [предыдущая дорожная карта](docs/archive/ROADMAP-through-v1.2.2.md). Исторические указания не являются текущими заданиями.

## Этапы
| Этап | Scope | Статус |
|---|---|---|
| N00–N01 | Подготовка, аудит, ACL, безопасность | MERGED |
| N02 | Ed25519 updater, подписанный rollback/recovery, offline publication | RELEASED v1.2.2 |
| N03–N05 | Workspaces, wizard, SSH | MERGED |
| N06–N07D | Права, восстановление соединений, навигация, дизайн | MERGED |
| Stage A | Обслуживание, актуализация документации; проверка подтверждённых UX/startup дефектов | IN_PROGRESS |
| Stage B | Production Ed25519 updater | RELEASED v1.2.2 |
| N08 | Мониторинг ресурсов, запросов, клиентов, задач и Home | TODO |
| N09 | Gateway: мастер, дедупликация, granular rights, live revoke | TODO |
| N10 | Устройства: OS detection, метрики, службы, ограниченный SFTP | TODO |
| N11 | Расширения: provenance, версии, права, update/rollback | TODO |
| N12 | Визуальная автоматизация | CANCELLED |
| N13 | Комплексная регрессия и подготовка релиза | TODO |

## Текущая работа
Реорганизация структуры репозитория без изменения продуктовой архитектуры: AGENTS.md — единая инструкция; ROADMAP.md — статус и дальнейший план; docs/DESIGN.md — дизайн; история — docs/archive/; зависимости — requirements/. Для каждой задачи сверять актуальный Git/CI и исходники, записывать реальные результаты здесь. Не запускать N08. Отдельно исследовать нестабильное время переключения темы и ранее неидентифицированное transient startup window; не скрывать ошибки и не ослаблять проверки. Filter toolbar проверять по реальным predicates/actions/callbacks; не удалять рабочие фильтры. Сохранить общий TopBar collapse control и accessibility.

- Backend audit paths: `mcp_audit.log` and `mcp_execution_audit.jsonl` now default to `%APPDATA%/MCPApp/logs/`, honoring `MCP_LOGS_DIR` and the explicit backend `MCP_EXEC_AUDIT_PATH` override. GUI reads the configured logs directory; legacy audit files remain untouched, with legacy general-audit fallback. Isolated subprocess regression (default/custom/explicit paths), focused GUI audit regression, Ruff and mypy PASS. No manual build or release; automatic CI remains enabled.

## Следующие этапы (только после отдельного разрешения)
- N08: bounded CPU/RAM/request/latency/error/client/task metrics, минимум данных, честное unavailable, компактная Home, responsive UI. Не подменять реальные метрики.
- N09: импорт/дедупликация Gateway, protocol compatibility, отдельные tool/client scopes, live revoke. Не запускать импортированный STDIO автоматически и не передавать секреты.
- N10: capability-based удалённые Windows/Linux devices, строгая SSH host key, canonical root/symlink/quota SFTP, fail-closed unknown OS. Не обещать remote GUI Computer Use.
- N11: signed/pinned provenance, версии, категории, метаданные, права и rollback. Отдельный процесс не OS sandbox.
- N13: Windows CI, security audit, RU/EN Dark/Light/System DPI, real smoke, Setup upgrade/uninstall, signed updater и rollback, лицензии, SBOM/checksums, README/CHANGELOG. Новый релиз только по разрешению.
- Некритичные P2/P3: [deferred-review](docs/deferred-review.md). P0/P1 безопасности, данных, permissions, базовой работоспособности не откладывать. [Критерии](docs/acceptance-criteria.md).

## Ограничения релиза
[Контракт updater](docs/auto-update.md) и [offline release](docs/offline-release.md) обязательны. Ed25519 schema v2, expiry/revocation, exact artifact, SHA-256, anti-downgrade и signed source rollback; первая миграция v1.2.1 → v1.2.2 вручную, последующие обновления только по явному действию пользователя. Физический power-loss и отдельная физическая сертификация Windows 10/11 NOT_RUN; GitHub multi-asset refresh не атомарен. Никаких unsigned updates, новых backup функций или публикации без разрешения.
