# MCP App — дорожная карта развития

Исторический план начинался с опубликованной v1.0.2; прежняя редакция сохранена в [docs/roadmap-v1.0.0.md](docs/roadmap-v1.0.0.md). Текущий baseline на 2026-12-02: `main` `ecb4840b2bfaf5be8e92b343510723a6b4f3d250`, публичный релиз **v1.2.2** опубликован 2026-12-01, PR #51–#53 объединены, root license — `GPL-3.0-only`. N07A–N07D завершены. Текущая граница — Stage A post-release maintenance. Этот документ описывает план, а не доказывает реализацию: перед каждым этапом сверяй код, Git, CI и PROGRESS.md.

| ID | Этап | Зависимости | Статус |
|---|---|---|---|
| N00 | Подготовка окружения и инструкций | v1.0.2 | VERIFIED (подготовка и проверка AG завершены; остаточное ограничение: `sonarqube-cloud` MCP требует ручного OAuth, используется SonarCloud CI/API) |
| N01 | Baseline-аудит и точечные исправления P0/P1 | N00 | MERGED (PR #37, 32086cc; независимые 10/10 lifecycle tests) |
| N02 | Безопасное автообновление | N01 | MERGED (PR #38, 4b9bedb; production Ed25519 trust, signed rollback/recovery и offline release gate приняты в v1.2.2; см. docs/auto-update.md) |
| N03 | Server Manager внутри Workspaces; убрать отдельную навигацию «Серверы» | N01 | MERGED (PR #39, 3c0d1a1; независимые 24/24 N03 tests) |
| N04 | Мастер добавления Workspaces | N03 | MERGED (PR #40, bebf7ea; независимые 22/22 N04 tests и venv drift regression) |
| N05 | Мастер SSH-подключения устройств | N01 | MERGED (PR #41, 759d44e; независимые 32 PASS, 1 SKIPPED N05/N03) |
| N06 | Центр безопасности | N01 | MERGED (PR #42, 34a9f0f; независимые 15/15 N06 tests) |
| N06A | Аудит готовых технологий | N06 | VERIFIED (сравнительный read-only аудит по закреплённым ревизиям завершён, приняты уточнения по Tenacity/Windows-MCP/MPL-2.0/SHA-256 и блокер GPL/LGPL) |
| N06B | Убрать вкладку автоматизации; бэкапы и обновления в настройки | N06A | MERGED (PR #43, d3c57fa; 40 независимых целевых тестов PASS, CI 4/4 SUCCESS) |
| N07 | Восстановление соединений | N01, N06A, N06B | MERGED (PR #44, a8cff4d; независимые 55/55 PASS, CI 4/4 SUCCESS) |
| N07A | Удаление остаточной автоматизации | N07 | MERGED (PR #45, 6bb18da; CI 4/4 SUCCESS) |
| N07B | Единая дизайн-система PyQt6 | N07A | MERGED (PR #46, 730c274; CI 4/4 SUCCESS) |
| N07C | Главная, Подключение, Настройки, Журналы | N07B | MERGED (PR #47, ebb8ae4; CI 4/4 SUCCESS) |
| N07D | Интерфейсы управления и безопасности | N07B, N07C | MERGED (PR #48, 1e77072; CI 4/4 SUCCESS; owner authorized release preparation; exact pixel parity not asserted) |
| N08 | Мониторинг и главная страница | N06, N07D | TODO |
| N09 | Gateway: удобство и права инструментов | N06, N07D | TODO |
| N10 | Windows/Linux-устройства, метрики, службы, SFTP-проводник | N05, N06, N07D | TODO |
| N11 | Каталог и обновления расширений | N06, N07D | TODO |
| N12 | Визуальный редактор автоматизации | — | CANCELLED (исключён по запросу владельца) |
| N13 | Полная регрессия, документация, релизная приёмка | N02–N11, N06A, N06B, N07A–N07D | TODO |

## Порядок следующих этапов
N06B–N07D завершены и объединены (N07A PR #45, N07B #46, N07C #47, N07D #48; pixel-perfect parity не заявляется). Последний релиз — **v1.2.2** (2026-12-01): PR #51–#53 объединены; Build `46756156153`, transport `46756156242` и release verify/publish `46764564406` — SUCCESS. Root license — `GPL-3.0-only`. Текущий шаг: Stage A — синхронизация инструкций/статусов и исправление только подтверждённых UX/startup дефектов. N08–N11 остаются TODO и MUST NOT start без отдельного разрешения владельца; N12 CANCELLED. N08–N11 выполняются feature-first с независимой приёмкой и CI/security gates. Некритичные P2/P3 фиксируй в [deferred-review.md](docs/deferred-review.md); подтверждённые security/data/permission/core-functionality блокеры исправляй до merge. N13 — финальная комплексная регрессия после согласованных этапов.

## Содержание этапов

### N00–N01. Подготовка и аудит
Синхронизировать ветку с main без потерь. Проверить окружение и инструменты по docs/antigravity-workflow.md; сохранить локальные пользовательские файлы. Аудит по docs/maintenance-audit.md: воспроизведение дефектов, ACL/DPAPI/OAuth, права, протокол, процессы, UI, packaging. Сначала baseline и воспроизводимые P0/P1, затем минимальные исправления с тестами. Не повторять исторические этапы целиком. Не запускать новую функциональность до окончания подготовки.

### N02. Автообновление
Этап завершён и выпущен в составе v1.2.2. Production updater использует owner-pinned Ed25519 root и canonical schema-v2 manifest; fail-closed проверяются подпись, срок действия, статус ключа, версия/tag, anti-downgrade, SHA-256/size и точный подписанный источник для rollback/recovery. Поддерживаются Installed и Portable с out-of-tree helper и проверкой source/target runtime до запуска. Проверка и загрузка — только по явному действию пользователя; периодического polling и фоновой загрузки нет. Первый переход с v1.2.1 на v1.2.2 — вручную. Authenticode не является корнем доверия updater. См. [docs/auto-update.md](docs/auto-update.md), [docs/offline-release.md](docs/offline-release.md) и записи приёмки v1.2.2.

### N03. Серверы → Workspaces
Убрать отдельный пункт «Серверы» только после миграции всех профилей и доступности управления из Workspaces. Сохранить Server Manager, MCP tools, schema, IDs, секреты, ACL, dependencies, controlled/independent semantics. Привязка один workspace — несколько процессов; явно непривязанные профили доступны в общей секции Workspaces, не удаляются. Внутри проекта запуск/остановка/restart, readiness, logs, metrics, команды тестов/сборки через TaskManager и история. Никакого автоматического расширения scope клиента; пересечение workspace/server/task прав, проверить каждый backend-вызов. Не переносить независимые процессы без подтверждения.

### N04. Мастер Workspaces
Выбор каталога или обнаружение в выбранной пользователем директории; read-only анализ Git, package.json/lockfile, pyproject.toml/requirements, venv, runtime, Docker Compose, scripts, порты/entrypoints. Предпросмотр предложенных конфигов и команд, изменения вручную, проверка путей, дубликатов и доступов. Не исполнять project hooks, install, build, npm scripts или код проекта на этапе обнаружения; не искать секреты, не импортировать env secret values. Запуск только после подтверждения доверия и необходимых прав. Примеры Python/Node/Next.js, пустой/неоднозначный проект, монорепо, невалидная конфигурация.

### N05. Мастер SSH
### N07 implementation evidence (historical acceptance contract; current status and CI evidence are recorded in PROGRESS.md)

### N06–N07. Безопасность и соединения
Центр безопасности: effective rights, client-specific tool inventory, журнал событий/последних подключений, предупреждения, revoke; не обещать sandbox для full. Реальный контроль backend, deny-by-default, не перезаписывать права при UI refresh. Восстановление: health, sleep/network change, DNS, bounded backoff/jitter, отмена при ручной остановке; не создавать новые публичные маршруты, не переиспользовать OAuth между разными origin; уведомление при смене Quick URL.

### N06A–N06B. Подготовка и навигация
N06A: завершить read-only сравнительный аудит по docs/technology-reuse.md, без новых зависимостей или стороннего кода. N06B: убрать вкладку «Автоматизация», перенести существующие бэкапы и обновления в настройки без расширения; сохранить scheduler, MCP/API, данные, права и lifecycle updater; доступ к остальным действующим функциям сохранить через подходящие существующие страницы. Исторический scope N06B; новым N07A согласовано удаление остаточной автоматизации, без автоматического удаления сохранённых данных.
### N07A–N07D. Упрощение и визуальная система
N07A-N07D are implemented and merged (PR #45-#48). The criteria above remain the acceptance contract; exact pixel parity is not claimed. See PROGRESS.md for CI evidence and docs/deferred-review.md for remaining NOT_RUN/BLOCKED/P3 items.

### N08–N09. Мониторинг и Gateway
Метрики CPU/RAM, запросов, latency, ошибок, клиентов и активных задач с ограниченными буферами и минимизацией данных; главная — компактный status overview с навигацией, без ложных live-значений. Gateway: существующий мастер улучшать, импорт/дедупликация, проверка совместимости/protocol, права на отдельные tools и client scopes, live revoke; не автоматически запускать импортированный STDIO или передавать secrets. Не дублировать существующие функции.

### N10–N11. Устройства и расширения
Windows/Linux: capability-based OS detection, реальные метрики/службы для соответствующей ОС, read/write SFTP с canonical path, symlink/root/quota проверками и fail-closed для неизвестных платформ, безопасное подтверждение mutating операций через права. Не обещать удалённый GUI Computer Use. Расширения: версии/категории/метаданные, trusted provenance, проверка подписей или pin, права, update/rollback; отдельный процесс не OS sandbox. N12 исключён; визуальный редактор автоматизации не реализуется.

### N13. Выпуск
Полная CI-матрица, security audit, UI RU/EN Dark/Light/System и DPI, реальные smoke tests с отдельными тестовыми профилями, Windows setup upgrade/uninstall, signed updater positive/negative/rollback tests, SBOM + SHA256SUMS, проверка GPL/LGPL compliance и согласованной с владельцем корневой лицензии (`PyQt6` GPL-3.0-only, `PyQt6-Qt6` LGPL v3, `paramiko` LGPL-2.1), README/changelog/release notes. Не менять gate или подделывать результаты. Релиз только с отдельного разрешения.

## Не входит в scope
Новые функции резервного копирования не нужны. Существующий BackupManager сохраняется без расширения; техническая копия файлов для безопасной миграции/rollback обновления не является новой функцией бэкапа. Не переписывать стек, не добавлять платные сервисы, не запускать релиз или внешние изменения без разрешения. Общие критерии: docs/acceptance-criteria.md.

## Stage B — Ed25519 updater and v1.2.2 release (completed)
- Production trust is pinned to the owner-generated Ed25519 public key `mcpapp-ed25519-c5b9470032d03c5dab38889a`; only public metadata is committed. Authenticode is not required for updater trust; SmartScreen/publisher reputation is separate.
- Schema-v2 manifests are signed and expiring (90-day default, 180-day maximum). Fresh updates fail closed on expired manifest, invalid/revoked/unknown key, version/tag mismatch, downgrade, SHA-256/size mismatch or invalid signature. Signed exact-source artifacts authenticate rollback/recovery, including out-of-tree helper runtime. Unsigned updates remain forbidden.
- Update checks/downloads require explicit user action; no periodic polling or background download. The first migration from v1.2.1 to v1.2.2 is manual; subsequent signed updates can be applied from the app.
- Offline release signing is owner-local. CI builds/tests unsigned candidates; the owner signs the exact successful main artifact locally. `release-offline.yml` independently verifies approval, provenance, hashes, notices and SBOM; publication requires explicit `publish=true` and protected `release` environment approval. Private key never enters CI.
- Signed updater acceptance run `46750911701`: all eight real frozen Installed/Portable scenarios PASS. Final main Build `46756156153`, transport checks `46756156242`, verify-only `46762370098`, and publication `46764564406` all completed successfully in their required jobs. Public tag `v1.2.2` points to `ecb4840b2bfaf5be8e92b343510723a6b4f3d250`.
- Remaining limitations: no physical power-loss test and no separate native desktop certification on physical Windows 10 and Windows 11 machines. GitHub multi-asset metadata replacement is not atomic; clients fail closed and owner recovery procedure remains required for persistent failures. Details: `docs/releases/v1.2.2-updater-acceptance.md`, `docs/releases/v1.2.2-compliance.md`, `docs/offline-release.md`.

## Current post-release maintenance (2026-12-02)
- Synchronize current instructions and acceptance records with the published v1.2.2 baseline; archived prompts are historical only. Keep `AGENTS.md`, `PROGRESS.md`, `README.md`, `CHANGELOG.md`, `DESIGN.md` and this roadmap mutually consistent.
- Audit toolbar/filter actions page by page. Preserve working filters, callbacks, context menus and secondary actions. The shared sidebar collapse control remains in the TopBar with stable geometry and accessibility.
- A transient startup window/process has not yet been conclusively identified. Trace its process/parent/launch path and reproduce before changing startup behavior; do not hide output or suppress errors.
- N08–N11 remain TODO and require separate explicit owner authorization. N12 is CANCELLED. N13 remains the comprehensive final hardening stage after the approved feature stages; it does not authorize new backup features or unsigned updater behavior.
