# MCP App — дорожная карта после v1.0.2

Historical plan baseline: published v1.0.2, main f8ba86f. Previous plan is archived in [docs/roadmap-v1.0.0.md](docs/roadmap-v1.0.0.md). Current baseline (2026-12-01): `main` `088849450be88a5b3ab75ec6f54dacb637823b83`, release v1.2.1 published, PR #50 merged, root license GPL-3.0-only. N07A-N07D are merged; Stage A is post-release documentation and UX/startup maintenance. This document is a plan, not proof of implementation; verify code and PROGRESS.md before each stage.

| ID | Этап | Зависимости | Статус |
|---|---|---|---|
| N00 | Подготовка окружения и инструкций | v1.0.2 | VERIFIED (подготовка и проверка AG завершены; остаточное ограничение: `sonarqube-cloud` MCP требует ручного OAuth, используется SonarCloud CI/API) |
| N01 | Baseline-аудит и точечные исправления P0/P1 | N00 | MERGED (PR #37, 32086cc; независимые 10/10 lifecycle tests) |
| N02 | Безопасное автообновление | N01 | MERGED (PR #38, 4b9bedb; production auto-install/boot-recovery BLOCKED, отдельный gate docs/auto-update.md) |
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
N06B-N07D are complete and merged (N07A PR #45, N07B #46, N07C #47, N07D #48; exact pixel parity is not claimed). Latest release is v1.2.1 (2026-11-30, PR #50 and gated Build SUCCESS); root license is GPL-3.0-only. Current step: Stage A - synchronize instructions/status, audit toolbar/filter actions, and fix confirmed UX defects. N08-N11 remain TODO and MUST NOT start without separate owner approval; N12 is cancelled. N08-N11 require feature-first delivery, independent acceptance and CI/security gates. Track non-blocking P2/P3 in [deferred-review.md](docs/deferred-review.md); fix confirmed security, data, permission and core-functionality blockers before merge. N13 is the comprehensive final hardening stage.

## Содержание этапов

### N00–N01. Подготовка и аудит
Синхронизировать ветку с main без потерь. Проверить окружение и инструменты по docs/antigravity-workflow.md; сохранить локальные пользовательские файлы. Аудит по docs/maintenance-audit.md: воспроизведение дефектов, ACL/DPAPI/OAuth, права, протокол, процессы, UI, packaging. Сначала baseline и воспроизводимые P0/P1, затем минимальные исправления с тестами. Не повторять исторические этапы целиком. Не запускать новую функциональность до окончания подготовки.

### N02. Автообновление
Существующий StagedUpdater не равен безопасному установщику. Реализовать проверку стабильных релизов в фоне, настройки проверки/скачивания/установки при явном завершении, прогресс/ошибки, changelog, проверку подписанного манифеста и бинарника, отдельный updater, корректное ожидание активных операций, staging, selftest, rollback. Поддержать installed и portable (либо явно заблокировать неподдержанный формат с ручным способом). Не заменять файлы работающего процесса; не менять пользовательские данные. См. docs/auto-update.md. Автоустановка выключена по умолчанию до реального доверенного signing и подтверждённой приёмки.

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

## Stage B / Ed25519-only updater (2026-12-01; local implementation)
- Manual-only update UX and filter audit implemented. Production trust pins the owner-generated Ed25519 public key; Authenticode is not required by the updater.
- Schema-v2 manifests include signed expiry (90-day default, 180-day maximum). Fresh updates enforce expiry (`MANIFEST_EXPIRED`), current key validity, revocation and anti-downgrade with manual Releases fallback; rollback verifies the exact signed source even after expiry. Expired published release manifests can be refreshed without rebuild or binary substitution via `tools/prepare_offline_release.ps1 -RefreshReleaseTag vX.Y.Z` (`tools/offline_release.py refresh-sign`/`refresh-verify`) and `.github/workflows/release-offline.yml` (`mode=refresh_manifest`).
- Installed updates download and cryptographically verify both the signed source rollback artifacts and the target Portable archive (`verify_installed_runtime_files`, `verify_installed_runtime_from_zip`), authenticating source and target `MCPApp.exe` + `_internal/` trees (plus rejecting unexpected executables/DLLs/scripts and `.exe.local`) without executing unverified binaries prior to cryptographic checks. Portable rollback verifies the exact signed source ZIP and every file before helper execution, swap and recovery. Recovery registration, `.updater.lock`, and stale `helper_run` cleanup are serialized to prevent startup/handoff races. A temporary out-of-tree Run helper covers both install types and handles a missing install directory after power loss; interrupted two-rename Portable rollback is idempotent.
- CI builds/tests unsigned candidate artifacts (`MCPApp-X.Y.Z`) and does not publish. Owner-local offline signing verifies exact CI run/commit/artifact and GitHub artifact digest, then creates a public Ed25519 approval. `release-offline.yml` independently verifies the approval and candidate (or refresh approval); publication requires `publish=true` and protected `release`-environment approval. Private key never enters CI.
- Remaining: push only after owner approval, successful CI on the pushed commit, actual signed Windows Installed/Portable update and power-loss acceptance, v1.2.2 compliance review/version bump, GitHub `release` environment provisioning, and separate explicit release authorization. Do not publish or enable unsigned updates. N08 remains TODO.

### Owner key and Portable source verification
- Public key generated by owner and validated; candidate metadata recorded, not yet active production trust.
- Signed exact-version Portable source verification implemented with targeted tests. Remaining: offline CI artifact binding and publication workflow, power-loss recovery entry point/real Windows Installed and Portable upgrade/rollback acceptance, production trust activation, compliance and final CI.

## Ed25519 current release gate (2026-12-01)
- Pinned production key ID: mcpapp-ed25519-c5b9470032d03c5dab38889a; public metadata: docs/releases/ed25519-public-key.json. No private material in Git.
- First migration from v1.2.1 remains manual. Current remote release is v1.2.1. PR #51 and sidebar correction PR #52 are merged; v1.2.2 is not published. Real signed updater acceptance passed (46750911701); metadata refresh recovery and final preflight are in PR #53. Final main build, exact artifact review, fresh signing, verify-only and owner publication approval remain gates.
- Owner decision: Windows-only regular CI test jobs; retain all existing Windows tests and security/release gates. Linux is not a supported product target.
