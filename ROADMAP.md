# MCP App — состояние и дорожная карта

## Current baseline (2026-12-06)
- Windows 10/11; Python/PyQt6/MCP SDK/SQLite/PyInstaller/Inno Setup; GPL-3.0-only.
- Latest published: [v1.2.4](https://github.com/SolasFor/MCP-app/releases/tag/v1.2.4), 2026-12-06T02:40:47Z, commit `55c191c69bb0f49157bbd33e12bd9eeaa5a8aac7` (`651` passed, `2` expected skips; Build `47595876462` / MCP transport `47595876484` / signed offline release `47598178038`, `47599112447` & SonarCloud PASS; [compliance](docs/releases/v1.2.4-compliance.md), [updater acceptance](docs/releases/v1.2.4-updater-acceptance.md)).
- N09 принят владельцем и независимым ревью; **MERGED** в `main` через PR #60 (`a4251b35ebcd0236adc220b37afaa1c0cee134c7`), не опубликован. N10–N11 не начинать без отдельного разрешения владельца. N12 отменён. N13 — финальная регрессия.
- Полная история до реорганизации: [PROGRESS](docs/archive/PROGRESS-through-v1.2.2.md), [предыдущая дорожная карта](docs/archive/ROADMAP-through-v1.2.2.md). Исторические указания не являются текущими заданиями.

## Этапы
| Этап | Scope | Статус |
|---|---|---|
| N00–N01 | Подготовка, аудит, ACL, безопасность | MERGED |
| N02 | Ed25519 updater, подписанный rollback/recovery, offline publication | RELEASED v1.2.2 |
| N03–N05 | Workspaces, wizard, SSH | MERGED |
| N06–N07D | Права, восстановление соединений, навигация, дизайн | MERGED |
| Stage A | Обслуживание и стабилизация | A3 MERGED (PR #61, #62; не опубликован; A1/A2 released v1.2.4) |
| Stage B | Production Ed25519 updater | RELEASED v1.2.2 |
| N08 | Monitoring, requests, clients, tasks and Home | RELEASED v1.2.4 |
| N09 | Gateway: мастер, дедупликация, granular rights, live revoke | MERGED (PR #60; Windows CI, RC installer, SonarCloud PASS; не опубликован) |
| N10 | Устройства: OS detection, метрики, службы, ограниченный SFTP | TODO |
| N11 | Расширения: provenance, версии, права, update/rollback | TODO |
| N12 | Визуальная автоматизация | CANCELLED |
| N13 | Комплексная регрессия и подготовка релиза | TODO |


## Stage A3 — завершён, MERGED (PR #61, #62)
- Постоянные ветки: main (принятое состояние) и dev (разработка). PR #60 принят и объединён; основной код N09 неизменён после merge. Baseline `8ea817796960ad8e7a09e2c4fc22e30a1055a148`. Последний релиз v1.2.4; N09 не опубликован.
- Очистка: 17 удалённых и 8 локальных лишних веток удалены после проверки; созданный архив веток затем удалён по прямому поручению владельца. Четыре старых worktree сохранены в detached HEAD, пользовательские файлы не удалены.
- A3.1: подтверждён ValueError в ExecutionAudit при task_id `tsk_` + 16 lowercase hex. Строгая проверка расширена только на этот формат, 6 audit + 4 task tests PASS; реальные данные и установленное приложение не менялись.
- A3.2: три пары origin EOF подтверждены в redacted tunnel.log; 10/10 прямых loopback /health HTTP 200 (1.2–23.4 ms), без proxy. Первопричина прежних обрывов не доказана; не менять proxy/TLS/таймауты без воспроизведения.
- A3.3: локальная правка GUI-фильтра только для последовательной пары ingress EOF + идентичного wrapper с тем же timestamp в пределах 1 секунды; обе исходные строки остаются в persistent tunnel.log с ERROR. Standalone, distinct, security errors и изменение health не подавляются. 4 tunnel + 4 log UI tests PASS.
- A3.4: Transport только PR main и manual; без push main, cancel obsolete PR runs, doc-only lightweight check (не релизное доказательство), pip cache по lock-файлам. RC по консервативному scope упаковки/startup/пersistence/миграций, updater triggers дополнены зависимостями. Build manual: exact SHA/main/manual/full steps CI evidence, fail closed на skipped/pending/newer failed; общий CI-only installer script с clean + pinned previous-release migration, без повторной сборки. Release Signer / release-offline.yml неизменны. Локальная проверка A3.4: 25/25 focused tests PASS, Ruff/mypy/compileall/git diff --check PASS, PowerShell parse PASS, real Git doc-only/manual/rename scope PASS, rejection of real old push evidence PASS; все прежние RC throw assertions сохранены. PR #62: Transport 47660240337, RC 47660240258, Signed updater 47660240260 и SonarCloud SUCCESS на `b7748433fe1761e080a6026cac7c603423eef452`; Sonar duplication 0.0%. Merge `5b9ad730db952457ede654b4fe7697b7dd4e81d3`, 2026-12-06T14:29:58Z. No automatic CI on merge confirmed. Новый официальный Build (manual exact SHA gate + оба installer scenarios) end-to-end NOT_RUN; проверять перед следующим релизом. Не подписывать/публиковать без разрешения.
- Post-merge transport 47653849912 FAIL (N04 UI task completion timeout 5s); Build 47653849911 SUCCESS, latest exact main transport 47654027584 SUCCESS. N04 suite 2/2 PASS local; full A3 regression PASS; controlled 5 consecutive full N04 reapproval scenarios in one Qt process PASS (15 completion waits, 83.1–298.3 ms, exactly one signal and zero pending threads each). Original 5s/2s bounds unchanged; historical timeout not reproduced and cause unproven. Build 47654027587 SUCCESS. Post-merge transport 47657714242 на PR #61 также FAIL на N04 timeout; последующие PR #62 CI 47658459117 и 47660240337 SUCCESS. N04 остаётся intermittent residual risk, root cause unproven; не увеличивать таймауты и не скрывать FAIL.
- Полная локальная регрессия A3 PASS (task `tsk_9dcf88e9567bdae3`, exit 0, 461 unit / 211 integration, 670 PASS + 2 SKIP; compileall/Ruff/mypy 94 files/licenses 38/SBOM 38/pip-audit PASS). Независимые диагностики N04 и loopback health выполнены. PR #61: Transport 47656611584 SUCCESS, RC 47656611491 SUCCESS, SonarCloud SUCCESS на `8c698bcae05de6448fc279e46e1d44344caaec19`. MERGED `27af0f59a34218cb12defe6605bf1eed0f4e20ed`; A3.4 принято через PR #62, см. выше. Владелец разрешил commit/push/PR и merge только после приёмки. N10 не начат.
- Аудит 1262 tracked files: no tracked generated binaries; no byte-identical docs/tools/agent duplicates; diagnostic/signing scripts retained. Nine broken Gateway relative source links fixed; archived historical plan and full pre-A3 ROADMAP preserved.
- Остаточные прежние задачи: диагностировать transient startup window до изменений, сохранить рабочие фильтры/callbacks и accessibility. Внешний MCP E2E NOT_RUN; SolidWorks smoke BLOCKED/NOT_RUN; физическая Windows/DPI/power-loss проверка NOT_RUN. Не ослаблять тесты безопасности.
- История и доказательства: [ROADMAP through N09](docs/archive/ROADMAP-through-N09.md), [acceptance criteria](docs/acceptance-criteria.md), [Gateway](docs/mcp-gateway.md). Исторические pending-записи не являются текущими задачами.

## Следующие этапы (только после отдельного разрешения)
- N10: capability-based удалённые Windows/Linux devices, строгая SSH host key, canonical root/symlink/quota SFTP, fail-closed unknown OS. Не обещать remote GUI Computer Use.
- N11: signed/pinned provenance, версии, категории, метаданные, права и rollback. Отдельный процесс не OS sandbox.
- N13: Windows CI, security audit, RU/EN Dark/Light/System DPI, real smoke, Setup upgrade/uninstall, signed updater и rollback, лицензии, SBOM/checksums, README/CHANGELOG. Новый релиз только по разрешению.
- Некритичные P2/P3: [deferred-review](docs/deferred-review.md). P0/P1 безопасности, данных, permissions, базовой работоспособности не откладывать. [Критерии](docs/acceptance-criteria.md).

## Ограничения релиза
[Контракт updater](docs/auto-update.md) и [offline release](docs/offline-release.md) обязательны. Ed25519 schema v2, expiry/revocation, exact artifact, SHA-256, anti-downgrade и signed source rollback; первая миграция v1.2.1 → v1.2.2 вручную, последующие обновления только по явному действию пользователя. Физический power-loss и отдельная физическая сертификация Windows 10/11 NOT_RUN; GitHub multi-asset refresh не атомарен. Никаких unsigned updates, новых backup функций или публикации без разрешения.
