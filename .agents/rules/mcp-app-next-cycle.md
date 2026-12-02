---
trigger: always_on
description: MCP App current project state, invariants and owner-approved scope
---

Read `AGENTS.md`, `ROADMAP.md`, `PROGRESS.md` and `DESIGN.md` before substantial work. They are the current sources of truth; archived prompts are historical only. Use Antigravity's built-in Orchestrator as the only orchestration layer. Do not launch Croli, another orchestrator, Swarm or subagents without explicit owner authorization.

Preserve Python/PyQt6/MCP SDK/SQLite/Windows 10/11/PyInstaller/Inno Setup; public MCP APIs; OAuth issuer isolation; existing tokens, clients, permissions and user data; Safe / Allowlist / Full Access; RU/EN and Dark/Light/System. Preserve N03 unified runtime and workspace-scoped permissions; N04 bounded discovery and preview binding; N05 strict SSH host-key verification and opt-in bounded discovery; N06 owner-only admin, read-only refresh, live revoke and redacted audit; N07 bounded recovery, cancellation, ownership and issuer isolation. No new backup features. Never weaken checks to make tests pass.

Updater v1.2.2 uses owner-pinned Ed25519 schema-v2 trust, expiry/key validity/revocation, anti-downgrade, SHA-256/size and signed exact-source rollback. Checks/downloads require explicit user action; no periodic polling/background downloads. First transition from v1.2.1 to v1.2.2 is manual. Authenticode is separate from updater trust. See `docs/auto-update.md` and `docs/offline-release.md`.

## Текущий приоритет

N00–N07D завершены; последняя опубликованная версия — v1.2.2 (commit `ecb4840b2bfaf5be8e92b343510723a6b4f3d250`). Текущая граница — Stage A post-release maintenance and documentation synchronization. N08–N11 остаются TODO и не начинаются без отдельного разрешения владельца; N12 CANCELLED; N13 — итоговая регрессия. Перед началом каждой задачи проверь Git/CI и фактический код; сохраняй пользовательские изменения. Не выполняй commit/push/merge/release или удаление веток/worktrees без отдельного разрешения.
