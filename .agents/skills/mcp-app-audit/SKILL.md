---
name: mcp-app-audit
description: Use when the owner requests a full audit, security/stability review, Windows startup/ACL regression, release readiness, or broad maintenance of MCP App. Verify every finding against current code, Git and CI.
---

# MCP App audit

1. Read `AGENTS.md`, `ROADMAP.md`, `PROGRESS.md`, `docs/maintenance-audit.md` and `docs/acceptance-criteria.md`. Check Git status, branch, HEAD/upstream, worktrees, version, applicable CI and the latest published release. Do not trust historical PASS records as fresh evidence.
2. Work only in the owner-approved branch/worktree. Preserve uncommitted/user data, OAuth clients, tokens, permissions and all public MCP APIs. Do not switch branches silently or delete branches/worktrees.
3. Maintain a P0/P1/P2/P3 findings ledger with file/line, reproduction, impact, minimal fix, test and residual risk. Start with Windows startup/ACL/DPAPI/secret stores and packaging; test only disposable data. Never alter real user ACLs recursively, delete vaults or weaken security checks.
4. Follow the audit matrix sequentially. Reproduce before fixing; add regression tests; use local Git, Ruff, mypy and unittest first. Avoid speculative refactors and broad feature work during a maintenance audit.
5. Use installed Skills selectively: Ponytail for minimal patches; Superpowers for difficult debugging/TDD; Graphify local AST for blast radius; Context7 for unfamiliar APIs; UI/UX skills only where the UI scope requires them. `DESIGN.md` and native Qt constraints take precedence.
6. Check SonarCloud Quality Gate for relevant PR/release acceptance. If unavailable, mark BLOCKED and continue other valid checks; do not disable or weaken the gate. Do not upload source or secrets to external services without approval.
7. Antigravity built-in Orchestrator is the default orchestration layer. Do not spawn Croli, Swarm, nested orchestrators or independent subagents unless the owner explicitly authorizes them.
8. Run targeted checks during work and the required full CI-equivalent gates at the appropriate acceptance boundary. Separate mock/selftest from real launch, upgrade, device and external-network tests. Mark unexecuted checks NOT_RUN and inaccessible checks BLOCKED.
9. Update `PROGRESS.md`, relevant documentation and this findings ledger with exact evidence, changed files, residual risk and next action. Review the complete diff. No commit/push/merge/release, real DNS/ACL/SSH changes or N08 start without explicit owner approval.

## Current baseline

Latest public release: v1.2.2, commit `ecb4840b2bfaf5be8e92b343510723a6b4f3d250`. N00–N07D complete. Stage A post-release maintenance is current; N08–N11 require separate owner authorization, N12 is cancelled, N13 is final hardening. Updater trust and release details are in `docs/auto-update.md`, `docs/offline-release.md` and `docs/releases/v1.2.2-*.md`.
