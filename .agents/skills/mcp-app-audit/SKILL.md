---
name: mcp-app-audit
description: Use when the owner requests a full audit, security/stability review, Windows startup/ACL regression, release readiness, or broad maintenance of MCP App. Verify every finding against current code, Git and CI.
---

# MCP App audit

1. Read `AGENTS.md`, `ROADMAP.md`, `docs/maintenance-audit.md` and `docs/acceptance-criteria.md`. Check Git status, branch, HEAD/upstream, worktrees, version, applicable CI and the latest published release. Do not trust historical PASS records as fresh evidence.
2. Work only in the owner-approved branch/worktree. Preserve uncommitted/user data, OAuth clients, tokens, permissions and all public MCP APIs. Do not switch branches silently or delete branches/worktrees.
3. Maintain a P0/P1/P2/P3 findings ledger with file/line, reproduction, impact, minimal fix, test and residual risk. Start with Windows startup/ACL/DPAPI/secret stores and packaging; test only disposable data. Never alter real user ACLs recursively, delete vaults or weaken security checks.
4. Follow the audit matrix sequentially. Reproduce before fixing; add regression tests; use local Git, Ruff, mypy and unittest first. Avoid speculative refactors and broad feature work during a maintenance audit.
5. Use installed Skills selectively: project mcp-app-audit; Graphify for local AST/blast radius; Ponytail for minimal patches; UI/UX Pro Max and Break UI only where UI changes require them; Context7 for unfamiliar APIs. Superpowers is not installed in the checked environment. docs/DESIGN.md and native Qt constraints take precedence.
6. Check SonarCloud Quality Gate for relevant PR/release acceptance. If unavailable, mark BLOCKED and continue other valid checks; do not disable or weaken the gate. Do not upload source or secrets to external services without approval.
7. Antigravity built-in Orchestrator is the default orchestration layer. Do not spawn Croli, Swarm, nested orchestrators or independent subagents unless the owner explicitly authorizes them.
8. Run targeted checks (`tools/verify_local.ps1 -Mode Targeted`) during work and the required full CI-equivalent gates (`tools/verify_local.ps1 -Mode Full`, plus `-Mode Packaging`/`-Mode Updater` when applicable) at the appropriate acceptance boundary. Separate mock/selftest from real launch, upgrade, device and external-network tests. Mark unexecuted checks NOT_RUN and inaccessible checks BLOCKED.
9. Update ROADMAP.md, relevant documentation and this findings ledger with exact evidence, changed files, residual risk and next action. Review the complete diff. For the currently authorized final cycle, commit/push only to dev and create one final PR dev → main after all gates. No merge/tag/release or real DNS/ACL/SSH mutation without additional owner approval.

## Current baseline

Latest public release: v1.2.4. N00–N09 and Stage A3 accepted/merged; current GitHub main/dev and Local dev baseline: b9cc5ef2284f104b00377551166c8d12e94a09ae. N10 + N11 + N13 are explicitly authorized as one integrated final cycle, without separate stage acceptance or intermediate PRs. N12 visual automation is CANCELLED; remove only N12-specific leftovers while preserving tasks, Backup/Updater, Security Admin API, N08 telemetry/metrics, audit/logs, Browser Automation/System Monitor extensions, 410 tombstones, historical schedule data and legacy updater safety checks where needed. Read docs/final-cycle-antigravity.md for CI consolidation 5→3, strict CI evidence, Signer compatibility and owner gates. One final PR dev → main only after local gate and independent acceptance; no merge/release without further permission. Read ROADMAP.md and docs/deferred-review.md for exact status and residual risks.