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
7. Use the owner-authorized built-in Antigravity Orchestrator (Neon), with XHigh for complex delegated tasks for E01-E08. Do not spawn Croli, Swarm, nested orchestrators or independent subagents unless the owner explicitly authorizes them.
8. Run targeted checks (`tools/verify_local.ps1 -Mode Targeted`) during work and the required full CI-equivalent gates (`tools/verify_local.ps1 -Mode Full`, plus `-Mode Packaging`/`-Mode Updater` when applicable) at the appropriate acceptance boundary. Separate mock/selftest from real launch, upgrade, device and external-network tests. Mark unexecuted checks NOT_RUN and inaccessible checks BLOCKED.
9. Update ROADMAP.md, relevant documentation and this findings ledger with exact evidence, changed files, residual risk and next action. Review the complete diff. For E01-E08, stop before commit/push/PR until independent acceptance and explicit owner approval. No merge/tag/release or real DNS/ACL/SSH mutation without additional owner approval.

## Current baseline

2026-12-07: PR #64 MERGED, main/dev baseline 0d673cee78eadcaf60c45a9dfe4524cf9b6b5242. Final PR head a6463f4fdae553411fc8e6537f5332e70dd99ac4, CI 47706191926 (all 3 Windows jobs PASS), SonarCloud PASS. N10/N11/N13 completed; N12 CANCELLED. Latest published v1.2.4; intermediate v1.3.0 publication skipped. Separate local portable built from merged commit, selftest and SHA256 PASS; local installer SKIP (ISCC absent). Official Build, production signing/publication and deferred live/physical checks NOT_RUN. E01-E08 PREPARED, implementation NOT_STARTED.
Read docs/e-cycle-antigravity.md. Verify feature preservation, native UI, strict schemas, caller isolation, trust and ACP policies; targeted tests, one final gate, independent review before Git writes. Current cycle authorization supersedes historical wording above.

## Owner-approved Desktop session override (2026-12-07)
For E01-E08 only, the owner explicitly selects the existing MCP App project in Antigravity Desktop, native Orchestrator Gemini 4 Neon XHigh and Turbo (automatic command approvals). Desktop supports XHigh; the CLI orchestrator rejects --effort xhigh. This session permission choice supersedes earlier CLI approval/effort instructions, not the product security requirements. Restrict work to MCP App and ACP Connector dev trees. No unrelated project edits, secrets disclosure, paid Juice generation without consent, Git writes, production configuration, install, signing or release. ACP Connector security policy and MCP App access controls remain unchanged. Native Turbo is not an OS sandbox.
