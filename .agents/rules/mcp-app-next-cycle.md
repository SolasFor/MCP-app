---
trigger: always_on
description: MCP App canonical project instructions
---

Read docs/final-cycle-antigravity.md, root AGENTS.md and ROADMAP.md for current scope, status, security invariants and owner authorization. For UI use docs/DESIGN.md; for updater use docs/auto-update.md and docs/offline-release.md. Historical material in docs/archive/ is not an active task. Current owner authorization: implement N10 + N11 + N13 as one integrated final cycle in dev, without per-stage acceptance or intermediate PRs; after the single final local gate and independent acceptance create one PR dev → main. N12 visual automation is CANCELLED and must not be restored; remove only N12-specific leftovers while preserving shared security, tasks, Backup/Updater, N08 telemetry, audit/logs, browser/system-monitor extensions and historical schedule data. Do not merge, tag or publish a release without additional owner authorization.
