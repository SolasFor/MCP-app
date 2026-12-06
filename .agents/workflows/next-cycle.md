---
description: Execute one approved MCP App roadmap stage with evidence and review
---

1. Read AGENTS.md, ROADMAP.md, relevant criteria and scope.
2. Verify Git/worktree, stage prerequisites, baseline and owner authorization. Stop after preparation if implementation not explicitly authorized.
3. Select minimal necessary skills/MCP from docs/antigravity-workflow.md. Use read-only discovery and official docs.
4. Plan stage, threat model and negative tests; use dev, with only main and dev permanent. Use a temporary branch/worktree only when necessary and authorized. Preserve unrelated files.
5. Implement only approved stage, tests, migrations and docs. Run focused checks, full CI at gate. N08-N11 feature-first (only after owner authorization; N12 cancelled): defer noncritical P2/P3 to docs/deferred-review.md; do not defer blockers or bypass gates.
6. Record evidence and risks in ROADMAP.md; review diff; create a scoped commit/PR only with explicit owner authorization. Never bypass failed checks.
7. Stop at acceptance/release boundary for independent review. No automatic merge/release without explicit authorization.
