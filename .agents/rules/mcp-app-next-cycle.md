---
trigger: always_on
description: MCP App next-cycle rules and owner-approved scope
---

Read AGENTS.md, ROADMAP.md and PROGRESS.md first. Follow docs/acceptance-criteria.md and docs/antigravity-workflow.md. Current stage is N07; preparation only until explicit owner instruction. Preserve N02 production gates in docs/auto-update.md. Preserve existing Graphify rules, uncommitted files, credentials, OAuth permissions and all public MCP API. Preserve N03 unified runtime and workspace-scoped permissions. Preserve N04 bounded discovery and exact preview binding. N05 SSH host-key verification precedes auth; no AutoAddPolicy; network discovery opt-in and bounded; new devices deny-by-default. N06 uses existing backend policy/registry; owner-only admin, read-only refresh, live revoke, bounded secret-free audit. N07 single recovery lifecycle, bounded retries, stop cancellation, ownership and issuer isolation; no new routes or implicit fallback. No new backup features. No unsigned auto-install; see docs/auto-update.md. Use one selected model/orchestrator, no independent swarm without separate authorization. Do not alter global permissions or publish release without approval. Record actual tests and blockers. Feature-first N06-N12: defer noncritical P2/P3 to docs/deferred-review.md; preserve all gates; fix blocking security, data loss, permission and core-function defects before merge.

## Текущий приоритет
N06A → N06B → N07–N11 → N13. N12 отложен. Активный промт ANTIGRAVITY_PROMPT.md. Сначала аудит docs/technology-reuse.md; реализация после отдельной приёмки. Сохранять backend automation, scheduler, MCP/API, данные, права, существующие бэкапы и lifecycle updater, включая trust gate N02. Не добавлять новые функции бэкапа и не устанавливать неподписанные обновления.
