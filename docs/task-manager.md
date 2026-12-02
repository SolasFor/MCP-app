# Task Manager (`v0.9.3`)

MCP-app provides a durable background **Task Manager** built on SQLite (`WAL`), encrypted task payload specs, bounded disk output spooling, and per-client fail-closed authorization.

## Architecture & Module Layout

- [`backend/tasks/models.py`](file:///d:/Coding/MCP%20App/backend/tasks/models.py) — `TaskSpec`, `TaskRecord`, terminal/active lifecycle states (`queued`, `running`, `succeeded`, `failed`, `cancelled`, `interrupted`), redacted public summaries, and MCP Tasks protocol mapping (`to_mcp_task_dict()`).
- [`backend/tasks/store.py`](file:///d:/Coding/MCP%20App/backend/tasks/store.py) — durable `tasks.sqlite3` store with DPAPI (Windows) / POSIX `0600` key-wrapped Fernet encryption for task payloads (`spec_encrypted`), atomic `(owner_client_id, idempotency_key)` deduplication, priority & concurrency-quota dispatch (`pop_next_runnable`), restart `interrupted` recovery, and bounded retention cleanup (`enforce_retention`).
- [`backend/tasks/manager.py`](file:///d:/Coding/MCP%20App/backend/tasks/manager.py) — background async dispatcher detached from HTTP request lifetimes, live pre-dispatch permission recheck, process-tree cancellation (`ProcessRunner.cancel_run`), redacted `result.json` artifacts, and strict `owner_client_id` isolation.
- [`backend/server.py`](file:///d:/Coding/MCP%20App/backend/server.py) — 8 OAuth execution tools (`task_start`, `task_status`, `task_list`, `task_output`, `task_result`, `task_cancel`, `task_restart`, `task_artifacts`) registered alongside existing synchronous `oauth_windows_command` and `oauth_ssh_command`.
- [`app/ui/pages/tasks_page.py`](file:///d:/Coding/MCP%20App/app/ui/pages/tasks_page.py) & [`app/ui/tray.py`](file:///d:/Coding/MCP%20App/app/ui/tray.py) — Active/Queue/History table, redacted output & artifact viewers, Cancel/Restart controls, honest unknown progress (`—` unless known), and system tray completion notifications.

## MCP Tasks Protocol Compatibility

- `TaskRecord.to_mcp_task_dict()` aligns task status states (`working` / `completed` / `failed` / `cancelled`) and ISO timestamps with the `mcp==2.3.0` Tasks schema (`mcp.types.Task`), exposed alongside stable custom `task_*` tools so all MCP clients—even those without experimental `tasks/*` client capabilities—work reliably.

## Validation, Timeouts & Structured Errors (`v1.0.1`)

- `task_start(..., timeout: int | None = None)` resolves its default timeout dynamically from the caller's active profile (`15s` Windows / `12s` SSH in `allowlist`; `60s` in `full`) instead of failing `allowlist` calls with a hardcoded `60s` default. Explicit out-of-range timeouts continue to fail closed cleanly.
- All 8 `task_*` tools return structured `CallToolResult(is_error=True, structured_content=...)` errors with 13 documented `TASK_*` error codes (`backend/tasks/errors.py`), explicit `category` (including `idempotency_conflict` when `idempotency_key` is reused with a different `TaskSpec`, and `timeout_queue` on concurrency slot wait timeout), secret/path redaction, `TASK_NOT_FOUND` masking for cross-client task IDs, and redacted diagnostics in `tasks.log` / `errors.log`.
- Built-in tool authorization skips upstream `GatewayRouter` sync (`backend/tool_permissions.py`), `TaskStore` initializes `WAL` once at schema migration + `busy_timeout=10000`, and `TaskManager`/`ProcessRunner`/`server.py` `task_*` handlers offload blocking SQLite/spool/process-termination work to `asyncio.to_thread()` so long tasks do not stall concurrent MCP tool calls. SSH execution enforces explicit `connect_timeout` and periodic `channel.settimeout(1.0)` cancellation checks.
- Queue ordering and non-blocking `submit()`/`restart()` (Stage A2.2): `TaskManager(..., auto_start=True)` persists the task in SQLite via `asyncio.to_thread(self.store.create_task, ...)` before starting/waking the dispatcher (`ensure_started()` / `_wake()`). Priority (`ORDER BY q.priority DESC, q.created_at ASC, q.task_id ASC` in `TaskStore.pop_next_runnable()`) orders queued tasks that are present in the queue at the moment the dispatcher selects the next runnable task; an already running or atomically claimed task is never preempted by a subsequent higher-priority task. With `auto_start=True`, the first submitted task may begin executing before the next `submit()` call finishes; tests verifying priority ordering across a pre-populated queue use `TaskManager(..., auto_start=False)` and call `ensure_started()` after submitting tasks.
- Inactive tasks (`succeeded`, `failed`, `cancelled`, `interrupted`) can be deleted individually or purged in batches (`>7d`, `>30d`, `>90d`, all inactive) from `TasksPage` / `TaskManager` / `TaskStore`; active, cancelling, or live worker tasks are never deleted, and cleanup strictly targets internal `spool` and `artifacts` subdirectories.

## Security & Operational Boundaries

1. **Per-Client Ownership**: Every `task_status`, `task_list`, `task_output`, `task_result`, `task_cancel`, `task_restart`, and `task_artifacts` call checks `owner_client_id == caller_client_id`. Cross-client access fails closed.
2. **Pre-Dispatch Permission Recheck**: Permissions, emergency stop, and allowlists are re-verified after queue dequeue immediately before spawning a subprocess or SSH session.
3. **No Secret Leakage**: Command specs are encrypted at rest inside `tasks.sqlite3`; metadata titles, output pages, `result.json`, and exported artifacts pass through `SecretRedactor`.
4. **Honest Reboot Behavior**: Background tasks continue across HTTP client disconnects, but **do not continue after host OS shutdown or backend process termination**. On restart, `recover_interrupted()` marks unfinished tasks as `interrupted` without auto-restarting non-idempotent commands.
