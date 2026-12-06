> **Историческая документация (v0.9.9 / N01) и статус удаления.** Прежняя подсистема автоматизации (`backend/automation/`, `AutomationScheduler`, `ScheduleDialog`, `MCP Playground`, `StagedUpdater`, `app/ui/automation_tools.py`) **полностью удалена**. Активные компоненты вынесены в:
> - `backend/monitoring.py` (`MetricsRegistry`, `SystemMetricsSampler`, `collect_system_snapshot`, `export_redacted_diagnostics`, `filter_audit_entries`, `prune_audit_file`)
> - `backend/backup.py` (`BackupManager`)
> - `backend/admin_api.py` (`SecurityRevisionConflictError`, `build_admin_app`, активные маршруты серверов/воркспейсов/Security Center/Telemetry и безусловные auth-first заглушки `HTTP 410 automation_retired` на устаревших путях)
> Исторические файлы пользователя на диске (`automation/schedules.json`, `history.json`, `.automation.lock`) и контракты `app/updater/` не удаляются. Текущие правила обновлений: [docs/auto-update.md](auto-update.md); актуальные пользовательские сценарии: [README.md](../README.md).

# Automation, Monitoring, MCP Playground, Backup & Staged Updater (`v0.9.9`)

Stage 11 adds deterministic automation, runtime telemetry, a localhost-only Admin REST API, a live MCP Playground, schema-versioned configuration backup/restore, a staged updater, and headless startup (`--headless`).

## 1. Automation Scheduler (`backend/automation/scheduler.py`)

- **Triggers**: 5-field cron (`minute hour day month weekday`), fixed interval (`>= 5s`), application `startup`, and named internal `event` triggers.
- **Timezone & DST**: Supports `UTC`, `local`, fixed `+HH:MM` offsets, and IANA `ZoneInfo` names (with graceful UTC fallback if minimal environments omit `tzdata`), walking UTC minutes through local DST transitions.
- **Misfire & Concurrency Policies**:
  - `misfire_policy`: `skip` (advance to next slot and log `skipped_misfire`), `coalesce`, or `run_once`.
  - `concurrency_policy`: `forbid` (skips overlapping run as `skipped_concurrency`) or `allow`.
  - **Idempotency**: Deduplicates repeated slots/events by `schedule_id:idempotency_key:slot_tag`.
- **Safe-only Retries**: Schedules with `safe_retry=False` **refuse** automatic retries (`max_retries > 0`). Only explicitly safe schedules may retry up to 3 times.
- **Live Permission Recheck & Revoke**: Before each execution attempt (initial run and each retry), `AutomationScheduler` runs `permission_checker(spec)` against OAuth approvals and Emergency Stop. Revoked or unauthorized schedules automatically transition to `enabled=False` (`paused_revoked`) with a local notification.
- **No Fake Execution & Schema v2 Approval Guard**: Without an `executor`/`async_executor`, execution fails closed (`status="failed"`, never `"succeeded"`). Legacy `version < 2` schedule files are automatically paused on load (`live_execution_approved=False`) until explicitly approved/re-enabled by the owner.
- **Native Async Backend Lifecycle & Cross-Process Locking**: In `backend/server.py`, `AUTOMATION_SCHEDULER` executes directly on the server's active asyncio event loop (sharing the loop with `GATEWAY_ROUTER` and `mcp`), starts/stops cleanly inside the FastAPI/Starlette lifespan (`startup`, `interval`, `cron`, and `event`), and synchronizes `schedules.json`/`history.json` under `.automation.lock`.
- **Mutation Guard**: Creating, enabling, or deleting schedules programmatically requires `actor_id="owner"` or `actor_profile="full"`.

## 2. Monitoring, Audit Viewer & Diagnostics (`backend/automation/monitoring.py`)

- `MetricsRegistry` tracks total requests, error counts, and per-tool call counts, error counts, average latency (ms), and p95 latency (ms).
- `collect_system_snapshot` gathers host CPU/RAM/disk usage (`psutil`), MCP telemetry, OAuth client summaries, tunnel status, gateway count, and scheduler counts.
- `filter_audit_entries` & `prune_audit_file` provide case-insensitive audit filtering and atomic log retention trimming.
- `export_redacted_diagnostics` outputs a `schema_version=1` JSON diagnostic bundle with all tokens and registered secrets scrubbed via `SecretRedactor`.

## 3. Localhost-Only Admin REST API (`backend/automation/admin_api.py`)

`build_local_admin_app()` in `backend/server.py` exposes local administrative routes strictly separate from the public `/mcp` Starlette app:

- `GET /api/v1/monitoring` (`admin:read`)
- `GET /api/v1/schedules` (`admin:read`, includes recent `history`)
- `GET /api/v1/schedules/history` (`admin:read`)
- `POST /api/v1/schedules` (`admin:write`)
- `POST /api/v1/schedules/{schedule_id}/enabled` (`admin:write`)
- `POST /api/v1/schedules/{schedule_id}/run` (`admin:write`)
- `DELETE /api/v1/schedules/{schedule_id}` (`admin:write`)
- `POST /api/v1/events` (`admin:write`)
- `GET /api/v1/diagnostics/export` (`admin:read`)

Security enforcement:
- Strictly loopback `Host` (`127.0.0.1`, `localhost`, `::1`, `[::1]`) and loopback client IP (`127.0.0.1`, `::1`, `localhost`).
- Rejects tunnel forwarding headers (`Cf-Ray`, `Cf-Connecting-Ip`, `X-Forwarded-For`, `X-Forwarded-Host`, `Ngrok-Trace-Id`, `Tailscale-User-Login`) with HTTP `403`.
- Constant-time (`hmac.compare_digest`) scoped bearer/`X-MCP-Admin-Token` authentication (`401` missing/invalid, `403` insufficient scope).
- Never mounted onto public Cloudflare / ngrok / Tailscale / OpenAI endpoints.

## 4. MCP Playground (`GatewayPage` & `backend/server.py:invoke_playground_tool`)

- Расположен компактно во вкладке инспектора `MCP Playground` на странице **Gateway** (`app/ui/pages/gateway_page.py`, локальный безопасный раннер `run_local_playground_call` в `app/ui/automation_tools.py`).
- **LIVE EXECUTION WARNING**: The Playground executes tools against real local stores/endpoints inside the selected profile (`safe`, `allowlist`, `full`), never mocked success. Avoid running mutating commands against production files without backups.
- Supports testing both **allowed** calls (e.g., `server_info` under `safe`, `device_list` under `allowlist`) and **denied** calls (e.g., `oauth_windows_command` under `safe`).
- Ephemeral OAuth test principals created for full backend Playground tests are immediately revoked in a `finally:` block.

## 5. Перенесённый UI в N06B и единый жизненный цикл (`UpdateUiController`)

- Отдельная вкладка боковой панели «Автоматизация» удалена (`NAV_SPECS`: `11` разделов; legacy page ID `"automation"` безопасно перенаправляется в `"settings"`).
- **Настройки (`SettingsPage`)**: плоские hairline-секции **«Обновления»** (текущая/доступная версии, проверка, загрузка, прогресс/отмена, перезапуск и установка, автонастройки, changelog, blocked-состояния и неизменный trust gate `N02`) и **«Резервные копии»** (существующие создание и восстановление ZIP без расширения функциональности). Единственный экземпляр `UpdateManager` и startup auto-check живут в `UpdateUiController` (`app/ui/update_controller.py`) на уровне `MainWindow` независимо от открытия «Настроек».
- **Задачи (`TasksPage`)**: вкладка «Расписание», `ScheduleDialog` (`app/ui/automation_tools.py`) и вкладка «История запусков» поверх `LocalAdminClient` / offline-фасада `AutomationScheduler`.
- **Журналы (`LogsPage`)**: вкладка «Мониторинг и аудит» (снимок `/api/v1/monitoring` или `collect_system_snapshot`, фильтр аудита и экспорт redacted diagnostics JSON) при сохранении чистого заголовка и панели инструментов `LogViewerWidget`.
- **Gateway (`GatewayPage`)**: компактная вкладка инспектора `MCP Playground`.

## 5. Redacted Backup/Restore & Staged Updater (`backend/automation/backup_updater.py`)

- `BackupManager` exports versioned (`schema_version = 1`) configuration ZIPs with SHA-256 manifest verification and a pre-restore rollback snapshot (`.pre_restore_backup.zip`).
- Secrets (`secrets/`, `oauth/`, `token.json`, `secrets.key`, `secrets.vault.enc`) are **excluded by default**.
- **DPAPI Non-Portability**: Windows DPAPI-protected keys and vaults are bound to the originating Windows user and machine and **cannot** be decrypted on another PC or user account.
- Zip-slip path traversal, symlink entries, oversized payloads, and SHA-256 mismatches are rejected fail-closed; restore errors roll back atomically from `.pre_restore_backup.zip`.
- Historical v0.9.9 implementation note: `StagedUpdater` parsed GitHub Release metadata and kept `auto_install_enabled = False` at that time. This legacy component is not the production updater shipped in v1.2.2. Current production Ed25519 trust, staging, rollback and release policy are documented in [docs/auto-update.md](auto-update.md).

## 6. Headless Mode & Windows Service Session 0 Separation

- `python main.py --headless` / `MCPApp.exe --headless` runs the MCP backend without Qt/GUI.
- **Session 0 Isolation**: If deployed as a background Windows Service (`--headless`), **Computer Use (`desktop_*`)** cannot capture or control an interactive desktop (`WinSta0\Default`) from Session 0 and must run via a separate interactive user-session agent. MCP-app never modifies existing system services automatically without explicit owner action.
