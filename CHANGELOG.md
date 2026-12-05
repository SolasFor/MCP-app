# Changelog

## [1.2.4] - Release candidate (dev)
- Added opt-in Extension SDK 1.3 (`api_version: "1.3"`) with trusted `app.caller_context` (`client_id`, `profile`, `scope` bound to OAuth issuer/resource), pre-IPC caller revalidation, and `initialize` API version handshake enforcement while preserving SDK 1.0–1.2 compatibility.
- Added contextual worker lifecycle enforcement and periodic reconciliation stopping opt-in workers on permission edits, client revocation, profile changes, temporary grant expiry/revocation, `extension_call_tool` denial, emergency stop, and declared secret updates.
- Hardened `ExtensionProcessHost` with anonymous Windows Job Objects (preventing cross-manager name collisions) and non-blocking `stop()` waking hung RPC calls immediately.
- Added owner-local `ExtensionSecretsDialog` (`Extensions -> Secrets…`, RU/EN) backed by DPAPI `SecretStore` without adding any remote MCP secret read/write tools; wired `ExtensionsPage.secrets_changed` redactor refresh in `MainWindow` and aligned default `ExtensionStore` secret vault path to `<root>/secrets`.
- Hardened cross-process secret change detection using vault/key content SHA-256 stamps (catching same-length edits and restarting both SDK 1.3 and legacy SDK 1.0–1.2 workers without spawning duplicate workers in the GUI manager).
- Fixed JSON-safe secret redaction on extension tool results and enforced fail-closed v2 allowlist downgrade in `update_zip` when a legacy unrestricted extension lowers `min_profile` from `full` or introduces new tools.
- Made MCP Gateway inline tool switches interactive in `GatewayPage` backed by `UpstreamServerProfile` (`allowed_tools`/`denied_tools`) and `GatewayConfigStore`, with safe all-tools-off lockdown (never falling back to allow-all on rediscovery), live cross-process disk reload, `tools/list_changed` notifications, post-connect pre-dispatch re-authorization, dialog synchronization, and save-error rollback while preserving per-client restrictions and server approval/enabled states.
- Added owner-local extension settings (`OwnerSettingSpec`, `ExtensionManager.get_owner_settings`/`set_owner_setting`, `ExtensionOwnerSettingsDialog` in `ExtensionsPage`) writing atomically with `restrict_acl=True` to extension `owner-config.json`, hiding `owner_settings` from remote OAuth client views, preserving independent `opencode.profiles.isolated` and `opencode.profiles.existing` configurations without overwriting either profile or widening permissions, migrating legacy flat `owner-config.json` files cleanly, and immediately stopping active workers on mode switch.
- Added UI typography customization in `Settings -> Appearance` (`Settings.ui_font_family`, `mono_font_family`, `ui_font_size` `11–18 px`, `ThemeManager.set_typography`, live preview, reset button, QSS-safe family sanitization, and reactive mono viewer updates across Gateway, Logs, Servers, Tasks, and Workspaces).
- Fixed a cancel-during-spawn race in `ProcessRunner.run_command`/`cancel_run` and `WorkspaceManager._watch_cancel_requests` (`test_n03_06b_workspace_task_cancel_during_spawn_race_never_drops`).
- Added Stage N08 monitoring & HomePage telemetry: bounded `MetricsRegistry` (`instance_id`, monotonic uptime, P95 latency, 5s request/error series, LRU client activity) and `SystemMetricsSampler` (`host`/`process` CPU, RAM, disk); owner-only loopback `GET /api/v1/telemetry/snapshot` (keeping `/api/v1/monitoring` at `HTTP 410 automation_retired`); strict active vs registered OAuth client tracking with immediate eviction on revoke/emergency stop; read-only `TaskStore` and `GatewayRouter` status summaries; and native PyQt6 `HomePage` `MetricLoadBar`, `QPainter` `ActivityChartWidget`, and gated single-flight `HomeTelemetryController` with honest `stopped`/`starting`/`stale`/`live` states across RU/EN, themes, DPI, and custom fonts.
- Prepared `rc-windows.yml`, `tools/accept_signed_update.py` (`1.2.3 -> 1.2.4`), and `v1.2.4-updater-acceptance.md` for Windows CI, Inno Setup 6, and signed updater acceptance.
- Added interactive global tool switches and atomic `Enable all` / `Disable all` controls with live enabled counters in `ExtensionsPage` (backed by `InstalledExtension.disabled_tools`, `ExtensionManager.set_tool_enabled` / `set_all_tools_enabled`, independent enforcement across `Allowlist`/`Full Access`/owner calls, remote client filtering without leaking `disabled_tools`, cross-process SDK 1.3 worker stop, preservation across `update_zip`/`rollback`, and save-error rollback) and `GatewayPage` (`UpstreamServerProfile.with_all_tools_permission`, `GatewayConfigStore.set_all_tools_enabled`), replacing permanently expanded policy callout boxes with compact header info-tooltip icons.
- Audited all 73 built-in MCP tools (`docs/mcp-tools-audit.md` + missing legacy docstrings in `backend/server.py`) without altering schemas/names, synchronized RU/EN descriptions (`tool.desc.*`, `BUILTIN_TOOL_DESCRIPTIONS`) and added the localized `Purpose` / `Назначение` column in `SecurityPage.tools_table`.
- Added UI and monospace font style/weight customization (`Settings.ui_font_style`, `Settings.mono_font_style`, dynamic `QFontDatabase.styles` refresh on font family change, preserved heading hierarchy, live preview, and reset) in `Settings -> Appearance`.
- Redesigned the centralized `ToastManager` / `SilentNotificationPopup` (`app/ui/components/toast.py`, `app/ui/theme.py`) around neutral theme cards with 5 variants (`success`, `info`, `warning`, `error`, `progress`), `QPainter` countdown/progress bars, hover pause, error `Details` action -> `Logs`, deduplication and `toast_id` coalescing, wired previously disconnected `DevicesPage`/`ExtensionsPage` and manual `app_update` progress toasts in `MainWindow`/`SettingsPage`, and removed duplicate modal warnings on tool switch errors.
- Simplified `ExtensionPermissionsDialog` into a focused `Client Access` (`Доступ клиентов`) multi-client selector, moved extension manifest capabilities (`granted_permissions`) to an interactive `Permissions` (`Разрешения`) detail tab backed by `ExtensionManager.set_capabilities`, and unified backend enforcement under `EXTENSION_POLICY_UNIFIED = 3` with automatic non-widening `v1`/`v2` -> `v3` migration on load (`disabled_tools` blocks both owner and remote callers while client access grants determine permitted OAuth clients).
- Silenced routine success toasts on single and bulk tool switches in both `ExtensionsPage` and `GatewayPage` while preserving rollback and error toasts; fixed `SelectionSummary` `FlowLayout` action button sizing and `UI && status` tab label escaping.
- Added OS-locale-aware `LANG_SYSTEM` (`Системный`) language mode (`app.ui.i18n.detect_os_language`, `SettingsPage`, `MainWindow`) and live reactive localization for extension/gateway tool descriptions (official `extensions_official/*/manifest.json` metadata, 18 `acp_connector` tool descriptions, `UpstreamToolEntry.descriptions`, and local `%APPDATA%/MCPApp/localization/tool_descriptions.json` overrides with safe fallback and zero network calls), keeping technical tool names and MCP schemas untranslated.
- Added conservative non-widening migration for legacy `v1` (including `raw_access_mode="full"`), `v2`, missing, and unknown/future `policy_version` records into `v3`, and preserved off-manifest `disabled_tools` across `update_zip`, `rollback`, `set_tool_enabled`, and `set_all_tools_enabled`.
- Updated `tools/collect_distribution_notices.py` and `tools/native_distribution_provenance.py` with an optional `--dist` target argument for staged candidate verification.
- Preserved existing OAuth clients, tokens, permissions, settings, and data migrations.

## [1.2.3] - Release candidate
- Stabilize Cloudflare transport health, bounded recovery and connection status.
- Improve task timeouts, cancellation, idempotency, execution errors and SQLite queue handling.
- Add interactive extension permissions, safe ZIP preview and simplified installation.
- Unify Workspace and Gateway dialogs; preserve AI-client and JSON import with validation and explicit approval.
- Isolate temporary OAuth credentials, prevent hidden credential transmission and handle cancellation/rollback.
- Improve theme-switch responsiveness and adaptive terminal layout; suppress routine repeated 401 and healthy DNS messages in the visible journal while retaining persisted diagnostics.
- Preserve signed manual updates, owner tokens, existing permissions and settings.

## [1.2.2] - 2026-12-01
- Introduced the production Ed25519-only updater trust root and canonical, expiring schema-v2 manifests with signature, key-validity/revocation, SHA-256/size and anti-downgrade checks.
- Added signed exact-source Portable verification for Installed/Portable update rollback and an out-of-tree recovery helper; unsigned manifests and packages cannot authorize installation.
- Added offline owner approval bound to the exact successful CI artifact and a protected verify/publish release workflow; CI candidate builds do not publish releases.
- Added authenticated manifest-only refresh with immutable binary/SBOM verification and failure recovery.
- Kept update checks and downloads explicit and manual; the first migration from v1.2.1 to v1.2.2 requires manual installation.
- Corrected the sidebar collapse control alignment in the shared top bar.

## [1.2.1] - 2026-11-30 (Updater status hotfix)
- Separate informational GitHub release version discovery from signed-manifest installation authority.
- Show current, newer/manual, and ahead-of-release states; localize check failures and signing-disabled reason in RU/EN.
- Link to the official release page; disable auto-install without trust. No unsigned staging or installation; production keys and rollback gates unchanged.

## [1.2.0] - 2026-11-30 (Compact UI and secure connection management)
- N06/N06B: unified navigation, tasks, workspaces, updates and backups; retired legacy automation UI and schedules.
- N07: bounded connection recovery, current endpoint display and OAuth issuer isolation.
- N07A-D: compact reference-based PyQt6 interface, RU/EN and Dark/Light/System, redesigned management pages and permissions.
- Session-only terminal journal; persistent logs and security audit retained. Independent Windows/application service startup preferences.
- MCP Gateway import from Antigravity client configurations; existing review and disabled-by-default import.
- Project license selected by owner: GPL-3.0-only. Distribution notices and corresponding-source review are part of the release gate.
- Manual installation only until production updater trust and rollback requirements are met. Requires the separately installed official Microsoft Visual C++ Redistributable x64 v14.44 or newer.

## [1.1.0] - 2026-11-28 (Workspaces and secure SSH onboarding)
- N01: lifecycle and scheduler fixes.
- N02: staged updater; production auto-install and boot recovery remain blocked.
- N03: unified Server Manager inside Workspaces.
- N04: bounded read-only discovery, manifest drift and exact preview approval.
- N05: secure SSH onboarding, opt-in discovery, deny-by-default and unified legacy trust.
- Manual installation only; no trusted publisher signature. See docs/releases/v1.1.0.md.

## [1.0.2] - 2026-11-27 (Compact management UI and contextual guides)
- Connections: provider-specific Configure / Diagnose / Instructions context menus; aligned transport rows and compact owner-token controls.
- Logs: unified search/source/level panel, compact actions, separate counters and no direct export button; persistent logs and protected audit remain.
- Servers, Workspaces, Tasks, Gateway and Extensions: shared compact management layouts with resizable list/inspector areas and translated detail tabs.
- Devices and Extensions: compact action buttons and localized instruction dialogs replacing long header descriptions; security guidance remains accessible.
- Fixes: standard cursor on provider menu, duplicate detail headings after language changes; regression tests for RU/EN, context menus and layout.
- Documentation: updated installation/version links, navigation guide and release notes. No new credential-storage migration.

## [1.0.1] - 2026-11-26 (UX Polish, Context Menus, Gateway Onboarding, OAuth Redesign & Task Error Handling)
- **Cursor Audit & Read-Only Surface Cleanup (`app/ui/**`)**:
  - Removed ubiquitous `PointingHandCursor` from button factories, cards, tables, combos, toggles, sliders, nav items, and dialogs, leaving the pointer strictly on genuine hyperlinks (`#Link` / `#SubtleLink`), standard arrow cursors on UI controls, I-beam cursors on selectable/editable text, and splitters on resize handles. No global override cursor is used.
  - Removed misleading hover border feedback on read-only logs and non-editable inputs (`#CopyField`, `#Log`, read-only `QPlainTextEdit`).
- **Wheel-Safe Spinboxes (`app/ui/components/safe_spin.py`)**:
  - Added `SafeSpinBox` and `SafeDoubleSpinBox` ignoring mouse wheel events even when focused (while preserving up/down step buttons and arrow keys) and replaced all spinboxes across `ServersPage`, `DevicesPage`, `AutomationPage`, `SettingsPage`, `ProxyPage`, and `AddMcpServerWizard`.
- **AI Clients Table Alignment (`app/ui/pages/clients_page.py`, `app/ui/oauth_clients_dialog.py`, `app/ui/components/table.py`, `app/ui/theme.py`)**:
  - Added `TableCellCombo` + centered `QComboBox#TableCombo` QSS with font-metrics/DPI-aware row heights (`>= 38 px`) and column widths so inline access-scenario selectors stay vertically/horizontally centered without clipping across 100%–200% Windows scaling and RU/EN switches, while preserving wheel protection and instant live OAuth permission updates.
- **Unified Context Menus & Inactive Task Purge (`app/ui/components/context_menu.py`, `app/ui/pages/*`, `backend/tasks/{store,manager}.py`, `backend/process_runner.py`)**:
  - Added reusable Dark/Light RU/EN `AppContextMenu` + screen-clamped `⋯` row buttons and right-click menus bound specifically to the target row across `ClientsPage` (removing toolbar `revoke_button`, keeping confirmation), `TasksPage`, `GatewayPage`, `ServersPage`, `WorkspacesPage`, `DevicesPage`, `ExtensionsPage`, and `AutomationPage`.
  - Added transactional `TaskStore.delete_inactive_tasks` and `TaskManager.delete_inactive_task` / `purge_inactive_tasks` (7d / 30d / 90d / all inactive) strictly limited to terminal states (`succeeded`, `failed`, `cancelled`, `interrupted`), refusing active/cancelling/live tasks and cleaning only owned internal `spool`/`artifacts` directories while preserving user files and `mcp_execution_audit.jsonl`.
- **Automated MCP Gateway Onboarding (`backend/gateway/{templates,client_configs,discovery}.py`, `app/ui/gateway_add_wizard.py`, `app/ui/pages/gateway_page.py`)**:
  - Added guided 6-mode `AddMcpServerWizard`: 7-category verified template catalog, URL probe (`Streamable HTTP` + legacy `SSE`), upstream OAuth PKCE (`OAuthClientProvider` + encrypted `SecretStore`), JSON/file import, local AI-client auto-discovery (Claude Desktop/Code, Cursor, VS Code, Codex TOML with duplicate detection), and explicit STDIO runtime inspection without auto-execution; updated `discovery.py` metadata extraction for `mcp==2.3.0` (`server_info`/`protocol_version` with camelCase fallback).
- **Owner Token Flexibility & OAuth Consent Redesign (`app/core/token_store.py`, `app/core/service_manager.py`, `backend/oauth_provider.py`, `backend/server.py`)**:
  - Removed arbitrary length/charset/`strip()` constraints on owner secrets while keeping HTTP Bearer transport compatibility via separate encrypted `transport_bearer_token()` (`MCP_SECRET_TOKEN`) and exact UTF-8 consent form secret (`MCP_OWNER_SECRET_B64`), preserving leading/trailing spaces on paste.
  - Redesigned `/oauth/consent` and `/authorize` HTML pages with Dark/Light `prefers-color-scheme`, inline crisp SVG icons, RU/EN localization (`MCP_LANGUAGE` + `Accept-Language`), and prominent `full` access risk warnings.
- **Task Manager `task_start` Timeout Fix & Structured MCP Errors (`backend/tasks/errors.py`, `backend/tool_permissions.py`, `backend/server.py`)**:
  - Fixed `task_start` failing by default in `allowlist` (`timeout: int | None = None` now resolves dynamically to `15s` Windows / `12s` SSH in `allowlist`, `60s` in `full`, while still rejecting out-of-range explicit timeouts).
  - Wrapped all 8 `task_*` tools with structured `CallToolResult(is_error=True, structured_content=...)` responses across 13 `TASK_*` error codes, secret/path redaction, non-leaking `TASK_NOT_FOUND` on cross-client lookups, and `tasks.log`/`errors.log` diagnostics.
- **Windows ACL Hardening, Atomic I/O & Non-Destructive Startup Recovery (`app/platform/windows.py`, `app/core/{atomic_io,acl_recovery}.py`, `app/gui.py`, `main.py`, `app/selftest.py`, `packaging/{mcp_app.spec,build.ps1}`)**:
  - Added Win32 `FILE_ATTRIBUTE_REPARSE_POINT` detection (`is_reparse_point`) so `restrict_path_acl` refuses symlinks/junctions while applying protected `TokenUser`-SID DACLs without short `USERNAME` ambiguity or `Everyone` ACEs.
  - Added `atomic_io` (`atomic_write_bytes`/`atomic_write_text` with PID+TID temp names, `fsync`, transient Win32 sharing-violation retries, guaranteed `.tmp` cleanup on `ENOSPC`, and `try_init_private_dir`) across all config, secret, tunnel, and module stores.
  - Added bounded `diagnose_data_acls` and owner-confirmed `repair_data_acls` / `--repair-acl` (strictly scoped to `OWNER == TokenUser` SID, preserving DPAPI keys, encrypted vaults, `token.json`, and SQLite DBs), early GUI startup recovery prompt, `--selftest` ACL+SecretStore verification, explicit `pywin32` `hiddenimports`, and space-safe `-Python` path handling in `packaging/build.ps1`.
- **Persistent `MCP Owner Token` & Granular Per-Client Permissions (`app/core/{token_store,service_manager}.py`, `app/backend_entry.py`, `backend/{oauth_store,oauth_execution,oauth_provider,tool_registry}.py`, `backend/desktop/{models,manager}.py`, `app/ui/{oauth_execution_dialogs,main_window,pages/clients_page}.py`)**:
  - Added `TokenLoadStatus` / `TokenStorageError` so unreadable/locked `token.json` or DPAPI vaults never silently regenerate or overwrite an existing `MCP Owner Token` in GUI or `--headless` mode, blocking `preflight()` with actionable `--repair-acl` guidance and auto-recovering once readable.
  - Added per-client MCP tool policies (`exec_client_policies`: `denied_tools`, `allowed_tools_only`, keeping `OAuthStore.SCHEMA_VERSION == 3`), per-client Computer Use overrides (`DesktopPolicy.client_overrides`: `inherit`/`disabled`/`view`/`control`), RFC 6749 / CIMD URL `client_id` validation, cross-issuer default profile/allowlist synchronization without overwriting explicit client rules, `latest_persistent_resource_url` lookup, and `ClientPermissionsDialog` on `ClientsPage`.
- **Security Policy, Gateway Redirect Guard, Resource Cleanup, Tailscale Caching & Dialog Localization (`backend/security_policy.py`, `backend/gateway/{upstream_client,router}.py`, `backend/extensions/runtime.py`, `app/core/tunnels/tailscale.py`, `app/ui/components/silent_dialog.py`)**:
  - Fixed `workspace_path` NUL-byte check (`"\x00"`), NTFS alternate data streams (`:`), and Windows reserved device stems (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
  - Added `httpx` redirect validation in `UpstreamClient` re-checking `validate_upstream_url` on `3xx` targets (blocking SSRF redirects to loopback/private/link-local/metadata IPs) and rejecting cross-origin redirects when upstream credentials/secret headers are configured.
  - Closed leaked pipes/reader threads on crashed extension worker restarts and `initialize` RPC timeouts, cached `tailscale status --json` (`30s` TTL) to avoid UI thread stalls, localized `SilentMessageBox` standard buttons (`RU`/`EN`), and isolated `APPDATA`/`LOCALAPPDATA`/`OAuthStore` in GUI and integration tests.

## [1.0.0] - 2026-11-26 (Stage 12: Stable Release, Acceptance Fixes & Minimalist UI Redesign)
- **Minimalist Compact Desktop UI Redesign (`DESIGN.md`, `app/ui/**`)**:
  - Redesigned the full desktop interface in a compact Linear/Raycast/Docker Desktop graphite aesthetic (`#151617` dark / `#F7F8F9` light, `960×640` default / `800×540` min, `184 px` / `52 px` sidebar), reserving green strictly for primary server Start/Stop controls and live running indicators while switching secondary actions to neutral graphite.
  - Replaced nested and parameter-level cards with flat `Section` / `SettingRow` / `Divider` layouts, wrapping `FlowLayout` toolbars across management pages, single-bar `CopyField`, and unified `SilentDialog` styling; removed all decorative animations (`SpotlightFrame`, `ShinyLabel`, `SparkButton`, `reveal`, `StatusDot` pulse halo), preserving only the OS-animation-aware `150 ms OutCubic` `ToggleSwitch` transition.
  - Documented tokens, typography, spacing, and non-regression UI rules in `DESIGN.md`, refreshed `docs/screenshots/`, expanded `tools/capture_ui_screenshots.py` for `1.0–2.0` DPI (`175%` included), and added `tests/integration/test_minimalist_ui_redesign.py` (`break-ui`, responsive sizes, shortcuts, accessibility, and animation guard).
- **Additional UI Fixes (Wave 3 on `fix/v1.0.0-acceptance-fixes`)**:
  - **Security — Computer Use (`app/ui/pages/security_page.py`, `app/ui/components/toggle_switch.py`, `backend/desktop/{models,manager}.py`)**: Removed «Остановить Computer Use» (`Stop Computer Use`) button and its empty layout row while preserving the internal emergency stop (`DesktopPolicyStore.set_emergency_stop`, `ServiceManager.emergency_stop`, conditional `Clear Emergency Stop`). Disabling the master Computer Use `ToggleSwitch` now greys out and locks all dependent toggles (with `allow_secret_typing` additionally requiring `allow_input_control`) while preserving their stored values, immediately disables all Computer Use MCP tools via `ToolRegistry` / `DesktopManager`, and auto-saves silently across restarts. Moved «Сценарий доступа по умолчанию» (`SafeComboBox`) into `SecurityPage` («Политика выполнения команд»).
  - **Logs (`app/ui/pages/logs_page.py`, `app/ui/components/log_viewer.py`)**: Removed the «Экспорт диагностики…» (`Export Diagnostics…`) button from the Logs toolbar and removed the explanatory subtitle `logs.lead` (RU/EN) along with blank spacing, replacing the button with plain redacted text log export (`Экспорт…` / `Export…`) while preserving all log disk persistence, filtering, search, tail paging, copy, clear, open-folder, auto-scroll, and the internal `app/core/diagnostics_bundle.py` module.
  - **Home (`app/ui/pages/home_page.py`, `app/ui/main_window.py`)**: Completely removed the «Доступ и AI-клиенты» card, buttons, explanatory text, spacing, and exclusive signals/slots (`HomePage` now displays Hero Engine + Client Endpoint cleanly; default access policy moved to `SecurityPage` and per-client overrides remain on `ClientsPage`).
- **Release Acceptance Wave 2 Fixes (`fix/v1.0.0-acceptance-fixes`)**:
  - **Windows `_internal` Optimization (kept `onedir`)**: Stripped `opengl32sw.dll`, 97 unused `.qm` locales (keeping `qtbase_ru.qm`/`qtbase_en.qm`), unused Qt image/TLS/platform plugins, duplicate CRT DLLs, and build-only `.dist-info` artifacts while adding explicit `copy_metadata("mcp", "pydantic", "paramiko", "cryptography")` in `packaging/mcp_app.spec`. Reduced `dist/MCPApp/_internal` from `160.37 MB` (`323` files / `72` dirs) to `130.94 MB` (`166` files / `62` dirs, **-29.43 MB / -157 files**) and `MCPApp-1.0.0-portable.zip` from `67.06 MB` (`70,316,210` B) to `55.38 MB` (`58,066,712` B).
  - **Centralized Persistent Logging & Redacted Diagnostics (`app/core/logging_manager.py`, `app/core/diagnostics_bundle.py`)**: Writes structured multi-process-locked logs to `%APPDATA%\MCPApp\logs\` across 15 component files + `.gz` `archive/`, mirrors errors cleanly to `errors.log`, persists unhandled crashes in `crash.log`, preserves protected security audits (`mcp_execution_audit.jsonl`, `desktop_policy_audit.jsonl`), redacts secrets/PKCE/codes/cookies/screenshots even at `DEBUG`, adds `SettingsPage` logging controls, and redesigns `LogsPage` with component/level selectors, error counter, async tail paging, Open Logs Folder, and redacted Diagnostic ZIP export.
  - **Minimal Notifications**: Removed redundant theme-change toast and minimize-to-tray popup while keeping tray minimization, error reporting, and Full Access warnings.
  - **Simplified Providers & Loopback UI Removal**: Removed `Не найден`/`Установлен`/`Доступен`/version/`Loopback` badges and removed `local_only` from selectable UI providers (4 UI providers remain: CF Quick, CF Named, ngrok, Tailscale Funnel; legacy `local_only`/`openai_tunnel` migrate safely to `PROVIDER_NONE`), while preserving internal headless/Admin loopback testing.
  - **Custom Domain Switch Persistence & Dual Mode DomainWizard**: Stopped wiping `public_url`/provider state across switches (`Named -> Quick/ngrok/Tailscale -> Named` + restarts), added DomainWizard mode to connect an existing tunnel via **Cloudflare Tunnel Token** + domain without API Token or DNS edits, added explicit owner MCP Owner Token Paste/manual UX clearly separated from Cloudflare/ngrok credentials, and classified exact domain diagnostics (`agent_missing`, `secret_decrypt_failed`, `domain_not_configured`, `domain_invalid`, `token_missing`, `token_invalid`).
  - **Computer Use `ToggleSwitch` Auto-Save**: Replaced 4 checkboxes with animated theme-aware `ToggleSwitch` controls (`app/ui/components/toggle_switch.py`), removed manual Save button, and applied changes atomically (`DesktopPolicyStore.update`) & live without restart, with silent rollback warnings on I/O errors.
  - **Full Proxy System Overhaul (`app/core/proxy.py`, `app/ui/proxy_page.py`)**: Removed fake default `127.0.0.1:1080`; added `none` (default), `auto` (WinINET/WinHTTP/ENV/PAC/known VPN ports with real protocol+auth+TLS handshake, zero silent direct fallback), and `manual` (`SOCKS5H`/`SOCKS5`/`HTTP CONNECT` + DPAPI credentials) with background diagnostics and honest ngrok (`HTTP_PROXY` only) / Tailscale (direct daemon) handling.
  - **Chromium/Edge OAuth Authorization Fix (`backend/oauth_provider.py`, `backend/server.py`)**: Dynamically scoped CSP `form-action` on `/oauth/consent` GET and 303 redirect responses strictly to `'self'` + that request's validated client `redirect_uri` origin/scheme (fixing Chromium's post-POST 303 redirect CSP block), added canonical Origin + `Sec-Fetch-Site` + CSRF cookie/form validation, inline retry HTML form on incorrect owner token, clear HTML `/authorize` error pages for browser requests, and verified live with Playwright across Chromium, Google Chrome, Microsoft Edge, and Firefox.
- **Release Acceptance Wave 1 Fixes**:
  - Set `allowlist` as first-launch default access profile (configurable before server start, persisted across restarts, inherited by new OAuth contexts/clients while preserving individual profiles and fail-closed `safe` fallbacks).
  - Replaced `QComboBox` with wheel-safe `SafeComboBox` across all pages/dialogs and replaced topbar cycling theme button with a Light/Dark/System `SafeComboBox` synced with `SettingsPage`.
  - Replaced all `QMessageBox` / audible `QSystemTrayIcon.showMessage` calls with silent `SilentDialog` / `SilentMessageBox` / `SilentNotificationPopup` (zero alert sounds without muting Windows).
  - Eliminated ~1s theme-switch freeze (<200ms visible update) via cached toggle PNGs/QSS/palette, one-time style/font init, lazy hidden-page theming, and removing blocking CLI probes from theme updates.
  - Fixed OAuth client reconnect after owner-token rotation (preserve DCR client registration with `approved_at=NULL`, revoke issued tokens and overrides, restart backend without tearing down active tunnel).
  - Completely removed OpenAI Secure MCP Tunnel (`openai_tunnel`) with safe migration to `local_only` and optional owner cleanup of `tunnel/openai_tunnel_api_key` (5 transports remain).
  - Fixed live per-client permissions & live Computer Use `desktop_*` gating (`tools.listChanged=True` + `notifications/tools/list_changed`), enriched `server_info` (`profile`, `computer_use`, `server_mode`), and cleaned Home/Security cards.
- Completed final security review and documented full threat model (`docs/threat-model-v1.md`), honest transport/client compatibility matrix (`docs/compatibility-matrix.md`), upgrade guide (`docs/upgrade-guide.md`), complete MCP tool reference (`docs/tool-reference.md`), and release notes (`docs/releases/v1.0.0.md`).
- Added E2E `v0.8.5 -> v1.0.0` upgrade migration, resilience, mid-flight OAuth revoke, output flood, and tracked-file secret scan tests (`tests/integration/test_release_1_0_0.py`).

## [0.9.9] - 2026-11-25 (Stage 11: Automation & Monitoring)
- Added `backend/automation/` (`scheduler.py`, `monitoring.py`, `admin_api.py`, `backup_updater.py`) with 5-field cron + TZ/DST resolution, misfire/concurrency/idempotency policies, safe-only retries, live permission revoke auto-pause, `MetricsRegistry`, `psutil` snapshots, redacted diagnostics export, audit filtering/pruning, loopback-only scoped Admin REST API rejecting tunnel headers, schema-v1 non-secret `BackupManager` with atomic rollback, and `StagedUpdater` (Ed25519 + SHA-256 verification, auto-install disabled).
- Added `--headless` CLI backend entrypoint and `AutomationPage` (Schedules, Monitoring, live-warned MCP Playground, Backup & Staged Updates), promoted `automation` to primary sidebar, and eliminated redundant Fusion restyle / singleton signal leaks.

## [0.9.8] - 2026-11-25 (Stage 10: Remote Management)
- Added `backend/remote/` with strict `RejectPolicy` `known_hosts`, safe `~/.ssh/config` importer, `SecretStore("ssh")`, canonical SFTP roots & symlink guards, 12 `REMOTE_TOOLS` (`device_*`, `ssh_*`, `sftp_*`, `remote_*`) preserving `oauth_ssh_command`, and `DevicesPage`.

## [0.9.7] - 2026-11-25 (Stage 9: Extensions)
- Added out-of-process JSON-RPC extension runtime (`--run-extension`), manifest & Ed25519/SHA-256 package verifier, 4 official starter extensions + starter template, 6 `extension_*` OAuth tools, and `ExtensionsPage`.

## [0.9.6] - 2026-11-25 (Stage 8: Computer Use)
- Added isolated 64-bit Win32/UIA `backend/desktop/` (`PrintWindow`/`BitBlt` memory-only screenshots, UIA tree/invoke/type/drag/scroll, UAC/locked-desktop/UIPI/password-field guards), 13 `desktop_*` tools, `SecurityPage` opt-in & topbar Emergency Stop.

## [0.9.5] - 2026-11-24 (Stage 7: Workspaces)
- Added `backend/workspaces/` with canonical/junction/ADS/secret path guards, SHA-256 optimistic concurrency, edit rollback history, venv task runner, Git controls, 18 `workspace_*` + `git_*` tools, and `WorkspacesPage`.

## [0.9.4] - 2026-11-24 (Stage 6: Server Manager)
- Added `backend/servers/` with built-in templates, dependency DAGs, port conflict probes, readiness checks, SecretStore env injection, auto-restart backoff, 8 `server_*` tools, and `ServersPage`.

## [0.9.3] - 2026-11-24 (Stage 5: Task Manager)
- Added `backend/tasks/` SQLite task persistence (`SCHEMA_VERSION`), async cancellation, recovery after restart, retention cleanup, 8 `task_*` tools, and `TasksPage`.

## [0.9.2] - 2026-11-24 (Stage 4: MCP Gateway)
- Added `backend/gateway/` multi-upstream router (`stdio`, `Streamable HTTP`, `SSE`), loop-header defense, collision-safe routing, `solidworks_mcp_template`, and `GatewayPage`.

## [0.9.1] - 2026-11-24 (Stage 3: Connection Manager)
- Added `app/core/tunnels/` unifying all 6 transports (Cloudflare Quick, Cloudflare Named, ngrok, Tailscale Funnel, OpenAI Secure MCP Tunnel, Local only), `RouteOwnershipStore`, issuer-transition guards, and `ConnectionsPage`.

## [0.9.0] - 2026-11-24 (Stage 2: UI Redesign)
- Redesigned PyQt6 UI in Linear + Docker Desktop style with Dark/Light/System themes (WCAG AA contrast), live RU/EN i18n, collapsible sidebar (`Ctrl+B`), Command Palette (`Ctrl+K`), Toast notifications, and HiDPI support.

## [0.8.6] - 2026-11-24 (Stage 1: Stability & Security)
- Added Windows Job Objects, DPAPI/Credential Manager `SecretStore`, `ProcessRunner`, bounded `output_stream` with disk spooling, unified `ToolRegistry` (`SCHEMA_VERSION=2`), `?token=` removal, pinned `requirements.lock` + `cloudflared.json`, license check, SBOM, `pip-audit`, and `--selftest`.
