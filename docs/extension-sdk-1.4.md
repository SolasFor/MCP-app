# MCP App Extension SDK 1.4 – 1.5 Developer Guide

> For **Extension SDK 1.6** (pinnable Extension Navigation, Sidebar page activity indicators, Dynamic Island activity events, and declarative `supported_actions`), see [Extension SDK 1.6 Developer Guide](extension-sdk-1.6.md). SDK `1.0–1.5` extensions remain 100% compatible with MCP App `v1.4.0`.

**Extension SDK 1.4** added native, owner-local **declarative UI** (`ui_pages`, optional opt-in `dashboard_widget`, and typed `owner_settings`), and **SDK 1.5** adds Core integration slots (`contributions`, bounded async `hooks`, owner-approved `service_providers`, `@app.status_provider`, `default_permissions`) plus `ui_schema_version: "1.5"` compact interaction primitives (`compact_header`, `list` with context menus, `output_block` turn history, 2-column cascading `form`, and `ExtensionDeclarativeDialog`) rendered directly by MCP App Core using native PyQt6 widgets and theme tokens — with zero HTML/WebView, zero remote UI execution, and full backward compatibility with SDK `1.0–1.4`.

---

## 1. Architecture & Security Model

1. **Out-of-process IPC:** Extensions run in isolated worker subprocesses (bound to anonymous Windows Job Objects) communicating over newline-delimited JSON-RPC 2.0 on `stdio`.
2. **Strict `owner_local` UI isolation:**
   - Core sends `ui.render`, `ui.action`, and `ui.widget` ONLY from the desktop owner's local UI with `ui_context.origin == "owner_local"` and a derived `owner_scope` hash.
   - `app.caller_context` (used by OAuth MCP tools in SDK `1.3+`) is **never** populated during `ui.*` calls.
   - Remote OAuth callers cannot trigger, read, or inspect declarative UI pages or `owner_settings`.
3. **Fail-closed pre-dispatch checks:**
   - Before every `ui.render`, `ui.action`, and `ui.widget` call, Core verifies under lock that the extension is installed, `enabled=True`, its signing key has not been revoked in `trusted_keys.json` (nor is the trust store corrupt), and every capability listed in `required_permissions` is present in `granted_permissions`.
   - Core checks again after worker startup and drops stale workers immediately when permissions, trust keys, secrets, or profile state change.
4. **Validation & Redaction (`backend/extensions/ui_schema.py`):**
   - Every payload returned by `ui.render`, `ui.action`, or `ui.widget` MUST pass strict allowlist schema validation (`ui_schema_version: "1.4"`).
   - Arbitrary HTML/WebView, JS, URLs (`url`, `href`, `src`), shell/command fields (`command`, `shell`, `python`, `eval`), custom styles/QSS (`style`, `qss`), and dangerous action payloads are rejected fail-closed (`FORBIDDEN_KEYS`).
   - All text fields pass through `SecretRedactor` before rendering.
   - Dangerous forms/actions (`"dangerous": true` or `"variant": "danger"`) require explicit desktop owner confirmation (`SilentMessageBox.question(..., No)` default) and worker-side `confirmed=True`.

---

## 2. Manifest Declarations (`manifest.json`)

To opt in to native declarative UI, set `"api_version": "1.4"` and declare `ui_pages` (and optionally `dashboard_widget` and `owner_settings`):

```json
{
  "id": "my_extension",
  "name": "My Extension",
  "version": "1.1.0",
  "api_version": "1.4",
  "entrypoint": "main.py",
  "permissions": ["read_metrics"],
  "owner_settings": [
    {
      "key": "greeting_label",
      "config_file": "my-config.json",
      "json_path": "greeting",
      "type": "string",
      "default": "Hello",
      "title": "Greeting Label",
      "description": "Owner-local setting edited via Extensions -> Owner Settings."
    }
  ],
  "ui_pages": [
    {
      "id": "overview",
      "title": "My Extension",
      "title_ru": "Моё расширение",
      "title_en": "My Extension",
      "icon": "puzzle",
      "description": "Native declarative status and actions.",
      "description_ru": "Нативная декларативная страница.",
      "description_en": "Native declarative status and actions.",
      "refresh_interval_ms": 0,
      "required_permissions": ["read_metrics"]
    }
  ],
  "dashboard_widget": {
    "id": "summary",
    "title": "Summary",
    "title_ru": "Сводка",
    "title_en": "Summary",
    "max_metrics": 2,
    "refresh_interval_ms": 10000,
    "required_permissions": ["read_metrics"]
  }
}
```

### Limits & Bounds
- `ui_pages`: max **4** pages per extension; `refresh_interval_ms`: `0` (manual) or `1000..60000` ms.
- `dashboard_widget`: max **1** optional widget per extension (always **OFF by default**, opt-in by owner under *Extensions → UI*). Maximum `4` metrics.
- Total payload: `<= 262,144` bytes (`ui.action` payload `<= 65,536` bytes).
- Tree depth: `<= 6`; total nodes: `<= 160`.
- Table: `1..10` columns, `<= 200` rows. Chart: `<= 3` series, `<= 120` points per series (`sparkline` or `bar`).
- Identifiers (`id`, `action_id`, `tab.id`, `field.id`): `^[a-z0-9][a-z0-9_-]{0,63}$` and never in `FORBIDDEN_KEYS`.

---

## 3. Declarative UI Primitives

### Allowed Node Types (`"1.4"` + `"1.5"`)
- Root & Layout: `page` (SDK 1.5 supports `compact_header`, `header_status`, `header_actions`, dynamic `refresh_interval_ms`), `tabs`, `tab`, `section` (`collapsible` / `collapsed`), `divider` (`"1.5"`)
- Readouts & Telemetry: `status`, `metric` (optional `progress` 0..100), `chart` (`sparkline` / `bar`), `table`, `list` (`"1.5"`, `variant="plain"|"cards"`, `status_style="badge"|"text"`, item `menu_actions` / `action_id`, header `header_actions` / `header_menu`), `output_block` (`"1.5"`, multi-turn `turns`, `copy_text`, `copy_label`, header `actions`), `notice`, `progress`, `log_view`
- Controls & Forms: `form` (referencing `action_id`; SDK 1.5 adds `flat`, `columns`, `col_span`, `hide_label`, `depends_on`, `options_map`, `footer_hint`, `submit_icon`, `submit_disabled`, `secondary_actions`), `field`, `action` (`icon_only`, `tooltip`)
- Feedback States: `empty`, `error` (optional retry `action`), `loading`
- Action Responses (`ui.action`): `ok`, `message`, `refresh`, `dialog` (`ExtensionDeclarativeDialog` with header `status`, `subtitle`, `children`), `copy_text`, `navigate_page`, `close_dialog`, `clear_drafts` (`"1.5"`).

> Note: `SUPPORTED_UI_SCHEMA_VERSIONS` accepts both `"1.4"` and `"1.5"` (up to `MAX_OUTPUT_TEXT_LEN = 16_000` chars per `output_block` / turn text). All `"1.4"` manifests remain 100% compatible.

### Allowed Field Types (`field_type`)
- `text`, `textarea`, `select` (non-empty `options` list of `{"value": ..., "label": ...}`), `toggle` (`bool`), `number` (`int`, `min_value`, `max_value`, `step`), `path_readonly`

### Typed `owner_settings` Types
- `choice` (`choices: [...]`), `boolean`, `string`, `integer` (`min_value`, `max_value`), `string_list` (<= 64 items)

---

## 4. Minimal Worker Example (`extensions_official/starter_template`)

```python
from typing import Any
from backend.extensions.sdk import ExtensionApp, OwnerUiContext

app = ExtensionApp("my_extension", "1.1.0", api_version="1.4")

@app.tool("ping", description="Readiness ping.")
def ping(note: str = "pong") -> dict[str, Any]:
    return {"extension": app.extension_id, "note": note}

@app.ui_page("overview")
def render_overview(ui_ctx: OwnerUiContext, params: dict[str, Any]) -> dict[str, Any]:
    is_en = ui_ctx.locale == "en"
    return {
        "ui_schema_version": "1.4",
        "type": "page",
        "title": "My Extension" if is_en else "Моё расширение",
        "subtitle": "Native PyQt6 Declarative UI",
        "children": [
            {"type": "status", "label": "Worker", "value": "Ready", "tone": "ok"},
            {
                "type": "form",
                "id": "note_form",
                "action_id": "save_note",
                "submit_label": "Save" if is_en else "Сохранить",
                "fields": [
                    {
                        "type": "field",
                        "id": "note_text",
                        "field_type": "text",
                        "label": "Note" if is_en else "Заметка",
                        "required": True,
                    }
                ],
            },
        ],
    }

@app.ui_action("save_note")
def action_save_note(ui_ctx: OwnerUiContext, payload: dict[str, Any]) -> dict[str, Any]:
    text = str(payload.get("note_text") or "").strip()
    return {"ok": bool(text), "message": f"Saved: {text[:80]}", "refresh": True}
```

---

## 5. Compatibility Matrix (`SDK 1.0 – 1.5`)

| API Version | Out-of-process Tools | `app.caller_context` (OAuth/caller scope) | Declarative `ui_pages` / `dashboard_widget` | SDK 1.5 `contributions` / `hooks` / `service_providers` / `status_provider` | `ui.describe` Legacy Summary |
|---|---|---|---|---|---|
| **1.0 – 1.2** | Supported | Optional (`None`) | Not available (Extension Manager tab only) | Not available | Supported |
| **1.3** | Supported | Required on every `call_tool` | Not available (Extension Manager tab only) | Not available | Supported |
| **1.4** | Supported | Required on every `call_tool` | **Supported (`owner_local` only)** | Not available | Supported (fallback) |
| **1.5** | Supported | Required on every `call_tool` | **Supported (`owner_local` only)** | **Supported (`owner_local` only, automatic Core fallback)** | Supported (fallback) |

- Extensions written for SDK `1.0–1.4` continue running without changes; SDK `1.5` manifests degrade gracefully when hosted on `1.3–1.4` runtimes via runtime `hasattr(ExtensionApp, ...)` checks.
- **SDK 1.5 Capabilities (`manifest.json` & `@app.*` decorators):**
  - `default_permissions`: optional subset of `permissions` granted on `install_official()` (elevated capabilities stay opt-in).
  - `contributions`: validated declarative slots (`standalone_page`, `home_widget`, `workspace_section`, `context_menu`, `task_view`, `log_source`, `settings_group`) with instant cleanup on disable/uninstall/key revocation. `ContributionSpec.meta["kind"]` (`"focus_detail_tab"`, `"open_page"`, `"ui_action"`) routes Workspace/Task context menus cleanly without Core hardcoding any extension IDs; `settings_group` contributions with `meta["inline_render"] = True` embed directly inside **Settings** via `ExtensionUiRenderer` / `ExtensionDeclarativeDialog`.
  - `hooks`: rate-limited, redacted, bounded async events (`workspace.opened`, `workspace.closed`, `task.created`, `task.finished`, `connection.state_changed`, `device.state_changed`, `extension.lifecycle`) omitting missing/foreign OAuth task data. (`telemetry.aggregated` is intentionally unsupported / excluded from `ALLOWED_HOOK_EVENTS` so Home telemetry stays Core-only.)
  - `service_providers`: owner-approved contracts (`diagnostics_provider`, `metrics_provider`, `workspace_agent_provider`, `task_handler`) with forbidden security domains (`oauth`, `acl`, `trust`, `updater`, `secrets`, etc.) hard-rejected and automatic Core fallback on error/unapproved state. **Workspaces security rule:** Workspace registration in MCP App does not expand or bypass extension-specific folder/execution approvals.
  - `@app.status_provider()`: structured localized readiness (`ready` / `degraded` / `missing_dependency` / `blocked`), dependencies, mode, and actionable callouts rendered in `ExtensionsPage`.

---

## 6. Legacy `git_manager` Catalog Note & Packaging Workflow

- **`git_manager` legacy preservation:** `git_manager` is hidden from the default Extensions Catalog UI (`list_catalog(include_legacy=False)`), while already-installed instances, its MCP tools (`git_*`), and explicit `install_official("git_manager")` / `list_catalog(include_legacy=True)` remain preserved for backwards compatibility. Git repositories are primarily managed via MCP App's built-in Workspaces Git tools.
- **Packaging, Trust & Rollback:**
  1. Package extension files (`manifest.json`, entrypoint, modules) into a `.zip` (<= 200 files, <= 25 MB, no `..`, symlinks, or encrypted entries).
  2. Sign offline with an Ed25519 key (`CHECKSUMS.sha256` + `SIGNATURE.ed25519`) registered in `trusted_keys.json`, or install via independent **SHA-256 pin** + owner confirmation in *Extensions → Install ZIP…*.
  3. Upgrades (`update_zip`) reject downgrades/equal versions, clear `official` trust for external ZIPs, and store verified `backups/<id>/<version>` with SHA-256 file digests for atomic `rollback`. Revoked keys fail closed immediately across tools and declarative UI pages.

---

## 7. Troubleshooting

- **Extension page missing from Sidebar:** Confirm extension is `enabled=True`, uses `"api_version": "1.4"` or `"1.5"`, declares valid `ui_pages`, and its signing key is not revoked. Since R05–R09, `Sidebar` keeps flat Core navigation (no nested extension children/popups): open standalone extension pages via **Extensions → Open UI** (with back navigation on `ExtensionHostPage`), `Ctrl+K` Command Palette, or Core contribution mounts (`Settings` / `Workspaces` / `Tasks`).
- **`UiSchemaError` on render:** Check that every form field object includes `"type": "field"`, every identifier is lowercase `[a-z0-9_-]`, `ui_schema_version` (`"1.4"` or `"1.5"`) is present on the root `page`, and no `FORBIDDEN_KEYS` (e.g. `url`, `command`, `style`, `html`) appear anywhere in the payload.
- **Disabling/Uninstalling while viewing an extension page:** `MainWindow` automatically shuts down background workers cleanly and falls back to the permanent **Extensions Manager** (`extensions`) with a non-blocking toast.
