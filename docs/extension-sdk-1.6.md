# MCP App Extension SDK 1.6 Developer Guide

**Extension SDK 1.6** extends the native out-of-process declarative extension architecture (`SDK 1.0–1.5`) with **pinnable Extension Navigation**, **bounded Sidebar page activity indicators**, **Dynamic Island real-time activity notifications**, and **declaratively validated `supported_actions`** — preserving 100% backward compatibility with SDK `1.0–1.5` and enforcing strict `owner_local` isolation without third-party `QWidget` code loading or Electron/WebView.

---

## 1. Security Boundaries & Non-Negotiable Guarantees

Extensions continue running out-of-process over newline-delimited JSON-RPC 2.0 (`stdio`, bound to anonymous Windows Job Objects — process crash isolation, **not** an OS security sandbox). Core enforces:

1. **No third-party `QWidget` or imperative GUI injection:** Extensions emit strictly validated JSON data (`backend/extensions/ui_schema.py`); keys such as `qwidget`, `pyqt`, `pyside`, `import_module`, `html`, `script`, `style`, `qss`, `url`, and `command` are rejected fail-closed (`FORBIDDEN_KEYS` / `FORBIDDEN_MANIFEST_KEYS`).
2. **No system page hijacking:** Extension navigation routes are strictly namespaced as `ext:<extension_id>:<page_id>`. Reserved Core page IDs (`home`, `connections`, `clients`, `gateway`, `tasks`, `workspaces`, `extensions`, `devices`, `security`, `logs`, `settings`) can never be overridden.
3. **No self-modification of user navigation preferences:** Extensions declare whether a page *may* be pinned (`"pinnable": true | false`) and whether it is a standalone navigation page (`"show_in_navigation": true | false`), **never** whether it *is* pinned. Manifest or payload keys like `auto_pin`, `force_pinned`, `pin_page`, `unpin_page`, or `sidebar_order` are hard-rejected. Only direct owner actions in the MCP App UI modify `Settings.pinned_extension_pages`.
4. **No fake system confirmations:** Extension Dynamic Island notifications can emit only `running`, `background_task`, `agent_working`, `completed`, `error`, or `clear`. States such as `awaiting_confirmation`, `approval_required`, `system_confirm`, `client_connecting`, and `connection_lost` are reserved exclusively for verified Core subsystems and hard-rejected from extensions.
5. **No unverified progress percentages or secret leaks:** Arbitrary `progress_percent` fields in Dynamic Island extension events are rejected; all text fields pass through `SecretRedactor` and strict character/byte caps (`<= 8,192` bytes per island notification, `<= 4,096` bytes per page activity notification).
6. **Per-extension rate limiting & instant lifecycle teardown:** Core applies per-extension token-bucket rate limiters (`capacity=10`, `4.0 events/s`) to worker notifications. Disabling, uninstalling, crashing, revoking a signing key, or losing required permissions immediately stops the worker, clears all Sidebar indicators and Dynamic Island items for that extension, removes its `ExtensionHostPage` from `QStackedWidget`, and returns the user safely to **Extensions** if viewing that page.

---

## 2. Manifest Contract (`api_version: "1.6"`)

```json
{
  "id": "sdk16_demo",
  "name": "SDK 1.6 Navigation & Island Demo",
  "titles": {
    "ru": "Демо SDK 1.6",
    "en": "SDK 1.6 Demo"
  },
  "version": "1.0.0",
  "api_version": "1.6",
  "entrypoint": "main.py",
  "descriptions": {
    "ru": "Закрепляемая страница и события Dynamic Island.",
    "en": "Pinnable navigation page and Dynamic Island events."
  },
  "permissions": ["read_metrics"],
  "default_permissions": ["read_metrics"],
  "dynamic_island": true,
  "ui_pages": [
    {
      "id": "overview",
      "title": "SDK 1.6 Demo",
      "titles": {"ru": "Демо SDK 1.6", "en": "SDK 1.6 Demo"},
      "descriptions": {
        "ru": "Основная страница расширения.",
        "en": "Primary extension page."
      },
      "icon": "activity",
      "refresh_interval_ms": 0,
      "required_permissions": ["read_metrics"],
      "pinnable": true,
      "show_in_navigation": true
    }
  ],
  "contributions": [
    {
      "id": "demo_nav_page",
      "type": "navigation_page",
      "target": "sidebar.extensions",
      "page_id": "overview",
      "title": "SDK 1.6 Demo",
      "titles": {"ru": "Демо SDK 1.6", "en": "SDK 1.6 Demo"},
      "icon": "activity",
      "order": 90,
      "pinnable": true,
      "required_permissions": ["read_metrics"]
    },
    {
      "id": "demo_island_source",
      "type": "island_source",
      "target": "global.dynamic_island",
      "title": "SDK 1.6 Demo Island Events",
      "icon": "activity",
      "required_permissions": ["read_metrics"]
    }
  ],
  "supported_actions": [
    {
      "id": "cancel_demo_task",
      "title": "Cancel Activity",
      "titles": {"ru": "Отменить задачу", "en": "Cancel Activity"},
      "page_id": "overview",
      "kind": "cancel_task",
      "icon": "stop",
      "required_permissions": ["read_metrics"],
      "dangerous": false
    }
  ]
}
```

### Auxiliary vs Standalone Pages
Extensions that mount auxiliary views into Core tabs (`workspace_section`, `task_view`, `settings_group`, `device_section`) should set `"pinnable": false, "show_in_navigation": false` on those auxiliary `ui_pages` entries (and Core also automatically excludes `ui_pages` bound exclusively to embedded slot contributions unless explicitly declared as `standalone_page` or `navigation_page`). UI-less extensions (`ui_pages: []`) never create empty navigation tabs.

---

## 3. Worker Python SDK (`backend.extensions.sdk.ExtensionApp`)

### Updating Sidebar Page Activity Indicators
```python
app.set_page_activity(
    "overview",
    state="active",        # "none" | "active" | "attention" | "error"
    count=2,               # bounded integer 0..99 (0 hides numeric badge)
    tooltip_ru="Активных задач: 2",
    tooltip_en="Active tasks: 2",
)
```
A page's `ui.render` payload (`ui_schema_version: "1.6"`) may also include `"page_activity": {"state": "active", "count": 1, "tooltip": "..."}` on the root `page` object.

### Emitting Dynamic Island Events
Requires `"dynamic_island": true` in `manifest.json` and `api_version: "1.6"`:
```python
# Start / update active item (namespaced by Core to "ext:<ext_id>:<event_id>")
app.emit_island_event(
    "job_42",
    "background_task",     # "running" | "background_task" | "agent_working" | "completed" | "error" | "clear"
    title="Indexing Project",
    title_ru="Индексация проекта",
    title_en="Indexing Project",
    detail_ru="Обработка файлов",
    detail_en="Processing files",
    icon="activity",       # validated against ALLOWED_ICONS
    category="extensions", # "extensions" | "agents"
    page_id="overview",
    open_params={"job_id": "job_42"},
    cancel_action_id="cancel_demo_task",  # must exist in manifest supported_actions with kind="cancel_task"
    cancel_payload={"job_id": "job_42"},
)

# Finish with factual duration and brief result preview
app.emit_island_event(
    "job_42",
    "completed",
    title_ru="Индексация завершена",
    title_en="Indexing completed",
    result_preview="Indexed 48 files cleanly.",
    icon="check",
    page_id="overview",
    duration_ms=1420.0,
)
```

### Safe Declarative Action Routing
External Core surfaces (such as Dynamic Island's **Cancel** action or context actions) route solely through `ExtensionManager.invoke_supported_action(ext_id, action_id, payload, confirmed=...)`:
- Verifies extension trust, enabled state, non-revoked signing key, `api_version >= 1.6`, action registration in `supported_actions`, and `granted_permissions`.
- Enforces `confirmed=True` via explicit owner `SilentMessageBox` prompt when `dangerous=True`.
- Dispatches under `OwnerUiContext(origin="owner_local")`.

---

## 4. Declarative Island Widgets (`island_widget`, `LH-04`) & Agent Provider (`workspace_agent_provider`, `LH-03`)

### Declaring an `island_widget` Contribution
SDK `1.6` extensions (`api_version: "1.6"`) may expose compact, owner-pinnable status cards inside the expanded **MCP Live Hub** (`target: "global.dynamic_island"`) and for the optional `extension_widget` Informative Idle summary:

```json
{
  "id": "ci_summary",
  "type": "island_widget",
  "target": "global.dynamic_island",
  "title": "GitHub Actions",
  "titles": {"ru": "GitHub Actions", "en": "GitHub Actions"},
  "icon": "activity",
  "page_id": "workflows",
  "required_permissions": ["github_read"]
}
```

- **Strict validation (`validate_island_widget_payload`):** Maximum `6,144` bytes (`6 KiB`), maximum `3` metrics, `3` items, and `2` actions; every action `id` must match a declared `supported_actions` entry whose `required_permissions` are currently granted; all strings pass through `SecretRedactor`.
- **Owner-controlled visibility:** Extensions cannot auto-pin or force-show widgets (`auto_pin_widgets`, `force_island_widget`, and imperative layout keys are hard-rejected). Lazy rendering runs only on open or event-driven `app.notify_widget_updated("<widget_id>")` (`ui.widget_updated`, token-bucket rate-limited) with zero high-frequency polling, and widgets are torn down immediately on disable, uninstall, crash, or permission revocation.

```python
@app.island_widget("ci_summary")
def render_ci_island_widget(ui_ctx: OwnerUiContext) -> dict[str, Any]:
    return {
        "ui_schema_version": "1.6",
        "title": "CI · SolasFor/MCP-app",
        "subtitle": "GitHub REST API · 12s ago",
        "icon": "activity",
        "availability": "ready",          # "ready" | "unavailable"
        "status": "SUCCESS",
        "compact_value": "CI: OK",
        "tone": "ok",
        "metrics": [{"label": "PRs", "value": "1", "tone": "accent"}],
        "actions": [{"id": "refresh_ci", "label": "Refresh", "variant": "secondary"}],
    }
```

### Declarative `workspace_agent_provider` (`v1.0`)
Owner-approved agent extensions (such as `ACP Connector`) register a `service_providers` entry with `category: "workspace_agent_provider"` supporting `describe_capabilities`, `list_sessions`, `send_prompt`, `cancel_session`, and `resume_session`. Core discovers capabilities dynamically without hardcoded extension IDs and enforces all existing `WorkspaceToolBroker` / `plan_only` / `deny_all` execution policies.

---

## 5. Reference Implementations

Complete runnable SDK `1.6` extensions ship in:
- [`extensions_official/sdk16_demo/`](../extensions_official/sdk16_demo/) (`manifest.json`, `main.py` — pinnable navigation page, Dynamic Island worker events, `island_widget`, and `cancel_task`)
- [`extensions_official/github_actions/`](../extensions_official/github_actions/) (`manifest.json`, `main.py` — read-only GitHub Actions & PR monitor with `github_read` permission, ETag `304` caching, and `ci_summary` `island_widget`)

---

## 5. SDK Compatibility Matrix (`1.0 – 1.6`)

| API Version | Out-of-process MCP Tools | `caller_context` | Declarative `ui_pages` | `contributions` / `hooks` / `service_providers` | Pinnable `navigation_page`, Page Activity, Dynamic Island Events & `supported_actions` |
|---|---|---|---|---|---|
| **1.0 – 1.2** | Yes | Optional | No | No | No |
| **1.3** | Yes | Required | No | No | No |
| **1.4** | Yes | Required | Yes (`owner_local`) | Synthesized fallback | Pinnable via synthesized `standalone_page` |
| **1.5** | Yes | Required | Yes (`owner_local`) | Yes (`owner_local`) | Pinnable via `standalone_page` (embedded slots auto-excluded) |
| **1.6** | Yes | Required | Yes (`1.4–1.6` schemas) | Yes (`owner_local`) | **Full native support (`pinnable`, `page_activity`, `ui.island_event`, `supported_actions`)** |
