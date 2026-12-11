"""Lightweight out-of-process Python SDK (JSON-RPC 2.0 over stdio) for MCP-app Extensions.

Extensions run in a separate OS process spawned by MCP-app Core. Note: a separate
OS process isolates crashes and memory, NOT a security sandbox against malicious code
running as the same OS user.
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import traceback
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from backend.extensions.models import (
    SDK_API_VERSION,
    supports_caller_context,
    supports_contributions_v15,
    supports_declarative_ui_v14,
    supports_navigation_v16,
)


@dataclass(frozen=True)
class CallerContext:
    """Core-supplied identity for this invocation, not user arguments."""
    client_id: str
    profile: str
    scope: str


@dataclass(frozen=True)
class OwnerUiContext:
    """Explicit owner-local UI identity; never represents a remote OAuth caller."""

    origin: str
    locale: str
    theme: str
    page_id: str
    owner_scope: str


class ExtensionApp:
    """Minimal standalone SDK app serving JSON-RPC 2.0 requests over newline-delimited stdio."""

    def __init__(self, extension_id: str, version: str, *, api_version: str = SDK_API_VERSION) -> None:
        self.extension_id = extension_id
        self.version = version
        self.api_version = api_version
        self._caller_context: ContextVar[CallerContext | None] = ContextVar("extension_caller_context", default=None)
        self._ui_context: ContextVar[OwnerUiContext | None] = ContextVar("extension_owner_ui_context", default=None)
        self._tools: dict[str, tuple[Callable[..., Any], str, dict[str, Any]]] = {}
        self._ui_handler: Callable[[], dict[str, Any]] | None = None
        self._ui_pages: dict[str, Callable[[OwnerUiContext, dict[str, Any]], dict[str, Any]]] = {}
        self._ui_actions: dict[str, tuple[Callable[[OwnerUiContext, dict[str, Any]], dict[str, Any]], bool]] = {}
        self._ui_widgets: dict[str, Callable[[OwnerUiContext], dict[str, Any]]] = {}
        self._hooks: dict[str, Callable[[OwnerUiContext, str, dict[str, Any]], Any]] = {}
        self._service_providers: dict[str, Callable[[OwnerUiContext, str, dict[str, Any]], dict[str, Any]]] = {}
        self._status_provider: Callable[[OwnerUiContext], dict[str, Any]] | None = None
        self._shutdown_handlers: list[Callable[[], Any]] = []
        self._shutdown_ran: bool = False
        self._secrets: dict[str, str] = {}
        self._stdout_lock = threading.Lock()
        self.data_dir = Path(os.environ.get("MCP_EXTENSION_DATA_DIR") or ".").resolve()

    def tool(
        self,
        name: str | None = None,
        *,
        description: str = "",
        schema: dict[str, Any] | None = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Register an extension tool handler."""

        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            tool_name = (name or func.__name__).strip()
            self._tools[tool_name] = (func, description or (func.__doc__ or "").strip(), dict(schema or {}))
            return func

        return decorator

    def ui_provider(self) -> Callable[[Callable[[], dict[str, Any]]], Callable[[], dict[str, Any]]]:
        """Register a provider returning dynamic declarative UI state."""

        def decorator(func: Callable[[], dict[str, Any]]) -> Callable[[], dict[str, Any]]:
            self._ui_handler = func
            return func

        return decorator

    def ui_page(
        self, page_id: str
    ) -> Callable[
        [Callable[[OwnerUiContext, dict[str, Any]], dict[str, Any]]],
        Callable[[OwnerUiContext, dict[str, Any]], dict[str, Any]],
    ]:
        """Register an SDK 1.4 declarative native UI page renderer."""
        clean_id = (page_id or "").strip()

        def decorator(
            func: Callable[[OwnerUiContext, dict[str, Any]], dict[str, Any]],
        ) -> Callable[[OwnerUiContext, dict[str, Any]], dict[str, Any]]:
            self._ui_pages[clean_id] = func
            return func

        return decorator

    def ui_action(
        self, action_id: str, *, dangerous: bool = False
    ) -> Callable[
        [Callable[[OwnerUiContext, dict[str, Any]], dict[str, Any]]],
        Callable[[OwnerUiContext, dict[str, Any]], dict[str, Any]],
    ]:
        """Register an SDK 1.4 owner-local UI action handler."""
        clean_id = (action_id or "").strip()

        def decorator(
            func: Callable[[OwnerUiContext, dict[str, Any]], dict[str, Any]],
        ) -> Callable[[OwnerUiContext, dict[str, Any]], dict[str, Any]]:
            self._ui_actions[clean_id] = (func, bool(dangerous))
            return func

        return decorator

    def dashboard_widget(
        self, widget_id: str
    ) -> Callable[[Callable[[OwnerUiContext], dict[str, Any]]], Callable[[OwnerUiContext], dict[str, Any]]]:
        """Register an SDK 1.4 bounded Home dashboard widget renderer."""
        clean_id = (widget_id or "").strip()

        def decorator(
            func: Callable[[OwnerUiContext], dict[str, Any]],
        ) -> Callable[[OwnerUiContext], dict[str, Any]]:
            self._ui_widgets[clean_id] = func
            return func

        return decorator

    def hook(
        self, event_name: str
    ) -> Callable[
        [Callable[[OwnerUiContext, str, dict[str, Any]], Any]],
        Callable[[OwnerUiContext, str, dict[str, Any]], Any],
    ]:
        """Register an SDK 1.5 bounded event hook subscriber."""
        clean_ev = (event_name or "").strip()

        def decorator(
            func: Callable[[OwnerUiContext, str, dict[str, Any]], Any],
        ) -> Callable[[OwnerUiContext, str, dict[str, Any]], Any]:
            self._hooks[clean_ev] = func
            return func

        return decorator

    def service_provider(
        self, contract: str
    ) -> Callable[
        [Callable[[OwnerUiContext, str, dict[str, Any]], dict[str, Any]]],
        Callable[[OwnerUiContext, str, dict[str, Any]], dict[str, Any]],
    ]:
        """Register an SDK 1.5 versioned Service Provider contract implementation."""
        clean_c = (contract or "").strip().lower()

        def decorator(
            func: Callable[[OwnerUiContext, str, dict[str, Any]], dict[str, Any]],
        ) -> Callable[[OwnerUiContext, str, dict[str, Any]], dict[str, Any]]:
            self._service_providers[clean_c] = func
            return func

        return decorator

    def status_provider(
        self,
    ) -> Callable[[Callable[[OwnerUiContext], dict[str, Any]]], Callable[[OwnerUiContext], dict[str, Any]]]:
        """Register an SDK 1.5 structured localized status provider."""

        def decorator(
            func: Callable[[OwnerUiContext], dict[str, Any]],
        ) -> Callable[[OwnerUiContext], dict[str, Any]]:
            self._status_provider = func
            return func

        return decorator

    def on_shutdown(self) -> Callable[[Callable[[], Any]], Callable[[], Any]]:
        """Register a cleanup callback invoked on worker `shutdown` RPC or stdio EOF."""

        def decorator(func: Callable[[], Any]) -> Callable[[], Any]:
            self._shutdown_handlers.append(func)
            return func

        return decorator

    def _run_shutdown_handlers(self) -> None:
        if self._shutdown_ran:
            return
        self._shutdown_ran = True
        for handler in reversed(self._shutdown_handlers):
            try:
                handler()
            except Exception:  # noqa: BLE001
                pass

    def secret(self, key: str, default: str = "") -> str:
        """Read a declared secret supplied via `initialize` IPC (never read core secrets)."""
        return self._secrets.get(key, default)

    def _emit_notification(self, method: str, params: dict[str, Any], *, max_bytes: int = 8192) -> bool:
        """Write a bounded thread-safe JSON-RPC 2.0 notification line to stdout (SDK 1.6+)."""
        if not supports_navigation_v16(self.api_version):
            raise PermissionError(f"Notification {method!r} requires SDK api_version 1.6+")
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        line = json.dumps(msg, ensure_ascii=False, allow_nan=False)
        if len(line.encode("utf-8")) > max_bytes:
            raise ValueError(f"Notification {method!r} exceeds {max_bytes} byte limit")
        if not getattr(self, "_host_supports_notifications", False):
            return False
        with self._stdout_lock:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
        return True

    def emit_island_event(
        self,
        event_id: str,
        state: str = "background_task",
        *,
        title: str = "",
        title_ru: str = "",
        title_en: str = "",
        titles: dict[str, str] | None = None,
        detail: str = "",
        detail_ru: str = "",
        detail_en: str = "",
        details: dict[str, str] | None = None,
        result_preview: str = "",
        icon: str = "puzzle",
        category: str = "extensions",
        page_id: str = "",
        session_id: str = "",
        open_params: dict[str, Any] | None = None,
        started_at: float | None = None,
        cancellable: bool | None = None,
        cancel_action_id: str = "",
        cancel_payload: dict[str, Any] | None = None,
        duration_ms: float | int | None = None,
    ) -> bool:
        """Emit a validated SDK 1.6 Dynamic Island activity event to Core."""
        eff_titles = dict(titles or {})
        if title_ru and "ru" not in eff_titles:
            eff_titles["ru"] = title_ru
        if title_en and "en" not in eff_titles:
            eff_titles["en"] = title_en
        eff_details = dict(details or {})
        if detail_ru and "ru" not in eff_details:
            eff_details["ru"] = detail_ru
        if detail_en and "en" not in eff_details:
            eff_details["en"] = detail_en
        params: dict[str, Any] = {
            "event_id": str(event_id or "").strip(),
            "state": str(state or "").strip(),
            "title": title or eff_titles.get("en") or eff_titles.get("ru") or "",
            "icon": icon,
            "category": category,
        }
        if eff_titles:
            params["titles"] = eff_titles
        if detail or eff_details:
            params["detail"] = detail or eff_details.get("en") or eff_details.get("ru") or ""
        if eff_details:
            params["details"] = eff_details
        if result_preview:
            params["result_preview"] = result_preview
        if page_id:
            params["page_id"] = page_id
        if session_id:
            params["session_id"] = session_id
        if open_params:
            params["open_params"] = dict(open_params)
        if started_at is not None:
            params["started_at"] = float(started_at)
        if cancellable is not None:
            params["cancellable"] = bool(cancellable)
        elif cancel_action_id:
            params["cancellable"] = True
        if cancel_action_id:
            params["cancel_action_id"] = cancel_action_id
        if cancel_payload:
            params["cancel_payload"] = dict(cancel_payload)
        if duration_ms is not None:
            params["duration_ms"] = int(duration_ms)
        return self._emit_notification("ui.island_event", params, max_bytes=8192)

    def notify_widget_updated(self, widget_id: str) -> bool:
        """Emit an event-driven SDK 1.6 signal telling Live Hub to refresh a visible island_widget."""
        return self._emit_notification(
            "ui.widget_updated",
            {"widget_id": str(widget_id or "").strip()},
            max_bytes=1024,
        )

    def island_widget(
        self, widget_id: str
    ) -> Callable[[Callable[[OwnerUiContext], dict[str, Any]]], Callable[[OwnerUiContext], dict[str, Any]]]:
        """Register an SDK 1.6 declarative Live Hub / Dynamic Island widget handler."""
        clean_wid = (widget_id or "").strip()

        def decorator(
            func: Callable[[OwnerUiContext], dict[str, Any]],
        ) -> Callable[[OwnerUiContext], dict[str, Any]]:
            self._ui_widgets[clean_wid] = func
            return func

        return decorator

    def set_page_activity(
        self,
        page_id: str,
        *,
        state: str = "none",
        count: int = 0,
        tooltip: str = "",
        tooltip_ru: str = "",
        tooltip_en: str = "",
    ) -> bool:
        """Update a bounded SDK 1.6 Sidebar page activity indicator."""
        params: dict[str, Any] = {
            "page_id": str(page_id or "").strip(),
            "state": str(state or "none").strip(),
            "count": int(count),
        }
        if tooltip:
            params["tooltip"] = tooltip
        if tooltip_ru:
            params["tooltip_ru"] = tooltip_ru
        if tooltip_en:
            params["tooltip_en"] = tooltip_en
        return self._emit_notification("ui.page_activity", params, max_bytes=4096)

    @property
    def caller_context(self) -> CallerContext | None:
        """Available only during an API 1.3+ tool invocation; capture explicitly for async work."""
        return self._caller_context.get()

    @property
    def ui_context(self) -> OwnerUiContext | None:
        """Available only during an API 1.4 owner-local UI render/action/widget invocation."""
        return self._ui_context.get()

    def _handle_request(self, method: str, params: dict[str, Any]) -> Any:
        if method == "initialize":
            data_dir = params.get("data_dir")
            if isinstance(data_dir, str) and data_dir:
                self.data_dir = Path(data_dir)
                self.data_dir.mkdir(parents=True, exist_ok=True)
            raw_secrets = params.get("secrets")
            if isinstance(raw_secrets, dict):
                self._secrets = {str(k): str(v) for k, v in raw_secrets.items()}
            self._host_supports_notifications = bool(params.get("supports_notifications", False))
            return {
                "extension_id": self.extension_id,
                "version": self.version,
                "api_version": self.api_version,
                "tools": sorted(self._tools),
            }
        if method == "health":
            return {"status": "ok", "extension_id": self.extension_id, "version": self.version}
        if method == "list_tools":
            return {
                "tools": [
                    {"name": k, "description": desc, "input_schema": schema}
                    for k, (_, desc, schema) in sorted(self._tools.items())
                ]
            }
        if method == "call_tool":
            tool_name = str(params.get("name") or "").strip()
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                raise ValueError("Tool arguments must be a JSON object")
            entry = self._tools.get(tool_name)
            if entry is None:
                raise KeyError(f"Unknown extension tool: {tool_name}")
            func = entry[0]
            if not supports_caller_context(self.api_version):
                return func(**arguments)
            context = params.get("caller_context")
            if not isinstance(context, dict) or set(context) != {"client_id", "profile", "scope"}:
                raise PermissionError("Missing trusted caller context")
            cid, profile, scope = context["client_id"], context["profile"], context["scope"]
            if not isinstance(cid, str) or not cid or len(cid) > 512 or profile not in ("allowlist", "full"):
                raise PermissionError("Invalid trusted caller context")
            if not isinstance(scope, str) or re.fullmatch(r"[0-9a-f]{64}", scope) is None:
                raise PermissionError("Invalid trusted caller scope")
            token = self._caller_context.set(CallerContext(cid, profile, scope))
            try:
                return func(**arguments)
            finally:
                self._caller_context.reset(token)
        if method == "ui.describe":
            if self._ui_handler is not None:
                return self._ui_handler()
            return {"status": "ok", "metrics": []}
        if method in ("ui.render", "ui.action", "ui.widget"):
            if not supports_declarative_ui_v14(self.api_version):
                raise PermissionError("Declarative UI v1.4 methods require api_version 1.4+")
            raw_ctx = params.get("ui_context")
            if not isinstance(raw_ctx, dict) or raw_ctx.get("origin") != "owner_local":
                raise PermissionError("Owner-local UI context required")
            ui_ctx = OwnerUiContext(
                origin="owner_local",
                locale=str(raw_ctx.get("locale") or "ru"),
                theme=str(raw_ctx.get("theme") or "dark"),
                page_id=str(raw_ctx.get("page_id") or params.get("page_id") or ""),
                owner_scope=str(raw_ctx.get("owner_scope") or ""),
            )
            ui_token = self._ui_context.set(ui_ctx)
            try:
                if method == "ui.render":
                    pid = str(params.get("page_id") or "").strip()
                    handler = self._ui_pages.get(pid)
                    if handler is None:
                        raise KeyError(f"Unknown UI page: {pid!r}")
                    render_params = params.get("params") or {}
                    if not isinstance(render_params, dict):
                        raise ValueError("ui.render params must be an object")
                    return handler(ui_ctx, dict(render_params))
                if method == "ui.action":
                    aid = str(params.get("action_id") or "").strip()
                    action_entry = self._ui_actions.get(aid)
                    if action_entry is None:
                        raise KeyError(f"Unknown UI action: {aid!r}")
                    act_fn, requires_confirm = action_entry
                    if requires_confirm and not bool(params.get("confirmed", False)):
                        raise PermissionError(f"UI action {aid!r} requires explicit owner confirmation")
                    payload = params.get("payload") or {}
                    if not isinstance(payload, dict):
                        raise ValueError("ui.action payload must be an object")
                    return act_fn(ui_ctx, dict(payload))
                wid = str(params.get("widget_id") or "").strip()
                w_handler = self._ui_widgets.get(wid)
                if w_handler is None:
                    raise KeyError(f"Unknown dashboard widget: {wid!r}")
                return w_handler(ui_ctx)
            finally:
                self._ui_context.reset(ui_token)
        if method in ("hook.notify", "provider.call", "status.describe"):
            if not supports_contributions_v15(self.api_version):
                raise PermissionError("SDK 1.5 methods require api_version 1.5+")
            raw_ctx = params.get("ui_context")
            if not isinstance(raw_ctx, dict) or raw_ctx.get("origin") != "owner_local":
                raise PermissionError("Owner-local context required")
            ui_ctx = OwnerUiContext(
                origin="owner_local",
                locale=str(raw_ctx.get("locale") or "ru"),
                theme=str(raw_ctx.get("theme") or "dark"),
                page_id=str(raw_ctx.get("page_id") or ""),
                owner_scope=str(raw_ctx.get("owner_scope") or ""),
            )
            ui_token = self._ui_context.set(ui_ctx)
            try:
                if method == "hook.notify":
                    ev = str(params.get("event") or "").strip()
                    payload = params.get("payload") or {}
                    if not isinstance(payload, dict):
                        raise ValueError("hook.notify payload must be an object")
                    h_fn = self._hooks.get(ev)
                    if h_fn is None:
                        return {"handled": False}
                    res = h_fn(ui_ctx, ev, dict(payload))
                    return {"handled": True, "result": res if isinstance(res, dict) else {}}
                if method == "provider.call":
                    contract = str(params.get("contract") or "").strip().lower()
                    operation = str(params.get("operation") or "").strip()
                    p_args = params.get("params") or {}
                    if not isinstance(p_args, dict):
                        raise ValueError("provider.call params must be an object")
                    p_fn = self._service_providers.get(contract)
                    if p_fn is None:
                        raise KeyError(f"Unknown service provider contract: {contract!r}")
                    return p_fn(ui_ctx, operation, dict(p_args))
                # status.describe
                if self._status_provider is not None:
                    return self._status_provider(ui_ctx)
                return {"readiness": "ready", "dependencies": [], "capabilities": []}
            finally:
                self._ui_context.reset(ui_token)
        if method == "shutdown":
            self._run_shutdown_handlers()
            return {"stopping": True}
        raise ValueError(f"Unsupported RPC method: {method!r}")

    def run_stdio(self) -> int:
        """Run blocking JSON-RPC 2.0 request/response loop over stdin/stdout."""
        for stream in (sys.stdin, sys.stdout, sys.stderr):
            reconf = getattr(stream, "reconfigure", None)
            if callable(reconf):
                try:
                    reconf(encoding="utf-8")
                except Exception:  # noqa: BLE001
                    pass

        try:
            for raw_line in sys.stdin:
                line = raw_line.strip()
                if not line:
                    continue
                req_id: Any = None
                try:
                    msg = json.loads(line)
                    req_id = msg.get("id")
                    method = str(msg.get("method") or "")
                    params = msg.get("params") or {}
                    if not isinstance(params, dict):
                        raise ValueError("RPC params must be an object")
                    result = self._handle_request(method, params)
                    reply = {"jsonrpc": "2.0", "id": req_id, "result": result}
                    with self._stdout_lock:
                        sys.stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
                        sys.stdout.flush()
                    if method == "shutdown":
                        break
                except Exception as exc:  # noqa: BLE001
                    err_reply = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32000,
                            "message": str(exc) or type(exc).__name__,
                            "type": type(exc).__name__,
                            "detail": traceback.format_exc(limit=3),
                        },
                    }
                    with self._stdout_lock:
                        sys.stdout.write(json.dumps(err_reply, ensure_ascii=False) + "\n")
                        sys.stdout.flush()
        finally:
            self._run_shutdown_handlers()
        return 0
