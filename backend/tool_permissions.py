"""OAuth tool capability: Windows, SSH and Full-only managed servers.

Delegates discovery and per-call authorization to `backend.tool_registry.ToolRegistry`.
Each OAuth client can have an owner-selected profile overriding the global default.
"""
from __future__ import annotations

import asyncio
import inspect
import itertools
from collections.abc import Callable, Collection
import re
import time
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.shared.exceptions import MCPError
from mcp.types import ListToolsResult

if __package__:
    from .agent_adapters import identify_ai_agent_client
    from .oauth_execution import ExecutionApprovals
    from .oauth_store import OAuthStore
    from .tool_registry import (
        ALL_REGISTERED_OAUTH_TOOLS,
        BASIC_TOOLS,
        DEFAULT_REGISTRY,
        DESKTOP_CONTROL_TOOLS,
        DESKTOP_TOOLS,
        DESKTOP_VIEW_TOOLS,
        EXEC_MANAGED,
        EXEC_SSH,
        EXEC_TOOLS,
        EXEC_WINDOWS,
        FULL_TOOLS,
        OAUTH_TOOLS,
        ToolRegistry,
    )
else:
    from agent_adapters import identify_ai_agent_client
    from oauth_execution import ExecutionApprovals
    from oauth_store import OAuthStore
    from tool_registry import (
        ALL_REGISTERED_OAUTH_TOOLS,
        BASIC_TOOLS,
        DEFAULT_REGISTRY,
        DESKTOP_CONTROL_TOOLS,
        DESKTOP_TOOLS,
        DESKTOP_VIEW_TOOLS,
        EXEC_MANAGED,
        EXEC_SSH,
        EXEC_TOOLS,
        EXEC_WINDOWS,
        FULL_TOOLS,
        OAUTH_TOOLS,
        ToolRegistry,
    )

__all__ = [
    "ALL_REGISTERED_OAUTH_TOOLS",
    "BASIC_TOOLS",
    "DEFAULT_REGISTRY",
    "DESKTOP_CONTROL_TOOLS",
    "DESKTOP_TOOLS",
    "DESKTOP_VIEW_TOOLS",
    "EXEC_MANAGED",
    "EXEC_SSH",
    "EXEC_TOOLS",
    "EXEC_WINDOWS",
    "FORBIDDEN_TOOL",
    "FULL_TOOLS",
    "OAUTH_TOOLS",
    "ToolRegistry",
    "allowed_tools",
    "make_metrics_middleware",
    "make_tool_middleware",
    "require_execution_permission",
]

FORBIDDEN_TOOL = -32602


def allowed_tools(
    store: OAuthStore | None,
    principal: Any,
    execution: ExecutionApprovals | None = None,
    registry: ToolRegistry = DEFAULT_REGISTRY,
    *,
    desktop_policy_store: Any = None,
) -> frozenset[str]:
    """Return tools permitted for this OAuth principal; never caches approval."""
    return registry.allowed_tools(
        store, principal, execution, desktop_policy_store=desktop_policy_store
    )


def require_execution_permission(
    tool: str,
    store: OAuthStore | None,
    execution: ExecutionApprovals | None,
    registry: ToolRegistry = DEFAULT_REGISTRY,
    *,
    desktop_policy_store: Any = None,
) -> str:
    principal = get_access_token()
    if tool not in EXEC_TOOLS:
        raise PermissionError("OAuth client is not authorized to request execution")
    return registry.authorize_call(
        tool, store, principal, execution, desktop_policy_store=desktop_policy_store
    )


_TOOL_CALL_COUNTER = itertools.count(1)
_SAFE_EXT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_SAFE_TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,64}$")


def _resolve_tool_source_and_nav(
    display_tool: str,
    *,
    is_gateway: bool = False,
    raw_arguments: Any = None,
) -> tuple[str, str, str]:
    """Return (source, nav_page_id, safe_title) without ever reading sensitive arguments."""
    if is_gateway and display_tool != "__unknown__":
        return ("mcp_gateway", "gateway", display_tool)
    if display_tool == "ext_call_tool" and isinstance(raw_arguments, dict):
        raw_ext = str(raw_arguments.get("extension_id") or "").strip()
        raw_sub = str(raw_arguments.get("tool_name") or "").strip()
        if _SAFE_EXT_ID_RE.match(raw_ext):
            safe_title = f"{raw_ext}.{raw_sub}" if _SAFE_TOOL_NAME_RE.match(raw_sub) else f"{raw_ext}.tool"
            return (f"ext:{raw_ext}", "extensions", safe_title)
        return ("extensions", "extensions", display_tool)
    if display_tool.startswith(("ext_",)):
        return ("extensions", "extensions", display_tool)
    if display_tool.startswith(("remote_", "sftp_")):
        return ("remote_devices", "devices", display_tool)
    if display_tool.startswith("task_"):
        return ("task_manager", "tasks", display_tool)
    if display_tool.startswith(("workspace_", "server_", "git_")):
        return ("mcp_core", "workspaces", display_tool)
    return ("mcp_core", "home", display_tool)


def _emit_tool_activity_start(
    activity_bus: Any,
    *,
    event_id: str,
    display_tool: str,
    client_id: str = "",
    client_name: str = "",
    is_gateway: bool = False,
    raw_arguments: Any = None,
) -> tuple[str, str, str]:
    tool_src, tool_nav, safe_tool_title = _resolve_tool_source_and_nav(
        display_tool,
        is_gateway=is_gateway,
        raw_arguments=raw_arguments,
    )
    agent = identify_ai_agent_client(client_id, client_name)
    if agent is not None:
        cat = "agents"
        state = "agent_working"
        src = agent.agent_id
        title = f"{agent.display_name} · {safe_tool_title}"
        detail_ru = f"Вызов MCP-инструмента {safe_tool_title} ({tool_src})"
        detail_en = f"Calling MCP tool {safe_tool_title} ({tool_src})"
        icon = "bot"
        nav = "clients" if tool_nav == "home" else tool_nav
    else:
        cat = "mcp_tools"
        state = "tool_running"
        src = tool_src
        title = safe_tool_title
        actor = client_name or client_id or "local"
        detail_ru = f"Источник: {tool_src} · клиент: {actor}"
        detail_en = f"Source: {tool_src} · client: {actor}"
        icon = "wrench"
        nav = tool_nav
    if activity_bus is not None:
        try:
            activity_bus.publish(
                event_id=event_id,
                category=cat,
                state=state,
                source=src,
                title=title,
                detail=detail_en,
                details={"ru": detail_ru, "en": detail_en},
                icon=icon,
                nav_page_id=nav,
            )
        except Exception:  # noqa: BLE001
            pass
    return cat, src, title


def _record_tool_call(registry: Any, name: str, duration_ms: float, **fields: Any) -> None:
    """An optional metric must never replace the result or strand the activity card."""
    if registry is None:
        return
    try:
        registry.record_call(name, duration_ms, **fields)
    except Exception:  # noqa: BLE001
        pass


def _emit_tool_activity_end(
    activity_bus: Any,
    *,
    event_id: str,
    category: str,
    source: str,
    title: str,
    duration_ms: int,
    error: bool,
    cancelled: bool = False,
    reason: str = "",
) -> None:
    if activity_bus is None:
        return
    try:
        if cancelled:
            detail_ru, detail_en = "Вызов отменён", "Call cancelled"
        else:
            detail_ru = reason or ("Ошибка выполнения" if error else "Выполнено")
            detail_en = reason or ("Execution failed" if error else "Completed")
        activity_bus.publish(
            event_id=event_id,
            category=category,
            state="error" if error else "completed",
            source=source,
            title=title,
            detail=detail_en,
            details={"ru": detail_ru, "en": detail_en},
            duration_ms=max(0, int(duration_ms)),
        )
    except Exception:  # noqa: BLE001
        pass


def make_metrics_middleware(
    metrics_registry: Any,
    *,
    registry: ToolRegistry = DEFAULT_REGISTRY,
    gateway_router: Any = None,
    known_tools_provider: Callable[[], Collection[str]] | None = None,
    activity_bus: Any = None,
):
    """Lightweight metrics middleware when OAuth enforcement is disabled."""

    def _is_known_tool(tool_name: object) -> bool:
        if not isinstance(tool_name, str) or not tool_name:
            return False
        if known_tools_provider is not None:
            try:
                if tool_name in known_tools_provider():
                    return True
            except Exception:  # noqa: BLE001
                pass
        elif tool_name in registry.registered_names():
            return True
        return bool(gateway_router is not None and gateway_router.is_gateway_tool(tool_name))

    async def record_metrics(ctx, call_next):
        method = str(getattr(ctx, "method", None) or "unknown")
        t0 = time.monotonic()
        if method == "tools/call":
            params = getattr(ctx, "params", None)
            name = params.get("name") if isinstance(params, dict) else getattr(params, "name", None)
            clean_name = str(name or "unknown")
            is_known = _is_known_tool(name)
            display_tool = clean_name if is_known else "__unknown__"
            is_gw = bool(
                is_known
                and gateway_router is not None
                and isinstance(name, str)
                and gateway_router.is_gateway_tool(name)
            )
            raw_args = (
                params.get("arguments")
                if isinstance(params, dict)
                else getattr(params, "arguments", None)
            )
            ev_id = f"tool:{next(_TOOL_CALL_COUNTER)}"
            ev_cat, ev_src, ev_title = _emit_tool_activity_start(
                activity_bus,
                event_id=ev_id,
                display_tool=display_tool,
                is_gateway=is_gw,
                raw_arguments=raw_args if display_tool == "ext_call_tool" else None,
            )
            try:
                res = await call_next(ctx)
            except (Exception, asyncio.CancelledError) as exc:
                dur_ms = (time.monotonic() - t0) * 1000.0
                _record_tool_call(
                    metrics_registry,
                    clean_name,
                    dur_ms,
                    error=True,
                    known_tool=is_known,
                )
                _emit_tool_activity_end(
                    activity_bus,
                    event_id=ev_id,
                    category=ev_cat,
                    source=ev_src,
                    title=ev_title,
                    duration_ms=int(dur_ms),
                    error=True,
                    cancelled=isinstance(exc, asyncio.CancelledError),
                )
                raise
            is_err = (
                bool(getattr(res, "isError", False))
                or bool(getattr(res, "is_error", False))
                or (isinstance(res, dict) and bool(res.get("isError")))
                or not is_known
            )
            dur_ms = (time.monotonic() - t0) * 1000.0
            _record_tool_call(
                metrics_registry,
                clean_name,
                dur_ms,
                error=is_err,
                known_tool=is_known,
            )
            _emit_tool_activity_end(
                activity_bus,
                event_id=ev_id,
                category=ev_cat,
                source=ev_src,
                title=ev_title,
                duration_ms=int(dur_ms),
                error=is_err,
            )
            return res

        try:
            res = await call_next(ctx)
        except Exception:
            if metrics_registry is not None:
                metrics_registry.record_request(method, (time.monotonic() - t0) * 1000.0, error=True)
            raise
        if metrics_registry is not None:
            metrics_registry.record_request(method, (time.monotonic() - t0) * 1000.0, error=False)
        return res

    return record_metrics


def make_tool_middleware(
    store: OAuthStore | None,
    execution: ExecutionApprovals | None = None,
    registry: ToolRegistry = DEFAULT_REGISTRY,
    gateway_router: Any = None,
    metrics_registry: Any = None,
    desktop_policy_store: Any = None,
    session_tracker: Any = None,
    security_audit: Any = None,
    activity_bus: Any = None,
    client_name_resolver: Callable[[str], str] | None = None,
):
    def _resolve_client_name(client_id: str) -> str:
        if not client_id:
            return ""
        if client_name_resolver is not None:
            try:
                return str(client_name_resolver(client_id) or "")
            except Exception:  # noqa: BLE001
                return ""
        if store is not None:
            try:
                info = store.get_client(client_id)
                if info is not None and info.client_name:
                    return str(info.client_name)
            except Exception:  # noqa: BLE001
                pass
        return ""
    def _clean_client_id(principal: Any) -> str:
        cid = getattr(principal, "client_id", None)
        if not isinstance(cid, str) or not cid or cid == "mcp-app-user":
            return ""
        return cid

    def _audit_auth_activity(principal: Any, tool_name: str = "") -> None:
        if security_audit is None or principal is None:
            return
        cid = _clean_client_id(principal)
        if not cid:
            return
        try:
            security_audit.record_authenticated_activity(cid, tool_name=tool_name)
        except Exception:  # noqa: BLE001
            pass

    def _audit_denied(principal: Any, tool_name: str, reason: str) -> None:
        if security_audit is None:
            return
        cid = getattr(principal, "client_id", None)
        clean_cid = cid if isinstance(cid, str) else ""
        try:
            security_audit.record_event(
                category="access",
                event="tool_call_denied",
                outcome="denied",
                client_id=clean_cid,
                actor="client",
                reason=reason,
                details={"tool_name": tool_name},
            )
        except Exception:  # noqa: BLE001
            pass

    def _router_accepts_kw(fn: Any, kw: str) -> bool:
        try:
            sig = inspect.signature(fn)
            return kw in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            return False

    def _list_gateway_tools(principal: Any) -> list[Any]:
        if gateway_router is None:
            return []
        if _router_accepts_kw(gateway_router.list_authorized_tools, "desktop_policy_store"):
            return list(
                gateway_router.list_authorized_tools(
                    principal, execution, desktop_policy_store=desktop_policy_store
                )
            )
        return list(gateway_router.list_authorized_tools(principal, execution))

    async def _call_gateway_tool(name: str, arguments: Any, principal: Any) -> Any:
        if _router_accepts_kw(gateway_router.call_authorized_tool, "desktop_policy_store"):
            return await gateway_router.call_authorized_tool(
                name, arguments, principal, execution, desktop_policy_store=desktop_policy_store
            )
        return await gateway_router.call_authorized_tool(name, arguments, principal, execution)

    async def restrict_tools(ctx, call_next):
        principal = get_access_token()
        clean_cid = _clean_client_id(principal)
        if ctx.method not in ("tools/list", "tools/call"):
            t0 = time.monotonic()
            if clean_cid:
                _audit_auth_activity(principal)
            if (
                session_tracker is not None
                and getattr(ctx, "session", None) is not None
                and principal is not None
                and hasattr(session_tracker, "touch")
            ):
                session_tracker.touch(ctx.session, principal)
            try:
                res = await call_next(ctx)
            except Exception:
                if metrics_registry is not None:
                    metrics_registry.record_request(
                        str(ctx.method or "unknown"),
                        (time.monotonic() - t0) * 1000.0,
                        error=True,
                        client_id=clean_cid,
                    )
                raise
            if metrics_registry is not None:
                metrics_registry.record_request(
                    str(ctx.method or "unknown"),
                    (time.monotonic() - t0) * 1000.0,
                    error=False,
                    client_id=clean_cid,
                )
            return res

        t_req0 = time.monotonic()
        allowed = allowed_tools(
            store, principal, execution, registry, desktop_policy_store=desktop_policy_store
        )
        if ctx.method == "tools/list":
            _audit_auth_activity(principal)
        if session_tracker is not None and getattr(ctx, "session", None) is not None:
            is_first_seen = bool(
                clean_cid
                and hasattr(session_tracker, "has_recent_session")
                and not session_tracker.has_recent_session(clean_cid)
            )
            gw_names: frozenset[str] = frozenset()
            if gateway_router is not None:
                try:
                    gw_names = frozenset(t.name for t in _list_gateway_tools(principal))
                except Exception:  # noqa: BLE001
                    gw_names = frozenset()
            session_tracker.observe(ctx.session, principal, allowed | gw_names)
            if is_first_seen and activity_bus is not None:
                cname = _resolve_client_name(clean_cid) or clean_cid
                try:
                    activity_bus.publish(
                        event_id=f"client:session:{clean_cid[:48]}",
                        category="clients",
                        state="completed",
                        source="oauth",
                        title=cname,
                        detail="MCP session active",
                        details={"ru": "Сессия MCP подключена", "en": "MCP session active"},
                        icon="clients",
                        duration_ms=max(0, int((time.monotonic() - t_req0) * 1000)),
                        nav_page_id="clients",
                    )
                except Exception:  # noqa: BLE001
                    pass
        if ctx.method == "tools/call":
            params = ctx.params
            name = params.get("name") if isinstance(params, dict) else getattr(params, "name", None)
            _audit_auth_activity(principal, str(name or ""))
            t0 = time.monotonic()
            is_known = isinstance(name, str) and (
                name in registry.registered_names()
                or (gateway_router is not None and gateway_router.is_gateway_tool(name))
            )
            display_tool = str(name) if (isinstance(name, str) and is_known) else "__unknown__"
            is_gw = bool(
                is_known
                and gateway_router is not None
                and isinstance(name, str)
                and name not in registry.registered_names()
                and gateway_router.is_gateway_tool(name)
            )
            raw_args = (
                params.get("arguments")
                if isinstance(params, dict)
                else getattr(params, "arguments", None)
            )
            cname = _resolve_client_name(clean_cid)
            ev_id = f"tool:{next(_TOOL_CALL_COUNTER)}"
            ev_cat, ev_src, ev_title = _emit_tool_activity_start(
                activity_bus,
                event_id=ev_id,
                display_tool=display_tool,
                client_id=clean_cid,
                client_name=cname,
                is_gateway=is_gw,
                raw_arguments=raw_args if display_tool == "ext_call_tool" else None,
            )
            try:
                if isinstance(name, str) and name in registry.registered_names() and name not in allowed:
                    _audit_denied(principal, name, "Tool blocked by client policy or Computer Use opt-in")
                    raise MCPError(
                        code=FORBIDDEN_TOOL,
                        message=(
                            f"Execution of '{name}' is not available to this OAuth client "
                            "(check client access scenario, Computer Use opt-in, or tool restrictions)."
                        ),
                    )
                if gateway_router is not None and isinstance(name, str) and name not in registry.registered_names():
                    await gateway_router.ensure_initialized()
                    await gateway_router.sync_dirty()
                    if gateway_router.is_gateway_tool(name):
                        is_known = True
                        arguments = (
                            params.get("arguments")
                            if isinstance(params, dict)
                            else getattr(params, "arguments", None)
                        )
                        try:
                            res = await _call_gateway_tool(name, arguments, principal)
                        except PermissionError as exc:
                            _audit_denied(principal, name, str(exc))
                            raise MCPError(code=FORBIDDEN_TOOL, message=str(exc)) from exc
                        except Exception as exc:
                            raise MCPError(code=-32603, message=f"Gateway tool call failed: {exc}") from exc
                        is_err = (
                            bool(getattr(res, "isError", False))
                            or bool(getattr(res, "is_error", False))
                            or (isinstance(res, dict) and bool(res.get("isError")))
                        )
                        dur_ms = (time.monotonic() - t0) * 1000.0
                        _record_tool_call(
                            metrics_registry,
                            name,
                            dur_ms,
                            error=is_err,
                            client_id=clean_cid,
                            known_tool=is_known,
                        )
                        _emit_tool_activity_end(
                            activity_bus,
                            event_id=ev_id,
                            category=ev_cat,
                            source=ev_src,
                            title=ev_title,
                            duration_ms=int(dur_ms),
                            error=is_err,
                        )
                        return res
                res = await call_next(ctx)
            except (Exception, asyncio.CancelledError) as exc:
                dur_ms = (time.monotonic() - t0) * 1000.0
                _record_tool_call(
                    metrics_registry,
                    str(name or "unknown"),
                    dur_ms,
                    error=True,
                    client_id=clean_cid,
                    known_tool=is_known,
                )
                _emit_tool_activity_end(
                    activity_bus,
                    event_id=ev_id,
                    category=ev_cat,
                    source=ev_src,
                    title=ev_title,
                    duration_ms=int(dur_ms),
                    error=True,
                    cancelled=isinstance(exc, asyncio.CancelledError),
                )
                raise
            is_err = (
                bool(getattr(res, "isError", False))
                or bool(getattr(res, "is_error", False))
                or (isinstance(res, dict) and bool(res.get("isError")))
            )
            dur_ms = (time.monotonic() - t0) * 1000.0
            _record_tool_call(
                metrics_registry,
                str(name or "unknown"),
                dur_ms,
                error=is_err,
                client_id=clean_cid,
                known_tool=is_known,
            )
            _emit_tool_activity_end(
                activity_bus,
                event_id=ev_id,
                category=ev_cat,
                source=ev_src,
                title=ev_title,
                duration_ms=int(dur_ms),
                error=is_err,
            )
            return res

        try:
            result = await call_next(ctx)
            extra_tools = []
            if gateway_router is not None:
                await gateway_router.ensure_initialized()
                await gateway_router.sync_dirty()
                extra_tools = _list_gateway_tools(principal)
                if session_tracker is not None and getattr(ctx, "session", None) is not None:
                    session_tracker.observe(
                        ctx.session,
                        principal,
                        allowed | frozenset(t.name for t in extra_tools),
                    )
            if isinstance(result, ListToolsResult):
                filtered = [tool for tool in result.tools if tool.name in allowed]
                out_res: Any = result.model_copy(
                    update={
                        "tools": [*filtered, *extra_tools],
                    }
                )
            elif isinstance(result, dict) and isinstance(result.get("tools"), list):
                filtered = [
                    tool
                    for tool in result["tools"]
                    if (tool.get("name") if isinstance(tool, dict) else getattr(tool, "name", None))
                    in allowed
                ]
                out_res = {
                    **result,
                    "tools": [*filtered, *extra_tools],
                }
            else:
                raise MCPError(code=-32603, message="Unrecognized tools/list response type")
        except Exception:
            if metrics_registry is not None:
                metrics_registry.record_request(
                    "tools/list",
                    (time.monotonic() - t_req0) * 1000.0,
                    error=True,
                    client_id=clean_cid,
                )
            raise
        if metrics_registry is not None:
            metrics_registry.record_request(
                "tools/list",
                (time.monotonic() - t_req0) * 1000.0,
                error=False,
                client_id=clean_cid,
            )
        return out_res

    return restrict_tools
