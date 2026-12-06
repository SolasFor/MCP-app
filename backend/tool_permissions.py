"""OAuth tool capability: Windows, SSH and Full-only managed servers.

Delegates discovery and per-call authorization to `backend.tool_registry.ToolRegistry`.
Each OAuth client can have an owner-selected profile overriding the global default.
"""
from __future__ import annotations

import inspect
from collections.abc import Callable, Collection
import time
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.shared.exceptions import MCPError
from mcp.types import ListToolsResult

if __package__:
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


def make_metrics_middleware(
    metrics_registry: Any,
    *,
    registry: ToolRegistry = DEFAULT_REGISTRY,
    gateway_router: Any = None,
    known_tools_provider: Callable[[], Collection[str]] | None = None,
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
            try:
                res = await call_next(ctx)
            except Exception:
                if metrics_registry is not None:
                    metrics_registry.record_call(
                        clean_name,
                        (time.monotonic() - t0) * 1000.0,
                        error=True,
                        known_tool=is_known,
                    )
                raise
            if metrics_registry is not None:
                is_err = (
                    bool(getattr(res, "isError", False))
                    or bool(getattr(res, "is_error", False))
                    or (isinstance(res, dict) and bool(res.get("isError")))
                    or not is_known
                )
                metrics_registry.record_call(
                    clean_name,
                    (time.monotonic() - t0) * 1000.0,
                    error=is_err,
                    known_tool=is_known,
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
):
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
            gw_names: frozenset[str] = frozenset()
            if gateway_router is not None:
                try:
                    gw_names = frozenset(t.name for t in _list_gateway_tools(principal))
                except Exception:  # noqa: BLE001
                    gw_names = frozenset()
            session_tracker.observe(ctx.session, principal, allowed | gw_names)
        if ctx.method == "tools/call":
            params = ctx.params
            name = params.get("name") if isinstance(params, dict) else getattr(params, "name", None)
            _audit_auth_activity(principal, str(name or ""))
            t0 = time.monotonic()
            is_known = isinstance(name, str) and (
                name in registry.registered_names()
                or (gateway_router is not None and gateway_router.is_gateway_tool(name))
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
                        if metrics_registry is not None:
                            is_err = (
                                bool(getattr(res, "isError", False))
                                or bool(getattr(res, "is_error", False))
                                or (isinstance(res, dict) and bool(res.get("isError")))
                            )
                            metrics_registry.record_call(
                                name,
                                (time.monotonic() - t0) * 1000.0,
                                error=is_err,
                                client_id=clean_cid,
                                known_tool=is_known,
                            )
                        return res
                res = await call_next(ctx)
            except Exception:
                if metrics_registry is not None:
                    metrics_registry.record_call(
                        str(name or "unknown"),
                        (time.monotonic() - t0) * 1000.0,
                        error=True,
                        client_id=clean_cid,
                        known_tool=is_known,
                    )
                raise
            if metrics_registry is not None:
                is_err = (
                    bool(getattr(res, "isError", False))
                    or bool(getattr(res, "is_error", False))
                    or (isinstance(res, dict) and bool(res.get("isError")))
                )
                metrics_registry.record_call(
                    str(name or "unknown"),
                    (time.monotonic() - t0) * 1000.0,
                    error=is_err,
                    client_id=clean_cid,
                    known_tool=is_known,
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
