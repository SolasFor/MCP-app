"""Localhost-only authenticated admin REST API (monitoring, schedules, redacted diagnostics)."""
from __future__ import annotations

import asyncio
import hmac
import inspect
import json
from typing import Any, Callable
from urllib.parse import urlsplit

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

_ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_ALLOWED_CLIENT_IPS = frozenset({"127.0.0.1", "::1", "localhost"})
_TUNNEL_HEADERS = (
    "cf-ray",
    "cf-connecting-ip",
    "x-forwarded-for",
    "x-forwarded-host",
    "ngrok-trace-id",
    "tailscale-user-login",
)


def _extract_token(request: Request) -> str:
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return (request.headers.get("x-mcp-admin-token") or "").strip()


def _authorize_request(
    request: Request,
    admin_tokens: dict[str, frozenset[str]],
    required_scope: str,
) -> Response | None:
    host_hdr = (request.headers.get("host") or "").strip().lower()
    try:
        hostname = urlsplit(f"http://{host_hdr}").hostname or ""
    except ValueError:
        return JSONResponse({"error": "Invalid Host header"}, status_code=403)
    if hostname not in _ALLOWED_HOSTS:
        return JSONResponse({"error": "Admin API is strictly loopback-only"}, status_code=403)
    if any(hdr in request.headers for hdr in _TUNNEL_HEADERS):
        return JSONResponse({"error": "Forwarded/tunnel headers rejected on Admin API"}, status_code=403)
    if request.client and request.client.host not in _ALLOWED_CLIENT_IPS:
        return JSONResponse({"error": "Non-loopback client address rejected"}, status_code=403)

    presented = _extract_token(request)
    if not presented:
        return JSONResponse({"error": "Missing admin credentials"}, status_code=401)

    matched_scopes: frozenset[str] | None = None
    presented_b = presented.encode("utf-8")
    for expected_tok, scopes in admin_tokens.items():
        if expected_tok and hmac.compare_digest(presented_b, expected_tok.encode("utf-8")):
            matched_scopes = scopes
            break
    if matched_scopes is None:
        return JSONResponse({"error": "Invalid admin credentials"}, status_code=401)
    if required_scope not in matched_scopes:
        return JSONResponse({"error": f"Insufficient admin scope (requires {required_scope})"}, status_code=403)
    return None


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


async def _read_json_object(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if not raw.strip():
        return {}
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Request JSON body must be an object")
    return parsed


_LOOPBACK_HOSTS = _ALLOWED_HOSTS


class SecurityRevisionConflictError(ValueError):
    """Raised when optimistic-concurrency policy_revision check fails (HTTP 409)."""


class _AdminEndpoints:
    """Endpoint methods extracted from factory closure to keep handler complexity low."""

    def __init__(
        self,
        *,
        admin_tokens: dict[str, frozenset[str]],
        snapshot_provider: Callable[[], dict[str, Any]],
        scheduler_list_provider: Callable[[], list[dict[str, Any]]],
        scheduler_trigger_fn: Callable[[str], Any],
        diagnostics_export_fn: Callable[[], str],
        scheduler_history_provider: Callable[[], list[dict[str, Any]]] | None,
        scheduler_upsert_fn: Callable[[dict[str, Any]], dict[str, Any]] | None,
        scheduler_delete_fn: Callable[[str], bool] | None,
        scheduler_enable_fn: Callable[[str, bool], dict[str, Any]] | None,
        scheduler_event_fn: Callable[[str, dict[str, Any]], Any] | None,
        server_list_provider: Callable[[], list[dict[str, Any]]] | None = None,
        server_status_fn: Callable[[str], dict[str, Any]] | None = None,
        server_start_fn: Callable[[str, str, bool], dict[str, Any]] | None = None,
        server_stop_fn: Callable[[str], dict[str, Any]] | None = None,
        server_restart_fn: Callable[[str, str, bool], dict[str, Any]] | None = None,
        server_health_fn: Callable[[str], dict[str, Any]] | None = None,
        server_logs_fn: Callable[[str, str, int, int], dict[str, Any]] | None = None,
        server_metrics_fn: Callable[[str], dict[str, Any]] | None = None,
        server_autostart_fn: Callable[[], list[dict[str, Any]]] | None = None,
        workspace_run_task_fn: Callable[[str, str], Any] | None = None,
        security_snapshot_fn: Callable[[str], dict[str, Any]] | None = None,
        security_events_fn: Callable[..., dict[str, Any]] | None = None,
        security_revoke_client_fn: Callable[[str, dict[str, Any]], Any] | None = None,
        security_reset_client_fn: Callable[[str, dict[str, Any]], Any] | None = None,
        security_set_client_profile_fn: Callable[[str, dict[str, Any]], Any] | None = None,
        security_issue_temp_grant_fn: Callable[[str, dict[str, Any]], Any] | None = None,
        security_revoke_temp_grant_fn: Callable[[str, str], Any] | None = None,
        security_emergency_stop_fn: Callable[[dict[str, Any]], Any] | None = None,
        security_desktop_policy_fn: Callable[[dict[str, Any]], Any] | None = None,
        telemetry_snapshot_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self._tokens = admin_tokens
        self._snapshot = snapshot_provider
        self._list = scheduler_list_provider
        self._trigger = scheduler_trigger_fn
        self._diag = diagnostics_export_fn
        self._history = scheduler_history_provider
        self._upsert = scheduler_upsert_fn
        self._delete = scheduler_delete_fn
        self._enable = scheduler_enable_fn
        self._event = scheduler_event_fn
        self._srv_list = server_list_provider
        self._srv_status = server_status_fn
        self._srv_start = server_start_fn
        self._srv_stop = server_stop_fn
        self._srv_restart = server_restart_fn
        self._srv_health = server_health_fn
        self._srv_logs = server_logs_fn
        self._srv_metrics = server_metrics_fn
        self._srv_autostart = server_autostart_fn
        self._ws_run_task = workspace_run_task_fn
        self._sec_snapshot = security_snapshot_fn
        self._sec_events = security_events_fn
        self._sec_revoke_client = security_revoke_client_fn
        self._sec_reset_client = security_reset_client_fn
        self._sec_set_profile = security_set_client_profile_fn
        self._sec_issue_grant = security_issue_temp_grant_fn
        self._sec_revoke_grant = security_revoke_temp_grant_fn
        self._sec_emergency_stop = security_emergency_stop_fn
        self._sec_desktop_policy = security_desktop_policy_fn
        self._telemetry_snapshot = telemetry_snapshot_fn

    def _deny(self, request: Request, scope: str) -> Response | None:
        return _authorize_request(request, self._tokens, scope)

    async def retired_automation_read(self, request: Request) -> Response:
        return self._retired_automation(request, "admin:read")

    async def retired_automation_write(self, request: Request) -> Response:
        return self._retired_automation(request, "admin:write")

    def _retired_automation(self, request: Request, scope: str) -> Response:
        denied = self._deny(request, scope)
        if denied is not None:
            return denied
        return JSONResponse(
            {"error": "Automation has been retired; existing data is preserved.",
             "code": "automation_retired"},
            status_code=410,
        )

    async def get_monitoring(self, request: Request) -> Response:
        denied = self._deny(request, "admin:read")
        return denied if denied is not None else JSONResponse(self._snapshot())

    async def get_schedules(self, request: Request) -> Response:
        denied = self._deny(request, "admin:read")
        if denied is not None:
            return denied
        payload: dict[str, Any] = {"schedules": self._list()}
        if self._history is not None:
            payload["history"] = self._history()
        return JSONResponse(payload)

    async def get_schedule_history(self, request: Request) -> Response:
        denied = self._deny(request, "admin:read")
        if denied is not None:
            return denied
        runs = self._history() if self._history is not None else []
        return JSONResponse({"runs": runs})

    async def upsert_schedule(self, request: Request) -> Response:
        denied = self._deny(request, "admin:write")
        if denied is not None:
            return denied
        if self._upsert is None:
            return JSONResponse({"error": "Schedule mutation not configured"}, status_code=501)
        try:
            body = await _read_json_object(request)
            saved = await _maybe_await(self._upsert(body))
            return JSONResponse({"schedule": saved})
        except PermissionError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except (ValueError, json.JSONDecodeError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def delete_schedule(self, request: Request) -> Response:
        denied = self._deny(request, "admin:write")
        if denied is not None:
            return denied
        if self._delete is None:
            return JSONResponse({"error": "Schedule deletion not configured"}, status_code=501)
        sid = request.path_params["schedule_id"]
        try:
            removed = await _maybe_await(self._delete(sid))
            return JSONResponse({"removed": bool(removed)})
        except PermissionError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)

    async def set_schedule_enabled(self, request: Request) -> Response:
        denied = self._deny(request, "admin:write")
        if denied is not None:
            return denied
        if self._enable is None:
            return JSONResponse({"error": "Schedule enable toggle not configured"}, status_code=501)
        sid = request.path_params["schedule_id"]
        try:
            body = await _read_json_object(request)
            updated = await _maybe_await(self._enable(sid, bool(body.get("enabled", True))))
            return JSONResponse({"schedule": updated})
        except KeyError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        except PermissionError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except (ValueError, json.JSONDecodeError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def trigger_schedule(self, request: Request) -> Response:
        denied = self._deny(request, "admin:write")
        if denied is not None:
            return denied
        sid = request.path_params["schedule_id"]
        try:
            res = await _maybe_await(self._trigger(sid))
            return JSONResponse(res)
        except KeyError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)

    async def dispatch_event(self, request: Request) -> Response:
        denied = self._deny(request, "admin:write")
        if denied is not None:
            return denied
        if self._event is None:
            return JSONResponse({"error": "Event dispatch not configured"}, status_code=501)
        try:
            body = await _read_json_object(request)
            event_name = str(body.get("event_name") or "").strip()
            if not event_name:
                return JSONResponse({"error": "event_name is required"}, status_code=400)
            payload = body.get("payload")
            if payload is not None and not isinstance(payload, dict):
                return JSONResponse({"error": "payload must be a JSON object"}, status_code=400)
            runs = await _maybe_await(self._event(event_name, payload or {}))
            return JSONResponse({"runs": list(runs or ())})
        except (ValueError, json.JSONDecodeError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def export_diagnostics(self, request: Request) -> Response:
        denied = self._deny(request, "admin:read")
        if denied is not None:
            return denied
        return Response(content=self._diag(), media_type="application/json")

    @staticmethod
    def _error_response(exc: BaseException) -> Response:
        if isinstance(exc, SecurityRevisionConflictError):
            return JSONResponse({"error": str(exc)}, status_code=409)
        if isinstance(exc, PermissionError):
            return JSONResponse({"error": str(exc)}, status_code=403)
        if isinstance(exc, KeyError):
            return JSONResponse({"error": str(exc)}, status_code=404)
        if isinstance(exc, ValueError):
            return JSONResponse({"error": str(exc)}, status_code=400)
        return JSONResponse({"error": str(exc)}, status_code=500)

    async def list_servers(self, request: Request) -> Response:
        denied = self._deny(request, "admin:read")
        if denied is not None:
            return denied
        if self._srv_list is None:
            return JSONResponse({"error": "Server runtime not configured"}, status_code=501)
        try:
            items = await asyncio.to_thread(self._srv_list)
            return JSONResponse({"servers": list(items)})
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)

    async def autostart_servers(self, request: Request) -> Response:
        denied = self._deny(request, "admin:write")
        if denied is not None:
            return denied
        if self._srv_autostart is None:
            return JSONResponse({"error": "Server autostart not configured"}, status_code=501)
        try:
            items = await asyncio.to_thread(self._srv_autostart)
            return JSONResponse({"servers": list(items)})
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)

    async def server_status(self, request: Request) -> Response:
        denied = self._deny(request, "admin:read")
        if denied is not None:
            return denied
        if self._srv_status is None:
            return JSONResponse({"error": "Server runtime not configured"}, status_code=501)
        try:
            res = await asyncio.to_thread(self._srv_status, request.path_params["server_name"])
            return JSONResponse(res)
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)

    async def server_start(self, request: Request) -> Response:
        denied = self._deny(request, "admin:write")
        if denied is not None:
            return denied
        if self._srv_start is None:
            return JSONResponse({"error": "Server runtime not configured"}, status_code=501)
        try:
            body = await _read_json_object(request)
            res = await asyncio.to_thread(
                self._srv_start,
                request.path_params["server_name"],
                str(body.get("workspace_id") or ""),
                bool(body.get("wait_readiness", True)),
            )
            return JSONResponse(res)
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)

    async def server_stop(self, request: Request) -> Response:
        denied = self._deny(request, "admin:write")
        if denied is not None:
            return denied
        if self._srv_stop is None:
            return JSONResponse({"error": "Server runtime not configured"}, status_code=501)
        try:
            res = await asyncio.to_thread(self._srv_stop, request.path_params["server_name"])
            return JSONResponse(res)
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)

    async def server_restart(self, request: Request) -> Response:
        denied = self._deny(request, "admin:write")
        if denied is not None:
            return denied
        if self._srv_restart is None:
            return JSONResponse({"error": "Server runtime not configured"}, status_code=501)
        try:
            body = await _read_json_object(request)
            res = await asyncio.to_thread(
                self._srv_restart,
                request.path_params["server_name"],
                str(body.get("workspace_id") or ""),
                bool(body.get("wait_readiness", True)),
            )
            return JSONResponse(res)
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)

    async def server_health(self, request: Request) -> Response:
        denied = self._deny(request, "admin:write")
        if denied is not None:
            return denied
        if self._srv_health is None:
            return JSONResponse({"error": "Server runtime not configured"}, status_code=501)
        try:
            res = await asyncio.to_thread(self._srv_health, request.path_params["server_name"])
            return JSONResponse(res)
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)

    async def server_logs(self, request: Request) -> Response:
        denied = self._deny(request, "admin:read")
        if denied is not None:
            return denied
        if self._srv_logs is None:
            return JSONResponse({"error": "Server runtime not configured"}, status_code=501)
        try:
            stream = "stderr" if request.query_params.get("stream") == "stderr" else "stdout"
            offset = int(request.query_params.get("offset", "0") or "0")
            limit = int(request.query_params.get("limit", "16000") or "16000")
            res = await asyncio.to_thread(
                self._srv_logs,
                request.path_params["server_name"],
                stream,
                offset,
                limit,
            )
            return JSONResponse(res)
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)

    async def server_metrics(self, request: Request) -> Response:
        denied = self._deny(request, "admin:read")
        if denied is not None:
            return denied
        if self._srv_metrics is None:
            return JSONResponse({"error": "Server runtime not configured"}, status_code=501)
        try:
            res = await asyncio.to_thread(self._srv_metrics, request.path_params["server_name"])
            return JSONResponse(res)
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)

    async def run_workspace_task(self, request: Request) -> Response:
        denied = self._deny(request, "admin:write")
        if denied is not None:
            return denied
        if self._ws_run_task is None:
            return JSONResponse({"error": "Workspace task runner not configured"}, status_code=501)
        try:
            wid = request.path_params["workspace_id"]
            cname = request.path_params["command_name"]
            res = await _maybe_await(self._ws_run_task(wid, cname))
            return JSONResponse(res)
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)

    async def _run_security_read(
        self, request: Request, handler: Callable[..., Any] | None, *args: Any, **kwargs: Any
    ) -> Response:
        denied = self._deny(request, "admin:read")
        if denied is not None:
            return denied
        if handler is None:
            return JSONResponse({"error": "Security Center endpoint not configured"}, status_code=501)
        try:
            res = await _maybe_await(handler(*args, **kwargs))
            return JSONResponse(res)
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)

    async def _run_security_post(
        self, request: Request, handler: Callable[..., Any] | None, *, pass_client: bool = False
    ) -> Response:
        denied = self._deny(request, "admin:write")
        if denied is not None:
            return denied
        if handler is None:
            return JSONResponse({"error": "Security Center endpoint not configured"}, status_code=501)
        try:
            body = await _read_json_object(request)
            res = (
                await _maybe_await(handler(request.path_params["client_id"], body))
                if pass_client
                else await _maybe_await(handler(body))
            )
            return JSONResponse(res)
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)

    async def security_snapshot(self, request: Request) -> Response:
        cid = str(request.query_params.get("client_id") or "").strip()
        return await self._run_security_read(request, self._sec_snapshot, cid)

    async def security_events(self, request: Request) -> Response:
        qp = request.query_params
        return await self._run_security_read(
            request,
            self._sec_events,
            client_id=str(qp.get("client_id") or "").strip(),
            category=str(qp.get("category") or "").strip(),
            outcome=str(qp.get("outcome") or "").strip(),
            query=str(qp.get("query") or "").strip(),
            offset=int(qp.get("offset", "0") or "0"),
            limit=int(qp.get("limit", "50") or "50"),
        )

    async def security_revoke_client(self, request: Request) -> Response:
        return await self._run_security_post(request, self._sec_revoke_client, pass_client=True)

    async def security_reset_client(self, request: Request) -> Response:
        return await self._run_security_post(request, self._sec_reset_client, pass_client=True)

    async def security_set_client_profile(self, request: Request) -> Response:
        return await self._run_security_post(request, self._sec_set_profile, pass_client=True)

    async def security_issue_temp_grant(self, request: Request) -> Response:
        return await self._run_security_post(request, self._sec_issue_grant, pass_client=True)

    async def security_revoke_temp_grant(self, request: Request) -> Response:
        denied = self._deny(request, "admin:write")
        if denied is not None:
            return denied
        if self._sec_revoke_grant is None:
            return JSONResponse({"error": "Security Center endpoint not configured"}, status_code=501)
        try:
            body = await _read_json_object(request)
            exp_rev = str(
                request.query_params.get("expected_revision") or body.get("expected_revision") or ""
            ).strip()
            res = await _maybe_await(self._sec_revoke_grant(request.path_params["grant_id"], exp_rev))
            return JSONResponse(res)
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)

    async def security_emergency_stop(self, request: Request) -> Response:
        return await self._run_security_post(request, self._sec_emergency_stop, pass_client=False)

    async def security_desktop_policy(self, request: Request) -> Response:
        return await self._run_security_post(request, self._sec_desktop_policy, pass_client=False)

    async def telemetry_snapshot(self, request: Request) -> Response:
        denied = self._deny(request, "admin:read")
        if denied is not None:
            return denied
        if self._telemetry_snapshot is None:
            return JSONResponse({"error": "Telemetry snapshot not configured"}, status_code=501)
        try:
            snap = await asyncio.to_thread(self._telemetry_snapshot)
            return JSONResponse(snap)
        except Exception as exc:  # noqa: BLE001
            return self._error_response(exc)


def build_admin_app(
    *,
    admin_tokens: dict[str, frozenset[str]],
    snapshot_provider: Callable[[], dict[str, Any]],
    scheduler_list_provider: Callable[[], list[dict[str, Any]]],
    scheduler_trigger_fn: Callable[[str], Any],
    diagnostics_export_fn: Callable[[], str],
    automation_retired: bool = False,
    scheduler_history_provider: Callable[[], list[dict[str, Any]]] | None = None,
    scheduler_upsert_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    scheduler_delete_fn: Callable[[str], bool] | None = None,
    scheduler_enable_fn: Callable[[str, bool], dict[str, Any]] | None = None,
    scheduler_event_fn: Callable[[str, dict[str, Any]], Any] | None = None,
    server_list_provider: Callable[[], list[dict[str, Any]]] | None = None,
    server_status_fn: Callable[[str], dict[str, Any]] | None = None,
    server_start_fn: Callable[[str, str, bool], dict[str, Any]] | None = None,
    server_stop_fn: Callable[[str], dict[str, Any]] | None = None,
    server_restart_fn: Callable[[str, str, bool], dict[str, Any]] | None = None,
    server_health_fn: Callable[[str], dict[str, Any]] | None = None,
    server_logs_fn: Callable[[str, str, int, int], dict[str, Any]] | None = None,
    server_metrics_fn: Callable[[str], dict[str, Any]] | None = None,
    server_autostart_fn: Callable[[], list[dict[str, Any]]] | None = None,
    workspace_run_task_fn: Callable[[str, str], Any] | None = None,
    security_snapshot_fn: Callable[[str], dict[str, Any]] | None = None,
    security_events_fn: Callable[..., dict[str, Any]] | None = None,
    security_revoke_client_fn: Callable[[str, dict[str, Any]], Any] | None = None,
    security_reset_client_fn: Callable[[str, dict[str, Any]], Any] | None = None,
    security_set_client_profile_fn: Callable[[str, dict[str, Any]], Any] | None = None,
    security_issue_temp_grant_fn: Callable[[str, dict[str, Any]], Any] | None = None,
    security_revoke_temp_grant_fn: Callable[[str, str], Any] | None = None,
    security_emergency_stop_fn: Callable[[dict[str, Any]], Any] | None = None,
    security_desktop_policy_fn: Callable[[dict[str, Any]], Any] | None = None,
    telemetry_snapshot_fn: Callable[[], dict[str, Any]] | None = None,
) -> Starlette:
    """Create Starlette app enforcing loopback Host, no tunnel headers, and scoped bearer auth."""
    ep = _AdminEndpoints(
        admin_tokens=admin_tokens,
        snapshot_provider=snapshot_provider,
        scheduler_list_provider=scheduler_list_provider,
        scheduler_trigger_fn=scheduler_trigger_fn,
        diagnostics_export_fn=diagnostics_export_fn,
        scheduler_history_provider=scheduler_history_provider,
        scheduler_upsert_fn=scheduler_upsert_fn,
        scheduler_delete_fn=scheduler_delete_fn,
        scheduler_enable_fn=scheduler_enable_fn,
        scheduler_event_fn=scheduler_event_fn,
        server_list_provider=server_list_provider,
        server_status_fn=server_status_fn,
        server_start_fn=server_start_fn,
        server_stop_fn=server_stop_fn,
        server_restart_fn=server_restart_fn,
        server_health_fn=server_health_fn,
        server_logs_fn=server_logs_fn,
        server_metrics_fn=server_metrics_fn,
        server_autostart_fn=server_autostart_fn,
        workspace_run_task_fn=workspace_run_task_fn,
        security_snapshot_fn=security_snapshot_fn,
        security_events_fn=security_events_fn,
        security_revoke_client_fn=security_revoke_client_fn,
        security_reset_client_fn=security_reset_client_fn,
        security_set_client_profile_fn=security_set_client_profile_fn,
        security_issue_temp_grant_fn=security_issue_temp_grant_fn,
        security_revoke_temp_grant_fn=security_revoke_temp_grant_fn,
        security_emergency_stop_fn=security_emergency_stop_fn,
        security_desktop_policy_fn=security_desktop_policy_fn,
        telemetry_snapshot_fn=telemetry_snapshot_fn,
    )
    read_retired = ep.retired_automation_read
    write_retired = ep.retired_automation_write
    routes = [
        Route("/api/v1/monitoring", read_retired if automation_retired else ep.get_monitoring, methods=["GET"]),
        Route("/api/v1/schedules", read_retired if automation_retired else ep.get_schedules, methods=["GET"]),
        Route("/api/v1/schedules", write_retired if automation_retired else ep.upsert_schedule, methods=["POST"]),
        Route("/api/v1/schedules/history", read_retired if automation_retired else ep.get_schedule_history, methods=["GET"]),
        Route("/api/v1/schedules/{schedule_id}", write_retired if automation_retired else ep.delete_schedule, methods=["DELETE"]),
        Route("/api/v1/schedules/{schedule_id}/enabled", write_retired if automation_retired else ep.set_schedule_enabled, methods=["POST"]),
        Route("/api/v1/schedules/{schedule_id}/run", write_retired if automation_retired else ep.trigger_schedule, methods=["POST"]),
        Route("/api/v1/events", write_retired if automation_retired else ep.dispatch_event, methods=["POST"]),
        Route("/api/v1/diagnostics/export", read_retired if automation_retired else ep.export_diagnostics, methods=["GET"]),
        Route("/api/v1/servers", ep.list_servers, methods=["GET"]),
        Route("/api/v1/servers/autostart", ep.autostart_servers, methods=["POST"]),
        Route("/api/v1/servers/{server_name}/status", ep.server_status, methods=["GET"]),
        Route("/api/v1/servers/{server_name}/start", ep.server_start, methods=["POST"]),
        Route("/api/v1/servers/{server_name}/stop", ep.server_stop, methods=["POST"]),
        Route("/api/v1/servers/{server_name}/restart", ep.server_restart, methods=["POST"]),
        Route("/api/v1/servers/{server_name}/health", ep.server_health, methods=["POST"]),
        Route("/api/v1/servers/{server_name}/logs", ep.server_logs, methods=["GET"]),
        Route("/api/v1/servers/{server_name}/metrics", ep.server_metrics, methods=["GET"]),
        Route("/api/v1/workspaces/{workspace_id}/tasks/{command_name}/run", ep.run_workspace_task, methods=["POST"]),
        Route("/api/v1/security/snapshot", ep.security_snapshot, methods=["GET"]),
        Route("/api/v1/security/events", ep.security_events, methods=["GET"]),
        Route("/api/v1/security/clients/{client_id}/revoke", ep.security_revoke_client, methods=["POST"]),
        Route("/api/v1/security/clients/{client_id}/reset-overrides", ep.security_reset_client, methods=["POST"]),
        Route("/api/v1/security/clients/{client_id}/profile", ep.security_set_client_profile, methods=["POST"]),
        Route("/api/v1/security/clients/{client_id}/temp-grants", ep.security_issue_temp_grant, methods=["POST"]),
        Route("/api/v1/security/temp-grants/{grant_id}", ep.security_revoke_temp_grant, methods=["DELETE"]),
        Route("/api/v1/security/emergency-stop", ep.security_emergency_stop, methods=["POST"]),
        Route("/api/v1/security/desktop-policy", ep.security_desktop_policy, methods=["POST"]),
        Route("/api/v1/telemetry/snapshot", ep.telemetry_snapshot, methods=["GET"]),
    ]
    return Starlette(routes=routes)
