"""Loopback-only authenticated HTTP client for communicating with the local Admin REST API."""
from __future__ import annotations

from collections.abc import Callable
import http.client
import json
import socket
import threading
from typing import Any
import urllib.parse

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class AdminBackendUnavailableError(RuntimeError):
    """Raised when the local MCP backend Admin API is stopped or unreachable."""


class AdminRequestAmbiguousError(AdminBackendUnavailableError):
    """Raised when a request may have been accepted by backend before connection drop/timeout."""


class AdminApiError(RuntimeError):
    """Raised when the local Admin API returns a non-connection HTTP error response."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


class _CancellableHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection registering its underlying socket prior to blocking TCP connect/read."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        timeout: float,
        stop_event: threading.Event | None = None,
        on_socket_created: Callable[[http.client.HTTPConnection, socket.socket], None] | None = None,
    ) -> None:
        super().__init__(host, port, timeout=timeout)
        self._stop_event = stop_event
        self._on_socket_created = on_socket_created

    def connect(self) -> None:
        if self._stop_event is not None and self._stop_event.is_set():
            raise OSError("SSE stream connection cancelled before connect")
        infos = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM)
        if not infos:
            raise OSError(f"Cannot resolve loopback host {self.host!r}:{self.port}")
        last_err: OSError | None = None
        for af, socktype, proto, _canon, sa in infos:
            sock: socket.socket | None = None
            try:
                sock = socket.socket(af, socktype, proto)
                if self.timeout is not None:
                    sock.settimeout(float(self.timeout))
                if self._on_socket_created is not None:
                    self._on_socket_created(self, sock)
                if self._stop_event is not None and self._stop_event.is_set():
                    sock.close()
                    raise OSError("SSE stream connection cancelled during socket setup")
                sock.connect(sa)
                self.sock = sock
                return
            except OSError as exc:
                last_err = exc
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                if self._stop_event is not None and self._stop_event.is_set():
                    break
        raise last_err or OSError(f"Failed to connect to {self.host}:{self.port}")


class LocalAdminClient:
    """Strictly loopback-only REST client for GUI <-> backend Admin API control calls."""

    def __init__(
        self,
        *,
        port: int,
        token: str,
        host: str = "127.0.0.1",
        hook_token: str = "",
    ) -> None:
        clean_host = (host or "127.0.0.1").strip().lower()
        if clean_host not in _LOOPBACK_HOSTS:
            raise ValueError(f"Admin API host must be loopback, got {host!r}")
        if int(port) <= 0 or int(port) > 65535:
            raise ValueError(f"Invalid Admin API port: {port!r}")
        if not (token or "").strip():
            raise ValueError("Admin API token must not be empty")
        self._host = clean_host
        self._port = int(port)
        self._token = token
        self._hook_token = (hook_token or "").strip()
        self._host_header = f"[{clean_host}]:{self._port}" if ":" in clean_host else f"{clean_host}:{self._port}"

    def _request_raw(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        timeout: float = 15.0,
        bearer_override: str | None = None,
    ) -> tuple[int, str]:
        eff_token = self._token if bearer_override is None else bearer_override
        headers: dict[str, str] = {
            "Host": self._host_header,
            "Accept": "application/json",
            "Connection": "close",
        }
        if eff_token:
            headers["Authorization"] = f"Bearer {eff_token}"
        payload: bytes | None = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection(
                self._host,
                self._port,
                timeout=max(0.5, float(timeout)),
            )
            conn.connect()
        except (http.client.HTTPException, ConnectionError, TimeoutError, OSError) as exc:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
            raise AdminBackendUnavailableError(f"Backend Admin API unreachable: {exc}") from exc

        try:
            conn.request(method.upper(), path, body=payload, headers=headers)
            resp = conn.getresponse()
            status = int(resp.status)
            text = resp.read().decode("utf-8", errors="replace")
        except (http.client.HTTPException, ConnectionError, TimeoutError, OSError) as exc:
            raise AdminRequestAmbiguousError(
                f"Backend Admin API response lost/timed out after request dispatch: {exc}"
            ) from exc
        finally:
            try:
                conn.close()
            except OSError:
                pass

        if status >= 400:
            msg = text
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict) and parsed.get("error"):
                    msg = str(parsed["error"])
            except json.JSONDecodeError:
                pass
            raise AdminApiError(status, msg or f"Admin API HTTP {status}")
        return status, text

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        timeout: float = 15.0,
        bearer_override: str | None = None,
    ) -> dict[str, Any]:
        _status, text = self._request_raw(
            method,
            path,
            body=body,
            timeout=timeout,
            bearer_override=bearer_override,
        )
        parsed = json.loads(text) if text.strip() else {}
        if not isinstance(parsed, dict):
            raise AdminApiError(502, "Unexpected non-object response from Admin API")
        return parsed

    def get_monitoring(self, *, timeout: float = 5.0) -> dict[str, Any]:
        return self._request_json("GET", "/api/v1/monitoring", timeout=timeout)

    def telemetry_snapshot(self, *, range_key: str = "3m", timeout: float = 2.5) -> dict[str, Any]:
        clean = urllib.parse.quote(str(range_key or "3m").strip().lower(), safe="")
        return self._request_json("GET", f"/api/v1/telemetry/snapshot?range={clean}", timeout=timeout)

    def list_schedules_and_history(self, *, timeout: float = 5.0) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        data = self._request_json("GET", "/api/v1/schedules", timeout=timeout)
        schedules = data.get("schedules")
        history = data.get("history")
        if not isinstance(schedules, list):
            schedules = []
        if not isinstance(history, list):
            hist_data = self._request_json("GET", "/api/v1/schedules/history", timeout=timeout)
            raw_runs = hist_data.get("runs")
            history = raw_runs if isinstance(raw_runs, list) else []
        return list(schedules), list(history)

    def upsert_schedule(self, spec_dict: dict[str, Any], *, timeout: float = 5.0) -> dict[str, Any]:
        res = self._request_json("POST", "/api/v1/schedules", body=spec_dict, timeout=timeout)
        saved = res.get("schedule")
        return dict(saved) if isinstance(saved, dict) else res

    def delete_schedule(self, schedule_id: str, *, timeout: float = 5.0) -> bool:
        quoted = urllib.parse.quote(schedule_id, safe="")
        res = self._request_json("DELETE", f"/api/v1/schedules/{quoted}", timeout=timeout)
        return bool(res.get("removed", False))

    def set_schedule_enabled(self, schedule_id: str, enabled: bool, *, timeout: float = 5.0) -> dict[str, Any]:
        quoted = urllib.parse.quote(schedule_id, safe="")
        res = self._request_json(
            "POST", f"/api/v1/schedules/{quoted}/enabled", body={"enabled": bool(enabled)}, timeout=timeout
        )
        updated = res.get("schedule")
        return dict(updated) if isinstance(updated, dict) else res

    def trigger_schedule(self, schedule_id: str, *, timeout: float = 130.0) -> dict[str, Any]:
        quoted = urllib.parse.quote(schedule_id, safe="")
        return self._request_json("POST", f"/api/v1/schedules/{quoted}/run", body={}, timeout=timeout)

    def emit_event(
        self, event_name: str, payload: dict[str, Any] | None = None, *, timeout: float = 5.0
    ) -> list[dict[str, Any]]:
        res = self._request_json(
            "POST",
            "/api/v1/events",
            body={"event_name": event_name, "payload": payload or {}},
            timeout=timeout,
        )
        runs = res.get("runs")
        return list(runs) if isinstance(runs, list) else []

    def export_diagnostics(self, *, timeout: float = 5.0) -> str:
        _status, text = self._request_raw("GET", "/api/v1/diagnostics/export", timeout=timeout)
        return text

    def list_servers(self, *, timeout: float = 5.0) -> list[dict[str, Any]]:
        res = self._request_json("GET", "/api/v1/servers", timeout=timeout)
        items = res.get("servers")
        return list(items) if isinstance(items, list) else []

    def autostart_servers(self, *, timeout: float = 120.0) -> list[dict[str, Any]]:
        res = self._request_json("POST", "/api/v1/servers/autostart", body={}, timeout=timeout)
        items = res.get("servers")
        return list(items) if isinstance(items, list) else []

    def server_status(self, name: str, *, timeout: float = 5.0) -> dict[str, Any]:
        quoted = urllib.parse.quote(name, safe="")
        return self._request_json("GET", f"/api/v1/servers/{quoted}/status", timeout=timeout)

    def start_server(
        self, name: str, *, workspace_id: str = "", wait_readiness: bool = True, timeout: float = 130.0
    ) -> dict[str, Any]:
        quoted = urllib.parse.quote(name, safe="")
        return self._request_json(
            "POST",
            f"/api/v1/servers/{quoted}/start",
            body={"workspace_id": workspace_id, "wait_readiness": bool(wait_readiness)},
            timeout=timeout,
        )

    def stop_server(self, name: str, *, timeout: float = 30.0) -> dict[str, Any]:
        quoted = urllib.parse.quote(name, safe="")
        return self._request_json("POST", f"/api/v1/servers/{quoted}/stop", body={}, timeout=timeout)

    def restart_server(
        self, name: str, *, workspace_id: str = "", wait_readiness: bool = True, timeout: float = 130.0
    ) -> dict[str, Any]:
        quoted = urllib.parse.quote(name, safe="")
        return self._request_json(
            "POST",
            f"/api/v1/servers/{quoted}/restart",
            body={"workspace_id": workspace_id, "wait_readiness": bool(wait_readiness)},
            timeout=timeout,
        )

    def health_server(self, name: str, *, timeout: float = 30.0) -> dict[str, Any]:
        quoted = urllib.parse.quote(name, safe="")
        return self._request_json("POST", f"/api/v1/servers/{quoted}/health", body={}, timeout=timeout)

    def server_logs(
        self, name: str, *, stream: str = "stdout", offset: int = 0, limit: int = 16000, timeout: float = 5.0
    ) -> dict[str, Any]:
        quoted = urllib.parse.quote(name, safe="")
        q = urllib.parse.urlencode({"stream": stream, "offset": int(offset), "limit": int(limit)})
        return self._request_json("GET", f"/api/v1/servers/{quoted}/logs?{q}", timeout=timeout)

    def server_metrics(self, name: str, *, timeout: float = 5.0) -> dict[str, Any]:
        quoted = urllib.parse.quote(name, safe="")
        return self._request_json("GET", f"/api/v1/servers/{quoted}/metrics", timeout=timeout)

    def run_workspace_task(self, workspace_id: str, command_name: str, *, timeout: float = 610.0) -> dict[str, Any]:
        q_wid = urllib.parse.quote(workspace_id, safe="")
        q_cmd = urllib.parse.quote(command_name, safe="")
        return self._request_json(
            "POST", f"/api/v1/workspaces/{q_wid}/tasks/{q_cmd}/run", body={}, timeout=timeout
        )

    # ------------------------------------------------------------------ Security Center (N06)
    def security_snapshot(self, *, client_id: str = "", timeout: float = 5.0) -> dict[str, Any]:
        suffix = f"?{urllib.parse.urlencode({'client_id': client_id})}" if client_id else ""
        return self._request_json("GET", f"/api/v1/security/snapshot{suffix}", timeout=timeout)

    def security_events(
        self,
        *,
        client_id: str = "",
        category: str = "",
        outcome: str = "",
        query: str = "",
        offset: int = 0,
        limit: int = 50,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        params = {
            "client_id": client_id,
            "category": category,
            "outcome": outcome,
            "query": query,
            "offset": int(offset),
            "limit": int(limit),
        }
        clean = {k: v for k, v in params.items() if v != "" or k in ("offset", "limit")}
        return self._request_json(
            "GET", f"/api/v1/security/events?{urllib.parse.urlencode(clean)}", timeout=timeout
        )

    def security_revoke_client(
        self, client_id: str, *, reason: str = "", expected_revision: str = "", timeout: float = 10.0
    ) -> dict[str, Any]:
        q_cid = urllib.parse.quote(client_id, safe="")
        return self._request_json(
            "POST",
            f"/api/v1/security/clients/{q_cid}/revoke",
            body={"reason": reason, "expected_revision": expected_revision},
            timeout=timeout,
        )

    def security_reset_client_overrides(
        self, client_id: str, *, expected_revision: str = "", timeout: float = 5.0
    ) -> dict[str, Any]:
        q_cid = urllib.parse.quote(client_id, safe="")
        return self._request_json(
            "POST",
            f"/api/v1/security/clients/{q_cid}/reset-overrides",
            body={"expected_revision": expected_revision},
            timeout=timeout,
        )

    def security_set_client_profile(
        self,
        client_id: str,
        *,
        profile: str,
        allowlist: dict[str, Any] | None = None,
        tool_policy: dict[str, Any] | None = None,
        expected_revision: str = "",
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        q_cid = urllib.parse.quote(client_id, safe="")
        body: dict[str, Any] = {"profile": profile, "expected_revision": expected_revision}
        if allowlist is not None:
            body["allowlist"] = allowlist
        if tool_policy is not None:
            body["tool_policy"] = tool_policy
        return self._request_json("POST", f"/api/v1/security/clients/{q_cid}/profile", body=body, timeout=timeout)

    def security_issue_temp_grant(
        self,
        client_id: str,
        *,
        duration_minutes: int,
        profile: str,
        windows_commands: list[str] | tuple[str, ...] = (),
        ssh_hosts: list[str] | tuple[str, ...] = (),
        reason: str = "",
        expected_revision: str = "",
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        q_cid = urllib.parse.quote(client_id, safe="")
        return self._request_json(
            "POST",
            f"/api/v1/security/clients/{q_cid}/temp-grants",
            body={
                "duration_minutes": int(duration_minutes),
                "profile": profile,
                "windows_commands": list(windows_commands),
                "ssh_hosts": list(ssh_hosts),
                "reason": reason,
                "expected_revision": expected_revision,
            },
            timeout=timeout,
        )

    def security_revoke_temp_grant(
        self, grant_id: str, *, expected_revision: str = "", timeout: float = 5.0
    ) -> dict[str, Any]:
        q_gid = urllib.parse.quote(grant_id, safe="")
        suffix = (
            f"?{urllib.parse.urlencode({'expected_revision': expected_revision})}"
            if expected_revision
            else ""
        )
        return self._request_json("DELETE", f"/api/v1/security/temp-grants/{q_gid}{suffix}", timeout=timeout)

    def security_set_emergency_stop(
        self, active: bool, *, reason: str = "", expected_revision: str = "", timeout: float = 5.0
    ) -> dict[str, Any]:
        return self._request_json(
            "POST",
            "/api/v1/security/emergency-stop",
            body={"active": bool(active), "reason": reason, "expected_revision": expected_revision},
            timeout=timeout,
        )

    def security_update_desktop_policy(
        self, payload: dict[str, Any], *, timeout: float = 5.0
    ) -> dict[str, Any]:
        return self._request_json("POST", "/api/v1/security/desktop-policy", body=payload, timeout=timeout)

    # ------------------------------------------------------------------ Activity & Dynamic Island (v1.4.0)
    def activity_snapshot(self, *, timeout: float = 2.5) -> dict[str, Any]:
        return self._request_json("GET", "/api/v1/activity/snapshot", timeout=timeout)

    def activity_agents(self, *, timeout: float = 2.5) -> dict[str, Any]:
        return self._request_json("GET", "/api/v1/activity/agents", timeout=timeout)

    def post_agent_hook(
        self,
        payload: dict[str, Any],
        *,
        hook_token: str = "",
        timeout: float = 3.0,
    ) -> dict[str, Any]:
        """Post an agent lifecycle hook using ONLY an isolated least-privilege hook token."""
        eff_hook_token = (hook_token or self._hook_token).strip()
        return self._request_json(
            "POST",
            "/api/v1/activity/agent-hook",
            body=payload,
            timeout=timeout,
            bearer_override=eff_hook_token,
        )

    def cancel_task(self, task_id: str, *, timeout: float = 5.0) -> dict[str, Any]:
        q_tid = urllib.parse.quote(task_id, safe="")
        return self._request_json("POST", f"/api/v1/tasks/{q_tid}/cancel", body={}, timeout=timeout)

    def open_activity_stream(
        self,
        *,
        connect_timeout: float = 5.0,
        read_timeout: float = 30.0,
        stop_event: threading.Event | None = None,
        on_socket_created: Callable[[http.client.HTTPConnection, socket.socket], None] | None = None,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        """Open a long-lived loopback SSE stream for push activity events without polling."""
        conn: http.client.HTTPConnection | None = None
        try:
            conn = _CancellableHTTPConnection(
                self._host,
                self._port,
                timeout=max(0.5, float(connect_timeout)),
                stop_event=stop_event,
                on_socket_created=on_socket_created,
            )
            conn.connect()
            conn.request(
                "GET",
                "/api/v1/activity/stream",
                headers={
                    "Host": self._host_header,
                    "Authorization": f"Bearer {self._token}",
                    "Accept": "text/event-stream",
                    "Cache-Control": "no-cache",
                },
            )
            resp = conn.getresponse()
            if int(resp.status) >= 400:
                text = resp.read(2048).decode("utf-8", errors="replace")
                conn.close()
                raise AdminApiError(int(resp.status), text or f"Admin SSE HTTP {resp.status}")
            if conn.sock is not None:
                conn.sock.settimeout(max(1.0, float(read_timeout)))
            return conn, resp
        except AdminApiError:
            raise
        except (http.client.HTTPException, ConnectionError, TimeoutError, OSError) as exc:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
            raise AdminBackendUnavailableError(f"Backend Admin SSE unreachable: {exc}") from exc
