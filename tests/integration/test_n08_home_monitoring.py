"""Integration tests for N08 backend telemetry endpoint, OAuth/task/gateway counts, and HomePage."""
from __future__ import annotations

import asyncio
import gc
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from mcp.server.auth.provider import AccessToken
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyHttpUrl
from PyQt6 import sip
from PyQt6.QtWidgets import QApplication
from starlette.testclient import TestClient

from app.config import Settings
from app.core.admin_client import AdminBackendUnavailableError
from app.core.service_manager import Overall, ServiceManager
from app.ui import theme
from app.ui.components.cards import Card
from app.ui.home_telemetry import _ACTIVE_TELEMETRY_WORKERS, HomeTelemetryController
from app.ui.i18n import LANG_EN, LANG_RU, i18n
from app.ui.main_window import MainWindow
from backend.automation.scheduler import ScheduleSpec
from backend.gateway.models import UpstreamServerProfile
from backend.gateway.store import GatewayConfigStore
from backend.tasks.models import STATUS_FAILED, STATUS_SUCCEEDED, TaskSpec
from tests.fixtures.n07a_environment import assert_server_isolated, isolated_server


def _seed_client(srv, client_id: str, *, secret: str = "client-secret-top-xyz") -> AccessToken:
    srv.oauth_provider.store.save_client(
        OAuthClientInformationFull(
            client_id=client_id,
            client_name=f"Client {client_id}",
            client_secret=secret,
            redirect_uris=[AnyHttpUrl("http://127.0.0.1:9099/cb")],
        )
    )
    srv.oauth_provider.store.mark_approved(client_id)
    tok = AccessToken(
        token=f"tok-{client_id}-val",
        client_id=client_id,
        scopes=["mcp:read"],
        expires_at=int(time.time()) + 3600,
        resource=srv.RESOURCE_URL,
    )
    srv.oauth_provider.store.save_token(tok, "access", f"fam-{client_id}")
    return tok


class N08BackendTelemetryIntegrationTests(unittest.TestCase):
    def test_telemetry_endpoint_security_truthful_clients_tasks_gateway_and_revoke(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            secret_canary = "canary-owner-secret-token-7788"
            with isolated_server(
                root,
                MCP_SECRET_TOKEN=secret_canary,
                MCP_ADMIN_TOKEN="adm-n08-token-9999",
                MCP_PUBLIC_URL="https://n08.example.com/mcp",
                MCP_JSON_RESPONSE="1",
            ) as srv:
                assert_server_isolated(srv, root)

                # Seed 2 registered & approved clients with valid tokens BEFORE any real MCP activity.
                tok_a = _seed_client(srv, "n08-client-a", secret="secret-client-a-12345")
                _seed_client(srv, "n08-client-b", secret="secret-client-b-67890")
                srv.oauth_execution.set_client_profile("n08-client-a", "safe")
                srv.oauth_execution.set_client_profile("n08-client-b", "allowlist")

                # Seed real tasks across statuses.
                rec_run = srv.TASK_STORE.create_running_task(
                    owner_client_id="n08-client-a",
                    profile="allowlist",
                    title="running-job",
                    spec=TaskSpec(kind="windows", command="echo hi", timeout=10),
                )
                self.assertEqual(rec_run.status, "running")
                rec_q, _ = srv.TASK_STORE.create_task(
                    owner_client_id="n08-client-a",
                    profile="allowlist",
                    title="queued-job",
                    spec=TaskSpec(kind="windows", command="echo q", timeout=10),
                )
                self.assertEqual(rec_q.status, "queued")
                rec_ok, _ = srv.TASK_STORE.create_task(
                    owner_client_id="n08-client-a",
                    profile="allowlist",
                    title="done-job",
                    spec=TaskSpec(kind="windows", command="echo ok", timeout=10),
                )
                srv.TASK_STORE.mark_finished(rec_ok.task_id, status=STATUS_SUCCEEDED, exit_code=0)
                rec_fail, _ = srv.TASK_STORE.create_task(
                    owner_client_id="n08-client-a",
                    profile="allowlist",
                    title="fail-job",
                    spec=TaskSpec(kind="windows", command="echo fail", timeout=10),
                )
                srv.TASK_STORE.mark_finished(
                    rec_fail.task_id, status=STATUS_FAILED, exit_code=1, error="boom"
                )

                # Seed Gateway store profile cleanly without spawning external child processes.
                gw_store = GatewayConfigStore(srv.GATEWAY_STORE.path)
                gw_store.upsert(
                    UpstreamServerProfile(
                        server_id="gw_demo",
                        name="Demo Upstream",
                        transport="stdio",
                        command="python",
                        args=["-c", "pass"],
                        enabled=False,
                        approved_by_owner=True,
                    )
                )

                # 1. Endpoint stays absent on public MCP ASGI app
                public_tc = TestClient(srv.build_app())
                self.assertIn(public_tc.get("/api/v1/telemetry/snapshot").status_code, (401, 404))

                # 2. Loopback Admin API security gates (401, 403 host, 403 tunnel headers, 403 non-loopback, 410 legacy)
                admin_app = srv.build_local_admin_app(read_only_token="ro-n08-tok")
                tc = TestClient(admin_app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 52100))
                self.assertEqual(tc.get("/api/v1/telemetry/snapshot").status_code, 401)
                self.assertEqual(
                    tc.get(
                        "/api/v1/telemetry/snapshot",
                        headers={"Authorization": "Bearer ro-n08-tok", "Host": "evil.example.com"},
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    tc.get(
                        "/api/v1/telemetry/snapshot",
                        headers={"Authorization": "Bearer ro-n08-tok", "Cf-Ray": "abc"},
                    ).status_code,
                    403,
                )
                remote_tc = TestClient(
                    admin_app, base_url="http://127.0.0.1:8001", client=("198.51.100.10", 52100)
                )
                self.assertEqual(
                    remote_tc.get(
                        "/api/v1/telemetry/snapshot",
                        headers={"Authorization": "Bearer ro-n08-tok"},
                    ).status_code,
                    403,
                )
                # Legacy endpoint remains retired (410)
                self.assertEqual(
                    tc.get(
                        "/api/v1/monitoring",
                        headers={"Authorization": "Bearer ro-n08-tok"},
                    ).status_code,
                    410,
                )

                # 3. Registered/approved clients MUST NOT count as active before real MCP calls
                initial = tc.get(
                    "/api/v1/telemetry/snapshot",
                    headers={"Authorization": "Bearer ro-n08-tok"},
                )
                self.assertEqual(initial.status_code, 200)
                d0 = initial.json()
                self.assertEqual(d0["clients"]["registered"], 2)
                self.assertEqual(d0["clients"]["approved"], 2)
                self.assertEqual(d0["clients"]["active"], 0)
                self.assertEqual(d0["tasks"]["running"], 1)
                self.assertEqual(d0["tasks"]["queued"], 1)
                self.assertEqual(d0["tasks"]["succeeded"], 1)
                self.assertEqual(d0["tasks"]["failed"], 1)
                self.assertEqual(d0["gateway"]["configured"], 1)
                self.assertEqual(d0["gateway"]["enabled"], 0)

                # 4. Real authenticated HTTP /mcp requests update counters, latency, series & active client count
                with TestClient(srv.build_app()) as mcp_tc:
                    hdrs = {
                        "Authorization": f"Bearer {tok_a.token}",
                        "Host": "n08.example.com",
                        "Accept": "application/json, text/event-stream",
                    }
                    r_init = mcp_tc.post(
                        "/mcp",
                        headers=hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": {},
                                "clientInfo": {"name": "n08-test", "version": "1"},
                            },
                        },
                    )
                    self.assertEqual(r_init.status_code, 200)
                    sid = r_init.headers.get("mcp-session-id")
                    if sid:
                        hdrs["mcp-session-id"] = sid
                    mcp_tc.post(
                        "/mcp",
                        headers=hdrs,
                        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    )
                    r_list = mcp_tc.post(
                        "/mcp",
                        headers=hdrs,
                        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                    )
                    self.assertEqual(r_list.status_code, 200)
                    r_ok = mcp_tc.post(
                        "/mcp",
                        headers=hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "server_info", "arguments": {}},
                        },
                    )
                    self.assertEqual(r_ok.status_code, 200)
                    r_denied = mcp_tc.post(
                        "/mcp",
                        headers=hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {
                                "name": "oauth_windows_command",
                                "arguments": {"command": "whoami"},
                            },
                        },
                    )
                    self.assertEqual(r_denied.status_code, 200)
                    self.assertIn("error", r_denied.json())

                after = tc.get(
                    "/api/v1/telemetry/snapshot",
                    headers={"Authorization": "Bearer adm-n08-token-9999"},
                )
                self.assertEqual(after.status_code, 200)
                text = after.text
                self.assertNotIn(secret_canary, text)
                self.assertNotIn("secret-client-a-12345", text)
                self.assertNotIn("tok-n08-client-a-val", text)
                self.assertNotIn("echo hi", text)

                d1 = after.json()
                self.assertEqual(d1["clients"]["active"], 1)
                self.assertGreaterEqual(d1["mcp"]["total_requests"], 4)
                self.assertGreaterEqual(d1["mcp"]["error_requests"], 1)
                self.assertEqual(len(d1["mcp"]["series"]), 36)
                self.assertGreaterEqual(d1["mcp"]["p95_latency_ms"], 0.0)

                # 5. Revoking the active client immediately drops active client count to 0
                rev_resp = tc.post(
                    "/api/v1/security/clients/n08-client-a/revoke",
                    headers={"Authorization": "Bearer adm-n08-token-9999"},
                    json={"reason": "N08 revoke test"},
                )
                self.assertEqual(rev_resp.status_code, 200)
                d2 = tc.get(
                    "/api/v1/telemetry/snapshot",
                    headers={"Authorization": "Bearer ro-n08-tok"},
                ).json()
                self.assertEqual(d2["clients"]["active"], 0)

    def test_synthetic_tool_names_aggregated_and_single_counted_in_both_auth_modes(self) -> None:
        synthetic_name = "synthetic.probe/v1:unregistered_tool"
        # Part A: OAuth enabled mode (make_tool_middleware + invoke_playground_tool + scheduler)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_a:
            root_a = Path(tmp_a)
            with isolated_server(
                root_a,
                MCP_ENABLE_OAUTH="1",
                MCP_SECRET_TOKEN="oauth-owner-tok-n08",
                MCP_ADMIN_TOKEN="adm-n08-tok-a",
                MCP_PUBLIC_URL="https://n08-synth-a.example.com/mcp",
                MCP_JSON_RESPONSE="1",
            ) as srv:
                assert_server_isolated(srv, root_a)
                tok = _seed_client(srv, "n08-synth-client")
                srv.oauth_execution.set_client_profile("n08-synth-client", "safe")

                with TestClient(srv.build_app()) as mcp_tc:
                    hdrs = {
                        "Authorization": f"Bearer {tok.token}",
                        "Host": "n08-synth-a.example.com",
                        "Accept": "application/json, text/event-stream",
                    }
                    r_init = mcp_tc.post(
                        "/mcp",
                        headers=hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": {},
                                "clientInfo": {"name": "n08-synth", "version": "1"},
                            },
                        },
                    )
                    self.assertEqual(r_init.status_code, 200)
                    sid = r_init.headers.get("mcp-session-id")
                    if sid:
                        hdrs["mcp-session-id"] = sid
                    mcp_tc.post(
                        "/mcp",
                        headers=hdrs,
                        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    )
                    self.assertEqual(
                        mcp_tc.post(
                            "/mcp",
                            headers=hdrs,
                            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                        ).status_code,
                        200,
                    )
                    self.assertEqual(
                        mcp_tc.post(
                            "/mcp",
                            headers=hdrs,
                            json={
                                "jsonrpc": "2.0",
                                "id": 3,
                                "method": "tools/call",
                                "params": {"name": "server_info", "arguments": {}},
                            },
                        ).status_code,
                        200,
                    )
                    r_synth = mcp_tc.post(
                        "/mcp",
                        headers=hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {"name": synthetic_name, "arguments": {}},
                        },
                    )
                    self.assertEqual(r_synth.status_code, 200)
                    self.assertEqual(
                        mcp_tc.post(
                            "/mcp",
                            headers=hdrs,
                            json={
                                "jsonrpc": "2.0",
                                "id": 5,
                                "method": "tools/call",
                                "params": {
                                    "name": "oauth_windows_command",
                                    "arguments": {"command": "whoami"},
                                },
                            },
                        ).status_code,
                        200,
                    )

                snap_oauth = srv.METRICS_REGISTRY.snapshot(include_tools=True)
                self.assertEqual(snap_oauth["total_requests"], 6)
                self.assertEqual(snap_oauth["tool_calls"], 3)
                self.assertNotIn(synthetic_name, snap_oauth["tools"])
                self.assertEqual(snap_oauth["tools"]["__unknown__"]["calls"], 1)
                self.assertEqual(snap_oauth["tools"]["__unknown__"]["errors"], 1)
                self.assertEqual(snap_oauth["tools"]["server_info"]["calls"], 1)
                self.assertEqual(snap_oauth["tools"]["oauth_windows_command"]["calls"], 1)

                # Direct server.py helpers must also avoid storing arbitrary tool names and never double-count
                async def _exercise_server_helpers() -> None:
                    await srv.invoke_playground_tool("synthetic_pg_tool")
                    await srv.invoke_playground_tool("synthetic_pg_bad_profile", profile="bogus")
                    await srv.invoke_playground_tool("server_info")
                    with self.assertRaises(PermissionError):
                        await srv._execute_scheduled_tool_async(
                            ScheduleSpec(
                                schedule_id="s1",
                                name="s1",
                                trigger_type="interval",
                                tool_name="synthetic_sched_tool",
                                client_id="owner",
                                interval_seconds=60,
                            ),
                            "idem-1",
                        )

                asyncio.run(_exercise_server_helpers())
                snap_oauth_after = srv.METRICS_REGISTRY.snapshot(include_tools=True)
                self.assertNotIn("synthetic_pg_tool", snap_oauth_after["tools"])
                self.assertNotIn("synthetic_pg_bad_profile", snap_oauth_after["tools"])
                self.assertNotIn("synthetic_sched_tool", snap_oauth_after["tools"])
                self.assertEqual(snap_oauth_after["tools"]["__unknown__"]["calls"], 4)
                self.assertEqual(snap_oauth_after["tools"]["server_info"]["calls"], 2)
                self.assertEqual(snap_oauth_after["total_requests"], 10)
                self.assertEqual(snap_oauth_after["tool_calls"], 7)

        # Part B: Non-OAuth Bearer mode (make_metrics_middleware)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_b:
            root_b = Path(tmp_b)
            with isolated_server(
                root_b,
                MCP_ENABLE_OAUTH="0",
                MCP_SECRET_TOKEN="static-bearer-n08",
                MCP_ADMIN_TOKEN="adm-n08-tok-b",
                MCP_PUBLIC_URL="http://127.0.0.1:8000/mcp",
                MCP_JSON_RESPONSE="1",
            ) as srv2:
                assert_server_isolated(srv2, root_b)
                with TestClient(srv2.build_app()) as mcp_tc2:
                    hdrs2 = {
                        "Authorization": "Bearer static-bearer-n08",
                        "Host": "127.0.0.1:8000",
                        "Accept": "application/json, text/event-stream",
                    }
                    r_init2 = mcp_tc2.post(
                        "/mcp",
                        headers=hdrs2,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": {},
                                "clientInfo": {"name": "n08-noauth", "version": "1"},
                            },
                        },
                    )
                    self.assertEqual(r_init2.status_code, 200)
                    sid2 = r_init2.headers.get("mcp-session-id")
                    if sid2:
                        hdrs2["mcp-session-id"] = sid2
                    mcp_tc2.post(
                        "/mcp",
                        headers=hdrs2,
                        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    )
                    self.assertEqual(
                        mcp_tc2.post(
                            "/mcp",
                            headers=hdrs2,
                            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                        ).status_code,
                        200,
                    )
                    self.assertEqual(
                        mcp_tc2.post(
                            "/mcp",
                            headers=hdrs2,
                            json={
                                "jsonrpc": "2.0",
                                "id": 3,
                                "method": "tools/call",
                                "params": {"name": "server_info", "arguments": {}},
                            },
                        ).status_code,
                        200,
                    )
                    self.assertEqual(
                        mcp_tc2.post(
                            "/mcp",
                            headers=hdrs2,
                            json={
                                "jsonrpc": "2.0",
                                "id": 4,
                                "method": "tools/call",
                                "params": {"name": synthetic_name, "arguments": {}},
                            },
                        ).status_code,
                        200,
                    )

                snap_no_oauth = srv2.METRICS_REGISTRY.snapshot(include_tools=True)
                self.assertEqual(snap_no_oauth["total_requests"], 5)
                self.assertEqual(snap_no_oauth["tool_calls"], 2)
                self.assertEqual(snap_no_oauth["error_requests"], 1)
                self.assertNotIn(synthetic_name, snap_no_oauth["tools"])
                self.assertEqual(snap_no_oauth["tools"]["__unknown__"]["calls"], 1)
                self.assertEqual(snap_no_oauth["tools"]["__unknown__"]["errors"], 1)
                self.assertEqual(snap_no_oauth["tools"]["server_info"]["calls"], 1)
                self.assertEqual(snap_no_oauth["tools"]["server_info"]["errors"], 0)


class N08HomePageAndControllerGUITests(unittest.TestCase):
    _app: QApplication

    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.data_dir = Path(self._tmp.name) / "appdata" / "MCPApp"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._orig_appdata = os.environ.get("APPDATA")
        self._orig_local = os.environ.get("LOCALAPPDATA")
        os.environ["APPDATA"] = str(self.data_dir.parent)
        os.environ["LOCALAPPDATA"] = str(Path(self._tmp.name) / "local")
        i18n.set_language(LANG_RU)
        theme.manager().set_typography()
        theme.apply(self._app, theme.THEME_DARK)
        self._patches = [
            patch("app.paths.user_data_dir", return_value=self.data_dir),
            patch("app.core.service_manager.user_data_dir", return_value=self.data_dir),
            patch("app.core.domain_state.user_data_dir", return_value=self.data_dir),
            patch("app.config.user_data_dir", return_value=self.data_dir),
            patch("app.ui.main_window.user_data_dir", return_value=self.data_dir),
            patch(
                "app.ui.main_window.default_store_path",
                return_value=self.data_dir / "oauth" / "connections.sqlite3",
            ),
        ]
        for p in self._patches:
            p.start()
        self.settings = Settings()
        self.manager = ServiceManager(self.settings)
        self.window = MainWindow(self.manager, self.settings, tray_available=False)

    def tearDown(self) -> None:
        try:
            self.window.allow_close()
            self.window.close()
            self.manager.stop_all()
        finally:
            i18n.set_language(LANG_RU)
            theme.manager().set_typography()
            theme.apply(self._app, theme.THEME_DARK)
            for p in reversed(self._patches):
                p.stop()
            if self._orig_appdata is None:
                os.environ.pop("APPDATA", None)
            else:
                os.environ["APPDATA"] = self._orig_appdata
            if self._orig_local is None:
                os.environ.pop("LOCALAPPDATA", None)
            else:
                os.environ["LOCALAPPDATA"] = self._orig_local
            self._tmp.cleanup()

    def test_controller_restart_stale_stopped_and_nonblocking_gui(self) -> None:
        hp = self.window.home_page
        self.assertEqual(len(hp.findChildren(Card)), 1)
        self.assertFalse(hasattr(hp, "quick_links"))

        # GUI empty local metrics_registry must NOT produce fake server metrics on HomePage
        self.window.metrics_registry.record_call("server_info", 25.0)
        self.assertEqual(hp.metric_values["requests"].text(), "—")
        self.assertEqual(hp.metric_values["cpu"].text(), "—")

        # Prepare deterministic fake Admin API clients covering restart & slow fetch
        state = {"mode": "v1", "delay": 0.0, "fail": False}

        def _make_snap(inst: str, reqs: int, pid: int, uptime: int) -> dict:
            now = time.time()
            return {
                "schema_version": 1,
                "collected_at": now,
                "backend_running": True,
                "system": {
                    "cpu_percent": 18.5,
                    "ram_total_mb": 16384.0,
                    "ram_used_mb": 6144.0,
                    "ram_percent": 37.5,
                    "disk_free_gb": 120.4,
                    "disk_percent": 55.0,
                    "process_cpu_percent": 2.4,
                    "process_ram_mb": 148.0,
                    "pid": pid,
                    "timestamp": now,
                    "available": {"cpu": True, "ram": True, "disk": True, "process": True},
                },
                "mcp": {
                    "instance_id": inst,
                    "pid": pid,
                    "uptime_seconds": uptime,
                    "total_requests": reqs,
                    "error_requests": 1,
                    "requests_per_minute": 12.0,
                    "avg_latency_ms": 14.2,
                    "p95_latency_ms": 48.0,
                    "series": [
                        {"ts": int(now - (5 - i) * 5), "requests": (i + 1 if i == 5 else 0), "errors": 0, "avg_ms": 10.0}
                        for i in range(6)
                    ],
                },
                "clients": {"registered": 2, "approved": 2, "authorized_tokens": 1, "active": 1, "last_activity_at": now},
                "tasks": {"running": 1, "queued": 2, "succeeded": 4, "failed": 1, "cancelled": 0, "interrupted": 0, "total": 8},
                "gateway": {"configured": 2, "enabled": 2, "connected": 1, "error": 0, "tools": 9},
            }

        class _FakeAdmin:
            def telemetry_snapshot(self, *, timeout: float = 2.5) -> dict:  # noqa: ARG002
                if state["delay"] > 0:
                    time.sleep(state["delay"])
                if state["fail"]:
                    raise AdminBackendUnavailableError("unreachable")
                if state["mode"] == "v1":
                    return _make_snap("inst-a", 42, 4100, 125)
                return _make_snap("inst-b", 3, 5200, 5)

        observed: list[dict] = []
        ctrl = HomeTelemetryController(
            admin_client_provider=lambda: _FakeAdmin(),  # type: ignore[arg-type]
            offline_counts_provider=lambda: {
                "clients": {"registered": 2, "approved": 2},
                "tasks": {"succeeded": 4, "failed": 1, "interrupted": 0},
                "gateway": {"configured": 2, "enabled": 2},
            },
            poll_interval_ms=60000,
            parent=self.window,
        )
        ctrl.telemetry_updated.connect(observed.append)
        ctrl.telemetry_updated.connect(hp.apply_telemetry_state)
        try:
            # Slow fetch (0.25s) must return immediately on GUI thread without blocking
            state["delay"] = 0.25
            t0 = time.monotonic()
            ctrl.set_context(window_visible=True, page_active=True, backend_running=True, trigger_now=True)
            dispatch_ms = (time.monotonic() - t0) * 1000.0
            self.assertLess(dispatch_ms, 100.0)

            deadline = time.monotonic() + 3.0
            # loaded and finished are independent queued signals. Seeing live data
            # does not mean the single-flight worker slot is available yet.
            while time.monotonic() < deadline and (
                ctrl._in_flight or not any(o.get("state") == "live" for o in observed)
            ):
                self._app.processEvents()
                time.sleep(0.02)
            self.assertFalse(ctrl._in_flight, "Initial telemetry worker did not finish")

            self.assertEqual(hp.metric_values["cpu"].text(), "18.5%")
            self.assertEqual(hp.metric_values["requests"].text(), "42")
            self.assertIn("48.0", hp.activity_hint.text())
            self.assertEqual(hp.activity_chart.mode, "live")
            self.assertEqual(hp.activity_chart.peak_requests, 6)

            # Backend restart (new instance_id) updates cleanly
            state["delay"] = 0.0
            state["mode"] = "v2"
            ctrl.refresh_now()
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and (
                ctrl._in_flight or hp.metric_values["requests"].text() != "3"
            ):
                self._app.processEvents()
                time.sleep(0.02)
            self.assertFalse(ctrl._in_flight, "Restart telemetry worker did not finish")
            self.assertEqual(hp.metric_values["requests"].text(), "3")
            self.assertTrue(any(o.get("instance_changed") for o in observed))

            # Consecutive failures -> honest stale indicator (not falsely fresh)
            state["fail"] = True
            for failure_count in range(1, 3):
                ctrl.refresh_now()
                wait_done = time.monotonic() + 2.0
                while wait_done > time.monotonic() and ctrl._in_flight:
                    self._app.processEvents()
                    time.sleep(0.02)
                self.assertFalse(ctrl._in_flight, "Failed telemetry worker did not finish")
                self.assertEqual(ctrl._consecutive_failures, failure_count)
            self.assertEqual(hp.activity_chart.mode, "stale")
            self.assertIn("устарели", hp.metrics_tag.text().lower())
            self.assertEqual(hp.metric_values["cpu"].text(), "—")
            self.assertEqual(hp.metric_values["requests"].text(), "—")
            self.assertIsNone(hp.metric_bars["cpu"].percent)
            self.assertIsNone(hp.metric_bars["ram"].percent)
            self.assertEqual(hp.clients_row._state.text(), "Нет связи")

            # Backend stopped -> immediately clears live CPU/RAM/Uptime/Requests (no false zeros/stale live)
            ctrl.set_context(backend_running=False)
            self._app.processEvents()
            for key in ("cpu", "ram", "uptime", "requests"):
                self.assertEqual(hp.metric_values[key].text(), "—")
            self.assertEqual(hp.activity_chart.mode, "stopped")
        finally:
            ctrl.shutdown()

    def test_homepage_responsive_i18n_themes_and_custom_fonts(self) -> None:
        w = self.window
        hp = w.home_page
        now = time.time()
        hp.apply_telemetry_state(
            {
                "state": "live",
                "fetched_at": now,
                "snapshot": {
                    "collected_at": now,
                    "system": {
                        "cpu_percent": 44.2,
                        "ram_total_mb": 16384.0,
                        "ram_used_mb": 8192.0,
                        "ram_percent": 50.0,
                        "disk_free_gb": 90.5,
                        "process_cpu_percent": 3.1,
                        "process_ram_mb": 120.0,
                        "pid": 1234,
                        "available": {"cpu": True, "ram": True, "disk": True, "process": True},
                    },
                    "mcp": {
                        "instance_id": "ui-test",
                        "uptime_seconds": 3720,
                        "total_requests": 88,
                        "error_requests": 2,
                        "requests_per_minute": 18.0,
                        "avg_latency_ms": 11.5,
                        "p95_latency_ms": 34.0,
                        "series": [
                            {"ts": int(now - (11 - i) * 5), "requests": (i % 5) + 1, "errors": 1 if i == 9 else 0, "avg_ms": 11.0}
                            for i in range(12)
                        ],
                    },
                    "clients": {"registered": 3, "approved": 2, "authorized_tokens": 2, "active": 1, "last_activity_at": now},
                    "tasks": {"running": 1, "queued": 0, "succeeded": 7, "failed": 1, "cancelled": 0, "interrupted": 0, "total": 9},
                    "gateway": {"configured": 2, "enabled": 2, "connected": 2, "error": 0, "tools": 12},
                },
            }
        )
        w.show()
        w.show_page("home")

        for lang in (LANG_RU, LANG_EN):
            w.set_language(lang)
            for mode in (theme.THEME_DARK, theme.THEME_LIGHT):
                w.set_theme_mode(mode)
                for size in (11, 18):
                    w._on_font_settings_changed(
                        {"ui_font_family": "Segoe UI", "mono_font_family": "Consolas", "ui_font_size": size}
                    )
                    for width, height in ((800, 540), (960, 640), (1366, 768)):
                        w.resize(width, height)
                        self._app.processEvents()
                        self.assertLessEqual(hp.hero_card.geometry().right(), hp.width() + 2)
                        self.assertLessEqual(hp.component_panel.geometry().right(), hp.width() + 2)
                        self.assertLessEqual(hp.activity_chart.width(), hp.activity_panel.width())
                        self.assertGreaterEqual(hp.activity_chart.height(), 140)
                        for key in ("cpu", "ram", "uptime", "requests"):
                            self.assertNotEqual(hp.metric_values[key].text(), "")

        # System theme resolves safely without breaking chart
        with patch("app.ui.theme.detect_system_theme", return_value=theme.THEME_LIGHT):
            w.set_theme_mode(theme.THEME_SYSTEM)
            self._app.processEvents()
            self.assertEqual(theme.manager().resolved, theme.THEME_LIGHT)

        # Hero state never leaks stale running metrics once manager is stopped
        self.manager._overall = Overall.STOPPED
        self.manager._want_running = False
        w._on_overall(Overall.STOPPED)
        self._app.processEvents()
        self.assertEqual(hp.metric_values["requests"].text(), "—")

    def test_shutdown_during_slow_inflight_request_never_hangs_or_destroys_running_qthread(self) -> None:
        started_evt = threading.Event()
        release_evt = threading.Event()
        events: list[dict] = []

        class _SlowAdmin:
            def telemetry_snapshot(self, *, timeout: float = 2.5) -> dict:  # noqa: ARG002
                started_evt.set()
                release_evt.wait(timeout=3.0)
                return {
                    "schema_version": 1,
                    "collected_at": time.time(),
                    "backend_running": True,
                    "system": {},
                    "mcp": {"instance_id": "slow", "uptime_seconds": 1, "total_requests": 1, "series": []},
                    "clients": {"registered": 0, "approved": 0, "active": 0},
                    "tasks": {"running": 0, "queued": 0, "succeeded": 0, "failed": 0, "interrupted": 0},
                    "gateway": {"configured": 0, "enabled": 0, "connected": 0, "error": 0, "tools": 0},
                }

        ctrl = HomeTelemetryController(
            admin_client_provider=lambda: _SlowAdmin(),  # type: ignore[arg-type]
            poll_interval_ms=60000,
            parent=None,
        )
        ctrl.telemetry_updated.connect(events.append)
        ctrl.set_context(window_visible=True, page_active=True, backend_running=True, trigger_now=True)
        self.assertTrue(started_evt.wait(timeout=2.0))
        worker_ref = ctrl._worker
        self.assertIsNotNone(worker_ref)
        assert worker_ref is not None
        finished_seen: list[bool] = []
        worker_ref.finished.connect(lambda: finished_seen.append(True))
        self.assertTrue(worker_ref.isRunning())
        self.assertIn(worker_ref, _ACTIVE_TELEMETRY_WORKERS)

        # Shutdown must return promptly without blocking or destroying the running QThread
        t0 = time.monotonic()
        clean_stop = ctrl.shutdown(wait_ms=50)
        shutdown_ms = (time.monotonic() - t0) * 1000.0
        self.assertFalse(clean_stop)
        self.assertLess(shutdown_ms, 400.0)
        self.assertTrue(worker_ref.isRunning())
        self.assertIn(worker_ref, _ACTIVE_TELEMETRY_WORKERS)

        # Destroying controller while QThread is still running must not destroy the running thread
        ctrl.deleteLater()
        del ctrl
        self._app.processEvents()
        gc.collect()
        self.assertTrue(worker_ref.isRunning())

        # Unblock slow request and verify reaper cleanly retires the detached worker
        release_evt.set()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and (
            worker_ref in _ACTIVE_TELEMETRY_WORKERS
            or (not sip.isdeleted(worker_ref) and worker_ref.isRunning())
        ):
            self._app.processEvents()
            time.sleep(0.02)
        self._app.processEvents()
        gc.collect()

        self.assertTrue(finished_seen)
        self.assertNotIn(worker_ref, _ACTIVE_TELEMETRY_WORKERS)
        self.assertTrue(sip.isdeleted(worker_ref) or not worker_ref.isRunning())
        self.assertFalse(any(ev.get("state") == "live" for ev in events))


if __name__ == "__main__":
    unittest.main()
