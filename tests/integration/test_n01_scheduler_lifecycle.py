"""Regression & lifecycle acceptance tests for N01-FINAL-01 (Automation Scheduler)."""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from mcp.types import CallToolResult, TextContent
from PyQt6.QtWidgets import QApplication
from starlette.testclient import TestClient

from app.core.redaction import SecretRedactor
from app.ui.pages.tasks_page import TasksPage
from backend.automation.scheduler import AutomationScheduler, ScheduleSpec
from backend.gateway.models import GatewayServerStatus, UpstreamServerProfile, UpstreamToolEntry
from tests.fixtures.n07a_environment import isolated_env, isolated_server


_SCHED_URL = "https://sched-test.example.com/mcp"


class AutomationSchedulerLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_no_executor_fails_closed_never_succeeded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sched = AutomationScheduler(Path(tmp))
            sched.upsert_schedule(
                ScheduleSpec(
                    schedule_id="no-exec",
                    name="No Exec",
                    trigger_type="interval",
                    tool_name="server_info",
                    next_run_at=100.0,
                ),
                now=90.0,
            )
            manual = sched.trigger_now("no-exec", trigger="manual", now=101.0)
            self.assertEqual(manual["status"], "failed")
            self.assertIn("executor", manual["error"].lower())

            tick_res = sched.tick(now=101.0)
            self.assertEqual(len(tick_res), 1)
            self.assertEqual(tick_res[0]["status"], "failed")

    def test_gui_backend_unavailable_is_retired_without_mutating_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "automation"
            archive.mkdir()
            before = {p.name: p.read_bytes() for p in archive.iterdir() if p.is_file()}
            page = TasksPage(
                db_path=root / "tasks.sqlite3",
                spool_dir=root / "spool",
                artifacts_dir=root / "artifacts",
                automation_dir=archive,
                redactor=SecretRedactor(),
                admin_client_provider=lambda: None,
                backend_running_checker=lambda: False,
            )
            try:
                self.assertEqual(page.collection_tabs.count(), 1)
                self.assertFalse(hasattr(page, "create_schedule"))
                self.assertFalse(hasattr(page, "schedules_table"))
                self.assertEqual(
                    {p.name: p.read_bytes() for p in archive.iterdir() if p.is_file()},
                    before,
                )
            finally:
                page.shutdown()
                page.close()

    def test_gui_manual_schedule_controls_are_removed_but_task_queue_remains(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            page = TasksPage(
                db_path=root / "tasks.sqlite3",
                spool_dir=root / "spool",
                artifacts_dir=root / "artifacts",
                automation_dir=root / "automation",
                redactor=SecretRedactor(),
            )
            try:
                self.assertEqual(page.collection_tabs.count(), 1)
                self.assertEqual(page.detail_tabs.count(), 3)
                self.assertFalse(hasattr(page, "run_selected_schedule"))
                self.assertFalse(hasattr(page, "history_view"))
                self.assertIsNotNone(page.list_menu_btn)
            finally:
                page.shutdown()
                page.close()

    def test_backend_lifespan_does_not_start_retired_scheduler(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            with isolated_server(
                tpath,
                MCP_PUBLIC_URL=_SCHED_URL,
                MCP_SCHEDULER_TICK_SECONDS="0.1",
            ) as srv:
                srv.AUTOMATION_SCHEDULER.upsert_schedule(
                    ScheduleSpec(
                        schedule_id="retired-boot",
                        name="Retired Boot",
                        trigger_type="startup",
                        tool_name="server_info",
                    )
                )
                with TestClient(srv.build_app()):
                    self.assertFalse(srv.AUTOMATION_SCHEDULER.is_running)
                    self.assertEqual(srv.AUTOMATION_SCHEDULER.list_history(), [])
                    admin_tc = TestClient(
                        srv.build_local_admin_app(),
                        base_url="http://127.0.0.1:8001",
                        client=("127.0.0.1", 52100),
                    )
                    for method, path in (
                        ("get", "/api/v1/monitoring"),
                        ("get", "/api/v1/schedules"),
                        ("post", "/api/v1/events"),
                        ("get", "/api/v1/diagnostics/export"),
                    ):
                        response = getattr(admin_tc, method)(
                            path,
                            headers={"Authorization": f"Bearer {srv.ADMIN_TOKEN}"},
                        )
                        self.assertEqual(response.status_code, 410, path)
                        self.assertEqual(response.json()["code"], "automation_retired")

    def test_oauth_revocation_permission_change_and_retry_block_and_tool_error(self) -> None:
        from mcp.shared.auth import OAuthClientInformationFull
        from pydantic import AnyHttpUrl

        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            with isolated_server(
                tpath,
                MCP_PUBLIC_URL=_SCHED_URL,
                MCP_SCHEDULER_TICK_SECONDS="0.1",
            ) as srv:
                cid = "sched-client-rev"
                srv.oauth_provider.store.save_client(
                    OAuthClientInformationFull(
                        client_id=cid,
                        client_name="Sched Client",
                        redirect_uris=[AnyHttpUrl("http://127.0.0.1/cb")],
                    )
                )
                srv.oauth_provider.store.mark_approved(cid)
                srv.oauth_execution.set_client_profile(cid, "allowlist")

                srv.AUTOMATION_SCHEDULER.upsert_schedule(
                    ScheduleSpec(
                        schedule_id="client-job",
                        name="Client Job",
                        trigger_type="interval",
                        tool_name="device_list",
                        client_id=cid,
                        safe_retry=True,
                        max_retries=1,
                    )
                )
                ok_run = srv.AUTOMATION_SCHEDULER.trigger_now("client-job", now=100.0)
                self.assertEqual(ok_run["status"], "succeeded")

                # Downgrade permission to safe (device_list requires allowlist)
                srv.oauth_execution.set_client_profile(cid, "safe")
                downgraded = srv.AUTOMATION_SCHEDULER.trigger_now("client-job", now=110.0)
                self.assertEqual(downgraded["status"], "paused_revoked")

                # Re-enable and revoke OAuth before retry
                srv.oauth_execution.set_client_profile(cid, "allowlist")
                srv.AUTOMATION_SCHEDULER.set_schedule_enabled("client-job", True)
                srv.oauth_provider.store.revoke_client(cid)
                revoked = srv.AUTOMATION_SCHEDULER.trigger_now("client-job", now=120.0)
                self.assertEqual(revoked["status"], "paused_revoked")

                # Tool error must fail, never succeed
                async def _failing_tool(_name, _args):
                    return {"error": "boom", "ok": False}

                srv.AUTOMATION_SCHEDULER.upsert_schedule(
                    ScheduleSpec(
                        schedule_id="err-job",
                        name="Err Job",
                        trigger_type="interval",
                        tool_name="server_info",
                    )
                )
                with patch.object(srv.mcp, "call_tool", side_effect=_failing_tool):
                    err_run = srv.AUTOMATION_SCHEDULER.trigger_now("err-job", now=130.0)
                self.assertEqual(err_run["status"], "failed")
                self.assertIn("boom", err_run["error"])

                # Mid-retry revocation blocks attempt #2 immediately
                calls = 0

                async def _fail_once_then_revoke(_spec, _idem):
                    nonlocal calls
                    calls += 1
                    srv.oauth_execution.set_client_profile("owner-recheck-probe", "safe")
                    raise RuntimeError("transient")

                cid2 = "sched-retry-rev"
                srv.oauth_provider.store.save_client(
                    OAuthClientInformationFull(
                        client_id=cid2,
                        client_name="Retry Client",
                        redirect_uris=[AnyHttpUrl("http://127.0.0.1/cb")],
                    )
                )
                srv.oauth_provider.store.mark_approved(cid2)
                srv.oauth_execution.set_client_profile(cid2, "allowlist")

                async def _flaky_and_revoke(_spec, _idem):
                    nonlocal calls
                    calls += 1
                    srv.oauth_provider.store.revoke_client(cid2)
                    raise RuntimeError("first attempt transient")

                sched_retry = AutomationScheduler(
                    tpath / "retry_auto",
                    async_executor=_flaky_and_revoke,
                    permission_checker=srv._scheduler_permission_check,
                )
                sched_retry.upsert_schedule(
                    ScheduleSpec(
                        schedule_id="retry-block",
                        name="Retry Block",
                        trigger_type="interval",
                        tool_name="device_list",
                        client_id=cid2,
                        safe_retry=True,
                        max_retries=2,
                    )
                )
                retry_res = sched_retry.trigger_now("retry-block", now=140.0)
                self.assertEqual(retry_res["status"], "paused_revoked")
                self.assertEqual(calls, 1)

    def test_gateway_tool_executes_on_same_active_event_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            with isolated_server(
                tpath,
                MCP_PUBLIC_URL=_SCHED_URL,
                MCP_SCHEDULER_TICK_SECONDS="0.1",
            ) as srv:
                srv.GATEWAY_STORE.upsert(
                    UpstreamServerProfile(
                        server_id="gw1",
                        name="GW1",
                        transport="stdio",
                        command="python",
                        min_profile="safe",
                        enabled=True,
                        approved_by_owner=True,
                    )
                )
                srv.GATEWAY_ROUTER._initialized = True
                srv.GATEWAY_ROUTER._catalog["gw.gw1.ping"] = UpstreamToolEntry(
                    namespaced_name="gw.gw1.ping",
                    server_id="gw1",
                    raw_name="ping",
                    description="Ping",
                    input_schema={"type": "object", "properties": {}},
                )
                srv.GATEWAY_ROUTER._statuses["gw1"] = GatewayServerStatus(
                    server_id="gw1", name="GW1", transport="stdio", health="healthy", tool_count=1
                )

                class _FakeHandle:
                    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
                        self.session = object()
                        self._owner_loop = loop
                        self._loop_lock = asyncio.Lock()

                    async def close(self) -> None:
                        return None

                    async def call_tool(self, name: str, _args: dict):
                        cur_loop = asyncio.get_running_loop()
                        if cur_loop is not self._owner_loop:
                            raise RuntimeError("Cross-event-loop Gateway invocation detected")
                        async with self._loop_lock:
                            return CallToolResult(
                                content=[TextContent(type="text", text=f"pong:{name}")],
                                isError=False,
                            )

                srv.AUTOMATION_SCHEDULER.upsert_schedule(
                    ScheduleSpec(
                        schedule_id="gw-sched",
                        name="GW Sched",
                        trigger_type="interval",
                        tool_name="gw.gw1.ping",
                    )
                )

                async def _run_in_server_loop() -> dict:
                    srv_loop = asyncio.get_running_loop()
                    srv.GATEWAY_ROUTER._handles[("gw1", "client:owner")] = _FakeHandle(srv_loop)  # type: ignore[assignment]
                    return await srv.AUTOMATION_SCHEDULER.trigger_now_async("gw-sched")

                res = asyncio.run(_run_in_server_loop())
                self.assertEqual(res["status"], "succeeded", res)
                self.assertIn("pong:ping", res["result_summary"])

    @unittest.skip("N07A retires scheduler UI and backend background execution")
    def test_long_running_schedule_nonblocking_timeout_and_cancel(self) -> None:
        import socket
        import uvicorn
        from app.core.admin_client import LocalAdminClient

        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            cfg = tpath / "gui_cfg"
            cfg.mkdir()
            admin_token = secrets.token_urlsafe(18)
            with isolated_server(
                tpath,
                MCP_PUBLIC_URL=_SCHED_URL,
                MCP_SCHEDULER_TICK_SECONDS="0.1",
                MCP_ADMIN_TOKEN=admin_token,
            ) as srv:

                async def _slow_tool(spec: ScheduleSpec, _idem: str) -> dict:
                    if spec.schedule_id == "timeout-job":
                        await asyncio.sleep(1.5)
                    else:
                        await asyncio.sleep(0.55)
                    return {"ok": True}

                srv.AUTOMATION_SCHEDULER._async_executor = _slow_tool
                srv.AUTOMATION_SCHEDULER._execution_timeout = 0.25
                srv.AUTOMATION_SCHEDULER.upsert_schedule(
                    ScheduleSpec(
                        schedule_id="timeout-job",
                        name="Timeout Job",
                        trigger_type="interval",
                        tool_name="server_info",
                    )
                )
                timeout_res = srv.AUTOMATION_SCHEDULER.trigger_now("timeout-job")
                self.assertEqual(timeout_res["status"], "failed")
                self.assertIn("timed out", timeout_res["error"].lower())

                # Now give generous timeout and prove Admin API + GUI stay non-blocking during 0.55s job
                srv.AUTOMATION_SCHEDULER._execution_timeout = 5.0
                srv.AUTOMATION_SCHEDULER.upsert_schedule(
                    ScheduleSpec(
                        schedule_id="slow-job",
                        name="Slow Job",
                        trigger_type="interval",
                        tool_name="server_info",
                    )
                )

                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.bind(("127.0.0.1", 0))
                    port = int(sock.getsockname()[1])

                server = uvicorn.Server(
                    uvicorn.Config(
                        srv.build_local_admin_app(),
                        host="127.0.0.1",
                        port=port,
                        access_log=False,
                        log_level="warning",
                    )
                )
                th = threading.Thread(target=server.run, daemon=True)
                th.start()
                while not server.started:
                    time.sleep(0.05)

                client = LocalAdminClient(port=port, token=admin_token)
                page = TasksPage(
                    db_path=cfg / "tasks.sqlite3",
                    spool_dir=cfg / "spool",
                    artifacts_dir=cfg / "artifacts",
                    automation_dir=cfg / "auto",
                    redactor=SecretRedactor(),
                    admin_client_provider=lambda: client,
                    backend_running_checker=lambda: True,
                )
                try:
                    page.reload()
                    slow_row = next(
                        i for i, sp in enumerate(page._schedules) if sp["schedule_id"] == "slow-job"
                    )
                    page.schedules_table.selectRow(slow_row)
                    t0 = time.monotonic()
                    page.run_selected_schedule()
                    gui_elapsed = time.monotonic() - t0
                    self.assertLess(gui_elapsed, 0.2, "GUI froze waiting for slow schedule run")

                    t_api = time.monotonic()
                    mon = client.get_monitoring(timeout=2.0)
                    api_elapsed = time.monotonic() - t_api
                    self.assertIn("mcp_metrics", mon)
                    self.assertLess(api_elapsed, 0.25, "Admin API blocked by slow schedule run")

                    self.assertTrue(page.wait_for_pending_runs(timeout=5.0))
                finally:
                    page.shutdown()
                    page.close()
                    server.should_exit = True
                    th.join(timeout=5.0)

                # Shutdown while slow scheduled task is in flight cancels cleanly with status=cancelled
                async def _very_slow_tool(_spec: ScheduleSpec, _idem: str) -> dict:
                    await asyncio.sleep(5.0)
                    return {"ok": True}

                srv.AUTOMATION_SCHEDULER._async_executor = _very_slow_tool
                srv.AUTOMATION_SCHEDULER.upsert_schedule(
                    ScheduleSpec(
                        schedule_id="cancel-on-stop",
                        name="Cancel On Stop",
                        trigger_type="startup",
                        tool_name="server_info",
                    )
                )
                with TestClient(srv.build_app()):
                    time.sleep(0.15)
                    self.assertGreaterEqual(len(srv.AUTOMATION_SCHEDULER._inflight_tasks), 1)
                self.assertFalse(srv.AUTOMATION_SCHEDULER.is_running)
                self.assertEqual(len(srv.AUTOMATION_SCHEDULER._inflight_tasks), 0)
                hist_statuses = [
                    h["status"]
                    for h in srv.AUTOMATION_SCHEDULER.list_history(limit=20)
                    if h["schedule_id"] == "cancel-on-stop"
                ]
                self.assertIn("cancelled", hist_statuses)

    def test_concurrent_schedule_and_history_mutations_lose_no_records(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            s1 = AutomationScheduler(base, executor=lambda _sp, _id: {"ok": True})
            s2 = AutomationScheduler(base, executor=lambda _sp, _id: {"ok": True})

            for i in range(6):
                s1.upsert_schedule(
                    ScheduleSpec(
                        schedule_id=f"c-{i}",
                        name=f"C {i}",
                        trigger_type="interval",
                        tool_name="server_info",
                    )
                )

            def _worker(idx: int) -> None:
                target = s1 if idx % 2 == 0 else s2
                target.upsert_schedule(
                    ScheduleSpec(
                        schedule_id=f"extra-{idx}",
                        name=f"Extra {idx}",
                        trigger_type="interval",
                        tool_name="server_info",
                    )
                )
                target.trigger_now(f"c-{idx % 6}", idem_suffix=f"run-{idx}")

            with ThreadPoolExecutor(max_workers=6) as pool:
                list(pool.map(_worker, range(12)))

            schedules = {s["schedule_id"] for s in s1.list_schedules()}
            for i in range(6):
                self.assertIn(f"c-{i}", schedules)
            for idx in range(12):
                self.assertIn(f"extra-{idx}", schedules)
            hist = s2.list_history(limit=50)
            self.assertEqual(len(hist), 12)
            self.assertEqual([p.name for p in base.glob("*.tmp")], [])

    def test_historical_v1_schedules_paused_and_ephemeral_owners_cleaned(self) -> None:
        from mcp.shared.auth import OAuthClientInformationFull
        from pydantic import AnyHttpUrl

        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            auto_dir = tpath / "automation"
            auto_dir.mkdir(parents=True)
            # Legacy v1 schedules.json where enabled=True schedules never had live execution
            (auto_dir / "schedules.json").write_text(
                json.dumps({
                    "version": 1,
                    "schedules": {
                        "legacy-boot": {
                            "schedule_id": "legacy-boot",
                            "name": "Legacy Boot",
                            "trigger_type": "startup",
                            "tool_name": "server_info",
                            "enabled": True,
                        },
                        "legacy-iv": {
                            "schedule_id": "legacy-iv",
                            "name": "Legacy Interval",
                            "trigger_type": "interval",
                            "interval_seconds": 10,
                            "tool_name": "server_info",
                            "enabled": True,
                            "next_run_at": 1.0,
                        },
                    },
                }),
                encoding="utf-8",
            )

            with isolated_server(
                tpath,
                MCP_PUBLIC_URL=_SCHED_URL,
                MCP_SCHEDULER_TICK_SECONDS="0.1",
            ) as srv:
                # Simulate leftover crash-orphaned sched-owner client before server lifespan boots
                srv.oauth_provider.store.save_client(
                    OAuthClientInformationFull(
                        client_id="sched-owner-deadbeef",
                        client_name="Orphaned",
                        redirect_uris=[AnyHttpUrl("http://127.0.0.1/cb")],
                    )
                )

                with TestClient(srv.build_app()):
                    time.sleep(0.25)
                    # Historical v1 schedules must NOT auto-execute without owner approval
                    self.assertEqual(srv.AUTOMATION_SCHEDULER.list_history(limit=20), [])
                    for item in srv.AUTOMATION_SCHEDULER.list_schedules():
                        self.assertFalse(item["enabled"])
                        self.assertFalse(item["live_execution_approved"])

                    # Stale crashed ephemeral owner must be purged at startup
                    cids = {c["client_id"] for c in srv.oauth_provider.store.list_clients()}
                    self.assertNotIn("sched-owner-deadbeef", cids)

                    # Exception during set_client_profile still cleans up new sched-owner-*
                    srv.AUTOMATION_SCHEDULER.set_schedule_enabled("legacy-boot", True)
                    srv.AUTOMATION_SCHEDULER.upsert_schedule(
                        ScheduleSpec(
                            schedule_id="ephem-err",
                            name="Ephem Err",
                            trigger_type="interval",
                            tool_name="device_list",
                        )
                    )
                    with patch.object(
                        srv.oauth_execution, "set_client_profile", side_effect=RuntimeError("db fail")
                    ):
                        fail_run = srv.AUTOMATION_SCHEDULER.trigger_now("ephem-err")
                    self.assertEqual(fail_run["status"], "failed")
                    leaked = [
                        c["client_id"]
                        for c in srv.oauth_provider.store.list_clients()
                        if str(c["client_id"]).startswith("sched-owner-")
                    ]
                    self.assertEqual(leaked, [])

    def test_isolated_server_preserves_env_throughout_runtime_and_security_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            outer_dir = base / "outer_sentinel"
            tpath = base / "isolated_srv"
            outer_appdata = outer_dir / "appdata"
            outer_ext = outer_dir / "extensions"
            baseline_cwd = Path.cwd().resolve()

            with patch.dict(
                os.environ,
                {
                    "APPDATA": str(outer_appdata),
                    "LOCALAPPDATA": str(outer_dir / "localappdata"),
                    "USERPROFILE": str(outer_dir / "home"),
                    "HOME": str(outer_dir / "home"),
                    "MCP_EXTENSIONS_DIR": str(outer_ext),
                    "MCP_TRANSPORT_PROVIDER": "outer_sentinel_provider",
                },
                clear=False,
            ):
                with isolated_server(
                    tpath,
                    MCP_PUBLIC_URL=_SCHED_URL,
                    MCP_SCHEDULER_TICK_SECONDS="0.1",
                    MCP_TRANSPORT_PROVIDER="cloudflare_quick",
                ) as srv:
                    self.assertEqual(Path.cwd().resolve(), tpath)
                    self.assertTrue(Path(os.environ["APPDATA"]).resolve().is_relative_to(tpath))
                    self.assertTrue(Path(os.environ["LOCALAPPDATA"]).resolve().is_relative_to(tpath))
                    self.assertTrue(Path(os.environ["USERPROFILE"]).resolve().is_relative_to(tpath))
                    self.assertTrue(Path(os.environ["HOME"]).resolve().is_relative_to(tpath))
                    self.assertTrue(Path(os.environ["TEMP"]).resolve().is_relative_to(tpath))
                    self.assertTrue(Path(os.environ["TMP"]).resolve().is_relative_to(tpath))
                    self.assertTrue(Path(os.environ["MCP_EXTENSIONS_DIR"]).resolve().is_relative_to(tpath))
                    self.assertEqual(os.environ["MCP_TRANSPORT_PROVIDER"], "cloudflare_quick")

                    sec_svc = srv._SecurityAdminController()._service()
                    self.assertTrue(Path(sec_svc.extensions_dir).resolve().is_relative_to(tpath))

                    admin_tc = TestClient(
                        srv.build_local_admin_app(),
                        base_url="http://127.0.0.1:8001",
                        client=("127.0.0.1", 52100),
                    )
                    snap_resp = admin_tc.get(
                        "/api/v1/security/snapshot",
                        headers={"Authorization": f"Bearer {srv.ADMIN_TOKEN}"},
                    )
                    self.assertEqual(snap_resp.status_code, 200, snap_resp.text)
                    snap = snap_resp.json()
                    self.assertEqual(snap["overview"]["active_provider"], "cloudflare_quick")
                    self.assertFalse(outer_appdata.exists())
                    self.assertFalse(outer_ext.exists())

                self.assertEqual(Path.cwd().resolve(), baseline_cwd)
                self.assertEqual(os.environ["MCP_TRANSPORT_PROVIDER"], "outer_sentinel_provider")
                self.assertEqual(Path(os.environ["MCP_EXTENSIONS_DIR"]).resolve(), outer_ext.resolve())
                self.assertNotIn("backend.server", sys.modules)

    def test_live_headless_subprocess_exposes_retired_admin_routes(self) -> None:
        import socket
        import subprocess
        from app.core.admin_client import AdminApiError, LocalAdminClient

        with (
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1,
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2,
        ):
            s1.bind(("127.0.0.1", 0))
            s2.bind(("127.0.0.1", 0))
            mcp_port = int(s1.getsockname()[1])
            admin_port = int(s2.getsockname()[1])

        repo_root = Path(__file__).resolve().parents[2]
        admin_token = secrets.token_urlsafe(18)
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            env = isolated_env(
                tpath,
                MCP_HOST="127.0.0.1",
                MCP_PORT=str(mcp_port),
                MCP_ADMIN_PORT=str(admin_port),
                MCP_ADMIN_TOKEN=admin_token,
                MCP_PUBLIC_URL=f"http://127.0.0.1:{mcp_port}/mcp",
                MCP_SCHEDULER_TICK_SECONDS="0.1",
                PYTHONPATH=str(repo_root),
            )
            client = LocalAdminClient(port=admin_port, token=admin_token)
            proc = subprocess.Popen(
                [sys.executable, str(repo_root / "main.py"), "--headless"],
                cwd=str(tpath),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            try:
                ready = False
                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        break
                    try:
                        client._request_raw("GET", "/api/v1/monitoring", timeout=1.0)
                    except AdminApiError as exc:
                        if exc.status_code == 410:
                            ready = True
                            break
                    except Exception:
                        time.sleep(0.2)
                self.assertTrue(ready, "Headless backend Admin API failed to become reachable")

                for method, path in (
                    ("GET", "/api/v1/schedules"),
                    ("POST", "/api/v1/events"),
                    ("GET", "/api/v1/diagnostics/export"),
                ):
                    try:
                        client._request_raw(method, path, body={} if method == "POST" else None)
                    except AdminApiError as exc:
                        self.assertEqual(exc.status_code, 410, path)
                    else:
                        self.fail(f"Expected retired endpoint {path} to return HTTP 410")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5.0)
                if proc.stdout is not None:
                    proc.stdout.close()


if __name__ == "__main__":
    unittest.main()
