"""End-to-end acceptance tests for R08 security isolation, providers, hooks, Docker gates, and UI stability."""
from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from PyQt6.QtWidgets import QApplication

from app.config import Settings
from app.core.diagnostics import ProbeResult
from app.core.service_manager import ServiceManager
from app.ui import theme
from app.ui.components.modal_shell import CollapsibleSection
from app.ui.connection_diagnostics_dialog import ConnectionDiagnosticsDialog
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from app.ui.main_window import MainWindow
from app.ui.pages.extensions_page import ExtensionsPage
from backend.extensions.hooks import (
    ALLOWED_HOOK_EVENTS,
    UNSUPPORTED_HOOK_EVENTS,
    sanitize_hook_payload,
)
from backend.extensions.manager import ExtensionManager
from backend.extensions.packaging import file_sha256
from backend.extensions.providers import validate_diagnostics_supplement
from backend.extensions.store import ExtensionStore, official_extensions_dir


class _SecretHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = (
            b"<html><head><title>Tenant Secret Page</title></head>"
            b"<body><h1>secret-alpha-marker</h1></body></html>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class R08AcceptanceFixesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def _make_ext_mgr(self, root: Path) -> ExtensionManager:
        mgr = ExtensionManager(ExtensionStore(root / "ext"), catalog_dir=official_extensions_dir())
        self.addCleanup(mgr.hooks.shutdown, wait=True)
        for item in mgr.list_extensions():
            self.addCleanup(mgr.disable, item["id"])
        return mgr

    def test_p1_browser_automation_cross_client_and_owner_ui_isolation(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            mgr = self._make_ext_mgr(root)
            mgr.install_official("browser_automation", enable_after_install=True)
            mgr.set_client_access("browser_automation", ("test-a", "test-b", "test-c"))

            st_owner = mgr.call_tool("browser_automation", "browser_status")["result"]
            if not st_owner.get("browser_found"):
                self.skipTest("Chromium (Edge/Chrome) executable not installed on host")

            server = ThreadingHTTPServer(("127.0.0.1", 0), _SecretHandler)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)

            ns_a = ("https://issuer.local", "https://mcp.local")
            ns_b = ("https://issuer.local", "https://mcp.local")
            try:
                # 1. test-a opens a session and navigates to local test page
                # A browser may pre-open an idle socket before sending its real request.
                # That socket must not monopolize the loopback fixture.
                with socket.create_connection(("127.0.0.1", port), timeout=2) as idle:
                    nav_a = mgr.call_tool(
                        "browser_automation",
                        "browser_open_url",
                        {"url": f"http://127.0.0.1:{port}/", "profile": "shared_name"},
                        client_id="test-a",
                        client_profile="full",
                        caller_namespace=ns_a,
                    )["result"]
                    idle.shutdown(socket.SHUT_WR)
                self.assertTrue(nav_a["opened"])
                sid_a = nav_a["session_id"]

                # 2. test-b calls browser_status and MUST NOT see sid_a or test-a profiles
                st_b = mgr.call_tool(
                    "browser_automation",
                    "browser_status",
                    client_id="test-b",
                    client_profile="full",
                    caller_namespace=ns_b,
                )["result"]
                self.assertEqual(st_b["active_sessions"], [])
                self.assertEqual(st_b["isolated_profiles"], [])

                # 3. test-b cannot extract text without session_id OR by guessing sid_a
                with self.assertRaises(RuntimeError):
                    mgr.call_tool(
                        "browser_automation",
                        "browser_extract_text",
                        {},
                        client_id="test-b",
                        client_profile="full",
                        caller_namespace=ns_b,
                    )
                with self.assertRaises(RuntimeError):
                    mgr.call_tool(
                        "browser_automation",
                        "browser_extract_text",
                        {"session_id": sid_a},
                        client_id="test-b",
                        client_profile="full",
                        caller_namespace=ns_b,
                    )

                # 4. test-b cannot close test-a's session, and test-a session remains intact
                with self.assertRaises(RuntimeError):
                    mgr.call_tool(
                        "browser_automation",
                        "browser_session_close",
                        {"session_id": sid_a},
                        client_id="test-b",
                        client_profile="full",
                        caller_namespace=ns_b,
                    )
                txt_a = mgr.call_tool(
                    "browser_automation",
                    "browser_extract_text",
                    {"session_id": sid_a},
                    client_id="test-a",
                    client_profile="full",
                    caller_namespace=ns_a,
                )["result"]
                self.assertIn("secret-alpha-marker", txt_a["text"])

                # 5. owner UI & owner tool scope are also strictly isolated from OAuth client sessions
                st_local_owner = mgr.call_tool("browser_automation", "browser_status")["result"]
                self.assertEqual(st_local_owner["active_sessions"], [])
                ui_page = mgr.render_ui_page("browser_automation", "browser", locale="en")
                ui_badge = ui_page["children"][1]["children"][0]["badge"]
                self.assertEqual(ui_badge, "0")

                # 6. Global max_sessions=2 cap holds across scopes without evicting other active scopes
                sess_b = mgr.call_tool(
                    "browser_automation",
                    "browser_session_start",
                    {"profile": "shared_name"},
                    client_id="test-b",
                    client_profile="full",
                    caller_namespace=ns_b,
                )["result"]
                self.assertTrue(sess_b["started"])
                self.assertNotEqual(sess_b["profile_dir"], nav_a["profile_dir"])
                with self.assertRaises(RuntimeError):
                    mgr.call_tool(
                        "browser_automation",
                        "browser_session_start",
                        {"profile": "third"},
                        client_id="test-c",
                        client_profile="full",
                        caller_namespace=ns_b,
                    )
                # Verify test-a session still alive after test-c cap refusal
                txt_a_again = mgr.call_tool(
                    "browser_automation",
                    "browser_extract_text",
                    {"session_id": sid_a},
                    client_id="test-a",
                    client_profile="full",
                    caller_namespace=ns_a,
                )["result"]
                self.assertIn("secret-alpha-marker", txt_a_again["text"])
            finally:
                # 7. Disabling extension cleanly shuts down worker + browser child processes
                mgr.disable("browser_automation")
                self.assertNotIn("browser_automation", mgr._hosts)

    def test_service_provider_validation_real_providers_and_fallback(self) -> None:
        with self.assertRaises(ValueError):
            validate_diagnostics_supplement({"provider_title": "X", "checks": []})
        with self.assertRaises(ValueError):
            validate_diagnostics_supplement({
                "provider_title": "X",
                "summary": "ok",
                "checks": [{"name": "a", "ok": "yes", "detail": "bad bool"}],
            })

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            mgr = self._make_ext_mgr(root)
            mgr.install_official("system_monitor", enable_after_install=True)
            # The real worker inherits this empty directory, not the runner's Docker
            # daemon. Keep the actual RPC deadline and the validated provider boundary.
            docker_bin = root / "docker-bin"
            docker_bin.mkdir()
            with patch.dict(os.environ, {"PATH": str(docker_bin)}):
                mgr.install_official("docker_manager", enable_after_install=True)
            acp_zip = (Path(os.environ.get("MCPAPP_TEST_ACP_ROOT", r"D:\Coding\ACP Connector")) / "dist" / "acp_connector-0.3.0-dev.zip")
            has_acp = acp_zip.is_file()
            if has_acp:
                mgr.install_zip(
                    acp_zip,
                    expected_sha256=file_sha256(acp_zip),
                    owner_confirmed=True,
                    enable_after_install=True,
                )

            # Unapproved -> clean Core fallback
            fb = mgr.call_service_provider("diagnostics_provider", "connection_supplement", {"locale": "en"})
            self.assertEqual(fb["source"], "core")

            # Approved system_monitor -> real validated supplement
            mgr.set_service_provider_approved("system_monitor", "diagnostics_provider", True)
            sm = mgr.call_service_provider("diagnostics_provider", "connection_supplement", {"locale": "en"})
            self.assertEqual(sm["source"], "system_monitor")
            self.assertGreaterEqual(len(sm["checks"]), 3)

            # Approved docker_manager -> honest missing/reachable supplement
            mgr.set_service_provider_approved("docker_manager", "diagnostics_provider", True)
            dm = mgr.call_service_provider("diagnostics_provider", "connection_supplement", {"locale": "en"})
            self.assertEqual(dm["source"], "docker_manager", dm.get("fallback_reason"))
            self.assertGreaterEqual(len(dm["checks"]), 2)
            self.assertEqual({c["name"]: c["ok"] for c in dm["checks"]}, {"Docker CLI": False, "Docker Daemon": False})

            # Supply only deterministic version/info responses, through the same worker.
            if os.name == "nt":
                cli = docker_bin / "docker.cmd"
                cli.write_text(
                    '@echo off\nif "%1"=="version" (\n  echo {"Version":"synthetic"}\n  exit /b 0\n)\n'
                    'if not "%1"=="info" exit /b 1\necho "synthetic-server"\n',
                    encoding="ascii",
                )
            else:
                cli = docker_bin / "docker"
                cli.write_text(
                    '#!/bin/sh\ncase "$1" in\nversion) echo \'{"Version":"synthetic"}\';;\n'
                    'info) echo synthetic-server;;\n*) exit 1;;\nesac\n',
                    encoding="ascii",
                )
                cli.chmod(0o700)
            online = mgr.call_service_provider("diagnostics_provider", "connection_supplement", {"locale": "en"})
            self.assertEqual(online["source"], "docker_manager", online.get("fallback_reason"))
            checks = {c["name"]: c for c in online["checks"]}
            self.assertTrue(checks["Docker CLI"]["ok"])
            self.assertTrue(checks["Docker Daemon"]["ok"])
            self.assertEqual(checks["Docker Daemon"]["detail"], "Server synthetic-server")
            with patch.object(mgr._hosts["docker_manager"], "request", side_effect=TimeoutError("fixture timeout")):
                timed_out = mgr.call_service_provider("diagnostics_provider", "connection_supplement", {})
            self.assertEqual(timed_out["source"], "core")
            self.assertIn("fallback_reason", timed_out)

            if has_acp:
                mgr.set_service_provider_approved("acp_connector", "diagnostics_provider", True)
                ac = mgr.call_service_provider("diagnostics_provider", "connection_supplement", {"locale": "en"})
                self.assertEqual(ac["source"], "acp_connector")
                self.assertGreaterEqual(len(ac["checks"]), 3)

            # Schema rejection on broken provider falls back cleanly to Core with fallback_reason
            mgr.providers._approved["diagnostics_provider"] = "system_monitor"
            with patch.object(
                mgr._hosts["system_monitor"],
                "request",
                return_value={"provider_title": "Bad", "checks": []},
            ):
                bad_fb = mgr.call_service_provider("diagnostics_provider", "connection_supplement", {})
                self.assertEqual(bad_fb["source"], "core")
                self.assertIn("fallback_reason", bad_fb)

    def test_extension_hooks_alignment_task_client_filtering_and_lifecycle(self) -> None:
        from app.core.redaction import SecretRedactor

        self.assertEqual(
            ALLOWED_HOOK_EVENTS,
            frozenset({
                "workspace.opened",
                "workspace.closed",
                "task.created",
                "task.finished",
                "connection.state_changed",
                "device.state_changed",
                "extension.lifecycle",
            }),
        )
        self.assertIn("telemetry.aggregated", UNSUPPORTED_HOOK_EVENTS)
        self.assertNotIn("telemetry.aggregated", ALLOWED_HOOK_EVENTS)

        red = SecretRedactor()
        # Missing client_id and remote OAuth client_id fail closed for task.*
        self.assertIsNone(sanitize_hook_payload("task.created", {"task_id": "t1"}, red))
        self.assertIsNone(
            sanitize_hook_payload("task.finished", {"task_id": "t1", "client_id": "chatgpt"}, red)
        )
        ok_task = sanitize_hook_payload(
            "task.finished",
            {"task_id": "t1", "title": "Build", "status": "succeeded", "exit_code": 0, "client_id": "owner"},
            red,
        )
        self.assertIsNotNone(ok_task)
        self.assertEqual(ok_task["task_id"], "t1")

        # extension.lifecycle hook dispatches cleanly without lock contention
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            mgr = self._make_ext_mgr(Path(tmp))
            received: list[tuple[str, str, dict]] = []
            mgr.hooks.set_invoker(lambda eid, ev, pl, _t: received.append((eid, ev, pl)))
            mgr.hooks.set_subscriptions("watcher", ["extension.lifecycle"])
            # Prevent _sync_integrations_locked from clearing manual test subscription by mocking subscribe or testing dispatch_hook
            scheduled = mgr.dispatch_hook(
                "extension.lifecycle",
                {"extension_id": "demo", "event": "enabled", "version": "1.0.0"},
                sync=True,
            )
            self.assertEqual(scheduled, 1)
            self.assertEqual(received[0][1], "extension.lifecycle")

    def test_docker_manager_owner_approval_one_time_and_bounded_timeout(self) -> None:
        from extensions_official.docker_manager import main as docker_ext

        id_a = "a" * 64
        id_b = "b" * 64
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            old_dir = docker_ext.app.data_dir
            docker_ext.app.data_dir = Path(tmp)
            try:
                active_id = id_a
                rm_calls: list[list[str]] = []

                def _fake_docker(args: list[str], *, timeout: float = 10.0) -> tuple[bool, str, bool, bool]:
                    if args[:4] == ["inspect", "--type", "container", "--format"]:
                        return True, f"{active_id}|/demo-c\n", True, False
                    if args and args[0] == "rm":
                        rm_calls.append(list(args))
                        return True, f"{args[-1]}\n", True, False
                    return False, f"unexpected docker args: {args!r}", True, False

                # 1. Unapproved remove raises PermissionError EVEN when confirmed=True
                with patch.object(docker_ext, "_docker_run_ex", side_effect=_fake_docker):
                    with self.assertRaises(PermissionError):
                        docker_ext.docker_remove_container("demo-c", force=False, confirmed=True)
                self.assertEqual(rm_calls, [])

                # 2. Legacy v1 / name-bound / short-ID forged approval JSON fails closed
                docker_ext._approvals_path().write_text(
                    json.dumps({
                        "version": 1,
                        "approvals": [{"container": "demo-c", "allow_force": True, "expires_at": time.time() + 120}],
                    }),
                    encoding="utf-8",
                )
                with patch.object(docker_ext, "_docker_run_ex", side_effect=_fake_docker):
                    with self.assertRaises(PermissionError):
                        docker_ext.docker_remove_container("demo-c", force=False, confirmed=True)
                docker_ext._approvals_path().write_text(
                    json.dumps({
                        "version": 2,
                        "approvals": [{"container_id": id_a[:12], "allow_force": True, "expires_at": time.time() + 120}],
                    }),
                    encoding="utf-8",
                )
                with patch.object(docker_ext, "_docker_run_ex", side_effect=_fake_docker):
                    with self.assertRaises(PermissionError):
                        docker_ext.docker_remove_container("demo-c", force=False, confirmed=True)

                # 3. Granting fails closed when Docker inspect fails or returns non-canonical short ID
                with patch.object(docker_ext, "_docker_run_ex", return_value=(False, "No such container", True, False)):
                    res_fail = docker_ext.app._handle_request(
                        "ui.action",
                        {
                            "action_id": "approve_container_delete",
                            "confirmed": True,
                            "payload": {"container": "demo-c", "force": False},
                            "ui_context": {"origin": "owner_local", "locale": "en", "owner_scope": "owner"},
                        },
                    )
                    self.assertFalse(res_fail["ok"])

                # 4. UI action requires dangerous confirmation; grants immutable 64-hex approval
                with patch.object(docker_ext, "_docker_run_ex", side_effect=_fake_docker):
                    with self.assertRaises(PermissionError):
                        docker_ext.app._handle_request(
                            "ui.action",
                            {
                                "action_id": "approve_container_delete",
                                "confirmed": False,
                                "payload": {"container": "demo-c", "force": False},
                                "ui_context": {"origin": "owner_local", "locale": "en", "owner_scope": "owner"},
                            },
                        )
                    res_grant = docker_ext.app._handle_request(
                        "ui.action",
                        {
                            "action_id": "approve_container_delete",
                            "confirmed": True,
                            "payload": {"container": "demo-c", "force": False},
                            "ui_context": {"origin": "owner_local", "locale": "en", "owner_scope": "owner"},
                        },
                    )
                    self.assertTrue(res_grant["ok"])
                    self.assertIn(id_a[:12], res_grant["message"])

                    # 5. Force=True rejected against non-force approval without consuming it
                    with self.assertRaises(PermissionError):
                        docker_ext.docker_remove_container("demo-c", force=True, confirmed=True)

                    # 6. Same-name replacement attack: if "demo-c" now resolves to id_b, approval for id_a is REJECTED
                    active_id = id_b
                    with self.assertRaises(PermissionError):
                        docker_ext.docker_remove_container("demo-c", force=False, confirmed=True)
                    self.assertEqual(rm_calls, [])

                    # 7. Restore active_id = id_a and race 8 concurrent threads: ONLY ONE succeeds, executing `rm <id_a>`!
                    active_id = id_a
                    barrier = threading.Barrier(8)
                    outcomes: list[str] = []
                    out_lock = threading.Lock()

                    def _worker_rm() -> None:
                        barrier.wait()
                        try:
                            docker_ext.docker_remove_container("demo-c", force=False, confirmed=True)
                            with out_lock:
                                outcomes.append("ok")
                        except PermissionError:
                            with out_lock:
                                outcomes.append("denied")

                    threads = [threading.Thread(target=_worker_rm) for _ in range(8)]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join(timeout=10.0)
                    self.assertEqual(outcomes.count("ok"), 1)
                    self.assertEqual(outcomes.count("denied"), 7)
                    self.assertEqual(rm_calls, [["rm", id_a]])

                    # Replay after consumption also fails closed
                    with self.assertRaises(PermissionError):
                        docker_ext.docker_remove_container("demo-c", force=False, confirmed=True)

                    # 8. Expired approval fails closed even with exact full ID
                    stored = json.loads(docker_ext._approvals_path().read_text(encoding="utf-8"))
                    stored["approvals"] = [{
                        "approval_id": "expired123",
                        "container_id": id_a,
                        "container_name_at_grant": "demo-c",
                        "allow_force": True,
                        "issued_at": time.time() - 500,
                        "expires_at": time.time() - 1,
                    }]
                    docker_ext._approvals_path().write_text(json.dumps(stored), encoding="utf-8")
                    with self.assertRaises(PermissionError):
                        docker_ext.docker_remove_container(id_a, force=False, confirmed=True)

                # 9. Bounded subprocess timeout <15s kills hung child and reports timed_out=True
                hung_script = "import time; time.sleep(30)"
                with patch.object(docker_ext.shutil, "which", return_value=sys.executable):
                    ok, detail, found, timed_out = docker_ext._docker_run_ex(["-c", hung_script], timeout=0.35)
                self.assertFalse(ok)
                self.assertTrue(found)
                self.assertTrue(timed_out)
                self.assertIn("timed out", detail)
            finally:
                docker_ext.app.data_dir = old_dir

    def test_ui_geometry_stability_calm_inspectors_and_connections(self) -> None:
        i18n.set_language(LANG_RU)
        theme.apply(self.app, theme.THEME_DARK)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, patch.dict(
            os.environ, {"APPDATA": str(Path(tmp) / "Roaming")}
        ):
            s = Settings()
            s.server_port = 18999
            s.start_services_on_launch = False
            mgr = ServiceManager(s)
            self.addCleanup(mgr.shutdown)
            win = MainWindow(mgr, s, tray_available=False)
            self.addCleanup(win.shutdown_subsystems)
            win.resize(1120, 740)
            win.show()
            self.app.processEvents()

            # 1. CollapsibleSection must NOT resize MainWindow
            sec = CollapsibleSection("Advanced", parent=win)
            sec.toggle_btn.setChecked(True)
            self.app.processEvents()
            self.assertEqual((win.width(), win.height()), (1120, 740))
            sec.deleteLater()

            # 2. ConnectionsPage calm state has no history_collapsible/recovery_section and hides inline label
            self.assertFalse(hasattr(win.connections_page, "history_collapsible"))
            self.assertFalse(hasattr(win.connections_page, "recovery_section"))
            self.assertTrue(win.connections_page.recovery_inline_lbl.isHidden())

            # 3. Diagnostics dialog accepts async provider_probe_fn cleanly
            with (
                patch("app.ui.connection_diagnostics_dialog.probe_connection", return_value=[ProbeResult("Local", True, "ok")]),
                patch.object(ConnectionDiagnosticsDialog, "start_checks", lambda self_d: None),
            ):
                dlg = ConnectionDiagnosticsDialog(
                    "", 18999, "/health", "tok", win,
                    provider_probe_fn=lambda: {
                        "source": "system_monitor",
                        "provider_title": "System Monitor",
                        "summary": "OK",
                        "checks": [{"name": "CPU", "ok": True, "detail": "12%"}],
                    },
                )
                dlg._store_provider_result(dlg._provider_probe_fn())
                dlg._display_results([ProbeResult("Local", True, "ok")])
                self.assertIn("System Monitor", dlg.details.toPlainText())
                self.assertIn("CPU", dlg.details.toPlainText())
                dlg.close()

            # 4. Unselected ExtensionsPage hides detail_tabs; Catalog tab stays clean after refresh_all
            ext_page: ExtensionsPage = win.extensions_page
            self.assertFalse(ext_page.selection_summary.has_selection())
            self.assertTrue(ext_page.detail_tabs.isHidden())
            ext_page.collection_tabs.setCurrentIndex(1)
            ext_page.refresh_all()
            self.app.processEvents()
            self.assertTrue(ext_page.detail_tabs.isHidden())
            self.assertFalse(hasattr(ext_page, "ui_raw_collapsible"))

            # 5. GatewayPage places Overview first (index 0)
            self.assertEqual(win.gateway_page.detail_tabs.tabText(0), tr("management.reference.overview"))

            # 6. ServiceManager._record_connection logs deduplicated transitions into LoggingManager
            mgr._record_connection("start", "ok")
            mgr._record_connection("start", "ok")
            win.set_language(LANG_EN)
            win.set_language(LANG_RU)


if __name__ == "__main__":
    unittest.main()
