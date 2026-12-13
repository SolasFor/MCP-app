"""R09.1 cross-repo E2E tests: Controlled Workspace & Owner Extended via ExtensionManager + real opencode.exe loopback."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QEventLoop
from PyQt6.QtWidgets import QApplication

from app.config import Settings
from app.core.logging_manager import LogConfig, configure_logging
from app.core.service_manager import ServiceManager
from app.ui import theme
from app.ui.components.extension_ui_renderer import ExtensionDeclarativeDialog
from app.ui.i18n import LANG_RU, i18n
from app.ui.main_window import MainWindow
from backend.extensions.sdk import CallerContext


_QAPP_KEEPALIVE: QApplication | None = None


def _ensure_qapp() -> QApplication:
    global _QAPP_KEEPALIVE
    inst = QApplication.instance()
    if isinstance(inst, QApplication):
        _QAPP_KEEPALIVE = inst
        return inst
    _QAPP_KEEPALIVE = QApplication([])
    return _QAPP_KEEPALIVE


class _DelegatedLoopbackHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        return

    def do_POST(self) -> None:
        if self.path != "/v1/chat/completions":
            self.send_error(404)
            return
        size = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(size)) if size > 0 else {}
        tools = [t.get("function", {}).get("name", "") for t in body.get("tools", []) if isinstance(t, dict)]
        if tools:
            self.server.tool_snapshots.append(tools)  # type: ignore[attr-defined]
        messages = body.get("messages", [])
        tool_msgs = [m for m in messages if m.get("role") == "tool"]
        user_text = "\n".join(str(m.get("content", "")) for m in messages if m.get("role") == "user")

        def _sse_tool_call(call_id: str, name: str, args: dict) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            delta = {
                "role": "assistant",
                "tool_calls": [
                    {
                        "index": 0,
                        "id": call_id,
                        "type": "function",
                        "function": {"name": name, "arguments": json.dumps(args)},
                    }
                ],
            }
            for content, reason in ((delta, None), ({}, "tool_calls")):
                chunk = {
                    "id": "chatcmpl-r091",
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": "acp-fixture/text",
                    "choices": [{"index": 0, "delta": content, "finish_reason": reason}],
                }
                self.wfile.write(("data: " + json.dumps(chunk) + "\n\n").encode("utf-8"))
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()

        def _sse_text(reply: str) -> None:
            if not body.get("stream"):
                payload = json.dumps(
                    {
                        "id": "chatcmpl-r091",
                        "object": "chat.completion",
                        "created": int(time.time()),
                        "model": "acp-fixture/text",
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": reply},
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for content, reason in (({"role": "assistant", "content": reply}, None), ({}, "stop")):
                chunk = {
                    "id": "chatcmpl-r091",
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": "acp-fixture/text",
                    "choices": [{"index": 0, "delta": content, "finish_reason": reason}],
                }
                self.wfile.write(("data: " + json.dumps(chunk) + "\n\n").encode("utf-8"))
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()

        if "dev_check.py" in user_text:
            run_tool = next((n for n in tools if n.endswith("_workspace_run_command")), "")
            step = len(tool_msgs)
            if body.get("stream") and run_tool:
                if step == 0:
                    _sse_tool_call(
                        "call_ext_unit",
                        run_tool,
                        {"program": "python", "args": ["-m", "unittest", "-v"]},
                    )
                    return
                if step == 1:
                    _sse_tool_call(
                        "call_ext_script",
                        run_tool,
                        {"program": "python", "args": ["dev_check.py"]},
                    )
                    return
            joined_tools = "\n".join(str(m.get("content", "")) for m in tool_msgs)
            ok_unit = '"exit_code": 0' in joined_tools or '\\"exit_code\\": 0' in joined_tools
            ok_script = "EXTENDED_SCRIPT_OK" in joined_tools
            _sse_text(f"EXTENDED_DONE:{ok_unit and ok_script}")
            return

        if "After resume verify" in user_text:
            _sse_text("RESUME_TOKEN_ROTATED_OK")
            return

        # Controlled workspace multi-step bugfix: files-only read calc.py -> edit calc.py
        if body.get("stream") and tools:
            read_tool = next((n for n in tools if n.endswith("_workspace_read_file")), "")
            edit_tool = next((n for n in tools if n.endswith("_workspace_edit_file")), "")
            step = len(tool_msgs)
            if step == 0 and read_tool:
                _sse_tool_call("call_read", read_tool, {"path": "calc.py"})
                return
            if step == 1 and edit_tool:
                _sse_tool_call(
                    "call_edit",
                    edit_tool,
                    {
                        "path": "calc.py",
                        "target": "return a - b",
                        "replacement": "return a + b",
                    },
                )
                return

        last_tool = str(tool_msgs[-1].get("content", "")) if tool_msgs else ""
        edited = '"edited": true' in last_tool.lower() or '\\"edited\\": true' in last_tool.lower()
        _sse_text(f"FILES_FIX_DONE:{edited}")


class _DelegatedLoopbackServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _DelegatedLoopbackHandler)
        self.tool_snapshots: list[list[str]] = []


class R091AcpDelegatedDevE2ETests(unittest.TestCase):
    app: QApplication

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _ensure_qapp()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="mcpapp-r091-", ignore_cleanup_errors=True)
        self.root = Path(self.tmp.name)
        self.app = self.__class__.app
        self.acp_root = Path(os.environ.get("MCPAPP_TEST_ACP_ROOT", r"D:\Coding\ACP Connector"))
        self.acp_zip = Path(os.environ.get(
            "MCPAPP_TEST_ACP_ZIP", str(self.acp_root / "dist" / "acp_connector-0.3.0-dev.zip")
        ))
        if not self.acp_zip.is_file():
            self.skipTest("Built ACP Connector ZIP not found")
        self.settings_path = self.root / "settings.json"
        self.oauth_path = self.root / "oauth" / "connections.sqlite3"
        self.logs_dir = self.root / "logs"
        self.lm = configure_logging(
            base_dir=self.logs_dir,
            config=LogConfig(enabled=True, level="INFO"),
            data_root=self.root,
        )
        self.patches = [
            patch("app.core.service_manager.user_data_dir", return_value=self.root),
            patch("app.paths.user_data_dir", return_value=self.root),
            patch("app.core.token_store.user_data_dir", return_value=self.root),
            patch("app.core.domain_state.user_data_dir", return_value=self.root),
            patch("app.ui.main_window.default_store_path", return_value=self.oauth_path),
            patch("app.ui.pages.extensions_page.user_data_dir", return_value=self.root),
            patch("backend.oauth_store.default_store_path", return_value=self.oauth_path),
            patch.object(Settings, "path", return_value=self.settings_path),
            patch.object(MainWindow, "_oauth_store_path", return_value=self.oauth_path),
        ]
        for p in self.patches:
            p.start()
        self.win: MainWindow | None = None

    def tearDown(self) -> None:
        if self.win is not None:
            try:
                self.win.extensions_page.manager.shutdown_all()
            except Exception:  # noqa: BLE001
                pass
            self.win.allow_close()
            self.win.close()
            self.win.shutdown_subsystems()
            self.app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
        try:
            self.lm.shutdown()
        except Exception:  # noqa: BLE001
            pass
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def _create_calc_workspace(self) -> Path:
        ws = self.root / "calc_app"
        ws.mkdir()
        (ws / "calc.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a - b\n",
            encoding="utf-8",
        )
        (ws / "test_calc.py").write_text(
            "import unittest\n"
            "from calc import add\n\n"
            "class CalcTests(unittest.TestCase):\n"
            "    def test_add(self) -> None:\n"
            "        self.assertEqual(add(2, 3), 5)\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n",
            encoding="utf-8",
        )
        (ws / "dev_check.py").write_text(
            "print('EXTENDED_SCRIPT_OK')\n",
            encoding="utf-8",
        )
        return ws

    def test_extension_manager_modes_gates_and_ui_dialogs(self) -> None:
        """Exercise ExtensionManager IPC, owner_extended confirmation/client gates, and PyQt6 R09.1 dialogs."""
        i18n.set_language(LANG_RU)
        settings = Settings()
        theme.apply(self.app, theme.THEME_DARK)
        svc = ServiceManager(settings)
        win = MainWindow(svc, settings, tray_available=False)
        self.win = win
        win.resize(1120, 740)
        win.show()
        self.app.processEvents()
        mgr = win.extensions_page.manager
        preview = mgr.inspect_zip(self.acp_zip)
        self.assertTrue(preview.structure_valid)
        mgr.install_zip(
            self.acp_zip,
            expected_sha256=preview.package_sha256,
            owner_confirmed=True,
            enable_after_install=True,
        )
        mgr.set_client_access("acp_connector", ["chatgpt-oauth", "trusted-dev-oauth", "unlisted-full-oauth"])
        ws = self._create_calc_workspace()

        # Approve workspace + confirm owner_extended + allowlist trusted-dev-oauth via owner UI actions
        self.assertTrue(
            mgr.invoke_ui_action(
                "acp_connector",
                "acp_hub",
                "approve_project",
                {"project_id": "calc_app", "project_path": str(ws), "project_mode": "owner_extended"},
                locale="ru",
                theme_mode="dark",
            )["ok"]
        )
        self.assertTrue(
            mgr.invoke_ui_action(
                "acp_connector",
                "acp_hub",
                "confirm_owner_extended",
                {},
                locale="ru",
                theme_mode="dark",
                confirmed=True,
            )["ok"]
        )
        self.assertTrue(
            mgr.invoke_ui_action(
                "acp_connector",
                "acp_hub",
                "save_interaction_settings",
                {
                    "default_provider": "auto",
                    "default_execution_mode": "controlled_workspace",
                    "max_execution_mode": "owner_extended",
                    "allow_client_mode_selection": True,
                    "reuse_client_sessions": True,
                    "confirm_sensitive_actions": True,
                    "observe_remote_metadata": "redacted",
                    "owner_extended_clients": "trusted-dev-oauth",
                },
                locale="ru",
                theme_mode="dark",
            )["ok"]
        )

        # Verify declarative UI dialogs render cleanly in PyQt6
        def _invoker_for(page_id: str):
            def _fn(child_action: str, child_payload: dict, confirmed: bool) -> dict:
                return mgr.invoke_ui_action(
                    "acp_connector",
                    page_id,
                    child_action,
                    child_payload,
                    locale="ru",
                    theme_mode="dark",
                    confirmed=confirmed,
                )

            return _fn

        for action_id in ("open_settings_modal", "open_capabilities_audit_modal", "open_projects_modal"):
            spec = mgr.invoke_ui_action("acp_connector", "acp_hub", action_id, {}, locale="ru", theme_mode="dark")[
                "dialog"
            ]
            dlg = ExtensionDeclarativeDialog(spec, action_invoker=_invoker_for("acp_hub"), parent=win)
            self.app.processEvents()
            dlg.close()

        # Remote fail-closed gates over real ExtensionManager worker IPC:
        # allowlist and unlisted-full callers CANNOT obtain owner_extended
        with self.assertRaisesRegex((RuntimeError, PermissionError), "Full Access|BLOCKED"):
            mgr.call_tool(
                "acp_connector",
                "acp_create_session",
                {"agent": "mock", "project_id": "calc_app", "execution_mode": "owner_extended"},
                client_id="chatgpt-oauth",
                client_profile="allowlist",
            )
        with self.assertRaisesRegex((RuntimeError, PermissionError), "owner_extended_clients|BLOCKED"):
            mgr.call_tool(
                "acp_connector",
                "acp_create_session",
                {"agent": "mock", "project_id": "calc_app", "execution_mode": "owner_extended"},
                client_id="unlisted-full-oauth",
                client_profile="full",
            )

        diag = mgr.call_tool(
            "acp_connector",
            "acp_diagnostics",
            {},
            client_id="chatgpt-oauth",
            client_profile="allowlist",
        )["result"]
        self.assertTrue(diag["owner_extended_confirmed"])
        self.assertEqual(diag["max_execution_mode"], "owner_extended")
        self.assertEqual(diag["project_modes"].get("calc_app"), "owner_extended")

    def test_delegated_development_bugfix_and_owner_extended_with_real_opencode(self) -> None:
        """Full ChatGPT -> MCP App -> ACP -> real opencode.exe v2.4.3 -> WorkspaceToolBroker -> unittest loop."""
        if str(self.acp_root) not in sys.path:
            sys.path.insert(0, str(self.acp_root))

        import acp_connector.opencode as oc_mod  # noqa: E402
        from acp_connector.policy import (  # noqa: E402
            PolicyError,
            approve_project_root,
            pin_provider_binary,
            set_opencode_profile_mode,
            set_owner_extended_authorization,
            set_project_execution_mode,
            update_interaction_settings,
            update_owner_gates,
        )
        from acp_connector.registry import Registry  # noqa: E402
        import main as acp_main  # noqa: E402

        oc_bin = oc_mod.default_binary()
        if oc_bin is None:
            self.skipTest("OpenCode CLI not installed on this machine")

        ws = self._create_calc_workspace()
        ext_data = self.root / "delegated_ext_data"
        ext_data.mkdir()

        set_opencode_profile_mode(
            ext_data,
            "existing",
            allowed_providers=["acp-fixture"],
            allowed_models=["acp-fixture/text"],
            default_model="acp-fixture/text",
            auth_mode="existing_profile",
        )
        approve_project_root(ext_data, "calc_app", str(ws), max_mode="controlled_workspace")
        set_owner_extended_authorization(ext_data, confirmed=True, clients=["trusted-dev-oauth"])
        update_owner_gates(
            ext_data,
            live_enabled=True,
            opencode_enabled=True,
            live_min_profile="allowlist",
            execution_mode="controlled_workspace",
            max_execution_mode="owner_extended",
        )
        update_interaction_settings(
            ext_data,
            default_provider="auto",
            default_model="acp-fixture/text",
            default_execution_mode="controlled_workspace",
            max_execution_mode="owner_extended",
            allow_client_mode_selection=True,
            reuse_client_sessions=True,
            owner_extended_clients=["trusted-dev-oauth"],
        )
        pin_provider_binary(ext_data, "opencode")

        srv = _DelegatedLoopbackServer()
        srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
        srv_thread.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        def _fake_launch(
            data_dir: Path,
            project_id: str,
            session_key: str,
            *,
            secret_getter=None,
            execution_mode: str = "",
            broker_name: str = "",
        ):
            cfg = oc_mod.restricted_config(
                "acp-fixture/text",
                execution_mode=execution_mode or "plan_only",
                broker_name=broker_name,
            )
            cfg["providers"] = {
                "acp-fixture": {
                    "name": "ACP fixture",
                    "package": "@opencode/ai/providers/openai-compatible",
                    "env": ["ACP_FIXTURE_KEY"],
                    "settings": {"baseURL": f"http://127.0.0.1:{srv.server_port}/v1"},
                    "models": {"text": {"name": "ACP fixture text", "tool_call": True}},
                }
            }
            sb = data_dir / "fixture-sb"
            sb.mkdir(parents=True, exist_ok=True)
            env = oc_mod.isolated_environment(sb)
            env["ACP_FIXTURE_KEY"] = "loopback-fixture-key"
            env["OPENCODE_DISABLE_PROJECT_CONFIG"] = "true"
            env["OPENCODE_DISABLE_CLAUDE_CODE"] = "true"
            env["OPENCODE_DISABLE_DEFAULT_PLUGINS"] = "true"
            env["OPENCODE_CONFIG_CONTENT"] = json.dumps(cfg, ensure_ascii=False)
            return (
                [str(oc_bin), "acp"],
                str(ws),
                env,
                frozenset({"acp-fixture/text"}),
                "acp-fixture/text",
                None,
                {"profile_mode": "existing", "eff_config_sha256": hashlib.sha256(b"fixture").hexdigest()},
            )

        reg = Registry(ext_data, self.acp_root / "acp_connector" / "mock_agent.py")
        self.addCleanup(reg.shutdown)

        ctx_chatgpt = CallerContext(
            client_id="chatgpt-oauth",
            scope="a" * 64,
            profile="allowlist",
        )
        ctx_trusted = CallerContext(
            client_id="trusted-dev-oauth",
            scope="b" * 64,
            profile="full",
        )
        ctx_unlisted = CallerContext(
            client_id="unlisted-full-oauth",
            scope="c" * 64,
            profile="full",
        )
        active_ctx = {"val": ctx_chatgpt}

        def _ready_oc_summary(data_dir, cfg, *, secret_getter=None, passive=False):
            del data_dir, secret_getter, passive
            max_m = str(cfg.get("max_execution_mode") or "plan_only")
            sup = ["plan_only", "controlled_workspace"]
            if max_m == "owner_extended" and cfg.get("owner_extended_confirmed") is True:
                sup.append("owner_extended")
            return {
                "detected": True,
                "version": "2.4.3",
                "pinned": True,
                "policy_enabled": True,
                "enabled": True,
                "remote_execution_allowed": True,
                "status": "ready",
                "profile_mode": "existing",
                "provider": "acp-fixture",
                "allowed_providers": ["acp-fixture"],
                "allowed_models": ["acp-fixture/text"],
                "available_models": ["acp-fixture/text"],
                "default_model": "acp-fixture/text",
                "auth_mode": "existing_profile",
                "auth_configured": True,
                "auth_providers": ["acp-fixture"],
                "effective_policy_enforced": True,
                "policy_restrictions": [max_m, "broker_only"],
                "block_reasons": [],
                "blocked_mcp_servers_count": 0,
                "native_action_policy": cfg.get("native_action_policy", "broker_only"),
                "execution_mode": cfg.get("execution_mode", "controlled_workspace"),
                "supported_modes": sup,
                "max_execution_mode": max_m,
            }

        with (
            patch.object(acp_main.app, "data_dir", ext_data),
            patch.object(acp_main, "registry", reg),
            patch.object(type(acp_main.app), "caller_context", property(lambda _self: active_ctx["val"])),
            patch("acp_connector.registry.opencode_live_launch_with_meta", side_effect=_fake_launch),
            patch("acp_connector.policy.opencode_status_summary", side_effect=_ready_oc_summary),
            patch("main.opencode_status_summary", side_effect=_ready_oc_summary),
        ):
            # 1) ChatGPT inspects agents & creates controlled_workspace session via auto-routing
            agents = acp_main.agents()
            oc_entry = next(a for a in agents["agents"] if a["id"] == "opencode")
            agy_entry = next(a for a in agents["agents"] if a["id"] == "antigravity")
            self.assertIn("controlled_workspace", oc_entry["supported_modes"])
            self.assertEqual(agy_entry["supported_modes"], ["plan_only"])

            created = acp_main.create_session(
                agent="auto",
                project_id="calc_app",
                execution_mode="controlled_workspace",
                reuse_existing=True,
                title="Fix calc.add",
            )
            self.assertEqual(created["agent"], "opencode")
            self.assertEqual(created["execution_mode"], "controlled_workspace")
            sid = created["session_id"]

            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if acp_main.session_info(sid)["state"] == "ready":
                    break
                time.sleep(0.1)
            self.assertEqual(acp_main.session_info(sid)["state"], "ready")

            # 2) Submit delegated bugfix task -> files-only read + edit -> local harness verifies unittest
            submitted = acp_main.submit(sid, "Read calc.py and fix add(a, b) using workspace file tools only.")
            tid = submitted["task_id"]
            deadline = time.monotonic() + 30.0
            res = {}
            while time.monotonic() < deadline:
                res = acp_main.result(sid, tid)
                if res["state"] in ("completed", "failed", "cancelled", "terminated"):
                    break
                time.sleep(0.1)
            self.assertEqual(res.get("state"), "completed", f"Unexpected task result: {res!r}")
            self.assertIn("FILES_FIX_DONE:True", "".join(res.get("events", [])))
            self.assertIn("return a + b", (ws / "calc.py").read_text(encoding="utf-8"))
            chk_cw = subprocess.run(
                [sys.executable, "-m", "unittest", "-v"],
                cwd=str(ws),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(chk_cw.returncode, 0, chk_cw.stderr or chk_cw.stdout)

            sinfo = acp_main.session_info(sid)
            self.assertEqual(sinfo["execution_mode"], "controlled_workspace")
            self.assertIn("calc.py", sinfo["broker"]["files_modified"])
            self.assertEqual(sinfo["broker"]["commands_executed"], 0)
            self.assertEqual(sinfo["broker"]["isolation_boundary"], "files_only_no_os_sandbox")

            # Verify ONLY the 5 file tools (NO workspace_run_command and ZERO native tools) exposed in controlled_workspace
            for snap in srv.tool_snapshots:
                for tool_name in snap:
                    self.assertIn("_workspace_", tool_name)
                    self.assertFalse(tool_name.endswith("_workspace_run_command"))
                    self.assertNotIn(tool_name, ("shell", "bash", "write", "edit", "read"))

            # 3) Session reuse matches same mode, avoids mismatched mode
            reused = acp_main.create_session(
                agent="auto",
                project_id="calc_app",
                execution_mode="controlled_workspace",
                reuse_existing=True,
            )
            self.assertEqual(reused["session_id"], sid)
            self.assertTrue(reused["reused"])

            # 4) Suspend & resume preserves controlled_workspace and rotates broker token
            acp_main.suspend(sid)
            acp_main.resume(sid)
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if acp_main.session_info(sid)["state"] == "ready":
                    break
                time.sleep(0.1)
            t2 = acp_main.submit(sid, "After resume verify reply.")
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                r2 = acp_main.result(sid, t2["task_id"])
                if r2["state"] in ("completed", "failed", "cancelled", "terminated"):
                    break
                time.sleep(0.1)
            self.assertIn("RESUME_TOKEN_ROTATED_OK", "".join(r2["events"]))

            # 5) Owner Extended enforcement across callers & project ceilings
            set_project_execution_mode(ext_data, "calc_app", "owner_extended")

            with self.assertRaisesRegex(PolicyError, "Full Access"):
                acp_main.create_session(
                    agent="opencode",
                    project_id="calc_app",
                    execution_mode="owner_extended",
                )

            active_ctx["val"] = ctx_unlisted
            with self.assertRaisesRegex(PolicyError, "owner_extended_clients"):
                acp_main.create_session(
                    agent="opencode",
                    project_id="calc_app",
                    execution_mode="owner_extended",
                )

            # Close active ChatGPT live session before opening trusted Owner Extended live session
            active_ctx["val"] = ctx_chatgpt
            acp_main.close(sid)

            active_ctx["val"] = ctx_trusted
            ext_created = acp_main.create_session(
                agent="opencode",
                project_id="calc_app",
                execution_mode="owner_extended",
                reuse_existing=False,
            )
            ext_sid = ext_created["session_id"]
            self.assertEqual(ext_created["execution_mode"], "owner_extended")
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if acp_main.session_info(ext_sid)["state"] == "ready":
                    break
                time.sleep(0.1)
            t_ext = acp_main.submit(ext_sid, "Run python -m unittest -v and python dev_check.py inside workspace.")
            deadline = time.monotonic() + 25.0
            res_ext = {}
            while time.monotonic() < deadline:
                res_ext = acp_main.result(ext_sid, t_ext["task_id"])
                if res_ext["state"] in ("completed", "failed", "cancelled", "terminated"):
                    break
                time.sleep(0.1)
            self.assertEqual(res_ext.get("state"), "completed")
            self.assertIn("EXTENDED_DONE:True", "".join(res_ext.get("events", [])))
            sinfo_ext = acp_main.session_info(ext_sid)
            self.assertEqual(sinfo_ext["broker"]["isolation_boundary"], "trusted_host_user_not_sandbox")
            self.assertGreaterEqual(sinfo_ext["broker"]["commands_executed"], 2)
            self.assertTrue(any(any(t.endswith("_workspace_run_command") for t in snap) for snap in srv.tool_snapshots))

            acp_main.close(ext_sid)


if __name__ == "__main__":
    unittest.main()
