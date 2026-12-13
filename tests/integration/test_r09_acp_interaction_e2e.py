"""R09 end-to-end integration tests: ACP single-page UI, Settings/Workspaces mounts, OAuth client lifecycle, and real opencode.exe loopback verification."""
from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager
import json
import os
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
from app.ui.components.extension_ui_renderer import (
    ExtensionDeclarativeDialog,
    ExtensionUiRenderer,
)
from app.ui.i18n import LANG_RU, i18n
from app.ui.main_window import MainWindow
from app.ui.pages.extension_host_page import ExtensionHostPage



_QAPP_KEEPALIVE: QApplication | None = None


def _ensure_qapp() -> QApplication:
    global _QAPP_KEEPALIVE
    inst = QApplication.instance()
    if isinstance(inst, QApplication):
        _QAPP_KEEPALIVE = inst
        return inst
    _QAPP_KEEPALIVE = QApplication([])
    return _QAPP_KEEPALIVE


class _OpenAiLoopbackHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        return

    def do_POST(self) -> None:
        if self.path != "/v1/chat/completions":
            self.send_error(404)
            return
        size = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(size)) if size > 0 else {}
        if self.server.before_reply is not None and self.server.before_reply(body) is False:  # type: ignore[attr-defined]
            return  # client deliberately closed the transport while the request was held
        self.server.calls.append(body)  # type: ignore[attr-defined]
        reply = f"LOOPBACK_PLAN_OK call#{len(self.server.calls)}"  # type: ignore[attr-defined]
        if body.get("stream"):
            chunk = json.dumps(
                {
                    "id": "chatcmpl-r09",
                    "object": "chat.completion.chunk",
                    "created": int(time.time()),
                    "model": body.get("model", "acp-fixture/text"),
                    "choices": [{"index": 0, "delta": {"role": "assistant", "content": reply}, "finish_reason": "stop"}],
                }
            ).encode("utf-8")
            payload = b"data: " + chunk + b"\n\ndata: [DONE]\n\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        payload = json.dumps(
            {
                "id": "chatcmpl-r09",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": body.get("model", "acp-fixture/text"),
                "choices": [{"index": 0, "message": {"role": "assistant", "content": reply}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 8, "completion_tokens": 6, "total_tokens": 14},
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class _LoopbackOpenAiServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _OpenAiLoopbackHandler)
        self.calls: list[dict] = []
        self.before_reply: Callable[[dict], bool | None] | None = None


class R09AcpInteractionE2ETests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self.tmp.name)
        self.app = _ensure_qapp()
        self.acp_zip = Path(os.environ.get("MCPAPP_TEST_ACP_ZIP", str((Path(os.environ.get("MCPAPP_TEST_ACP_ROOT", r"D:\Coding\ACP Connector")) / "dist" / "acp_connector-0.3.0-dev.zip"))))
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

    def test_r09_host_mounts_workspace_separation_and_client_redaction(self) -> None:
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
        mgr.set_client_access("acp_connector", ["chatgpt-oauth", "cursor-oauth"])
        win.extensions_page.refresh_all()
        win.sync_extension_pages()
        self.app.processEvents()

        # Verify standalone host page + Settings inline renderer + Workspaces tab
        hub_nav_id = "ext:acp_connector:acp_hub"
        self.assertIn(hub_nav_id, win._ext_host_pages)
        host = win._ext_host_pages[hub_nav_id]
        self.assertIsInstance(host, ExtensionHostPage)

        closed = mgr.render_ui_page("acp_connector", "acp_hub", locale="ru", theme_mode="dark")
        self.assertEqual(closed.get("_host_controls"), "closed")
        self.assertNotIn("acp_connector", mgr._hosts)

        def open_controls(locale="en"):
            return mgr._open_agent_controls(
                "acp_connector", "acp_hub", locale=locale, theme_mode="dark",
                params=None, timeout_seconds=10.0,
            )

        tree = open_controls("ru")
        self.assertEqual(tree["ui_schema_version"], "1.6")
        self.assertTrue(tree["compact_header"])
        self.assertFalse(any(n["type"] == "tabs" for n in tree["children"]))
        providers_list = next(n for n in tree["children"] if n["type"] == "list" and n["id"] == "providers")
        self.assertEqual([i["title"] for i in providers_list["items"]], ["OpenCode", "Antigravity"])

        # Settings -> ACP Connector inline declarative render is active
        self.assertIn("ext:acp_connector:acp_settings", win.settings_page.categories)
        _, sec = win.settings_page.categories["ext:acp_connector:acp_settings"]
        self.assertIsInstance(getattr(sec, "_ext_renderer", None), ExtensionUiRenderer)

        # Dispatch owner task through ExtensionManager and verify turn history + follow-up without duplicates
        d1 = mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            "dispatch_owner_task",
            {"agent": "mock", "project_id": "", "execution_mode": "plan_only", "prompt": "Owner turn 1"},
            locale="en",
            theme_mode="dark",
        )
        self.assertTrue(d1["ok"])
        self.assertTrue(d1["clear_drafts"])
        tree2 = open_controls()
        out_blk = next(n for n in tree2["children"] if n["type"] == "output_block")
        self.assertEqual(len(out_blk["turns"]), 1)

        # Remote MCP client creates a session & executes a task without leaking content to owner UI
        s_remote = mgr.call_tool(
            "acp_connector",
            "acp_create_session",
            {"agent": "mock", "execution_mode": "plan_only", "title": "ChatGPT Task"},
            client_id="chatgpt-oauth",
            client_profile="allowlist",
        )["result"]
        rsid = s_remote["session_id"]
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            rinfo = mgr.call_tool(
                "acp_connector",
                "acp_session_info",
                {"session_id": rsid},
                client_id="chatgpt-oauth",
                client_profile="allowlist",
            )["result"]
            if rinfo.get("state") == "ready":
                break
            time.sleep(0.05)
        rtask = mgr.call_tool(
            "acp_connector",
            "acp_submit_task",
            {"session_id": rsid, "prompt": "SECRET_REMOTE_PROMPT_XYZ"},
            client_id="chatgpt-oauth",
            client_profile="allowlist",
        )["result"]
        time.sleep(0.25)
        rres = mgr.call_tool(
            "acp_connector",
            "acp_task_result",
            {"session_id": rsid, "task_id": rtask["task_id"]},
            client_id="chatgpt-oauth",
            client_profile="allowlist",
        )["result"]
        self.assertEqual(rres["state"], "completed")

        # Owner hub sees redacted obs_* item, NEVER SECRET_REMOTE_PROMPT_XYZ or rsid
        tree3 = open_controls()
        serialized = json.dumps(tree3, ensure_ascii=False)
        self.assertIn("obs_", serialized)
        self.assertNotIn("SECRET_REMOTE_PROMPT_XYZ", serialized)
        self.assertNotIn(rsid, serialized)

        # Workspace registration stays separate from ACP directory approval
        ws_dir = self.root / "ws_project"
        ws_dir.mkdir()
        mgr.set_service_provider_approved("acp_connector", "workspace_agent_provider", True)
        dlg = mgr.invoke_ui_action(
            "acp_connector",
            "acp_workspace_tab",
            "workspace_open_send_dialog",
            {"workspace_id": "ws_demo", "name": "Demo", "root_path": str(ws_dir)},
            locale="en",
            theme_mode="dark",
        )
        self.assertIsNotNone(dlg["dialog"])
        modal_widget = ExtensionDeclarativeDialog(dlg["dialog"], parent=win)
        self.assertIn(dlg["dialog"]["title"], modal_widget.windowTitle())
        modal_widget.close()
        with self.assertRaises((PermissionError, RuntimeError, ValueError)):
            mgr.invoke_ui_action(
                "acp_connector",
                "acp_workspace_tab",
                "workspace_send_prompt",
                {
                    "workspace_id": "ws_demo",
                    "root_path": str(ws_dir),
                    "agent": "opencode",
                    "execution_mode": "plan_only",
                    "prompt": "Test",
                },
                locale="en",
                theme_mode="dark",
            )
        sp_res = mgr.call_service_provider(
            "workspace_agent_provider",
            "send_prompt",
            {"workspace_id": "ws_demo", "root_path": str(ws_dir), "agent": "opencode", "mode": "plan", "prompt": "Test"},
        )
        self.assertEqual(sp_res.get("source"), "core")
        cfg_file = Path(mgr.store.get("acp_connector").data_dir) / "owner-config.json"  # type: ignore[union-attr]
        if cfg_file.is_file():
            self.assertNotIn("ws_demo", json.loads(cfg_file.read_text(encoding="utf-8")).get("projects", {}))

        # Non-Plan execution mode fails closed even via MCP
        with self.assertRaisesRegex((PermissionError, RuntimeError, ValueError), "BLOCKED"):
            mgr.call_tool(
                "acp_connector",
                "acp_create_session",
                {"agent": "mock", "execution_mode": "controlled_workspace"},
                client_id="chatgpt-oauth",
                client_profile="allowlist",
            )
        with self.assertRaisesRegex((PermissionError, RuntimeError, ValueError), "BLOCKED"):
            mgr.call_tool(
                "acp_connector",
                "acp_create_session",
                {"agent": "mock", "execution_mode": "owner_extended"},
                client_id="chatgpt-oauth",
                client_profile="allowlist",
            )

        # Follow-up turn in the same owner session appends turn 2 without duplicating sessions, plus tech modal
        owner_sid = str(
            next(
                n["items"][0]["action_payload"]["session_id"]
                for n in tree2["children"]
                if n.get("id") == "sessions" and n["items"]
            )
        )
        d2 = mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            "continue_session",
            {"session_id": owner_sid, "prompt": "Owner turn 2"},
            locale="en",
            theme_mode="dark",
        )
        self.assertTrue(d2["ok"])
        tree4 = open_controls()
        out_blk2 = next(n for n in tree4["children"] if n["type"] == "output_block")
        self.assertEqual(len(out_blk2["turns"]), 2)
        tech_res = mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            "open_session_tech_modal",
            {"session_id": owner_sid},
            locale="en",
            theme_mode="dark",
        )
        self.assertIsInstance(tech_res.get("dialog"), dict)

        # Cross-client isolation: second OAuth client cannot touch chatgpt-oauth's or owner's session
        with self.assertRaises((PermissionError, KeyError, RuntimeError)):
            mgr.call_tool(
                "acp_connector",
                "acp_session_info",
                {"session_id": rsid},
                client_id="cursor-oauth",
                client_profile="allowlist",
            )
        with self.assertRaises((PermissionError, KeyError, RuntimeError)):
            mgr.call_tool(
                "acp_connector",
                "acp_close_session",
                {"session_id": owner_sid},
                client_id="cursor-oauth",
                client_profile="allowlist",
            )

        # All 18 legacy ACP MCP tools remain present in manifest and backward compatible
        expected_tools = {
            "acp_diagnostics",
            "acp_list_agents",
            "acp_create_session",
            "acp_session_info",
            "acp_list_models",
            "acp_configure_session",
            "acp_submit_task",
            "acp_task_list",
            "acp_task_history",
            "acp_task_status",
            "acp_task_events",
            "acp_task_result",
            "acp_task_cancel",
            "acp_pending_permissions",
            "acp_suspend_session",
            "acp_resume_session",
            "acp_forget_session",
            "acp_close_session",
        }
        info = mgr.info("acp_connector")
        self.assertEqual({t["name"] for t in info["tools"]}, expected_tools)

        # TasksPage mounts owner-scoped ACP Tasks tab cleanly and excludes foreign client prompts
        self.assertIn("task_ext:acp_connector:acp_owner_tasks", win.tasks_page._ext_task_tabs)
        _tpane, trenderer, _tspec = win.tasks_page._ext_task_tabs["task_ext:acp_connector:acp_owner_tasks"]
        self.assertIsInstance(trenderer, ExtensionUiRenderer)
        win.tasks_page._refresh_ext_task_tabs()
        tasks_tree = mgr.render_ui_page("acp_connector", "acp_tasks_view", locale="en", theme_mode="dark")
        tasks_json = json.dumps(tasks_tree)
        # Embedded views are passive; explicitly open owner controls to verify
        # owner task contents separately from a potentially unavailable snapshot.
        if not tasks_tree["children"]:
            self.assertNotIn(owner_sid[:10], tasks_json)
            explicit_tasks = mgr._open_agent_controls(
                "acp_connector", "acp_tasks_view", locale="en", theme_mode="dark",
                params=None, timeout_seconds=10.0,
            )
            tasks_json = json.dumps(explicit_tasks)
        self.assertIn(owner_sid[:10], tasks_json)
        self.assertNotIn("SECRET_REMOTE_PROMPT_XYZ", tasks_json)
        self.assertNotIn(rsid, tasks_json)

        # Cascading agent -> model selector + draft preservation in ExtensionUiRenderer
        from PyQt6.QtWidgets import QComboBox, QPlainTextEdit

        mgr.invoke_ui_action("acp_connector", "acp_hub", "new_task_mode", {"compose_task": True}, locale="en", theme_mode="dark")
        new_task_tree = open_controls()
        renderer = host.findChild(ExtensionUiRenderer)
        self.assertIsNotNone(renderer)
        assert renderer is not None
        renderer.render_tree(new_task_tree, preserve_drafts=False)
        combos = renderer.findChildren(QComboBox)
        self.assertGreaterEqual(len(combos), 2)
        agent_cb = combos[0]
        # Current connector lists verified models only after connecting.
        model_field = next(f for n in new_task_tree["children"] if n.get("id") == "new_task_form"
                           for f in n["fields"] if f.get("id") == "model")
        self.assertEqual({o["value"] for o in model_field["options"]}, {"__default__"})
        draft_te = renderer.findChild(QPlainTextEdit)
        self.assertIsNotNone(draft_te)
        assert draft_te is not None
        draft_te.setPlainText("Unsaved draft across refresh")
        self.assertGreater(agent_cb.count(), 0)
        renderer.render_tree(new_task_tree, preserve_drafts=True)
        draft_te2 = renderer.findChild(QPlainTextEdit)
        self.assertIsNotNone(draft_te2)
        assert draft_te2 is not None
        self.assertEqual(draft_te2.toPlainText(), "Unsaved draft across refresh")

        mgr.call_tool(
            "acp_connector",
            "acp_close_session",
            {"session_id": rsid},
            client_id="chatgpt-oauth",
            client_profile="allowlist",
        )
        legacy_s = mgr.call_tool(
            "acp_connector",
            "acp_create_session",
            {},
            client_id="cursor-oauth",
            client_profile="allowlist",
        )["result"]
        self.assertTrue(legacy_s["session_id"])
        mgr.call_tool(
            "acp_connector",
            "acp_close_session",
            {"session_id": legacy_s["session_id"]},
            client_id="cursor-oauth",
            client_profile="allowlist",
        )

        # Core has no hardcoded provider/page IDs outside the explicit compatibility boundary.
        repo_root = Path(__file__).resolve().parents[2]
        forbidden = ("acp_connector", "acp_hub", "acp_settings", "acp_workspace_tab", "acp_tasks_view")
        for base_dir in (repo_root / "app", repo_root / "backend"):
            for py_path in base_dir.rglob("*.py"):
                if py_path.name == "i18n.py" or py_path == repo_root / "backend" / "agent_compatibility.py":
                    continue
                src_text = py_path.read_text(encoding="utf-8", errors="ignore")
                for needle in forbidden:
                    self.assertNotIn(needle, src_text, f"Hardcoded {needle!r} found in {py_path}")

        # Disable & uninstall cleanup: safe fallback + complete removal from Sidebar/Host/Settings/Workspaces/Tasks
        win.show_page(hub_nav_id)
        win.settings_page.show_category("ext:acp_connector:acp_settings")
        self.app.processEvents()
        mgr.disable("acp_connector")
        win.extensions_page.refresh_all()
        win.sync_extension_pages()
        self.app.processEvents()
        self.assertEqual(win._current_page_id, "extensions")
        self.assertEqual(win.settings_page.current_category, "general")
        self.assertNotIn(hub_nav_id, win._ext_host_pages)
        self.assertNotIn("ext:acp_connector:acp_settings", win.settings_page.categories)
        self.assertEqual(win.workspaces_page.detail_tabs.count(), 6)
        self.assertEqual(win.tasks_page.collection_tabs.count(), 1)

        mgr.enable("acp_connector")
        win.sync_extension_pages()
        self.assertIn(hub_nav_id, win._ext_host_pages)
        mgr.uninstall("acp_connector", keep_data=False)
        win.extensions_page.refresh_all()
        win.sync_extension_pages()
        self.app.processEvents()
        self.assertNotIn(hub_nav_id, win._ext_host_pages)
        self.assertNotIn("ext:acp_connector:acp_settings", win.settings_page.categories)
        self.assertEqual(win.workspaces_page.detail_tabs.count(), 6)
        self.assertEqual(win.tasks_page.collection_tabs.count(), 1)

    @contextmanager
    def _isolated_opencode_fixture(self):
        import sys

        acp_root = os.environ.get("MCPAPP_TEST_ACP_ROOT", r"D:\Coding\ACP Connector")
        if acp_root not in sys.path:
            sys.path.insert(0, acp_root)
        from acp_connector.opencode import default_binary as oc_binary
        from acp_connector.opencode import isolated_environment, isolated_profile, restricted_config
        from acp_connector.policy import binary_hash
        from acp_connector.registry import Registry

        oc_bin = oc_binary()
        if oc_bin is None:
            self.skipTest("opencode.exe not installed on host")

        srv = _LoopbackOpenAiServer()
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        proj_dir = self.root / "real_oc_repo"
        proj_dir.mkdir()
        cfg = restricted_config("acp-fixture/text")
        cfg["providers"] = {
            "acp-fixture": {
                "name": "ACP local fixture",
                "package": "@opencode/ai/providers/openai-compatible",
                "env": ["ACP_FIXTURE_KEY"],
                "settings": {"baseURL": f"http://127.0.0.1:{srv.server_address[1]}/v1"},
                "models": {"text": {"name": "ACP fixture text"}},
            }
        }

        with isolated_profile("mcp-r09-e2e-") as prof_dir:
            oc_data_dir = self.root / "oc_ext_data"
            oc_data_dir.mkdir()
            (oc_data_dir / "owner-config.json").write_text(
                json.dumps(
                    {
                        "live_enabled": True,
                        "live_min_profile": "allowlist",
                        "native_action_policy": "deny_all",
                        "execution_mode": "plan_only",
                        "projects": {"demo": str(proj_dir)},
                        "opencode": {
                            "enabled": True,
                            "binary_sha256": binary_hash(oc_bin),
                            "profile_mode": "existing",
                            "provider": "acp-fixture",
                            "allowed_providers": ["acp-fixture"],
                            "allowed_models": ["acp-fixture/text"],
                            "default_model": "acp-fixture/text",
                            "auth_mode": "existing_profile",
                        },
                    }
                ),
                encoding="utf-8",
            )
            (proj_dir / "opencode.json").write_text(json.dumps(cfg), encoding="utf-8")
            env = isolated_environment(prof_dir)
            env["OPENCODE_CONFIG_CONTENT"] = json.dumps(cfg)
            env["ACP_FIXTURE_KEY"] = "loopback-fixture-key"
            env.update({
                "OPENCODE_DISABLE_AUTOUPDATE": "true", "OPENCODE_DISABLE_MODELS_FETCH": "true",
                "OPENCODE_DISABLE_DEFAULT_PLUGINS": "true", "OPENCODE_DISABLE_CLAUDE_CODE": "true",
                "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
                "NO_PROXY": "127.0.0.1,localhost",
            })

            # Wire Registry launching real opencode.exe against local loopback fixture (NO external LLM calls)
            reg = Registry(oc_data_dir, Path(acp_root) / "acp_connector" / "mock_agent.py")
            self.addCleanup(reg.shutdown)

            with patch(
                "acp_connector.registry.opencode_live_launch_with_meta",
                return_value=(
                    [str(oc_bin), "acp"],
                    str(proj_dir),
                    env,
                    frozenset({"acp-fixture/text"}),
                    "acp-fixture/text",
                    None,
                    {},
                ),
            ), patch(
                "acp_connector.policy.opencode_status_summary",
                return_value={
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
                    "policy_restrictions": ["plan_only", "deny_all_tools"],
                    "block_reasons": [],
                    "blocked_mcp_servers_count": 0,
                    "native_action_policy": "deny_all",
                    "execution_mode": "plan_only",
                },
            ):
                try:
                    yield reg, srv, oc_data_dir
                finally:
                    reg.shutdown()

    def test_r09_real_opencode_loopback_mcp_lifecycle(self) -> None:
        with self._isolated_opencode_fixture() as (reg, srv, _):
            scope = "1" * 64
            created = reg.create(
                "auto",
                "demo",
                owner_scope=scope,
                caller_profile="allowlist",
                model="acp-fixture/text",
                execution_mode="plan_only",
                reuse_existing=True,
            )
            self.assertEqual(created["agent"], "opencode")
            sid = created["session_id"]

            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                info = reg.info(sid, owner_scope=scope)
                if info["state"] == "ready":
                    break
                time.sleep(0.1)
            self.assertEqual(reg.info(sid, owner_scope=scope)["state"], "ready")

            # Reusing idle session returns same session_id without duplicate spawn
            reused = reg.create(
                "auto",
                "demo",
                owner_scope=scope,
                caller_profile="allowlist",
                model="acp-fixture/text",
                execution_mode="plan_only",
                reuse_existing=True,
            )
            self.assertEqual(reused["session_id"], sid)
            self.assertTrue(reused["reused"])

            # Submit task -> verify loopback completion -> suspend -> resume -> follow-up -> close
            t1 = reg.submit(sid, "Reply succinctly for Plan verification.", owner_scope=scope, caller_profile="allowlist")
            deadline = time.monotonic() + 25.0
            final = None
            while time.monotonic() < deadline:
                st = reg.get(sid, owner_scope=scope, caller_profile="allowlist").status(t1["task_id"])
                if st["state"] in ("completed", "failed", "cancelled", "terminated"):
                    final = st
                    break
                time.sleep(0.1)
            self.assertIsNotNone(final)
            self.assertEqual(final["state"], "completed")  # type: ignore[index]
            self.assertIn("LOOPBACK_PLAN_OK", "".join(final["events"]))  # type: ignore[index]

            susp = reg.suspend(sid, owner_scope=scope, caller_profile="allowlist")
            self.assertTrue(susp["suspended"])
            resumed = reg.resume(sid, owner_scope=scope, caller_profile="allowlist")
            self.assertEqual(resumed["session_id"], sid)
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                info = reg.info(sid, owner_scope=scope)
                if info["state"] == "ready":
                    break
                time.sleep(0.1)
            self.assertEqual(reg.info(sid, owner_scope=scope)["state"], "ready")

            t2 = reg.submit(sid, "Second turn after resume.", owner_scope=scope, caller_profile="allowlist")
            deadline = time.monotonic() + 25.0
            final2 = None
            while time.monotonic() < deadline:
                st2 = reg.get(sid, owner_scope=scope, caller_profile="allowlist").status(t2["task_id"])
                if st2["state"] in ("completed", "failed", "cancelled", "terminated"):
                    final2 = st2
                    break
                time.sleep(0.1)
            self.assertIsNotNone(final2)
            self.assertEqual(final2["state"], "completed")  # type: ignore[index]
            self.assertIn("LOOPBACK_PLAN_OK", "".join(final2["events"]))  # type: ignore[index]
            self.assertGreaterEqual(len(srv.calls), 2)

            reg.close(sid, owner_scope=scope)

    def test_agent_island_real_opencode_cancel_preserves_external_hook_session(self) -> None:
        """Real OpenCode + fixture hook, no external inference; ACP's single live-session cap remains enforced."""
        with self._isolated_opencode_fixture() as (reg, srv, data_dir), patch.dict(os.environ, {
            "APPDATA": str(self.root / "roaming"), "LOCALAPPDATA": str(self.root / "local"),
        }):
            from acp_connector import integrations, policy
            from acp_connector.ui import OWNER_UI_SCOPE
            from starlette.testclient import TestClient

            from backend.activity_bus import ActivityEventBus
            from backend.admin_api import build_admin_app
            from backend.agent_adapters import parse_agent_hook_payload
            from backend.extensions.providers import validate_workspace_agent_capabilities, validate_workspace_agent_sessions
            from backend.extensions.sdk import ExtensionApp, OwnerUiContext

            sdk = ExtensionApp("acp_connector", "0.3.0-dev", api_version="1.6")
            integrations.register_acp_integrations(sdk, lambda: reg, lambda: data_dir, lambda *_: "",
                                                   peek_registry=lambda: reg)
            ctx = OwnerUiContext("owner_local", "en", "dark", "", OWNER_UI_SCOPE)
            entered, release = threading.Event(), threading.Event()

            def hold(body):
                if "ISLAND_FIRST" in json.dumps(body.get("messages", [])):
                    entered.set()
                    release.wait(45)
                    return False
                return None

            registry_snapshots = []

            def rpc(contract, op, params, **kwargs):
                self.assertEqual((contract, kwargs.get("expected_provider_id")), ("workspace_agent_provider", "acp_connector"))
                if op in ("describe_capabilities", "list_sessions"):
                    params = {"passive_snapshot": 1}
                result = sdk._service_providers[contract](ctx, op, params)
                if op == "describe_capabilities":
                    return validate_workspace_agent_capabilities(result)
                if op == "list_sessions":
                    registry_snapshots.append([(r.get("state"), r.get("task_state")) for r in result["sessions"]])
                    return validate_workspace_agent_sessions(result)
                return result

            def until(predicate, description):
                end = time.monotonic() + 25
                while time.monotonic() < end:
                    self.app.processEvents()
                    if predicate():
                        return
                    time.sleep(0.01)
                self.fail(f"Timed out waiting for {description}")

            bus = ActivityEventBus()
            def ingest(body):
                parsed = parse_agent_hook_payload(body)
                parsed.pop("updated_at")
                return {"accepted": True, "event": bus.publish(**parsed).to_dict()}

            admin = build_admin_app(admin_tokens={"isolated-hook": frozenset({"activity:hook"})}, activity_agent_hook_fn=ingest)
            client = TestClient(admin, base_url="http://127.0.0.1:19999", client=("127.0.0.1", 50000))
            settings = Settings(island_enabled=True, island_animations_enabled=False, global_palette_hotkey_enabled=False)
            svc = ServiceManager(settings)
            self.win = win = MainWindow(svc, settings, tray_available=True)
            panel = win.dynamic_island.window
            core = win.extensions_page.manager
            srv.before_reply = hold

            def notify(phase):
                response = client.post("/api/v1/activity/agent-hook", headers={"Authorization": "Bearer isolated-hook"},
                                       json={"agent": "claude_code", "hook_event_name": phase, "session_id": "second"})
                self.assertEqual(response.status_code, 200, response.text)
                win.dynamic_island.ingest_event_dict(response.json()["event"])

            try:
                with patch.object(core.providers, "active_provider_id", return_value="acp_connector"), \
                     patch.object(core, "call_service_provider", side_effect=rpc), \
                     patch.object(integrations, "opencode_status_summary", policy.opencode_status_summary), \
                     patch.object(integrations, "antigravity_status_summary", return_value={}):
                    args = {"owner_scope": OWNER_UI_SCOPE, "caller_profile": "full", "model": "acp-fixture/text",
                            "execution_mode": "plan_only", "reuse_existing": False, "is_owner_ui": True}
                    sid = reg.create("opencode", "demo", title="first", **args)["session_id"]
                    until(lambda: reg.info(sid, owner_scope=OWNER_UI_SCOPE)["state"] == "ready", "real ACP handshake")
                    with self.assertRaisesRegex(ValueError, "Only one live session supported"):
                        reg.create("opencode", "demo", title="not allowed", **args)
                    live = reg.get(sid, owner_scope=OWNER_UI_SCOPE, caller_profile="full")
                    child = live.transport.proc
                    self.assertTrue(child.pid and child.poll() is None and Path(child.args[0]).name.lower() == "opencode.exe")
                    notify("PreToolUse")
                    hook_id = "agent:claude_code:second"

                    def refresh():
                        win._refresh_live_hub_agents_async()
                        until(lambda: not win._live_hub_workers, "island refresh")

                    refresh()
                    panel.set_expanded(True)
                    controls = {r._session_id: r for r in panel._agent_rows if r._session_id}
                    controls[hook_id].title_btn.click()
                    self.assertTrue(panel.inline_prompt_row.isHidden() and panel.detail_stop_btn.isHidden())
                    panel.detail_back_btn.click()
                    controls[sid].title_btn.click()
                    self.assertFalse(panel.inline_prompt_row.isHidden())
                    self.assertFalse(win.isVisible())
                    with patch.object(win, "show_and_raise") as raised, patch.object(win, "open_quick_ai_prompt") as modal:
                        panel.inline_prompt_input.setPlainText("ISLAND_FIRST")
                        self.assertTrue(all(not controls[k].isHidden() for k in (sid, hook_id)))
                        controls[hook_id].title_btn.click()
                        self.assertTrue(panel.inline_prompt_row.isHidden() and panel.detail_stop_btn.isHidden())
                        self.assertFalse(panel.inline_prompt_input.toPlainText())
                        self.assertFalse(entered.is_set())
                        controls[sid].title_btn.click()
                        self.assertEqual(panel.inline_prompt_input.toPlainText(), "ISLAND_FIRST")
                        panel.inline_prompt_send_btn.click()
                        until(entered.is_set, "real OpenCode dispatch from the selected Island composer")
                        until(lambda: not win._live_hub_workers, "provider receipt and refresh")
                        self.assertFalse(raised.called or modal.called)
                    tid = live.task_id
                    self.assertTrue(tid)
                    self.assertFalse(win.isVisible())
                    self.assertEqual(panel._agent_counts, (2, 0))
                    self.assertFalse(panel.detail_stop_btn.isHidden())
                    panel.detail_stop_btn.click()
                    self.assertEqual(live.status(tid)["state"], "running")
                    panel.detail_stop_btn.click()
                    until(lambda: live.status(tid)["state"] in ("cancelling", "cancelled", "terminating", "terminated"),
                          "selected OpenCode session cancellation")
                    # Close only the temporary process's transport, not the connector/other source.
                    live.transport.close()
                    release.set()
                    refresh()
                    rows = {r["session_id"]: r for r in panel._agent_sessions_data}
                    self.assertEqual(
                        (rows[sid]["status"], rows[hook_id]["status"]), ("disconnected", "running"),
                        f"transport closed={live.transport.closed.is_set()}, generation={win._live_hub_agent_gen}, "
                        f"provider snapshots (state/task_state)={registry_snapshots}",
                    )
                    self.assertFalse(rows[sid]["cancellable"] or rows[sid]["resumable"] or rows[sid]["nav_page_id"])
                    self.assertEqual(panel._agent_counts, (1, 1))
                    notify("PostToolUse")
                    self.assertEqual(next(r for r in panel._agent_sessions_data if r["session_id"] == hook_id)["status"],
                                     "observed")  # tool success is not session completion
            finally:
                srv.before_reply = None
                release.set()
                client.close()
                reg.shutdown()
                win.shutdown_subsystems()
                svc.stop_all()


if __name__ == "__main__":
    unittest.main()
