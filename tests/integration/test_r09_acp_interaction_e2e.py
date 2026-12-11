"""R09 end-to-end integration tests: ACP single-page UI, Settings/Workspaces mounts, OAuth client lifecycle, and real opencode.exe loopback verification."""
from __future__ import annotations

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


class R09AcpInteractionE2ETests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self.tmp.name)
        self.app = _ensure_qapp()
        self.acp_zip = (Path(os.environ.get("MCPAPP_TEST_ACP_ROOT", r"D:\Coding\ACP Connector")) / "dist" / "acp_connector-0.3.0-dev.zip")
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

        tree = mgr.render_ui_page("acp_connector", "acp_hub", locale="ru", theme_mode="dark")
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
        tree2 = mgr.render_ui_page("acp_connector", "acp_hub", locale="en", theme_mode="dark")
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
        tree3 = mgr.render_ui_page("acp_connector", "acp_hub", locale="en", theme_mode="dark")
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
        tree4 = mgr.render_ui_page("acp_connector", "acp_hub", locale="en", theme_mode="dark")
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
        self.assertIn(owner_sid[:10], tasks_json)
        self.assertNotIn("SECRET_REMOTE_PROMPT_XYZ", tasks_json)
        self.assertNotIn(rsid, tasks_json)

        # Cascading agent -> model selector + draft preservation in ExtensionUiRenderer
        from PyQt6.QtWidgets import QComboBox, QPlainTextEdit

        mgr.invoke_ui_action("acp_connector", "acp_hub", "new_task_mode", {}, locale="en", theme_mode="dark")
        new_task_tree = mgr.render_ui_page("acp_connector", "acp_hub", locale="en", theme_mode="dark")
        renderer = host.findChild(ExtensionUiRenderer)
        self.assertIsNotNone(renderer)
        assert renderer is not None
        renderer.render_tree(new_task_tree, preserve_drafts=False)
        combos = renderer.findChildren(QComboBox)
        self.assertGreaterEqual(len(combos), 2)
        agent_cb, model_cb = combos[0], combos[1]
        draft_te = renderer.findChild(QPlainTextEdit)
        self.assertIsNotNone(draft_te)
        assert draft_te is not None
        draft_te.setPlainText("Unsaved draft across refresh")
        agent_cb.setCurrentIndex(agent_cb.findData("opencode"))
        self.app.processEvents()
        oc_models = [model_cb.itemData(i) for i in range(model_cb.count())]
        agent_cb.setCurrentIndex(agent_cb.findData("antigravity"))
        self.app.processEvents()
        agy_models = [model_cb.itemData(i) for i in range(model_cb.count())]
        self.assertNotEqual(oc_models, agy_models)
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

        # Core has zero hardcoded runtime/UI references to ACP Connector identifiers
        repo_root = Path(__file__).resolve().parents[2]
        forbidden = ("acp_connector", "acp_hub", "acp_settings", "acp_workspace_tab", "acp_tasks_view")
        for base_dir in (repo_root / "app", repo_root / "backend"):
            for py_path in base_dir.rglob("*.py"):
                if py_path.name == "i18n.py":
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

    def test_r09_real_opencode_loopback_mcp_lifecycle(self) -> None:
        import sys

        acp_root = os.environ.get("MCPAPP_TEST_ACP_ROOT", r"D:\Coding\ACP Connector")
        if acp_root not in sys.path:
            sys.path.insert(0, acp_root)
        from acp_connector.opencode import default_binary as oc_binary
        from acp_connector.opencode import isolated_environment, isolated_profile, restricted_config
        from acp_connector.policy import binary_hash
        from acp_connector.registry import Registry
        from backend.extensions.sdk import ExtensionApp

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
                import acp_connector.policy as acp_pol  # noqa: E402

                self.assertIsNotNone(acp_pol)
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
                self.assertIsNotNone(ExtensionApp)

                reg.close(sid, owner_scope=scope)


if __name__ == "__main__":
    unittest.main()
