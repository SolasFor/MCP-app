"""Integration tests for R05-R07 (SDK 1.5 contributions/hooks/providers, official v1.2, CDP browser, Core mount points)."""
from __future__ import annotations

import http.server
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QEventLoop
from PyQt6.QtWidgets import QApplication

from app.config import Settings
from app.core.logging_manager import LOG_COMPONENTS, LogConfig, configure_logging
from app.core.service_manager import ServiceManager
from app.ui import theme
from app.ui.i18n import LANG_EN, LANG_RU, i18n
from app.ui.main_window import MainWindow
from backend.extensions.packaging import create_extension_zip, generate_signing_keypair


def _ensure_qapp() -> QApplication:
    inst = QApplication.instance()
    if isinstance(inst, QApplication):
        return inst
    return QApplication([])


def _build_synthetic_sdk15_zip(work_dir: Path, priv_key_b64: str) -> Path:
    src = work_dir / "synth_v15_src"
    src.mkdir(parents=True, exist_ok=True)
    manifest = {
        "id": "synth_agent_v15",
        "name": "Synthetic SDK 1.5 Extension",
        "version": "1.0.0",
        "api_version": "1.5",
        "entrypoint": "main.py",
        "description": "Synthetic SDK 1.5 multi-surface integration test extension.",
        "author": "Test",
        "category": "agents",
        "publisher": "Test",
        "permissions": ["read_metrics"],
        "default_permissions": ["read_metrics"],
        "min_profile": "allowlist",
        "ui_pages": [
            {
                "id": "hub",
                "title": "Synth Hub",
                "title_ru": "Synth Hub RU",
                "title_en": "Synth Hub EN",
                "icon": "bot",
                "required_permissions": ["read_metrics"],
            },
            {
                "id": "ws_tab",
                "title": "Agents (Synth)",
                "title_ru": "Агенты (Synth)",
                "title_en": "Agents (Synth)",
                "icon": "bot",
                "required_permissions": ["read_metrics"],
            },
            {
                "id": "tasks_tab",
                "title": "Synth Tasks",
                "title_ru": "Задачи Synth",
                "title_en": "Synth Tasks",
                "icon": "tasks",
                "required_permissions": ["read_metrics"],
            },
        ],
        "contributions": [
            {
                "id": "ws_agents",
                "type": "workspace_section",
                "target": "workspaces.detail_tabs",
                "page_id": "ws_tab",
                "title": "Agents (Synth)",
                "title_ru": "Агенты (Synth)",
                "title_en": "Agents (Synth)",
                "required_permissions": ["read_metrics"],
            },
            {
                "id": "ws_send",
                "type": "context_menu",
                "target": "workspaces.row",
                "action_id": "send_to_agent",
                "title": "Synth: Send",
                "title_ru": "Synth: Передать",
                "title_en": "Synth: Send",
                "required_permissions": ["read_metrics"],
            },
            {
                "id": "synth_tasks",
                "type": "task_view",
                "target": "tasks.collection_tabs",
                "page_id": "tasks_tab",
                "title": "Synth Tasks",
                "title_ru": "Задачи Synth",
                "title_en": "Synth Tasks",
                "required_permissions": ["read_metrics"],
            },
            {
                "id": "synth_logs",
                "type": "log_source",
                "target": "logs.sources",
                "title": "Synth Logs",
                "title_ru": "Synth Логи",
                "title_en": "Synth Logs",
                "required_permissions": ["read_metrics"],
            },
            {
                "id": "synth_cfg",
                "type": "settings_group",
                "target": "settings.categories",
                "page_id": "hub",
                "title": "Synth Settings",
                "title_ru": "Synth Настройки",
                "title_en": "Synth Settings",
                "required_permissions": ["read_metrics"],
            },
        ],
        "hooks": ["workspace.opened", "task.created"],
        "service_providers": [
            {
                "contract": "diagnostics_provider",
                "title": "Synth Diag",
                "title_ru": "Synth Диагностика",
                "title_en": "Synth Diag",
                "required_permissions": ["read_metrics"],
            }
        ],
    }
    (src / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (src / "main.py").write_text(
        '''import json
from pathlib import Path
from backend.extensions.sdk import ExtensionApp, OwnerUiContext

app = ExtensionApp("synth_agent_v15", "1.0.0", api_version="1.5")

@app.tool("ping_v15")
def ping_v15():
    return {"ok": True}

@app.status_provider()
def st(ctx: OwnerUiContext):
    return {
        "state": "ready",
        "mode": "Planning" if ctx.locale == "en" else "Планирование",
        "summary": "Synthetic SDK 1.5 Ready",
        "dependencies": [{"name": "Bridge", "status": "ok", "detail": "v1.5"}],
    }

@app.hook("workspace.opened")
def on_ws(_ctx: OwnerUiContext, _ev: str, payload: dict):
    Path(app.data_dir / "last_hook.json").write_text(json.dumps(payload), encoding="utf-8")
    return {"seen": True}

@app.hook("task.created")
def on_task(_ctx: OwnerUiContext, _ev: str, payload: dict):
    Path(app.data_dir / "last_task_hook.json").write_text(json.dumps(payload), encoding="utf-8")
    return {"seen": True}

@app.service_provider("diagnostics_provider")
def diag(ctx: OwnerUiContext, _op: str, _params: dict):
    return {"provider": "synth_agent_v15", "locale": ctx.locale}

@app.ui_page("hub")
def page_hub(_ctx: OwnerUiContext, _p: dict):
    return {"ui_schema_version": "1.4", "type": "page", "title": "Hub", "children": []}

@app.ui_page("ws_tab")
def page_ws(_ctx: OwnerUiContext, params: dict):
    return {
        "ui_schema_version": "1.4",
        "type": "page",
        "title": "Agents (Synth)",
        "children": [{"type": "status", "label": "Workspace", "value": str(params.get("name") or "-"), "tone": "ok"}],
    }

@app.ui_page("tasks_tab")
def page_tasks(_ctx: OwnerUiContext, _p: dict):
    return {"ui_schema_version": "1.4", "type": "page", "title": "Synth Tasks", "children": []}

if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
''',
        encoding="utf-8",
    )
    zip_path = work_dir / "synth_v15.zip"
    create_extension_zip(src, zip_path, private_key_b64=priv_key_b64, key_id="r05-test-key")
    return zip_path


class R05ToR07ExtensionArchitectureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _ensure_qapp()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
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

        i18n.set_language(LANG_RU)
        self.settings = Settings()
        theme.apply(self.app, theme.THEME_DARK)
        self.mgr = ServiceManager(self.settings)
        self.win = MainWindow(self.mgr, self.settings, tray_available=False)
        self.win.resize(1120, 720)
        self.win.show()
        self.app.processEvents()

    def tearDown(self) -> None:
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
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                self.tmp.cleanup()
                break
            except OSError:
                time.sleep(0.05)

    def test_docker_tiers_and_honest_missing_dependency_status(self) -> None:
        mgr = self.win.extensions_page.manager
        info = mgr.install_official("docker_manager", enable_after_install=True)
        self.assertEqual(set(info["granted_permissions"]), {"docker_read", "docker_diagnostics"})
        self.assertNotIn("docker_control", info["granted_permissions"])
        self.assertNotIn("docker_resources", info["granted_permissions"])

        # Elevated docker_control fails closed when not granted
        with self.assertRaises(PermissionError):
            mgr.call_tool("docker_manager", "docker_start", {"container": "demo"})

        # Without Docker CLI, status MUST honestly report missing_dependency (never Ready!)
        with patch.dict(os.environ, {"PATH": ""}, clear=False):
            pass
        st = mgr.describe_extension_status("docker_manager")
        if shutil.which("docker") is None:
            self.assertEqual(st["readiness"], "missing_dependency")
        self.win.show_page("extensions")
        self.win.extensions_page.refresh_all()
        self.win.extensions_page.select_extension("docker_manager")
        self.win.extensions_page.detail_tabs.setCurrentIndex(3)
        self.app.processEvents()
        self.assertTrue(self.win.extensions_page.ext_readiness_badge.isVisible())
        if shutil.which("docker") is None:
            self.assertNotIn("ready", self.win.extensions_page.ext_readiness_badge.text().lower())
            self.assertNotIn("готов", self.win.extensions_page.ext_readiness_badge.text().lower())

    def test_browser_automation_isolation_url_filter_and_live_cdp(self) -> None:
        mgr = self.win.extensions_page.manager
        info = mgr.install_official("browser_automation", enable_after_install=True)
        # browser_interact stays off by default
        self.assertEqual(set(info["granted_permissions"]), {"browser_control", "browser_read", "browser_navigate"})
        self.assertNotIn("browser_interact", info["granted_permissions"])
        with self.assertRaises(PermissionError):
            mgr.call_tool("browser_automation", "browser_click", {"selector": "button"})

        # Forbidden schemes (file:/javascript:/data:) fail closed before opening any browser
        for bad_url in ("file:///C:/Windows/win.ini", "javascript:alert(1)", "data:text/html,hi", "chrome://settings"):
            with self.assertRaises((ValueError, PermissionError, RuntimeError)):
                mgr.call_tool("browser_automation", "browser_open_url", {"url": bad_url})

        # If Chromium/Edge is installed, run full isolated CDP navigation & screenshot against loopback server
        st = mgr.call_tool("browser_automation", "browser_status")["result"]
        if st.get("browser_found"):
            class H(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><title>Test CDP Page</title><body><h1>Hi CDP</h1></body></html>")

                def log_message(self, *_a: object) -> None:
                    pass

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                nav = mgr.call_tool("browser_automation", "browser_open_url", {"url": f"http://127.0.0.1:{port}/", "profile": "iso_test"})["result"]
                self.assertTrue(nav["opened"])
                self.assertIn("Test CDP Page", nav["title"])
                self.assertIn("profiles", nav["profile_dir"])
                txt = mgr.call_tool("browser_automation", "browser_extract_text", {"session_id": nav["session_id"]})["result"]
                self.assertIn("Hi CDP", txt["text"])
                mgr.call_tool("browser_automation", "browser_session_close", {"session_id": nav["session_id"]})
            finally:
                srv.shutdown()
                srv.server_close()

    def test_sdk15_contributions_hooks_providers_core_mount_and_clean_teardown(self) -> None:
        # Baseline counts when NO SDK 1.5 extension is enabled
        self.assertEqual(self.win.workspaces_page.detail_tabs.count(), 6)
        self.assertEqual(self.win.tasks_page.collection_tabs.count(), 1)
        self.assertEqual(self.win.logs_page.viewer.component_combo.count(), 1 + len(LOG_COMPONENTS))
        base_cats = len(self.win.settings_page.categories)

        mgr = self.win.extensions_page.manager
        priv, pub = generate_signing_keypair()
        mgr.store.add_trusted_key("r05-test-key", pub)
        zip_path = _build_synthetic_sdk15_zip(self.root, priv)
        mgr.install_zip(zip_path, owner_confirmed=True, grant_permissions=("read_metrics",), enable_after_install=True)
        self.win.extensions_page.refresh_all()
        self.win.sync_extension_pages()
        self.app.processEvents()

        # Mounted across Workspaces, Tasks, Logs, Settings
        self.assertEqual(self.win.workspaces_page.detail_tabs.count(), 7)
        self.assertEqual(self.win.tasks_page.collection_tabs.count(), 2)
        self.assertEqual(self.win.logs_page.viewer.component_combo.count(), 2 + len(LOG_COMPONENTS))
        self.assertEqual(len(self.win.settings_page.categories), base_cats + 1)

        # Service provider approval & Core fallback
        fb = mgr.call_service_provider("diagnostics_provider", "snapshot", {})
        self.assertEqual(fb["source"], "core")
        mgr.set_service_provider_approved("synth_agent_v15", "diagnostics_provider", True)
        ok_res = mgr.call_service_provider("diagnostics_provider", "snapshot", {})
        self.assertEqual(ok_res["provider"], "synth_agent_v15")

        # Hook sanitization blocks foreign OAuth client_id task events, delivers owner events
        self.assertEqual(mgr.dispatch_hook("task.created", {"task_id": "t1", "client_id": "foreign-oauth-client"}, sync=True), 0)
        self.assertEqual(mgr.dispatch_hook("task.created", {"task_id": "t2", "title": "Owner Task", "client_id": "owner"}, sync=True), 1)
        self.assertTrue((mgr.store.data_dir("synth_agent_v15") / "last_task_hook.json").is_file())

        # RU/EN + Dark/Light + Compact size do not break mounted surfaces
        i18n.set_language(LANG_EN)
        self.win.set_theme_mode(theme.THEME_LIGHT)
        self.win.resize(900, 620)
        self.app.processEvents()
        i18n.set_language(LANG_RU)
        self.win.set_theme_mode(theme.THEME_DARK)
        self.app.processEvents()

        # Disable removes all dynamic mounts back to exact baseline!
        mgr.disable("synth_agent_v15")
        self.win.extensions_page.refresh_all()
        self.win.sync_extension_pages()
        self.app.processEvents()
        self.assertEqual(self.win.workspaces_page.detail_tabs.count(), 6)
        self.assertEqual(self.win.tasks_page.collection_tabs.count(), 1)
        self.assertEqual(self.win.logs_page.viewer.component_combo.count(), 1 + len(LOG_COMPONENTS))
        self.assertEqual(len(self.win.settings_page.categories), base_cats)

    def test_real_acp_connector_package_mounts_when_present(self) -> None:
        acp_zip = Path(os.environ.get("MCPAPP_TEST_ACP_ZIP", str((Path(os.environ.get("MCPAPP_TEST_ACP_ROOT", r"D:\Coding\ACP Connector")) / "dist" / "acp_connector-0.3.0-dev.zip"))))
        if not acp_zip.is_file():
            self.skipTest("ACP Connector local dist ZIP not present")
        mgr = self.win.extensions_page.manager
        preview = mgr.inspect_zip(acp_zip)
        self.assertTrue(preview.structure_valid)
        mgr.install_zip(
            acp_zip,
            expected_sha256=preview.package_sha256,
            owner_confirmed=True,
            enable_after_install=True,
        )
        self.win.extensions_page.refresh_all()
        self.win.sync_extension_pages()
        self.app.processEvents()
        self.assertEqual(self.win.workspaces_page.detail_tabs.count(), 7)
        self.assertEqual(self.win.tasks_page.collection_tabs.count(), 2)
        existing_host = mgr._hosts.get("acp_connector")
        st = mgr.describe_extension_status("acp_connector", locale="ru")
        # Passive status must not open the exclusive ACP session archive.
        self.assertEqual(st["readiness"], "unknown")
        self.assertEqual(st["dependencies"], [])
        self.assertIs(mgr._hosts.get("acp_connector"), existing_host)
        closed = mgr.render_ui_page("acp_connector", "acp_hub", locale="ru")
        self.assertEqual(closed.get("_host_controls"), "closed")
        self.assertIs(mgr._hosts.get("acp_connector"), existing_host)
        tree = mgr._open_agent_controls(
            "acp_connector", "acp_hub", locale="ru", theme_mode="dark",
            params=None, timeout_seconds=10.0,
        )
        self.assertEqual(tree.get("_host_controls"), "open")
        providers = next(n for n in tree["children"] if n.get("id") == "providers")
        self.assertEqual({i["title"] for i in providers["items"]}, {"OpenCode", "Antigravity"})


if __name__ == "__main__":
    unittest.main()
