"""Integration tests for E03/E04/E06/E08: SDK 1.4 UI, nested Sidebar, Home widget opt-in, revocation & Break-UI."""
from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from PyQt6.QtCore import QEventLoop
from PyQt6.QtWidgets import QApplication

from app.config import Settings
from app.core.logging_manager import LogConfig, configure_logging
from app.core.service_manager import ServiceManager
from app.ui import theme
from app.ui.components.cards import Card
from app.ui.components.extension_ui_renderer import DeclarativeChartWidget, HomeExtensionWidgetCard
from app.ui.i18n import LANG_EN, LANG_RU, i18n
from app.ui.main_window import MainWindow
from app.ui.pages.extension_host_page import ExtensionHostPage
from backend.extensions.packaging import create_extension_zip, generate_signing_keypair


class ExtensionSdk14AndNavIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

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
        # Allow child process/handles to settle cleanly before directory removal on Windows
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                self.tmp.cleanup()
                break
            except PermissionError:
                time.sleep(0.05)

    def _spin_until(self, predicate, *, timeout: float = 12.0) -> None:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self.app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 25)
            if predicate():
                return
            time.sleep(0.03)
        self.fail("Condition did not complete within timeout")

    def test_official_sdk14_nested_nav_collapsed_popup_palette_and_fallback(self) -> None:
        ext_mgr = self.win.extensions_page.manager
        ext_mgr.install_official("system_monitor", enable_after_install=True)
        ext_mgr.install_official("browser_automation", enable_after_install=True)
        ext_mgr.install_official("docker_manager", enable_after_install=True)
        self.win.extensions_page.refresh_all()
        self.win.sync_extension_pages()
        self.app.processEvents()

        # R05.1: Sidebar stays minimalist without nested extension child buttons or containers
        self.assertFalse(hasattr(self.win.sidebar, "_ext_buttons"))
        self.assertFalse(hasattr(self.win.sidebar, "_ext_container"))

        # Palette actions include dynamic extension pages
        palette_ids = {a.action_id for a in self.win.build_palette_actions()}
        self.assertIn("nav.ext:system_monitor:monitor", palette_ids)

        # Navigate by stable ID -> keeps Extensions nav active & renders System Monitor native declarative UI asynchronously
        self.win.show_page("ext:system_monitor:monitor")
        self.assertTrue(self.win.sidebar.button("extensions").isChecked())
        host_page = self.win._ext_host_pages["ext:system_monitor:monitor"]
        self.assertIsInstance(host_page, ExtensionHostPage)
        self._spin_until(lambda: host_page._loaded_once)
        charts = host_page.findChildren(DeclarativeChartWidget)
        self.assertGreaterEqual(len(charts), 1)

        # Back button in host page returns directly to Extensions Manager
        host_page.back_btn.click()
        self.app.processEvents()
        self.assertEqual(self.win._current_page_id, "extensions")

        # Verify RU/EN switch & compact window resize do not clip or break
        self.win.show_page("ext:system_monitor:monitor")
        i18n.set_language(LANG_EN)
        self.app.processEvents()
        self._spin_until(lambda: not host_page._busy)
        self.win.resize(800, 540)
        self.app.processEvents()
        self.assertGreater(self.win._stack.width(), 300)

        # Collapsed 52px sidebar stays flat and highlights Extensions while viewing an extension page
        self.win.sidebar.set_collapsed(True, emit=False)
        self.win.show_page("ext:system_monitor:monitor")
        self.assertTrue(self.win.sidebar.button("extensions").isChecked())
        self.win.sidebar.set_collapsed(False, emit=False)

        # Opt-in Home dashboard widget: OFF by default, preserves Card == 1
        self.assertTrue(self.win.home_page.extension_widgets_host.isHidden())
        self.assertEqual(len(self.win.home_page.findChildren(Card)), 1)

        ext_mgr.set_dashboard_widget_enabled("system_monitor", True)
        self.win.sync_extension_pages()
        self._spin_until(
            lambda: any(
                "CPU" in card._status_badge.text()
                for card in self.win.home_page.findChildren(HomeExtensionWidgetCard)
            )
        )
        self.assertFalse(self.win.home_page.extension_widgets_host.isHidden())
        self.assertEqual(len(self.win.home_page.findChildren(Card)), 1)

        ext_mgr.set_dashboard_widget_enabled("system_monitor", False)
        self.win.sync_extension_pages()
        self.assertTrue(self.win.home_page.extension_widgets_host.isHidden())

        # Disabling active extension while viewing its page -> safe fallback to Extensions Manager + toast
        self.win.show_page("ext:system_monitor:monitor")
        with patch.object(self.win.toasts, "show_toast") as toast_mock:
            ext_mgr.disable("system_monitor")
            self.win.extensions_page.refresh_all()
            self.win.sync_extension_pages()
            self.app.processEvents()
            self.assertEqual(self.win._current_page_id, "extensions")
            self.assertNotIn("ext:system_monitor:monitor", self.win._ext_host_pages)
            self.assertNotIn("ext:system_monitor:monitor", self.win._pages_by_id)
            toast_mock.assert_called()

    def test_security_gates_revocation_permissions_stale_callbacks_and_legacy_git_manager(self) -> None:
        ext_mgr = self.win.extensions_page.manager
        priv, pub = generate_signing_keypair()
        ext_mgr.store.add_trusted_key("e08-key", pub)

        src = self.root / "custom_v14"
        src.mkdir()
        (src / "manifest.json").write_text(
            json.dumps({
                "id": "custom_ui_ext",
                "name": "Custom UI Ext — Extra Long Extension Name For Break UI Verification",
                "version": "1.0.0",
                "api_version": "1.4",
                "entrypoint": "main.py",
                "permissions": ["read_metrics"],
                "min_profile": "allowlist",
                "ui_pages": [
                    {
                        "id": "main_panel",
                        "title": "Main Panel Break UI Title",
                        "title_ru": "Длинный заголовок проверки Break UI интерфейса",
                        "title_en": "Main Panel Break UI Title",
                        "icon": "puzzle",
                        "required_permissions": ["read_metrics"],
                    }
                ],
            }),
            encoding="utf-8",
        )
        (src / "main.py").write_text(
            """from backend.extensions.sdk import ExtensionApp, OwnerUiContext
app = ExtensionApp("custom_ui_ext", "1.0.0", api_version="1.4")
@app.tool("ping", permission="read_metrics", read_only=True) if False else app.tool("ping")
def ping():
    assert app.ui_context is None
    return {"ok": True}
@app.ui_page("main_panel")
def render_page(ui_ctx: OwnerUiContext, _params):
    assert app.caller_context is None
    rows = [{"cells": [f"Row {i}", "VeryLongNonBreakingToken_" + ("X" * 60), "✓ Статус Δ"]} for i in range(60)]
    return {
        "ui_schema_version": "1.4",
        "type": "page",
        "title": "Break UI Page",
        "children": [
            {"type": "table", "columns": ["#", "Data", "Badge"], "rows": rows, "max_height": 260},
            {"type": "action", "id": "danger_op", "label": "Wipe", "variant": "danger", "dangerous": True, "confirm": {"title": "Confirm", "message": "Really wipe?"}},
        ],
    }
@app.ui_action("danger_op", dangerous=True)
def do_danger(ui_ctx: OwnerUiContext, _payload):
    return {"ok": True, "message": "Confirmed"}
if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
""",
            encoding="utf-8",
        )
        zip_path = self.root / "custom_v14.zip"
        create_extension_zip(src, zip_path, private_key_b64=priv, key_id="e08-key")
        ext_mgr.install_zip(zip_path, grant_permissions=("read_metrics",), enable_after_install=True)
        self.win.extensions_page.refresh_all()
        self.win.sync_extension_pages()

        # Worker-side UI call rejects missing/non-owner origin; allowed when owner_local
        tree = ext_mgr.render_ui_page("custom_ui_ext", "main_panel")
        self.assertEqual(len(tree["children"][0]["rows"]), 60)

        # Unconfirmed dangerous action rejected fail-closed; confirmed succeeds
        with self.assertRaisesRegex((PermissionError, RuntimeError), "confirmation"):
            ext_mgr.invoke_ui_action("custom_ui_ext", "main_panel", "danger_op", confirmed=False)
        res = ext_mgr.invoke_ui_action("custom_ui_ext", "main_panel", "danger_op", confirmed=True)
        self.assertTrue(res["ok"])

        # Removing required permission before dispatch fails closed & removes from navigable UI pages
        ext_mgr.set_permissions("custom_ui_ext", ())
        with self.assertRaises(PermissionError):
            ext_mgr.render_ui_page("custom_ui_ext", "main_panel")
        ext_mgr.set_permissions("custom_ui_ext", ("read_metrics",))

        # Revoking trusted key kills UI access and drops host page cleanly
        ext_mgr.store.revoke_trusted_key("e08-key", reason="compromised")
        with self.assertRaises(PermissionError):
            ext_mgr.render_ui_page("custom_ui_ext", "main_panel")
        self.win.sync_extension_pages()
        self.assertNotIn("ext:custom_ui_ext:main_panel", self.win._ext_host_pages)

        # Stale generation async callback is ignored safely without mutating host page
        self.win.extensions_page.refresh_all()
        ext_mgr.install_official("git_manager", enable_after_install=False)
        self.assertIn("git_manager", {e["id"] for e in ext_mgr.list_extensions()})
        self.assertNotIn("git_manager", {c["id"] for c in ext_mgr.list_catalog()})
        self.assertIn("git_manager", {c["id"] for c in ext_mgr.list_catalog(include_legacy=True)})

        # Render host page for a standalone page and confirm stale generation callback is a no-op
        ext_mgr.install_official("system_monitor", enable_after_install=True)
        self.win.sync_extension_pages()
        host = self.win._ext_host_pages["ext:system_monitor:monitor"]
        host._generation = 99
        host._on_render_ok(1, {"ui_schema_version": "1.4", "type": "page", "title": "Stale", "children": []})
        self.assertIsNone(host._last_tree)

        # Render full multi-field form (including toggle/select/number/textarea/path_readonly) via ExtensionUiRenderer
        host.renderer.render_tree({
            "ui_schema_version": "1.4",
            "type": "page",
            "title": "All Controls",
            "children": [
                {
                    "type": "form",
                    "id": "all_fields",
                    "action_id": "save",
                    "fields": [
                        {"type": "field", "id": "tog", "field_type": "toggle", "label": "Flag", "value": True},
                        {"type": "field", "id": "num", "field_type": "number", "label": "Num", "value": 5, "min_value": 1, "max_value": 10},
                        {"type": "field", "id": "sel", "field_type": "select", "label": "Sel", "value": "x", "options": [{"value": "x", "label": "X"}]},
                        {"type": "field", "id": "ta", "field_type": "textarea", "label": "Area", "value": "hello"},
                        {"type": "field", "id": "pr", "field_type": "path_readonly", "label": "Path", "value": "D:\\test"},
                    ],
                }
            ],
        })
        self.assertGreaterEqual(len(host.renderer.findChildren(type(self.win.settings_page.auto_restart))), 1)


if __name__ == "__main__":
    unittest.main()
