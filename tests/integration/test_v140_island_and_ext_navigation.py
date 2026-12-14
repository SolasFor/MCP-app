"""Integration, UI, lifecycle, and security tests for v1.4.0 Dynamic Island & Extension Navigation."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QRect, Qt
from PyQt6.QtWidgets import QApplication

from app.config import Settings
from app.core.logging_manager import LogConfig, configure_logging
from app.core.service_manager import ServiceManager
from app.ui import theme
from app.ui.i18n import LANG_EN, LANG_RU, i18n, keys_for
from app.ui.main_window import MainWindow
from backend.extensions.packaging import file_sha256

REPO_ROOT = Path(__file__).resolve().parents[2]
ACP_ZIP_PATH = Path(os.environ.get("MCPAPP_TEST_ACP_ZIP", str(Path(os.environ.get("MCPAPP_TEST_ACP_ROOT", r"D:\Coding\ACP Connector")) / "dist" / "acp_connector-0.3.0-dev.zip")))

_QAPP: QApplication | None = None


def _ensure_qapp() -> QApplication:
    global _QAPP
    inst = QApplication.instance()
    if isinstance(inst, QApplication):
        _QAPP = inst
        return inst
    _QAPP = QApplication([])
    return _QAPP


def _pump(ms: int = 80) -> None:
    app = _ensure_qapp()
    deadline = time.monotonic() + (ms / 1000.0)
    while time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.01)


def _zip_dir(src_dir: Path, dst_zip: Path) -> Path:
    with zipfile.ZipFile(dst_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(src_dir.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                zf.write(p, p.relative_to(src_dir).as_posix())
    return dst_zip


class V140IslandAndExtensionNavigationIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = _ensure_qapp()
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._env_patch = patch.dict(
            os.environ,
            {
                "APPDATA": str(self.root / "appdata"),
                "LOCALAPPDATA": str(self.root / "localappdata"),
            },
            clear=False,
        )
        self._env_patch.start()
        configure_logging(
            base_dir=self.root / "logs",
            config=LogConfig(enabled=False, level="WARNING"),
        )
        i18n.set_language(LANG_RU)
        self.settings = Settings(
            island_enabled=True,
            island_display_mode="always",
            island_animations_enabled=False,
            island_hide_fullscreen=True,
        )
        self.settings.save()
        self.mgr = ServiceManager(self.settings)
        self.win = MainWindow(self.mgr, self.settings, tray_available=True)

    def tearDown(self) -> None:
        try:
            self.win.allow_close()
            self.win.close()
            self.win.shutdown_subsystems()
            self.mgr.stop_all()
            _pump(30)
        finally:
            self._env_patch.stop()
            self._tmp.cleanup()

    def test_i18n_parity_settings_theme_dpi_fullscreen_and_tray_integration(self) -> None:
        # 1. Exact RU/EN key parity
        ru_keys = keys_for(LANG_RU)
        en_keys = keys_for(LANG_EN)
        self.assertEqual(ru_keys - en_keys, set())
        self.assertEqual(en_keys - ru_keys, set())

        island = self.win.dynamic_island
        w = island.window

        # 2. Passive no-focus-stealing / GlazeWM / YASB window flags
        flags = w.windowFlags()
        self.assertTrue(bool(flags & Qt.WindowType.Tool))
        self.assertTrue(bool(flags & Qt.WindowType.FramelessWindowHint))
        self.assertTrue(bool(flags & Qt.WindowType.WindowStaysOnTopHint))
        self.assertTrue(bool(flags & Qt.WindowType.WindowDoesNotAcceptFocus))
        self.assertTrue(w.testAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating))
        self.assertEqual(w.focusPolicy(), Qt.FocusPolicy.NoFocus)

        # 3. Settings page -> Dynamic Island category live wiring
        self.win.show_page("settings")
        self.win.settings_page.show_category("dynamic_island")
        self.assertEqual(self.win.settings_page.current_category, "dynamic_island")

        for pos in ("top_left", "top_right", "top_center"):
            idx = self.win.settings_page.island_position_combo.findData(pos)
            self.win.settings_page.island_position_combo.setCurrentIndex(idx)
            _pump(20)
            self.assertEqual(self.win.settings.island_position, pos)
            rect = w.compute_target_rect()
            self.assertGreaterEqual(rect.width(), 110)
            self.assertGreaterEqual(rect.height(), 28)

        # 4. DPI / font-scale 100%-200% adaptation & multi-monitor work-area clamping
        for font_px in (11, 14, 18):
            self.win._on_font_settings_changed({"ui_font_size": font_px})
            rect = w.compute_target_rect()
            scr = island.resolve_target_screen()
            if scr is not None:
                avail: QRect = scr.availableGeometry()
                self.assertTrue(avail.contains(rect))

        # 5. Theme (Dark / Light / System) and Language (RU / EN) live switching
        for mode in (theme.THEME_LIGHT, theme.THEME_SYSTEM, theme.THEME_DARK):
            self.win.set_theme_mode(mode)
            _pump(20)
        self.win.set_language(LANG_EN)
        _pump(20)
        self.assertEqual(w.open_app_action.text(), "Open application ↗")
        self.win.set_language(LANG_RU)
        _pump(20)
        self.assertEqual(w.open_app_action.text(), "Открыть приложение ↗")

        # 6. Fullscreen auto-hide
        fs_state = {"active": True}
        island._fullscreen_checker = lambda _scr: fs_state["active"]
        island._check_fullscreen_state()
        self.assertFalse(w.isVisible())
        fs_state["active"] = False
        island._check_fullscreen_state()
        self.assertTrue(w.isVisible())

        # 7. Minimize/hide to system tray: island stays visible & restores MainWindow on Open
        self.win.hide()
        _pump(20)
        self.assertFalse(self.win.isVisible())
        self.assertTrue(w.isVisible())

        island.ingest_event_dict(
            {
                "event_id": "tray_task_1",
                "category": "tasks",
                "state": "background_task",
                "source": "task_manager",
                "title": "Nightly indexing",
                "nav_page_id": "tasks",
            }
        )
        island._refresh_ui_now()
        w.set_expanded(True, animate=False)
        w.set_hub_section("history")
        self.assertFalse(self.win.isVisible())
        previous_page = self.win.current_page_id()
        self.assertIn(w.open_app_action, w.build_context_menu().actions())
        w.open_app_action.trigger()
        _pump(30)
        self.assertTrue(self.win.isVisible())
        self.assertEqual(self.win.current_page_id(), previous_page)

        # 8. Disable Dynamic Island via Settings toggle -> 0 timers, hidden
        self.win.settings_page.island_enabled_toggle.setChecked(False)
        _pump(20)
        self.assertFalse(self.win.settings.island_enabled)
        self.assertEqual(island.active_timer_count(), 0)
        self.assertFalse(w.isVisible())
        self.win.settings_page.island_enabled_toggle.setChecked(True)
        _pump(20)
        self.assertTrue(w.isVisible())

    def test_pinned_extension_lifecycle_sorting_persistence_collapsed_and_sdk16_live_events(self) -> None:
        ext_mgr = self.win.extensions_page.manager

        # Install UI-less git_manager -> produces 0 tabs
        git_zip = _zip_dir(REPO_ROOT / "extensions_official" / "git_manager", self.root / "git_manager.zip")
        ext_mgr.install_zip(git_zip, expected_sha256=file_sha256(git_zip), owner_confirmed=True)
        ext_mgr.enable("git_manager")

        # Install system_monitor, docker_manager, and sdk16_demo
        sys_zip = _zip_dir(REPO_ROOT / "extensions_official" / "system_monitor", self.root / "sys.zip")
        ext_mgr.install_zip(
            sys_zip,
            expected_sha256=file_sha256(sys_zip),
            owner_confirmed=True,
            grant_permissions=("read_metrics", "process_info"),
        )
        ext_mgr.enable("system_monitor")

        doc_zip = _zip_dir(REPO_ROOT / "extensions_official" / "docker_manager", self.root / "doc.zip")
        ext_mgr.install_zip(
            doc_zip,
            expected_sha256=file_sha256(doc_zip),
            owner_confirmed=True,
            grant_permissions=("docker_read", "docker_diagnostics"),
        )
        ext_mgr.enable("docker_manager")

        demo_zip = _zip_dir(REPO_ROOT / "extensions_official" / "sdk16_demo", self.root / "demo.zip")
        ext_mgr.install_zip(
            demo_zip,
            expected_sha256=file_sha256(demo_zip),
            owner_confirmed=True,
            grant_permissions=("read_metrics",),
        )
        ext_mgr.enable("sdk16_demo")

        self.win.sync_extension_pages()
        _pump(40)

        # Unpinned extensions do not show in pinned sidebar section
        self.assertEqual(self.win.sidebar.pinned_page_ids(), [])
        self.assertNotIn("ext:git_manager", " ".join(self.win._pages_by_id))

        # Pin three extension pages and verify order
        nav_sys = "ext:system_monitor:monitor"
        nav_doc = "ext:docker_manager:docker"
        nav_demo = "ext:sdk16_demo:overview"
        self.assertTrue(self.win.pin_extension_page(nav_sys, notify=False))
        self.assertTrue(self.win.pin_extension_page(nav_doc, notify=False))
        self.assertTrue(self.win.pin_extension_page(nav_demo, notify=False))
        self.assertEqual(self.win.sidebar.pinned_page_ids(), [nav_sys, nav_doc, nav_demo])

        # Reorder pinned tabs (move sdk16_demo up twice -> first position)
        self.assertTrue(self.win.move_pinned_extension_page(nav_demo, -1))
        self.assertTrue(self.win.move_pinned_extension_page(nav_demo, -1))
        self.assertEqual(self.win.sidebar.pinned_page_ids(), [nav_demo, nav_sys, nav_doc])

        # Verify persistence across Settings.load()
        reloaded = Settings.load()
        self.assertEqual(reloaded.pinned_extension_pages, [nav_demo, nav_sys, nav_doc])

        # Collapsed sidebar (52 px) supports pinned extension buttons & tooltips
        self.win.sidebar.set_collapsed(True, emit=True)
        self.assertEqual(self.win.sidebar.width(), 52)
        demo_btn = self.win.sidebar.pinned_button_for(nav_demo)
        self.assertIsNotNone(demo_btn)
        assert demo_btn is not None
        self.assertEqual(demo_btn.text(), "")
        self.assertTrue(bool(demo_btn.toolTip()))
        self.win.sidebar.set_collapsed(False, emit=True)

        # Navigate to pinned page -> highlights pinned NavButton (not generic Extensions button)
        self.win.show_page(nav_demo)
        _pump(60)
        self.assertEqual(self.win.current_page_id(), nav_demo)
        self.assertTrue(demo_btn.isChecked())
        self.assertFalse(self.win.sidebar.button("extensions").isChecked())

        # Trigger live SDK 1.6 activity from sdk16_demo worker -> updates Sidebar badge & Dynamic Island!
        ext_mgr.invoke_supported_action("sdk16_demo", "start_demo_task", {})
        _pump(120)
        self.assertIn(self.win.dynamic_island.underlying_state, ("background_task", "parallel_tasks"))
        self.assertGreaterEqual(demo_btn._badge_count, 1)

        # Disable active pinned extension -> safe fallback to 'extensions', island cleared, pin preserved in settings!
        ext_mgr.disable("sdk16_demo")
        self.win.sync_extension_pages()
        _pump(60)
        self.assertEqual(self.win.current_page_id(), "extensions")
        self.assertEqual(self.win.sidebar.pinned_page_ids(), [nav_sys, nav_doc])
        self.assertIn(nav_demo, self.win.settings.pinned_extension_pages)
        self.assertEqual(self.win.dynamic_island.underlying_state, "idle")

        # Re-enable sdk16_demo -> saved pin & exact first-place order restored automatically!
        ext_mgr.enable("sdk16_demo")
        self.win.sync_extension_pages()
        _pump(40)
        self.assertEqual(self.win.sidebar.pinned_page_ids(), [nav_demo, nav_sys, nav_doc])

        # Uninstall sdk16_demo -> permanently removed from saved pinned_extension_pages
        ext_mgr.uninstall("sdk16_demo")
        self.win._on_extension_uninstalled("sdk16_demo")
        self.win.sync_extension_pages()
        _pump(40)
        self.assertNotIn(nav_demo, self.win.settings.pinned_extension_pages)
        self.assertEqual(self.win.sidebar.pinned_page_ids(), [nav_sys, nav_doc])

    @unittest.skipUnless(ACP_ZIP_PATH.is_file(), "Local ACP Connector dist ZIP not present")
    def test_acp_connector_sdk16_pinnable_page_and_island_session_jump(self) -> None:
        ext_mgr = self.win.extensions_page.manager
        ext_mgr.install_zip(
            ACP_ZIP_PATH,
            expected_sha256=file_sha256(ACP_ZIP_PATH),
            owner_confirmed=True,
        )
        ext_mgr.enable("acp_connector")
        self.win.sync_extension_pages()
        _pump(60)

        # Only acp_hub is navigable & pinnable; embedded slot pages do not leak into navigation
        acp_pages = [p for p in ext_mgr.list_navigable_ui_pages() if p["extension_id"] == "acp_connector"]
        self.assertEqual([p["nav_page_id"] for p in acp_pages], ["ext:acp_connector:acp_hub"])
        self.assertTrue(acp_pages[0]["pinnable"])

        self.assertTrue(self.win.pin_extension_page("ext:acp_connector:acp_hub", notify=False))
        self.assertIn("ext:acp_connector:acp_hub", self.win.sidebar.pinned_page_ids())

        # Dispatch an owner mock ACP session task -> emits SDK 1.6 island event & jumps to session
        disp = ext_mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            "dispatch_owner_task",
            {
                "agent": "mock",
                "model": "__default__",
                "project_id": "__none__",
                "execution_mode": "plan_only",
                "prompt": "Summarize workspace architecture",
            },
            locale="en",
            theme_mode="dark",
            confirmed=True,
        )
        self.assertTrue(disp.get("ok"))
        _pump(180)

        # Jump from Dynamic Island directly to acp_hub with open_params
        closed = ext_mgr.render_ui_page("acp_connector", "acp_hub", locale="en", theme_mode="dark")
        self.assertEqual(closed.get("_host_controls"), "closed")
        tree = ext_mgr._open_agent_controls(
            "acp_connector", "acp_hub", locale="en", theme_mode="dark",
            params=None, timeout_seconds=10.0,
        )
        sessions_node = next(c for c in tree["children"] if c.get("id") == "sessions")
        self.assertGreaterEqual(len(sessions_node["items"]), 1)
        sid = str(sessions_node["items"][0]["action_payload"]["session_id"])

        self.win.open_from_island("ext:acp_connector:acp_hub", {"session_id": sid})
        _pump(200)
        self.assertEqual(self.win.current_page_id(), "ext:acp_connector:acp_hub")


if __name__ == "__main__":
    unittest.main()
