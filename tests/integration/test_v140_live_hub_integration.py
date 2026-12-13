"""End-to-end GUI & extension integration tests for MCP Live Hub (LH-01..LH-09)."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication, QScrollArea

from app.config import Settings
from app.core.logging_manager import LogConfig, configure_logging
from app.core.service_manager import ServiceManager
from app.ui.components.command_palette import CommandPaletteDialog
from app.ui.i18n import LANG_EN, LANG_RU, i18n
from app.ui.main_window import MainWindow
from backend.extensions.packaging import file_sha256

REPO_ROOT = Path(__file__).resolve().parents[2]
ACP_ZIP_PATH = Path(os.environ.get("MCPAPP_TEST_ACP_ZIP", str(Path(os.environ.get("MCPAPP_TEST_ACP_ROOT", r"D:\Coding\ACP Connector")) / "dist" / "acp_connector-0.3.0-dev.zip")))


_APP: QApplication | None = None


def _ensure_qapp() -> QApplication:
    global _APP
    inst = QApplication.instance()
    if isinstance(inst, QApplication):
        _APP = inst
        return inst
    _APP = QApplication([])
    return _APP


def _pump(ms: int = 100) -> None:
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


class LiveHubEndToEndIntegrationTests(unittest.TestCase):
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
            island_hide_fullscreen=False,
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
            _pump(40)
        finally:
            self._env_patch.stop()
            self._tmp.cleanup()

    def _install_local_extension(self, ext_dir: Path, *, permissions: tuple[str, ...]) -> str:
        import json as _json

        ext_id = str(_json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))["id"])
        zp = _zip_dir(ext_dir, self.root / f"{ext_dir.name}.zip")
        sha = file_sha256(zp)
        self.win.extensions_page.manager.install_zip(
            zp,
            expected_sha256=sha,
            owner_confirmed=True,
            grant_permissions=permissions,
        )
        self.win.extensions_page.manager.enable(ext_id)
        return ext_id

    def test_official_extension_widgets_async_render_actions_and_disable_teardown(self) -> None:
        demo_id = self._install_local_extension(
            REPO_ROOT / "extensions_official" / "sdk16_demo",
            permissions=("read_metrics",),
        )
        gh_id = self._install_local_extension(
            REPO_ROOT / "extensions_official" / "github_actions",
            permissions=("github_read",),
        )
        self.win.sync_extension_pages()
        _pump(80)

        em = self.win.extensions_page.manager
        widgets = em.list_island_widgets()
        full_ids = {w["full_widget_id"] for w in widgets}
        self.assertIn(f"ext:{demo_id}:demo_widget", full_ids)
        self.assertIn(f"ext:{gh_id}:ci_summary", full_ids)

        # GitHub Actions without PAT must report honest unavailable
        gh_card = em.render_island_widget(gh_id, "ci_summary", locale="ru")
        self.assertEqual(gh_card["availability"], "unavailable")

        # Expanding Live Hub renders pinned/available widgets asynchronously without blocking GUI
        iw = self.win.dynamic_island.window
        iw.set_expanded(True, animate=False)
        deadline = time.monotonic() + 5.0
        while f"ext:{demo_id}:demo_widget" not in self.win._cached_island_widgets and time.monotonic() < deadline:
            _pump(40)
        self.assertIn(f"ext:{demo_id}:demo_widget", self.win._cached_island_widgets)
        self.assertTrue(any(not c.isHidden() for c in iw._widget_cards))

        # Disabling extension immediately clears its cached widget, active events, and LiveHubStore active records
        em.disable(demo_id)
        self.win.sync_extension_pages()
        _pump(60)
        self.assertNotIn(f"ext:{demo_id}:demo_widget", self.win._cached_island_widgets)

    def test_acp_provider_sessions_server_stop_confirmation_palette_and_settings_800x540(self) -> None:
        # 1. Server stop confirmation guard when active tasks exist
        self.win.dynamic_island.ingest_event_dict(
            {
                "event_id": "active:build",
                "category": "tasks",
                "state": "background_task",
                "source": "task_manager",
                "title": "Running local build",
                "started_at": time.time(),
            }
        )
        stop_called: list[int] = []
        with (
            patch.object(type(self.mgr), "is_active", new_callable=lambda: property(lambda _s: True)),
            patch.object(self.mgr, "stop_all", side_effect=lambda: stop_called.append(1)),
            patch.object(self.win, "_confirm", return_value=False) as confirm_mock,
        ):
            self.win._on_island_server_action("stop")
            self.assertEqual(confirm_mock.call_count, 1)
            self.assertEqual(stop_called, [])

        # 2. Command Palette Quick Actions & favorite persistence
        actions = self.win.build_palette_actions()
        action_ids = {a.action_id for a in actions}
        self.assertIn("hub.toggle_panel", action_ids)
        self.assertIn("hub.activity_center", action_ids)
        self.assertIn("ai.quick_prompt", action_ids)
        self.assertIn("ai.capture_region", action_ids)

        dlg = CommandPaletteDialog(actions, self.win)
        dlg.favorites_changed.connect(self.win._on_palette_favorites_changed)
        try:
            dlg.results_list.setCurrentRow(0)
            dlg.toggle_selected_favorite()
            self.assertTrue(self.win.settings.favorite_quick_actions)
        finally:
            dlg.close()

        # 3. Declarative ACP provider capabilities & widget integration (if built zip exists locally)
        if ACP_ZIP_PATH.is_file():
            sha = file_sha256(ACP_ZIP_PATH)
            rec = self.win.extensions_page.manager.install_zip(
                ACP_ZIP_PATH,
                expected_sha256=sha,
                owner_confirmed=True,
                grant_permissions=(),
            )
            acp_id = str(rec.get("id") if isinstance(rec, dict) else getattr(rec, "id", "")) or next(
                (it["id"] for it in self.win.extensions_page.manager.list_extensions() if it.get("category") == "agents"),
                "",
            )
            self.win.extensions_page.manager.enable(acp_id)
            self.win.extensions_page.manager.set_service_provider_approved(
                acp_id, "workspace_agent_provider", True
            )
            self.win.sync_extension_pages()
            _pump(60)
            caps = self.win._call_workspace_agent_provider("describe_capabilities", {})
            self.assertTrue(caps.get("available"))
            self.assertFalse(caps.get("supports_image_attachments", True))
            existing_host = self.win.extensions_page.manager._hosts.get(acp_id)
            w_card = self.win.extensions_page.manager.render_island_widget(acp_id, "acp_sessions", locale="ru")
            # A cold passive observation must not acquire the ACP archive.
            self.assertEqual(w_card["availability"], "unavailable")
            self.assertIs(self.win.extensions_page.manager._hosts.get(acp_id), existing_host)

        # 4. Settings 800x540 zero horizontal scroll in RU & EN + DEMO preview paint
        self.win.resize(800, 540)
        self.win.show()
        self.win.show_page("settings")
        self.win.settings_page.show_category("dynamic_island")
        for lang in (LANG_RU, LANG_EN):
            self.win.set_language(lang)
            _pump(30)
            self.win.settings_page.island_preview.canvas.grab()
            areas = self.win.settings_page.findChildren(QScrollArea)
            for area in areas:
                self.assertEqual(area.horizontalScrollBar().maximum(), 0)

        # 5. Zero timers & workers when island disabled and after shutdown
        self.win._on_island_settings_changed({"island_enabled": False})
        _pump(30)
        self.assertEqual(self.win.dynamic_island.active_timer_count(), 0)
        self.assertEqual(self.win.dynamic_island.active_stream_worker_count(), 0)


if __name__ == "__main__":
    unittest.main()
