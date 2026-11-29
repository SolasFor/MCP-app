"""Integration & UI tests for N06B navigation simplification and capability relocation."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from app.config import ACCESS_PROFILES, Settings
from app.core.service_manager import ServiceManager
from app.ui import theme
from app.ui.components.cards import Card
from app.ui.components.command_palette import CommandPaletteDialog
from app.ui.i18n import LANG_EN, LANG_RU, i18n, keys_for
from app.ui.main_window import ACTIVE_PAGE_IDS, NAV_SPECS, PAGE_IDS, MainWindow
from app.ui.update_controller import UpdateUiController
from app.updater.manager import UpdateCheckSnapshot
from app.updater.models import UpdateBlockReason, UpdateState
from app.updater.trust import PRODUCTION_PUBLISHER_THUMBPRINTS, PRODUCTION_TRUST_ROOTS
from backend.automation.scheduler import AutomationScheduler, ScheduleSpec


class N06BNavigationSimplificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._patches = [
            patch("app.paths.user_data_dir", return_value=self.root),
            patch("app.core.service_manager.user_data_dir", return_value=self.root),
            patch("app.core.domain_state.user_data_dir", return_value=self.root),
            patch("app.config.user_data_dir", return_value=self.root),
            patch("app.ui.main_window.user_data_dir", return_value=self.root),
            patch("app.ui.pages.settings_page.user_data_dir", return_value=self.root),
            patch("app.ui.pages.tasks_page.user_data_dir", return_value=self.root),
            patch("app.ui.pages.logs_page.user_data_dir", return_value=self.root),
            patch(
                "app.ui.main_window.default_store_path",
                return_value=self.root / "oauth" / "state.sqlite3",
            ),
            patch(
                "backend.oauth_store.default_store_path",
                return_value=self.root / "oauth" / "state.sqlite3",
            ),
            patch(
                "app.ui.pages.clients_page.default_store_path",
                return_value=self.root / "oauth" / "state.sqlite3",
            ),
        ]
        for p in self._patches:
            p.start()
        i18n.set_language(LANG_RU)
        theme.apply(self.app, theme.THEME_DARK)
        self.settings = Settings()
        self.settings.save()
        self.manager = ServiceManager(self.settings)
        self.window = MainWindow(self.manager, self.settings, tray_available=False)

    def tearDown(self) -> None:
        self.window.allow_close()
        self.window.close()
        self.app.processEvents()
        for p in reversed(self._patches):
            p.stop()
        i18n.set_language(LANG_RU)
        theme.apply(self.app, theme.THEME_DARK)
        self._tmp.cleanup()

    def test_automation_removed_from_navigation_palette_i18n_and_redirects_safely(self) -> None:
        nav_ids = [spec.page_id for spec in NAV_SPECS]
        self.assertEqual(len(nav_ids), 11)
        self.assertNotIn("automation", nav_ids)
        self.assertNotIn("automation", PAGE_IDS)
        self.assertNotIn("automation", ACTIVE_PAGE_IDS)
        self.assertNotIn("servers", nav_ids)
        self.assertNotIn("loopback", nav_ids)
        self.assertFalse(hasattr(self.window, "automation_page"))
        self.assertIsNone(self.window.sidebar.button_for("automation"))
        self.assertIsNone(self.window.sidebar.button_for("servers"))

        for lang in (LANG_RU, LANG_EN):
            lang_keys = keys_for(lang)
            self.assertNotIn("nav.automation", lang_keys)
            self.assertNotIn("planned.automation.title", lang_keys)
            self.assertNotIn("planned.automation.lead", lang_keys)
        self.assertEqual(keys_for(LANG_RU), keys_for(LANG_EN))

        self.window.show_page("automation")
        self.app.processEvents()
        self.assertEqual(self.window.current_page_id(), "settings")

        self.window.show_page(999)
        self.app.processEvents()
        self.assertEqual(self.window.current_page_id(), "home")

        actions = self.window.build_palette_actions()
        self.assertFalse(any(a.action_id == "nav.automation" for a in actions))
        for query, expected_id in (
            ("backup", "nav.settings"),
            ("updates", "nav.settings"),
            ("schedules", "nav.tasks"),
            ("playground", "nav.gateway"),
            ("monitoring", "nav.logs"),
        ):
            dlg = CommandPaletteDialog(actions, self.window)
            try:
                dlg.search_input.setText(query)
                self.app.processEvents()
                self.assertTrue(
                    any(act.action_id == expected_id for act in dlg._filtered),
                    f"Expected {expected_id} for query {query!r}",
                )
            finally:
                dlg.close()

    def test_single_update_manager_startup_autocheck_cancel_and_clean_shutdown(self) -> None:
        self.assertIs(self.window.update_manager, self.window.settings_page.update_manager)
        self.assertIs(self.window.update_controller, self.window.settings_page.update_controller)
        self.assertEqual(PRODUCTION_TRUST_ROOTS, ())
        self.assertEqual(PRODUCTION_PUBLISHER_THUMBPRINTS, ())

        # Auto-install stays strictly blocked without trust roots
        ok = self.window.update_controller.set_auto_flags(
            auto_check=True,
            auto_download=False,
            want_auto_install=True,
        )
        self.assertFalse(ok)
        self.assertFalse(self.settings.update_auto_install)
        self.assertFalse(self.window.settings_page.updater_auto_install_toggle.isChecked())

        # Startup auto-check runs even when SettingsPage was never opened
        fake_snap = UpdateCheckSnapshot(
            state=UpdateState.AVAILABLE,
            current_version="1.1.0",
            latest_version="1.1.1",
            changelog="Security & UI polish",
            install_type="portable",
            block_reason=UpdateBlockReason.MISSING_TRUST_ROOTS,
        )

        def _fake_check(*, force: bool = True, fetch_bytes=None) -> UpdateCheckSnapshot:  # noqa: ANN001
            self.window.update_manager._snapshot = fake_snap
            return fake_snap

        with patch.object(self.window.update_manager, "should_auto_check", return_value=True), patch.object(
            self.window.update_manager,
            "check_for_updates",
            side_effect=_fake_check,
        ) as check_mock:
            self.window.maybe_run_startup_auto_check()
            deadline = time.monotonic() + 3.0
            while check_mock.call_count == 0 and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.02)
            self.app.processEvents()
            self.assertEqual(check_mock.call_count, 1)
            snap = self.window.update_manager.snapshot()
            self.assertEqual(snap.latest_version, "1.1.1")
            self.assertIn("1.1.1", self.window.settings_page.updater_version_lbl.text())
            self.assertIn("Security & UI polish", self.window.settings_page.updater_changelog.toPlainText())

        # Cancel & shutdown must unblock active worker cleanly with no post-shutdown emissions
        started = threading.Event()
        cancelled = threading.Event()

        uc = UpdateUiController(settings=self.settings, config_root=self.root)
        emitted_after_shutdown: list[object] = []
        uc.snapshot_changed.connect(emitted_after_shutdown.append)

        def _slow_download(*, on_progress=None, open_url=None) -> UpdateCheckSnapshot:  # noqa: ANN001
            started.set()
            while not uc.update_manager._cancel_event.is_set():
                time.sleep(0.01)
            cancelled.set()
            return UpdateCheckSnapshot(
                state=UpdateState.FAILED,
                current_version="1.1.0",
                install_type="portable",
                block_reason=UpdateBlockReason.CANCELLED,
            )

        with patch.object(uc.update_manager, "download_and_stage", side_effect=_slow_download):
            self.assertTrue(uc.download_staged_update())
            self.assertTrue(started.wait(timeout=2.0))
            uc.cancel_download()
            self.assertTrue(cancelled.wait(timeout=2.0))
            self.app.processEvents()
            emitted_after_shutdown.clear()

            # Now test shutdown cancellation while worker is running
            started.clear()
            cancelled.clear()
            self.assertTrue(uc.download_staged_update())
            self.assertTrue(started.wait(timeout=2.0))
            uc.shutdown(timeout=2.0)
            self.app.processEvents()
            self.assertTrue(cancelled.is_set())
            self.assertEqual(emitted_after_shutdown, [])

    def test_relocated_features_preserve_schedules_backups_playground_monitoring_and_permissions(self) -> None:
        # 1. Existing schedules preserved and accessible via TasksPage
        sched_store = AutomationScheduler(self.root / "automation")
        sched_store.upsert_schedule(
            ScheduleSpec(
                schedule_id="kept-cron",
                name="Kept Cron Job",
                trigger_type="cron",
                cron_expr="0 * * * *",
                tool_name="server_info",
            ),
            actor_id="owner",
            actor_profile="full",
        )
        self.window.show_page("tasks")
        self.app.processEvents()
        self.assertEqual(self.window.tasks_page.schedules_table.rowCount(), 1)
        self.assertEqual(
            self.window.tasks_page.schedules_table.item(0, 0).text(),
            "kept-cron",
        )

        # 2. Backup & Restore in SettingsPage preserves schedules without copying secrets
        (self.root / "secrets").mkdir(exist_ok=True)
        (self.root / "secrets" / "secrets.key").write_bytes(b"SUPER-SECRET-KEY")
        bkp = self.root / "n06b-backup.zip"
        res = self.window.settings_page.create_backup_to(bkp)
        self.assertTrue(bkp.is_file())
        self.assertGreaterEqual(res["file_count"], 2)

        # Mutate schedule & restore with interactive confirmation
        sched_store.remove_schedule("kept-cron", actor_id="owner", actor_profile="full")
        self.window.tasks_page.reload()
        self.assertEqual(self.window.tasks_page.schedules_table.rowCount(), 0)
        with (
            patch(
                "app.ui.pages.settings_page.QFileDialog.getOpenFileName",
                return_value=(str(bkp), "ZIP (*.zip)"),
            ),
            patch(
                "app.ui.pages.settings_page.SilentMessageBox.confirm",
                return_value=True,
            ) as confirm_mock,
        ):
            self.window.settings_page._on_restore_backup_clicked()
            self.assertTrue(confirm_mock.called)
        self.assertEqual(self.window.tasks_page.schedules_table.rowCount(), 1)
        self.assertTrue((self.root / ".pre_restore_backup.zip").is_file())
        self.assertEqual((self.root / "secrets" / "secrets.key").read_bytes(), b"SUPER-SECRET-KEY")

        # 3. Playground in GatewayPage enforces Safe/Allowlist/Full permissions fail-closed
        pg_safe = self.window.gateway_page.run_playground(
            tool_name="server_info", arguments={}, profile="safe"
        )
        self.assertTrue(pg_safe["allowed"])
        pg_denied = self.window.gateway_page.run_playground(
            tool_name="oauth_windows_command", arguments={"command": "whoami"}, profile="safe"
        )
        self.assertFalse(pg_denied["allowed"])

        # 4. Monitoring & Diagnostics in LogsPage keeps Wave2 viewer invariants intact
        self.assertEqual(self.window.logs_page.lead_label.text(), "")
        self.assertTrue(self.window.logs_page.lead_label.isHidden())
        self.assertFalse(hasattr(self.window.logs_page.viewer, "export_btn"))
        diag_json = self.window.logs_page.export_diagnostics()
        parsed_diag = json.loads(diag_json)
        self.assertEqual(parsed_diag["schema_version"], 1)
        self.assertIn("mcp_metrics", parsed_diag["snapshot"])

        # 5. N06 security permissions & profiles preserved
        self.assertEqual(tuple(ACCESS_PROFILES), ("safe", "allowlist", "full"))
        self.window.show_page("security")
        self.app.processEvents()
        self.assertEqual(self.window.security_page.access_profile.count(), 3)

    def test_themes_i18n_responsive_sizes_and_no_nested_cards(self) -> None:
        self.window.show()
        for width, height in ((800, 540), (1366, 768)):
            self.window.resize(width, height)
            for mode in (theme.THEME_DARK, theme.THEME_LIGHT, theme.THEME_SYSTEM):
                self.window.set_theme_mode(mode)
                for lang in (LANG_RU, LANG_EN):
                    self.window.set_language(lang)
                    for pid in PAGE_IDS:
                        self.window.show_page(pid)
                        self.app.processEvents()
                        page = self.window._pages_by_id[pid]
                        self.assertGreater(page.width(), 300)
                        for card in page.findChildren(Card):
                            parent = card.parentWidget()
                            while parent is not None and parent is not page:
                                self.assertNotIsInstance(
                                    parent,
                                    Card,
                                    f"Nested Card found on {pid} ({lang}, {mode})",
                                )
                                parent = parent.parentWidget()


if __name__ == "__main__":
    unittest.main()
