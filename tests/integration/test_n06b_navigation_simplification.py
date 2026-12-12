"""Integration & UI tests for N06B navigation simplification and capability relocation."""
from __future__ import annotations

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
from tests.fixtures.n07a_environment import archive_bytes, archive_schedules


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
        for query, expected_id in (("backup", "nav.settings"), ("updates", "nav.settings")):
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

        # Removed schedule/monitoring/Playground surfaces are not discoverable.
        for query in ("schedules", "playground", "monitoring"):
            dlg = CommandPaletteDialog(actions, self.window)
            try:
                dlg.search_input.setText(query)
                self.app.processEvents()
                self.assertFalse(dlg._filtered, f"Retired action leaked for query {query!r}")
            finally:
                dlg.close()

    def test_single_update_manager_startup_autocheck_cancel_and_clean_shutdown(self) -> None:
        self.assertIs(self.window.update_manager, self.window.settings_page.update_manager)
        self.assertIs(self.window.update_controller, self.window.settings_page.update_controller)
        self.assertEqual(len(PRODUCTION_TRUST_ROOTS), 1)
        self.assertEqual(PRODUCTION_PUBLISHER_THUMBPRINTS, ())
        self.assertFalse(self.window.update_manager._policy.require_authenticode_for_installer)

        # Updates remain user-triggered; legacy automatic flags cannot be enabled.
        ok = self.window.update_controller.set_auto_flags(
            auto_check=True,
            auto_download=False,
            want_auto_install=True,
        )
        self.assertFalse(ok)
        self.assertFalse(self.settings.update_auto_install)
        self.assertFalse(hasattr(self.window.settings_page, "updater_auto_install_toggle"))

        # Startup never checks, even with legacy settings. Explicit click checks once.
        fake_snap = UpdateCheckSnapshot(
            state=UpdateState.AVAILABLE,
            current_version="1.1.0",
            latest_version="1.1.1",
            changelog="Security & UI polish",
            install_type="portable",
            block_reason=UpdateBlockReason.OK,
        )

        def _fake_check(*, force: bool = True, fetch_bytes=None) -> UpdateCheckSnapshot:  # noqa: ANN001
            self.window.update_manager._snapshot = fake_snap
            return fake_snap

        with patch.object(self.window.update_manager, "should_auto_check", return_value=True), patch.object(
            self.window.update_manager,
            "check_for_updates",
            side_effect=_fake_check,
        ) as check_mock:
            self.settings.update_auto_check = True
            self.settings.update_auto_download = True
            self.window.schedule_startup_auto_check(0)
            self.window.maybe_run_startup_auto_check()
            self.app.processEvents()
            check_mock.assert_not_called()
            self.window.settings_page.updater_check_btn.click()
            deadline = time.monotonic() + 3.0
            while check_mock.call_count == 0 and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.02)
            self.app.processEvents()
            self.assertEqual(check_mock.call_count, 1)
            snap = self.window.update_manager.snapshot()
            self.assertEqual(snap.latest_version, "1.1.1")
            self.assertIn("1.1.1", self.window.settings_page.updater_version_lbl.text())
            self.assertFalse(hasattr(self.window.settings_page, "updater_changelog"))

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

    def test_retired_automation_keeps_archive_and_active_capabilities(self) -> None:
        # N07A removes the schedule/Playground/monitoring UI, but never rewrites its archive.
        archive_before = archive_schedules(self.root)
        self.window.show_page("tasks")
        self.app.processEvents()
        self.assertEqual(self.window.tasks_page.collection_tabs.count(), 1)
        self.assertEqual(self.window.tasks_page.detail_tabs.count(), 3)
        self.assertFalse(hasattr(self.window.tasks_page, "schedules_table"))
        self.assertFalse(hasattr(self.window.tasks_page, "create_schedule"))

        self.window.show_page("gateway")
        self.app.processEvents()
        self.assertEqual(self.window.gateway_page.detail_tabs.count(), 3)
        self.assertFalse(hasattr(self.window.gateway_page, "playground_output"))
        self.assertFalse(hasattr(self.window.gateway_page, "run_playground"))

        self.window.show_page("logs")
        self.app.processEvents()
        self.assertEqual(self.window.logs_page.tabs.count(), 2)
        self.assertTrue(hasattr(self.window.logs_page, "audit_view"))
        self.assertFalse(hasattr(self.window.logs_page, "refresh_monitoring"))

        # Existing backup and updater surfaces remain available in Settings.
        (self.root / "secrets").mkdir(exist_ok=True)
        (self.root / "secrets" / "secrets.key").write_bytes(b"SUPER-SECRET-KEY")
        bkp = self.root / "n07a-backup.zip"
        res = self.window.settings_page.create_backup_to(bkp)
        self.assertTrue(bkp.is_file())
        self.assertGreaterEqual(res["file_count"], 2)
        self.assertEqual((self.root / "secrets" / "secrets.key").read_bytes(), b"SUPER-SECRET-KEY")
        self.assertEqual(archive_bytes(self.root), archive_before)

        # Exercise the existing confirmed restore path without reactivating schedules.
        archive = self.root / "automation" / "schedules.json"
        archive.write_text('{"version": 2, "schedules": {}}', encoding="utf-8")
        with (
            patch("app.ui.pages.settings_page.QFileDialog.getOpenFileName",
                  return_value=(str(bkp), "ZIP (*.zip)")),
            patch("app.ui.pages.settings_page.SilentMessageBox.confirm",
                  return_value=True) as confirm_mock,
        ):
            self.window.settings_page._on_restore_backup_clicked()
            self.assertTrue(confirm_mock.called)
        self.assertEqual(archive_bytes(self.root), archive_before)
        self.assertTrue((self.root / ".pre_restore_backup.zip").is_file())
        self.assertFalse(hasattr(self.window.tasks_page, "schedules_table"))

        self.assertEqual(tuple(ACCESS_PROFILES), ("safe", "allowlist", "full"))
        self.window.show_page("security")
        self.app.processEvents()
        self.assertEqual(self.window.security_page.access_profile.count(), 3)

    def test_n07b_grouped_navigation_and_adaptive_inspectors(self) -> None:
        from PyQt6.QtCore import Qt
        from app.ui.components.management_layout import AdaptiveManagementSplit
        from app.ui.components.sidebar import NAV_GROUPS
        from app.ui.i18n import tr

        w = self.window
        w.show()
        w.resize(1366, 768)
        self.app.processEvents()
        self.assertEqual(w.sidebar._order, [pid for _, ids in NAV_GROUPS for pid in ids])
        self.assertEqual(set(w.sidebar._order), set(PAGE_IDS))
        self.assertEqual(w.sidebar.width(), 184)
        for lang in (LANG_RU, LANG_EN):
            w.set_language(lang)
            for key, label in w.sidebar._group_labels.items():
                self.assertEqual(label.text(), tr(key))
                self.assertTrue(label.isVisible())
        preference = w.settings.sidebar_collapsed
        for pid in ("tasks", "gateway", "devices", "workspaces", "extensions"):
            w.show_page(pid)
            self.app.processEvents()
            pane = w._pages_by_id[pid].findChild(AdaptiveManagementSplit)
            self.assertIsNotNone(pane)
            primary, inspector = pane.widget(0), pane.widget(1)
            self.assertEqual(pane.orientation(), Qt.Orientation.Horizontal)
            w.resize(800, 540)
            self.app.processEvents()
            self.assertEqual((w.width(), w.height()), (800, 540))
            self.assertEqual(w.sidebar.width(), 52)
            self.assertTrue(all(label.isHidden() for label in w.sidebar._group_labels.values()))
            self.assertEqual(pane.orientation(), Qt.Orientation.Horizontal)
            self.assertIs(pane.widget(0), primary)
            self.assertIs(pane.widget(1), inspector)
            self.assertEqual(w.settings.sidebar_collapsed, preference)
            w.resize(1366, 768)
            self.app.processEvents()
            self.assertEqual(pane.orientation(), Qt.Orientation.Horizontal)
        self.assertEqual(w.sidebar.width(), 184)
        w.set_language(LANG_RU)

    def test_about_shares_updates_navigation_and_controller(self) -> None:
        from PyQt6.QtCore import Qt
        from PyQt6.QtTest import QTest
        from PyQt6.QtWidgets import QLabel

        from app import __version__
        from app.ui.i18n import tr
        from app.updater.models import OFFICIAL_REPO

        w = self.window
        page = w.settings_page
        w.show()
        w.show_page("settings")
        with patch.object(w.update_controller, "check_for_updates") as check:
            for lang, size in ((LANG_RU, (1366, 768)), (LANG_EN, (800, 540))):
                w.resize(*size)
                w.set_language(lang)
                page.show_category("backups")
                self.app.processEvents()
                w.open_from_island("settings", {"section": "about"})
                self.app.processEvents()
                self.assertEqual(page.current_category, "updates")
                self.assertNotIn("about", page.category_buttons)
                self.assertEqual(page.category_combo.findData("about"), -1)
                self.assertEqual(page.category_combo.currentData(), "updates")
                self.assertTrue(page.category_buttons["updates"].isChecked())
                self.assertEqual(page.updates_title.text(), tr("settings.category.updates"))
                self.assertIn(__version__, page.updater_version_lbl.text())
                self.assertTrue(page.update_check_on_startup.isVisible())
                self.assertFalse(page.update_check_on_startup.isChecked())
                section = page.categories["updates"][1]
                labels = [label for label in section.findChildren(QLabel) if label.isVisible()]
                self.assertTrue(any(tr("settings.category.about") in label.text() for label in labels))
                self.assertTrue(any("MCP App" in label.text() for label in labels))
                repo, = [label for label in labels if label.text() == f"github.com/{OFFICIAL_REPO}"]
                self.assertTrue(repo.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse)
                self.assertTrue(repo.focusPolicy() & Qt.FocusPolicy.TabFocus)
                QTest.keyClick(repo, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
                self.assertEqual(repo.selectedText(), repo.text())
                page.show_category("backups")
                if page.category_combo.isVisible():
                    QTest.keyClick(page.category_combo, Qt.Key.Key_Down)
                else:
                    QTest.keyClick(page.category_buttons["updates"], Qt.Key.Key_Space)
                self.app.processEvents()
                self.assertEqual(page.current_category, "updates")
                self.assertIs(page.update_controller, w.update_controller)
                check.assert_not_called()
            QTest.keyClick(page.updater_check_btn, Qt.Key.Key_Space)
            check.assert_called_once_with(force=True)

    def test_n07c_categories_connections_and_log_inspector(self) -> None:
        from PyQt6.QtWidgets import QBoxLayout, QScrollArea
        from app.ui.i18n import tr

        w = self.window
        w.show()
        w.show_page("settings")
        page = w.settings_page
        area = page.findChild(QScrollArea)
        self.assertIsNotNone(area)
        controller = page.update_controller
        self.assertEqual(set(page.categories), {
            "general", "appearance", "dynamic_island", "components", "logging", "backups", "updates",
        })
        self.assertIn("dynamic_island", page.categories)
        for size in ((1366, 768), (800, 540)):
            w.resize(*size)
            for lang in (LANG_RU, LANG_EN):
                w.set_language(lang)
                for key, (label, section) in page.categories.items():
                    page.show_category(key)
                    self.app.processEvents()
                    self.assertEqual(page.category_buttons[key].text(), tr(label))
                    self.assertTrue(section.isVisible())
                    self.assertEqual(sum(item.isVisible() for _, item in page.categories.values()), 1)
                    self.assertEqual(area.horizontalScrollBar().maximum(), 0, (size, lang, key))
                    self.assertIs(page.update_controller, controller)
        w.show_page("connections")
        for size, expected in (((1366, 768), QBoxLayout.Direction.LeftToRight),
                               ((800, 540), QBoxLayout.Direction.LeftToRight)):
            w.resize(*size)
            self.app.processEvents()
            self.assertEqual(w.connections_page.connection_columns.direction(), expected)
        w.show_page("home")
        self.assertFalse(hasattr(w.home_page, "quick_links"))
        w.sidebar.button("logs").click()
        self.assertEqual(w._current_page_id, "logs")
        viewer = w.logs_page.viewer
        viewer.log_view.set_redactor(lambda text: text.replace("fixture-secret", "[redacted]"))
        viewer.log_view.append_line("backend", "event fixture-secret", stamp="12:00:00")
        viewer.log_view._flush()
        viewer.log_view.moveCursor(viewer.log_view.textCursor().MoveOperation.End)
        self.assertIn("[redacted]", viewer.log_view.plain_text())
        self.assertNotIn("fixture-secret", viewer.log_view.plain_text())
        w.set_language(LANG_RU)

    def test_n07d_summary_compact_columns_and_selection(self) -> None:
        from PyQt6.QtWidgets import QTableWidgetItem
        from app.ui.components.management_layout import SelectionSummary
        from app.ui.components.table import DataTable
        from app.ui.i18n import tr

        table = DataTable(["Name", "Status", "Other", ""])
        summary = SelectionSummary(table, 0, (1, 2), (0, 1, 3))
        table.setRowCount(2)
        for i, name in enumerate(("first", "<b>second</b>")):
            for col, val in enumerate((name, "ready", f"details {i}")):
                table.setItem(i, col, QTableWidgetItem(val))
        table.selectRow(1)
        self.app.processEvents()
        self.assertEqual(summary.title.text(), "<b>second</b>")
        self.assertIn("details 1", summary.meta.text())
        self.assertTrue(table.isColumnHidden(2))
        summary.all_columns.click()
        self.assertFalse(table.isColumnHidden(2))
        summary.all_columns.click()
        self.assertTrue(table.isColumnHidden(2))
        table.filter_rows("first")
        self.app.processEvents()
        self.assertEqual(summary.title.text(), tr("management.select_item"))
        self.assertEqual(summary.meta.text(), "")
        w = self.window
        w.show()
        for pid in ("clients", "devices", "workspaces", "gateway", "extensions", "tasks", "security"):
            w.show_page(pid)
            self.app.processEvents()
            self.assertIsInstance(w._pages_by_id[pid].selection_summary, SelectionSummary)
        ext = w.extensions_page
        w.show_page("extensions")
        ext.collection_tabs.setCurrentIndex(1)
        self.app.processEvents()
        def assert_active_summary(active, inactive):
            from app.ui.components.management_layout import AdaptiveManagementSplit
            pane = active.parentWidget().parentWidget().parentWidget()
            self.assertIsInstance(pane, AdaptiveManagementSplit)
            for _ in range(3):
                self.app.processEvents()
            self.assertFalse(active.isHidden())  # Correct tab's summary, even if its pane is collapsed.
            self.assertFalse(inactive.isVisible())
            self.assertTrue(pane.widget(0).isVisible())
            self.assertEqual(pane.widget(1).isVisible(), active.has_selection())
            self.assertEqual(active.isVisible(), active.has_selection())

        assert_active_summary(ext.catalog_summary, ext.selection_summary)
        self.assertFalse(ext.detail_tabs.isVisible())
        if ext.catalog_table.rowCount():
            ext.catalog_table.selectRow(0)
            assert_active_summary(ext.catalog_summary, ext.selection_summary)
            self.assertTrue(ext.catalog_summary.isVisible())
            self.assertFalse(ext.detail_tabs.isVisible())
        ext.collection_tabs.setCurrentIndex(0)
        self.app.processEvents()
        assert_active_summary(ext.selection_summary, ext.catalog_summary)
        if ext.selection_summary.table.rowCount() > 0:
            ext.selection_summary.table.selectRow(0)
            self.app.processEvents()
            self.assertTrue(ext.detail_tabs.isVisible())
        else:
            self.assertFalse(ext.detail_tabs.isVisible())
        ws = w.workspaces_page
        w.show_page("workspaces")
        ws.collection_tabs.setCurrentIndex(1)
        self.app.processEvents()
        assert_active_summary(ws.unlinked_summary, ws.selection_summary)
        self.assertIs(ws.detail_tabs.currentWidget(), ws.info_view.parentWidget())
        ws.collection_tabs.setCurrentIndex(0)
        self.app.processEvents()
        assert_active_summary(ws.selection_summary, ws.unlinked_summary)
        self.assertEqual(ws.detail_tabs.currentIndex(), 0)

    def test_reference_terminal_logs_and_compact_list(self) -> None:
        from PyQt6.QtCore import Qt
        from PyQt6.QtWidgets import QTableWidgetItem
        from app.ui.components.management_layout import SelectionSummary, ReferenceRowDelegate
        from app.ui.components.table import DataTable

        w = self.window
        w.show()
        w.show_page("logs")
        viewer = w.logs_page.viewer
        view = viewer.log_view
        view.clear_log()
        view.set_redactor(lambda text: text.replace("canary-secret", "[REDACTED]"))
        view.append_line("backend", "first canary-secret", level="INFO", stamp="12:00:00")
        view.append_line("oauth", "second message", level="ERROR", stamp="12:00:01")
        view.flush_now()
        self.assertEqual(len(view.visible_records()), 2)
        self.assertEqual(view.visible_records()[0][3], "first [REDACTED]")
        self.assertEqual(view.visible_records()[1][2], "ERROR")
        self.assertFalse(hasattr(viewer, "event_table"))
        self.assertFalse(hasattr(viewer, "detail_panel"))
        self.assertFalse(hasattr(viewer, "text_mode"))
        self.assertIn("first [REDACTED]", view.plain_text())
        viewer.search_edit.setText("second")
        self.assertEqual(len(view.visible_records()), 1)
        self.assertIn("second message", view.plain_text())
        self.assertNotIn("canary-secret", view.plain_text())
        self.assertFalse(hasattr(viewer, "export_redacted_btn"))
        self.assertFalse(hasattr(viewer, "pause_button"))
        self.assertFalse(hasattr(viewer, "auto_scroll_check"))
        with patch("app.core.logging_manager.LoggingManager.read_tail_page", side_effect=AssertionError("old session read")):
            viewer.search_edit.clear()
            viewer.component_combo.setCurrentIndex(viewer.component_combo.findData("backend"))
            self.assertEqual(len(view.visible_records()), 1)
            viewer.component_combo.setCurrentIndex(0)
            self.assertEqual(len(view.visible_records()), 2)
            w.show_page("home")
            w.show_page("logs")
            self.assertEqual(len(view.visible_records()), 2)
        viewer.level_combo.setCurrentIndex(viewer.level_combo.findData("ERR"))
        self.assertEqual(len(view.visible_records()), 1)
        with patch("app.core.logging_manager.LoggingManager.clear_normal_logs", side_effect=AssertionError("disk delete")):
            viewer.clear_logs()
        self.assertEqual(view.records_count(), (0, 0))
        viewer.level_combo.setCurrentIndex(0)
        view.append_line("server", "2026-11-30 12:00:01 | WARNING | oauth | pid=1 | req=- | event=fixture | session event")
        view.flush_now()
        self.assertEqual(view.visible_records(), [("12:00:01", "oauth", "WARNING", "session event")])
        self.assertFalse(view.isHidden())

        table = DataTable(["Name", "Status", "Details", ""])
        summary = SelectionSummary(table, 0, (1, 2), (0, 1, 3))
        table.setRowCount(1)
        for i, text in enumerate(("Fixture", "Ready", "Metadata")):
            table.setItem(0, i, QTableWidgetItem(text))
        table.selectRow(0)
        self.app.processEvents()
        self.assertIsInstance(table.itemDelegateForColumn(0), ReferenceRowDelegate)
        self.assertGreaterEqual(table.rowHeight(0), 60)
        self.assertTrue(table.isColumnHidden(2))
        self.assertEqual(summary.value_rows[1][2].text(), "Metadata")
        self.assertEqual(summary.title.textFormat(), Qt.TextFormat.PlainText)
        summary.all_columns.click()
        self.assertFalse(table.isColumnHidden(2))
        self.assertEqual(table.item(0, 2).text(), "Metadata")

    def test_reference_svg_paths_and_gateway_policy_view(self) -> None:
        import re
        from app.ui.reference_icons import PATHS
        from app.ui.components.toggle_switch import ToggleSwitch
        from backend.gateway.models import UpstreamServerProfile, UpstreamToolEntry

        source = (Path(__file__).resolve().parents[2] / "docs" / "design-reference" / "reference.js").read_text(encoding="utf-8")
        paths = dict(re.findall(r'(\w+):"([^"]+)"', source.split("const icons={", 1)[1].split("};", 1)[0]))
        self.assertEqual(PATHS, paths)
        self.assertEqual(len(paths), 19)
        page = self.window.gateway_page
        self.assertEqual(page.store.upsert(UpstreamServerProfile(server_id="ref_test", name="Reference test", command="not-executed", enabled=True, approved_by_owner=True, denied_tools=("write",))), [])
        page._catalog_by_server["ref_test"] = [
            UpstreamToolEntry("ref_test__read", "ref_test", "read", "", {}),
            UpstreamToolEntry("ref_test__write", "ref_test", "write", "", {}),
        ]
        page.reload()
        page.server_table.selectRow(0)
        self.app.processEvents()
        switches = page.reference_tool_host.findChildren(ToggleSwitch)
        self.assertEqual([switch.isChecked() for switch in switches], [True, False])
        self.assertTrue(all(switch.isEnabled() for switch in switches))
        # Interactive switch immediately updates global server policy and persists.
        switches[1].setChecked(True)
        self.app.processEvents()
        self.assertNotIn("write", page.store.get("ref_test").denied_tools)
        switches[1].setChecked(False)
        self.app.processEvents()
        self.assertEqual(page.store.get("ref_test").denied_tools, ("write",))
        page.tool_search.setText("write")
        self.app.processEvents()
        self.assertIn("1", page.tool_count.text())
        self.assertEqual(page.store.get("ref_test").denied_tools, ("write",))
        page.schema_toggle_btn.setChecked(True)
        self.assertFalse(page.schema_panel.isHidden())
        self.assertTrue(page.reference_tool_scroll.isHidden())
        self.assertFalse(hasattr(self.window.home_page, "quick_links"))

    def test_reference_device_and_security_overviews_are_read_only(self) -> None:
        from app.ui.i18n import tr
        from backend.remote.models import DeviceProfile

        page = self.window.devices_page
        page.store.upsert(DeviceProfile(device_id="ref_device", name="Reference device", host="192.0.2.15", enabled=False, detected_os="linux", detected_capabilities=("ssh",)))
        page.refresh_all()
        page.table.selectRow(0)
        self.app.processEvents()
        fields = dict(page._reference_device_fields(0))
        self.assertEqual(fields[tr("reference.os")], "linux")
        self.assertEqual(fields[tr("reference.status")], tr("reference.disabled"))
        self.assertEqual(page.detail_tabs.count(), 3)
        self.assertIn("ssh", page.capability_info.toPlainText())
        self.assertFalse(hasattr(page, "filter_strip"))
        page.search_input.setText("no-such-device")
        self.assertEqual(page.table.rowCount(), 0)
        page.search_input.clear()
        self.assertEqual(page.table.rowCount(), 1)
        self.assertFalse(page.store.get("ref_device").enabled)

        security = self.window.security_page
        security._render_reference_permissions({"client_name": "Fixture", "approved": True,
            "effective_profile": "allowlist", "computer_use": {"effective": "disabled"},
            "tools": [{"name": "workspace_read_file", "status": "conditional", "category": "workspaces"},
                      {"name": "workspace_write_file", "status": "denied", "category": "workspaces"},
                      {"name": "desktop_click", "status": "denied", "category": "desktop"}]})
        matrix = security.reference_access_table
        self.assertEqual(matrix.rowCount(), 4)
        self.assertEqual([matrix.item(0, col).text() for col in (1, 2, 3)], ["0", "1", "1"])
        self.assertEqual([matrix.item(3, col).text() for col in (1, 2, 3)], ["0", "0", "1"])
        security._render_reference_permissions(None)
        self.assertEqual(matrix.rowCount(), 0)
        self.assertFalse(security.reference_client_btn.isEnabled())

    def test_compact_nav_footer_and_current_endpoint(self) -> None:
        from PyQt6.QtCore import QPoint
        from PyQt6.QtWidgets import QFrame
        from app.config import PROVIDER_CF_QUICK, PROVIDER_CF_NAMED, PROVIDER_NGROK, PROVIDER_NONE
        from app.ui.i18n import tr

        w = self.window
        w.resize(800, 540)
        w.show()
        w.show_page("clients")
        self.app.processEvents()
        self.assertIsNone(w.findChild(QFrame, "ReferenceFooter"))
        self.assertEqual(w.centralWidget().layout().count(), 2)
        for lang in (LANG_RU, LANG_EN):
            w.set_language(lang)
            for mode in theme.THEME_MODES:
                w.set_theme_mode(mode)
                self.app.processEvents()
                selected = tr(f"settings.theme.{mode}")
                self.assertEqual(w._theme_combo.currentText(), selected)
                if mode == theme.THEME_SYSTEM:
                    selected += " (" + tr(f"settings.theme.{theme.manager().resolved}") + ")"
                context = tr("topbar.theme_context", language=lang.upper(), theme=selected)
                self.assertIn(context, w._theme_combo.toolTip())
                self.assertIn(context, w._theme_combo.accessibleDescription())
                buttons = [w.sidebar.button(pid) for pid in w.sidebar._order]
                self.assertEqual([b.height() for b in buttons], [34] * 11)
                ys = [b.mapTo(w, QPoint()).y() for b in buttons]
                self.assertEqual([b - a for a, b in zip(ys[:-1], ys[1:], strict=True)], [36] * 10)
        w.resize(1366, 768)
        self.app.processEvents()
        self.assertEqual(w.sidebar.width(), 184)
        self.settings.active_provider = PROVIDER_CF_QUICK
        self.settings.server_port = 8765
        self.manager._quick_url = "https://reference-a.trycloudflare.com/mcp"
        self.manager.public_url_changed.emit(self.manager.public_url)
        self.assertEqual(w.home_page.local_addr_lbl.text(), self.manager.public_url)
        self.assertEqual(w.connections_page.endpoint.text(), self.manager.public_url)
        self.assertEqual(w.home_page.copy_field.full_text(), self.manager.public_url)
        self.assertIn(":8765/mcp", w.connections_page.connection_fields["local"][1].text())
        self.manager._quick_url = "https://reference-b.trycloudflare.com/mcp"
        self.manager.public_url_changed.emit(self.manager.public_url)
        self.assertIn("reference-b", w.home_page.local_addr_lbl.text())
        self.manager._quick_url = ""
        self.manager.public_url_changed.emit("")
        self.assertEqual(w.connections_page.endpoint.text(), "")
        self.assertFalse(w.connections_page.copy_endpoint.isEnabled())
        self.assertEqual(w.home_page.copy_field.full_text(), "")
        self.assertNotIn("127.0.0.1", w.home_page.local_addr_lbl.text())
        self.settings.active_provider = PROVIDER_CF_NAMED
        self.settings.public_url = "https://mcp.example.com/mcp"
        w._refresh_mode()
        self.assertEqual(w.home_page.local_addr_lbl.text(), self.settings.public_url)
        self.settings.active_provider = PROVIDER_NGROK
        self.manager._runtime_provider_url = "https://example.ngrok.app/mcp"
        w._refresh_mode()
        self.assertEqual(w.home_page.local_addr_lbl.text(), self.manager.public_url)
        self.settings.active_provider = PROVIDER_NONE
        w._refresh_mode()
        self.assertEqual(w.home_page.local_addr_lbl.text(), tr("conn.provider.none"))
        self.assertEqual(w.connections_page.endpoint.text(), "")

    def test_reference_tabs_provider_rows_and_compact_logs(self) -> None:
        from PyQt6.QtCore import QPoint, Qt
        from PyQt6.QtTest import QSignalSpy, QTest
        from PyQt6.QtWidgets import QToolButton
        from app.config import PROVIDER_CF_NAMED, PROVIDER_CF_QUICK
        from app.ui.components.management_layout import ManagementTabs

        w = self.window
        w.show()
        for width, height in ((800, 540), (1366, 768)):
            w.resize(width, height)
            for lang in (LANG_RU, LANG_EN):
                w.set_language(lang)
                for pid in ("clients", "devices", "workspaces", "gateway", "extensions", "tasks", "security"):
                    w.show_page(pid)
                    self.app.processEvents()
                    for tabs in w._pages_by_id[pid].findChildren(ManagementTabs):
                        bar = tabs.tabBar()
                        if not bar.isVisible():
                            continue
                        self.assertFalse(tabs.usesScrollButtons())
                        self.assertFalse(any(b.isVisible() for b in bar.findChildren(QToolButton)))
                        for idx in range(tabs.count()):
                            rect = bar.tabRect(idx)
                            self.assertGreater(rect.width(), 0)
                            self.assertLess(rect.right(), bar.width(), (pid, lang, idx))
                            self.assertTrue(tabs.tabToolTip(idx))
                w.show_page("logs")
                viewer = w.logs_page.viewer
                self.app.processEvents()
                self.assertLessEqual(viewer.table_panel.geometry().bottom(), viewer.height())
                self.assertFalse(viewer.log_view.isHidden())
                self.assertFalse(hasattr(viewer, "auto_scroll_check"))
                self.assertFalse(hasattr(viewer, "detail_panel"))
                if width == 800:
                    from PyQt6.QtWidgets import QPushButton

                    toggle_size = w._sidebar_toggle_btn.size()
                    self.assertIs(w._sidebar_toggle_btn.parentWidget(), w._topbar)
                    self.assertNotIn(w._sidebar_toggle_btn, w.sidebar.findChildren(QPushButton))
                    self.assertLessEqual(w._sidebar_toggle_btn.x(), 10)
                    self.assertEqual(
                        [b.objectName() for b in w.findChildren(QPushButton) if b.objectName() == "SidebarCollapse"],
                        ["SidebarCollapse"],
                    )
                    collapsed_before = w.sidebar.is_collapsed
                    QTest.mouseClick(w._sidebar_toggle_btn, Qt.MouseButton.LeftButton)
                    self.app.processEvents()
                    self.assertNotEqual(w.sidebar.is_collapsed, collapsed_before)
                    self.assertEqual(w._sidebar_toggle_btn.size(), toggle_size)
        w.resize(800, 540)
        w.show_page("clients")
        self.assertFalse(hasattr(w.clients_page, "detail_tabs"))
        w.show_page("devices")
        # The inspector only exists on screen for a real selection, not for a hidden,
        # artificially forced tab bar. This disabled fixture never connects to a device.
        from backend.remote.models import DeviceProfile

        w.devices_page.store.upsert(DeviceProfile(device_id="tab_fit", name="Tab fit", host="192.0.2.12", enabled=False))
        w.devices_page.refresh_all()
        w.devices_page.table.selectRow(0)
        for _ in range(3):
            self.app.processEvents()
        self.assertTrue(w.devices_page.detail_tabs.isVisible())
        bar = w.devices_page.detail_tabs.tabBar()
        bar.setStyleSheet("QTabBar::tab { font-size: 22px; padding: 8px 12px; }")
        self.app.processEvents()
        for index in range(bar.count()):
            rect = bar.tabRect(index)
            self.assertLess(rect.right(), bar.width())
            QTest.mouseClick(bar, Qt.MouseButton.LeftButton, pos=rect.center())
            self.assertEqual(bar.currentIndex(), index)
        bar.setStyleSheet("")
        w.devices_page.table.clearSelection()
        w.show_page("connections")
        page = w.connections_page
        # Isolate the UI signal from the production provider-switch handler.
        page.provider_selected.disconnect(w._on_provider_selected)
        spy = QSignalSpy(page.provider_selected)
        page.refresh_providers(active_provider=PROVIDER_CF_NAMED)
        self.app.processEvents()
        active = page._provider_widgets[PROVIDER_CF_NAMED]
        target = page._provider_widgets[PROVIDER_CF_QUICK]
        self.assertTrue(active.property("selected"))
        self.assertFalse(target.property("selected"))
        QTest.mouseClick(active, Qt.MouseButton.LeftButton, pos=QPoint(40, 15))
        self.assertEqual(len(spy), 0)
        QTest.mouseClick(target, Qt.MouseButton.LeftButton, pos=QPoint(40, 15))
        self.assertEqual(spy[0][0], PROVIDER_CF_QUICK)
        QTest.keyClick(target, Qt.Key.Key_Space)
        self.assertEqual(len(spy), 2)
        self.assertTrue(active.property("selected"))
        self.assertFalse(target.property("selected"))
        self.assertEqual(self.manager.active_provider, self.settings.active_provider)

    def test_stage_a2_4_log_area_tracks_window_and_sidebar(self) -> None:
        w = self.window
        w.show()
        w.show_page("logs")
        w.resize(1000, 620)
        w.sidebar.set_collapsed(False, emit=False)
        self.app.processEvents()
        viewer = w.logs_page.viewer
        small = viewer.log_view.size()
        w.resize(1440, 900)
        self.app.processEvents()
        large = viewer.log_view.size()
        self.assertGreater(large.height(), small.height() + 150)
        self.assertGreater(large.width(), small.width())
        self.assertLessEqual(viewer.height() - viewer.table_panel.geometry().bottom(), 3)
        w.sidebar.set_collapsed(True, emit=False)
        self.app.processEvents()
        self.assertGreater(viewer.log_view.width(), large.width())

    def test_owner_startup_preferences_and_single_brand(self) -> None:
        w = self.window
        self.assertFalse(hasattr(w.settings_page, "compact_check"))
        w.settings_page.start_on_launch.setChecked(False)
        with patch("app.ui.main_window.autostart.set_enabled") as autostart:
            w._on_autostart(True)
            autostart.assert_called_once_with(True)
            self.assertFalse(self.settings.start_services_on_launch)
            self.assertFalse(w.settings_page.start_on_launch.isChecked())
            w.settings_page.start_on_launch.setChecked(True)
            w._on_autostart(False)
            self.assertTrue(self.settings.start_services_on_launch)
        w.show()
        w.sidebar.set_collapsed(False)
        from PyQt6.QtWidgets import QLabel

        self.assertFalse(hasattr(w.sidebar, "_logo"))
        self.assertFalse(hasattr(w.sidebar, "_wordmark"))
        self.assertFalse(hasattr(w.sidebar, "_brand_layout"))
        self.assertFalse(hasattr(w.sidebar, "_header_layout"))
        self.assertLessEqual(w.sidebar._scroll.y(), 8)
        self.assertEqual(
            [lbl.objectName() for lbl in w.sidebar.findChildren(QLabel) if lbl.objectName() in ("ReferenceBrandMark", "Wordmark")],
            [],
        )
        self.assertTrue(w.home_page.toggle_btn.icon().isNull())
        self.assertTrue(w.security_page.mode_badge.isHidden())
        self.assertFalse(w.security_page.source_notice.isHidden())  # The source must precede policy values.
        self.assertFalse(hasattr(w.clients_page, "antigravity_config"))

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

    def test_sidebar_collapse_button_alignment_shortcuts_persistence_and_resize(self) -> None:
        from PyQt6.QtCore import QPoint, QSize, Qt
        from PyQt6.QtTest import QTest
        from PyQt6.QtWidgets import QPushButton, QScrollArea
        from app.ui.i18n import tr

        def _icon_center_x(img, y0: int, y1: int, x0: int, x1: int) -> float:  # noqa: ANN001
            bg = img.pixelColor(x0, y0)
            xs = [
                x
                for y in range(y0, y1)
                for x in range(x0, x1)
                if abs(img.pixelColor(x, y).red() - bg.red())
                + abs(img.pixelColor(x, y).green() - bg.green())
                + abs(img.pixelColor(x, y).blue() - bg.blue())
                > 25
            ]
            self.assertTrue(xs, f"No icon pixels detected in [{x0}..{x1}]x[{y0}..{y1}]")
            return (min(xs) + max(xs)) / 2.0

        w = self.window
        w.show()
        btn = w.sidebar.collapse_button
        self.assertIs(btn.parentWidget(), w._topbar)
        self.assertNotIn(btn, w.sidebar.findChildren(QPushButton))
        self.assertEqual(btn.size(), QSize(35, 28))
        self.assertIn(btn.x(), (8, 9))
        self.assertEqual(w.sidebar._scroll.y(), 6)

        # Icon centers align in window coordinates across expanded/compact modes and all themes/langs.
        for mode in theme.THEME_MODES:
            w.set_theme_mode(mode)
            for lang in (LANG_RU, LANG_EN):
                w.set_language(lang)
                for width, height, want_collapsed in ((1366, 768, False), (1366, 768, True), (800, 540, True)):
                    w.resize(width, height)
                    w.sidebar.set_collapsed(want_collapsed, emit=False)
                    self.app.processEvents()
                    self.assertEqual(btn.size(), QSize(35, 28), (mode, lang, width, want_collapsed))
                    self.assertEqual(btn.x(), 8 if want_collapsed else 9)
                    self.assertEqual(w.sidebar._scroll.y(), 6)
                    expected_tip = tr("sidebar.expand" if want_collapsed else "sidebar.collapse")
                    self.assertEqual(btn.toolTip(), expected_tip)
                    self.assertEqual(btn.accessibleName(), expected_tip)
                    img = w.grab().toImage()
                    c_tl = btn.mapTo(w, QPoint(0, 0))
                    c_center = _icon_center_x(
                        img,
                        c_tl.y() + 4,
                        c_tl.y() + btn.height() - 4,
                        c_tl.x() + 2,
                        c_tl.x() + btn.width() - 2,
                    )
                    nav_btn = w.sidebar.button("workspaces")
                    n_tl = nav_btn.mapTo(w, QPoint(0, 0))
                    n_center = _icon_center_x(
                        img,
                        n_tl.y() + 4,
                        n_tl.y() + nav_btn.height() - 4,
                        n_tl.x(),
                        n_tl.x() + (28 if not want_collapsed else nav_btn.width()),
                    )
                    self.assertLessEqual(
                        abs(c_center - n_center),
                        0.5,
                        f"Icon center mismatch {c_center} vs {n_center} ({mode}, {lang}, {width}, collapsed={want_collapsed})",
                    )
                w.resize(960, 640)
                w.sidebar.set_collapsed(False, emit=False)
                self.app.processEvents()
                sa = w.sidebar.findChild(QScrollArea)
                self.assertIsNotNone(sa)
                self.assertFalse(sa.verticalScrollBar().isVisible())

        w.set_theme_mode(theme.THEME_DARK)
        w.set_language(LANG_RU)
        w.resize(1366, 768)
        w.sidebar.set_collapsed(False, emit=True)
        self.app.processEvents()
        self.assertFalse(Settings.load().sidebar_collapsed)

        # Click toggle persists preference without double-firing.
        QTest.mouseClick(btn, Qt.MouseButton.LeftButton)
        self.app.processEvents()
        self.assertTrue(w.sidebar.is_collapsed)
        self.assertTrue(w.settings.sidebar_collapsed)
        self.assertTrue(Settings.load().sidebar_collapsed)

        # Ctrl+B toggles back and persists.
        QTest.keyClick(w, Qt.Key.Key_B, Qt.KeyboardModifier.ControlModifier)
        self.app.processEvents()
        self.assertFalse(w.sidebar.is_collapsed)
        self.assertFalse(w.settings.sidebar_collapsed)
        self.assertFalse(Settings.load().sidebar_collapsed)

        # Responsive resize crosses 1000px cleanly without mutating preference or changing button size.
        for width in (1366, 1001, 1000, 800, 1001, 1366):
            w.resize(width, 640)
            self.app.processEvents()
            self.assertEqual(w.sidebar.is_collapsed, width <= 1000)
            self.assertEqual(btn.size(), QSize(35, 28))
            self.assertEqual(btn.x(), 8 if width <= 1000 else 9)
            self.assertEqual(w.sidebar.findChild(QScrollArea).verticalScrollBar().maximum(), 0)
            self.assertFalse(w.settings.sidebar_collapsed)


if __name__ == "__main__":
    unittest.main()
