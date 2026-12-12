"""Exercise real styled action cells and a compact, scroll-backed security list."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from PyQt6.QtCore import QEvent, QPoint, Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QPushButton

from app.ui import theme
from app.ui.components.context_menu import AppContextMenu
from app.ui.i18n import i18n
from app.ui.pages.security_page import SecurityPage
from app.ui.pages.tasks_page import TasksPage


class RowMenuLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        env = patch.dict(os.environ, {"APPDATA": cls.temp.name, "LOCALAPPDATA": cls.temp.name, "QT_QPA_PLATFORM": "offscreen"})
        env.start()
        cls.addClassCleanup(env.stop)
        cls.app = QApplication.instance() or QApplication([])
        cls.addClassCleanup(theme.apply, cls.app, theme.manager().mode)
        cls.addClassCleanup(i18n.set_language, i18n.language)
        i18n.set_language("ru")
        theme.apply(cls.app, "dark")

    def setUp(self):
        self.page = SecurityPage(desktop_policy_path=Path(self.temp.name) / "desktop" / "policy.json")
        self.addCleanup(self.page.close)
        self.page.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        theme.apply_to_widget(self.page)
        self.page.tabs.setCurrentIndex(1)
        self.page.resize(910, 630)
        self.page.show()
        self.table = self.page.clients_table
        self.load_clients(2)

    def drain(self):
        for _ in range(8):
            self.app.processEvents()

    def load_clients(self, count):
        clients = [
            {"client_id": f"test-{i}", "client_name": f"ChatGPT {i}", "approved": True, "effective_profile": "full"}
            for i in range(count)
        ]
        self.page._snapshot = {"clients": clients}
        self.page._render_clients(clients)
        self.drain()

    def test_styled_row_action_never_clips_its_third_dot_or_focus_ring(self):
        table = self.table
        for expanded in (False, True):
            self.page.selection_summary.all_columns.setChecked(expanded)
            self.drain()
            table.horizontalScrollBar().setValue(table.horizontalScrollBar().maximum())
            cell = table.cellWidget(0, 4)
            button = cell.findChild(QPushButton)
            button.setFocus()
            self.drain()
            self.assertTrue(cell.rect().contains(button.geometry()), (cell.rect(), button.geometry()))
            self.assertEqual(button.visibleRegion().boundingRect(), button.rect())
            self.assertGreaterEqual(button.width(), 24)
            self.assertGreaterEqual(button.height(), 24)
            self.assertTrue(button.accessibleName() and button.toolTip())
            self.assertGreaterEqual(button.iconSize().width(), 16)
            self.assertLessEqual(abs(button.geometry().center().x() - cell.rect().center().x()), 1)

    def test_stacked_client_table_shows_complete_rows_and_filters_back_down(self):
        table = self.table
        for n in (2, 6):
            self.load_clients(n)
            self.assertGreaterEqual(table.viewport().height(), sum(table.rowHeight(r) for r in range(min(n, 3))))
        table.setFocus()
        QTest.keyClick(table, Qt.Key.Key_End, Qt.KeyboardModifier.ControlModifier)
        self.drain()
        self.assertEqual(table.currentRow(), 5)
        self.assertLessEqual(table.rowViewportPosition(5) + table.rowHeight(5), table.viewport().height())
        self.page.clients_search_edit.setText("ChatGPT 3")
        self.drain()
        self.assertLess(table.viewport().height(), 2 * table.rowHeight(3))
        self.page.clients_search_edit.clear()
        self.drain()
        self.assertGreaterEqual(table.viewport().height(), 3 * table.rowHeight(0))

    def test_full_columns_keep_three_rows_at_small_window_size(self):
        self.page.resize(800, 540)
        self.load_clients(6)
        self.page.selection_summary.all_columns.setChecked(True)
        self.drain()
        table = self.table
        self.assertEqual(self.page.height(), 540)
        self.assertGreaterEqual(table.viewport().height(), sum(table.rowHeight(r) for r in range(3)))
        self.assertGreater(self.page.tabs.widget(1).verticalScrollBar().maximum(), 0)
        self.page.selection_summary.all_columns.setChecked(False)
        self.drain()
        self.assertGreaterEqual(table.viewport().height(), sum(table.rowHeight(r) for r in range(3)))

    def test_scroll_backed_tables_reserve_rows_even_with_larger_text(self):
        for table in (self.page.desktop_clients_table, self.page.reference_access_table):
            font = table.font()
            font.setPixelSize(18)
            table.setFont(font)
            self.drain()
            row = table.verticalHeader().defaultSectionSize()
            self.assertGreaterEqual(table.minimumHeight(), table.horizontalHeader().height() + 3 * row)

    def test_transient_menu_releases_row_callbacks_after_close(self):
        page = self.page
        menu = AppContextMenu.from_specs(page._client_row_menu(0), page)
        with patch.object(AppContextMenu, "exec", return_value=None):
            menu.exec_clamped(QPoint())
        self.app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertNotIn(menu, page.findChildren(AppContextMenu))

    def test_client_menu_cannot_apply_actions_to_a_different_selection(self):
        with patch.object(self.page, "_revoke_selected_client") as revoke:
            specs = self.page._client_row_menu(0)
            menu = AppContextMenu.from_specs(specs, self.page)
            revoke_action = menu.actions()[-1]
            self.table.selectRow(1)
            revoke_action.trigger()
            revoke.assert_not_called()
            self.table.selectRow(0)
            revoke_action.trigger()
            revoke.assert_called_once_with()

    def test_tasks_menu_does_not_repeat_the_adjacent_clear_all_button(self):
        page = Mock()
        menu = TasksPage.build_list_menu_specs(page)
        periods = next(item.submenu for item in menu if item.key == "clear_old")
        self.assertEqual([item.key for item in periods], ["purge_7d", "purge_30d", "purge_90d"])
