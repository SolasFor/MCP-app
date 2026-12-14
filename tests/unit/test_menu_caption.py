"""Native caption contract and in-process menus; no desktop, clipboard or service writes."""
from __future__ import annotations

import ctypes
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from PyQt6.QtCore import QPoint, Qt
from PyQt6.QtGui import QKeyEvent, QTextCursor
from PyQt6.QtWidgets import QApplication, QLineEdit, QMenu, QTableWidgetItem

from app.config import Settings
from app.core.service_manager import Overall
from app.ui import theme, tokens
from app.ui.components.context_menu import AppContextMenu, MenuActionSpec
from app.ui.components.log_viewer import LogViewerWidget
from app.ui.components.management_layout import ReferenceToolbar
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.table import DataTable
from app.ui.i18n import i18n, tr
from app.ui.pages.connections_page import ConnectionsPage
from app.ui.tray import TrayIcon


class NativeCaptionTests(unittest.TestCase):
    def attributes(self, active, build=22631):
        calls = {}

        def set_attribute(_hwnd, code, ptr, size):
            self.assertEqual(size, 4)
            calls[code] = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value
            return 0

        fake = Mock()
        fake.dwmapi.DwmSetWindowAttribute.side_effect = set_attribute
        with (
            patch.object(sys, "platform", "win32"),
            patch.object(sys, "getwindowsversion", return_value=SimpleNamespace(build=build), create=True),
            patch.dict(os.environ, {"QT_QPA_PLATFORM": "windows"}),
            patch.object(ctypes, "windll", fake, create=True),
            patch.object(theme, "manager", return_value=SimpleNamespace(tokens=active)),
        ):
            theme.apply_window_titlebar(Mock(winId=lambda: 101))
        return calls

    def test_frame_starts_at_the_same_color_as_the_work_area_and_keeps_native_fallbacks(self):
        for active in (tokens.DARK_TOKENS, tokens.LIGHT_TOKENS):
            attrs = self.attributes(active)
            self.assertEqual(attrs[35], int.from_bytes(bytes.fromhex(active.workspace_stops[0][1:]), "little"))
            self.assertEqual(attrs[36], int.from_bytes(bytes.fromhex(active.text_strong[1:]), "little"))
        self.assertEqual(self.attributes(tokens.DARK_TOKENS, 19045), {20: 1})
        contrast = tokens.system_contrast_tokens({
            "window": "#121212", "text": "#ffffff", "control": "#000000", "control_text": "#ffffff",
            "highlight": "#ffff00", "highlight_text": "#010101", "disabled": "#aaaaaa", "link": "#00ffff",
        })
        attrs = self.attributes(contrast)
        self.assertEqual([attrs[i] for i in (34, 35, 36)], [0xFFFFFFFF] * 3)


class ContextMenuTests(unittest.TestCase):
    app: QApplication

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        env = patch.dict(os.environ, {"APPDATA": temp.name, "QT_QPA_PLATFORM": "offscreen"})
        env.start()
        cls.addClassCleanup(env.stop)
        cls.app = QApplication.instance() or QApplication([])
        cls.addClassCleanup(theme.apply, cls.app, theme.manager().mode)
        cls.addClassCleanup(i18n.set_language, i18n.language)
        i18n.set_language("ru")
        theme.apply(cls.app, "dark")

    def test_keyboard_menu_targets_visible_row_and_skips_disabled_or_destructive_choices(self):
        table = DataTable(["Имя", "Скрытая"])
        self.addCleanup(table.close)
        table.setRowCount(3)
        for row in range(3):
            table.setItem(row, 0, QTableWidgetItem(str(row)))
        table.hideColumn(1)
        table.set_row_menu_provider(lambda row: [
            MenuActionSpec("offline", "Недоступно", enabled=False),
            MenuActionSpec("delete", "Удалить", danger=True),
            MenuActionSpec("open", f"Открыть {row}", icon_name="info"),
        ])
        table.resize(420, 220)
        table.show()
        table.setCurrentCell(2, 0)
        self.app.processEvents()
        invoked = []

        def inspect(menu, point):
            local = table.viewport().mapFromGlobal(point)
            active = menu.activeAction()
            invoked.append((table.rowAt(local.y()), active.text() if active else None))

        with patch.object(AppContextMenu, "exec_clamped", inspect):
            key = QKeyEvent(QKeyEvent.Type.KeyPress, Qt.Key.Key_F10, Qt.KeyboardModifier.ShiftModifier)
            QApplication.sendEvent(table, key)
        self.assertEqual(invoked, [(2, "Открыть 2")])

    def test_filter_mirror_cannot_select_a_disabled_choice(self):
        combo = SafeComboBox()
        combo.addItems(["Все", "Завершённые"])
        combo.model().item(1).setEnabled(False)
        bar = ReferenceToolbar(QLineEdit(), (), (combo,))
        self.addCleanup(bar.close)
        observed = []

        def inspect(menu, pos):
            sub = menu.actions()[0].menu()
            observed.append((sub.isEnabled(), sub.actions()[1].isEnabled()))

        with patch.object(QMenu, "exec", inspect):
            bar._open()
            combo.setEnabled(False)
            bar._open()
        self.assertEqual(observed, [(True, False), (False, False)])

    def test_log_copy_uses_selection_or_visible_document_not_hidden_session(self):
        viewer = LogViewerWidget()
        self.addCleanup(viewer.close)
        viewer.set_dynamic_sources([("demo", "Demo")], lambda _id: ["agent", "details"])
        viewer.log_view.setPlainText("server\nbody")
        from app.ui.main_window import MainWindow

        owner, clipboard = Mock(), Mock()
        viewer.copy_requested.connect(lambda value, button: MainWindow._copy(owner, value, button))

        def copy(menu, pos):
            menu.actions()[0].trigger()

        with patch.object(QMenu, "exec", copy), patch("app.ui.main_window.QGuiApplication") as gui:
            gui.clipboard.return_value = clipboard
            for source, editor in (("all", viewer.log_view), ("ext:demo", viewer.ext_logs_view)):
                viewer.component_combo.setCurrentIndex(viewer.component_combo.findData(source))
                viewer._open_menu()
                cursor = editor.textCursor()
                cursor.movePosition(QTextCursor.MoveOperation.End)
                cursor.movePosition(QTextCursor.MoveOperation.StartOfLine, QTextCursor.MoveMode.KeepAnchor)
                editor.setTextCursor(cursor)
                viewer._open_menu()
        copied = [args.args[0] for args in clipboard.setText.call_args_list]
        self.assertEqual(copied, ["server\nbody", "body", "agent\ndetails", "details"])

    def test_copy_disabled_on_empty_and_never_expands_a_lost_selection(self):
        viewer = LogViewerWidget()
        self.addCleanup(viewer.close)
        copied = Mock()
        viewer.copy_requested.connect(copied)
        enabled = []

        def inspect(menu, pos):
            action = menu.actions()[0]
            enabled.append(action.isEnabled())
            viewer.log_view.setPlainText("new document")
            action.trigger()

        with patch.object(QMenu, "exec", inspect):
            viewer._open_menu()
            viewer.log_view.selectAll()
            viewer._open_menu()
        self.assertEqual(enabled, [False, True])
        copied.assert_not_called()

    def test_provider_action_icons_and_standard_paste_are_unambiguous(self):
        page = ConnectionsPage()
        self.addCleanup(page.close)
        for _key, _name, _badge, _select, button, menu in page.provider_rows.values():
            self.assertEqual(menu.accessibleName(), button.accessibleName())
            self.assertTrue(all(not a.icon().isNull() for a in menu.actions() if not a.isSeparator()))
        fake = QMenu()
        fake.addAction(tr("conn.token.paste"))
        page.token_edit.setReadOnly(True)
        with patch.object(page.token_edit, "createStandardContextMenu", return_value=fake), patch.object(QMenu, "exec"):
            page._open_token_menu(QPoint())
        self.assertEqual(sum(a.text() == tr("conn.token.paste") for a in fake.actions()), 1)
        self.assertTrue(all(not action.isEnabled() for action in fake.actions()[-2:]))

    def test_tray_actions_explain_server_state_and_keep_real_service_bindings(self):
        manager = Mock(overall=Overall.STOPPED, is_active=False, public_url="", is_quick=False)
        tray = TrayIcon(manager, Settings(), lambda: False)
        self.addCleanup(tray.deleteLater)
        self.assertFalse(tray._act_copy.isEnabled())
        self.assertFalse(tray._act_status.isEnabled())
        self.assertIn("сервер", tray._act_toggle.text().lower())
        tray._act_toggle.trigger()
        manager.toggle.assert_called_once_with()
        manager.overall, manager.is_active = Overall.RUNNING, True
        manager.public_url = "https://mcp.example.test/mcp"
        tray._update(manager.overall)
        self.assertTrue(tray._act_copy.isEnabled())
        self.assertIn("сервер", tray._act_toggle.text().lower())
        for action in tray.contextMenu().actions():
            if not action.isSeparator():
                self.assertFalse(action.icon().isNull(), action.text())
