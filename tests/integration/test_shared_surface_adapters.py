"""Synthetic Qt coverage for custom-painted rows, extension keyboard use and bounded dialogs."""
# ruff: noqa: E402 -- Select offscreen before importing Qt.
from __future__ import annotations

import gc
import os
import sys
import unittest
import weakref
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6 import sip
from PyQt6.QtCore import QCoreApplication, QEvent, QPoint, QRect, Qt
from PyQt6.QtGui import QFontMetrics, QImage, QPainter
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QFrame, QProgressBar, QPushButton, QScrollArea, QStyle, QStyleOptionViewItem, QTableWidgetItem, QVBoxLayout, QWidget

from app.ui import theme
from app.ui.components.context_menu import AppContextMenu
from app.ui.components.extension_ui_renderer import ExtensionDeclarativeDialog, ExtensionUiRenderer
from app.ui.components.management_layout import SelectionSummary, management_split, selection_inspector
from app.ui.components.modal_shell import StructuredInfoDialog
from app.ui.components.silent_dialog import SilentMessageBox, StandardButton
from app.ui.components.table import DataTable
from app.ui.pages.extension_host_page import ExtensionHostPage
from app.ui.widgets import NavButton


class SharedSurfaceAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def tick(self):
        for _ in range(4):
            self.app.processEvents()

    def show(self, widget, size=None):
        widget.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        if size:
            widget.resize(*size)
        widget.show()
        self.tick()
        self.addCleanup(widget.close)
        return widget

    def test_reference_cells_keep_selected_fill_without_an_inner_focus_box_at_both_font_sizes(self):
        table = DataTable(["Name", "State", "Actions"])
        table.setRowCount(1)
        table.setItem(0, 0, QTableWidgetItem("Длинное имя рабочего пространства"))
        status = QTableWidgetItem("Offline")
        status.setData(Qt.ItemDataRole.UserRole + 42, "warn")
        table.setItem(0, 1, status)
        summary = SelectionSummary(table, 0, (1,), (0, 1))
        self.addCleanup(summary.close)
        self.show(table, (540, 150))
        option = QStyleOptionViewItem()
        flag = QStyle.StateFlag
        selection = flag.State_Enabled | flag.State_Selected

        def draw(col, state):
            option.state = state
            image = QImage(option.rect.size(), QImage.Format.Format_ARGB32)
            image.fill(Qt.GlobalColor.transparent)
            painter = QPainter(image)
            try:
                summary.row_delegate.paint(painter, option, table.model().index(0, col))
            finally:
                painter.end()
            return image

        manager = theme.manager()
        old = manager.typography_spec()
        self.addCleanup(manager.set_typography, old[0], old[2], old[4], self.app,
                        ui_font_style=old[1], mono_font_style=old[3])
        ink_sizes = []
        for px in (11, 18):
            manager.set_typography("", "", px, self.app)
            self.tick()
            option.font = table.font()
            option.rect = QRect(0, 0, 260, table.rowHeight(0))
            for col in (0, 1):
                plain, focused = draw(col, selection), draw(col, selection | flag.State_HasFocus)
                self.assertEqual(plain, focused, f"duplicate cell focus on column {col}")
                self.assertEqual(focused.pixelColor(7, 7).name(), manager.tokens.active.lower())
                self.assertFalse(any(focused.pixelColor(x, y).name() == manager.tokens.focus_ring.lower()
                                     for x in range(6) for y in range(6)))
            self.assertGreaterEqual(option.rect.height(), QFontMetrics(theme.role_font("body")).height() +
                                    QFontMetrics(theme.role_font("caption")).height() + 6)
            # With no subtitle for this paint, the top line of actual foreground ink must scale.
            selected = draw(0, selection)
            foreground = manager.tokens.selection_text.lower()
            rows = [y for y in range(option.rect.height()//2 + 1)
                    if any(selected.pixelColor(x, y).name() == foreground for x in range(10, 220))]
            self.assertTrue(rows)
            ink_sizes.append(max(rows) - min(rows))
        self.assertGreater(ink_sizes[1], ink_sizes[0])

    def test_list_row_keyboard_uses_only_existing_action_and_menu(self):
        renderer = ExtensionUiRenderer(extension_name="Demo")
        renderer.render_tree({"children": [{"type": "list", "variant": "plain", "items": [
            {"title": "Open report", "subtitle": "Local demo", "action_id": "report", "action_payload": {"row": 2}},
            {"title": "More", "menu_actions": [{"id": "inspect", "label": "Inspect"}]},
            {"title": "Read only"}]}]})
        rows = renderer.findChildren(QFrame, "ExtUiPlainRow")
        self.show(renderer, (470, 320))
        self.assertEqual([r.accessibleName() for r in rows], ["Open report", "More", "Read only"])
        self.assertEqual(rows[0].accessibleDescription(), "Local demo")
        self.assertEqual([r.focusPolicy() for r in rows], [Qt.FocusPolicy.StrongFocus]*2 + [Qt.FocusPolicy.NoFocus])
        calls = []
        renderer.action_triggered.connect(lambda *args: calls.append(args))
        for key in (Qt.Key.Key_Return, Qt.Key.Key_Space):
            QTest.keyClick(rows[0], key)
        QTest.keyClick(rows[0], Qt.Key.Key_Return, Qt.KeyboardModifier.ControlModifier)
        QTest.keyClick(rows[2], Qt.Key.Key_Space)
        rows[0].setDisabled(True)
        QTest.keyClick(rows[0], Qt.Key.Key_Return)
        self.assertEqual(calls, [("report", {"row": 2}, False)] * 2)
        with patch("app.ui.components.extension_ui_renderer.AppContextMenu.exec_clamped") as menu:
            QTest.keyClick(rows[1], Qt.Key.Key_Return)
            self.assertFalse(menu.called)
            QTest.keyClick(rows[1], Qt.Key.Key_Menu)
            QTest.keyClick(rows[1], Qt.Key.Key_F10, Qt.KeyboardModifier.ShiftModifier)
            self.assertEqual(menu.call_count, 2)
        self.assertEqual(len(calls), 2)

    def test_long_silent_confirmation_scrolls_without_losing_cancel_or_full_text(self):
        msg = "\n".join(f"Диагностика {i}: параметры подключения" for i in range(85))
        dlg = self.show(SilentMessageBox(kind="warning", title="Demo", text="Confirm?",
                        informative_text=msg, detailed_text="read-only details",
                        buttons=StandardButton.Yes | StandardButton.No), (500, 290))
        scroll = dlg.findChild(QScrollArea)
        self.assertIsNotNone(scroll)
        self.assertGreater(scroll.verticalScrollBar().maximum(), 0)
        button = dlg.button(StandardButton.No)
        self.assertTrue(button.isDefault())
        self.assertEqual(dlg.info_label.text(), msg)
        scroll.verticalScrollBar().setValue(scroll.verticalScrollBar().maximum())
        self.tick()
        self.assertTrue(dlg.rect().contains(button.mapTo(dlg, button.rect().bottomRight())))
        self.assertLessEqual(dlg.height(), 295)
        QTest.keyClick(dlg, Qt.Key.Key_Escape)
        self.assertEqual(dlg.result_button(), StandardButton.No)
        short = self.show(SilentMessageBox(kind="information", title="Demo", text="Complete."))
        self.assertLess(short.height(), 200)

    def test_declarative_and_information_dialogs_bound_long_content_to_small_owner(self):
        owner = self.show(QWidget(), (600, 420))
        items = [{"type":"status", "label":f"Row {i}", "value":"Ready"} for i in range(80)]
        ext = self.show(ExtensionDeclarativeDialog({"title":"Demo", "width":760, "children":items}, parent=owner))
        self.assertLessEqual(ext.width(), owner.width())
        self.assertLessEqual(ext.height(), owner.height())
        self.assertGreater(ext.findChild(QScrollArea).verticalScrollBar().maximum(), 0)
        info = self.show(StructuredInfoDialog(title="Info", header_subtitle="Line\n"*80,
                             rows=[("Item", str(i), False) for i in range(20)], parent=owner))
        self.assertLessEqual(info.height(), owner.height())
        self.assertGreater(info.findChild(QScrollArea).verticalScrollBar().maximum(), 0)
        self.assertTrue(info.rect().contains(info.footer.primary_btn.mapTo(info, QPoint(0, 0))))

    def test_long_pinned_navigation_label_elides_without_changing_the_accessible_name(self):
        text = "Инструмент с очень длинным названием " * 5
        nav = self.show(NavButton(text), (160, 34))
        self.assertEqual(nav.accessibleName(), text)
        self.assertLess(len(nav.text()), len(text))
        self.assertTrue(nav.text().endswith("…"))
        nav.set_collapsed(True)
        self.assertEqual(nav.text(), "")
        self.assertEqual(nav.accessibleName(), text)
        nav.set_collapsed(False)
        nav.set_label("Home")
        self.assertEqual(nav.text(), "Home")

    def test_extension_host_recovers_from_initial_error_to_real_tree_and_keeps_last_readable_tree(self):
        manager = Mock()
        host = ExtensionHostPage(ext_id="synthetic", ext_name="Demo", page_spec={"id":"demo"}, manager=manager)
        tree = {"children": [{"type":"progress", "label":"Pending", "value":None},
                             {"type":"status", "label":"Status", "value":"Ready"},
                             {"type":"empty", "title":"No jobs", "description":"New list"},
                             {"type":"error", "title":"Unavailable", "message":"Offline"},
                             {"type":"action", "id":"disabled", "label":"Run", "disabled":True}]}
        self.addCleanup(host.shutdown)
        with patch.object(host, "_start_worker") as transport:
            self.show(host, (800, 540))
            self.assertTrue(transport.called)
            self.assertTrue(host.loading_lbl.isVisible())
            first = host._generation
            host._on_render_err(first, "Unavailable while offline")
            self.tick()
            self.assertTrue(host.unavailable_state.isVisible())
            self.assertFalse(host.renderer.isVisible())
            host.refresh_btn.click()
            self.assertEqual(transport.call_count, 2)
            host._on_render_ok(host._generation, tree)
            self.tick()
            self.assertTrue(host.renderer.isVisible())
            self.assertFalse(host.unavailable_state.isVisible())
            bar = host.renderer.findChild(QProgressBar)
            self.assertEqual((bar.minimum(), bar.maximum()), (0, 0))
            disabled = next(b for b in host.renderer.findChildren(QPushButton) if b.text() == "Run")
            self.assertFalse(disabled.isEnabled())
            host._on_render_err(host._generation, "No current update")
            self.assertTrue(host.error_banner.isVisible())
            self.assertTrue(host.renderer.isVisible())
            manager.invoke_ui_action.assert_not_called()
            manager.render_ui_page.assert_not_called()

    def test_context_menu_uses_native_selected_fill_and_keeps_danger_confirmation_and_disabled_actions(self):
        renderer = ExtensionUiRenderer(extension_name="Demo")
        calls = []
        renderer.action_triggered.connect(lambda *args: calls.append(args))
        specs = renderer._menu_specs_from_actions([
            {"id":"inspect", "label":"Inspect"},
            {"id":"delete", "label":"Remove", "dangerous":True, "confirm":{"title":"Confirm", "message":"Remove item?"}},
            {"id":"forbidden", "label":"Unavailable", "disabled":True},
        ])
        menu = AppContextMenu.from_specs(specs)
        self.show(menu)
        normal, danger, disabled = menu.actions()
        self.assertTrue(normal.isEnabled())
        self.assertFalse(disabled.isEnabled())
        menu.setActiveAction(danger)
        image = menu.grab().toImage()
        rect = menu.actionGeometry(danger)
        at = QPoint(rect.right() - 8, rect.center().y()) * image.devicePixelRatio()
        self.assertEqual(image.pixelColor(at).name(), theme.manager().tokens.active.lower())
        # Selecting/painting/focusing the item is never consent.
        self.assertEqual(calls, [])
        with patch.object(SilentMessageBox, "question", return_value=StandardButton.No) as confirm:
            danger.trigger()
            confirm.assert_called_once()
            self.assertEqual(calls, [])
        with patch.object(SilentMessageBox, "question", return_value=StandardButton.Yes):
            danger.trigger()
        self.assertEqual(calls, [("delete", {}, True)])
        danger.setShortcut("Ctrl+Shift+R")
        self.assertFalse(menu.grab().isNull())
        self.assertEqual(danger.shortcut().toString(), "Ctrl+Shift+R")

    def test_management_event_filters_pass_through_partial_teardown_and_native_timer_deletion(self):
        primary = QWidget()
        row = QVBoxLayout(primary)
        table = DataTable(["Name", "Value"])
        row.addWidget(table)
        table.setRowCount(1)
        table.setItem(0, 0, QTableWidgetItem("Demo"))
        summary = SelectionSummary(table, 0, (1,), (0, 1))
        pane = management_split(primary, selection_inspector(summary, QWidget()))
        self.addCleanup(pane.deleteLater)
        font_event = QEvent(QEvent.Type.FontChange)
        # A live FontChange must still reflow rather than reverting to DataTable's default single-line height.
        QApplication.sendEvent(table, font_event)
        self.assertTrue(summary._metric_timer.isActive())
        self.tick()
        self.assertGreaterEqual(table.rowHeight(0), summary.row_delegate.compact_height(table.font()))

        # During cyclic collection SIP can still deliver events after Python instance attrs were cleared.
        del summary.table
        try:
            self.assertFalse(summary.eventFilter(table, font_event))
        finally:
            summary.table = table
        state_timer = pane._state_timer
        del pane._state_timer
        try:
            self.assertFalse(pane.eventFilter(table, QEvent(QEvent.Type.Hide)))
        finally:
            pane._state_timer = state_timer
        for timer in (summary._metric_timer, summary._refresh_timer, state_timer):
            sip.delete(timer)
            self.assertTrue(sip.isdeleted(timer))
        self.assertFalse(summary.eventFilter(table, font_event))
        self.assertFalse(pane.eventFilter(table, QEvent(QEvent.Type.Hide)))
        summary._schedule_refresh()

    def test_queued_model_and_layout_callbacks_do_not_keep_or_access_a_destroyed_table(self):
        errors = []
        with patch.object(sys, "excepthook", lambda kind, value, tb: errors.append(f"{kind.__name__}: {value}")):
            primary = QWidget()
            row = QVBoxLayout(primary)
            table = DataTable(["Name", "Value"])
            row.addWidget(table)
            summary = SelectionSummary(table, 0, (1,), (0, 1))
            pane = management_split(primary, selection_inspector(summary, QWidget()))
            summary._schedule_refresh()
            QApplication.sendEvent(table, QEvent(QEvent.Type.StyleChange))
            pane._queue_inspector_fit()
            self.assertTrue(summary._refresh_timer.isActive())
            self.assertTrue(summary._metric_timer.isActive())
            table.deleteLater()
            QCoreApplication.sendPostedEvents(table, QEvent.Type.DeferredDelete)
            self.assertTrue(sip.isdeleted(table))
            self.tick()
            self.assertEqual(errors, [], "queued callbacks used a deleted QObject")
            # Exercise the real GC + QWidget destruction order after the queued callbacks ran.
            weak_pane, weak_summary = weakref.ref(pane), weakref.ref(summary)
            pane._synthetic_cycle = (pane, summary)
            pane.deleteLater()
            del table, summary, primary, row, pane
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
            gc.collect()
            self.tick()
            self.assertIsNone(weak_pane())
            self.assertIsNone(weak_summary())
        self.assertEqual(errors, [])
