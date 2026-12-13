"""Actual Qt controls (synthetic, no network) for cross-surface appearance contracts."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PyQt6.QtCore import QPoint, Qt
from PyQt6.QtGui import QColor, QFont, QImage, QPalette
from PyQt6.QtWidgets import (
    QApplication, QDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QPushButton, QScrollBar,
    QStyle, QStyleOptionSlider, QVBoxLayout, QWidget,
)

from app.ui import theme, tokens


def pixels(widget: QWidget, color: str) -> int:
    image = widget.grab().toImage().convertToFormat(QImage.Format.Format_RGB32)
    # Check actual pixels instead of trusting that a QSS selector matched.
    value = QColor(color).rgb()
    return sum(image.pixel(x, y) == value for x in range(image.width()) for y in range(image.height()))


class SharedThemeSurfaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        platform = patch.dict(os.environ, {"QT_QPA_PLATFORM": "offscreen"})
        platform.start()
        cls.addClassCleanup(platform.stop)
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        env = patch.dict(os.environ, {"APPDATA": str(Path(folder.name)), "QT_QPA_PLATFORM": "offscreen"})
        env.start()
        self.addCleanup(env.stop)
        self.mgr = theme.manager()
        old = self.mgr.typography_spec()
        old_mode = self.mgr.mode

        def restore():
            self.mgr.set_typography(old[0], old[2], old[4], ui_font_style=old[1], mono_font_style=old[3])
            self.mgr.set_mode(old_mode, self.app)

        self.addCleanup(restore)

    def test_interactive_edges_have_contrast_but_hairlines_remain_quiet(self):
        for t in (tokens.DARK_TOKENS, tokens.LIGHT_TOKENS):
            for name, fallback in (("focus_ring", t.border_strong), ("scroll_thumb", t.border),
                                   ("scroll_thumb_hover", t.border_strong)):
                color = getattr(t, name, fallback)
                for surface in (t.bg, t.sidebar, t.surface, t.elevated, t.input, t.active):
                    with self.subTest(theme=t.name, role=name, adjacent=surface):
                        self.assertGreaterEqual(tokens.contrast_ratio(color, surface), 3)
            self.assertLess(tokens.contrast_ratio(t.hairline, t.surface), 3)
            ring = QColor(t.focus_ring)
            self.assertLessEqual(ring.saturation(), 90)
            self.assertGreaterEqual(ring.blue(), ring.green())
            self.assertGreaterEqual(tokens.contrast_ratio(getattr(t, "selection_text", t.text_strong), t.active), 4.5)

    def test_focused_controls_really_paint_the_ring_in_sidebar_page_modal_and_sdk(self):
        for mode in ("dark", "light"):
            self.mgr.set_mode(mode, self.app)
            expected = self.mgr.tokens.focus_ring
            win = QDialog()
            outer = QVBoxLayout(win)
            side = QFrame()
            side.setObjectName("Sidebar")
            page = QFrame()
            page.setObjectName("Canvas")
            nav = QPushButton("Раздел")
            nav.setObjectName("Nav")
            nav.setCheckable(True)
            nav.setChecked(True)
            plain = QLineEdit("Поиск")
            plain.setObjectName("UiInput")
            button = QPushButton("Отмена")
            button.setObjectName("ModalSecondary")
            row = QFrame()
            row.setObjectName("ExtUiCardRow")
            row.setProperty("interactive", True)
            row.setProperty("selected", True)
            row.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
            row.setMinimumSize(130, 35)
            QVBoxLayout(side).addWidget(nav)
            body = QVBoxLayout(page)
            body.addWidget(plain)
            body.addWidget(row)
            outer.addWidget(side)
            outer.addWidget(page)
            outer.addWidget(button)
            self.mgr.apply_to_widget(win)
            self.mgr.apply_to_widget(side)
            self.mgr.apply_to_widget(page)
            win.show()
            win.activateWindow()
            self.app.processEvents()
            try:
                for control in (nav, plain, row, button):
                    control.setFocus(Qt.FocusReason.TabFocusReason)
                    self.app.processEvents()
                    with self.subTest(mode=mode, name=control.objectName()):
                        self.assertTrue(control.hasFocus())
                        self.assertGreater(pixels(control, expected), 20)
                self.assertGreater(pixels(nav, self.mgr.tokens.active), 20)
            finally:
                win.close()
                win.deleteLater()
                self.app.processEvents()

    def test_palette_updates_do_not_reuse_stale_switch_or_chevron_images(self):
        from dataclasses import replace

        active = tokens.DARK_TOKENS
        previous = replace(active, accent_strong="#596F84", text_muted="#AAB4BE")
        first = theme._toggle_images(previous)
        fresh = theme._toggle_images(active)
        for name in ("TOGGLE_ON", "CHEVRON_DOWN"):
            self.assertNotEqual(first[name], fresh[name])
            self.assertNotEqual(Path(first[name]).read_bytes(), Path(fresh[name]).read_bytes())
        self.assertEqual(theme._toggle_images(active), fresh)
        image = QImage(fresh["TOGGLE_ON"])
        self.assertEqual(image.pixelColor(5, 9).name(), active.accent_strong.lower())

    def test_normal_meter_uses_the_island_edge_and_keeps_warning_and_error_thresholds(self):
        from app.ui.home_telemetry import ActivityChartWidget, MetricLoadBar

        for mode in ("dark", "light"):
            self.mgr.set_mode(mode, self.app)
            t = self.mgr.tokens
            load = MetricLoadBar()
            load.resize(160, 4)
            load.set_value(50.0)
            image = load.grab().toImage()
            scale = image.devicePixelRatio()
            left, right = (image.pixelColor(round(scale * x), round(scale * 2)) for x in (6, 73))
            self.assertGreater(abs(left.red() - right.red()), 25)
            for color in (left, right):
                self.assertGreaterEqual(tokens.contrast_ratio(color.name(), t.control), 3)
            for percent, expected in ((70, t.warn), (90, t.err)):
                load.set_value(percent)
                self.assertGreater(pixels(load, expected), 80)
            chart = ActivityChartWidget()
            chart.resize(360, 170)
            chart.set_data(mode="live", buckets=[
                dict(ts=100 + i * 5, requests=n, errors=int(i == 2)) for i, n in enumerate((1, 3, 2, 4))
            ])
            self.assertGreater(pixels(chart, t.err), 5)
            self.assertEqual(pixels(chart, t.ok), 0)
            self.assertEqual(chart.buckets[2]["requests"], 2)

    def test_start_and_running_button_have_distinct_emphasis_and_visible_keyboard_focus(self):
        from app.ui.widgets import repolish

        for mode in ("dark", "light"):
            self.mgr.set_mode(mode, self.app)
            t = self.mgr.tokens
            button = QPushButton("Start")
            button.setObjectName("Primary")
            button.setStyleSheet(theme.page_stylesheet(t))
            button.resize(140, 40)
            button.show()
            try:
                button.setFocus(Qt.FocusReason.TabFocusReason)
                self.app.processEvents()
                self.assertGreater(pixels(button, t.text_strong), 500)
                button.setProperty("running", True)
                repolish(button)
                self.app.processEvents()
                self.assertGreater(pixels(button, t.control), 500)
                self.assertGreater(pixels(button, t.focus_ring), 20)
                button.setEnabled(False)
                self.assertGreater(pixels(button, t.disabled_text), 2)
            finally:
                button.close()
                button.deleteLater()

    def test_filter_focus_has_room_and_only_an_underline(self):
        from app.ui.components.management_layout import ReferenceFilterStrip

        for mode in ("dark", "light"):
            self.mgr.set_mode(mode, self.app)
            strip = ReferenceFilterStrip((("all", "management.reference.all"),), lambda _: None)
            self.addCleanup(strip.close)
            self.mgr.apply_to_widget(strip)
            strip.show()
            strip.activateWindow()
            button = strip.buttons["all"]
            button.setFocus(Qt.FocusReason.TabFocusReason)
            self.app.processEvents()
            self.assertTrue(button.hasFocus())
            image = button.grab().toImage()
            ring = QColor(self.mgr.tokens.focus_ring)
            self.assertEqual(image.pixelColor(image.width() // 2, image.height() - 1), ring)
            self.assertNotEqual(image.pixelColor(0, image.height() // 2), ring)
            self.assertNotEqual(image.pixelColor(image.width() // 2, 0), ring)
            self.assertGreaterEqual(button.width() - button.fontMetrics().horizontalAdvance(button.text()), 8)

    def test_table_focus_is_a_single_frame_and_arrows_still_move_selected_row(self):
        from PyQt6.QtTest import QTest
        from PyQt6.QtWidgets import QTableWidgetItem

        from app.ui.components.management_layout import SelectionSummary
        from app.ui.components.table import DataTable

        for mode in ("dark", "light"):
            self.mgr.set_mode(mode, self.app)
            win = QWidget()
            self.addCleanup(win.close)
            layout = QVBoxLayout(win)
            other = QLineEdit()
            table = DataTable(["Name", "State"])
            table.setRowCount(2)
            for row in range(2):
                table.setItem(row, 0, QTableWidgetItem(f"ACP Connector {row}"))
            summary = SelectionSummary(table, 0, (), (0, 1))
            self.addCleanup(summary.close)
            layout.addWidget(other)
            layout.addWidget(table)
            self.mgr.apply_to_widget(win)
            win.resize(360, 260)
            win.show()
            win.activateWindow()
            table.setCurrentCell(0, 0)
            table.setFocus(Qt.FocusReason.TabFocusReason)
            self.app.processEvents()
            self.assertTrue(table.hasFocus())
            ring = self.mgr.tokens.focus_ring
            QTest.keyClick(table, Qt.Key.Key_Down)
            self.app.processEvents()
            self.assertEqual(table.currentRow(), 1)
            self.assertTrue(table.item(1, 0).isSelected())
            self.assertGreater(pixels(table, ring), 50)
            self.assertEqual(pixels(table.viewport(), ring), 0)
            self.assertGreater(pixels(table.viewport(), self.mgr.tokens.active), 100)
            other.setFocus(Qt.FocusReason.TabFocusReason)
            self.app.processEvents()
            self.assertEqual(pixels(table, ring), 0)
            self.assertGreater(pixels(table.viewport(), self.mgr.tokens.active), 100)

    def test_checked_filters_and_embedded_editors_keep_focus_and_invalid_fields_stay_identifiable(self):
        from PyQt6.QtWidgets import QPlainTextEdit

        self.mgr.set_mode("dark", self.app)
        win = QWidget()
        self.addCleanup(win.close)
        layout = QVBoxLayout(win)
        controls = []
        for name in ("RangeChip", "FilterPill", "Segment", "DesktopIndicator"):
            button = QPushButton("Filter")
            button.setObjectName(name)
            button.setCheckable(True)
            button.setChecked(True)
            controls.append(button)
        for name in ("ExtUiCode", "Log", "ModalCodeEditor"):
            editor = QPlainTextEdit()
            editor.setObjectName(name)
            editor.setFixedHeight(62)
            controls.append(editor)
        copy = QLineEdit()
        copy.setObjectName("CopyFieldInput")
        copy.setReadOnly(True)
        controls.append(copy)
        invalid = QLineEdit()
        invalid.setObjectName("OwnerTokenInput")
        invalid.setProperty("invalid", True)
        for control in (*controls, invalid):
            layout.addWidget(control)
        self.mgr.apply_to_widget(win)
        win.show()
        win.activateWindow()
        self.app.processEvents()
        self.assertGreater(pixels(invalid, self.mgr.tokens.err), 12)
        for control in controls:
            control.setFocus(Qt.FocusReason.TabFocusReason)
            self.app.processEvents()
            with self.subTest(name=control.objectName()):
                self.assertTrue(control.hasFocus())
                self.assertGreater(pixels(control, self.mgr.tokens.focus_ring), 20)
        invalid.setFocus(Qt.FocusReason.TabFocusReason)
        self.app.processEvents()
        self.assertGreater(pixels(invalid, self.mgr.tokens.err), 12)

    def test_both_scroll_handles_are_visible_and_grabbable_in_all_profiles(self):
        for mode in ("dark", "light"):
            self.mgr.set_mode(mode, self.app)
            for scope in ("Sidebar", "Canvas", "dialog"):
                win = QDialog()
                layout = QVBoxLayout(win)
                host = QFrame() if scope != "dialog" else win
                if host is not win:
                    host.setObjectName(scope)
                    layout.addWidget(host)
                row = QHBoxLayout(host) if host is not win else QHBoxLayout()
                if host is win:
                    layout.addLayout(row)
                vertical, horizontal = QScrollBar(Qt.Orientation.Vertical), QScrollBar(Qt.Orientation.Horizontal)
                vertical.setFixedHeight(105)
                horizontal.setFixedWidth(110)
                for bar in (vertical, horizontal):
                    bar.setRange(0, 100)
                    bar.setPageStep(40)
                    bar.setValue(50)
                    row.addWidget(bar)
                self.mgr.apply_to_widget(win)
                if host is not win:
                    self.mgr.apply_to_widget(host)
                win.show()
                self.app.processEvents()
                try:
                    for bar, extent in ((vertical, vertical.sizeHint().width()),
                                        (horizontal, horizontal.sizeHint().height())):
                        with self.subTest(mode=mode, scope=scope, orientation=bar.orientation()):
                            self.assertGreaterEqual(extent, 14)
                            handle = getattr(self.mgr.tokens, "scroll_thumb", "#767f89")
                            hover = getattr(self.mgr.tokens, "scroll_thumb_hover", "#89939c")
                            self.assertGreater(max(pixels(bar, handle), pixels(bar, hover)), 20)
                            option = QStyleOptionSlider()
                            bar.initStyleOption(option)
                            control = QStyle.ComplexControl.CC_ScrollBar
                            slider = QStyle.SubControl.SC_ScrollBarSlider
                            style = bar.style()
                            rect = style.subControlRect(control, option, slider, bar)
                            vertical_bar = bar.orientation() == Qt.Orientation.Vertical
                            for edge in (0, extent - 1):
                                point = QPoint(edge, rect.center().y()) if vertical_bar else QPoint(rect.center().x(), edge)
                                self.assertEqual(style.hitTestComplexControl(control, option, point, bar), slider)
                            # Qt clips a rounded border to a square when background-clip is padding.
                            image = bar.grab().toImage()
                            ink = {QColor(handle).rgb(), QColor(hover).rgb()}
                            length, width = (image.height(), image.width()) if vertical_bar else (image.width(), image.height())
                            spans = {sum(image.pixel(j, i) in ink if vertical_bar else image.pixel(i, j) in ink
                                         for j in range(width)) for i in range(length)}
                            self.assertGreater(len(spans - {0}), 1)
                finally:
                    win.close()
                    win.deleteLater()
                    self.app.processEvents()

    def test_painted_roles_match_live_qss_fonts_on_large_and_small_text(self):
        self.assertTrue(callable(getattr(theme, "role_font", None)), "custom painting needs the same live font roles as QSS")
        base = QFont("Consolas")
        base.setPixelSize(8)
        for size in (11, 13, 18):
            self.mgr.set_typography("Segoe UI", "Consolas", size, self.app)
            root = QDialog()
            layout = QVBoxLayout(root)
            labels = {}
            for role, name in (("body", ""), ("caption", "Caption"), ("section", "SectionTitle"),
                               ("title", "PageTitle"), ("mono", "Mono")):
                lab = QLabel("Код 123")
                lab.setObjectName(name)
                layout.addWidget(lab)
                labels[role] = lab
            self.mgr.apply_to_widget(root)
            root.show()
            self.app.processEvents()
            try:
                for role, label in labels.items():
                    with self.subTest(role=role, size=size):
                        font = theme.role_font(role, base)
                        self.assertEqual(font.pixelSize(), label.font().pixelSize())
                        self.assertEqual(font.families()[0], "Consolas" if role == "mono" else "Segoe UI")
                        self.assertEqual(font.weight(), label.font().weight())
                self.assertEqual(base.pixelSize(), 8)
                self.assertGreater(theme.role_font("section").pixelSize(), theme.role_font("body").pixelSize())
            finally:
                root.close()
                root.deleteLater()
                self.app.processEvents()

    def test_disabled_os_text_and_selected_sdk_captions_use_the_correct_pairs(self):
        colors = {"window": "#010101", "text": "#ffffff", "control": "#010101", "control_text": "#eeeeee",
                  "highlight": "#ffff00", "highlight_text": "#080808", "disabled": "#a0a0a0", "link": "#00ffff"}
        with patch.object(theme, "_windows_contrast_colors", return_value=colors):
            self.mgr.set_mode("dark", self.app)
            root = QDialog()
            outer = QVBoxLayout(root)
            row = QFrame()
            row.setObjectName("ExtUiCardRow")
            row.setProperty("selected", True)
            title = QLabel("Выбранная запись")
            title.setObjectName("SettingTitle")
            QVBoxLayout(row).addWidget(title)
            disabled = QPushButton("Недоступно")
            disabled.setEnabled(False)
            outer.addWidget(row)
            outer.addWidget(disabled)
            self.mgr.apply_to_widget(root)
            root.show()
            self.app.processEvents()
            try:
                self.assertEqual(title.palette().color(QPalette.ColorRole.WindowText).name(), colors["highlight_text"])
                self.assertGreater(pixels(row, colors["highlight"]), 15)
                self.assertGreater(pixels(title, colors["highlight_text"]), 10)
                self.assertEqual(
                    self.app.palette().color(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText).name(),
                    colors["disabled"],
                )
                self.assertGreater(pixels(disabled, colors["disabled"]), 4)
                self.assertEqual(self.mgr.tokens.text_faint.lower(), colors["text"])
            finally:
                root.close()
                root.deleteLater()
                self.app.processEvents()

    def test_tab_focus_is_a_visible_line_even_when_the_active_tab_is_unchanged(self):
        from PyQt6.QtWidgets import QTabBar

        self.mgr.set_mode("dark", self.app)
        root = QDialog()
        layout = QVBoxLayout(root)
        tabs = QTabBar()
        tabs.addTab("Политики")
        tabs.addTab("Права")
        other = QLineEdit()
        layout.addWidget(tabs)
        layout.addWidget(other)
        self.mgr.apply_to_widget(root)
        root.show()
        root.activateWindow()
        self.app.processEvents()
        try:
            other.setFocus(Qt.FocusReason.TabFocusReason)
            self.app.processEvents()
            self.assertEqual(pixels(tabs, self.mgr.tokens.focus_ring), 0)
            tabs.setFocus(Qt.FocusReason.TabFocusReason)
            self.app.processEvents()
            self.assertTrue(tabs.hasFocus())
            self.assertGreater(pixels(tabs, self.mgr.tokens.focus_ring), 10)
            self.assertEqual(tabs.currentIndex(), 0)
        finally:
            root.close()
            root.deleteLater()
            self.app.processEvents()

    def test_system_contrast_overrides_visual_palette_without_saving_a_new_app_theme(self):
        colors = {"window": "#000000", "text": "#ffffff", "control": "#000000", "control_text": "#dcdcdc",
                  "highlight": "#ffff00", "highlight_text": "#000000", "disabled": "#a0a0a0", "link": "#00ffff"}
        with patch.object(theme, "_windows_contrast_colors", create=True, return_value=colors):
            self.mgr.set_mode("light", self.app)
            self.assertEqual(self.mgr.mode, "light")
            self.assertEqual(self.mgr.tokens.bg.lower(), colors["window"])
            self.assertEqual(self.mgr.tokens.active.lower(), colors["highlight"])
            self.assertEqual(self.mgr.tokens.selection_text.lower(), colors["highlight_text"])
            self.assertEqual(self.app.palette().color(QPalette.ColorRole.ButtonText).name(), colors["control_text"])
            self.assertEqual(self.app.palette().color(QPalette.ColorRole.Highlight).name(), colors["highlight"])
            self.assertEqual(self.app.palette().color(QPalette.ColorRole.HighlightedText).name(), colors["highlight_text"])
            # Two custom Windows palettes can both be dark; changing just the highlight must invalidate caches.
            previous = self.mgr.version
            colors["highlight"] = "#ff00ff"
            self.mgr._on_contrast_changed()
            self.assertGreater(self.mgr.version, previous)
            self.assertEqual(self.app.palette().color(QPalette.ColorRole.Highlight).name(), colors["highlight"])
        self.mgr.set_mode("light", self.app)
        self.assertEqual(self.mgr.tokens, tokens.LIGHT_TOKENS)


if __name__ == "__main__":
    unittest.main()
