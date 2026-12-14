"""Exercise native popup windows, not the child view alone, on synthetic theme data."""
from __future__ import annotations

import os
import tempfile
import unittest
from unittest.mock import patch

from PyQt6.QtCore import QPoint, QSize, Qt
from PyQt6.QtGui import QColor
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QMenu, QToolTip, QWidget

from app.ui import icons, theme
from app.ui.components.safe_combo import SafeComboBox


class PopupSurfaceTests(unittest.TestCase):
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
        effect = Qt.UIEffect.UI_General
        cls.addClassCleanup(cls.app.setEffectEnabled, effect, cls.app.isEffectEnabled(effect))
        cls.app.setEffectEnabled(effect, False)

    def press(self, widget: QWidget, key: Qt.Key) -> None:
        # PyQt exposes QTest as a static namespace, not the instance in its .pyi.
        QTest.keyClick(widget, key)  # type: ignore[call-overload]
        self.app.processEvents()

    def mount(self, name="TopBar"):
        host = QWidget()
        host.setObjectName(name)
        host.resize(380, 220)
        host.move(30, 50)
        combo = SafeComboBox(host)
        combo.setObjectName("ThemeCombo" if name == "TopBar" else "ModalCombo")
        combo.setIconSize(QSize(13, 13))
        for icon, label in zip(("sun", "moon", "monitor"), ("Светлая", "Тёмная", "Системная"), strict=True):
            combo.addItem(icons.vector_icon(icon, theme.TEXT_MUTED, 14), label)
        combo.setCurrentIndex(1)
        combo.move(20, 20)
        combo.setFixedWidth(130)
        theme.apply_to_widget(host)
        host.show()
        host.activateWindow()
        combo.setFocus(Qt.FocusReason.TabFocusReason)
        self.app.processEvents()
        self.addCleanup(host.deleteLater)
        self.addCleanup(host.close)
        return host, combo

    def assert_rounded(self, popup):
        self.assertTrue(popup.isWindow() and popup.isVisible())
        image = popup.grab().toImage()
        right, bottom = image.width() - 1, image.height() - 1
        for x in (0, right):
            for y in (0, bottom):
                self.assertEqual(image.pixelColor(x, y).alpha(), 0, (x, y))
        for x, y in ((right // 2, 0), (right // 2, bottom), (0, bottom // 2), (right, bottom // 2)):
            self.assertGreater(image.pixelColor(x, y).alpha(), 0, (x, y))

    def test_theme_picker_has_one_rounded_surface_and_tracks_keyboard_selection(self):
        for mode in ("dark", "light", "system"):
            with self.subTest(mode=mode):
                theme.apply(self.app, mode)
                host, combo = self.mount()
                self.press(combo, Qt.Key.Key_F4)
                view = combo.view()
                self.assert_rounded(view.window())
                self.assertEqual(view.geometry(), view.window().rect())
                self.assertEqual(view.currentIndex().row(), combo.currentIndex())
                for index in range(3):
                    row = view.visualRect(combo.model().index(index, 0))
                    self.assertTrue(view.viewport().rect().contains(row))
                self.press(view, Qt.Key.Key_End)
                self.assertEqual(view.currentIndex().row(), 2)
                image = view.viewport().grab().toImage()
                row = view.visualRect(view.currentIndex())
                marker = row.center()
                marker.setX(row.right() - 8)
                self.assertEqual(image.pixelColor(marker * image.devicePixelRatio()), QColor(theme.ACTIVE))
                self.press(view, Qt.Key.Key_Escape)
                self.assertEqual(combo.currentIndex(), 1)
                self.assertTrue(combo.hasFocus())
                host.close()

    def test_narrow_combo_shows_full_rows_and_scrolls_within_max_visible_items(self):
        theme.apply(self.app, "dark")
        host, combo = self.mount("Canvas")
        combo.addItems([f"Длинная строка варианта №{i}" for i in range(30)])
        combo.setMaxVisibleItems(7)
        combo.showPopup()
        self.app.processEvents()
        view = combo.view()
        self.assertTrue(view.verticalScrollBar().isVisible())
        self.assertGreaterEqual(view.viewport().width(), view.sizeHintForColumn(0))
        self.assert_rounded(view.window())
        for key, row in ((Qt.Key.Key_Home, 0), (Qt.Key.Key_End, combo.count() - 1)):
            self.press(view, key)
            self.assertEqual(view.currentIndex().row(), row)
            self.assertTrue(view.viewport().rect().contains(view.visualRect(view.currentIndex())))
        self.press(view, Qt.Key.Key_Return)
        self.assertEqual(combo.currentIndex(), combo.count() - 1)
        self.assertTrue(combo.hasFocus())

    def test_scrollbar_appearing_due_to_screen_height_does_not_cover_labels(self):
        theme.apply(self.app, "dark")
        host, combo = self.mount("Canvas")
        available = host.screen().availableGeometry()
        host.move(available.center() - host.rect().center())
        combo.move(host.rect().center() - combo.rect().center())
        combo.addItems([f"Длинная строка варианта №{i}" for i in range(available.height() // 24 + 1)])
        combo.setMaxVisibleItems(combo.count())
        self.app.processEvents()
        combo.showPopup()
        self.app.processEvents()
        view = combo.view()
        self.assertEqual(combo.maxVisibleItems(), combo.count())
        self.assertTrue(view.verticalScrollBar().isVisible())
        self.assertGreaterEqual(view.viewport().width(), view.sizeHintForColumn(0))
        self.assertTrue(available.contains(view.window().geometry()))
        self.press(view, Qt.Key.Key_End)
        self.assertTrue(view.viewport().rect().contains(view.visualRect(view.currentIndex())))
        combo.hidePopup()

    def test_context_menu_retains_system_selection_color_and_transparent_corners(self):
        colors = {"window": "#010101", "text": "#ffffff", "control": "#010101", "control_text": "#eeeeee",
                  "highlight": "#ffff00", "highlight_text": "#080808", "disabled": "#a0a0a0", "link": "#00ffff"}
        with patch.object(theme, "_windows_contrast_colors", return_value=colors):
            theme.apply(self.app, "dark")
            host, _ = self.mount("Canvas")
            menu = QMenu(host)
            first = menu.addAction("Открыть")
            disabled = menu.addAction("Недоступно")
            assert disabled is not None
            disabled.setEnabled(False)
            menu.popup(host.mapToGlobal(QPoint(40, 50)))
            menu.setActiveAction(first)
            self.app.processEvents()
            self.assert_rounded(menu)
            image = menu.grab().toImage()
            row = menu.actionGeometry(first)
            marker = QPoint(row.right() - 8, row.center().y())
            self.assertEqual(image.pixelColor(marker * image.devicePixelRatio()), QColor(colors["highlight"]))
            menu.close()

    def test_embedded_timeline_keeps_rows_readable_with_its_own_stylesheet(self):
        from app.ui.components.island_workspace import IslandTimeline

        theme.apply(self.app, "light")
        timeline = IslandTimeline()
        self.addCleanup(timeline.deleteLater)
        self.addCleanup(timeline.close)
        timeline.setStyleSheet("QAbstractItemView { background: #191e1f; color: #edf1ef; }")
        timeline.set_rows([
            dict(source_key=f"source{i}", source_label=f"Источник {i}", event_id=str(i))
            for i in range(15)
        ])
        timeline.resize(360, 240)
        timeline.show()
        self.app.processEvents()
        combo = timeline.combo
        combo.showPopup()
        self.app.processEvents()
        view = combo.view()
        assert view is not None
        self.assert_rounded(view.window())
        self.assertGreaterEqual(view.sizeHintForRow(0), 24)
        bar = view.verticalScrollBar()
        self.assertTrue(bar is not None and bar.isVisible())
        combo.hidePopup()

    def test_popups_stay_within_the_monitor_work_area(self):
        theme.apply(self.app, "dark")
        host, combo = self.mount("Canvas")
        available = host.screen().availableGeometry()
        host.move(available.right() - host.width() - 10, available.bottom() - host.height() - 40)
        combo.move(host.width() - combo.width() - 5, host.height() - combo.height() - 10)
        combo.addItem("Очень длинная строка варианта настройки")
        self.app.processEvents()
        combo.showPopup()
        self.app.processEvents()
        self.assertTrue(available.contains(combo.view().window().geometry()))
        combo.hidePopup()
        menu = QMenu(host)
        for label in ("Открыть", "Обновить", "Закрыть"):
            menu.addAction(label)
        menu.popup(available.bottomRight() - QPoint(8, 8))
        self.app.processEvents()
        self.assertTrue(available.contains(menu.geometry()))
        self.assertTrue(menu.rect().contains(menu.actionGeometry(menu.actions()[-1])))
        menu.close()

    def test_native_tooltip_has_no_rectangular_backing(self):
        theme.apply(self.app, "light")
        host, combo = self.mount()
        QToolTip.showText(combo.mapToGlobal(QPoint(20, 10)), "Системная тема", combo)
        self.app.processEvents()
        tip = next(w for w in self.app.topLevelWidgets() if w.isVisible() and w.windowType() == Qt.WindowType.ToolTip)
        self.addCleanup(tip.close)
        self.assert_rounded(tip)
