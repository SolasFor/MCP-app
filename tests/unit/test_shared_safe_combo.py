"""Native popup dismissal must not let an incidental wheel change a closed combo."""
from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from PyQt6.QtCore import QPoint, QPointF, Qt
from PyQt6.QtGui import QWheelEvent
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QLineEdit, QScrollArea, QVBoxLayout, QWidget

from app.ui.components.safe_combo import SafeComboBox


def wheel(widget: QWidget, delta: int = -120) -> QWheelEvent:
    center = widget.rect().center()
    return QWheelEvent(QPointF(center), QPointF(widget.mapToGlobal(center)),
                       QPoint(), QPoint(0, delta), Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier,
                       Qt.ScrollPhase.NoScrollPhase, False)


class SafeComboPopupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        platform = patch.dict(os.environ, {"QT_QPA_PLATFORM": "offscreen"})
        platform.start()
        cls.addClassCleanup(platform.stop)
        cls.app = QApplication.instance() or QApplication([])

    def test_native_dismissal_keeps_wheel_for_page_and_preserves_keyboard_choice(self):
        root = QScrollArea()
        body = QWidget()
        group = QVBoxLayout(body)
        combo = SafeComboBox()
        combo.addItems([f"Профиль {index}" for index in range(80)])
        combo.setCurrentIndex(8)
        combo.setMaxVisibleItems(8)
        group.addWidget(combo)
        other = QLineEdit("Следующее поле")
        group.addWidget(other)
        group.addStretch(1)
        body.setMinimumHeight(620)
        root.setWidget(body)
        root.setWidgetResizable(True)
        root.resize(420, 190)
        root.show()
        root.activateWindow()
        self.app.processEvents()
        try:
            for close_mode in ("escape", "container"):
                combo.setFocus(Qt.FocusReason.TabFocusReason)
                before = combo.currentIndex()
                QTest.keyClick(combo, Qt.Key.Key_F4)
                self.app.processEvents()
                view = combo.view()
                self.assertTrue(view.isVisible())
                self.assertTrue(combo.is_popup_open())
                # This is the real popup viewport, not a synthetic call to combo.wheelEvent().
                bar = view.verticalScrollBar()
                if bar.maximum() > 0:
                    bar.setValue(0)
                    QApplication.sendEvent(view.viewport(), wheel(view.viewport()))
                    self.app.processEvents()
                    self.assertGreater(bar.value(), 0)
                if close_mode == "escape":
                    QTest.keyClick(view, Qt.Key.Key_Escape)
                else:
                    # The native container can close independently of the Python hidePopup override.
                    view.window().close()
                    other.setFocus()
                self.app.processEvents()
                self.assertFalse(view.isVisible())
                self.assertFalse(combo.is_popup_open(), close_mode)
                ev = wheel(combo)
                QApplication.sendEvent(combo, ev)
                self.assertFalse(ev.isAccepted(), close_mode)
                self.assertEqual(combo.currentIndex(), before, close_mode)
                page_scroll = root.verticalScrollBar()
                page_scroll.setValue(0)
                QApplication.sendEvent(root.viewport(), ev)
                self.assertGreater(page_scroll.value(), 0)
            combo.setFocus()
            QTest.keyClick(combo, Qt.Key.Key_Down)
            self.assertEqual(combo.currentIndex(), before + 1)
        finally:
            root.close()
            root.deleteLater()
            self.app.processEvents()


if __name__ == "__main__":
    unittest.main()
