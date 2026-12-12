"""Wheel-safe QComboBox component that prevents accidental scroll-wheel value changes."""
from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QWheelEvent
from PyQt6.QtWidgets import QComboBox, QWidget

from app.ui import theme


class SafeComboBox(QComboBox):
    """QComboBox ignoring wheel events while closed so page scrolling never alters selections."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        # Fusion's menu mode paints a second frame outside the rounded list and
        # ignores maxVisibleItems. Use Qt's list mode, including in the Island.
        self.setStyleSheet(
            "QComboBox { combobox-popup: 0; }"
            "QComboBox QAbstractItemView { border-radius: 6px; padding: 4px; }"
            "QComboBox QAbstractItemView::item { min-height: 18px; padding: 4px 6px; border-radius: 4px; }"
        )

    def showPopup(self) -> None:  # noqa: N802
        view = self.view()
        if view is None or not self.count():
            return
        popup = view.window()
        popup.setWindowFlag(Qt.WindowType.FramelessWindowHint)
        popup.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)

        # List mode normally truncates labels to the closed control's width.
        # Measure the live delegate: icons, translated labels and fonts vary.
        view.ensurePolished()
        width = view.sizeHintForColumn(self.modelColumn()) + 2 * view.frameWidth()
        # A short screen may need a scrollbar even below maxVisibleItems.
        # Give Qt a whole-row limit for this opening only, including font scaling.
        limit = visible = self.maxVisibleItems()
        screen = self.screen()
        if screen is not None:
            area = screen.availableGeometry()
            top = self.mapToGlobal(self.rect().topLeft()).y()
            room = max(top - area.top(), area.bottom() + 1 - top - self.height())
            height = 2 * view.frameWidth()
            for row in range(min(limit, self.count())):
                height += view.sizeHintForRow(row)
                if height > room:
                    visible = max(1, row)
                    break
        bar = view.verticalScrollBar()
        if bar is not None and self.count() > visible:
            width += bar.sizeHint().width()
        if screen is not None:
            width = min(width, screen.availableGeometry().width())
        view.setMinimumWidth(width)
        self.setMaxVisibleItems(visible)
        try:
            super().showPopup()
        finally:
            self.setMaxVisibleItems(limit)
        theme.fit_popup_to_screen(popup)

    def is_popup_open(self) -> bool:
        # Escape, focus loss and native dismissal can close the popup without
        # calling our Python hidePopup override. The view is the source of truth.
        view = self.view()
        return view is not None and view.isVisible()

    def wheelEvent(self, event: QWheelEvent | None) -> None:  # noqa: N802
        if event is None:
            return
        if not self.is_popup_open():
            # Let parent scroll areas / tables handle wheel scrolling without altering selection.
            event.ignore()
            return
        super().wheelEvent(event)
