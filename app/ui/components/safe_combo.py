"""Wheel-safe QComboBox component that prevents accidental scroll-wheel value changes."""
from __future__ import annotations

from PyQt6.QtGui import QWheelEvent
from PyQt6.QtWidgets import QComboBox


class SafeComboBox(QComboBox):
    """QComboBox ignoring wheel events while closed so page scrolling never alters selections."""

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
