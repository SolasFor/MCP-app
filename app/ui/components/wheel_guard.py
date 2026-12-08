"""App-wide wheel guard preventing accidental tab switching via mouse wheel."""
from __future__ import annotations

from PyQt6.QtCore import QEvent, QObject
from PyQt6.QtGui import QWheelEvent
from PyQt6.QtWidgets import QAbstractScrollArea, QApplication, QTabBar, QTabWidget, QWidget


def _scroll_ancestor(widget: QWidget) -> QWidget | None:
    cur = widget.parentWidget()
    while cur is not None:
        if isinstance(cur, QAbstractScrollArea) and cur.viewport() is not None:
            return cur.viewport()
        cur = cur.parentWidget()
    return None


class TabWheelGuard(QObject):
    """Block wheel-triggered tab switches while keeping parent scroll areas working."""

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._forwarding = False

    def eventFilter(self, watched: QObject | None, event: QEvent | None) -> bool:  # noqa: N802
        if self._forwarding or event is None or event.type() != QEvent.Type.Wheel:
            return False
        target = watched
        tab_bar: QTabBar | None = None
        if isinstance(target, QTabBar):
            tab_bar = target
        elif isinstance(target, QWidget) and isinstance(target.parentWidget(), QTabBar):
            tab_bar = target.parentWidget()
        if tab_bar is None:
            return False

        event.ignore()
        viewport = _scroll_ancestor(tab_bar)
        if viewport is not None and isinstance(event, QWheelEvent):
            self._forwarding = True
            try:
                QApplication.sendEvent(viewport, event)
            finally:
                self._forwarding = False
        return True


_LIVE_GUARDS: dict[int, TabWheelGuard] = {}


def _install_on_tab_bar(bar: QTabBar | None) -> None:
    if bar is None or bool(bar.property("_mcp_tab_wheel_guard_installed")):
        return
    guard = TabWheelGuard(bar)
    gid = id(guard)
    _LIVE_GUARDS[gid] = guard
    guard.destroyed.connect(lambda _obj=None, key=gid: _LIVE_GUARDS.pop(key, None))
    bar.setProperty("_mcp_tab_wheel_guard_installed", True)
    bar.installEventFilter(guard)


def install_tab_wheel_guard(target: QObject | None = None) -> None:
    """Install an idempotent TabWheelGuard directly on relevant QTabBar widgets."""
    if isinstance(target, QTabBar):
        _install_on_tab_bar(target)
        return
    if isinstance(target, QTabWidget):
        _install_on_tab_bar(target.tabBar())
        return
    if isinstance(target, QWidget):
        for bar in target.findChildren(QTabBar):
            _install_on_tab_bar(bar)
