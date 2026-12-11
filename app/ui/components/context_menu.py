"""Reusable theme-aware, silent, keyboard-accessible context menus and action buttons."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from PyQt6.QtCore import QPoint, QRect, QSize, Qt
from PyQt6.QtGui import QAction, QColor, QGuiApplication, QPainter, QPaintEvent
from PyQt6.QtWidgets import QMenu, QPushButton, QWidget

from app.ui import icons, theme


@dataclass(frozen=True)
class MenuActionSpec:
    """Declarative menu item descriptor shared across row and toolbar context menus."""

    key: str
    label: str
    callback: Callable[[], object] | None = None
    icon_name: str | None = None
    enabled: bool = True
    danger: bool = False
    separator_before: bool = False
    submenu: tuple["MenuActionSpec", ...] | list["MenuActionSpec"] | None = None
    shortcut: str | None = None


def clamp_menu_pos(menu: QMenu, global_pos: QPoint) -> QPoint:
    """Ensure menu opens completely inside the active monitor's available geometry."""
    screen = QGuiApplication.screenAt(global_pos) or QGuiApplication.primaryScreen()
    if screen is None:
        return global_pos
    avail: QRect = screen.availableGeometry()
    hint = menu.sizeHint()
    x = max(avail.left() + 4, min(global_pos.x(), avail.right() - hint.width() - 4))
    y = max(avail.top() + 4, min(global_pos.y(), avail.bottom() - hint.height() - 4))
    return QPoint(x, y)


class AppContextMenu(QMenu):
    """Minimalist Dark/Light QMenu with vector icons, danger tinting, and silent behavior."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._danger_actions: set[QAction] = set()
        self.setCursor(Qt.CursorShape.ArrowCursor)
        self.apply_theme()

    def apply_theme(self) -> None:
        # Menus use the same cached font/selection/disabled roles as the tray and other Qt popups.
        theme.apply_to_widget(self)

    def add_specs(self, specs: list[MenuActionSpec] | tuple[MenuActionSpec, ...]) -> None:
        self._danger_actions.clear()
        for spec in specs:
            if spec.separator_before and not self.isEmpty():
                self.addSeparator()
            if spec.submenu:
                sub = AppContextMenu(self)
                sub.setTitle(spec.label)
                if spec.icon_name:
                    color = theme.TEXT_MUTED if spec.enabled else theme.TEXT_FAINT
                    sub.setIcon(icons.vector_icon(spec.icon_name, color, 14))
                sub.add_specs(spec.submenu)
                sub_act = self.addMenu(sub)
                if sub_act is not None:
                    sub_act.setEnabled(spec.enabled)
                continue

            act = QAction(spec.label, self)
            act.setEnabled(spec.enabled)
            if spec.shortcut:
                act.setShortcut(spec.shortcut)
            if spec.icon_name:
                if not spec.enabled:
                    icon_color = theme.TEXT_FAINT
                elif spec.danger:
                    icon_color = theme.ERR
                else:
                    icon_color = theme.TEXT_MUTED
                act.setIcon(icons.vector_icon(spec.icon_name, icon_color, 14))
            if spec.danger:
                self._danger_actions.add(act)
            if spec.callback is not None and spec.enabled:
                cb = spec.callback
                act.triggered.connect(lambda _checked=False, fn=cb: fn())
            self.addAction(act)

    @classmethod
    def from_specs(
        cls,
        specs: list[MenuActionSpec] | tuple[MenuActionSpec, ...],
        parent: QWidget | None = None,
    ) -> "AppContextMenu":
        menu = cls(parent)
        menu.add_specs(specs)
        return menu

    def exec_clamped(self, global_pos: QPoint) -> QAction | None:
        return self.exec(clamp_menu_pos(self, global_pos))

    def popup_clamped(self, global_pos: QPoint) -> None:
        self.popup(clamp_menu_pos(self, global_pos))

    def paintEvent(self, event: QPaintEvent | None) -> None:  # noqa: N802
        super().paintEvent(event)
        if not self._danger_actions or event is None:
            return
        painter = QPainter(self)
        # Qt owns the complete item: selected text, disabled contrast, mnemonics, shortcuts and icons.
        # Mark danger without painting over the user's Windows selection or replacing the label.
        for action in self._danger_actions:
            if action.isVisible() and action.isEnabled():
                rect = self.actionGeometry(action)
                if rect.isValid() and rect.height() > 8:
                    painter.fillRect(QRect(rect.left() + 4, rect.top() + 4, 2, rect.height() - 8),
                                     QColor(theme.manager().tokens.err))
        painter.end()


def make_row_menu_button(tooltip: str = "", parent: QWidget | None = None) -> QPushButton:
    """Compact per-row '⋯' button with standard arrow cursor and centered dot icon."""
    btn = QPushButton("", parent)
    btn.setObjectName("RowMenuBtn")
    btn.setCursor(Qt.CursorShape.ArrowCursor)
    btn.setIcon(icons.vector_icon("more", theme.TEXT_MUTED, 14))
    btn.setIconSize(QSize(14, 14))
    btn.setFixedSize(26, 24)
    if tooltip:
        btn.setToolTip(tooltip)
        btn.setAccessibleName(tooltip)
    return btn


def make_toolbar_menu_button(tooltip: str = "", parent: QWidget | None = None) -> QPushButton:
    """Toolbar overflow '⋯' button using standard arrow cursor."""
    btn = QPushButton("", parent)
    btn.setObjectName("Ghost")
    btn.setCursor(Qt.CursorShape.ArrowCursor)
    btn.setIcon(icons.vector_icon("more", theme.TEXT_STRONG, 15))
    btn.setIconSize(QSize(15, 15))
    btn.setFixedWidth(30)
    if tooltip:
        btn.setToolTip(tooltip)
        btn.setAccessibleName(tooltip)
    return btn
