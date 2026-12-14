"""Reusable theme-aware, silent, keyboard-accessible context menus and action buttons."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from PyQt6 import sip
from PyQt6.QtCore import QEvent, QPoint, QRect, QSize, Qt
from PyQt6.QtGui import QAction, QColor, QGuiApplication, QIcon, QPainter, QPaintEvent
from PyQt6.QtWidgets import QMenu, QPushButton, QWidget

from app.ui import icons, theme
from app.ui.i18n import tr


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


def menu_icon(name: str, color: str = "") -> QIcon:
    """Keep native action states legible without letting Fusion recolor the glyphs."""
    active = theme.manager().tokens
    normal = color or active.text_muted
    icon = QIcon(icons.vector_icon(name, normal, 16))
    for mode, tint in (
        # QMenu requests Active (not Selected) for highlighted rows.
        (QIcon.Mode.Active, active.selection_text if active.forced_colors else color or active.text_strong),
        (QIcon.Mode.Disabled, active.disabled_text),
    ):
        glyph = icons.vector_icon(name, tint, 16)
        for scale in (1.0, 2.0):
            icon.addPixmap(glyph.pixmap(QSize(16, 16), scale), mode)
    return icon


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
                    sub.setIcon(menu_icon(spec.icon_name))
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
                act.setIcon(menu_icon(spec.icon_name, theme.ERR if spec.danger else ""))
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

    def focus_first_safe_action(self) -> None:
        for action in self.actions():
            if action.isEnabled() and action.isVisible() and not action.isSeparator() and action not in self._danger_actions:
                self.setActiveAction(action)
                break

    def exec_clamped(self, global_pos: QPoint) -> QAction | None:
        # Every invocation builds fresh actions bound to that row/snapshot.
        # Dispose of their callbacks when the nested event loop finishes.
        try:
            return self.exec(clamp_menu_pos(self, global_pos))
        finally:
            if not sip.isdeleted(self):
                self.deleteLater()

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
                    active = theme.manager().tokens
                    color = active.selection_text if active.forced_colors and self.activeAction() is action else active.err
                    painter.fillRect(QRect(rect.left() + 3, rect.top() + 6, 2, rect.height() - 12), QColor(color))
        painter.end()


class OverflowButton(QPushButton):
    """One centred vector mark, irrespective of the active typeface or page."""

    def __init__(self, role: str, parent: QWidget | None = None, tooltip: str = "") -> None:
        super().__init__("", parent)
        self.setObjectName(role)
        self.setProperty("overflow", True)
        self.setCursor(Qt.CursorShape.ArrowCursor)
        self.setIconSize(QSize(18, 18))
        self.setIcon(icons.vector_icon("more", theme.TEXT_MUTED, 18))
        self.setToolTip(tooltip or tr("common.actions"))
        self.setAccessibleName(self.toolTip())

    def changeEvent(self, event: QEvent | None) -> None:  # noqa: N802
        super().changeEvent(event)
        if event is not None and event.type() == QEvent.Type.PaletteChange:
            self.setIcon(icons.vector_icon("more", theme.TEXT_MUTED, 18))


def make_row_menu_button(tooltip: str = "", parent: QWidget | None = None) -> QPushButton:
    btn = OverflowButton("RowMenuBtn", parent, tooltip)
    btn.setFixedSize(28, 26)
    return btn


def make_toolbar_menu_button(tooltip: str = "", parent: QWidget | None = None) -> QPushButton:
    btn = OverflowButton("Ghost", parent, tooltip)
    btn.setFixedWidth(30)
    return btn
