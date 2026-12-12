"""Compact minimalist navigation sidebar matching approved visual reference."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from PyQt6.QtCore import QPoint, QSize, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from app import __version__
from app.ui import icons, theme, tokens
from app.ui.components.cards import Divider
from app.ui.components.context_menu import AppContextMenu, MenuActionSpec, clamp_menu_pos
from app.ui.i18n import LANG_EN, i18n, tr
from app.ui.widgets import NavButton, StatusDot
from backend.extensions.ui_schema import ALLOWED_ICONS


@dataclass(frozen=True)
class NavItemSpec:
    page_id: str
    i18n_key: str
    icon: str
    section: str  # "primary" | "upcoming"
    tag: str = ""
    shortcut: str = ""


# Presentation order is separate from the stable page IDs and shortcuts.
NAV_GROUPS = (
    ("nav.group.overview", ("home", "connections")),
    ("nav.group.management", ("clients", "devices", "workspaces", "gateway", "extensions", "tasks")),
    ("nav.group.system", ("security", "logs", "settings")),
)


class Sidebar(QFrame):
    """Compact navigation rail with 16px vector icons and clean bottom server status."""

    page_selected = pyqtSignal(str)
    palette_requested = pyqtSignal()
    collapse_toggled = pyqtSignal(bool)
    collapsed_state_changed = pyqtSignal(bool)
    pin_toggle_requested = pyqtSignal(str, bool)
    pin_move_requested = pyqtSignal(str, int)
    manage_extension_requested = pyqtSignal(str)

    EXPANDED_WIDTH = tokens.SIDEBAR_WIDTH
    COLLAPSED_WIDTH = tokens.SIDEBAR_COLLAPSED_WIDTH

    def __init__(self, specs: tuple[NavItemSpec, ...], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Sidebar")
        self._specs = specs
        self._collapsed = False
        self._buttons: dict[str, NavButton] = {}
        self._pinned_buttons: dict[str, NavButton] = {}
        self._pinned_items: list[dict[str, Any]] = []
        self._nav_group = QButtonGroup(self)
        self._nav_group.setExclusive(True)
        self._order: list[str] = []
        self._group_labels: dict[str, QLabel] = {}
        self._current_id = specs[0].page_id if specs else "home"

        self.setFixedWidth(self.EXPANDED_WIDTH)
        root = QVBoxLayout(self)
        root.setContentsMargins(9, 6, 9, 8)
        root.setSpacing(0)

        self._collapse_btn = QPushButton("")
        self._collapse_btn.setObjectName("SidebarCollapse")
        self._collapse_btn.setFixedSize(35, 28)
        self._collapse_btn.setIconSize(QSize(17, 17))
        self._collapse_btn.clicked.connect(lambda: self.set_collapsed(not self._collapsed, emit=True))

        # Scrollable nav items
        scroll = QScrollArea()
        self._scroll = scroll
        scroll.setObjectName("NavScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        nav_host = QWidget()
        self._nav_host = nav_host
        nav_col = QVBoxLayout(nav_host)
        self._nav_layout = nav_col
        nav_col.setContentsMargins(0, 0, 0, 2)
        nav_col.setSpacing(2)

        remaining = {spec.page_id: spec for spec in specs}
        for key, page_ids in NAV_GROUPS:
            members = [remaining.pop(pid) for pid in page_ids if pid in remaining]
            if not members:
                continue
            label = QLabel(tr(key))
            label.setObjectName("NavGroup")
            label.setContentsMargins(10, 4 if not self._group_labels else 12, 0, 4)
            self._group_labels[key] = label
            nav_col.addWidget(label)
            for spec in members:
                self._order.append(spec.page_id)
                nav_col.addWidget(self._create_nav_btn(spec))
        for spec in remaining.values():
            self._order.append(spec.page_id)
            nav_col.addWidget(self._create_nav_btn(spec))

        self._pinned_label = QLabel(tr("nav.section.pinned"))
        self._pinned_label.setObjectName("NavGroup")
        self._pinned_label.setContentsMargins(10, 12, 0, 4)
        self._pinned_label.hide()
        nav_col.addWidget(self._pinned_label)

        self._pinned_section = QWidget(nav_host)
        self._pinned_layout = QVBoxLayout(self._pinned_section)
        self._pinned_layout.setContentsMargins(0, 0, 0, 0)
        self._pinned_layout.setSpacing(2)
        self._pinned_section.hide()
        nav_col.addWidget(self._pinned_section)

        nav_col.addStretch(1)
        scroll.setWidget(nav_host)
        scroll.viewport().setAutoFillBackground(False)
        nav_host.setAutoFillBackground(False)
        root.addWidget(scroll, 1)

        # Clean hairline + bottom server status row
        root.addWidget(Divider())
        self._chip = QFrame()
        self._chip.setObjectName("SidebarFooter")
        chip_row = QHBoxLayout(self._chip)
        chip_row.setContentsMargins(7, 12, 4, 2)
        chip_row.setSpacing(8)
        self._chip_dot = StatusDot(diameter=8)
        chip_row.addWidget(self._chip_dot, 0, Qt.AlignmentFlag.AlignVCenter)
        self._chip_text = QLabel("")
        self._chip_text.setObjectName("SidebarStatus")
        chip_row.addWidget(self._chip_text, 1)
        root.addWidget(self._chip)
        self._version_label = QLabel(f"v{__version__}")
        self._version_label.setObjectName("SidebarStatus")
        self._version_label.setContentsMargins(20, 5, 0, 0)
        root.addWidget(self._version_label)

        self.retranslate()
        self.apply_theme()

    def _create_nav_btn(self, spec: NavItemSpec) -> NavButton:
        btn = NavButton(tr(spec.i18n_key), icon_name=spec.icon, tag_text=spec.tag)
        if spec.shortcut:
            btn.setToolTip(f"{tr(spec.i18n_key)} ({spec.shortcut})")
        else:
            btn.setToolTip(tr(spec.i18n_key))
        btn.clicked.connect(lambda _c=False, pid=spec.page_id: self.page_selected.emit(pid))
        self._nav_group.addButton(btn)
        self._buttons[spec.page_id] = btn
        return btn

    @staticmethod
    def _validated_ext_icon(icon_name: Any) -> str:
        clean = str(icon_name or "").strip()
        return clean if clean in ALLOWED_ICONS else "extensions"

    @staticmethod
    def _localized_pinned_texts(meta: dict[str, Any]) -> tuple[str, str]:
        lang = i18n.language
        title = str(
            meta.get("title_en" if lang == LANG_EN else "title_ru")
            or meta.get("title")
            or meta.get("extension_name")
            or meta.get("page_id")
            or ""
        )
        desc = str(
            meta.get("description_en" if lang == LANG_EN else "description_ru")
            or meta.get("description")
            or ""
        )
        return title, desc

    def sync_pinned_extensions(self, items: list[dict[str, Any]]) -> None:
        """Synchronize the compact user-ordered pinned extension tabs section incrementally."""
        next_items = [dict(x) for x in items if x.get("nav_page_id")]
        desired_ids = [str(x["nav_page_id"]) for x in next_items]
        current_order = [
            nav_id
            for i in range(self._pinned_layout.count())
            if (w := self._pinned_layout.itemAt(i).widget()) is not None
            for nav_id, btn in self._pinned_buttons.items()
            if btn is w
        ]
        self._pinned_items = next_items
        desired_set = set(desired_ids)
        scroll_pos = self._scroll.verticalScrollBar().value()

        removed_any = False
        for nav_id in list(self._pinned_buttons):
            if nav_id not in desired_set:
                removed_any = True
                btn = self._pinned_buttons.pop(nav_id)
                self._nav_group.removeButton(btn)
                self._pinned_layout.removeWidget(btn)
                btn.hide()
                btn.deleteLater()

        order_changed = removed_any or (current_order != desired_ids)
        if order_changed:
            while self._pinned_layout.count():
                self._pinned_layout.takeAt(0)

        for meta in self._pinned_items:
            nav_id = str(meta["nav_page_id"])
            icon_name = self._validated_ext_icon(meta.get("icon"))
            title, desc = self._localized_pinned_texts(meta)
            btn = self._pinned_buttons.get(nav_id)
            if btn is None:
                btn = NavButton(title, icon_name=icon_name, parent=self._pinned_section)
                btn.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
                btn.clicked.connect(lambda _c=False, pid=nav_id: self.page_selected.emit(pid))
                btn.customContextMenuRequested.connect(
                    lambda pos, pid=nav_id, b=btn: self._open_pinned_context_menu(pid, b.mapToGlobal(pos))
                )
                self._nav_group.addButton(btn)
                self._pinned_buttons[nav_id] = btn
            else:
                btn.set_icon_name(icon_name)
                btn.set_label(title)
            btn.set_collapsed(self._collapsed)
            act = meta.get("activity") if isinstance(meta.get("activity"), dict) else {}
            act_tip = str(act.get("tooltip") or "").strip()
            tip_parts = [title]
            if desc and desc != title:
                tip_parts.append(desc)
            if act_tip:
                tip_parts.append(act_tip)
            btn.setToolTip("\n".join(tip_parts))
            btn.set_activity(str(act.get("state") or "none"), int(act.get("count") or 0))
            if order_changed:
                self._pinned_layout.addWidget(btn)

        has_pinned = bool(self._pinned_items)
        self._pinned_label.setVisible(has_pinned and not self._collapsed)
        self._pinned_section.setVisible(has_pinned)
        self.set_current(self._current_id)
        if not self._collapsed:
            self._scroll.verticalScrollBar().setValue(scroll_pos)

    def pinned_page_ids(self) -> list[str]:
        return [str(x["nav_page_id"]) for x in self._pinned_items]

    def pinned_button_for(self, nav_id: str) -> NavButton | None:
        return self._pinned_buttons.get(nav_id)

    def set_extension_activity(self, nav_id: str, state: str, count: int = 0, tooltip: str = "") -> None:
        btn = self._pinned_buttons.get(nav_id)
        for item in self._pinned_items:
            if str(item.get("nav_page_id")) == nav_id:
                item["activity"] = {"state": state, "count": count, "tooltip": tooltip}
                if btn is not None:
                    title, desc = self._localized_pinned_texts(item)
                    parts = [title]
                    if desc and desc != title:
                        parts.append(desc)
                    if tooltip:
                        parts.append(tooltip)
                    btn.setToolTip("\n".join(parts))
                break
        if btn is not None:
            btn.set_activity(state, count)

    def _open_pinned_context_menu(self, nav_id: str, global_pos: QPoint) -> None:
        ids = self.pinned_page_ids()
        if nav_id not in ids:
            return
        idx = ids.index(nav_id)
        ext_id = nav_id.split(":")[1] if nav_id.startswith("ext:") and nav_id.count(":") >= 2 else ""
        menu = AppContextMenu(self)
        specs = [
            MenuActionSpec(
                key="move_up",
                label=tr("ext.nav.move_up"),
                callback=lambda pid=nav_id: self.pin_move_requested.emit(pid, -1),
                icon_name="chevron-up",
                enabled=idx > 0,
            ),
            MenuActionSpec(
                key="move_down",
                label=tr("ext.nav.move_down"),
                callback=lambda pid=nav_id: self.pin_move_requested.emit(pid, 1),
                icon_name="chevron-down",
                enabled=idx < len(ids) - 1,
            ),
            MenuActionSpec(
                key="unpin",
                label=tr("ext.nav.unpin"),
                callback=lambda pid=nav_id: self.pin_toggle_requested.emit(pid, False),
                icon_name="pin_off",
                separator_before=True,
            ),
        ]
        if ext_id:
            specs.append(
                MenuActionSpec(
                    key="manage",
                    label=tr("sidebar.extensions_manage"),
                    callback=lambda eid=ext_id: self.manage_extension_requested.emit(eid),
                    icon_name="settings",
                )
            )
        menu.add_specs(specs)
        menu.exec(clamp_menu_pos(menu, global_pos))
        menu.deleteLater()

    def button(self, page_id: str) -> NavButton:
        return self._buttons[page_id]

    @property
    def is_collapsed(self) -> bool:
        return self._collapsed

    @property
    def collapse_button(self) -> QPushButton:
        """Top-left bar control for expanding/collapsing navigation."""
        return self._collapse_btn

    def set_current(self, page_id: str) -> None:
        if page_id in self._pinned_buttons:
            self._current_id = page_id
            self._pinned_buttons[page_id].setChecked(True)
            return
        if page_id in self._buttons:
            self._current_id = page_id
            self._buttons[page_id].setChecked(True)
            return
        if page_id.startswith("ext:") and "extensions" in self._buttons:
            self._current_id = page_id
            self._buttons["extensions"].setChecked(True)

    def set_collapsed(self, collapsed: bool, *, emit: bool = False) -> None:
        self._collapsed = collapsed
        self.setFixedWidth(self.COLLAPSED_WIDTH if collapsed else self.EXPANDED_WIDTH)
        self.layout().setContentsMargins(*((5, 6, 5, 8) if collapsed else (9, 6, 9, 8)))
        self._nav_layout.setContentsMargins(0, 2 if collapsed else 0, 0, 0 if collapsed else 2)
        self._chip.layout().setContentsMargins(*((0, 9, 0, 0) if collapsed else (7, 12, 4, 2)))
        self._chip.layout().setAlignment(Qt.AlignmentFlag.AlignCenter if collapsed else Qt.AlignmentFlag(0))
        for label in self._group_labels.values():
            label.setVisible(not collapsed)
        self._pinned_label.setVisible(bool(self._pinned_items) and not collapsed)
        self._chip_text.setVisible(not collapsed)
        self._version_label.setVisible(not collapsed)
        tip = tr("sidebar.expand" if collapsed else "sidebar.collapse")
        self._collapse_btn.setToolTip(tip)
        self._collapse_btn.setAccessibleName(tip)
        for btn in self._buttons.values():
            btn.set_collapsed(collapsed)
        for btn in self._pinned_buttons.values():
            btn.set_collapsed(collapsed)
        if collapsed:
            self._scroll.verticalScrollBar().setValue(0)
        self.set_current(self._current_id)
        self._nav_host.updateGeometry()
        self._scroll.updateGeometry()
        self.collapsed_state_changed.emit(collapsed)
        if emit:
            self.collapse_toggled.emit(collapsed)

    def set_engine_status(self, label: str, detail: str, color: str, pending: bool) -> None:
        self._chip_dot.set_state(color, pending)
        self._chip_text.setText(label)
        if color in (theme.WARN, theme.ERR):
            self._chip_text.setStyleSheet(f"color: {color};")
        elif color == theme.OK:
            self._chip_text.setStyleSheet(f"color: {theme.TEXT};")
        else:
            self._chip_text.setStyleSheet("")
        self._chip.setToolTip(f"{label} — {detail}" if detail else label)

    def set_badge(self, page_id: str, count: int) -> None:
        if page_id in self._buttons:
            self._buttons[page_id].set_badge(count)

    def button_for(self, page_id: str) -> NavButton | None:
        return self._buttons.get(page_id) or self._pinned_buttons.get(page_id)

    def retranslate(self) -> None:
        tip = tr("sidebar.expand" if self._collapsed else "sidebar.collapse")
        self._collapse_btn.setToolTip(tip)
        self._collapse_btn.setAccessibleName(tip)
        for key, label in self._group_labels.items():
            label.setText(tr(key))
        self._pinned_label.setText(tr("nav.section.pinned"))
        for spec in self._specs:
            btn = self._buttons[spec.page_id]
            title = tr(spec.i18n_key)
            btn.set_label(title)
            btn.setToolTip(f"{title} ({spec.shortcut})" if spec.shortcut else title)
        for meta in self._pinned_items:
            nav_id = str(meta.get("nav_page_id") or "")
            p_btn = self._pinned_buttons.get(nav_id)
            if p_btn is not None:
                title, desc = self._localized_pinned_texts(meta)
                p_btn.set_label(title)
                act = meta.get("activity") if isinstance(meta.get("activity"), dict) else {}
                act_tip = str(act.get("tooltip") or "").strip()
                parts = [title]
                if desc and desc != title:
                    parts.append(desc)
                if act_tip:
                    parts.append(act_tip)
                p_btn.setToolTip("\n".join(parts))

    def apply_theme(self) -> None:
        self._collapse_btn.setIcon(icons.vector_icon("sidebar", theme.TEXT_MUTED, 17))
        for btn in self._buttons.values():
            btn.refresh_theme()
        for btn in self._pinned_buttons.values():
            btn.refresh_theme()
