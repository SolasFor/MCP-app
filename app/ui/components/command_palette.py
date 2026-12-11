"""Ctrl+K / Global Command Palette dialog with Quick Actions, favorites & availability checks (LH-06)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from PyQt6.QtCore import QEvent, QObject, Qt, pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.ui import icons, theme
from app.ui.i18n import tr


@dataclass(frozen=True)
class PaletteAction:
    action_id: str
    title: str
    category: str
    callback: Callable[[], None]
    shortcut: str = ""
    keywords: str = ""
    available: bool = True
    unavailable_reason: str = ""
    is_quick_action: bool = False
    is_destructive: bool = False
    description: str = ""


class CommandPaletteDialog(QDialog):
    """Modal quick-search command palette and curated Quick Actions launcher."""

    favorites_changed = pyqtSignal(list)

    def __init__(
        self,
        actions: list[PaletteAction],
        parent: QWidget | None = None,
        *,
        favorite_ids: list[str] | tuple[str, ...] = (),
    ) -> None:
        super().__init__(parent)
        self.setWindowFlags(Qt.WindowType.Dialog | Qt.WindowType.FramelessWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, False)
        self.setMinimumWidth(560)
        self.setMaximumHeight(460)

        self._actions = list(actions)
        known_ids = {a.action_id for a in self._actions}
        self._favorite_ids: list[str] = []
        for raw_id in favorite_ids:
            clean = str(raw_id or "").strip()
            if clean and clean in known_ids and clean not in self._favorite_ids:
                self._favorite_ids.append(clean)
        self._filtered: list[PaletteAction] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        frame = QFrame()
        frame.setObjectName("PaletteCard")
        box = QVBoxLayout(frame)
        box.setContentsMargins(10, 10, 10, 10)
        box.setSpacing(6)

        search_row = QHBoxLayout()
        search_row.setSpacing(8)
        icon_lbl = QLabel()
        icon_lbl.setPixmap(icons.vector_icon("search", theme.TEXT_MUTED, 16).pixmap(16, 16))
        search_row.addWidget(icon_lbl)

        self.search_input = QLineEdit()
        self.search_input.setObjectName("UiInput")
        self.search_input.setPlaceholderText(tr("palette.placeholder"))
        self.search_input.textChanged.connect(self._populate)
        self.search_input.installEventFilter(self)
        search_row.addWidget(self.search_input, 1)
        box.addLayout(search_row)

        self.results_list = QListWidget()
        self.results_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.results_list.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.results_list.setMinimumHeight(248)
        self.results_list.itemActivated.connect(self._on_item_activated)
        self.results_list.itemClicked.connect(self._on_item_clicked)
        self.results_list.currentRowChanged.connect(self._on_current_row_changed)
        box.addWidget(self.results_list, 1)

        self.empty_label = QLabel(tr("palette.empty"))
        self.empty_label.setObjectName("Hint")
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_label.hide()
        box.addWidget(self.empty_label)

        footer = QHBoxLayout()
        footer.setContentsMargins(2, 0, 2, 0)
        footer.setSpacing(6)

        self.status_hint_label = QLabel("")
        self.status_hint_label.setObjectName("Hint")
        self.status_hint_label.setWordWrap(True)
        footer.addWidget(self.status_hint_label, 1)
        self.shortcut_hint = QLabel()
        self.shortcut_hint.setObjectName("Hint")
        footer.addWidget(self.shortcut_hint)

        self.fav_btn = QPushButton("★")
        self.fav_btn.setObjectName("BtnGhost")
        self.fav_btn.setFixedSize(30, 24)
        self.fav_btn.setStyleSheet("padding: 0px;")
        self.fav_btn.setToolTip(tr("palette.favorite_toggle"))
        self.fav_btn.clicked.connect(self.toggle_selected_favorite)
        footer.addWidget(self.fav_btn)

        self.up_btn = QPushButton("↑")
        self.up_btn.setObjectName("BtnGhost")
        self.up_btn.setFixedSize(28, 24)
        self.up_btn.setStyleSheet("padding: 0px;")
        self.up_btn.setToolTip("Alt+↑")
        self.up_btn.clicked.connect(lambda: self.move_selected_favorite(-1))
        footer.addWidget(self.up_btn)

        self.down_btn = QPushButton("↓")
        self.down_btn.setObjectName("BtnGhost")
        self.down_btn.setFixedSize(28, 24)
        self.down_btn.setStyleSheet("padding: 0px;")
        self.down_btn.setToolTip("Alt+↓")
        self.down_btn.clicked.connect(lambda: self.move_selected_favorite(1))
        footer.addWidget(self.down_btn)

        self.run_btn = QPushButton("↵")
        self.run_btn.setObjectName("BtnPrimary")
        self.run_btn.setFixedSize(32, 24)
        self.run_btn.setStyleSheet("padding: 0px;")
        self.run_btn.clicked.connect(lambda: self._run_selected(explicit=True))
        footer.addWidget(self.run_btn)

        box.addLayout(footer)

        root.addWidget(frame)
        self._populate("")
        self.search_input.setFocus()

    @property
    def favorite_ids(self) -> list[str]:
        return list(self._favorite_ids)

    def current_action(self) -> PaletteAction | None:
        row = self.results_list.currentRow()
        if row < 0 or row >= len(self._filtered):
            return None
        return self._filtered[row]

    def eventFilter(self, obj: QObject, event: QEvent) -> bool:  # noqa: N802
        if obj is self.search_input and event.type() == QEvent.Type.KeyPress:
            key = event.key()  # type: ignore[attr-defined]
            mods = event.modifiers()  # type: ignore[attr-defined]
            if (mods & Qt.KeyboardModifier.ControlModifier) and key == Qt.Key.Key_D:
                self.toggle_selected_favorite()
                return True
            if (mods & Qt.KeyboardModifier.AltModifier) and key == Qt.Key.Key_Up:
                self.move_selected_favorite(-1)
                return True
            if (mods & Qt.KeyboardModifier.AltModifier) and key == Qt.Key.Key_Down:
                self.move_selected_favorite(1)
                return True
            if key == Qt.Key.Key_Down and self.results_list.count() > 0:
                row = (self.results_list.currentRow() + 1) % self.results_list.count()
                self.results_list.setCurrentRow(row)
                return True
            if key == Qt.Key.Key_Up and self.results_list.count() > 0:
                row = (self.results_list.currentRow() - 1) % self.results_list.count()
                self.results_list.setCurrentRow(row)
                return True
            if key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                self._run_selected(explicit=True)
                return True
            if key == Qt.Key.Key_Escape:
                self.reject()
                return True
        return super().eventFilter(obj, event)

    def _ordered_candidates(self, needle: str) -> list[PaletteAction]:
        if needle:
            return list(self._actions)
        fav_index = {aid: idx for idx, aid in enumerate(self._favorite_ids)}
        favorites: list[PaletteAction] = []
        quick: list[PaletteAction] = []
        regular: list[PaletteAction] = []
        for action in self._actions:
            if action.action_id in fav_index:
                favorites.append(action)
            elif action.is_quick_action:
                quick.append(action)
            else:
                regular.append(action)
        favorites.sort(key=lambda a: fav_index.get(a.action_id, 9999))
        return favorites + quick + regular

    def _populate(self, query: str, *, preserve_action_id: str = "") -> None:
        needle = query.strip().lower()
        self.results_list.clear()
        self._filtered = []
        muted_color = QColor(theme.TEXT_MUTED)
        fav_set = set(self._favorite_ids)

        for action in self._ordered_candidates(needle):
            hay = f"{action.title} {action.category} {action.keywords}".lower()
            if needle and needle not in hay:
                continue
            self._filtered.append(action)
            prefix = "★ " if action.action_id in fav_set else ""
            label = f"{prefix}{action.title} · {action.category}"
            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, len(self._filtered) - 1)
            item.setData(Qt.ItemDataRole.AccessibleTextRole, label)
            if not action.available:
                item.setForeground(muted_color)
            extra = action.unavailable_reason or action.description
            item.setToolTip("\n".join(part for part in (label, action.shortcut, extra) if part))
            item.setData(Qt.ItemDataRole.AccessibleDescriptionRole, " · ".join(part for part in (action.shortcut, extra) if part))
            self.results_list.addItem(item)

        has_items = bool(self._filtered)
        self.results_list.setVisible(has_items)
        self.empty_label.setVisible(not has_items)
        if has_items:
            target_row = next((i for i, action in enumerate(self._filtered) if action.available), 0)
            if preserve_action_id:
                for idx, act in enumerate(self._filtered):
                    if act.action_id == preserve_action_id:
                        target_row = idx
                        break
            self.results_list.setCurrentRow(target_row)
        else:
            self._on_current_row_changed(-1)

    def _on_current_row_changed(self, row: int) -> None:
        if row < 0 or row >= len(self._filtered):
            self.status_hint_label.setText("")
            self.shortcut_hint.clear()
            self.shortcut_hint.hide()
            self.run_btn.setEnabled(False)
            self.fav_btn.setEnabled(False)
            self.up_btn.setEnabled(False)
            self.down_btn.setEnabled(False)
            return
        action = self._filtered[row]
        self.shortcut_hint.setText(action.shortcut)
        self.shortcut_hint.setVisible(bool(action.shortcut))
        is_fav = action.action_id in self._favorite_ids
        self.fav_btn.setEnabled(True)
        self.fav_btn.setText("★" if is_fav else "☆")
        self.up_btn.setEnabled(is_fav and self._favorite_ids.index(action.action_id) > 0)
        self.down_btn.setEnabled(
            is_fav and self._favorite_ids.index(action.action_id) < len(self._favorite_ids) - 1
        )
        self.run_btn.setEnabled(bool(action.available))
        if not action.available:
            reason = action.unavailable_reason or tr("palette.unavailable_badge")
            self.status_hint_label.setText(tr("palette.unavailable_fmt", reason=reason))
        elif action.description:
            self.status_hint_label.setText(action.description)
        else:
            self.status_hint_label.setText("Ctrl+D ★ · Alt+↑/↓")

    def toggle_selected_favorite(self) -> None:
        action = self.current_action()
        if action is None:
            return
        if action.action_id in self._favorite_ids:
            self._favorite_ids.remove(action.action_id)
        else:
            self._favorite_ids.append(action.action_id)
            if len(self._favorite_ids) > 24:
                self._favorite_ids = self._favorite_ids[-24:]
        self.favorites_changed.emit(list(self._favorite_ids))
        self._populate(self.search_input.text(), preserve_action_id=action.action_id)

    def move_selected_favorite(self, delta: int) -> None:
        action = self.current_action()
        if action is None or action.action_id not in self._favorite_ids:
            return
        idx = self._favorite_ids.index(action.action_id)
        new_idx = idx + int(delta)
        if new_idx < 0 or new_idx >= len(self._favorite_ids):
            return
        self._favorite_ids[idx], self._favorite_ids[new_idx] = (
            self._favorite_ids[new_idx],
            self._favorite_ids[idx],
        )
        self.favorites_changed.emit(list(self._favorite_ids))
        self._populate(self.search_input.text(), preserve_action_id=action.action_id)

    def _on_item_clicked(self, item: QListWidgetItem | None = None) -> None:
        action = self.current_action()
        if action is not None and action.is_destructive:
            # Destructive actions select on single-click and require explicit Enter / double-click / Run button.
            return
        self._run_selected(item, explicit=True)

    def _on_item_activated(self, item: QListWidgetItem | None = None) -> None:
        self._run_selected(item, explicit=True)

    def _run_selected(
        self,
        _item: QListWidgetItem | None = None,
        *,
        explicit: bool = True,
    ) -> None:
        if not explicit:
            return
        row = self.results_list.currentRow()
        if row < 0 or row >= len(self._filtered):
            return
        action = self._filtered[row]
        if not action.available:
            reason = action.unavailable_reason or tr("palette.unavailable_badge")
            self.status_hint_label.setText(tr("palette.unavailable_fmt", reason=reason))
            return
        self.accept()
        action.callback()
