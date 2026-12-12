"""Native, bounded island timeline. Takes only display projections, never sessions or log files."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from PyQt6.QtCore import QMimeData, QRect, QSignalBlocker, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QKeyEvent, QMouseEvent, QPainter, QPaintEvent
from PyQt6.QtWidgets import (
    QComboBox, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QPlainTextEdit,
    QPushButton, QStyle, QStyleOptionButton, QStylePainter, QVBoxLayout, QWidget,
)

from app.ui.components.safe_combo import SafeComboBox
from app.ui.i18n import tr


def plain(value: object, limit: int = 200) -> str:
    """Bound already-redacted visible metadata; opaque identities are never fallback captions."""
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())[:limit]


class IslandPanelText(QLabel):
    """Plain metadata may include an entire path, CJK title or other unbroken word."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setWordWrap(True)

    def minimumSizeHint(self) -> QSize:  # noqa: N802
        return QSize(0, self.fontMetrics().height())

    def heightForWidth(self, width: int) -> int:  # noqa: N802
        if 0 < width < super().minimumSizeHint().width():
            flags = Qt.TextFlag.TextWordWrap | Qt.TextFlag.TextWrapAnywhere
            return self.fontMetrics().boundingRect(QRect(0, 0, width, 10000), flags, self.text()).height()
        return super().heightForWidth(width)

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        if self.width() >= super().minimumSizeHint().width():
            super().paintEvent(event)
            return
        painter = QPainter(self)
        painter.setPen(self.palette().windowText().color())
        painter.drawText(self.contentsRect(), Qt.TextFlag.TextWordWrap | Qt.TextFlag.TextWrapAnywhere, self.text())
        painter.end()


class SessionSelectButton(QPushButton):
    """A single keyboard/mouse target for its full native row, including status and caption."""
    def paintEvent(self, event: QPaintEvent | None) -> None:  # noqa: N802
        option = QStyleOptionButton()
        self.initStyleOption(option)
        option.text = ""  # The three child labels lay out the same accessible content.
        painter = QStylePainter(self)
        painter.drawControl(QStyle.ControlElement.CE_PushButton, option)

    def sizeHint(self) -> QSize:  # noqa: N802
        layout = self.layout()
        return layout.sizeHint() if layout is not None else super().sizeHint()

    def minimumSizeHint(self) -> QSize:  # noqa: N802
        return QSize(0, self.sizeHint().height())

    def keyPressEvent(self, event: QKeyEvent | None) -> None:  # noqa: N802
        if event and event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            if not event.isAutoRepeat():
                self.click()
            event.accept()
            return
        super().keyPressEvent(event)


class IslandSearchEdit(QLineEdit):
    edit_requested = pyqtSignal(arguments=[])

    def mousePressEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event and event.button() == Qt.MouseButton.LeftButton:
            self.edit_requested.emit()
        super().mousePressEvent(event)


class IslandPromptEdit(QPlainTextEdit):
    """Local plain-text draft. Only an explicit Ctrl+Enter or the send button submits."""
    edit_requested = pyqtSignal(arguments=[])
    submit_requested = pyqtSignal(arguments=[])
    limit_reached = pyqtSignal(arguments=[])
    LIMIT = 16000

    def __init__(self) -> None:
        super().__init__()
        self.setInputMethodHints(Qt.InputMethodHint.ImhSensitiveData | Qt.InputMethodHint.ImhNoPredictiveText)
        self.setUndoRedoEnabled(False)  # Undo must not cross sessions.
        self.setTabChangesFocus(True)
        self.setAcceptDrops(False)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

    def mousePressEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event and event.button() == Qt.MouseButton.LeftButton:
            self.edit_requested.emit()
        super().mousePressEvent(event)

    def keyPressEvent(self, event: QKeyEvent | None) -> None:  # noqa: N802
        if event and event.modifiers() == Qt.KeyboardModifier.ControlModifier and event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            if not event.isAutoRepeat():
                self.submit_requested.emit()
            event.accept()
            return
        super().keyPressEvent(event)

    def insertFromMimeData(self, source: QMimeData | None) -> None:  # noqa: N802
        if source is None:
            return
        cursor = self.textCursor()
        length = len(self.toPlainText()) - len(cursor.selectedText()) + len(source.text())
        if length > self.LIMIT:
            self.limit_reached.emit()
            return
        super().insertFromMimeData(source)


class IslandTimeline(QWidget):
    """Filter by a stable opaque source/session key. Row activation stays here, including Enter."""

    changed = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._rows: list[dict[str, Any]] | None = []
        self._open_id = ""
        self._forced_scope: tuple[str, str] = ("", "")
        col = QVBoxLayout(self)
        col.setContentsMargins(2, 2, 2, 2)
        col.setSpacing(6)
        bar = QHBoxLayout()
        self.caption = QLabel()
        self.combo = SafeComboBox()
        self.combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.combo.setMinimumContentsLength(8)
        self.caption.setBuddy(self.combo)
        bar.addWidget(self.caption)
        bar.addWidget(self.combo, 1)
        col.addLayout(bar)
        self.items = QListWidget()
        self.items.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.items.setWordWrap(True)
        self.items.itemClicked.connect(self.open_item)
        self.items.itemActivated.connect(self.open_item)
        col.addWidget(self.items)
        self.empty = QLabel()
        self.empty.setWordWrap(True)
        col.addWidget(self.empty)
        self.detail = IslandPanelText()
        self.detail.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        col.addWidget(self.detail)
        self.combo.currentIndexChanged.connect(self._filter_changed)
        self.retranslate()

    def retranslate(self) -> None:
        self.caption.setText(tr("island.workspace.filter"))
        self.combo.setAccessibleName(self.caption.text())
        self.items.setAccessibleName(tr("island.workspace.history_label"))
        self._rebuild()

    def set_rows(self, rows: list[dict[str, Any]] | None) -> None:
        if rows == self._rows:
            return
        self._rows = rows
        self._rebuild()

    @staticmethod
    def _key(row: dict[str, Any]) -> str:
        return str(row.get("session_key") or row.get("source_key") or "")

    @staticmethod
    def _key_label(row: dict[str, Any]) -> str:
        return " · ".join(filter(None, (plain(row.get("source_label"), 72), plain(row.get("session_label"), 84))))

    def select_scope(self, key: str = "", label: str = "") -> None:
        self._open_id = ""
        self._forced_scope = (key, label)
        self._rebuild(key)

    def _rebuild(self, chosen: str | None = None) -> None:
        if chosen is None:
            chosen = str(self.combo.currentData() or "")
        opts = {"": tr("island.workspace.all")}
        if self._forced_scope[0]:
            opts[self._forced_scope[0]] = self._forced_scope[1] or tr("island.workspace.filter_session")
        for row in self._rows or ():
            key, caption = self._key(row), self._key_label(row)
            if key and caption:
                opts.setdefault(key, caption)
        with QSignalBlocker(self.combo):
            self.combo.clear()
            for key, label in opts.items():
                self.combo.addItem(label, key)
            self.combo.setCurrentIndex(max(0, self.combo.findData(chosen)))
        self._paint_rows()

    def _filter_changed(self) -> None:
        self._open_id = ""
        self._paint_rows()

    def _paint_rows(self) -> None:
        scope = str(self.combo.currentData() or "")
        rows = [r for r in self._rows or () if not scope or self._key(r) == scope]
        current = self.items.currentItem()
        selected = current.data(Qt.ItemDataRole.UserRole) if current else self._open_id
        self.items.clear()
        self.detail.clear()
        self.detail.hide()
        valid: set[str] = set()
        for row in rows:
            key = row.get("event_id")
            if not isinstance(key, str) or not key or key in valid:
                continue
            title = plain(row.get("title"))
            if not title:
                continue
            valid.add(key)
            ts = row.get("occurred_at")
            when = ""
            if isinstance(ts, (int, float)) and not isinstance(ts, bool) and ts > 0:
                try:
                    when = datetime.fromtimestamp(ts).strftime("%H:%M")
                except (OverflowError, OSError, ValueError):
                    pass
            elif isinstance(ts, str):
                try:
                    when = datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone().strftime("%H:%M")
                except (ValueError, OSError, OverflowError):
                    pass
            label = " · ".join(filter(None, (when, title, self._key_label(row))))
            item = QListWidgetItem(label, self.items)
            item.setData(Qt.ItemDataRole.UserRole, key)
            item.setData(Qt.ItemDataRole.AccessibleTextRole, label)
            if selected == key:
                self.items.setCurrentItem(item)
            if self._open_id == key:
                self._show_detail(row)
        if self._open_id not in valid:
            self._open_id = ""
        count = self.items.count()
        self.items.setVisible(bool(count))
        self.items.setMinimumHeight(max(34, min(5, count) * max(24, self.items.fontMetrics().height() + 7) + 4))
        self.items.setMaximumHeight(self.items.minimumHeight())
        self.empty.setText(tr("island.workspace.no_matches" if scope else "island.workspace.no_events"))
        self.empty.setVisible(not count)
        self.changed.emit()

    def _show_detail(self, row: dict[str, Any]) -> None:
        pieces = (plain(row.get("title")), self._key_label(row), plain(row.get("summary"), 260))
        self.detail.setText("\n".join(dict.fromkeys(v for v in pieces if v)))
        self.detail.show()

    def open_item(self, item: QListWidgetItem) -> None:
        key = item.data(Qt.ItemDataRole.UserRole)
        row = next((r for r in self._rows or () if r.get("event_id") == key), None)
        if row is not None:
            self._open_id = key
            self._show_detail(row)
            self.changed.emit()

    def back(self) -> bool:
        if not self._open_id:
            return False
        self._open_id = ""
        self.detail.hide()
        self.items.setFocus(Qt.FocusReason.OtherFocusReason)
        self.changed.emit()
        return True
