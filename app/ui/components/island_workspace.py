"""Native, bounded island timeline. Takes only display projections, never sessions or log files."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from PyQt6.QtCore import QMimeData, QModelIndex, QRect, QSignalBlocker, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QFontMetrics, QKeyEvent, QMouseEvent, QPainter, QPaintEvent, QPen
from PyQt6.QtWidgets import (
    QComboBox, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QPlainTextEdit,
    QPushButton, QSizePolicy, QStyle, QStyledItemDelegate, QStyleOptionButton, QStyleOptionViewItem,
    QStylePainter, QVBoxLayout, QWidget,
)

from app.ui import theme
from app.ui.components.safe_combo import SafeComboBox
from app.ui.i18n import tr
from backend.activity_bus import ActivityEvent


def plain(value: object, limit: int = 200) -> str:
    """Bound already-redacted visible metadata; opaque identities are never fallback captions."""
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())[:limit]


def event_clock(ts: object, *, full: bool = False) -> str:
    """Use local event time, never the current clock as a substitute for missing data."""
    try:
        if isinstance(ts, (int, float)) and not isinstance(ts, bool) and ts > 0:
            observed = datetime.fromtimestamp(ts)
        elif isinstance(ts, str):
            observed = datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone()
        else:
            return ""
    except (ValueError, OSError, OverflowError):
        return ""
    if full:
        return observed.strftime("%d.%m.%Y %H:%M:%S")
    return observed.strftime("%H:%M:%S" if observed.date() == datetime.now().date() else "%d.%m %H:%M:%S")


def terminal_history_row(event: ActivityEvent, duration: str) -> dict[str, Any] | None:
    """The bus uses 'completed' even for cancelled tasks. Match known receipts, never display the payload."""
    cat, source, failure = event.category, event.source, event.state == "error"
    if event.state not in ("completed", "error") or cat not in (
        "tasks", "mcp_tools", "devices", "extensions", "clients", "connections", "notifications",
    ):
        return None  # Agent history comes from the separate session journal.
    label = cat
    title = tr("island.state.error" if failure else "island.state.completed")
    if cat == "tasks":
        cancelled = not failure and (source, event.detail) in (
            ("task_manager", "Task cancelled"), ("local:task", "Cancelled"),
        )
        outcome = "cancelled" if cancelled else "failed" if failure else "ok"
        title = tr("island.workspace.history_task_" + outcome)
    elif cat == "mcp_tools":
        label = {"mcp_gateway": "gateway", "remote_devices": "devices", "task_manager": "tasks",
                 "extensions": "extensions"}.get(source, "extensions" if source.startswith("ext:") else "mcp_tools")
        title = tr("island.workspace.history_call_failed" if failure else "island.workspace.history_call_ok")
    elif cat == "clients" and source == "oauth":
        receipt = {
            ("completed", "MCP session active"): "connected",
            ("completed", "OAuth access approved"): "approved",
            ("error", "OAuth consent denied"): "denied",
        }.get((event.state, event.detail))
        if receipt:
            title = tr("island.workspace.history_client_" + receipt)
    elif cat == "devices" and failure and source == "remote_devices":
        title = tr("island.workspace.history_ssh_failed")
    if label == "mcp_tools":
        caption = "MCP"
    elif label == "notifications":
        caption = tr("island.workspace.history_notification")
    else:
        caption = tr("nav." + label)
    return {
        "event_id": f"m:{cat}:{event.seq}:{event.updated_at}", "source_key": "m:" + label,
        "source_label": caption, "title": title, "occurred_at": event.updated_at,
        "duration": duration, "is_error": failure,
    }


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
class _TimelineFilter(SafeComboBox):
    """Native selection and popup; paint one rounded closed field, not a second arrow button."""

    def closed_caption(self) -> tuple[QRect, str]:
        box = self.rect().adjusted(9, 1, -24, -1)
        fm = self.fontMetrics()
        label = self.currentText()
        if self.currentData() == "" and fm.horizontalAdvance(label) > box.width():
            label = tr("logs.source.all")
        return box, fm.elidedText(label, Qt.TextElideMode.ElideRight, max(0, box.width()))

    def sync_description(self) -> None:
        full = tr("island.workspace.filter") + ": " + self.currentText()
        self.setAccessibleName(full)
        self.setToolTip(full)

    def paintEvent(self, event: QPaintEvent | None) -> None:  # noqa: N802
        p = theme.manager().tokens
        opened = self.is_popup_open()
        focused = self.hasFocus() or opened
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        fill = p.control_pressed if opened else p.control_hover if self.underMouse() else p.surface
        painter.setBrush(QColor(fill))
        painter.setPen(QPen(QColor(p.focus_ring if focused else p.border_strong), 2 if focused else 1))
        painter.drawRoundedRect(self.rect().adjusted(1, 1, -1, -1), 11, 11)
        box, label = self.closed_caption()
        ink = QColor(p.text_strong if self.isEnabled() else p.disabled_text)
        painter.setPen(ink)
        painter.drawText(box, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, label)
        x, y = self.width() - 14, self.height() // 2
        dy = -2 if opened else 2
        painter.setPen(QPen(ink, 1.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.drawLine(x - 4, y - dy, x, y + dy)
        painter.drawLine(x, y + dy, x + 4, y - dy)
        painter.end()




class _ReceiptDelegate(QStyledItemDelegate):
    """Keep each receipt at two lines; reserve time and duration before eliding text."""

    ROLE = int(Qt.ItemDataRole.UserRole) + 1

    @staticmethod
    def height(font: QFont) -> int:
        return QFontMetrics(font).height() * 2 + 12

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:  # noqa: N802
        return QSize(0, self.height(option.font))

    def paint(self, painter: QPainter | None, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        record = index.data(self.ROLE)
        if not painter or not record:
            return
        title, source, stamp, duration, error = record
        p = theme.manager().tokens
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        bounds = option.rect.adjusted(1, 1, -1, -1)
        painter.setClipRect(bounds)
        selected = option.state & QStyle.StateFlag.State_Selected
        focused = option.state & QStyle.StateFlag.State_HasFocus
        if selected or focused or option.state & QStyle.StateFlag.State_MouseOver:
            painter.setBrush(QColor(p.control_pressed if selected else p.control_hover))
            painter.setPen(QPen(QColor(p.focus_ring), 1) if focused else Qt.PenStyle.NoPen)
            painter.drawRoundedRect(bounds, 10, 10)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(p.err if error else p.focus_ring))
        painter.drawEllipse(bounds.left() + 9, bounds.center().y() - 3, 6, 6)
        box = bounds.adjusted(25, 4, -10, -4)
        line = box.height() // 2
        for n, (left, right) in enumerate(((title, stamp), (source, duration))):
            font = QFont(option.font)
            if n == 0:
                font.setWeight(QFont.Weight.DemiBold)
            painter.setFont(font)
            fm = QFontMetrics(font)
            reserved = min(fm.horizontalAdvance(right) + 2, box.width() // 2) if right else 0
            y = box.y() + line * n
            painter.setPen(QColor(p.text_strong if n == 0 else p.text_muted))
            width = max(0, box.width() - (reserved + 10 if reserved else 0))
            painter.drawText(QRect(box.left(), y, width, line), Qt.AlignmentFlag.AlignVCenter,
                             fm.elidedText(left, Qt.TextElideMode.ElideRight, width))
            if reserved:
                painter.setPen(QColor(p.text_muted))
                painter.drawText(QRect(box.right() - reserved, y, reserved, line),
                                 Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                                 fm.elidedText(right, Qt.TextElideMode.ElideLeft, reserved))
        painter.restore()


class IslandTimeline(QWidget):
    """Filter by a stable opaque source/session key. Row activation stays here, including Enter."""

    changed = pyqtSignal()

    def __init__(self, parent: QWidget | None = None, *, header: QHBoxLayout | None = None) -> None:
        super().__init__(parent)
        self._rows: list[dict[str, Any]] | None = []
        self._open_id = ""
        self._forced_scope: tuple[str, str] = ("", "")
        col = QVBoxLayout(self)
        col.setContentsMargins(2, 2, 2, 2)
        col.setSpacing(6)
        self.filters = QWidget()
        bar = QHBoxLayout(self.filters)
        bar.setContentsMargins(0, 0, 0, 0)
        bar.setSpacing(8)
        self.caption = QLabel()
        self.combo = _TimelineFilter()
        self.combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.combo.setMinimumContentsLength(4)
        self.combo.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.combo.setMinimumWidth(88)
        self.caption.setBuddy(self.combo)
        bar.addWidget(self.caption)
        bar.addWidget(self.combo, 1)
        if header is None:
            col.addWidget(self.filters)
        else:
            header.addWidget(self.filters, 1)
        self.items = QListWidget()
        self.items.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.items.setItemDelegate(_ReceiptDelegate(self.items))
        self.items.setUniformItemSizes(True)
        self.items.setVerticalScrollMode(QListWidget.ScrollMode.ScrollPerPixel)
        self.items.setMouseTracking(True)
        self.items.itemClicked.connect(self.open_item)
        self.items.itemActivated.connect(self.open_item)
        col.addWidget(self.items)
        self.empty = IslandPanelText()
        self.empty.setWordWrap(True)
        col.addWidget(self.empty)
        self.detail = IslandPanelText()
        self.detail.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        col.addWidget(self.detail)
        self.combo.currentIndexChanged.connect(self._filter_changed)
        self.retranslate()

    def retranslate(self) -> None:
        self.items.setAccessibleName(tr("island.workspace.history_label"))
        self._rebuild()

    def set_rows(self, rows: list[dict[str, Any]] | None) -> None:
        if rows == self._rows:
            return
        self._rows = rows[:128] if rows else []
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
        opts = {"": tr("island.workspace.all"), "group:errors": tr("island.workspace.history_filter_errors")}
        for row in self._rows or ():
            key, caption = self._key(row), self._key_label(row)
            if key and caption:
                opts.setdefault(key, caption)
        if self._forced_scope[0]:
            opts.setdefault(self._forced_scope[0], self._forced_scope[1] or tr("island.workspace.filter_session"))
        with QSignalBlocker(self.combo):
            self.combo.clear()
            for key, label in opts.items():
                self.combo.addItem(label, key)
                self.combo.setItemData(self.combo.count() - 1, label, Qt.ItemDataRole.ToolTipRole)
            self.combo.setCurrentIndex(max(0, self.combo.findData(chosen)))
        self._paint_rows()

    def _filter_changed(self) -> None:
        self._open_id = ""
        self._paint_rows()

    def _paint_rows(self) -> None:
        self.combo.sync_description()
        scope = str(self.combo.currentData() or "")
        rows = self._rows or []
        if scope == "group:errors":
            rows = [r for r in rows if r.get("is_error") is True]
        elif scope:
            rows = [r for r in rows if self._key(r) == scope]
        current = self.items.currentItem()
        selected = self._open_id or (current.data(Qt.ItemDataRole.UserRole) if current else "")
        restore = self.detail.hasFocus() or self.items.hasFocus()
        self.items.clear()
        valid: set[str] = set()
        for row in rows:
            key = row.get("event_id")
            if not isinstance(key, str) or not key or key in valid:
                continue
            title = plain(row.get("title"))
            if not title:
                continue
            valid.add(key)
            when = event_clock(row.get("occurred_at"))
            subject = " · ".join(filter(None, (self._key_label(row), plain(row.get("reference")))))
            description = " · ".join(filter(None, (title, subject, plain(row.get("duration")))))
            label = "    ".join(filter(None, (when, description)))
            item = QListWidgetItem(label, self.items)
            item.setData(Qt.ItemDataRole.UserRole, key)
            item.setData(Qt.ItemDataRole.AccessibleTextRole, label)
            item.setData(_ReceiptDelegate.ROLE, [title, subject, when, plain(row.get("duration")),
                                                row.get("is_error") is True])
            if selected == key:
                self.items.setCurrentItem(item)
            if self._open_id == key:
                self._show_detail(row)
        if self._open_id not in valid:
            self._open_id = ""
            self.detail.clear()
            self.detail.hide()
        count = self.items.count()
        self.caption.setText(tr("island.history.count", count=count) if count else tr("island.hub.tab.history"))
        self.items.setVisible(bool(count) and not self._open_id)
        self.fit_rows()
        self.empty.setText(tr("island.history.filtered" if scope else "island.history.empty"))
        self.empty.setVisible(not count)
        if restore and not self._open_id:
            (self.items if count else self.combo).setFocus(Qt.FocusReason.OtherFocusReason)
        self.changed.emit()

    def fit_rows(self) -> None:
        visible = min(3, max(1, self.items.count()))
        self.items.setFixedHeight(_ReceiptDelegate.height(self.items.font()) * visible + 4)

    def _show_detail(self, row: dict[str, Any]) -> None:
        stamp = event_clock(row.get("occurred_at"), full=True)
        metadata = " · ".join(filter(None, (stamp or tr("island.history.partial"), self._key_label(row),
                                            plain(row.get("reference")), plain(row.get("duration")))))
        pieces = (plain(row.get("title")), metadata, plain(row.get("summary"), 260))
        self.detail.setText("\n".join(dict.fromkeys(v for v in pieces if v)))
        self.items.hide()
        self.detail.show()

    def open_item(self, item: QListWidgetItem) -> None:
        key = item.data(Qt.ItemDataRole.UserRole)
        row = next((r for r in self._rows or () if r.get("event_id") == key), None)
        if row is not None:
            self._open_id = key
            self.items.setCurrentItem(item)
            self._show_detail(row)
            self.detail.setFocus(Qt.FocusReason.OtherFocusReason)
            self.changed.emit()

    def back(self) -> bool:
        if not self._open_id:
            return False
        self._open_id = ""
        self.detail.clear()
        self.detail.hide()
        self.items.show()
        self.items.setFocus(Qt.FocusReason.OtherFocusReason)
        if current := self.items.currentItem():
            self.items.scrollToItem(current)
        self.changed.emit()
        return True
