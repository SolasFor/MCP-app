"""Read-only Island attention lane. Only fixed, local display projections reach the list."""
from __future__ import annotations

from collections.abc import Container, Iterable
from dataclasses import dataclass
import re
from typing import Any

from PyQt6.QtCore import QSignalBlocker, QTimer, Qt, pyqtSignal
from PyQt6.QtGui import QShowEvent
from PyQt6.QtWidgets import QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QVBoxLayout, QWidget

from app.ui import theme
from app.ui.components.island_workspace import IslandPanelText, SessionSelectButton, event_clock
from app.ui.i18n import tr
from backend.activity_bus import ActivityEvent


def is_native_task(event: ActivityEvent) -> bool:
    return event.category == "tasks" and event.source in ("task_manager", "local:task")


class AttentionIndex:
    """Only ephemeral ordinals and counters. The controller still owns the events and all actions."""

    def __init__(self) -> None:
        self._next_number = 1
        self._tasks: dict[tuple[str, str], int] = {}
        self._active_ids: set[str] = set()
        self._repeats: dict[str, tuple[float, int]] = {}
        self.waiting: tuple[tuple[int, float], ...] = ()

    def sync(self, active: list[ActivityEvent], recent: list[ActivityEvent], handlers: Container[str]) -> None:
        self.waiting = tuple((ev.seq, ev.updated_at) for ev in active if ev.state == "awaiting_confirmation"
                             and ev.source == "local:owner_auth" and ev.event_id in handlers)
        self._active_ids = {ev.event_id for ev in active if ev.category in ("tasks", "mcp_tools")}
        tasks = {}
        for event in (*active, *reversed(recent)):
            if not is_native_task(event):
                continue
            key = (event.source, event.event_id)
            if key not in self._tasks:
                self._tasks[key] = self._next_number
                self._next_number += 1
            tasks[key] = self._tasks[key]
        self._tasks = tasks

    def number(self, event: ActivityEvent) -> int | None:
        return self._tasks.get((event.source, event.event_id)) if is_native_task(event) else None

    def reference(self, event: ActivityEvent) -> str:
        number = self.number(event)
        return tr("island.attention.task", number=number) if number else ""

    def forget(self, event_id: str) -> None:
        self._repeats.pop(event_id, None)

    def note_terminal(self, event: ActivityEvent, previous: ActivityEvent | None, recent: Iterable[ActivityEvent]) -> None:
        # Never group by similar text, a provider alone, or a shared generic error id.
        self._repeats = {e.event_id: self._repeats[e.event_id] for e in recent if e.event_id in self._repeats}
        if not is_native_task(event) or event.state != "error":
            self.forget(event.event_id)
            return
        count, start = 1, event.updated_at
        if (previous is not None and previous.source == event.source and previous.category == event.category
                and previous.state == "error" and previous.detail == event.detail
                and previous.started_at == event.started_at and event.event_id in self._repeats
                and previous.open_params.get("task_id") == event.open_params.get("task_id")):
            first, seen = self._repeats[event.event_id]
            if 0 <= event.updated_at - first <= 60:
                if previous.seq == event.seq and (event.seq > 0 or previous.updated_at == event.updated_at):
                    return
                count, start = seen + 1, first
        self._repeats[event.event_id] = (start, count)

    def result(self, event: ActivityEvent, row: dict[str, Any], now: float) -> AttentionEntry | None:
        stamp = event.updated_at
        if not (stamp > 0 and 0 <= now - stamp < 600) or event.event_id in self._active_ids:
            return None
        count = 1
        source = row["source_label"]
        if is_native_task(event):
            if event.state == "error":
                note = tr("island.attention.task_error")
                count = self._repeats.get(event.event_id, (0.0, 1))[1]
                if count > 1:
                    note = tr("island.attention.repeat", count=count) + " " + note
            elif event.source == "task_manager" and event.detail == "Task completed":
                note = tr("island.attention.task_ok")
            else:
                return None  # A deliberate cancellation is not an incident.
            source = self.reference(event) or source
            # TasksPage shows this 12-character prefix. Do not derive it from a title or a lone payload id.
            tid = event.open_params.get("task_id")
            if (event.source == "task_manager" and isinstance(tid, str) and re.fullmatch(r"tsk_[0-9a-f]{16}", tid)
                    and event.event_id == "task:" + tid):
                note = tid[:12] + " · " + note
        elif (event.category == "mcp_tools" and event.state == "error" and
              event.source in ("mcp_core", "mcp_gateway", "task_manager", "remote_devices")):
            note = tr("island.attention.call_error")
        else:
            return None
        return AttentionEntry(row["event_id"], source, row["title"], stamp, note,
                              priority=1 if row["is_error"] else 2, duration=row["duration"],
                              count=count, expires=stamp + 600)


@dataclass(frozen=True)
class AttentionEntry:
    key: str
    source: str
    title: str
    stamp: float
    note: str
    priority: int = 1  # Waiting request, failure, recent result.
    duration: str = ""
    count: int = 1
    expires: float = 0.0


class IslandAttention(QWidget):
    """Live requests are not inferred from history; this view cannot authorize anything."""

    changed = pyqtSignal(arguments=[])
    expired = pyqtSignal(arguments=[])

    def __init__(self) -> None:
        super().__init__()
        self._rows: tuple[AttentionEntry, ...] = ()
        self._style_key: tuple[object, ...] = ()
        self._open = ""
        self._expiry = QTimer(self)
        self._expiry.setSingleShot(True)
        self._expiry.setTimerType(Qt.TimerType.PreciseTimer)
        self._expiry.timeout.connect(self.expired.emit)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        self.title = QLabel()
        self.title.setTextFormat(Qt.TextFormat.PlainText)
        self.items = QListWidget()
        self.items.setObjectName("IslandAttention")
        self.items.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.items.setCursor(Qt.CursorShape.PointingHandCursor)
        self.items.setWordWrap(True)
        self.items.itemClicked.connect(self._activate)
        self.items.itemActivated.connect(self._activate)
        self.title.setBuddy(self.items)
        self.completed = SessionSelectButton(self)
        self.completed.setObjectName("IslandRecentTask")
        self.completed.setCursor(Qt.CursorShape.PointingHandCursor)
        line = QHBoxLayout(self.completed)
        line.setContentsMargins(6, 5, 6, 5)
        self.completed_caption = IslandPanelText(self.completed)
        self.completed_caption.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        line.addWidget(self.completed_caption, 1)
        self._completed_key = self._pressed = ""
        self.completed.pressed.connect(lambda: setattr(self, "_pressed", self._completed_key))
        self.completed.clicked.connect(self._activate_completed)
        self.detail = IslandPanelText()
        layout.addWidget(self.title)
        layout.addWidget(self.items)
        layout.addWidget(self.detail)
        layout.addWidget(self.completed)
        self.detail.hide()
        self.hide()

    def set_entries(self, entries: list[AttentionEntry], now: float) -> None:
        entries.sort(key=lambda r: (r.priority, -r.stamp))
        # Only the most recent completion is displayed. A replaced receipt
        # must not keep its details below a different task.
        count = sum(e.priority < 2 for e in entries)
        rows = tuple(entries[:count + 1])
        if rows == self._rows and (self._expiry.isActive() or not any(e.expires for e in rows)):
            return
        self._rows = rows
        self._expiry.stop()
        deadlines = [e.expires for e in rows if e.expires > now]
        if deadlines:
            # One wake, even with six different timestamps. Nothing polls in idle.
            self._expiry.start(int(1000 * (min(deadlines) - now)) + 1)
        title = tr("island.attention.title", count=count) if count else tr("island.attention.recent")
        self.title.setText(title)
        self.items.setVisible(bool(count))
        completed = next((e for e in rows if e.priority == 2), None)
        self._completed_key = completed.key if completed else ""
        label = ""
        if completed:
            label = "  ·  ".join(filter(None, (event_clock(completed.stamp), completed.source, completed.title, completed.duration)))
        self.completed_caption.setText(label)
        self.completed.setAccessibleName(label)
        self.completed.setVisible(bool(completed))
        self.items.setAccessibleName(title)
        selected = self.items.currentItem()
        role = Qt.ItemDataRole.UserRole
        keep = selected.data(role) if selected else ""
        with QSignalBlocker(self.items):
            self.items.clear()
            for entry in rows[:count]:
                text = entry.title + (f" ×{entry.count}" if entry.count > 1 else "")
                caption = "    ".join(filter(None, (event_clock(entry.stamp), entry.source, text)))
                item = QListWidgetItem(caption, self.items)
                item.setData(role, entry.key)
                item.setData(Qt.ItemDataRole.AccessibleTextRole, caption)
                if keep == entry.key:
                    self.items.setCurrentItem(item)
        self._show_detail(self._open)
        self.setVisible(bool(rows))
        if self.isVisible():
            self.sync_style()

    def showEvent(self, event: QShowEvent | None) -> None:  # noqa: N802
        super().showEvent(event)
        self.sync_style()

    def sync_style(self) -> None:
        if not self.isVisible():
            return
        tokens = theme.manager().tokens
        key = (self.items.count(), self.items.font().key(), self.items.logicalDpiY(), tokens.text_strong,
               tokens.control_hover, tokens.focus_ring, tokens.text_muted)
        if self._style_key == key:
            return
        self._style_key = key
        self.title.setFont(theme.role_font("section"))
        self.title.setStyleSheet(f"color:{tokens.text_strong};")
        self.detail.setStyleSheet(f"color:{tokens.text_muted};")
        self.completed_caption.setStyleSheet(f"color:{tokens.text_muted};")
        self.completed.setStyleSheet(
            "QPushButton { background: transparent; border: 1px solid transparent; padding: 0; }"
            f"QPushButton:hover {{ background: {tokens.control_hover}; }}"
            f"QPushButton:focus {{ border-color: {tokens.focus_ring}; }}"
        )
        self.fit_rows()

    def fit_rows(self) -> None:
        height = max(24, self.items.fontMetrics().height() + 8)
        self.items.setFixedHeight(min(3, self.items.count()) * height + 4)

    def _activate(self, item: QListWidgetItem) -> None:
        self._show_detail(item.data(Qt.ItemDataRole.UserRole))
        self.changed.emit()

    def _activate_completed(self) -> None:
        pressed, self._pressed = self._pressed, ""
        if pressed and pressed == self._completed_key:
            self.items.clearSelection()
            self._show_detail("" if self._open == pressed else pressed)
            self.changed.emit()

    def _show_detail(self, key: str) -> None:
        entry = next((e for e in self._rows if e.key == key), None)
        if entry is None:
            self._open = ""
            self.detail.clear()
            self.detail.hide()
            return
        self._open = key
        layout = self.layout()
        if isinstance(layout, QVBoxLayout):
            target = 3 if entry.priority == 2 else 2
            if layout.indexOf(self.detail) != target:
                layout.removeWidget(self.detail)
                layout.insertWidget(target, self.detail)
        parts = (entry.source, event_clock(entry.stamp, full=True), entry.duration)
        self.detail.setText(" · ".join(filter(None, parts)) + "\n" + entry.note)
        self.detail.show()

    def back(self) -> bool:
        if not self._open:
            return False
        self._show_detail("")
        self.changed.emit()
        return True
