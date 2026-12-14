"""Unified Activity Center + Notification Center and opt-in Agent Hook Snippets dialog (LH-03, LH-05).

Design & privacy guarantees:
- Reuses ``LiveHubStore`` and read-only ``TaskManager`` SQLite queries without creating duplicate
  task/log stores or saving secrets, arguments, full outputs, prompts, or screenshots.
- Separates ``Activity`` and ``Notifications`` tabs cleanly with category, state, time, unread,
  and search filters, unread counters, mark read / mark all read, clear, and direct source jump.
"""
from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import sqlite3
from typing import Any

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from app.config import ISLAND_EVENT_CATEGORIES
from app.core.redaction import SecretRedactor
from app.ui import theme
from app.ui.components.cards import Badge, EmptyState
from app.ui.components.extension_ui_renderer import copy_text_to_clipboard
from app.ui.components.modal_shell import ModalFooter, ModalHeaderBar, ModalSegmentBar
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.silent_dialog import SilentDialog
from app.ui.dynamic_island import format_factual_duration
from app.ui.i18n import i18n, tr
from app.ui.live_hub_model import LiveHubFeedItem, LiveHubStore, sanitize_and_truncate


def read_recent_task_store_items(
    tasks_db_path: Path | None,
    *,
    limit: int = 50,
    redactor: SecretRedactor | None = None,
) -> list[LiveHubFeedItem]:
    """Read recent TaskManager tasks read-only without mutating SQLite or exposing arguments/outputs."""
    if tasks_db_path is None or not tasks_db_path.is_file():
        return []
    out: list[LiveHubFeedItem] = []
    conn: sqlite3.Connection | None = None
    try:
        uri = f"file:{tasks_db_path.as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        conn.row_factory = sqlite3.Row
        cur = conn.execute(
            "SELECT task_id, tool_name, client_id, status, created_at, started_at, finished_at, error_message "
            "FROM tasks ORDER BY created_at DESC LIMIT ?",
            (max(1, min(100, int(limit))),),
        )
        for row in cur.fetchall():
            tid = str(row["task_id"] or "").strip()
            if not tid:
                continue
            tool = str(row["tool_name"] or "task").strip()
            raw_st = str(row["status"] or "completed").strip().lower()
            if raw_st in ("running", "queued", "claiming"):
                state = "background_task"
                sev = "info"
            elif raw_st in ("failed", "error", "timeout"):
                state = "error"
                sev = "error"
            else:
                state = "completed"
                sev = "ok"
            created = float(row["created_at"] or 0.0)
            started = float(row["started_at"] or 0.0)
            finished = float(row["finished_at"] or 0.0)
            dur_ms: int | None = None
            if started > 0 and finished >= started:
                dur_ms = int((finished - started) * 1000)
            err_txt, err_tr = sanitize_and_truncate(row["error_message"] or "", max_len=140, redactor=redactor)
            actor, _ = sanitize_and_truncate(row["client_id"] or "local", max_len=48, redactor=redactor)
            summary = err_txt if err_txt else f"{raw_st} · {actor}"
            out.append(
                LiveHubFeedItem(
                    item_id=f"tsk:{tid}",
                    event_id=f"task:{tid}",
                    category="tasks",
                    severity=sev,
                    state=state,
                    source="task_manager",
                    title=f"{tool} ({tid[:12]})",
                    summary=summary,
                    preview_truncated=err_tr,
                    timestamp=finished or started or created,
                    duration_ms=dur_ms,
                    nav_page_id="tasks",
                    open_params={"task_id": tid},
                    read=True,
                    is_notification=False,
                )
            )
    except (sqlite3.Error, OSError, ValueError):
        return []
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
    return out


class _FeedRowCard(QFrame):
    """Compact flat list row inside Activity & Notification Center."""

    open_clicked = pyqtSignal(str, dict)
    mark_read_clicked = pyqtSignal(str)

    def __init__(self, item: LiveHubFeedItem, *, show_mark_read: bool, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self._item = item
        lang = i18n.language

        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 8, 12, 8)
        lay.setSpacing(4)

        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.setSpacing(8)

        if show_mark_read and not item.read:
            dot = QLabel("●", self)
            dot.setStyleSheet(f"color: {theme.OK}; font-size: 11px;")
            top.addWidget(dot, 0)

        title_lbl = QLabel(item.localized_title(lang), self)
        title_lbl.setObjectName("FieldLabel")
        title_lbl.setTextFormat(Qt.TextFormat.PlainText)
        title_lbl.setWordWrap(True)
        top.addWidget(title_lbl, 1)

        tone_map = {"ok": "ok", "warn": "warn", "error": "err", "info": "neutral"}
        top.addWidget(Badge(item.source, tone_map.get(item.severity, "neutral")), 0)

        if item.preview_truncated:
            top.addWidget(Badge(tr("island.hub.truncated"), "neutral"), 0)

        dur_txt = format_factual_duration(duration_ms=item.duration_ms)
        ts_txt = datetime.fromtimestamp(item.timestamp).strftime("%H:%M:%S") if item.timestamp > 0 else ""
        meta_parts = [p for p in (dur_txt, ts_txt) if p]
        if meta_parts:
            ts_lbl = QLabel(" · ".join(meta_parts), self)
            ts_lbl.setObjectName("Hint")
            top.addWidget(ts_lbl, 0)
        lay.addLayout(top)

        body_txt = item.localized_summary(lang)
        if item.result_preview and item.result_preview != body_txt:
            body_txt = f"{body_txt} — {item.result_preview}" if body_txt else item.result_preview
        if body_txt:
            sum_lbl = QLabel(body_txt, self)
            sum_lbl.setObjectName("ServiceDetail")
            sum_lbl.setTextFormat(Qt.TextFormat.PlainText)
            sum_lbl.setWordWrap(True)
            lay.addWidget(sum_lbl)

        btn_row = QHBoxLayout()
        btn_row.setContentsMargins(0, 2, 0, 0)
        btn_row.setSpacing(6)
        btn_row.addStretch(1)
        if show_mark_read and not item.read:
            read_btn = QPushButton(tr("center.btn.mark_read"), self)
            read_btn.setObjectName("Ghost")
            read_btn.setFixedHeight(24)
            read_btn.clicked.connect(lambda _c=False, iid=item.item_id: self.mark_read_clicked.emit(iid))
            btn_row.addWidget(read_btn)
        if item.nav_page_id:
            open_btn = QPushButton(tr("center.btn.open_source"), self)
            open_btn.setObjectName("Secondary")
            open_btn.setFixedHeight(24)
            open_btn.clicked.connect(
                lambda _c=False, pid=item.nav_page_id, prm=dict(item.open_params): self.open_clicked.emit(pid, prm)
            )
            btn_row.addWidget(open_btn)
        if btn_row.count() > 1:
            lay.addLayout(btn_row)


class ActivityCenterDialog(SilentDialog):
    """Unified Activity & Notification Center modal dialog (LH-05)."""

    navigate_requested = pyqtSignal(str, dict)

    def __init__(
        self,
        store: LiveHubStore,
        *,
        tasks_db_path: Path | None = None,
        redactor: SecretRedactor | None = None,
        initial_tab: str = "activity",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._store = store
        self._tasks_db_path = tasks_db_path
        self._redactor = redactor or SecretRedactor()
        self._current_tab = "notifications" if initial_tab == "notifications" else "activity"
        self._external_tasks = read_recent_task_store_items(tasks_db_path, limit=40, redactor=self._redactor)

        self.setWindowTitle(tr("center.title"))
        bounds = self.content_bounds()
        self.setMinimumSize(min(660, bounds.width()), min(500, bounds.height()))
        self.resize(720, 560)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(10)

        self.header = ModalHeaderBar(
            icon_name="activity",
            title=tr("center.title"),
            subtitle=tr("center.subtitle"),
            parent=self,
        )
        root.addWidget(self.header)

        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        top_bar.setSpacing(8)
        self.segments = ModalSegmentBar(
            (
                ("activity", tr("center.tab.activity")),
                ("notifications", self._notif_tab_title()),
            ),
            parent=self,
        )
        self.segments.set_current(self._current_tab, emit=False)
        self.segments.changed.connect(self._on_tab_changed)
        top_bar.addWidget(self.segments)
        top_bar.addStretch(1)

        self.mark_all_btn = QPushButton(tr("center.btn.mark_all_read"), self)
        self.mark_all_btn.setObjectName("Secondary")
        self.mark_all_btn.setFixedHeight(28)
        self.mark_all_btn.clicked.connect(self._on_mark_all_read)
        top_bar.addWidget(self.mark_all_btn)

        self.clear_btn = QPushButton(tr("center.btn.clear"), self)
        self.clear_btn.setObjectName("Ghost")
        self.clear_btn.setFixedHeight(28)
        self.clear_btn.clicked.connect(self._on_clear_clicked)
        top_bar.addWidget(self.clear_btn)
        root.addLayout(top_bar)

        search_row = QHBoxLayout()
        self.search_input = QLineEdit(self)
        self.search_input.setObjectName("UiInput")
        self.search_input.setPlaceholderText(tr("center.search_placeholder"))
        self.search_input.textChanged.connect(lambda _t: self.refresh_view())
        search_row.addWidget(self.search_input, 1)
        root.addLayout(search_row)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(6)

        self.cat_combo = SafeComboBox(self)
        self.cat_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.cat_combo.setMinimumContentsLength(10)
        self.cat_combo.addItem(tr("center.filter.cat_all"), "all")
        for cat in ISLAND_EVENT_CATEGORIES:
            self.cat_combo.addItem(tr(f"settings.island.cat.{cat}"), cat)
        self.cat_combo.currentIndexChanged.connect(lambda _i: self.refresh_view())
        filter_row.addWidget(self.cat_combo)

        self.state_combo = SafeComboBox(self)
        self.state_combo.addItem(tr("center.filter.state_all"), "all")
        self.state_combo.addItem(tr("center.filter.state_active"), "active")
        self.state_combo.addItem(tr("center.filter.state_completed"), "completed")
        self.state_combo.addItem(tr("center.filter.state_error"), "error")
        self.state_combo.currentIndexChanged.connect(lambda _i: self.refresh_view())
        filter_row.addWidget(self.state_combo)

        self.time_combo = SafeComboBox(self)
        self.time_combo.addItem(tr("center.filter.time_all"), 0)
        self.time_combo.addItem(tr("center.filter.time_1h"), 3600)
        self.time_combo.addItem(tr("center.filter.time_24h"), 86400)
        self.time_combo.currentIndexChanged.connect(lambda _i: self.refresh_view())
        filter_row.addWidget(self.time_combo)

        self.unread_chk = QCheckBox(tr("center.filter.unread_only"), self)
        self.unread_chk.toggled.connect(lambda _v: self.refresh_view())
        search_row.addWidget(self.unread_chk)
        root.addLayout(filter_row)

        self.scroll = QScrollArea(self)
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.list_host = QWidget(self.scroll)
        self.list_layout = QVBoxLayout(self.list_host)
        self.list_layout.setContentsMargins(0, 2, 4, 4)
        self.list_layout.setSpacing(6)
        self.scroll.setWidget(self.list_host)
        root.addWidget(self.scroll, 1)

        footer = ModalFooter(primary_text=tr("ext.host.close"), parent=self)
        footer.cancel_btn.hide()
        footer.primary_btn.clicked.connect(self.accept)
        root.addWidget(footer)

        self._store.feed_changed.connect(self.refresh_view)
        self.refresh_view()

    def _notif_tab_title(self) -> str:
        unread = self._store.unread_count()
        if unread > 0:
            return tr("center.tab.notifications_unread", count=unread)
        return tr("center.tab.notifications")

    def _on_tab_changed(self, tab_id: str) -> None:
        self._current_tab = tab_id
        self.refresh_view()

    def _on_mark_all_read(self) -> None:
        self._store.mark_all_read()

    def _on_clear_clicked(self) -> None:
        if self._current_tab == "notifications":
            self._store.clear_notifications()
        else:
            self._store.clear_activity()

    def _on_open_source(self, page_id: str, params: dict[str, Any]) -> None:
        self.accept()
        self.navigate_requested.emit(page_id, dict(params or {}))

    def refresh_view(self) -> None:
        is_notif = self._current_tab == "notifications"
        self.unread_chk.setVisible(is_notif)
        self.mark_all_btn.setVisible(is_notif)
        self.mark_all_btn.setEnabled(self._store.unread_count() > 0)
        notif_btn = self.segments.button("notifications")
        if notif_btn is not None:
            notif_btn.setText(self._notif_tab_title())

        while self.list_layout.count():
            li = self.list_layout.takeAt(0)
            w = li.widget() if li is not None else None
            if w is not None:
                w.hide()
                w.deleteLater()

        cat = str(self.cat_combo.currentData() or "all")
        st = str(self.state_combo.currentData() or "all")
        since = float(self.time_combo.currentData() or 0)
        needle = self.search_input.text()
        lang = i18n.language

        if is_notif:
            items = self._store.query_notifications(
                category=cat,
                severity=st,
                unread_only=self.unread_chk.isChecked(),
                since_seconds=since,
                search=needle,
                lang=lang,
            )
        else:
            items = self._store.query_activity(
                external_tasks=self._external_tasks,
                category=cat,
                state_filter=st,
                since_seconds=since,
                search=needle,
                lang=lang,
            )

        if not items:
            empty = EmptyState(
                icon_name="bell" if is_notif else "activity",
                title=tr("center.empty_notifications" if is_notif else "center.empty_activity"),
                description="",
            )
            self.list_layout.addWidget(empty)
            self.list_layout.addStretch(1)
            return

        for rec in items[:80]:
            card = _FeedRowCard(rec, show_mark_read=is_notif, parent=self.list_host)
            card.open_clicked.connect(self._on_open_source)
            card.mark_read_clicked.connect(self._store.mark_read)
            self.list_layout.addWidget(card)
        self.list_layout.addStretch(1)


def build_agent_hook_snippets(*, server_port: int, hook_token: str = "") -> dict[str, str]:
    """Generate read-only official hook configuration examples without touching external user files."""
    tok_placeholder = hook_token.strip() if hook_token.strip() else "<ACTIVITY_HOOK_TOKEN>"
    endpoint = f"http://127.0.0.1:{int(server_port)}/api/v1/activity/agent-hook"
    ps_post = (
        f"powershell -NoProfile -Command \"$b=[Console]::In.ReadToEnd(); "
        f"Invoke-RestMethod -Method Post -Uri '{endpoint}' "
        f"-Headers @{{Authorization='Bearer {tok_placeholder}'}} -ContentType 'application/json' -Body $b\""
    )
    claude_cfg = json.dumps(
        {
            "hooks": {
                "PreToolUse": [{"hooks": [{"type": "command", "command": ps_post}]}],
                "PostToolUse": [{"hooks": [{"type": "command", "command": ps_post}]}],
                "Stop": [{"hooks": [{"type": "command", "command": ps_post}]}],
            }
        },
        indent=2,
    )
    agy_cfg = json.dumps(
        {
            "hooks": {
                "PreToolUse": [{"type": "command", "command": ps_post}],
                "PostToolUse": [{"type": "command", "command": ps_post}],
                "Stop": [{"type": "command", "command": ps_post}],
            }
        },
        indent=2,
    )
    codex_cfg = (
        f"# ~/.codex/config.toml (VERIFIED: agent-turn-complete notify only)\n"
        f"notify = [\"powershell\", \"-NoProfile\", \"-Command\", "
        f"\"Invoke-RestMethod -Method Post -Uri '{endpoint}' "
        f"-Headers @{{Authorization='Bearer {tok_placeholder}'}} "
        f"-ContentType 'application/json' -Body $args[0]\"]\n"
    )
    return {
        "claude_code": claude_cfg,
        "antigravity": agy_cfg,
        "codex": codex_cfg,
    }


class AgentHookSetupDialog(SilentDialog):
    """Explicit owner-only read-only viewer for official AI-agent lifecycle hook snippets (LH-03)."""

    def __init__(
        self,
        *,
        server_port: int,
        hook_token: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("settings.island.hooks_dialog_title"))
        self.setMinimumSize(600, 440)
        self._snippets = build_agent_hook_snippets(server_port=server_port, hook_token=hook_token)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(10)

        root.addWidget(
            ModalHeaderBar(
                icon_name="bot",
                title=tr("settings.island.hooks_dialog_title"),
                subtitle=tr("settings.island.hooks_dialog_subtitle"),
                parent=self,
            )
        )

        self.segments = ModalSegmentBar(
            (
                ("claude_code", "Claude Code (VERIFIED)"),
                ("antigravity", "Antigravity (VERIFIED)"),
                ("codex", "Codex notify (VERIFIED)"),
            ),
            parent=self,
        )
        self.segments.changed.connect(self._show_agent_snippet)
        root.addWidget(self.segments)

        self.viewer = QPlainTextEdit(self)
        self.viewer.setObjectName("ConsoleLog")
        self.viewer.setReadOnly(True)
        root.addWidget(self.viewer, 1)

        footer = ModalFooter(primary_text=tr("ext.host.close"), parent=self)
        footer.cancel_btn.setText(tr("conn.recovery.copy"))
        footer.cancel_btn.disconnect()
        footer.cancel_btn.clicked.connect(lambda: copy_text_to_clipboard(self.viewer.toPlainText()))
        footer.primary_btn.clicked.connect(self.accept)
        root.addWidget(footer)

        self._show_agent_snippet("claude_code")

    def _show_agent_snippet(self, key: str) -> None:
        self.viewer.setPlainText(self._snippets.get(key, ""))
