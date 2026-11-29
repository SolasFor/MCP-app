"""Tasks Manager page: durable task queue, output streams, artifacts, and Automation Schedules."""
from __future__ import annotations

import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from PyQt6.QtCore import QPoint, Qt, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QFileDialog,
    QHeaderView,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.admin_client import AdminBackendUnavailableError, LocalAdminClient
from app.core.logging_manager import get_logging_manager
from app.core.redaction import SecretRedactor
from app.paths import automation_dir_path, user_data_dir
from app.ui import tokens
from app.ui.automation_tools import ScheduleDialog
from app.ui.components.cards import EmptyState, SectionHeader
from app.ui.components.context_menu import AppContextMenu, MenuActionSpec, make_toolbar_menu_button
from app.ui.components.management_layout import ManagementTabs, management_list, management_split, management_toolbar
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.components.table import DataTable
from app.ui.i18n import tr
from app.ui.pages.base import PageScaffold
from backend.automation.scheduler import AutomationScheduler, ScheduleSpec
from backend.output_stream import OutputSpoolManager
from backend.tasks.models import (
    ALL_STATUSES,
    STATUS_CANCELLED,
    STATUS_FAILED,
    STATUS_INTERRUPTED,
    STATUS_QUEUED,
    STATUS_RUNNING,
    STATUS_SUCCEEDED,
    TERMINAL_STATUSES,
    TaskRecord,
)
from backend.tasks.store import TaskStore


class TasksPage(PageScaffold):
    """GUI view of durable background tasks, output streams, artifacts, and Automation Schedules."""

    task_finished = pyqtSignal(str, str, str)  # task_id, title, status
    status_message = pyqtSignal(str, str)
    _sched_run_completed = pyqtSignal(str, object, str)

    def __init__(
        self,
        *,
        db_path: Path | None = None,
        spool_dir: Path | None = None,
        artifacts_dir: Path | None = None,
        automation_dir: Path | None = None,
        redactor: SecretRedactor | None = None,
        admin_client_provider: Callable[[], LocalAdminClient | None] | None = None,
        backend_running_checker: Callable[[], bool] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(scroll=False, parent=parent)
        self.content.setSpacing(10)
        base_dir = user_data_dir() / "tasks"
        self._db_path = db_path or (base_dir / "tasks.sqlite3")
        self._spool_dir = spool_dir or (base_dir / "spool")
        self._artifacts_dir = artifacts_dir or (base_dir / "artifacts")
        self._automation_dir = Path(automation_dir) if automation_dir else automation_dir_path()
        self._redactor = redactor or SecretRedactor()
        self._admin_client_provider = admin_client_provider
        self._backend_running_checker = backend_running_checker
        # Read/offline-config facade only (executor=None): never executes scheduled tools locally in GUI.
        self.scheduler = AutomationScheduler(self._automation_dir, redactor=self._redactor)

        self._scope = "all"  # all | active | history
        self._records: dict[str, TaskRecord] = {}
        self._row_task_ids: list[str] = []
        self._known_statuses: dict[str, str] = {}
        self._schedules: list[dict[str, Any]] = []
        self._pending_lock = threading.Lock()
        self._pending_threads: set[threading.Thread] = set()
        self._shutting_down = False
        self._sched_run_completed.connect(self._on_sched_run_completed)

        self._build_toolbar()
        list_panel = self._build_collection_tabs()
        self.detail_tabs = ManagementTabs()
        self._build_detail_tabs()
        self.content.addWidget(management_split(list_panel, self.detail_tabs), 1)

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(1500)
        self._poll_timer.timeout.connect(self._on_poll)
        self._poll_timer.start()

        self.retranslate()
        self.reload()

    def _build_toolbar(self) -> None:
        self._scope_group = QButtonGroup(self)
        self._scope_group.setExclusive(True)
        self.scope_all_btn = self._make_scope_btn("all")
        self.scope_active_btn = self._make_scope_btn("active")
        self.scope_history_btn = self._make_scope_btn("history")
        self.scope_all_btn.setChecked(True)

        self.status_combo = SafeComboBox()
        self.status_combo.addItem("", "")
        for st in (
            STATUS_QUEUED,
            STATUS_RUNNING,
            STATUS_SUCCEEDED,
            STATUS_FAILED,
            STATUS_CANCELLED,
            STATUS_INTERRUPTED,
        ):
            self.status_combo.addItem(st, st)
        self.status_combo.currentIndexChanged.connect(lambda *_: self._reload_tasks())

        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("UiInput")
        self.search_edit.textChanged.connect(self._apply_search_filter)

        self.add_sched_btn = self._make_action_btn(self.open_add_schedule_dialog, obj="Accent")
        self.refresh_btn = self._make_action_btn(self.reload, obj="Ghost")
        self.list_menu_btn = make_toolbar_menu_button(parent=self)
        self.list_menu_btn.clicked.connect(self._open_list_menu)
        self.content.addWidget(
            management_toolbar(
                self.search_edit,
                (
                    self.scope_all_btn,
                    self.scope_active_btn,
                    self.scope_history_btn,
                    self.add_sched_btn,
                    self.refresh_btn,
                    self.list_menu_btn,
                ),
                filters=(self.status_combo,),
            )
        )

    def _build_collection_tabs(self) -> ManagementTabs:
        self.collection_tabs = ManagementTabs()

        self.table_card = QWidget()
        table_lay = QVBoxLayout(self.table_card)
        table_lay.setContentsMargins(0, 0, 0, 0)
        table_lay.setSpacing(0)
        self.table = DataTable(["", "", "", "", "", "", "", "", ""])
        self.table.setMinimumHeight(130)
        self.table.set_row_menu_provider(self._build_row_menu)
        self.table.itemSelectionChanged.connect(self._on_selected)
        table_lay.addWidget(self.table, 1)
        self.empty_state = EmptyState("tasks")
        self.collection_tabs.add_section(
            management_list(self.table_card, self.empty_state),
            "tasks.tab.queue",
        )

        self.schedules_table_card = QWidget()
        sched_lay = QVBoxLayout(self.schedules_table_card)
        sched_lay.setContentsMargins(0, 0, 0, 0)
        sched_lay.setSpacing(0)
        self.schedules_table = DataTable(["", "", "", "", "", "", ""])
        self.schedules_table.setMinimumHeight(130)
        self.schedules_table.set_row_menu_provider(self._build_schedule_menu)
        sched_lay.addWidget(self.schedules_table, 1)
        self.schedules_empty_state = EmptyState("automation")
        self.collection_tabs.add_section(
            management_list(self.schedules_table_card, self.schedules_empty_state),
            "automation.tab.schedules",
        )
        return self.collection_tabs

    def _build_detail_tabs(self) -> None:
        logs_pane = QWidget()
        logs_lay = QVBoxLayout(logs_pane)
        logs_lay.setContentsMargins(10, 10, 10, 10)
        logs_lay.setSpacing(6)
        self.logs_header = SectionHeader()
        self.stream_combo = SafeComboBox()
        self.stream_combo.addItem("stdout", "stdout")
        self.stream_combo.addItem("stderr", "stderr")
        self.stream_combo.currentIndexChanged.connect(lambda *_: self._refresh_details())
        self.logs_header.right_box.addWidget(self.stream_combo)
        logs_lay.addWidget(self.logs_header)
        self.logs_view = QPlainTextEdit()
        self.logs_view.setObjectName("ConsoleLog")
        self.logs_view.setReadOnly(True)
        logs_lay.addWidget(self.logs_view, 1)
        self.detail_tabs.add_section(logs_pane, "tasks.details.output_title", self.logs_header, controls=True)

        art_pane = QWidget()
        art_lay = QVBoxLayout(art_pane)
        art_lay.setContentsMargins(10, 10, 10, 10)
        art_lay.setSpacing(6)
        self.art_header = SectionHeader()
        self.artifact_combo = SafeComboBox()
        self.artifact_combo.currentIndexChanged.connect(lambda *_: self._refresh_artifact_preview())
        self.art_header.right_box.addWidget(self.artifact_combo)
        art_lay.addWidget(self.art_header)
        self.artifact_view = QPlainTextEdit()
        self.artifact_view.setObjectName("ConsoleLog")
        self.artifact_view.setReadOnly(True)
        art_lay.addWidget(self.artifact_view, 1)
        self.detail_tabs.add_section(art_pane, "tasks.details.artifacts_title", self.art_header, controls=True)

        hist_pane = QWidget()
        hist_lay = QVBoxLayout(hist_pane)
        hist_lay.setContentsMargins(10, 10, 10, 10)
        hist_lay.setSpacing(6)
        self.sched_hist_header = SectionHeader()
        hist_lay.addWidget(self.sched_hist_header)
        self.history_view = QPlainTextEdit()
        self.history_view.setObjectName("ConsoleLog")
        self.history_view.setReadOnly(True)
        hist_lay.addWidget(self.history_view, 1)
        self.detail_tabs.add_section(hist_pane, "automation.sched.history_title", self.sched_hist_header)

    def _apply_search_filter(self, query: str) -> None:
        self.table.filter_rows(query)
        self.schedules_table.filter_rows(query)

    def _make_scope_btn(self, scope: str) -> QPushButton:
        btn = QPushButton()
        btn.setCheckable(True)
        btn.setProperty("seg", True)
        btn.clicked.connect(lambda _c=False, s=scope: self._set_scope(s))
        self._scope_group.addButton(btn)
        return btn

    def _make_action_btn(self, slot, obj: str | None = None) -> QPushButton:  # noqa: ANN001
        btn = QPushButton()
        if obj:
            btn.setObjectName(obj)
        btn.clicked.connect(slot)
        return btn

    def _set_scope(self, scope: str) -> None:
        self._scope = scope
        self.collection_tabs.setCurrentIndex(0)
        self._reload_tasks()

    def set_paths(
        self,
        *,
        db_path: Path,
        spool_dir: Path,
        artifacts_dir: Path,
    ) -> None:
        self._db_path = db_path
        self._spool_dir = spool_dir
        self._artifacts_dir = artifacts_dir
        self._known_statuses.clear()
        self.reload()

    def _open_store(self) -> TaskStore | None:
        if not self._db_path.is_file():
            return None
        return TaskStore(self._db_path)

    def _get_admin_client(self) -> LocalAdminClient | None:
        if self._backend_running_checker is not None and not self._backend_running_checker():
            return None
        if self._admin_client_provider is None:
            return None
        return self._admin_client_provider()

    def _selected_task_id(self) -> str | None:
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        if item is None:
            return None
        val = item.data(Qt.ItemDataRole.UserRole)
        return str(val) if val else None

    def _record_at_row(self, row: int) -> TaskRecord | None:
        if 0 <= row < len(self._row_task_ids):
            return self._records.get(self._row_task_ids[row])
        return None

    # ------------------------------------------------------------------ context menus
    def build_list_menu_specs(self) -> list[MenuActionSpec]:
        purge_sub = [
            MenuActionSpec(
                key="purge_7d",
                label=tr("tasks.purge.7d"),
                icon_name="trash",
                callback=lambda: self.purge_old_tasks(older_than_days=7),
            ),
            MenuActionSpec(
                key="purge_30d",
                label=tr("tasks.purge.30d"),
                icon_name="trash",
                callback=lambda: self.purge_old_tasks(older_than_days=30),
            ),
            MenuActionSpec(
                key="purge_90d",
                label=tr("tasks.purge.90d"),
                icon_name="trash",
                callback=lambda: self.purge_old_tasks(older_than_days=90),
            ),
            MenuActionSpec(
                key="purge_all_inactive",
                label=tr("tasks.purge.all"),
                icon_name="trash",
                danger=True,
                separator_before=True,
                callback=lambda: self.purge_old_tasks(older_than_days=None),
            ),
        ]
        return [
            MenuActionSpec(
                key="add_schedule",
                label=tr("automation.sched.add"),
                icon_name="plus",
                callback=self.open_add_schedule_dialog,
            ),
            MenuActionSpec(
                key="refresh",
                label=tr("clients.refresh"),
                icon_name="refresh",
                callback=self.reload,
            ),
            MenuActionSpec(
                key="clear_old",
                label=tr("tasks.purge.menu"),
                icon_name="trash",
                separator_before=True,
                submenu=purge_sub,
            ),
        ]

    def _open_list_menu(self) -> None:
        menu = AppContextMenu.from_specs(self.build_list_menu_specs(), self)
        pos = self.list_menu_btn.mapToGlobal(QPoint(self.list_menu_btn.width(), self.list_menu_btn.height()))
        menu.exec_clamped(pos)

    def _build_row_menu(self, row: int) -> list[MenuActionSpec]:
        rec = self._record_at_row(row)
        if rec is None:
            return []
        tid = rec.task_id
        is_active = rec.status in (STATUS_QUEUED, STATUS_RUNNING) and not rec.cancel_requested
        is_terminal = rec.status in TERMINAL_STATUSES
        has_artifacts = bool(rec.artifact_refs)

        return [
            MenuActionSpec(
                key="details",
                label=tr("tasks.menu.details"),
                icon_name="info",
                callback=lambda t=tid: self._show_task_details(t),
            ),
            MenuActionSpec(
                key="logs",
                label=tr("tasks.menu.view_log"),
                icon_name="terminal",
                callback=lambda t=tid: self._focus_task_log(t),
            ),
            MenuActionSpec(
                key="stop",
                label=tr("tasks.btn.cancel"),
                icon_name="stop",
                enabled=is_active,
                separator_before=True,
                callback=lambda t=tid: self.cancel_task(t),
            ),
            MenuActionSpec(
                key="restart",
                label=tr("tasks.btn.restart"),
                icon_name="refresh",
                enabled=is_terminal,
                callback=lambda t=tid: self.restart_task(t),
            ),
            MenuActionSpec(
                key="copy_id",
                label=tr("tasks.menu.copy_id"),
                icon_name="copy",
                separator_before=True,
                callback=lambda t=tid: self._copy_task_id(t),
            ),
            MenuActionSpec(
                key="export",
                label=tr("tasks.btn.export"),
                icon_name="export",
                enabled=has_artifacts,
                callback=lambda t=tid: self.export_task_artifact(t),
            ),
            MenuActionSpec(
                key="delete",
                label=tr("tasks.menu.delete"),
                icon_name="trash",
                enabled=is_terminal,
                danger=True,
                separator_before=True,
                callback=lambda t=tid: self.delete_inactive_task(t),
            ),
        ]

    # ------------------------------------------------------------------ refresh
    def _on_poll(self) -> None:
        if self.isVisible() or any(
            st in (STATUS_QUEUED, STATUS_RUNNING) for st in self._known_statuses.values()
        ):
            self._reload_tasks()

    def reload(self) -> None:
        self._reload_tasks()
        self._reload_schedules_table()

    def _reload_tasks(self) -> None:
        store = self._open_store()
        if store is None:
            self._records = {}
            self._row_task_ids = []
            self.table.setRowCount(0)
            self.table_card.hide()
            self.empty_state.show()
            self._on_selected()
            return

        # Track terminal transitions across all tasks for tray notifications
        try:
            all_rows = store.list_tasks(limit=200)
        except Exception:
            all_rows = []

        for rec in all_rows:
            prev = self._known_statuses.get(rec.task_id)
            if prev in (STATUS_QUEUED, STATUS_RUNNING) and rec.status in TERMINAL_STATUSES:
                self.task_finished.emit(rec.task_id, rec.title, rec.status)
            self._known_statuses[rec.task_id] = rec.status

        selected_status = str(self.status_combo.currentData() or "")
        if selected_status and selected_status not in ALL_STATUSES:
            selected_status = ""
        records = store.list_tasks(
            status=selected_status or None,
            active_only=(self._scope == "active"),
            history_only=(self._scope == "history"),
            limit=200,
        )
        self._records = {r.task_id: r for r in records}
        self._row_task_ids = [r.task_id for r in records]

        if not records:
            self.table.setRowCount(0)
            self.table_card.hide()
            self.empty_state.show()
            self._on_selected()
            return

        self.empty_state.hide()
        self.table_card.show()
        selected_id = self._selected_task_id()
        self.table.setRowCount(len(records))
        restore_row = 0

        for idx, rec in enumerate(records):
            id_item = QTableWidgetItem(rec.task_id[:12])
            id_item.setData(Qt.ItemDataRole.UserRole, rec.task_id)
            id_item.setToolTip(rec.task_id)
            title_clean = self._redactor.redact_text(rec.title)
            status_text = tr(f"tasks.status.{rec.status}")
            progress_text = f"{rec.progress_percent}%" if rec.progress_percent is not None else "—"
            elapsed_text = f"{rec.elapsed_seconds():.1f}s"
            exit_text = str(rec.exit_code) if rec.exit_code is not None else "—"

            self.table.setItem(idx, 0, id_item)
            self.table.setItem(idx, 1, QTableWidgetItem(title_clean))
            self.table.setItem(idx, 2, QTableWidgetItem(rec.owner_client_id[:14]))
            self.table.setItem(idx, 3, QTableWidgetItem(status_text))
            self.table.setItem(idx, 4, QTableWidgetItem(str(rec.priority)))
            self.table.setItem(idx, 5, QTableWidgetItem(progress_text))
            self.table.setItem(idx, 6, QTableWidgetItem(elapsed_text))
            self.table.setItem(idx, 7, QTableWidgetItem(exit_text))
            self.table.set_row_actions_cell(idx, 8, tooltip=tr("common.actions"))
            if selected_id and rec.task_id == selected_id:
                restore_row = idx

        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(8, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(8, 42)
        self.table.filter_rows(self.search_edit.text())
        if self.table.rowCount() > 0:
            self.table.selectRow(restore_row)
        self._on_selected()

    def _on_selected(self) -> None:
        self._refresh_details()

    def _refresh_details(self) -> None:
        tid = self._selected_task_id()
        rec = self._records.get(tid) if tid else None
        if rec is None:
            self.logs_view.setPlainText(tr("tasks.details.no_output"))
            self.artifact_combo.clear()
            self.artifact_view.setPlainText(tr("tasks.details.no_artifacts"))
            return

        stream = "stderr" if self.stream_combo.currentData() == "stderr" else "stdout"
        out_text = ""
        if rec.spool_run_id and self._spool_dir.is_dir():
            spool = OutputSpoolManager(self._spool_dir)
            page = spool.read_page(
                rec.spool_run_id,
                "stderr" if stream == "stderr" else "stdout",
                offset=0,
                limit=32000,
                redactor=self._redactor,
            )
            out_text = page.text
        if not out_text and rec.error:
            out_text = self._redactor.redact_text(rec.error)
        self.logs_view.setPlainText(out_text or tr("tasks.details.no_output"))

        prev_name = str(self.artifact_combo.currentData() or "")
        self.artifact_combo.blockSignals(True)
        self.artifact_combo.clear()
        for ref in rec.artifact_refs:
            name = str(ref.get("name") or "")
            if name:
                self.artifact_combo.addItem(name, name)
        if prev_name:
            idx = self.artifact_combo.findData(prev_name)
            if idx >= 0:
                self.artifact_combo.setCurrentIndex(idx)
        self.artifact_combo.blockSignals(False)
        self._refresh_artifact_preview()

    def _refresh_artifact_preview(self) -> None:
        tid = self._selected_task_id()
        name = str(self.artifact_combo.currentData() or "")
        if not tid or not name:
            self.artifact_view.setPlainText(tr("tasks.details.no_artifacts"))
            return
        target = (self._artifacts_dir / tid / Path(name).name).resolve()
        expected_dir = (self._artifacts_dir / tid).resolve()
        if target.parent != expected_dir or not target.is_file():
            self.artifact_view.setPlainText(tr("tasks.details.no_artifacts"))
            return
        raw = target.read_text(encoding="utf-8", errors="replace")[:32000]
        self.artifact_view.setPlainText(self._redactor.redact_text(raw))

    # ------------------------------------------------------------------ schedules
    def _fetch_schedules_and_history(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        client = self._get_admin_client()
        if client is not None:
            try:
                return client.list_schedules_and_history(timeout=3.0)
            except AdminBackendUnavailableError:
                pass
            except Exception as exc:  # noqa: BLE001
                self.status_message.emit(
                    self._redactor.redact_text(str(exc)) or type(exc).__name__, "error"
                )
        return self.scheduler.list_schedules(), self.scheduler.list_history(limit=25)

    @staticmethod
    def _format_schedule_row(sp: dict[str, Any]) -> list[str]:
        trig = sp.get("trigger_type", "")
        if trig == "cron":
            trig_desc = f"cron ({sp.get('cron_expr', '')})"
        elif trig == "interval":
            trig_desc = f"every {sp.get('interval_seconds', 0)}s"
        elif trig == "event":
            trig_desc = f"event ({sp.get('event_name', '')})"
        else:
            trig_desc = str(trig)
        is_active = bool(sp.get("enabled") and sp.get("live_execution_approved", True))
        status = "active" if is_active else f"paused ({sp.get('paused_reason') or 'approval required'})"
        return [
            str(sp.get("schedule_id", "")),
            str(sp.get("name", "")),
            trig_desc,
            str(sp.get("tool_name", "")),
            str(sp.get("timezone_name", "UTC")),
            status,
        ]

    def _reload_schedules_table(self) -> None:
        self._schedules, hist = self._fetch_schedules_and_history()
        has = bool(self._schedules)
        self.schedules_table_card.setVisible(has)
        self.schedules_empty_state.setVisible(not has)
        self.schedules_table.setRowCount(len(self._schedules))
        for r, sp in enumerate(self._schedules):
            for c, v in enumerate(self._format_schedule_row(sp)):
                item = QTableWidgetItem(v)
                if c == 0:
                    item.setData(Qt.ItemDataRole.UserRole, str(sp.get("schedule_id", "")))
                self.schedules_table.setItem(r, c, item)
            self.schedules_table.set_row_actions_cell(r, 6, tooltip=tr("common.actions"))
        if has:
            hdr = self.schedules_table.horizontalHeader()
            hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            hdr.setSectionResizeMode(6, QHeaderView.ResizeMode.Fixed)
            self.schedules_table.setColumnWidth(6, 42)
            self.schedules_table.filter_rows(self.search_edit.text())
        self.history_view.setPlainText(
            "\n".join(
                f"[{h.get('status')}] {h.get('schedule_id')} ({h.get('trigger')}) "
                f"{self._redactor.redact_text(str(h.get('error') or h.get('result_summary') or ''))}"
                for h in hist[-25:]
            )
        )

    def _build_schedule_menu(self, row: int) -> list[MenuActionSpec]:
        if not (0 <= row < len(self._schedules)):
            return []
        row_data = self._schedules[row]
        sid = str(row_data["schedule_id"])
        is_active = bool(row_data.get("enabled") and row_data.get("live_execution_approved", True))
        toggle_action = (
            MenuActionSpec(
                key="pause",
                label=tr("automation.sched.pause"),
                callback=lambda s=sid: self._toggle_schedule_enabled(s, False),
                icon_name="stop",
            )
            if is_active
            else MenuActionSpec(
                key="enable",
                label=tr("automation.sched.enable"),
                callback=lambda s=sid: self._toggle_schedule_enabled(s, True),
                icon_name="check",
            )
        )
        return [
            MenuActionSpec(
                key="run",
                label=tr("automation.sched.run"),
                callback=lambda s=sid: self._run_schedule(s),
                icon_name="play",
            ),
            toggle_action,
            MenuActionSpec(
                key="copy_id",
                label=tr("common.copy_id"),
                callback=lambda s=sid: self._copy_schedule_id(s),
                icon_name="copy",
            ),
            MenuActionSpec(
                key="delete",
                label=tr("automation.sched.delete"),
                callback=lambda s=sid: self._delete_schedule(s),
                icon_name="trash",
                danger=True,
                separator_before=True,
            ),
        ]

    def _copy_schedule_id(self, sid: str) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(sid)
        self.status_message.emit(tr("common.copied_id", item_id=sid), "info")

    def create_schedule(self, spec: ScheduleSpec) -> dict[str, Any]:
        client = self._get_admin_client()
        if client is not None:
            saved = client.upsert_schedule(spec.to_dict())
        else:
            saved = self.scheduler.upsert_schedule(spec, actor_id="owner", actor_profile="full")
        self.status_message.emit(tr("automation.toast.saved", name=spec.name), "ok")
        self._reload_schedules_table()
        return saved

    def open_add_schedule_dialog(self) -> None:
        dlg = ScheduleDialog(self)
        if dlg.exec() == SilentDialog.DialogCode.Accepted and dlg.saved_spec is not None:
            try:
                self.create_schedule(dlg.saved_spec)
                self.collection_tabs.setCurrentIndex(1)
            except Exception as exc:  # noqa: BLE001
                self.status_message.emit(
                    self._redactor.redact_text(str(exc)) or type(exc).__name__, "error"
                )

    def _selected_schedule_id(self) -> str | None:
        row = self.schedules_table.currentRow()
        if 0 <= row < len(self._schedules):
            return str(self._schedules[row]["schedule_id"])
        return None

    def _on_sched_run_completed(self, sid: str, result: object, err: str) -> None:
        if self._shutting_down:
            return
        if err:
            self.status_message.emit(err, "error")
        elif isinstance(result, dict):
            status = str(result.get("status") or "")
            level = (
                "ok"
                if status == "succeeded"
                else ("warn" if status.startswith("skipped") else "error")
            )
            self.status_message.emit(tr("automation.toast.ran", sid=sid, status=status), level)
        self._reload_schedules_table()

    def _emit_sched_result(self, sid: str, res: object, err: str) -> None:
        if not self._shutting_down:
            self._sched_run_completed.emit(sid, res, err)

    def _run_schedule_worker(self, client: LocalAdminClient, sid: str) -> None:
        res: object = None
        err = ""
        try:
            res = client.trigger_schedule(sid)
        except AdminBackendUnavailableError:
            err = tr("automation.toast.backend_unavailable")
        except Exception as exc:  # noqa: BLE001
            err = self._redactor.redact_text(str(exc)) or type(exc).__name__
        finally:
            cur = threading.current_thread()
            with self._pending_lock:
                self._pending_threads.discard(cur)
        self._emit_sched_result(sid, res, err)

    def _run_schedule(self, sid: str) -> None:
        if self._shutting_down:
            return
        client = self._get_admin_client()
        if client is None:
            self.status_message.emit(tr("automation.toast.backend_unavailable"), "error")
            return
        self.status_message.emit(tr("automation.toast.sched_running", sid=sid), "info")
        th = threading.Thread(
            target=self._run_schedule_worker,
            args=(client, sid),
            name=f"ui-sched-run-{sid}",
            daemon=True,
        )
        with self._pending_lock:
            self._pending_threads.add(th)
        th.start()

    def wait_for_pending_runs(self, timeout: float = 5.0) -> bool:
        """Pump Qt events until background UI schedule trigger calls finish."""
        deadline = time.monotonic() + max(0.1, float(timeout))
        app = QApplication.instance()
        while time.monotonic() < deadline:
            with self._pending_lock:
                remaining = len(self._pending_threads)
            if app is not None:
                app.processEvents()
            if remaining == 0:
                if app is not None:
                    app.processEvents()
                return True
            time.sleep(0.02)
        return False

    def run_selected_schedule(self) -> None:
        sid = self._selected_schedule_id()
        if sid:
            self._run_schedule(sid)

    def _toggle_schedule_enabled(self, sid: str, enabled: bool) -> None:
        try:
            client = self._get_admin_client()
            if client is not None:
                client.set_schedule_enabled(sid, enabled)
            else:
                self.scheduler.set_schedule_enabled(
                    sid, enabled, actor_id="owner", actor_profile="full"
                )
            key = "automation.toast.sched_enabled" if enabled else "automation.toast.sched_paused"
            self.status_message.emit(tr(key, sid=sid), "ok")
            self._reload_schedules_table()
        except Exception as exc:  # noqa: BLE001
            self.status_message.emit(
                self._redactor.redact_text(str(exc)) or type(exc).__name__, "error"
            )

    def _delete_schedule(self, sid: str) -> None:
        try:
            client = self._get_admin_client()
            if client is not None:
                client.delete_schedule(sid)
            else:
                self.scheduler.remove_schedule(sid, actor_id="owner", actor_profile="full")
            self.status_message.emit(tr("automation.toast.deleted", sid=sid), "ok")
            self._reload_schedules_table()
        except Exception as exc:  # noqa: BLE001
            self.status_message.emit(
                self._redactor.redact_text(str(exc)) or type(exc).__name__, "error"
            )

    def delete_selected_schedule(self) -> None:
        sid = self._selected_schedule_id()
        if sid:
            self._delete_schedule(sid)

    # ------------------------------------------------------------------ task actions
    def _select_task_row(self, task_id: str) -> None:
        if task_id in self._row_task_ids:
            self.table.selectRow(self._row_task_ids.index(task_id))

    def _show_task_details(self, task_id: str) -> None:
        self._select_task_row(task_id)
        rec = self._records.get(task_id)
        if rec is None:
            return
        created = datetime.fromtimestamp(rec.created_at).strftime("%d.%m.%Y %H:%M:%S")
        finished = (
            datetime.fromtimestamp(rec.finished_at).strftime("%d.%m.%Y %H:%M:%S")
            if rec.finished_at
            else "—"
        )
        body = tr(
            "tasks.details.popup_body",
            task_id=rec.task_id,
            title=self._redactor.redact_text(rec.title),
            client=rec.owner_client_id,
            status=tr(f"tasks.status.{rec.status}"),
            profile=rec.profile,
            kind=rec.kind,
            created=created,
            finished=finished,
            exit_code=str(rec.exit_code) if rec.exit_code is not None else "—",
            error=self._redactor.redact_text(rec.error) or "—",
        )
        SilentMessageBox.information(self, tr("tasks.menu.details"), body)

    def _focus_task_log(self, task_id: str) -> None:
        self._select_task_row(task_id)
        self.logs_view.setFocus()

    def _copy_task_id(self, task_id: str) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(task_id)
        self.status_message.emit(tr("toast.copied"), "ok")

    def cancel_task(self, tid: str) -> None:
        store = self._open_store()
        if not tid or store is None:
            return
        try:
            store.request_cancel(tid)
            self.status_message.emit(tr("tasks.toast.cancelled", task_id=tid[:12]), "info")
            self._reload_tasks()
        except Exception as exc:
            SilentMessageBox.warning(self, tr("tasks.title"), str(exc))

    def cancel_selected(self) -> None:
        tid = self._selected_task_id()
        if tid:
            self.cancel_task(tid)

    def restart_task(self, tid: str) -> None:
        store = self._open_store()
        if not tid or store is None:
            return
        try:
            created = store.create_restart_task(tid)
            if created is not None:
                self.status_message.emit(tr("tasks.toast.restarted", task_id=created.task_id[:12]), "ok")
                self._reload_tasks()
        except Exception as exc:
            SilentMessageBox.warning(self, tr("tasks.title"), str(exc))

    def restart_selected(self) -> None:
        tid = self._selected_task_id()
        if tid:
            self.restart_task(tid)

    def export_task_artifact(self, tid: str) -> None:
        self._select_task_row(tid)
        self.export_selected_artifact()

    def export_selected_artifact(self) -> None:
        text = self.artifact_view.toPlainText()
        if not text:
            return
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(text)
        name = str(self.artifact_combo.currentData() or "artifact.json")
        path, _ = QFileDialog.getSaveFileName(self, tr("tasks.btn.export"), name, "All Files (*)")
        if path:
            Path(path).write_text(text, encoding="utf-8")
        self.status_message.emit(tr("tasks.toast.exported"), "ok")

    def delete_inactive_task(self, tid: str, *, confirm: bool = True) -> dict | None:
        store = self._open_store()
        if store is None or not tid:
            return None
        rec = self._records.get(tid) or store.get_task(tid)
        if rec is None or rec.status not in TERMINAL_STATUSES:
            SilentMessageBox.warning(self, tr("tasks.title"), tr("tasks.purge.refused_active"))
            return None
        if confirm:
            ans = SilentMessageBox.question(
                self,
                tr("tasks.menu.delete"),
                tr("tasks.delete.confirm", task_id=tid[:12]),
                SilentMessageBox.StandardButton.Yes | SilentMessageBox.StandardButton.No,
                SilentMessageBox.StandardButton.No,
            )
            if ans != SilentMessageBox.StandardButton.Yes:
                return None
        spool_mgr = OutputSpoolManager(self._spool_dir)
        res = store.delete_inactive_tasks(
            task_ids=[tid],
            spool_manager=spool_mgr,
            artifacts_dir=self._artifacts_dir,
        )
        try:
            get_logging_manager().info(
                "tasks",
                f"GUI deleted inactive task task_id={tid} deleted={res['deleted_count']}",
                event_code="task_deleted_gui",
            )
        except Exception:  # noqa: BLE001
            pass
        self._known_statuses.pop(tid, None)
        self.status_message.emit(tr("tasks.toast.deleted", count=res["deleted_count"]), "ok")
        self._reload_tasks()
        return res

    def purge_old_tasks(self, *, older_than_days: int | None = None, confirm: bool = True) -> dict | None:
        store = self._open_store()
        if store is None:
            return None
        count = store.count_purgeable_inactive(older_than_days=older_than_days)
        if count == 0:
            SilentMessageBox.information(self, tr("tasks.purge.menu"), tr("tasks.purge.none"))
            return {"deleted_count": 0, "deleted_task_ids": [], "cleaned_dirs": 0}
        if confirm:
            scope_txt = (
                tr("tasks.purge.scope_days", days=older_than_days)
                if older_than_days is not None
                else tr("tasks.purge.scope_all")
            )
            ans = SilentMessageBox.question(
                self,
                tr("tasks.purge.menu"),
                tr("tasks.purge.confirm", count=count, scope=scope_txt),
                SilentMessageBox.StandardButton.Yes | SilentMessageBox.StandardButton.No,
                SilentMessageBox.StandardButton.No,
            )
            if ans != SilentMessageBox.StandardButton.Yes:
                return None
        spool_mgr = OutputSpoolManager(self._spool_dir)
        res = store.delete_inactive_tasks(
            older_than_days=older_than_days,
            spool_manager=spool_mgr,
            artifacts_dir=self._artifacts_dir,
        )
        for tid in res["deleted_task_ids"]:
            self._known_statuses.pop(tid, None)
        try:
            get_logging_manager().info(
                "tasks",
                f"GUI purged inactive tasks older_than_days={older_than_days} deleted={res['deleted_count']} cleaned_dirs={res['cleaned_dirs']}",
                event_code="tasks_purged_gui",
            )
        except Exception:  # noqa: BLE001
            pass
        self.status_message.emit(tr("tasks.toast.deleted", count=res["deleted_count"]), "ok")
        self._reload_tasks()
        return res

    # ------------------------------------------------------------------ lifecycle & theme
    def shutdown(self) -> None:
        """Stop polling timer and wait for any pending UI schedule workers."""
        self._shutting_down = True
        self._poll_timer.stop()
        with self._pending_lock:
            threads = list(self._pending_threads)
        for th in threads:
            if th.is_alive():
                th.join(timeout=1.5)

    def retranslate(self) -> None:
        self.set_header(tr("tasks.title"), tr("tasks.lead"))
        self.scope_all_btn.setText(tr("tasks.scope.all"))
        self.scope_active_btn.setText(tr("tasks.scope.active"))
        self.scope_history_btn.setText(tr("tasks.scope.history"))
        self.search_edit.setPlaceholderText(tr("tasks.search"))
        self.add_sched_btn.setText(tr("automation.sched.add"))
        self.refresh_btn.setText(tr("clients.refresh"))
        self.list_menu_btn.setToolTip(tr("tasks.purge.menu"))

        cur_status = self.status_combo.currentData()
        self.status_combo.blockSignals(True)
        self.status_combo.setItemText(0, tr("tasks.status.all"))
        for i in range(1, self.status_combo.count()):
            st = str(self.status_combo.itemData(i) or "")
            self.status_combo.setItemText(i, tr(f"tasks.status.{st}"))
        if cur_status:
            idx = self.status_combo.findData(cur_status)
            if idx >= 0:
                self.status_combo.setCurrentIndex(idx)
        self.status_combo.blockSignals(False)

        self.table.setHorizontalHeaderLabels(
            [
                tr("tasks.col.id"),
                tr("tasks.col.title"),
                tr("tasks.col.owner"),
                tr("tasks.col.status"),
                tr("tasks.col.priority"),
                tr("tasks.col.progress"),
                tr("tasks.col.elapsed"),
                tr("tasks.col.exit"),
                "",
            ]
        )
        self.schedules_table.setHorizontalHeaderLabels(
            [
                tr("automation.col.id"),
                tr("automation.col.name"),
                tr("automation.col.trigger"),
                tr("automation.col.tool"),
                tr("automation.col.tz"),
                tr("automation.col.status"),
                "",
            ]
        )
        self.empty_state.set_content(tr("tasks.empty.title"), tr("tasks.empty.desc"))
        self.schedules_empty_state.set_content(
            tr("automation.sched.empty_title"),
            tr("automation.sched.empty_desc"),
            tr("automation.sched.add"),
        )
        self.collection_tabs.retranslate()
        self.logs_header.set_texts(tr("tasks.details.output_title"))
        self.art_header.set_texts(tr("tasks.details.artifacts_title"))
        self.sched_hist_header.set_texts(tr("automation.sched.history_title"))
        self.detail_tabs.retranslate()
        self.reload()

    def apply_theme(self) -> None:
        self.empty_state.apply_theme()
        self.schedules_empty_state.apply_theme()
        mono = tokens.FONT_MONO
        for view in (self.logs_view, self.artifact_view, self.history_view):
            view.setStyleSheet(f"font-family: {mono}; font-size: 11px;")
