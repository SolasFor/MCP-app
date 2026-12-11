"""Tasks Manager page: durable task queue, output streams and artifacts."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from PyQt6.QtCore import QIODevice, QPoint, QSaveFile, QSignalBlocker, Qt, QThreadPool, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QFileDialog,
    QFrame,
    QHeaderView,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.admin_client import LocalAdminClient
from app.core.logging_manager import get_logging_manager
from app.core.redaction import SecretRedactor
from app.paths import user_data_dir
from app.ui import theme
from app.ui.components.cards import EmptyState, SectionHeader
from app.ui.components.context_menu import AppContextMenu, MenuActionSpec, make_toolbar_menu_button
from app.ui.components.extension_ui_renderer import (
    ExtensionDeclarativeDialog,
    ExtensionUiRenderer,
    copy_text_to_clipboard,
)
from app.ui.components.management_layout import (
    ManagementTabs, SelectionSummary, management_list, collection_with_toolbar, management_split, management_toolbar, selection_inspector,
)
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.silent_dialog import SilentMessageBox
from app.ui.components.table import DataTable
from app.ui.i18n import LANG_EN, i18n, tr
from app.ui.pages.base import PageScaffold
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


_PREVIEW_INPUT_BYTES = 256 * 1024
_PREVIEW_CHARS = 32000


def _artifact_source(root: Path, task_id: str, name: str) -> Path:
    base = root.resolve()
    folder = (base / task_id).resolve()
    target = (folder / name).resolve()
    if (not task_id or Path(task_id).name != task_id or not name or Path(name).name != name
            or folder.parent != base or target.parent != folder or not target.is_file()):
        raise FileNotFoundError("Task artifact is unavailable")
    return target


def _save_redacted_artifact(root: Path, task_id: str, name: str, dest: Path, redactor: SecretRedactor) -> None:
    source = _artifact_source(root, task_id, name)
    if source == dest.resolve():
        raise ValueError("The export destination is the source artifact")
    # Canonical task artifacts are UTF-8 (normally result.json). Scrub the complete
    # retained artifact in one pass: registered secrets and multiline rules can span chunks.
    content = redactor.redact_text(source.read_bytes().decode("utf-8")).encode("utf-8")
    output = QSaveFile(str(dest))
    if not output.open(QIODevice.OpenModeFlag.WriteOnly):
        raise OSError("Could not open export destination")
    if output.write(content) != len(content):
        output.cancelWriting()
        raise OSError("Could not write export")
    if not output.commit():
        raise OSError("Could not finish export")


class TasksPage(PageScaffold):
    """GUI view of durable background tasks, output streams and artifacts."""

    task_finished = pyqtSignal(str, str, str)  # task_id, title, status
    status_message = pyqtSignal(str, str)
    open_extension_page_requested = pyqtSignal(str)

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
        self._redactor = redactor or SecretRedactor()
        self._scope = "all"  # all | active | history
        self._has_any_tasks = False
        self._records: dict[str, TaskRecord] = {}
        self._row_task_ids: list[str] = []
        self._known_statuses: dict[str, str] = {}
        self._hooks_primed: bool = False
        self._ext_manager: Any = None
        self._ext_task_tabs: dict[str, tuple[QWidget, ExtensionUiRenderer, Any]] = {}
        self._build_toolbar()
        list_panel = self._build_collection_tabs()
        self.detail_tabs = ManagementTabs()
        self._build_detail_tabs()
        self.selection_summary = SelectionSummary(self.table, 1, (2, 3, 5, 6), (1, 3, 8), icon="tasks")
        self.selection_summary.set_reference_fields(self._reference_task_fields)
        self.selection_summary.set_overview_extra("management.reference.task", "management.reference.task_desc", "management.reference.task_note", lambda: chr(10).join(self.logs_view.toPlainText().splitlines()[-4:])[-640:])
        self.content.addWidget(management_split(
            collection_with_toolbar(self.collection_toolbar, list_panel), selection_inspector(self.selection_summary, self.detail_tabs, overview_index=0, actions=("stop", "delete")),
        ), 1)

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

        self.refresh_btn = self._make_action_btn(self.reload, obj="Ghost")
        self.list_menu_btn = make_toolbar_menu_button(parent=self)
        self.list_menu_btn.clicked.connect(self._open_list_menu)
        self.clear_completed_btn = self._make_action_btn(lambda: self.purge_old_tasks(older_than_days=None), obj="ManagementAction")
        self.clear_completed_btn.setFixedHeight(34)
        self.header_actions.addWidget(self.clear_completed_btn)
        self.header_actions.addWidget(self.list_menu_btn)
        self.collection_toolbar = management_toolbar(
            self.search_edit, (self.refresh_btn,),
            filters=(self.status_combo,), reference=True,
        )

    def _build_collection_tabs(self) -> ManagementTabs:
        self.collection_tabs = ManagementTabs()
        scope = QWidget()
        scope.setObjectName("ReferenceFilterStrip")
        scope.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        row = QHBoxLayout(scope)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(18)
        for button in (self.scope_all_btn, self.scope_active_btn, self.scope_history_btn):
            button.setObjectName("ReferenceFilterTab")
            row.addWidget(button)
        row.addStretch(1)
        self.collection_toolbar.body.addWidget(scope)
        self.collection_tabs.setObjectName("ReferenceHiddenCollectionTabs")
        self.collection_tabs.tabBar().hide()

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
        self.empty_state.cta_button.clicked.connect(self._clear_filters)
        self.collection_tabs.add_section(
            management_list(self.table_card, self.empty_state),
            "tasks.tab.queue",
        )

        return self.collection_tabs

    def _build_detail_tabs(self) -> None:
        self._logs_pane = QWidget()
        logs_lay = QVBoxLayout(self._logs_pane)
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
        self.detail_tabs.add_section(self._logs_pane, "tasks.details.output_title", self.logs_header, controls=True)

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

    def _apply_search_filter(self, query: str) -> None:
        visible = self.table.filter_rows(query)
        self.table_card.setVisible(bool(visible))
        self.empty_state.setVisible(not visible)
        if visible:
            return
        filtered = bool(query.strip() or self._scope != "all" or self.status_combo.currentData())
        if filtered and self._has_any_tasks:
            self.empty_state.set_content(tr("tasks.filters.no_match"), tr("tasks.filters.hint"), tr("tasks.filters.reset"))
        else:
            self.empty_state.set_content(tr("tasks.empty.title"), tr("tasks.empty.desc"))

    def _clear_filters(self) -> None:
        with QSignalBlocker(self.search_edit), QSignalBlocker(self.status_combo):
            self.search_edit.clear()
            self.status_combo.setCurrentIndex(0)
        self.scope_all_btn.setChecked(True)
        self._set_scope("all")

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


    def _selected_task_id(self) -> str | None:
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        if item is None:
            return None
        val = item.data(Qt.ItemDataRole.UserRole)
        return str(val) if val else None

    def _reference_task_fields(self, row: int) -> list[tuple[str, str]]:
        rec = self._record_at_row(row)
        if rec is None:
            return []
        device = tr("reference.local_pc") if rec.kind == "windows" else "—"
        start = datetime.fromtimestamp(rec.started_at).strftime("%H:%M:%S") if rec.started_at else "—"
        seconds = int(rec.elapsed_seconds())
        elapsed = f"{seconds // 60:02d}:{seconds % 60:02d}"
        return [(tr("reference.client"), rec.owner_client_id[:100]), (tr("reference.device"), device),
                (tr("reference.status"), tr(f"tasks.status.{rec.status}")),
                (tr("reference.started"), start), (tr("reference.duration"), elapsed)]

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
        if getattr(self, "_ext_task_tabs_dirty", False):
            self._ext_task_tabs_dirty = False
            self._refresh_ext_task_tabs()

    def _reload_tasks(self) -> None:
        store = self._open_store()
        if store is None:
            self._records = {}
            self._row_task_ids = []
            self._has_any_tasks = False
            self.table.setRowCount(0)
            self._apply_search_filter(self.search_edit.text())
            self._on_selected()
            return

        # Track terminal transitions across all tasks for tray notifications
        try:
            all_rows = store.list_tasks(limit=200)
        except Exception:
            all_rows = []

        self._has_any_tasks = bool(all_rows)
        for rec in all_rows:
            prev = self._known_statuses.get(rec.task_id)
            if self._hooks_primed and prev is None:
                self._dispatch_task_hook("task.created", rec)
            if prev in (STATUS_QUEUED, STATUS_RUNNING) and rec.status in TERMINAL_STATUSES:
                self.task_finished.emit(rec.task_id, rec.title, rec.status)
                self._dispatch_task_hook("task.finished", rec)
            self._known_statuses[rec.task_id] = rec.status
        self._hooks_primed = True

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
            self._apply_search_filter(self.search_edit.text())
            self._on_selected()
            return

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
            self.table.item(idx, 3).setData(Qt.ItemDataRole.UserRole + 42, {STATUS_SUCCEEDED: "ok", STATUS_FAILED: "err", STATUS_RUNNING: "info"}.get(rec.status, "idle"))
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
        self._apply_search_filter(self.search_edit.text())
        if self.table.isRowHidden(restore_row):
            restore_row = next((r for r in range(self.table.rowCount()) if not self.table.isRowHidden(r)), -1)
        if restore_row >= 0:
            self.table.selectRow(restore_row)
        else:
            self.table.clearSelection()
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
            self.detail_tabs.set_section_available(2, False)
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
        rendered = out_text or tr("tasks.details.no_output")
        if self.logs_view.toPlainText() != rendered:
            self.logs_view.setPlainText(rendered)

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
        self.detail_tabs.set_section_available(2, bool(rec.artifact_refs))

    def _refresh_artifact_preview(self) -> None:
        tid = self._selected_task_id()
        name = str(self.artifact_combo.currentData() or "")
        if not tid or not name:
            self.artifact_view.setPlainText(tr("tasks.details.no_artifacts"))
            return
        try:
            target = _artifact_source(self._artifacts_dir, tid, name)
            with target.open("rb") as stream:
                raw = stream.read(_PREVIEW_INPUT_BYTES + 1)
        except (OSError, ValueError):
            self.artifact_view.setPlainText(tr("tasks.details.no_artifacts"))
            return
        if len(raw) > _PREVIEW_INPUT_BYTES:
            self.artifact_view.setPlainText(tr("tasks.artifact.large_preview"))
            return
        cleaned = self._redactor.redact_text(raw.decode("utf-8", errors="replace"))
        self.artifact_view.setPlainText(cleaned[:_PREVIEW_CHARS])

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
        if task_id not in self._row_task_ids:
            return
        self._select_task_row(task_id)
        self.detail_tabs.setCurrentWidget(self._logs_pane)
        self._refresh_details()
        self.logs_view.setFocus()
        scroll = self.logs_view.verticalScrollBar()
        scroll.setValue(scroll.maximum())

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
        if tid not in self._row_task_ids:
            return
        self._select_task_row(tid)
        self.export_selected_artifact()

    def export_selected_artifact(self) -> None:
        tid = self._selected_task_id()
        name = str(self.artifact_combo.currentData() or "")
        rec = self._records.get(tid) if tid else None
        if not tid or not name or rec is None or not any(ref.get("name") == name for ref in rec.artifact_refs):
            return
        destination, _ = QFileDialog.getSaveFileName(self, tr("tasks.btn.export"), name, "All Files (*)")
        if not destination:
            return
        root, redactor = self._artifacts_dir, self._redactor
        done = self.status_message
        ok_text = tr("tasks.export.saved")
        error_text = tr("tasks.export.failed")
        unsupported_text = tr("tasks.export.unsupported")

        def export() -> None:
            try:
                _save_redacted_artifact(root, tid, name, Path(destination), redactor)
                text, level = ok_text, "ok"
            except UnicodeDecodeError:
                text, level = unsupported_text, "err"
            except (OSError, ValueError, RuntimeError, MemoryError):
                text, level = error_text, "err"
            try:
                done.emit(text, level)
            except RuntimeError:
                pass  # The page can close while an already confirmed file save finishes.

        QThreadPool.globalInstance().start(export)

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
            self.status_message.emit(tr("tasks.purge.none"), "info")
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
        """Stop task polling; persisted task execution is owned by the backend."""
        self._poll_timer.stop()

    def retranslate(self) -> None:
        self.clear_completed_btn.setText(tr("management.reference.clear_completed"))
        self.set_header(tr("tasks.title"), tr("tasks.lead"))
        self.scope_all_btn.setText(tr("tasks.scope.all"))
        self.scope_active_btn.setText(tr("tasks.scope.active"))
        self.scope_history_btn.setText(tr("tasks.scope.history"))
        self.search_edit.setPlaceholderText(tr("tasks.search"))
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
        self.empty_state.set_content(tr("tasks.empty.title"), tr("tasks.empty.desc"))
        self.collection_tabs.retranslate()
        self.logs_header.set_texts(tr("tasks.details.output_title"))
        self.art_header.set_texts(tr("tasks.details.artifacts_title"))
        self.detail_tabs.retranslate()
        self.reload()
        self._refresh_ext_task_tabs()

    def _dispatch_task_hook(self, event: str, rec: TaskRecord) -> None:
        if self._ext_manager is None:
            return
        try:
            payload: dict[str, Any] = {
                "task_id": rec.task_id,
                "title": self._redactor.redact_text(rec.title),
                "status": rec.status,
                "workspace_id": str(getattr(rec, "workspace_id", "") or ""),
                "client_id": rec.owner_client_id,
                "owner_scope": "owner_local",
            }
            if event == "task.finished":
                payload["exit_code"] = rec.exit_code
            self._ext_manager.dispatch_hook(event, payload)
        except Exception:  # noqa: BLE001
            pass

    def sync_extension_integrations(self, ext_manager: Any) -> None:
        self._ext_manager = ext_manager
        try:
            specs = ext_manager.contributions.for_slot("task_view", "tasks.collection_tabs")
        except Exception:  # noqa: BLE001
            specs = []
        desired_keys = {f"task_ext:{s.extension_id}:{s.id}": s for s in specs}

        for key in list(self._ext_task_tabs):
            if key not in desired_keys:
                pane, _renderer, _spec = self._ext_task_tabs.pop(key)
                self.collection_tabs.remove_section(pane)
                pane.hide()
                pane.deleteLater()

        for key, spec in desired_keys.items():
            if key in self._ext_task_tabs:
                continue
            pane = QWidget(self.collection_tabs)
            lay = QVBoxLayout(pane)
            lay.setContentsMargins(0, 6, 0, 0)
            lay.setSpacing(0)
            scroll = QScrollArea(pane)
            scroll.setObjectName("ReferenceOverview")
            scroll.setWidgetResizable(True)
            scroll.setFrameShape(QFrame.Shape.NoFrame)
            scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            renderer = ExtensionUiRenderer(extension_name=spec.extension_name, parent=scroll)
            renderer.action_triggered.connect(
                lambda aid, payload, conf, s=spec: self._on_ext_task_action(s, aid, payload, conf)
            )
            renderer.copy_feedback.connect(self.status_message.emit)
            scroll.setWidget(renderer)
            lay.addWidget(scroll, 1)
            self._ext_task_tabs[key] = (pane, renderer, spec)
            self.collection_tabs.add_dynamic_section(
                pane,
                key,
                spec.title_ru or spec.title,
                spec.title_en or spec.title,
            )

        has_ext = bool(self._ext_task_tabs)
        self.collection_tabs.tabBar().setVisible(has_ext)
        if not has_ext:
            self.collection_tabs.setCurrentIndex(0)
        if self.isVisible():
            self._ext_task_tabs_dirty = False
            self._refresh_ext_task_tabs()
        else:
            self._ext_task_tabs_dirty = True

    def _refresh_ext_task_tabs(self) -> None:
        if self._ext_manager is None or not self._ext_task_tabs:
            return
        locale = i18n.language if i18n.language in ("ru", "en") else LANG_EN
        t_mode = theme.manager().resolved
        for _key, (_pane, renderer, spec) in list(self._ext_task_tabs.items()):
            page_id = spec.page_id or spec.id
            try:
                tree = self._ext_manager.render_ui_page(
                    spec.extension_id,
                    page_id,
                    locale=locale,
                    theme_mode=t_mode,
                    timeout_seconds=6.0,
                )
                renderer.render_tree(tree, extension_name=spec.extension_name)
            except Exception:  # noqa: BLE001
                pass

    def _on_ext_task_action(self, spec: Any, action_id: str, payload: dict[str, Any], confirmed: bool) -> None:
        if self._ext_manager is None:
            return
        page_id = spec.page_id or spec.id
        try:
            res = self._ext_manager.invoke_ui_action(
                spec.extension_id,
                page_id,
                action_id,
                payload,
                locale=i18n.language,
                theme_mode=theme.manager().resolved,
                confirmed=confirmed,
                timeout_seconds=12.0,
            )
            copy_text = str(res.get("copy_text") or "")
            if copy_text:
                copy_text_to_clipboard(copy_text)
            msg = str(res.get("message") or "").strip()
            if msg:
                self.status_message.emit(msg, "ok" if res.get("ok", True) else "err")
            nav_page = str(res.get("navigate_page") or "").strip()
            if nav_page and hasattr(self, "open_extension_page_requested"):
                self.open_extension_page_requested.emit(nav_page)
                return
            dialog_spec = res.get("dialog")
            if isinstance(dialog_spec, dict):
                dlg = ExtensionDeclarativeDialog(
                    dialog_spec,
                    action_invoker=lambda aid, pl, cf=True: self._ext_manager.invoke_ui_action(  # type: ignore[union-attr]
                        spec.extension_id,
                        page_id,
                        aid,
                        pl,
                        locale=i18n.language,
                        theme_mode=theme.manager().resolved,
                        confirmed=cf,
                        timeout_seconds=12.0,
                    ),
                    parent=self.window() or self,
                )
                if hasattr(self, "open_extension_page_requested"):
                    dlg.navigate_requested.connect(self.open_extension_page_requested.emit)
                dlg.copy_feedback.connect(self.status_message.emit)
                dlg.exec()
            self._refresh_ext_task_tabs()
        except Exception as exc:  # noqa: BLE001
            self.status_message.emit(str(exc), "err")

    def apply_theme(self) -> None:
        self.empty_state.apply_theme()
        rule = theme.mono_font_css_rule(-2)
        for view in (self.logs_view, self.artifact_view):
            view.setStyleSheet(rule)
