"""MCP Gateway page: automated server onboarding wizard, upstream health and schemas."""
from __future__ import annotations

import asyncio
import json
import shlex
from pathlib import Path
from typing import Any, Callable

from PyQt6.QtCore import QPoint, Qt, pyqtSignal
from PyQt6.QtGui import QGuiApplication
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QLabel,
    QScrollArea,
    QFrame,
    QPlainTextEdit,
    QPushButton,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.redaction import SecretRedactor
from app.paths import user_data_dir
from app.ui import icons, theme, tokens
from app.ui.components.cards import EmptyState, SectionHeader
from app.ui.components.context_menu import AppContextMenu, MenuActionSpec, make_toolbar_menu_button
from app.ui.components.management_layout import (
    ManagementTabs, ReferenceFilterStrip, SelectionSummary, management_list, collection_with_toolbar, management_split, management_toolbar, selection_inspector,
)
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.safe_spin import SafeDoubleSpinBox
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.components.table import DataTable
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.gateway_add_wizard import AddMcpServerWizard
from app.ui.i18n import tr
from app.ui.pages.base import PageScaffold
from backend.automation.monitoring import MetricsRegistry
from backend.gateway.models import (
    AUTH_BEARER,
    AUTH_HEADERS,
    AUTH_NONE,
    ISOLATION_PER_CLIENT,
    ISOLATION_SHARED,
    TRANSPORT_SSE,
    TRANSPORT_STDIO,
    TRANSPORT_STREAMABLE_HTTP,
    GatewayServerStatus,
    ImportPreviewItem,
    UpstreamServerProfile,
    UpstreamToolEntry,
)
from backend.gateway.router import GatewayRouter
from backend.gateway.store import GatewayConfigStore, solidworks_mcp_template


def _parse_kv_lines(raw: str, sep: str = "=") -> dict[str, str]:
    out: dict[str, str] = {}
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if sep not in stripped:
            continue
        k, v = stripped.split(sep, 1)
        if k.strip():
            out[k.strip()] = v.strip()
    return out


def _parse_csv(raw: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in raw.split(",") if part.strip())


class GatewayServerDialog(SilentDialog):
    """Create or edit an upstream MCP server profile without exposing stored secrets."""

    def __init__(
        self,
        store: GatewayConfigStore,
        *,
        existing: UpstreamServerProfile | None = None,
        is_new: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._store = store
        self._base = existing or UpstreamServerProfile(server_id="", name="")
        self._is_new = is_new
        self.saved_profile: UpstreamServerProfile | None = None

        self.setWindowTitle(tr("gateway.dlg.title_add" if is_new else "gateway.dlg.title_edit"))
        self.setMinimumWidth(560)

        layout = QVBoxLayout(self)
        form = QFormLayout()
        form.setSpacing(8)

        self.id_edit = QLineEdit(self._base.server_id)
        self.id_edit.setObjectName("UiInput")
        self.id_edit.setReadOnly(not is_new)
        form.addRow(tr("gateway.dlg.id"), self.id_edit)

        self.name_edit = QLineEdit(self._base.name)
        self.name_edit.setObjectName("UiInput")
        form.addRow(tr("gateway.dlg.name"), self.name_edit)

        self.transport_combo = SafeComboBox()
        for tid in (TRANSPORT_STDIO, TRANSPORT_STREAMABLE_HTTP, TRANSPORT_SSE):
            self.transport_combo.addItem(tid, tid)
        self.transport_combo.setCurrentIndex(max(self.transport_combo.findData(self._base.transport), 0))
        self.transport_combo.currentIndexChanged.connect(self._sync_transport_fields)
        form.addRow(tr("gateway.dlg.transport"), self.transport_combo)

        # stdio fields
        self.cmd_edit = QLineEdit(self._base.command)
        self.cmd_edit.setObjectName("UiInput")
        form.addRow(tr("gateway.dlg.command"), self.cmd_edit)

        self.args_edit = QLineEdit(shlex.join(self._base.args) if self._base.args else "")
        self.args_edit.setObjectName("UiInput")
        form.addRow(tr("gateway.dlg.args"), self.args_edit)

        self.cwd_edit = QLineEdit(self._base.cwd)
        self.cwd_edit.setObjectName("UiInput")
        form.addRow(tr("gateway.dlg.cwd"), self.cwd_edit)

        self.plain_env_edit = QPlainTextEdit(
            "\n".join(f"{k}={v}" for k, v in sorted(self._base.env.items()))
        )
        self.plain_env_edit.setMaximumHeight(64)
        form.addRow(tr("gateway.dlg.plain_env"), self.plain_env_edit)

        self.secret_env_edit = QPlainTextEdit()
        self.secret_env_edit.setMaximumHeight(58)
        self.secret_env_edit.setPlaceholderText(tr("gateway.dlg.secret_hint"))
        form.addRow(tr("gateway.dlg.secret_env"), self.secret_env_edit)

        # HTTP / SSE fields
        self.url_edit = QLineEdit(self._base.url)
        self.url_edit.setObjectName("UiInput")
        form.addRow(tr("gateway.dlg.url"), self.url_edit)

        self.allow_local_chk = QCheckBox(tr("gateway.dlg.allow_local"))
        self.allow_local_chk.setChecked(self._base.allow_local_endpoint)
        form.addRow("", self.allow_local_chk)

        self.allow_redirects_chk = QCheckBox(tr("gateway.dlg.allow_redirects"))
        self.allow_redirects_chk.setChecked(self._base.allow_redirects)
        form.addRow("", self.allow_redirects_chk)

        self.auth_combo = SafeComboBox()
        for aid in (AUTH_NONE, AUTH_BEARER, AUTH_HEADERS):
            self.auth_combo.addItem(aid, aid)
        self.auth_combo.setCurrentIndex(max(self.auth_combo.findData(self._base.auth_mode), 0))
        form.addRow(tr("gateway.dlg.auth_mode"), self.auth_combo)

        self.bearer_edit = QLineEdit()
        self.bearer_edit.setObjectName("UiInput")
        self.bearer_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.bearer_edit.setPlaceholderText(tr("gateway.dlg.secret_hint"))
        form.addRow(tr("gateway.dlg.bearer_token"), self.bearer_edit)

        self.secret_headers_edit = QPlainTextEdit()
        self.secret_headers_edit.setMaximumHeight(58)
        self.secret_headers_edit.setPlaceholderText(tr("gateway.dlg.secret_hint"))
        form.addRow(tr("gateway.dlg.secret_headers"), self.secret_headers_edit)

        # Access policy & lifecycle
        self.profile_combo = SafeComboBox()
        for pid in ("safe", "allowlist", "full"):
            self.profile_combo.addItem(tr(f"clients.role.{pid}"), pid)
        self.profile_combo.setCurrentIndex(max(self.profile_combo.findData(self._base.min_profile), 0))
        form.addRow(tr("gateway.dlg.min_profile"), self.profile_combo)

        self.isolation_combo = SafeComboBox()
        for iid in (ISOLATION_PER_CLIENT, ISOLATION_SHARED):
            self.isolation_combo.addItem(tr(f"gateway.isolation.{iid}"), iid)
        self.isolation_combo.setCurrentIndex(
            max(self.isolation_combo.findData(self._base.session_isolation), 0)
        )
        form.addRow(tr("gateway.dlg.isolation"), self.isolation_combo)

        self.allowed_tools_edit = QLineEdit(", ".join(self._base.allowed_tools))
        self.allowed_tools_edit.setObjectName("UiInput")
        form.addRow(tr("gateway.dlg.allowed_tools"), self.allowed_tools_edit)

        self.denied_tools_edit = QLineEdit(", ".join(self._base.denied_tools))
        self.denied_tools_edit.setObjectName("UiInput")
        form.addRow(tr("gateway.dlg.denied_tools"), self.denied_tools_edit)

        self.timeout_spin = SafeDoubleSpinBox()
        self.timeout_spin.setRange(1.0, 600.0)
        self.timeout_spin.setValue(float(self._base.timeout_seconds))
        form.addRow(tr("gateway.dlg.timeout"), self.timeout_spin)

        self.enabled_chk = QCheckBox(tr("gateway.dlg.enabled"))
        self.enabled_chk.setChecked(self._base.enabled)
        self.autostart_chk = QCheckBox(tr("gateway.dlg.autostart"))
        self.autostart_chk.setChecked(self._base.autostart)
        self.approved_chk = QCheckBox(tr("gateway.dlg.approved"))
        self.approved_chk.setChecked(self._base.approved_by_owner)
        flags_row = QHBoxLayout()
        flags_row.addWidget(self.enabled_chk)
        flags_row.addWidget(self.autostart_chk)
        flags_row.addWidget(self.approved_chk)
        form.addRow("", flags_row)

        self.notes_edit = QLineEdit(self._base.notes)
        self.notes_edit.setObjectName("UiInput")
        form.addRow(tr("gateway.dlg.notes"), self.notes_edit)

        layout.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self._sync_transport_fields()

    def _sync_transport_fields(self) -> None:
        is_stdio = self.transport_combo.currentData() == TRANSPORT_STDIO
        for w in (self.cmd_edit, self.args_edit, self.cwd_edit, self.plain_env_edit, self.secret_env_edit):
            w.setEnabled(is_stdio)
        for w in (
            self.url_edit,
            self.allow_local_chk,
            self.allow_redirects_chk,
            self.auth_combo,
            self.bearer_edit,
            self.secret_headers_edit,
        ):
            w.setEnabled(not is_stdio)

    def _on_accept(self) -> None:
        raw_args = self.args_edit.text().strip()
        try:
            args = tuple(shlex.split(raw_args, posix=False)) if raw_args else ()
        except ValueError:
            args = tuple(raw_args.split())

        profile = UpstreamServerProfile(
            server_id=self.id_edit.text().strip().lower(),
            name=self.name_edit.text().strip(),
            transport=str(self.transport_combo.currentData()),
            enabled=self.enabled_chk.isChecked(),
            autostart=self.autostart_chk.isChecked(),
            command=self.cmd_edit.text().strip(),
            args=args,
            cwd=self.cwd_edit.text().strip(),
            env=_parse_kv_lines(self.plain_env_edit.toPlainText(), "="),
            env_secret_refs=dict(self._base.env_secret_refs),
            url=self.url_edit.text().strip(),
            auth_mode=str(self.auth_combo.currentData()),
            auth_secret_ref=self._base.auth_secret_ref,
            headers_secret_refs=dict(self._base.headers_secret_refs),
            allow_local_endpoint=self.allow_local_chk.isChecked(),
            allow_redirects=self.allow_redirects_chk.isChecked(),
            session_isolation=str(self.isolation_combo.currentData()),
            min_profile=str(self.profile_combo.currentData()),
            allowed_tools=_parse_csv(self.allowed_tools_edit.text()),
            denied_tools=_parse_csv(self.denied_tools_edit.text()),
            timeout_seconds=float(self.timeout_spin.value()),
            max_response_bytes=self._base.max_response_bytes,
            approved_by_owner=self.approved_chk.isChecked(),
            notes=self.notes_edit.text().strip(),
        )
        secret_env = _parse_kv_lines(self.secret_env_edit.toPlainText(), "=")
        bearer = self.bearer_edit.text().strip() or None
        secret_headers = _parse_kv_lines(self.secret_headers_edit.toPlainText(), ":")
        errors = self._store.upsert(
            profile,
            secret_env=secret_env or None,
            bearer_token=bearer,
            secret_headers=secret_headers or None,
        )
        if errors:
            SilentMessageBox.warning(self, self.windowTitle(), "\n".join(errors))
            return
        self.saved_profile = self._store.get(profile.server_id)
        self.accept()


class GatewayImportPreviewDialog(SilentDialog):
    """Owner-confirmation preview dialog for imported `mcpServers` JSON configurations."""

    def __init__(self, items: list[ImportPreviewItem], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("gateway.import.preview_title"))
        self.setMinimumWidth(540)

        layout = QVBoxLayout(self)
        summary = QPlainTextEdit()
        summary.setReadOnly(True)
        lines: list[str] = []
        for item in items:
            p = item.profile
            target = f"{p.command} {' '.join(p.args)}".strip() if p.transport == TRANSPORT_STDIO else p.url
            lines.append(f"[{p.server_id}] {p.name} ({p.transport}) -> {target}")
            if item.inline_secrets:
                lines.append(f"  secrets -> SecretStore: {', '.join(sorted(item.inline_secrets))}")
            for warn in item.warnings:
                lines.append(f"  ! {warn}")
        summary.setPlainText("\n".join(lines))
        layout.addWidget(summary)

        self.approve_chk = QCheckBox(tr("gateway.import.approve_check"))
        self.approve_chk.setChecked(False)
        self.enable_chk = QCheckBox(tr("gateway.import.enable_check"))
        self.enable_chk.setChecked(True)
        layout.addWidget(self.approve_chk)
        layout.addWidget(self.enable_chk)

        self.buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        ok_btn = self.buttons.button(QDialogButtonBox.StandardButton.Ok)
        assert ok_btn is not None
        ok_btn.setEnabled(False)
        self.approve_chk.toggled.connect(ok_btn.setEnabled)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)


class GatewayPage(PageScaffold):
    """Universal MCP Gateway manager page with tools and logs inspector tabs."""

    config_changed = pyqtSignal()
    status_message = pyqtSignal(str, str)

    def __init__(
        self,
        *,
        config_path: Path | None = None,
        config_root: Path | None = None,
        redactor: SecretRedactor | None = None,
        playground_runner: Callable[[str, dict[str, Any], str], dict[str, Any]] | None = None,
        metrics_registry: MetricsRegistry | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(scroll=False, parent=parent)
        self.content.setSpacing(10)
        self._config_path = config_path or (user_data_dir() / "gateway" / "servers.json")
        self.store = GatewayConfigStore(self._config_path)
        self._statuses: dict[str, GatewayServerStatus] = {}
        self._catalog_by_server: dict[str, list[UpstreamToolEntry]] = {}
        self._row_server_ids: list[str] = []

        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("UiInput")
        self.search_edit.textChanged.connect(lambda q: self.server_table.filter_rows(q))

        self.add_btn = self._make_btn(self._open_add_wizard, obj="Accent")
        self.refresh_btn = self._make_btn(lambda: self.refresh_servers_sync(), obj="Ghost")
        self.list_menu_btn = make_toolbar_menu_button(parent=self)
        self.list_menu_btn.clicked.connect(self._open_list_menu)
        self.header_actions.addWidget(self.add_btn)
        self.collection_toolbar = management_toolbar(self.search_edit, (self.refresh_btn, self.list_menu_btn), reference=True)

        self.table_card = QWidget()
        table_lay = QVBoxLayout(self.table_card)
        table_lay.setContentsMargins(0, 0, 0, 0)
        table_lay.setSpacing(0)
        self.server_table = DataTable(["", "", "", "", "", "", ""])
        self.server_table.setMinimumHeight(130)
        self.server_table.set_row_menu_provider(self._build_row_menu)
        self.filter_strip = ReferenceFilterStrip((("all", "management.reference.all"), ("connected", "management.reference.connected"), ("disconnected", "management.reference.disconnected")), self._set_reference_filter)
        self.collection_toolbar.body.addWidget(self.filter_strip)
        self.server_table.itemSelectionChanged.connect(self._on_server_selected)
        table_lay.addWidget(self.server_table, 1)

        self.empty_state = EmptyState("gateway")
        self.empty_state.cta_button.clicked.connect(self._open_add_wizard)
        list_panel = management_list(self.table_card, self.empty_state)

        self.detail_tabs = ManagementTabs()
        self._build_detail_tabs()
        self.selection_summary = SelectionSummary(self.server_table, 0, (1, 2, 3, 4), (0, 2, 6), icon="gateway")
        self.content.addWidget(management_split(
            collection_with_toolbar(self.collection_toolbar, list_panel), selection_inspector(self.selection_summary, self.detail_tabs, overview_index=1, actions=("edit", "discover")),
        ), 1)

        self.retranslate()
        self.apply_theme()
        self.reload()

    def _set_reference_filter(self, mode: str) -> None:
        def matches(row: int) -> bool:
            if mode == "all":
                return True
            if not 0 <= row < len(self._row_server_ids):
                return False
            sid = self._row_server_ids[row]
            profile = self.store.get(sid)
            status = self._statuses.get(sid)
            connected = bool(profile and profile.enabled and profile.approved_by_owner and status and status.health == "healthy")
            return connected == (mode == "connected")
        self.server_table.set_reference_predicate(matches)
        self.server_table.filter_rows(self.search_edit.text())

    def _build_detail_tabs(self) -> None:
        tools_pane = QWidget()
        tools_lay = QVBoxLayout(tools_pane)
        tools_lay.setContentsMargins(0, 0, 0, 0)
        tools_lay.setSpacing(10)
        self.tools_header = SectionHeader()
        self.tools_header.title_label.setObjectName("ReferenceDetailHeading")
        self.tool_count = QLabel()
        self.tool_count.setObjectName("Hint")
        tool_heading = QHBoxLayout()
        self.tool_list_title = QLabel()
        self.tool_list_title.setObjectName("SectionTitle")
        tool_heading.addWidget(self.tool_list_title, 1)
        tool_heading.addWidget(self.tool_count)
        tools_lay.addLayout(tool_heading)
        self.tool_search = QLineEdit()
        self.tool_search.setObjectName("UiInput")
        self.tool_search.setFixedHeight(34)
        self.tool_search.setClearButtonEnabled(True)
        self.tool_search_icon = self.tool_search.addAction(icons.vector_icon("search", theme.TEXT_MUTED, 15), QLineEdit.ActionPosition.LeadingPosition)
        self.tool_search.textChanged.connect(lambda _text: self._render_reference_tools())
        tools_lay.addWidget(self.tool_search)
        self.reference_tool_scroll = QScrollArea()
        self.reference_tool_scroll.setWidgetResizable(True)
        self.reference_tool_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.reference_tool_scroll.setObjectName("ReferenceOverview")
        self.reference_tool_host = QWidget()
        self.reference_tool_rows = QVBoxLayout(self.reference_tool_host)
        self.reference_tool_rows.setContentsMargins(0, 0, 0, 0)
        self.reference_tool_rows.setSpacing(0)
        self.reference_tool_scroll.setWidget(self.reference_tool_host)
        tools_lay.addWidget(self.reference_tool_scroll, 1)
        self.tool_policy_note = QLabel()
        self.tool_policy_note.setObjectName("ReferenceCallout")
        self.tool_policy_note.setWordWrap(True)
        self.tool_policy_note.setTextFormat(Qt.TextFormat.PlainText)
        tools_lay.addWidget(self.tool_policy_note)
        tool_actions = QHBoxLayout()
        self.configure_tools_btn = QPushButton()
        self.configure_tools_btn.clicked.connect(lambda: self._edit_server(sid) if (sid := self._selected_server_id()) else None)
        self.rediscover_tools_btn = QPushButton()
        self.rediscover_tools_btn.clicked.connect(lambda: self.refresh_servers_sync(sid) if (sid := self._selected_server_id()) else None)
        self.schema_toggle_btn = QPushButton()
        self.schema_toggle_btn.setCheckable(True)
        tool_actions.addWidget(self.configure_tools_btn)
        tool_actions.addWidget(self.rediscover_tools_btn)
        tool_actions.addWidget(self.schema_toggle_btn)
        tool_actions.addStretch(1)
        tools_lay.addLayout(tool_actions)
        self.tools_header.hide()
        self.tools_table = DataTable(["", "", ""])
        self.tools_table.itemSelectionChanged.connect(self._on_tool_selected)
        self.schema_view = QPlainTextEdit()
        self.schema_view.setObjectName("ConsoleLog")
        self.schema_view.setReadOnly(True)
        self.schema_view.setMinimumHeight(64)
        self.schema_panel = management_split(self.tools_table, self.schema_view)
        self.schema_panel.hide()
        tools_lay.addWidget(self.schema_panel, 1)
        self.schema_toggle_btn.toggled.connect(self._toggle_schema_view)
        self.detail_tabs.add_section(tools_pane, "gateway.details.tools_title", self.tools_header)

        logs_pane = QWidget()
        logs_lay = QVBoxLayout(logs_pane)
        logs_lay.setContentsMargins(10, 10, 10, 10)
        logs_lay.setSpacing(6)
        self.logs_header = SectionHeader()
        logs_lay.addWidget(self.logs_header)
        self.logs_view = QPlainTextEdit()
        self.logs_view.setObjectName("ConsoleLog")
        self.logs_view.setReadOnly(True)
        logs_lay.addWidget(self.logs_view, 1)
        self.detail_tabs.add_section(logs_pane, "gateway.details.logs_title", self.logs_header)

    def _make_btn(self, slot, obj: str | None = None) -> QPushButton:  # noqa: ANN001
        btn = QPushButton()
        if obj:
            btn.setObjectName(obj)
        btn.clicked.connect(slot)
        return btn


    def _selected_server_id(self) -> str | None:
        row = self.server_table.currentRow()
        item = self.server_table.item(row, 0) if row >= 0 else None
        if item is None:
            return None
        val = item.data(Qt.ItemDataRole.UserRole)
        return str(val) if val else None

    def _build_list_menu_specs(self) -> list[MenuActionSpec]:
        return [
            MenuActionSpec(
                key="add_wizard",
                label=tr("gateway.btn.add"),
                icon_name="plus",
                callback=self._open_add_wizard,
            ),
            MenuActionSpec(
                key="import",
                label=tr("gateway.btn.import"),
                icon_name="import",
                callback=self._open_import_flow,
            ),
            MenuActionSpec(
                key="solidworks",
                label=tr("gateway.btn.solidworks"),
                icon_name="gateway",
                callback=self._open_solidworks_preset,
            ),
            MenuActionSpec(
                key="manual",
                label=tr("gateway.wizard.mode.manual"),
                icon_name="edit",
                callback=self._open_add_dialog,
            ),
            MenuActionSpec(
                key="export",
                label=tr("gateway.btn.export"),
                icon_name="export",
                separator_before=True,
                callback=self._export_redacted,
            ),
        ]

    def _open_list_menu(self) -> None:
        menu = AppContextMenu.from_specs(self._build_list_menu_specs(), self)
        pos = self.list_menu_btn.mapToGlobal(QPoint(self.list_menu_btn.width(), self.list_menu_btn.height()))
        menu.exec_clamped(pos)

    def _build_row_menu(self, row: int) -> list[MenuActionSpec]:
        if not (0 <= row < len(self._row_server_ids)):
            return []
        sid = self._row_server_ids[row]
        prof = self.store.get(sid)
        if prof is None:
            return []
        return [
            MenuActionSpec(
                key="discover",
                label=tr("gateway.menu.discover"),
                icon_name="refresh",
                callback=lambda s=sid: self.refresh_servers_sync(s),
            ),
            MenuActionSpec(
                key="toggle",
                label=tr("gateway.menu.disable" if prof.enabled else "gateway.menu.enable"),
                icon_name="power",
                callback=lambda s=sid: self._toggle_server(s),
            ),
            MenuActionSpec(
                key="edit",
                label=tr("gateway.btn.edit"),
                icon_name="edit",
                callback=lambda s=sid: self._edit_server(s),
            ),
            MenuActionSpec(
                key="copy_id",
                label=tr("gateway.menu.copy_id"),
                icon_name="copy",
                separator_before=True,
                callback=lambda s=sid: self._copy_server_id(s),
            ),
            MenuActionSpec(
                key="delete",
                label=tr("gateway.btn.delete"),
                icon_name="trash",
                danger=True,
                separator_before=True,
                callback=lambda s=sid: self._delete_server(s),
            ),
        ]





    def reload(self) -> None:
        self.store.load()
        profiles = self.store.list_profiles()
        self._row_server_ids = [p.server_id for p in profiles]
        if not profiles:
            self.table_card.hide()
            self.empty_state.show()
            self.server_table.setRowCount(0)
            self._on_server_selected()
            return

        self.empty_state.hide()
        self.table_card.show()
        selected_id = self._selected_server_id()
        self.server_table.setRowCount(len(profiles))
        restore_row = 0
        for row, prof in enumerate(profiles):
            st = self._statuses.get(prof.server_id)
            if not prof.approved_by_owner:
                status_text = tr("gateway.status.unapproved")
            elif not prof.enabled:
                status_text = tr("gateway.status.disabled")
            elif st is not None:
                status_text = tr(f"gateway.status.{st.health}")
            else:
                status_text = tr("gateway.status.stopped")

            tools_count = len(self._catalog_by_server.get(prof.server_id, ()))
            if st is not None and st.tool_count > tools_count:
                tools_count = st.tool_count

            name_item = QTableWidgetItem(f"{prof.name} ({prof.server_id})")
            name_item.setData(Qt.ItemDataRole.UserRole, prof.server_id)
            self.server_table.setItem(row, 0, name_item)
            self.server_table.setItem(row, 1, QTableWidgetItem(prof.transport))
            self.server_table.setItem(row, 2, QTableWidgetItem(status_text))
            tone = {"healthy": "ok", "degraded": "warn", "error": "err"}.get(st.health, "idle") if st is not None and prof.enabled and prof.approved_by_owner else "idle"
            self.server_table.item(row, 2).setData(Qt.ItemDataRole.UserRole + 42, tone)
            self.server_table.setItem(row, 3, QTableWidgetItem(str(tools_count)))
            self.server_table.setItem(row, 4, QTableWidgetItem(tr(f"clients.role.{prof.min_profile}")))
            self.server_table.setItem(
                row, 5, QTableWidgetItem(tr(f"gateway.isolation.{prof.session_isolation}"))
            )
            self.server_table.set_row_actions_cell(row, 6, tooltip=tr("common.actions"))
            if selected_id and prof.server_id == selected_id:
                restore_row = row

        hdr = self.server_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(6, QHeaderView.ResizeMode.Fixed)
        self.server_table.setColumnWidth(6, 42)
        self.server_table.filter_rows(self.search_edit.text())
        if self.server_table.rowCount() > 0:
            self.server_table.selectRow(restore_row)
        self._on_server_selected()

    def _toggle_schema_view(self, visible: bool) -> None:
        self.schema_panel.setVisible(visible)
        self.reference_tool_scroll.setVisible(not visible)
        self.tool_search.setVisible(not visible)

    def _render_reference_tools(self) -> None:
        # Read-only presentation of the existing global server policy. A switch
        # does not grant effective client rights; changes still use the old dialog.
        while self.reference_tool_rows.count():
            item = self.reference_tool_rows.takeAt(0)
            widget = item.widget() if item is not None else None
            if widget is not None:
                widget.hide()
                widget.setParent(None)
                widget.deleteLater()
        sid = self._selected_server_id()
        profile = self.store.get(sid) if sid else None
        entries = self._catalog_by_server.get(sid, []) if sid else []
        query = self.tool_search.text().strip().casefold()
        matched = [entry for entry in entries if query in entry.raw_name.casefold()]
        self.tool_count.setText(tr("management.reference.count", count=len(matched)))
        self.configure_tools_btn.setEnabled(profile is not None)
        self.rediscover_tools_btn.setEnabled(profile is not None)
        for entry in matched[:250]:
            row = QWidget()
            row.setObjectName("ReferenceKV")
            row.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            row.setMinimumHeight(38)
            layout = QHBoxLayout(row)
            layout.setContentsMargins(0, 4, 0, 4)
            name = QLabel(entry.raw_name)
            name.setTextFormat(Qt.TextFormat.PlainText)
            name.setObjectName("ReferenceToolName")
            name.setWordWrap(True)
            allowed = bool(profile and profile.enabled and profile.approved_by_owner and entry.raw_name not in profile.denied_tools and (not profile.allowed_tools or entry.raw_name in profile.allowed_tools))
            indicator = ToggleSwitch()
            indicator.setChecked(allowed)
            indicator.setEnabled(False)
            indicator.setProperty("referenceReadOnly", True)
            indicator.setToolTip(tr("gateway.reference.readonly"))
            indicator.setAccessibleName(entry.raw_name + ": " + tr("gateway.reference.readonly"))
            layout.addWidget(name, 1)
            layout.addWidget(indicator)
            self.reference_tool_rows.addWidget(row)
        if len(matched) > 250:
            more = QLabel(tr("gateway.reference.narrow_search", count=len(matched)))
            more.setWordWrap(True)
            self.reference_tool_rows.addWidget(more)
        self.reference_tool_rows.addStretch(1)

    def _on_server_selected(self) -> None:
        sid = self._selected_server_id()
        self._render_reference_tools()
        if not sid:
            self.tools_table.setRowCount(0)
            self.schema_view.setPlainText(tr("gateway.details.schema_placeholder"))
            self.logs_view.setPlainText(tr("gateway.details.no_logs"))
            return

        entries = self._catalog_by_server.get(sid, [])
        self.tools_table.setRowCount(len(entries))
        for idx, entry in enumerate(entries):
            item = QTableWidgetItem(entry.namespaced_name)
            item.setData(Qt.ItemDataRole.UserRole, entry.input_schema)
            self.tools_table.setItem(idx, 0, item)
            self.tools_table.setItem(idx, 1, QTableWidgetItem(entry.raw_name))
            self.tools_table.setItem(idx, 2, QTableWidgetItem(entry.description))
        if entries:
            self.tools_table.selectRow(0)
        else:
            self.schema_view.setPlainText(tr("gateway.details.schema_placeholder"))

        st = self._statuses.get(sid)
        lines: list[str] = []
        if st is not None:
            if st.capabilities:
                lines.append(f"capabilities: {', '.join(st.capabilities)}")
            if st.last_error:
                lines.append(f"error: {st.last_error}")
            lines.extend(st.logs)
        self.logs_view.setPlainText("\n".join(lines) if lines else tr("gateway.details.no_logs"))

    def _on_tool_selected(self) -> None:
        row = self.tools_table.currentRow()
        item = self.tools_table.item(row, 0) if row >= 0 else None
        if item is None:
            self.schema_view.setPlainText(tr("gateway.details.schema_placeholder"))
            return
        schema = item.data(Qt.ItemDataRole.UserRole) or {}
        self.schema_view.setPlainText(json.dumps(schema, indent=2, ensure_ascii=False))

    def _open_add_wizard(self) -> None:
        wiz = AddMcpServerWizard(self.store, parent=self)
        if wiz.exec() == QDialog.DialogCode.Accepted and wiz.saved_server_ids:
            self.reload()
            self.config_changed.emit()
            for sid in wiz.saved_server_ids:
                try:
                    self.refresh_servers_sync(sid)
                except Exception:  # noqa: BLE001
                    pass

    def _open_add_dialog(self) -> None:
        dlg = GatewayServerDialog(self.store, is_new=True, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.reload()
            self.config_changed.emit()

    def _open_solidworks_preset(self) -> None:
        template = solidworks_mcp_template()
        dlg = GatewayServerDialog(self.store, existing=template, is_new=True, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.reload()
            self.config_changed.emit()

    def _edit_server(self, sid: str) -> None:
        prof = self.store.get(sid)
        if prof is None:
            return
        dlg = GatewayServerDialog(self.store, existing=prof, is_new=False, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.reload()
            self.config_changed.emit()

    def _open_edit_dialog(self) -> None:
        sid = self._selected_server_id()
        if sid:
            self._edit_server(sid)

    def _toggle_server(self, sid: str) -> None:
        prof = self.store.get(sid)
        if prof is None:
            return
        updated = UpstreamServerProfile.from_dict({**prof.to_dict(), "enabled": not prof.enabled})
        self.store.upsert(updated)
        self.reload()
        self.config_changed.emit()

    def _toggle_selected(self) -> None:
        sid = self._selected_server_id()
        if sid:
            self._toggle_server(sid)

    def _copy_server_id(self, sid: str) -> None:
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(sid)
        self.status_message.emit(tr("toast.copied"), "ok")

    def _delete_server(self, sid: str) -> None:
        prof = self.store.get(sid)
        if prof is None:
            return
        answer = SilentMessageBox.question(
            self,
            tr("gateway.btn.delete"),
            tr("gateway.delete.confirm", name=prof.name),
            SilentMessageBox.StandardButton.Yes | SilentMessageBox.StandardButton.No,
            SilentMessageBox.StandardButton.No,
        )
        if answer != SilentMessageBox.StandardButton.Yes:
            return
        self.store.delete(prof.server_id)
        self._statuses.pop(prof.server_id, None)
        self._catalog_by_server.pop(prof.server_id, None)
        self.reload()
        self.config_changed.emit()

    def _delete_selected(self) -> None:
        sid = self._selected_server_id()
        if sid:
            self._delete_server(sid)

    def import_json_with_preview(self, raw_json: str) -> list[str]:
        """Parse standard MCP JSON, require owner confirmation, and persist."""
        items = self.store.preview_standard_mcp_json(raw_json)
        if not items:
            SilentMessageBox.information(self, tr("gateway.import.title"), tr("gateway.import.no_servers"))
            return []
        preview = GatewayImportPreviewDialog(items, parent=self)
        if preview.exec() != QDialog.DialogCode.Accepted or not preview.approve_chk.isChecked():
            return []
        imported = self.store.commit_import(
            items,
            approved_by_owner=True,
            enable_imported=preview.enable_chk.isChecked(),
        )
        self.reload()
        self.config_changed.emit()
        self.status_message.emit(tr("gateway.import.done", count=len(imported)), "ok")
        return imported

    def _open_import_flow(self) -> None:
        dlg = SilentDialog(self)
        dlg.setWindowTitle(tr("gateway.import.title"))
        dlg.setMinimumWidth(520)
        box = QVBoxLayout(dlg)
        editor = QPlainTextEdit()
        editor.setPlaceholderText(tr("gateway.import.placeholder"))
        editor.setMinimumHeight(200)
        file_btn = QPushButton(tr("gateway.import.load_file"))

        def _pick_file() -> None:
            path, _ = QFileDialog.getOpenFileName(
                dlg, tr("gateway.import.load_file"), "", "JSON Files (*.json);;All Files (*)"
            )
            if path:
                editor.setPlainText(Path(path).read_text(encoding="utf-8", errors="replace"))

        file_btn.clicked.connect(_pick_file)
        box.addWidget(file_btn)
        box.addWidget(editor)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dlg.accept)
        buttons.rejected.connect(dlg.reject)
        box.addWidget(buttons)

        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            self.import_json_with_preview(editor.toPlainText())
        except (ValueError, PermissionError, OSError) as exc:
            SilentMessageBox.warning(self, tr("gateway.import.title"), str(exc))

    def export_redacted_text(self) -> str:
        """Return redacted gateway config JSON containing zero plaintext secrets."""
        return self.store.export_redacted_json()

    def _export_redacted(self) -> None:
        payload = self.export_redacted_text()
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(payload)
        path, _ = QFileDialog.getSaveFileName(
            self, tr("gateway.btn.export"), "mcp-gateway-export.json", "JSON Files (*.json)"
        )
        if path:
            Path(path).write_text(payload, encoding="utf-8")
        self.status_message.emit(tr("gateway.export.done"), "ok")

    def refresh_servers_sync(self, server_id: str | None = None) -> list[GatewayServerStatus]:
        """Run one isolated discovery pass for upstream status + tool schemas and close cleanly."""

        async def _discover() -> tuple[list[GatewayServerStatus], dict[str, list[UpstreamToolEntry]]]:
            router = GatewayRouter(self.store, redactor=SecretRedactor())
            try:
                if server_id is not None:
                    statuses = [await router.refresh_server(server_id)]
                else:
                    statuses = await router.refresh_all()
                by_server: dict[str, list[UpstreamToolEntry]] = {}
                for entry in router.catalog_entries():
                    by_server.setdefault(entry.server_id, []).append(entry)
                return statuses, by_server
            finally:
                await router.close_all()

        self.store.load()
        statuses, by_server = asyncio.run(_discover())
        if server_id is None:
            self._statuses = {st.server_id: st for st in statuses}
            self._catalog_by_server = by_server
        else:
            for st in statuses:
                self._statuses[st.server_id] = st
            self._catalog_by_server[server_id] = by_server.get(server_id, [])
        self.reload()
        self.status_message.emit(tr("gateway.refreshed"), "info")
        return statuses

    def retranslate(self) -> None:
        self.filter_strip.retranslate()
        self.set_header(tr("gateway.title"), tr("gateway.lead"))
        self.search_edit.setPlaceholderText(tr("gateway.search"))
        self.add_btn.setText(tr("gateway.btn.add"))
        self.refresh_btn.setText(tr("gateway.btn.refresh"))
        self.server_table.setHorizontalHeaderLabels(
            [
                tr("gateway.col.name"),
                tr("gateway.col.transport"),
                tr("gateway.col.status"),
                tr("gateway.col.tools"),
                tr("gateway.col.profile"),
                tr("gateway.col.isolation"),
                "",
            ]
        )
        self.empty_state.set_content(
            tr("gateway.empty.title"),
            tr("gateway.empty.desc"),
            tr("gateway.btn.add"),
        )
        self.tool_list_title.setText(tr("gateway.reference.tools"))
        self.tool_search.setPlaceholderText(tr("gateway.reference.search"))
        self.tool_policy_note.setText(tr("gateway.reference.readonly"))
        self.configure_tools_btn.setText(tr("gateway.btn.edit"))
        self.rediscover_tools_btn.setText(tr("gateway.menu.discover"))
        self.schema_toggle_btn.setText(tr("gateway.reference.schema"))
        self.tools_header.set_texts(tr("gateway.details.tools_title"))
        self.logs_header.set_texts(tr("gateway.details.logs_title"))
        self.tools_table.setHorizontalHeaderLabels(
            [
                tr("gateway.tools.col.name"),
                tr("gateway.tools.col.raw"),
                tr("gateway.tools.col.desc"),
            ]
        )
        self.detail_tabs.retranslate()
        self.reload()

    def apply_theme(self) -> None:
        self.tool_search_icon.setIcon(icons.vector_icon("search", theme.TEXT_MUTED, 15))
        self.empty_state.apply_theme()
        mono = tokens.FONT_MONO
        for view in (self.schema_view, self.logs_view):
            view.setStyleSheet(f"font-family: {mono}; font-size: 11px;")
