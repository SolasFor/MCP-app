"""MCP Gateway page: automated server onboarding wizard, upstream health and schemas."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Callable

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QCloseEvent, QGuiApplication
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.redaction import SecretRedactor
from app.paths import user_data_dir
from app.ui import icons, theme
from app.ui.components.cards import EmptyState, SectionHeader
from app.ui.components.context_menu import MenuActionSpec
from app.ui.components.management_layout import (
    ManagementTabs, SelectionSummary, management_list, collection_with_toolbar, management_split, management_toolbar, selection_inspector,
)
from app.ui.components.modal_shell import ModalFooter
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.components.table import DataTable
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.gateway_add_wizard import AddMcpServerWizard, GatewayManualForm
from app.ui.i18n import gateway_tool_description, i18n, tr
from app.ui.pages.base import PageScaffold
from backend.automation.monitoring import MetricsRegistry
from backend.gateway.models import (
    GatewayServerStatus,
    ImportPreviewItem,
    TRANSPORT_STDIO,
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
        self._is_new = is_new
        self.saved_profile: UpstreamServerProfile | None = None

        self.setWindowTitle(
            tr("gateway.modal.title_add" if is_new else "gateway.modal.title_edit")
        )
        self.setMinimumWidth(560)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        self.form = GatewayManualForm(store, existing=existing, is_new=is_new, parent=self)
        self.form.validity_changed.connect(self._sync_save_btn)
        root.addWidget(self.form)

        # Compatibility aliases for existing fields
        self.id_edit = self.form.id_edit
        self.name_edit = self.form.name_edit
        self.cmd_edit = self.form.cmd_edit
        self.args_edit = self.form.args_edit
        self.cwd_edit = self.form.cwd_edit
        self.url_edit = self.form.url_edit
        self.auth_combo = self.form.auth_combo
        self.bearer_edit = self.form.bearer_edit
        self.profile_combo = self.form.profile_combo
        self.isolation_combo = self.form.isolation_combo
        self.allowed_tools_edit = self.form.allowed_tools_edit
        self.denied_tools_edit = self.form.denied_tools_edit
        self.timeout_spin = self.form.timeout_spin
        self.enabled_chk = self.form.enabled_chk
        self.autostart_chk = self.form.autostart_chk
        self.approved_chk = self.form.approve_chk
        self.allow_local_chk = self.form.allow_local_chk
        self.allow_redirects_chk = self.form.allow_redirects_chk
        self.notes_edit = self.form.notes_edit

        self.footer = ModalFooter(
            cancel_text=tr("common.cancel"),
            primary_text=tr("gateway.modal.btn_add" if is_new else "gateway.modal.btn_save"),
            parent=self,
        )
        self.test_btn = QPushButton(tr("gateway.modal.btn_test"), self.footer)
        self.test_btn.setObjectName("ModalGhostBtn")
        self.test_btn.setAutoDefault(False)
        self.test_btn.clicked.connect(self.form.test_connection)
        self.footer.left_slot.addWidget(self.test_btn)

        self.footer.cancel_btn.clicked.connect(self.reject)
        self.footer.primary_btn.clicked.connect(self._on_accept)
        root.addWidget(self.footer)
        self._sync_save_btn()

    def _sync_save_btn(self) -> None:
        self.footer.primary_btn.setEnabled(self.form.is_ready_to_save())

    def done(self, result: int) -> None:
        self.form.shutdown_workers(cleanup_staged=(result != int(QDialog.DialogCode.Accepted)))
        super().done(result)

    def closeEvent(self, event: QCloseEvent | None) -> None:  # noqa: N802
        self.form.shutdown_workers(
            cleanup_staged=(self.result() != int(QDialog.DialogCode.Accepted))
        )
        super().closeEvent(event)

    def _on_accept(self) -> None:
        saved = self.form.save_to_store()
        if saved is None:
            return
        self.saved_profile = saved
        self.accept()


class GatewayImportPreviewDialog(SilentDialog):
    """Owner-confirmation preview dialog for imported `mcpServers` JSON configurations."""

    def __init__(self, items: list[ImportPreviewItem], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("gateway.import.preview_title"))
        self.setMinimumWidth(540)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        summary = QPlainTextEdit(self)
        summary.setReadOnly(True)
        summary.setObjectName("GatewayImportPreview")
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

        self.approve_chk = QCheckBox(tr("gateway.import.approve_check"), self)
        self.approve_chk.setObjectName("ModalCheck")
        self.approve_chk.setChecked(False)
        self.enable_chk = QCheckBox(tr("gateway.import.enable_check"), self)
        self.enable_chk.setObjectName("ModalCheck")
        self.enable_chk.setChecked(False)
        layout.addWidget(self.approve_chk)
        layout.addWidget(self.enable_chk)

        self.footer = ModalFooter(
            cancel_text=tr("common.cancel"),
            primary_text=tr("gateway.modal.btn_import"),
            parent=self,
        )
        self.footer.primary_btn.setEnabled(False)
        self.approve_chk.toggled.connect(self.footer.primary_btn.setEnabled)
        self.footer.primary_btn.clicked.connect(self.accept)
        self.footer.cancel_btn.clicked.connect(self.reject)
        layout.addWidget(self.footer)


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
        self._redactor = redactor or SecretRedactor()
        self.store = GatewayConfigStore(self._config_path)
        self._statuses: dict[str, GatewayServerStatus] = {}
        self._catalog_by_server: dict[str, list[UpstreamToolEntry]] = {}
        self._row_server_ids: list[str] = []
        self._tool_switches: dict[str, ToggleSwitch] = {}

        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("UiInput")
        self.search_edit.textChanged.connect(lambda q: self.server_table.filter_rows(q))

        self.add_btn = self._make_btn(self._open_add_wizard, obj="Accent")
        self.refresh_btn = self._make_btn(lambda: self.refresh_servers_sync(), obj="Ghost")
        self.header_actions.addWidget(self.add_btn)
        self.collection_toolbar = management_toolbar(
            self.search_edit, (self.refresh_btn,), reference=True, show_filter_button=False,
        )

        self.table_card = QWidget()
        table_lay = QVBoxLayout(self.table_card)
        table_lay.setContentsMargins(0, 0, 0, 0)
        table_lay.setSpacing(0)
        self.server_table = DataTable(["", "", "", "", "", "", ""])
        self.server_table.setMinimumHeight(130)
        self.server_table.set_row_menu_provider(self._build_row_menu)
        self.server_table.itemSelectionChanged.connect(self._on_server_selected)
        table_lay.addWidget(self.server_table, 1)

        self.empty_state = EmptyState("gateway")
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
        i18n.language_changed.connect(self._on_global_language_changed)

    def _on_global_language_changed(self, *_args: object) -> None:
        if self.window() is self:
            self.retranslate()

    def shutdown(self) -> None:
        try:
            i18n.language_changed.disconnect(self._on_global_language_changed)
        except (TypeError, RuntimeError):
            pass

    def closeEvent(self, event: QCloseEvent | None) -> None:  # noqa: N802
        self.shutdown()
        super().closeEvent(event)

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
        tool_heading.setSpacing(6)
        self.tool_list_title = QLabel()
        self.tool_list_title.setObjectName("SectionTitle")
        self.tool_policy_info = QLabel()
        self.tool_policy_info.setFixedSize(16, 16)
        self.tool_policy_info.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.tool_policy_info.setCursor(Qt.CursorShape.WhatsThisCursor)
        self.tool_policy_info.setPixmap(icons.vector_icon("info", theme.TEXT_MUTED, 14).pixmap(14, 14))
        tool_heading.addWidget(self.tool_list_title)
        tool_heading.addWidget(self.tool_policy_info)
        tool_heading.addStretch(1)
        tool_heading.addWidget(self.tool_count)
        tools_lay.addLayout(tool_heading)
        self._tool_controls_bar = QWidget()
        controls_row = QHBoxLayout(self._tool_controls_bar)
        controls_row.setContentsMargins(0, 0, 0, 0)
        controls_row.setSpacing(6)
        self.tool_search = QLineEdit()
        self.tool_search.setObjectName("UiInput")
        self.tool_search.setFixedHeight(34)
        self.tool_search.setClearButtonEnabled(True)
        self.tool_search_icon = self.tool_search.addAction(icons.vector_icon("search", theme.TEXT_MUTED, 15), QLineEdit.ActionPosition.LeadingPosition)
        self.tool_search.textChanged.connect(lambda _text: self._render_reference_tools())
        self.enable_all_tools_btn = QPushButton()
        self.enable_all_tools_btn.setObjectName("ExtPillBtn")
        self.enable_all_tools_btn.clicked.connect(lambda: self._set_all_tools_enabled(True))
        self.disable_all_tools_btn = QPushButton()
        self.disable_all_tools_btn.setObjectName("ExtPillBtn")
        self.disable_all_tools_btn.clicked.connect(lambda: self._set_all_tools_enabled(False))
        controls_row.addWidget(self.tool_search, 1)
        controls_row.addWidget(self.enable_all_tools_btn)
        controls_row.addWidget(self.disable_all_tools_btn)
        tools_lay.addWidget(self._tool_controls_bar)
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
        self._tool_controls_bar.setVisible(not visible)

    def _update_tool_policy_note(self, profile: UpstreamServerProfile | None) -> None:
        inactive = profile is not None and (not profile.enabled or not profile.approved_by_owner)
        tip = tr("gateway.reference.policy_note_inactive" if inactive else "gateway.reference.policy_note")
        self.tool_policy_info.setToolTip(tip)
        self.tool_policy_info.setAccessibleDescription(tip)
        self.tool_list_title.setToolTip(tip)

    def _update_tool_counters(
        self,
        profile: UpstreamServerProfile | None,
        entries: list[UpstreamToolEntry],
        matched_count: int | None = None,
    ) -> None:
        total = len(entries)
        enabled_count = (
            sum(1 for entry in entries if profile.is_tool_allowed(entry.raw_name))
            if profile is not None
            else 0
        )
        has_filter = bool(self.tool_search.text().strip())
        shown = matched_count if matched_count is not None else total
        if has_filter:
            self.tool_count.setText(
                tr("tools.counter.filtered_enabled", shown=shown, enabled=enabled_count, total=total)
            )
        else:
            self.tool_count.setText(tr("tools.counter.enabled", enabled=enabled_count, total=total))
        has_tools = profile is not None and total > 0
        self.enable_all_tools_btn.setEnabled(has_tools and enabled_count < total)
        self.disable_all_tools_btn.setEnabled(has_tools and enabled_count > 0)

    def _render_reference_tools(self) -> None:
        self._tool_switches.clear()
        while self.reference_tool_rows.count():
            item = self.reference_tool_rows.takeAt(0)
            widget = item.widget() if item is not None else None
            if widget is not None:
                widget.hide()
                widget.setParent(None)
                widget.deleteLater()
        sid = self._selected_server_id()
        profile = self.store.get(sid) if sid else None
        self._update_tool_policy_note(profile)
        entries = self._catalog_by_server.get(sid, []) if sid else []
        resolved_descs = {
            entry.raw_name: (gateway_tool_description(sid, entry) if sid else "")
            for entry in entries
        }
        query = self.tool_search.text().strip().casefold()
        matched = [
            entry
            for entry in entries
            if query in entry.raw_name.casefold()
            or (query and query in resolved_descs.get(entry.raw_name, "").casefold())
        ]
        self._update_tool_counters(profile, entries, len(matched))
        self.configure_tools_btn.setEnabled(profile is not None)
        self.rediscover_tools_btn.setEnabled(profile is not None)
        inactive = profile is None or not profile.enabled or not profile.approved_by_owner
        for entry in matched[:250]:
            row = QWidget()
            row.setObjectName("ReferenceKV")
            row.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            row.setMinimumHeight(40)
            layout = QHBoxLayout(row)
            layout.setContentsMargins(0, 5, 0, 5)
            layout.setSpacing(10)
            text_col = QVBoxLayout()
            text_col.setContentsMargins(0, 0, 0, 0)
            text_col.setSpacing(2)
            name = QLabel(entry.raw_name)
            name.setTextFormat(Qt.TextFormat.PlainText)
            name.setObjectName("ReferenceToolName")
            name.setWordWrap(True)
            text_col.addWidget(name)
            clean_desc = resolved_descs.get(entry.raw_name, "")
            if clean_desc:
                desc = QLabel(clean_desc)
                desc.setTextFormat(Qt.TextFormat.PlainText)
                desc.setObjectName("ExtToolDesc")
                desc.setWordWrap(True)
                text_col.addWidget(desc)
            allowed = bool(profile is not None and profile.is_tool_allowed(entry.raw_name))
            switch = ToggleSwitch()
            switch.blockSignals(True)
            switch.setChecked(allowed)
            switch.blockSignals(False)
            switch.setEnabled(profile is not None)
            switch.setProperty("gatewayServerId", sid or "")
            switch.setProperty("gatewayToolName", entry.raw_name)
            tip = tr(
                "gateway.reference.toggle_tip_inactive" if inactive else "gateway.reference.toggle_tip",
                tool=entry.raw_name,
            )
            switch.setToolTip(tip)
            switch.setAccessibleName(tip)
            if sid:
                switch.toggled.connect(
                    lambda checked, s=sid, t=entry.raw_name, w=switch: self._on_tool_toggled(s, t, checked, w)
                )
            self._tool_switches[entry.raw_name] = switch
            layout.addLayout(text_col, 1)
            layout.addWidget(switch, 0, Qt.AlignmentFlag.AlignVCenter)
            self.reference_tool_rows.addWidget(row)
        if len(matched) > 250:
            more = QLabel(tr("gateway.reference.narrow_search", count=len(matched)))
            more.setWordWrap(True)
            self.reference_tool_rows.addWidget(more)
        self.reference_tool_rows.addStretch(1)

    def _on_tool_toggled(
        self,
        server_id: str,
        raw_tool_name: str,
        enabled: bool,
        switch: ToggleSwitch,
    ) -> None:
        known_tools = [entry.raw_name for entry in self._catalog_by_server.get(server_id, ())]
        entries = self._catalog_by_server.get(server_id, [])
        try:
            updated = self.store.set_tool_enabled(
                server_id,
                raw_tool_name,
                enabled,
                known_tools=known_tools,
            )
        except Exception as exc:  # noqa: BLE001
            try:
                self.store.reload_if_changed()
            except OSError:
                pass
            actual_profile = self.store.get(server_id)
            actual_state = bool(actual_profile is not None and actual_profile.is_tool_allowed(raw_tool_name))
            switch.blockSignals(True)
            switch.setChecked(actual_state)
            switch.blockSignals(False)
            self._update_tool_policy_note(actual_profile)
            self._update_tool_counters(actual_profile, entries, len(self._tool_switches))
            detail = self._redactor.redact_text(str(exc))
            msg = tr("gateway.reference.save_error", tool=raw_tool_name, reason=detail)
            self.status_message.emit(msg, "err")
            return

        actual_state = updated.is_tool_allowed(raw_tool_name)
        if switch.isChecked() != actual_state:
            switch.blockSignals(True)
            switch.setChecked(actual_state)
            switch.blockSignals(False)
        self._update_tool_policy_note(updated)
        self._update_tool_counters(updated, entries, len(self._tool_switches))
        self.config_changed.emit()

    def _set_all_tools_enabled(self, enabled: bool) -> None:
        sid = self._selected_server_id()
        if not sid:
            return
        entries = self._catalog_by_server.get(sid, [])
        known_tools = [entry.raw_name for entry in entries]
        try:
            updated = self.store.set_all_tools_enabled(
                sid,
                enabled,
                known_tools=known_tools,
            )
        except Exception as exc:  # noqa: BLE001
            try:
                self.store.reload_if_changed()
            except OSError:
                pass
            actual_profile = self.store.get(sid)
            for raw_name, sw in self._tool_switches.items():
                actual_state = bool(actual_profile is not None and actual_profile.is_tool_allowed(raw_name))
                sw.blockSignals(True)
                sw.setChecked(actual_state)
                sw.blockSignals(False)
            self._update_tool_policy_note(actual_profile)
            self._update_tool_counters(actual_profile, entries, len(self._tool_switches))
            detail = self._redactor.redact_text(str(exc))
            self.status_message.emit(tr("gateway.reference.bulk_error", reason=detail), "err")
            return

        for raw_name, sw in self._tool_switches.items():
            actual_state = updated.is_tool_allowed(raw_name)
            if sw.isChecked() != actual_state:
                sw.blockSignals(True)
                sw.setChecked(actual_state)
                sw.blockSignals(False)
        self._update_tool_policy_note(updated)
        self._update_tool_counters(updated, entries, len(self._tool_switches))
        self.config_changed.emit()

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
            self.tools_table.setItem(idx, 2, QTableWidgetItem(gateway_tool_description(sid, entry)))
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
        wiz = AddMcpServerWizard(self.store, initial_mode=AddMcpServerWizard.MODE_MANUAL, parent=self)
        if wiz.exec() == QDialog.DialogCode.Accepted and wiz.saved_server_ids:
            self.reload()
            self.config_changed.emit()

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
        self.store.reload_if_changed()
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
        self.store.reload_if_changed()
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
            self.status_message.emit(tr("gateway.import.no_servers"), "info")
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
        )
        self.tool_list_title.setText(tr("gateway.reference.tools"))
        self.tool_search.setPlaceholderText(tr("gateway.reference.search"))
        self.enable_all_tools_btn.setText(tr("tools.btn.enable_all"))
        self.disable_all_tools_btn.setText(tr("tools.btn.disable_all"))
        sid = self._selected_server_id()
        self._update_tool_policy_note(self.store.get(sid) if sid else None)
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
        self.tool_policy_info.setPixmap(icons.vector_icon("info", theme.TEXT_MUTED, 14).pixmap(14, 14))
        self.empty_state.apply_theme()
        for sw in self.reference_tool_host.findChildren(ToggleSwitch):
            sw.apply_theme()
        rule = theme.mono_font_css_rule(-2)
        for view in (self.schema_view, self.logs_view):
            view.setStyleSheet(rule)
