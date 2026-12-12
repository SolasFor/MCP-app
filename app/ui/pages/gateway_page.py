"""MCP Gateway page: automated server onboarding wizard, upstream health and schemas."""
from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path
from typing import Callable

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
from app.ui.components.cards import EmptyState, FlowLayout, SectionHeader
from app.ui.components.context_menu import MenuActionSpec
from app.ui.components.management_layout import (
    ManagementTabs, SelectionSummary, inspector_scroll, management_list, collection_with_toolbar, management_split, management_toolbar, selection_inspector,
)
from app.ui.components.modal_shell import ModalFooter, ModalSegmentBar
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.components.table import DataTable
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.gateway_add_wizard import (
    AddMcpServerWizard,
    GatewayManualForm,
    _CancelableAsyncWorker,
)
from app.ui.i18n import gateway_tool_description, i18n, tr
from app.ui.pages.base import PageScaffold
from app.ui.pages.extensions_page import _short_client_id, load_oauth_clients_for_extension_dialog
from backend.monitoring import MetricsRegistry
from backend.gateway.models import (
    GatewayServerStatus,
    ImportPreviewItem,
    TRANSPORT_STDIO,
    UpstreamServerProfile,
    UpstreamToolEntry,
)
from backend.gateway.router import GatewayRouter
from backend.gateway.store import GatewayConfigConflictError, GatewayConfigStore, solidworks_mcp_template
from backend.oauth_store import default_store_path

_ACTIVE_GATEWAY_WORKERS: set[_CancelableAsyncWorker] = set()


class _GatewayRefreshWorker(_CancelableAsyncWorker):
    finished_refresh = pyqtSignal(object, object, object)  # statuses, by_server, err_text

    def run(self) -> None:
        try:
            statuses, by_server = self._run_coro()
            if not self.cancel_event.is_set():
                self.finished_refresh.emit(statuses, by_server, "")
        except asyncio.CancelledError:
            return
        except Exception as exc:  # noqa: BLE001
            if not self.cancel_event.is_set():
                self.finished_refresh.emit([], {}, f"{type(exc).__name__}: {exc}")


class GatewayClientAccessDialog(SilentDialog):
    """Owner dialog selecting which registered OAuth clients may use an upstream Gateway server."""

    MODE_ALL = "all"
    MODE_SELECTED = "selected"

    def __init__(
        self,
        profile: UpstreamServerProfile,
        *,
        oauth_clients: list[dict[str, str]] | None = None,
        clients_error: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._profile = profile
        self._clients_error = (clients_error or "").strip()
        self.setWindowTitle(tr("gateway.clients.dlg_title", name=profile.name or profile.server_id))
        fm = self.fontMetrics()
        self.setMinimumWidth(480)

        self._selected_clients: set[str] = set(profile.allowed_clients)
        self._mode = self.MODE_SELECTED if (profile.restrict_clients or profile.allowed_clients) else self.MODE_ALL

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        if self._clients_error:
            err_banner = QLabel(tr("extensions.dlg.clients_load_error", reason=self._clients_error), self)
            err_banner.setObjectName("ExtErrorBanner")
            err_banner.setWordWrap(True)
            root.addWidget(err_banner)

        self.mode_bar = ModalSegmentBar(
            (
                (self.MODE_ALL, tr("gateway.clients.mode_all")),
                (self.MODE_SELECTED, tr("gateway.clients.mode_selected")),
            ),
            self,
        )
        self.mode_bar.set_current(self._mode, emit=False)
        self.mode_bar.changed.connect(self._on_mode_changed)
        root.addWidget(self.mode_bar)

        self.empty_selected_banner = QLabel(tr("gateway.clients.empty_selected_warn"), self)
        self.empty_selected_banner.setObjectName("ModalBannerWarn")
        self.empty_selected_banner.setWordWrap(True)
        root.addWidget(self.empty_selected_banner)

        self.list_panel = QWidget(self)
        lp_lay = QVBoxLayout(self.list_panel)
        lp_lay.setContentsMargins(0, 0, 0, 0)
        lp_lay.setSpacing(8)

        hdr_row = QHBoxLayout()
        hdr_row.setContentsMargins(0, 0, 0, 0)
        hdr_lbl = QLabel(tr("extensions.dlg.allowed_clients"), self.list_panel)
        hdr_lbl.setObjectName("ExtSectionTitle")
        self.clients_counter = QLabel(self.list_panel)
        self.clients_counter.setObjectName("ExtCounter")
        hdr_row.addWidget(hdr_lbl)
        hdr_row.addStretch(1)
        hdr_row.addWidget(self.clients_counter)
        lp_lay.addLayout(hdr_row)

        self.client_search = QLineEdit(self.list_panel)
        self.client_search.setObjectName("ExtSearchInput")
        self.client_search.setPlaceholderText(tr("extensions.dlg.search_clients"))
        self.client_search.setClearButtonEnabled(True)
        self.client_search.textChanged.connect(self._filter_clients)
        lp_lay.addWidget(self.client_search)

        pills_row = QHBoxLayout()
        pills_row.setContentsMargins(0, 0, 0, 0)
        pills_row.setSpacing(8)
        self.select_all_btn = QPushButton(tr("extensions.dlg.select_all"), self.list_panel)
        self.select_all_btn.setObjectName("ExtPillBtn")
        self.select_all_btn.setAutoDefault(False)
        self.select_all_btn.clicked.connect(self._select_all_visible)
        self.clear_selection_btn = QPushButton(tr("extensions.dlg.clear_selection"), self.list_panel)
        self.clear_selection_btn.setObjectName("ExtPillBtn")
        self.clear_selection_btn.setAutoDefault(False)
        self.clear_selection_btn.clicked.connect(self._clear_all)
        pills_row.addWidget(self.select_all_btn)
        pills_row.addWidget(self.clear_selection_btn)
        pills_row.addStretch(1)
        lp_lay.addLayout(pills_row)

        self._client_rows: list[tuple[str, str, QCheckBox]] = []
        self.clients_scroll = QScrollArea(self.list_panel)
        self.clients_scroll.setObjectName("ExtListBox")
        self.clients_scroll.setWidgetResizable(True)
        self.clients_scroll.setFrameShape(QFrame.Shape.NoFrame)
        list_max_h = max(160, fm.height() * 8 + 24)
        self.clients_scroll.setMaximumHeight(list_max_h)

        vp = QWidget(self.clients_scroll)
        vp.setObjectName("ExtListViewport")
        vp_lay = QVBoxLayout(vp)
        vp_lay.setContentsMargins(10, 8, 10, 8)
        vp_lay.setSpacing(4)

        entries = [
            {
                "client_id": str(c.get("client_id") or "").strip(),
                "display_name": str(c.get("display_name") or c.get("client_name") or c.get("client_id") or "").strip(),
            }
            for c in (oauth_clients or [])
            if str(c.get("client_id") or "").strip()
        ]
        known_ids = {c["client_id"] for c in entries}
        for orphan_id in sorted(self._selected_clients - known_ids):
            entries.append(
                {
                    "client_id": orphan_id,
                    "display_name": f"{_short_client_id(orphan_id)} ({tr('extensions.dlg.client_unknown_suffix')})",
                }
            )

        for entry in entries:
            cid = entry["client_id"]
            dname = entry["display_name"]
            chk = QCheckBox(dname, vp)
            chk.setObjectName("ExtCheckItem")
            chk.setToolTip(f"{dname}\nID: {cid}")
            chk.setChecked(cid in self._selected_clients)
            chk.toggled.connect(lambda checked, client_id=cid: self._on_client_toggled(client_id, checked))
            vp_lay.addWidget(chk)
            self._client_rows.append((cid, f"{dname} {cid}".lower(), chk))

        self._clients_empty_label = QLabel(tr("extensions.dlg.clients_empty"), vp)
        self._clients_empty_label.setObjectName("ExtModeDesc")
        self._clients_empty_label.setWordWrap(True)
        vp_lay.addWidget(self._clients_empty_label)
        vp_lay.addStretch(1)
        self.clients_scroll.setWidget(vp)
        row_h = max(26, fm.height() + 10)
        if 1 <= len(self._client_rows) <= 6:
            self.clients_scroll.setMinimumHeight(min(list_max_h, len(self._client_rows) * row_h + 18))
        else:
            self.clients_scroll.setMinimumHeight(max(84, fm.height() * 3 + 20))
        lp_lay.addWidget(self.clients_scroll, 1)
        root.addWidget(self.list_panel, 1)

        footer = ModalFooter(
            cancel_text=tr("common.cancel"),
            primary_text=tr("gateway.modal.btn_save"),
            parent=self,
        )
        self.cancel_btn = footer.cancel_btn
        self.save_btn = footer.primary_btn
        self.cancel_btn.clicked.connect(self.reject)
        self.save_btn.clicked.connect(self.accept)
        self.save_btn.setEnabled(not bool(self._clients_error))
        root.addWidget(footer)

        if self._clients_error:
            self.select_all_btn.setEnabled(False)
            self.clear_selection_btn.setEnabled(False)

        self._filter_clients(self.client_search.text())
        self._sync_mode_ui()
        theme.apply_to_widget(self)

    def _on_mode_changed(self, mode: str) -> None:
        self._mode = mode if mode in (self.MODE_ALL, self.MODE_SELECTED) else self.MODE_ALL
        self._sync_mode_ui()

    def _sync_mode_ui(self) -> None:
        is_sel = self._mode == self.MODE_SELECTED
        self.list_panel.setVisible(is_sel)
        self.empty_selected_banner.setVisible(is_sel and not self._selected_clients)
        self.clients_counter.setText(tr("extensions.dlg.selected_count", count=len(self._selected_clients)))
        self.adjustSize()

    def _on_client_toggled(self, client_id: str, checked: bool) -> None:
        if checked:
            self._selected_clients.add(client_id)
        else:
            self._selected_clients.discard(client_id)
        self._sync_mode_ui()

    def _filter_clients(self, query: str) -> None:
        q = (query or "").strip().lower()
        visible_count = 0
        for _cid, haystack, chk in self._client_rows:
            matches = (not q) or (q in haystack)
            chk.setVisible(matches)
            if matches:
                visible_count += 1
        if visible_count == 0:
            self._clients_empty_label.setText(
                tr("extensions.dlg.clients_no_match" if self._client_rows and q else "extensions.dlg.clients_empty")
            )
            self._clients_empty_label.setVisible(True)
        else:
            self._clients_empty_label.setVisible(False)
        if not self._clients_error:
            self.select_all_btn.setEnabled(visible_count > 0)
            self.clear_selection_btn.setEnabled(bool(self._selected_clients) or bool(self._client_rows))

    def _select_all_visible(self) -> None:
        for cid, _haystack, chk in self._client_rows:
            if chk.isVisible():
                self._selected_clients.add(cid)
                chk.blockSignals(True)
                chk.setChecked(True)
                chk.blockSignals(False)
        self._sync_mode_ui()

    def _clear_all(self) -> None:
        self._selected_clients.clear()
        for _cid, _haystack, chk in self._client_rows:
            chk.blockSignals(True)
            chk.setChecked(False)
            chk.blockSignals(False)
        self._sync_mode_ui()

    def restrict_clients(self) -> bool:
        return self._mode == self.MODE_SELECTED

    def allowed_clients(self) -> tuple[str, ...]:
        if self._mode != self.MODE_SELECTED:
            return ()
        ordered: list[str] = []
        seen: set[str] = set()
        for cid, _haystack, _chk in self._client_rows:
            if cid in self._selected_clients and cid not in seen:
                ordered.append(cid)
                seen.add(cid)
        for cid in sorted(self._selected_clients - seen):
            ordered.append(cid)
        return tuple(ordered)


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
        bounds = self.content_bounds()
        self.setMinimumSize(min(560, bounds.width()), min(560, bounds.height()))
        self.setMaximumHeight(bounds.height())

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        self.form = GatewayManualForm(store, existing=existing, is_new=is_new, parent=self)
        self.form.validity_changed.connect(self._sync_save_btn)
        root.addWidget(self.scroll_body(self.form), 1)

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
        metrics_registry: MetricsRegistry | None = None,
        oauth_store_path_fn: Callable[[], Path] | None = None,
        oauth_url_provider: Callable[[], str] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(scroll=False, parent=parent)
        self.content.setSpacing(10)
        self._config_path = config_path or (user_data_dir() / "gateway" / "servers.json")
        self._redactor = redactor or SecretRedactor()
        self._oauth_store_path_fn = oauth_store_path_fn or default_store_path
        self._oauth_url_provider = oauth_url_provider
        self.store = GatewayConfigStore(self._config_path)
        self._statuses: dict[str, GatewayServerStatus] = {}
        self._catalog_by_server: dict[str, list[UpstreamToolEntry]] = {}
        self._row_server_ids: list[str] = []
        self._tool_switches: dict[str, ToggleSwitch] = {}
        self._oauth_clients_cache: list[dict[str, str]] = []
        self._oauth_clients_error: str = ""
        self._refresh_worker: _GatewayRefreshWorker | None = None
        self._refresh_generation: int = 0
        self._refreshing_ids: set[str] = set()
        self._closing = False

        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("UiInput")
        self.search_edit.textChanged.connect(lambda q: self.server_table.filter_rows(q))

        self.add_btn = self._make_btn(self._open_add_wizard, obj="Accent")
        self.refresh_btn = self._make_btn(lambda: self.refresh_servers_async(), obj="Ghost")
        self.header_actions.addWidget(self.add_btn)
        self.collection_toolbar = management_toolbar(
            self.search_edit, (self.refresh_btn,), reference=True, show_filter_button=False,
        )

        self.corrupt_banner = QLabel()
        self.corrupt_banner.setObjectName("ModalBannerErr")
        self.corrupt_banner.setWordWrap(True)
        self.corrupt_banner.hide()
        self.content.addWidget(self.corrupt_banner)

        self.table_card = QWidget()
        table_lay = QVBoxLayout(self.table_card)
        table_lay.setContentsMargins(0, 0, 0, 0)
        table_lay.setSpacing(0)
        self.server_table = DataTable(["", "", "", "", "", "", ""])
        self.server_table.setMinimumHeight(130)
        # Long localized states must not reduce the server name to a single letter.
        self.server_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.server_table.set_row_menu_provider(self._build_row_menu)
        self.server_table.itemSelectionChanged.connect(self._on_server_selected)
        table_lay.addWidget(self.server_table, 1)

        self.empty_state = EmptyState("gateway")
        list_panel = management_list(self.table_card, self.empty_state)

        self.detail_tabs = ManagementTabs()
        self._build_detail_tabs()
        self.selection_summary = SelectionSummary(self.server_table, 0, (1, 2, 3, 4), (0, 2, 6), icon="gateway")
        self.selection_summary.set_reference_fields(self._reference_gateway_fields)
        self.content.addWidget(management_split(
            collection_with_toolbar(self.collection_toolbar, list_panel), selection_inspector(self.selection_summary, self.detail_tabs, overview_index=0, actions=("edit", "discover")),
        ), 1)

        self.retranslate()
        self.apply_theme()
        self.reload()
        i18n.language_changed.connect(self._on_global_language_changed)

    def _on_global_language_changed(self, *_args: object) -> None:
        if self.window() is self:
            self.retranslate()

    def shutdown(self) -> None:
        self._closing = True
        self.cancel_refresh(wait_ms=250)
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
        self.tool_list_title.setWordWrap(True)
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

        scope_row = FlowLayout(spacing=6)
        self.client_scope_lbl = QLabel()
        self.client_scope_lbl.setObjectName("FieldLabel")
        self.client_scope_combo = SafeComboBox()
        self.client_scope_combo.setObjectName("UiCombo")
        self.client_scope_combo.setMaximumWidth(330)
        self.client_scope_combo.setSizeAdjustPolicy(SafeComboBox.SizeAdjustPolicy.AdjustToContents)
        self.client_scope_combo.currentIndexChanged.connect(lambda _i: self._on_client_scope_changed())
        self.client_access_btn = QPushButton()
        self.client_access_btn.setObjectName("ExtPillBtn")
        self.client_access_btn.clicked.connect(self._edit_client_access_selected)
        self.reset_client_tools_btn = QPushButton()
        self.reset_client_tools_btn.setObjectName("ExtPillBtn")
        self.reset_client_tools_btn.clicked.connect(self._reset_selected_client_tools)
        self.reset_client_tools_btn.hide()
        scope_row.addWidget(self.client_scope_lbl)
        scope_row.addWidget(self.client_scope_combo)
        scope_row.addWidget(self.client_access_btn)
        scope_row.addWidget(self.reset_client_tools_btn)
        tools_lay.addLayout(scope_row)

        self.client_scope_note = QLabel()
        self.client_scope_note.setObjectName("Hint")
        self.client_scope_note.setWordWrap(True)
        self.client_scope_note.hide()
        tools_lay.addWidget(self.client_scope_note)

        self._tool_controls_bar = QWidget()
        controls = QVBoxLayout(self._tool_controls_bar)
        controls.setContentsMargins(0, 0, 0, 0)
        controls.setSpacing(6)
        controls_row = FlowLayout(spacing=6)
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
        controls.addWidget(self.tool_search)
        controls.addLayout(controls_row)
        controls_row.addWidget(self.enable_all_tools_btn)
        controls_row.addWidget(self.disable_all_tools_btn)
        tools_lay.addWidget(self._tool_controls_bar)
        self.reference_tool_scroll = QScrollArea()
        self.reference_tool_scroll.setWidgetResizable(True)
        self.reference_tool_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.reference_tool_scroll.setObjectName("ReferenceOverview")
        self.reference_tool_scroll.setMinimumHeight(92)
        self.reference_tool_host = QWidget()
        self.reference_tool_rows = QVBoxLayout(self.reference_tool_host)
        self.reference_tool_rows.setContentsMargins(0, 0, 0, 0)
        self.reference_tool_rows.setSpacing(0)
        self.reference_tool_scroll.setWidget(self.reference_tool_host)
        tools_lay.addWidget(self.reference_tool_scroll, 1)
        tool_actions = FlowLayout(spacing=6)
        self.configure_tools_btn = QPushButton()
        self.configure_tools_btn.clicked.connect(lambda: self._edit_server(sid) if (sid := self._selected_server_id()) else None)
        self.rediscover_tools_btn = QPushButton()
        self.rediscover_tools_btn.clicked.connect(lambda: self.refresh_servers_async(sid) if (sid := self._selected_server_id()) else None)
        self.schema_toggle_btn = QPushButton()
        self.schema_toggle_btn.setCheckable(True)
        tool_actions.addWidget(self.configure_tools_btn)
        tool_actions.addWidget(self.rediscover_tools_btn)
        tool_actions.addWidget(self.schema_toggle_btn)
        tools_lay.addLayout(tool_actions)
        self.tools_header.hide()
        self.tools_table = DataTable(["", "", ""], minimum_rows=3)
        self.tools_table.itemSelectionChanged.connect(self._on_tool_selected)
        self.schema_view = QPlainTextEdit()
        self.schema_view.setObjectName("ConsoleLog")
        self.schema_view.setReadOnly(True)
        self.schema_view.setMinimumHeight(64)
        self.schema_panel = management_split(self.tools_table, self.schema_view)
        self.schema_panel.setMinimumHeight(204)
        self.schema_panel.hide()
        tools_lay.addWidget(self.schema_panel, 1)
        self.schema_toggle_btn.toggled.connect(self._toggle_schema_view)
        self.detail_tabs.add_section(inspector_scroll(tools_pane), "gateway.details.tools_title", self.tools_header)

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
                callback=lambda s=sid: self.refresh_servers_async(s),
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





    def _load_registered_clients(self) -> tuple[list[dict[str, str]], str]:
        store_path = self._oauth_store_path_fn() if callable(self._oauth_store_path_fn) else default_store_path()
        oauth_url = ""
        if callable(self._oauth_url_provider):
            try:
                oauth_url = str(self._oauth_url_provider() or "")
            except Exception:  # noqa: BLE001
                oauth_url = ""
        clients, err = load_oauth_clients_for_extension_dialog(Path(store_path), oauth_url)
        self._oauth_clients_cache = list(clients)
        self._oauth_clients_error = str(err or "")
        return self._oauth_clients_cache, self._oauth_clients_error

    def _selected_client_scope(self) -> str:
        if not hasattr(self, "client_scope_combo"):
            return ""
        return str(self.client_scope_combo.currentData() or "").strip()

    def _populate_client_scope_combo(self, profile: UpstreamServerProfile | None = None) -> None:
        if not hasattr(self, "client_scope_combo"):
            return
        cur_cid = self._selected_client_scope()
        clients, _err = self._load_registered_clients()
        known_ids = {c["client_id"] for c in clients}
        entries = list(clients)
        if profile is not None:
            extras = set(profile.allowed_clients) | set(profile.client_tool_policies)
            for orphan in sorted(extras - known_ids):
                entries.append(
                    {
                        "client_id": orphan,
                        "display_name": f"{_short_client_id(orphan)} ({tr('extensions.dlg.client_unknown_suffix')})",
                    }
                )
        self.client_scope_combo.blockSignals(True)
        self.client_scope_combo.clear()
        self.client_scope_combo.addItem(tr("gateway.scope.global"), "")
        for c in entries:
            self.client_scope_combo.addItem(c["display_name"], c["client_id"])
        idx = self.client_scope_combo.findData(cur_cid)
        self.client_scope_combo.setCurrentIndex(idx if idx >= 0 else 0)
        self.client_scope_combo.blockSignals(False)

    def _on_client_scope_changed(self) -> None:
        self._render_reference_tools()

    def _client_access_summary(self, profile: UpstreamServerProfile) -> str:
        if profile.policy_corrupt:
            return tr("gateway.status.corrupt")
        if profile.restrict_clients or profile.allowed_clients:
            if not profile.allowed_clients:
                return tr("gateway.clients.summary_none")
            return tr("gateway.clients.summary_selected", count=len(profile.allowed_clients))
        return tr("gateway.clients.summary_all")

    def _reference_gateway_fields(self, row: int) -> list[tuple[str, str]]:
        if not (0 <= row < len(self._row_server_ids)):
            return []
        sid = self._row_server_ids[row]
        prof = self.store.get(sid)
        if prof is None:
            return []
        st = self._statuses.get(sid)
        if st is not None:
            proto = st.protocol_version or tr("gateway.reference.not_probed")
            caps = ", ".join(st.capabilities) if st.capabilities else (
                tr("gateway.reference.no_tools_cap") if not st.tools_supported else "—"
            )
        else:
            proto = tr("gateway.reference.not_probed")
            caps = tr("gateway.reference.not_probed")
        return [
            (tr("gateway.reference.protocol"), proto),
            (tr("gateway.reference.capabilities"), caps),
            (tr("gateway.reference.client_access"), self._client_access_summary(prof)),
        ]

    def reload(self) -> None:
        self.store.load()
        profiles = self.store.list_profiles()
        if self.store.last_load_error:
            self.corrupt_banner.setText(tr("gateway.reference.corrupt_banner", reason=self.store.last_load_error))
            self.corrupt_banner.show()
        elif self.store.corrupt_servers:
            reason = "; ".join(f"{k}: {v}" for k, v in sorted(self.store.corrupt_servers.items()))
            self.corrupt_banner.setText(tr("gateway.reference.corrupt_banner", reason=reason))
            self.corrupt_banner.show()
        else:
            self.corrupt_banner.hide()

        self._row_server_ids = [p.server_id for p in profiles]
        if not profiles:
            self.table_card.hide()
            self.empty_state.show()
            self.server_table.setRowCount(0)
            self._populate_client_scope_combo(None)
            self._on_server_selected()
            return

        self.empty_state.hide()
        self.table_card.show()
        selected_id = self._selected_server_id()
        self.server_table.setRowCount(len(profiles))
        restore_row = 0
        for row, prof in enumerate(profiles):
            st = self._statuses.get(prof.server_id)
            if prof.server_id in self._refreshing_ids:
                status_text = tr("gateway.status.checking")
                tone = "warn"
            elif prof.policy_corrupt:
                status_text = tr("gateway.status.corrupt")
                tone = "err"
            elif not prof.approved_by_owner:
                status_text = tr("gateway.status.unapproved")
                tone = "idle"
            elif not prof.enabled:
                status_text = tr("gateway.status.disabled")
                tone = "idle"
            elif st is not None and not st.tools_supported:
                status_text = tr("gateway.status.no_tools")
                tone = "warn"
            elif st is not None:
                status_text = tr(f"gateway.status.{st.health}")
                tone = {"healthy": "ok", "degraded": "warn", "error": "err"}.get(st.health, "idle")
            else:
                # An enabled remote endpoint may be healthy; no discovery result is not a stop.
                status_text = tr("gateway.status.stopped" if prof.transport == TRANSPORT_STDIO else "gateway.reference.not_probed")
                tone = "idle"

            tools_count = len(self._catalog_by_server.get(prof.server_id, ()))
            if st is not None and st.tool_count > tools_count:
                tools_count = st.tool_count

            name_item = QTableWidgetItem(f"{prof.name} ({prof.server_id})")
            name_item.setData(Qt.ItemDataRole.UserRole, prof.server_id)
            self.server_table.setItem(row, 0, name_item)
            self.server_table.setItem(row, 1, QTableWidgetItem(prof.transport))
            self.server_table.setItem(row, 2, QTableWidgetItem(status_text))
            self.server_table.item(row, 2).setToolTip(status_text)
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
        client_id = self._selected_client_scope()
        total = len(entries)
        if profile is None:
            enabled_count = 0
        elif client_id:
            enabled_count = sum(
                1 for entry in entries if profile.is_tool_allowed_for_client(client_id, entry.raw_name)
            )
        else:
            enabled_count = sum(1 for entry in entries if profile.is_tool_allowed(entry.raw_name))
        has_filter = bool(self.tool_search.text().strip())
        shown = matched_count if matched_count is not None else total
        if has_filter:
            self.tool_count.setText(
                tr("tools.counter.filtered_enabled", shown=shown, enabled=enabled_count, total=total)
            )
        else:
            self.tool_count.setText(tr("tools.counter.enabled", enabled=enabled_count, total=total))
        client_allowed_srv = bool(profile is not None and (not client_id or profile.is_client_allowed(client_id)))
        has_tools = profile is not None and total > 0 and client_allowed_srv
        if client_id and profile is not None:
            globally_allowed_count = sum(1 for entry in entries if profile.is_tool_allowed(entry.raw_name))
            self.enable_all_tools_btn.setEnabled(has_tools and enabled_count < globally_allowed_count)
        else:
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
        client_id = self._selected_client_scope()
        self.client_access_btn.setEnabled(profile is not None and not profile.policy_corrupt)
        client_display = self.client_scope_combo.currentText() if client_id else ""
        has_client_override = bool(
            profile is not None and client_id and client_id in profile.client_tool_policies
        )
        self.reset_client_tools_btn.setVisible(bool(client_id) and profile is not None)
        self.reset_client_tools_btn.setEnabled(has_client_override)
        if profile is not None and client_id:
            if not profile.is_client_allowed(client_id):
                self.client_scope_note.setText(tr("gateway.scope.client_blocked_note", client=client_display))
            else:
                self.client_scope_note.setText(tr("gateway.scope.client_policy_note", client=client_display))
            self.client_scope_note.show()
        else:
            self.client_scope_note.hide()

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
        client_srv_ok = bool(profile is not None and (not client_id or profile.is_client_allowed(client_id)))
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

            global_allowed = bool(profile is not None and profile.is_tool_allowed(entry.raw_name))
            override_count = (
                sum(
                    1
                    for _cid, cpol in profile.client_tool_policies.items()
                    if not cpol.is_tool_allowed(entry.raw_name)
                )
                if profile is not None and not client_id
                else 0
            )
            title_text = entry.raw_name
            if client_id and not global_allowed:
                title_text = f"{entry.raw_name} · {tr('gateway.tool.globally_off')}"
            elif not client_id and override_count > 0:
                title_text = f"{entry.raw_name} · {tr('gateway.tool.client_overrides_badge', count=override_count)}"

            name = QLabel(title_text)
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

            if client_id:
                allowed = bool(profile is not None and profile.is_tool_allowed_for_client(client_id, entry.raw_name))
                switch_enabled = bool(profile is not None and not profile.policy_corrupt and client_srv_ok and global_allowed)
            else:
                allowed = global_allowed
                switch_enabled = bool(profile is not None and not profile.policy_corrupt)

            switch = ToggleSwitch()
            switch.blockSignals(True)
            switch.setChecked(allowed)
            switch.blockSignals(False)
            switch.setEnabled(switch_enabled)
            switch.setProperty("gatewayServerId", sid or "")
            switch.setProperty("gatewayToolName", entry.raw_name)
            switch.setProperty("gatewayClientId", client_id)
            tip = tr(
                "gateway.reference.toggle_tip_inactive" if inactive else "gateway.reference.toggle_tip",
                tool=entry.raw_name,
            )
            switch.setToolTip(tip)
            switch.setAccessibleName(tip)
            if sid:
                switch.toggled.connect(
                    lambda checked, s=sid, t=entry.raw_name, c=client_id, w=switch: self._on_tool_toggled(
                        s, t, checked, w, client_id=c
                    )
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
        *,
        client_id: str = "",
    ) -> None:
        known_tools = [entry.raw_name for entry in self._catalog_by_server.get(server_id, ())]
        entries = self._catalog_by_server.get(server_id, [])
        try:
            if client_id:
                updated = self.store.set_client_tool_enabled(
                    server_id,
                    client_id,
                    raw_tool_name,
                    enabled,
                    known_tools=known_tools,
                )
            else:
                updated = self.store.set_tool_enabled(
                    server_id,
                    raw_tool_name,
                    enabled,
                    known_tools=known_tools,
                )
        except GatewayConfigConflictError:
            self.reload()
            actual_profile = self.store.get(server_id)
            if client_id:
                actual_state = bool(
                    actual_profile is not None and actual_profile.is_tool_allowed_for_client(client_id, raw_tool_name)
                )
            else:
                actual_state = bool(actual_profile is not None and actual_profile.is_tool_allowed(raw_tool_name))
            switch.blockSignals(True)
            switch.setChecked(actual_state)
            switch.blockSignals(False)
            self.status_message.emit(tr("gateway.conflict.error"), "err")
            return
        except Exception as exc:  # noqa: BLE001
            try:
                self.store.reload_if_changed()
            except OSError:
                pass
            actual_profile = self.store.get(server_id)
            if client_id:
                actual_state = bool(
                    actual_profile is not None and actual_profile.is_tool_allowed_for_client(client_id, raw_tool_name)
                )
            else:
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

        if client_id:
            actual_state = updated.is_tool_allowed_for_client(client_id, raw_tool_name)
            self.reset_client_tools_btn.setEnabled(client_id in updated.client_tool_policies)
        else:
            actual_state = updated.is_tool_allowed(raw_tool_name)
        if switch.isChecked() != actual_state:
            switch.blockSignals(True)
            switch.setChecked(actual_state)
            switch.blockSignals(False)
        self._update_tool_policy_note(updated)
        self._update_tool_counters(updated, entries, len(self._tool_switches))
        self.config_changed.emit()

    def _handle_store_conflict(self) -> None:
        self.reload()
        self.status_message.emit(tr("gateway.conflict.error"), "err")

    def _set_all_tools_enabled(self, enabled: bool) -> None:
        sid = self._selected_server_id()
        if not sid:
            return
        client_id = self._selected_client_scope()
        entries = self._catalog_by_server.get(sid, [])
        known_tools = [entry.raw_name for entry in entries]
        try:
            if client_id:
                updated = self.store.set_client_all_tools_enabled(
                    sid,
                    client_id,
                    enabled,
                    known_tools=known_tools,
                )
            else:
                updated = self.store.set_all_tools_enabled(
                    sid,
                    enabled,
                    known_tools=known_tools,
                )
        except GatewayConfigConflictError:
            self._handle_store_conflict()
            return
        except Exception as exc:  # noqa: BLE001
            try:
                self.store.reload_if_changed()
            except OSError:
                pass
            actual_profile = self.store.get(sid)
            for raw_name, sw in self._tool_switches.items():
                if client_id:
                    actual_state = bool(
                        actual_profile is not None and actual_profile.is_tool_allowed_for_client(client_id, raw_name)
                    )
                else:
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
            actual_state = (
                updated.is_tool_allowed_for_client(client_id, raw_name)
                if client_id
                else updated.is_tool_allowed(raw_name)
            )
            if sw.isChecked() != actual_state:
                sw.blockSignals(True)
                sw.setChecked(actual_state)
                sw.blockSignals(False)
        if client_id:
            self.reset_client_tools_btn.setEnabled(client_id in updated.client_tool_policies)
        self._update_tool_policy_note(updated)
        self._update_tool_counters(updated, entries, len(self._tool_switches))
        self.config_changed.emit()

    def _reset_selected_client_tools(self) -> None:
        sid = self._selected_server_id()
        client_id = self._selected_client_scope()
        if not sid or not client_id:
            return
        try:
            self.store.reset_client_server_policy(sid, client_id)
        except GatewayConfigConflictError:
            self._handle_store_conflict()
            return
        except Exception as exc:  # noqa: BLE001
            self.status_message.emit(
                tr("gateway.clients.save_error", reason=self._redactor.redact_text(str(exc))),
                "err",
            )
            return
        self._render_reference_tools()
        self.config_changed.emit()

    def _edit_client_access_selected(self) -> None:
        sid = self._selected_server_id()
        if not sid:
            return
        if self.store.reload_if_changed():
            self.reload()
        opened_stamp = self.store.expected_stamp()
        prof = self.store.get(sid)
        if prof is None:
            return
        clients, err = self._load_registered_clients()
        dlg = GatewayClientAccessDialog(
            prof,
            oauth_clients=clients,
            clients_error=err,
            parent=self,
        )
        if dlg.exec() != QDialog.DialogCode.Accepted:
            if self.store.reload_if_changed():
                self.reload()
            return
        try:
            self.store.set_client_access(
                sid,
                restrict_clients=dlg.restrict_clients(),
                allowed_clients=dlg.allowed_clients(),
                denied_clients=prof.denied_clients,
                expected_stamp=opened_stamp,
            )
        except GatewayConfigConflictError:
            self._handle_store_conflict()
            return
        except Exception as exc:  # noqa: BLE001
            self.status_message.emit(
                tr("gateway.clients.save_error", reason=self._redactor.redact_text(str(exc))),
                "err",
            )
            return
        self.reload()
        self.config_changed.emit()

    def _on_server_selected(self) -> None:
        sid = self._selected_server_id()
        prof = self.store.get(sid) if sid else None
        self._populate_client_scope_combo(prof)
        self._render_reference_tools()
        if not sid:
            self.tools_table.setRowCount(0)
            self.schema_view.setPlainText(tr("gateway.details.schema_placeholder"))
            self.logs_view.setPlainText(tr("gateway.details.no_logs"))
            self.detail_tabs.set_section_available(1, False)
            self.detail_tabs.set_section_available(2, False)
            return

        entries = self._catalog_by_server.get(sid, [])
        self.tools_table.setRowCount(len(entries))
        self.detail_tabs.set_section_available(1, bool(entries))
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
        if prof is not None:
            lines.append(f"client_access: {self._client_access_summary(prof)}")
        if st is not None:
            if st.protocol_version:
                lines.append(f"protocolVersion: {st.protocol_version}")
            if st.server_name:
                ver = f" {st.server_version}" if st.server_version else ""
                lines.append(f"serverInfo: {st.server_name}{ver}")
            if st.capabilities:
                lines.append(f"capabilities: {', '.join(st.capabilities)}")
            elif not st.tools_supported:
                lines.append("capabilities: (no tools capability advertised)")
            if st.last_error:
                lines.append(f"error: {st.last_error}")
            lines.extend(st.logs)
        self.logs_view.setPlainText("\n".join(lines) if lines else tr("gateway.details.no_logs"))
        self.detail_tabs.set_section_available(2, bool(lines))

    def _on_tool_selected(self) -> None:
        row = self.tools_table.currentRow()
        item = self.tools_table.item(row, 0) if row >= 0 else None
        if item is None:
            self.schema_view.setPlainText(tr("gateway.details.schema_placeholder"))
            return
        schema = item.data(Qt.ItemDataRole.UserRole) or {}
        self.schema_view.setPlainText(json.dumps(schema, indent=2, ensure_ascii=False))

    def _open_add_wizard(self) -> None:
        if self.store.reload_if_changed():
            self.reload()
        wiz = AddMcpServerWizard(self.store, initial_mode=AddMcpServerWizard.MODE_MANUAL, parent=self)
        if wiz.exec() == QDialog.DialogCode.Accepted and wiz.saved_server_ids:
            self.reload()
            self.config_changed.emit()
        elif self.store.reload_if_changed():
            self.reload()

    def _open_add_dialog(self) -> None:
        if self.store.reload_if_changed():
            self.reload()
        dlg = GatewayServerDialog(self.store, is_new=True, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.reload()
            self.config_changed.emit()
        elif self.store.reload_if_changed():
            self.reload()

    def _open_solidworks_preset(self) -> None:
        if self.store.reload_if_changed():
            self.reload()
        template = solidworks_mcp_template()
        dlg = GatewayServerDialog(self.store, existing=template, is_new=True, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.reload()
            self.config_changed.emit()
        elif self.store.reload_if_changed():
            self.reload()

    def _edit_server(self, sid: str) -> None:
        if self.store.reload_if_changed():
            self.reload()
        prof = self.store.get(sid)
        if prof is None:
            return
        dlg = GatewayServerDialog(self.store, existing=prof, is_new=False, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.store.load()
            after = self.store.get(sid)
            conn_fields_before = (
                prof.transport,
                prof.url,
                prof.command,
                prof.args,
                prof.cwd,
                prof.auth_mode,
                prof.auth_secret_ref,
                prof.headers_secret_refs,
                prof.env,
                prof.env_secret_refs,
            )
            conn_fields_after = (
                None
                if after is None
                else (
                    after.transport,
                    after.url,
                    after.command,
                    after.args,
                    after.cwd,
                    after.auth_mode,
                    after.auth_secret_ref,
                    after.headers_secret_refs,
                    after.env,
                    after.env_secret_refs,
                )
            )
            if after is None or conn_fields_after != conn_fields_before:
                self._statuses.pop(sid, None)
                self._catalog_by_server.pop(sid, None)
            self.reload()
            self.config_changed.emit()
        elif self.store.reload_if_changed():
            self.reload()

    def _open_edit_dialog(self) -> None:
        sid = self._selected_server_id()
        if sid:
            self._edit_server(sid)

    def _toggle_server(self, sid: str) -> None:
        opened_stamp = self.store.expected_stamp()
        prof = self.store.get(sid)
        if prof is None:
            return
        if prof.policy_corrupt:
            self.status_message.emit(tr("gateway.status.corrupt"), "err")
            return
        enabling = not prof.enabled
        approved = prof.approved_by_owner
        if enabling and not approved:
            cmd_summary = " ".join([prof.command, *prof.args]).strip()
            msg = (
                tr("gateway.enable.confirm_stdio", name=prof.name, target=cmd_summary)
                if prof.transport == TRANSPORT_STDIO
                else tr("gateway.enable.confirm_remote", name=prof.name, target=prof.url)
            )
            answer = SilentMessageBox.question(
                self,
                tr("gateway.enable.confirm_title"),
                msg,
                SilentMessageBox.StandardButton.Yes | SilentMessageBox.StandardButton.No,
                SilentMessageBox.StandardButton.No,
            )
            if answer != SilentMessageBox.StandardButton.Yes:
                return
            approved = True
        updated = UpstreamServerProfile.from_dict(
            {
                **prof.to_dict(),
                "enabled": enabling,
                "approved_by_owner": approved,
            },
            strict_storage=False,
        )
        try:
            errs = self.store.upsert(updated, expected_stamp=opened_stamp)
        except GatewayConfigConflictError:
            self._handle_store_conflict()
            return
        except (ValueError, OSError) as exc:
            self.status_message.emit(self._redactor.redact_text(str(exc)), "err")
            self.reload()
            return
        if errs:
            self.status_message.emit(self._redactor.redact_text("; ".join(errs)), "err")
            self.reload()
            return
        if not enabling:
            self._statuses.pop(sid, None)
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
        opened_stamp = self.store.expected_stamp()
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
        try:
            self.store.delete(prof.server_id, expected_stamp=opened_stamp)
        except GatewayConfigConflictError:
            self._handle_store_conflict()
            return
        except (ValueError, OSError) as exc:
            self.status_message.emit(self._redactor.redact_text(str(exc)), "err")
            self.reload()
            return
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
        if self.store.reload_if_changed():
            self.reload()
        opened_stamp = self.store.expected_stamp()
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
            expected_stamp=opened_stamp,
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
        except GatewayConfigConflictError as exc:
            self.reload()
            SilentMessageBox.warning(
                self,
                tr("gateway.import.title"),
                tr("gateway.conflict.modal", reason=self._redactor.redact_text(str(exc))),
            )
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

    def cancel_refresh(self, wait_ms: int = 0) -> None:
        """Cancel any active asynchronous Gateway refresh worker without blocking indefinitely."""
        self._refresh_generation += 1
        worker = self._refresh_worker
        self._refresh_worker = None
        if worker is not None:
            worker.request_cancel()
            if wait_ms > 0 and worker.isRunning():
                worker.wait(wait_ms)
        self._refreshing_ids.clear()
        if hasattr(self, "refresh_btn"):
            self.refresh_btn.setEnabled(True)

    def refresh_servers_async(self, server_id: str | None = None) -> None:
        """Run upstream Gateway discovery in a background thread to keep UI responsive."""
        if self._closing:
            return
        self.store.load()
        targets = (
            [p.server_id for p in self.store.list_profiles() if p.server_id == server_id]
            if server_id is not None
            else [p.server_id for p in self.store.list_profiles() if p.enabled and p.approved_by_owner]
        )
        self.cancel_refresh(wait_ms=100)
        self._refresh_generation += 1
        gen = self._refresh_generation
        self._refreshing_ids = set(targets)
        self.refresh_btn.setEnabled(False)
        self.reload()

        redactor = self._redactor
        store = GatewayConfigStore(self._config_path)

        async def _discover(
            cancel_ev: threading.Event,
        ) -> tuple[list[GatewayServerStatus], dict[str, list[UpstreamToolEntry]]]:
            if cancel_ev.is_set():
                raise asyncio.CancelledError
            router = GatewayRouter(store, redactor=redactor)
            try:
                if server_id is not None:
                    statuses = [await router.refresh_server(server_id)]
                else:
                    statuses = await router.refresh_all()
                if cancel_ev.is_set():
                    raise asyncio.CancelledError
                by_server: dict[str, list[UpstreamToolEntry]] = {}
                for entry in router.catalog_entries():
                    by_server.setdefault(entry.server_id, []).append(entry)
                return statuses, by_server
            finally:
                await router.close_all()

        worker = _GatewayRefreshWorker(_discover, parent=self)
        self._refresh_worker = worker
        _ACTIVE_GATEWAY_WORKERS.add(worker)

        def _on_done(statuses: object, by_server: object, err_text: object) -> None:
            _ACTIVE_GATEWAY_WORKERS.discard(worker)
            if worker is self._refresh_worker:
                self._refresh_worker = None
            if self._closing or gen != self._refresh_generation:
                return
            self._refreshing_ids.clear()
            self.refresh_btn.setEnabled(True)
            err = str(err_text or "").strip()
            if err:
                self.reload()
                self.status_message.emit(self._redactor.redact_text(err), "err")
                return
            status_list = list(statuses) if isinstance(statuses, list) else []
            catalog_map = dict(by_server) if isinstance(by_server, dict) else {}
            if server_id is None:
                self._statuses = {st.server_id: st for st in status_list}
                self._catalog_by_server = catalog_map
            else:
                for st in status_list:
                    self._statuses[st.server_id] = st
                self._catalog_by_server[server_id] = catalog_map.get(server_id, [])
            self.reload()
            self.status_message.emit(tr("gateway.refreshed"), "info")

        worker.finished_refresh.connect(_on_done)
        worker.finished.connect(lambda: _ACTIVE_GATEWAY_WORKERS.discard(worker))
        worker.finished.connect(worker.deleteLater)
        worker.start()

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
        self.client_scope_lbl.setText(tr("gateway.scope.label"))
        self.client_access_btn.setText(tr("gateway.clients.btn"))
        self.reset_client_tools_btn.setText(tr("gateway.scope.reset_client"))
        self.enable_all_tools_btn.setText(tr("tools.btn.enable_all"))
        self.disable_all_tools_btn.setText(tr("tools.btn.disable_all"))
        sid = self._selected_server_id()
        prof = self.store.get(sid) if sid else None
        self._populate_client_scope_combo(prof)
        self._update_tool_policy_note(prof)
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
