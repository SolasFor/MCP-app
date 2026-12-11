"""AI Clients page: aligned DataTable with inline access combo and per-row context menus."""
from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable
from urllib.parse import urlsplit

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QGuiApplication, QResizeEvent
from PyQt6.QtWidgets import (
    QFrame,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.ui.components.cards import EmptyState
from app.ui.components.context_menu import MenuActionSpec
from app.ui.components.management_layout import (
    ReferenceFilterStrip,
    SelectionSummary,
    collection_with_toolbar,
    management_list,
    management_split,
    management_toolbar,
    selection_inspector,
)
from app.ui.components.modal_shell import ParameterValueRow, StructuredInfoDialog
from app.ui.components.silent_dialog import SilentMessageBox
from app.ui.components.table import DataTable, TableCellCombo
from app.ui.i18n import tr
from app.ui.oauth_execution_dialogs import ClientPermissionsDialog
from app.ui.pages.base import PageScaffold
from backend.desktop.models import DesktopPolicyStore, effective_desktop_access
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_store import OAuthStore, canonical_oauth_urls, default_store_path
from backend.tool_registry import DEFAULT_REGISTRY


class ClientsPage(PageScaffold):
    """Full-page OAuth client manager with live search, inline scenario selector, and row context menu."""

    clients_updated = pyqtSignal(list)
    clients_mutated = pyqtSignal()
    status_message = pyqtSignal(str, str)

    connect_requested = pyqtSignal()

    def __init__(
        self,
        parent=None,  # noqa: ANN001
        *,
        store_path_fn: Callable[[], Path] | None = None,
        default_profile_fn: Callable[[], str] | None = None,
        desktop_policy_path: Path | None = None,
        admin_client_provider: Callable[[], Any] | None = None,
        security_audit_path: Path | None = None,
    ) -> None:
        super().__init__(scroll=False, parent=parent)
        self._public_url = ""
        self._store_path_fn = store_path_fn or default_store_path
        self._default_profile_fn = default_profile_fn
        self._desktop_store = DesktopPolicyStore(desktop_policy_path) if desktop_policy_path is not None else None
        self._admin_client_provider = admin_client_provider
        self._security_audit_path = security_audit_path
        self._store: OAuthStore | None = None
        self._execution: ExecutionApprovals | None = None
        self._entries: list[dict] = []

        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("UiInput")
        self.search_edit.setMinimumWidth(160)
        self.search_edit.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.search_edit.textChanged.connect(lambda q: self.table.filter_rows(q))

        self.refresh_button = QPushButton()
        self.refresh_button.setObjectName("Ghost")
        self.refresh_button.clicked.connect(self.reload)
        self.connect_button = QPushButton()
        self.connect_button.setObjectName("ManagementPrimary")
        self.connect_button.clicked.connect(self.connect_requested.emit)
        self.header_actions.addWidget(self.connect_button)
        self.collection_toolbar = management_toolbar(
            self.search_edit, (self.refresh_button,), reference=True, show_filter_button=False,
        )

        self.table_card = QWidget()
        tbl_lay = QVBoxLayout(self.table_card)
        tbl_lay.setContentsMargins(0, 0, 0, 0)
        self.table = DataTable(["", "", "", "", ""])
        self.table.set_row_menu_provider(self._build_row_menu)
        self.filter_strip = ReferenceFilterStrip((("all", "management.reference.all"), ("approved", "management.reference.authorized"), ("pending", "management.reference.unauthorized")), self._set_reference_filter)
        self.collection_toolbar.body.addWidget(self.filter_strip)
        tbl_lay.addWidget(self.table, 1)
        self.empty_state = EmptyState("clients")
        self.empty_state.cta_button.clicked.connect(self.reload)
        self.selection_summary = SelectionSummary(self.table, 0, (1, 2, 3), (0, 1, 4), icon="clients")
        self.selection_summary.set_reference_fields(self._reference_client_fields)
        self.selection_summary.field_panel.hide()

        self.inspector_scroll = QScrollArea()
        self.inspector_scroll.setObjectName("ReferenceOverview")
        self.inspector_scroll.setWidgetResizable(True)
        self.inspector_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.inspector_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        insp_body = QWidget(self.inspector_scroll)
        insp_lay = QVBoxLayout(insp_body)
        insp_lay.setContentsMargins(0, 4, 2, 4)
        insp_lay.setSpacing(10)

        self._status_card, self._status_heading, self._status_rows = self._make_inspector_group()
        self._perms_card, self._perms_heading, self._perms_rows = self._make_inspector_group()
        self._activity_card, self._activity_heading, self._activity_rows = self._make_inspector_group()
        insp_lay.addWidget(self._status_card)
        insp_lay.addWidget(self._perms_card)
        insp_lay.addWidget(self._activity_card)

        self.activity_label = QLabel()
        self.activity_label.setObjectName("Hint")
        self.activity_label.setTextFormat(Qt.TextFormat.PlainText)
        self.activity_label.setWordWrap(True)
        self._activity_card.layout().addWidget(self.activity_label)  # type: ignore[union-attr]

        self.refresh_hint = QLabel()
        self.refresh_hint.setObjectName("Hint")
        self.refresh_hint.setWordWrap(True)
        self.refresh_hint.hide()

        self.selected_details_btn = QPushButton()
        self.selected_details_btn.setObjectName("ManagementAction")
        self.selected_details_btn.clicked.connect(self._show_selected_details)
        self.selected_permissions_btn = QPushButton()
        self.selected_permissions_btn.clicked.connect(self._edit_selected_permissions)
        self.selected_permissions_btn.hide()

        insp_lay.addStretch(1)
        self.inspector_scroll.setWidget(insp_body)

        inspector_host = selection_inspector(
            self.selection_summary,
            self.inspector_scroll,
            overview_index=None,
            actions=("permissions", "revoke"),
        )
        self.selection_summary.action_row.addWidget(self.selected_details_btn)
        if isinstance(inspector_host.layout(), QVBoxLayout):
            self.selection_summary.field_layout.removeWidget(self.selection_summary.action_host)
            inspector_host.layout().addWidget(self.selection_summary.action_host)

        self.table.itemSelectionChanged.connect(self._sync_selected_actions)
        self.table.rows_filtered.connect(self._sync_selected_actions)
        self.clients_updated.connect(lambda _rows: self._sync_selected_actions())
        self.content.addWidget(management_split(
            collection_with_toolbar(self.collection_toolbar, management_list(self.table_card, self.empty_state)),
            inspector_host,
        ), 1)
        self._sync_selected_actions()

        self.retranslate()
        self.reload()

    def _make_inspector_group(self) -> tuple[QFrame, QLabel, QVBoxLayout]:
        card = QFrame()
        card.setObjectName("InspectorGroupCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(4)
        heading = QLabel(card)
        heading.setObjectName("InspectorSectionHeading")
        lay.addWidget(heading)
        rows_box = QVBoxLayout()
        rows_box.setContentsMargins(0, 2, 0, 0)
        rows_box.setSpacing(0)
        lay.addLayout(rows_box)
        return card, heading, rows_box

    @staticmethod
    def _populate_kv_rows(box: QVBoxLayout, pairs: list[tuple[str, str]]) -> None:
        while box.count():
            item = box.takeAt(0)
            w = item.widget() if item is not None else None
            if w is not None:
                w.hide()
                w.deleteLater()
        for label, value in pairs:
            box.addWidget(ParameterValueRow(label, value, copyable=False))

    def _read_session_activity(self, client_id: str) -> dict[str, Any] | None:
        adm = self._admin_client_provider() if self._admin_client_provider is not None else None
        if adm is None:
            return None
        try:
            snap = adm.telemetry_snapshot()
        except Exception:  # noqa: BLE001
            return None
        if not isinstance(snap, dict):
            return None
        mcp = snap.get("mcp") or {}
        clients = mcp.get("clients") or []
        for item in clients:
            if isinstance(item, dict) and str(item.get("client_id") or "") == client_id:
                return {"online": True, "item": item}
        return {"online": True, "item": None}

    def _compute_client_tools_summary(self, client_id: str, approved: bool) -> str:
        if not approved or self._execution is None:
            return tr("clients.no_access")
        try:
            principal = SimpleNamespace(client_id=client_id, scopes=["mcp:read"])
            allowed = DEFAULT_REGISTRY.allowed_tools(
                self._store,
                principal,
                self._execution,
                desktop_policy_store=self._desktop_store,
            )
            denied_policy = set(self._execution.client_tool_policy(client_id).get("denied_tools", ()))
            total_reg = len(DEFAULT_REGISTRY.registered_names())
            blocked = len(denied_policy) if "*" not in denied_policy else total_reg
            base = tr("clients.inspector.tools_counts", allowed=len(allowed), blocked=blocked)
            custom = self._execution.client_allowlist(client_id)
            if custom is not None and not custom.get("corrupt"):
                n_rules = len(custom["windows"]) + len(custom["hosts"]) + len(custom["ssh_commands"])
                base += "\n" + tr("clients.inspector.custom_allowlist_count", count=n_rules)
            return base
        except Exception:  # noqa: BLE001
            return "—"

    def resizeEvent(self, event: QResizeEvent | None) -> None:  # noqa: N802
        super().resizeEvent(event)
        if self.window().width() <= 1000:
            self.content.setContentsMargins(0, 14, 0, 6)

    def set_public_url(self, public_url: str) -> None:
        self._public_url = public_url.strip()
        self.reload()

    def client_summaries(self) -> list[tuple[str, str, str]]:
        if not self._public_url or self._store is None or self._execution is None:
            return []
        try:
            clients = self._store.list_clients()
        except Exception:
            return []
        out: list[tuple[str, str, str]] = []
        for entry in clients:
            approved = bool(entry["approved_at"])
            status = tr("clients.status.approved" if approved else "clients.status.registered")
            if approved:
                role = self._execution.profile_for(entry["client_id"])
                rights = tr(f"clients.role.{role}")
            else:
                rights = tr("clients.no_access")
            out.append((entry["client_name"], status, rights))
        return out

    def _reference_client_fields(self, row: int) -> list[tuple[str, str]]:
        entry = self._entry_at_row(row)
        if entry is None:
            return []
        approved = bool(entry.get("approved_at"))
        mode = self.selection_summary._value(row, 2)
        try:
            public_host = urlsplit(self._public_url).hostname or "—"
        except ValueError:
            public_host = "—"
        return [(tr("reference.access_mode"), mode),
                (tr("reference.authorization"), tr("clients.status.approved" if approved else "clients.status.registered")),
                (tr("reference.public_address"), public_host)]

    def _entry_at_row(self, row: int) -> dict | None:
        if 0 <= row < len(self._entries):
            return self._entries[row]
        return None

    def _selected_entry(self) -> dict | None:
        row = self.table.currentRow()
        selection = self.table.selectionModel()
        if row < 0 or selection is None or not selection.hasSelection() or self.table.isRowHidden(row):
            return None
        item = self.table.item(row, 0)
        entry = self._entry_at_row(row)
        if item is None or entry is None or item.data(Qt.ItemDataRole.UserRole) != entry.get("client_id"):
            return None
        return entry

    def _set_reference_filter(self, mode: str) -> None:
        self.table.set_reference_predicate(lambda row: mode == "all" or bool(self._entry_at_row(row) and self._entry_at_row(row).get("approved_at")) == (mode == "approved"))
        self.table.filter_rows(self.search_edit.text())

    def _sync_selected_actions(self) -> None:
        entry = self._selected_entry()
        has_sel = entry is not None
        self.selected_details_btn.setEnabled(has_sel)
        self.selected_permissions_btn.setEnabled(bool(entry and entry.get("approved_at")))
        self.inspector_scroll.setVisible(has_sel)
        if entry is None:
            self.activity_label.setText(tr("management.select_item"))
            return

        cid = str(entry.get("client_id") or "")
        approved_ts = entry.get("approved_at")
        approved = bool(approved_ts)
        reg_ts = entry.get("registered_at")
        approved_str = datetime.fromtimestamp(approved_ts).strftime("%d.%m.%Y %H:%M") if approved_ts else "—"
        reg_str = datetime.fromtimestamp(reg_ts).strftime("%d.%m.%Y %H:%M") if reg_ts else "—"
        try:
            public_host = urlsplit(self._public_url).hostname or "—"
        except ValueError:
            public_host = "—"

        self._populate_kv_rows(
            self._status_rows,
            [
                (tr("reference.authorization"), tr("clients.status.approved" if approved else "clients.status.registered")),
                (tr("clients.details.approved_at"), approved_str),
                (tr("management.reference.registered"), reg_str),
                (tr("reference.public_address"), public_host),
            ],
        )

        # Effective policy + Computer Use + tools summary
        if approved and self._execution is not None:
            details = self._execution.client_profile_details(cid)
            role_txt = tr(f"clients.role.{details['effective_profile']}")
            source_txt = tr(f"security.source.{details['source']}")
        else:
            role_txt = tr("clients.no_access")
            source_txt = tr("security.source.unapproved")

        desktop_txt = tr("clients.perms.desktop.inherit")
        if self._desktop_store is not None and approved and self._execution is not None:
            try:
                d_pol = self._desktop_store.load()
                override = d_pol.client_overrides.get(cid, "inherit")
                eff_dt = effective_desktop_access(
                    d_pol,
                    cid,
                    self._execution.profile_for(cid),
                    emergency_stopped=self._execution.emergency_stopped(),
                )
                desktop_txt = (
                    tr(f"clients.perms.desktop.{override}")
                    if override != "inherit"
                    else f"{tr('clients.perms.desktop.inherit')} ({tr(f'clients.perms.desktop.{eff_dt}')})"
                )
            except Exception:  # noqa: BLE001
                pass

        self._populate_kv_rows(
            self._perms_rows,
            [
                (tr("reference.access_mode"), role_txt),
                (tr("clients.details.policy_source"), source_txt),
                (tr("clients.perms.desktop_short"), desktop_txt),
                (tr("clients.inspector.tools_summary"), self._compute_client_tools_summary(cid, approved)),
            ],
        )

        # Honest runtime activity (only real collected counters; shown only when active data exists)
        act = self._read_session_activity(cid)
        if act is None or act["item"] is None:
            self._populate_kv_rows(self._activity_rows, [])
            self._activity_card.hide()
        else:
            item = act["item"]
            reqs = int(item.get("requests", 0) or 0)
            errs = int(item.get("errors", 0) or 0)
            last_ts = item.get("last_seen_at")
            last_str = datetime.fromtimestamp(last_ts).strftime("%d.%m.%Y %H:%M:%S") if last_ts else "—"
            self._populate_kv_rows(
                self._activity_rows,
                [
                    (tr("clients.inspector.session_requests"), str(reqs)),
                    (tr("clients.inspector.session_errors"), str(errs)),
                    (tr("clients.inspector.last_request"), last_str),
                ],
            )
            self.activity_label.hide()
            self._activity_card.show()

    def _show_selected_details(self) -> None:
        entry = self._selected_entry()
        if entry is not None:
            self._show_client_details(entry)

    def _edit_selected_permissions(self) -> None:
        entry = self._selected_entry()
        if entry is not None and entry.get("approved_at"):
            self._open_client_permissions(entry)

    def _build_row_menu(self, row: int) -> list[MenuActionSpec]:
        entry = self._entry_at_row(row)
        if entry is None:
            return []
        cid = str(entry["client_id"])
        cname = str(entry.get("client_name") or cid)
        approved = bool(entry.get("approved_at"))
        has_custom = False
        if approved and self._execution is not None:
            try:
                has_custom = self._execution.has_client_overrides(cid)
                if not has_custom and self._desktop_store is not None:
                    has_custom = cid in self._desktop_store.load().client_overrides
            except Exception:
                has_custom = False

        return [
            MenuActionSpec(
                key="permissions",
                label=tr("clients.menu.permissions"),
                icon_name="shield",
                enabled=approved,
                callback=lambda c=entry: self._open_client_permissions(c),
            ),
            MenuActionSpec(
                key="details",
                label=tr("clients.menu.details"),
                icon_name="info",
                callback=lambda c=entry: self._show_client_details(c),
            ),
            MenuActionSpec(
                key="copy_id",
                label=tr("clients.menu.copy_id"),
                icon_name="copy",
                callback=lambda client_id=cid: self._copy_client_id(client_id),
            ),
            MenuActionSpec(
                key="reset_custom",
                label=tr("clients.menu.reset_custom"),
                icon_name="refresh",
                enabled=has_custom,
                callback=lambda client_id=cid: self._reset_custom_profile(client_id),
            ),
            MenuActionSpec(
                key="revoke",
                label=tr("clients.revoke"),
                icon_name="trash",
                danger=True,
                separator_before=True,
                callback=lambda client_id=cid, client_name=cname: self.revoke_client(client_id, client_name),
            ),
        ]

    def _show_client_load_error(self) -> None:
        # A failed read is not an authoritative zero. Don't publish an empty-list update.
        self._store = None
        self._execution = None
        self._entries = []
        self.table.setRowCount(0)
        self.table_card.hide()
        self.empty_state.set_content(tr("clients.load_failed.title"), tr("clients.load_failed.desc"), tr("conn.recovery.retry"))
        self.empty_state.show()
        self._sync_selected_actions()

    def reload(self) -> None:
        self._store = None
        self._execution = None
        self._entries = []
        if not self._public_url:
            self.table.setRowCount(0)
            self.table_card.hide()
            self.empty_state.set_content(
                tr("clients.empty.no_server_title"),
                tr("clients.empty.no_server_desc"),
            )
            self.empty_state.show()
            self.clients_updated.emit([])
            return

        parts = urlsplit(self._public_url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            self._show_client_load_error()
            return

        issuer, resource_url = canonical_oauth_urls(self._public_url)
        try:
            self._store = OAuthStore(self._store_path_fn(), issuer, resource_url, read_only=True)
            def_prof = self._default_profile_fn() if self._default_profile_fn is not None else None
            self._execution = ExecutionApprovals(self._store, default_profile=def_prof, read_only=True)
            clients = self._store.list_clients(raise_on_read_error=True)
        except Exception:
            self._show_client_load_error()
            return

        if not clients:
            self.table.setRowCount(0)
            self.table_card.hide()
            self.empty_state.set_content(
                tr("clients.empty.none_title"),
                tr("clients.empty.none_desc"),
            )
            self.empty_state.show()
            self.clients_updated.emit([])
            return

        self._entries = list(clients)
        self.empty_state.hide()
        self.table_card.show()
        self.table.clear_cell_widgets()
        self.table.setRowCount(0)
        self.table.setRowCount(len(clients))

        max_combo_w = max(
            180,
            self.table.fontMetrics().horizontalAdvance(tr("clients.col.rights")) + 28,
            max(
                self.table.fontMetrics().horizontalAdvance(tr(f"clients.role.{k}")) + 64
                for k in ("safe", "allowlist", "full")
            ),
        )
        max_row_h = max(38, self.table.fontMetrics().height() + 22)

        for idx, entry in enumerate(clients):
            approved = entry["approved_at"]
            when = datetime.fromtimestamp(approved).strftime("%d.%m.%Y %H:%M") if approved else "—"
            cname = str(entry["client_name"] or entry["client_id"])
            name = QTableWidgetItem(cname)
            client_id = str(entry["client_id"])
            name.setData(Qt.ItemDataRole.UserRole, client_id)
            name.setToolTip(f"{cname}\nID: {client_id}")
            self.table.setItem(idx, 0, name)
            self.table.setItem(
                idx,
                1,
                QTableWidgetItem(tr("clients.status.approved" if approved else "clients.status.registered")),
            )
            self.table.item(idx, 1).setData(Qt.ItemDataRole.UserRole + 42, "ok" if approved else "idle")
            self.table.setItem(idx, 2, QTableWidgetItem(""))
            if approved and self._execution is not None:
                selector = TableCellCombo()
                for key in ("safe", "allowlist", "full"):
                    selector.addItem(tr(f"clients.role.{key}"), key)
                mode = self._execution.profile_for(client_id)
                selector.setCurrentIndex(max(selector.findData(mode), 0))
                selector.currentIndexChanged.connect(
                    lambda _index, cid=client_id, combo=selector: self._change_client_profile(cid, combo)
                )
                max_combo_w = max(max_combo_w, selector.sizeHint().width() + 12)
                max_row_h = max(max_row_h, selector.sizeHint().height() + 6)
                self.table.setCellWidget(idx, 2, selector)
            else:
                self.table.setItem(idx, 2, QTableWidgetItem(tr("clients.no_access")))
            self.table.setItem(idx, 3, QTableWidgetItem(when))
            self.table.set_row_actions_cell(idx, 4, tooltip=tr("common.actions"))

        self.table.verticalHeader().setDefaultSectionSize(max_row_h)
        for row_i in range(self.table.rowCount()):
            self.table.setRowHeight(row_i, max_row_h)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(2, max_combo_w)
        self.table.setColumnWidth(4, 42)
        self.table.resizeColumnToContents(1)
        self.table.resizeColumnToContents(3)
        self.table.filter_rows(self.search_edit.text())
        self.clients_updated.emit(self.client_summaries())

    def _open_writable_stores(self) -> tuple[OAuthStore, ExecutionApprovals] | None:
        if not self._public_url:
            return None
        issuer, resource_url = canonical_oauth_urls(self._public_url)
        if not issuer:
            return None
        def_prof = self._default_profile_fn() if self._default_profile_fn is not None else None
        store = OAuthStore(self._store_path_fn(), issuer, resource_url, read_only=False)
        approvals = ExecutionApprovals(store, default_profile=def_prof, read_only=False)
        return store, approvals

    def _record_security_audit(
        self,
        *,
        category: str,
        event: str,
        outcome: str,
        client_id: str,
        reason: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        if self._security_audit_path is None:
            return
        try:
            from backend.security_audit import SecurityAuditStore

            SecurityAuditStore(self._security_audit_path).record_event(
                category=category,
                event=event,
                outcome=outcome,
                client_id=client_id,
                actor="owner",
                reason=reason,
                details=details,
            )
        except Exception:  # noqa: BLE001
            pass

    def _change_client_profile(self, client_id: str, combo: TableCellCombo) -> None:
        if self._execution is None:
            return
        try:
            previous = self._execution.profile_for(client_id)
            selected = combo.currentData()
            if selected == previous:
                return
            if selected == "full":
                answer = SilentMessageBox.warning(
                    self,
                    tr("clients.role.full"),
                    tr("home.access.hint.full"),
                    SilentMessageBox.StandardButton.Yes | SilentMessageBox.StandardButton.No,
                    SilentMessageBox.StandardButton.No,
                )
                if answer != SilentMessageBox.StandardButton.Yes:
                    combo.blockSignals(True)
                    combo.setCurrentIndex(combo.findData(previous))
                    combo.blockSignals(False)
                    return
            adm = self._admin_client_provider() if self._admin_client_provider is not None else None
            if adm is not None:
                try:
                    adm.security_set_client_profile(client_id, profile=str(selected))
                except Exception:  # noqa: BLE001
                    adm = None
            if adm is None:
                opened = self._open_writable_stores()
                if opened is None:
                    return
                opened[1].set_client_profile(client_id, str(selected))
                self._record_security_audit(
                    category="policy",
                    event="client_policy_updated",
                    outcome="ok",
                    client_id=client_id,
                    reason=f"Client profile {previous} -> {selected}",
                    details={"previous_profile": previous, "profile": str(selected)},
                )
            try:
                from app.core.logging_manager import get_logging_manager

                get_logging_manager().info(
                    "oauth",
                    f"Client execution profile updated: client_id={client_id} {previous} -> {selected}",
                    event_code="oauth_client_profile_changed",
                )
            except Exception:  # noqa: BLE001
                pass
            self.reload()
            self.clients_mutated.emit()
            self.status_message.emit(
                tr("clients.role_saved", role=tr(f"clients.role.{selected}")),
                "ok",
            )
        except (ValueError, OSError, RuntimeError) as exc:
            combo.blockSignals(True)
            combo.setCurrentIndex(max(combo.findData(self._execution.profile_for(client_id)), 0))
            combo.blockSignals(False)
            SilentMessageBox.warning(self, tr("clients.title"), str(type(exc).__name__))

    def _copy_client_id(self, client_id: str) -> None:
        cb = QGuiApplication.clipboard()
        if cb is not None and client_id:
            cb.setText(client_id)
        self.status_message.emit(tr("toast.copied"), "ok")

    def _show_client_details(self, entry: dict) -> None:
        cid = str(entry.get("client_id") or "")
        cname = str(entry.get("client_name") or cid)
        approved = entry.get("approved_at")
        reg = entry.get("registered_at")
        when = datetime.fromtimestamp(approved).strftime("%d.%m.%Y %H:%M") if approved else "—"
        reg_when = datetime.fromtimestamp(reg).strftime("%d.%m.%Y %H:%M") if reg else "—"
        role_txt = tr("clients.no_access")
        source_txt = tr("security.source.unapproved")
        if approved and self._execution is not None:
            details = self._execution.client_profile_details(cid)
            role_txt = tr(f"clients.role.{details['effective_profile']}")
            source_txt = tr(f"security.source.{details['source']}")
        redirect_uris: list[str] = []
        if self._store is not None:
            try:
                info = self._store.get_client(cid)
                if info is not None and info.redirect_uris:
                    redirect_uris = [str(u) for u in info.redirect_uris if str(u).strip()]
            except Exception:
                pass
        dlg = StructuredInfoDialog(
            title=tr("clients.menu.details"),
            header_title=cname,
            header_subtitle=f"{tr('management.reference.client')} · {tr('clients.details.auth_oauth')}",
            icon_name="clients",
            badge_text=tr("clients.status.approved" if approved else "clients.status.registered"),
            badge_variant="ok" if approved else "neutral",
            rows=(
                (tr("reference.access_mode"), role_txt, False),
                (tr("clients.details.policy_source"), source_txt, False),
                (tr("clients.details.auth_method"), tr("clients.details.auth_oauth"), False),
                (tr("clients.details.approved_at"), when, False),
                (tr("clients.details.registered_at"), reg_when, False),
                (tr("clients.col.id"), cid, True),
            ),
            card_rows=(
                (
                    tr("clients.details.redirect_uris"),
                    "\n".join(redirect_uris) if redirect_uris else tr("clients.details.no_redirects"),
                    bool(redirect_uris),
                ),
            ),
            copy_report_text=self._redactor.redact_text(
                json.dumps(
                    {
                        "client_id": cid,
                        "client_name": cname,
                        "approved": bool(approved),
                        "effective_profile": role_txt,
                        "policy_source": source_txt,
                        "redirect_uris": redirect_uris,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            ),
            primary_text=tr("modal.ok"),
            parent=self,
        )
        dlg.exec()

    def _open_client_permissions(self, entry: dict) -> None:
        if self._execution is None or not entry.get("approved_at"):
            return
        cid = str(entry.get("client_id") or "")
        cname = str(entry.get("client_name") or cid)
        if not cid:
            return
        opened = self._open_writable_stores()
        if opened is None:
            return
        dlg = ClientPermissionsDialog(
            opened[1],
            cid,
            cname,
            desktop_store=self._desktop_store,
            parent=self,
        )
        if dlg.exec():
            self._record_security_audit(
                category="policy",
                event="client_policy_updated",
                outcome="ok",
                client_id=cid,
                reason="Individual permissions updated",
            )
            self.reload()
            self.clients_mutated.emit()
            self.status_message.emit(tr("clients.toast.perms_saved", name=cname), "ok")

    def _reset_custom_profile(self, client_id: str) -> None:
        if self._execution is None:
            return
        adm = self._admin_client_provider() if self._admin_client_provider is not None else None
        done_live = False
        if adm is not None:
            try:
                adm.security_reset_client_overrides(client_id)
                done_live = True
            except Exception:  # noqa: BLE001
                done_live = False
        if not done_live:
            opened = self._open_writable_stores()
            if opened is None:
                return
            approvals = opened[1]
            approvals.clear_client_profile(client_id)
            approvals.clear_client_allowlist(client_id)
            approvals.clear_client_tool_policy(client_id)
            approvals.revoke_client_temporary_grants(client_id)
            if self._desktop_store is not None:
                try:
                    self._desktop_store.set_client_override(client_id, "inherit")
                except Exception:  # noqa: BLE001
                    pass
            self._record_security_audit(
                category="policy",
                event="client_overrides_reset",
                outcome="ok",
                client_id=client_id,
                reason="Explicit client overrides reset",
            )
        label = client_id
        for entry in self._entries:
            if str(entry.get("client_id") or "") == client_id:
                label = str(entry.get("client_name") or client_id)
                break
        self.reload()
        self.clients_mutated.emit()
        self.status_message.emit(tr("clients.toast.reset_custom", name=label), "info")

    def revoke_client(self, client_id: str, display_name: str = "") -> bool:
        if self._store is None or not client_id:
            return False
        label = display_name or client_id
        if (
            SilentMessageBox.question(
                self,
                tr("clients.revoke"),
                f"{label}?",
                SilentMessageBox.StandardButton.Yes | SilentMessageBox.StandardButton.No,
                SilentMessageBox.StandardButton.No,
            )
            != SilentMessageBox.StandardButton.Yes
        ):
            return False
        adm = self._admin_client_provider() if self._admin_client_provider is not None else None
        done_live = False
        if adm is not None:
            try:
                adm.security_revoke_client(client_id, reason="Revoked by owner from AI Clients")
                done_live = True
            except Exception:  # noqa: BLE001
                done_live = False
        if not done_live:
            opened = self._open_writable_stores()
            if opened is None:
                return False
            opened[0].revoke_client(client_id)
            if self._desktop_store is not None:
                try:
                    self._desktop_store.set_client_override(client_id, "inherit")
                except Exception:  # noqa: BLE001
                    pass
            self._record_security_audit(
                category="revoke",
                event="client_revoked",
                outcome="warn",
                client_id=client_id,
                reason="Revoked by owner",
            )
        try:
            from app.core.logging_manager import get_logging_manager

            get_logging_manager().warning(
                "oauth",
                f"OAuth client revoked by owner: client_id={client_id}",
                event_code="oauth_client_revoked",
            )
        except Exception:  # noqa: BLE001
            pass
        self.reload()
        self.clients_mutated.emit()
        return True

    def revoke_selected(self) -> None:
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        if item is None:
            return
        client_id = str(item.data(Qt.ItemDataRole.UserRole) or "")
        self.revoke_client(client_id, item.text())

    def retranslate(self) -> None:
        self.set_header(tr("clients.title"), tr("clients.lead"))
        self.connect_button.setText(tr("management.reference.connect_client"))
        self.filter_strip.retranslate()
        self._status_heading.setText(tr("clients.inspector.status_group"))
        self._perms_heading.setText(tr("clients.inspector.perms_group"))
        self._activity_heading.setText(tr("clients.inspector.activity_group"))
        self.selected_details_btn.setText(tr("clients.inspector.btn_details"))
        self.selected_permissions_btn.setText(tr("clients.menu.permissions"))
        self.selection_summary.refresh()
        self.search_edit.setPlaceholderText(tr("clients.search"))
        self.refresh_button.setText(tr("clients.refresh"))
        self.refresh_hint.setText(tr("clients.tools_refresh_hint"))
        self.table.setHorizontalHeaderLabels(
            [
                tr("clients.col.name"),
                tr("clients.col.status"),
                tr("clients.col.rights"),
                tr("clients.col.date"),
                "",
            ]
        )
        self.reload()

    def apply_theme(self) -> None:
        self.empty_state.apply_theme()
