"""AI Clients page: aligned DataTable with inline access combo and per-row context menus."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QGuiApplication, QResizeEvent
from PyQt6.QtWidgets import (
    QHeaderView,
    QMenu,
    QPlainTextEdit,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.ui.components.cards import EmptyState
from app.ui.components.context_menu import MenuActionSpec
from app.ui.components.management_layout import SelectionSummary, ManagementTabs, ReferenceFilterStrip, management_toolbar, management_list, collection_with_toolbar, management_split, selection_inspector
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.components.table import DataTable, TableCellCombo
from app.ui.i18n import tr
from app.ui.oauth_execution_dialogs import ClientPermissionsDialog
from app.ui.pages.base import PageScaffold
from backend.desktop.models import DesktopPolicyStore
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_store import OAuthStore, canonical_oauth_urls, default_store_path


class ClientsPage(PageScaffold):
    """Full-page OAuth client manager with live search, inline scenario selector, and row context menu."""

    allowlist_requested = pyqtSignal()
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
        endpoint_provider: Callable[[], str] | None = None,
    ) -> None:
        super().__init__(scroll=False, parent=parent)
        self._public_url = ""
        self._endpoint_provider = endpoint_provider or (lambda: self._public_url)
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

        self.allowlist_button = QPushButton()
        self.allowlist_button.clicked.connect(self.allowlist_requested.emit)
        self.refresh_button = QPushButton()
        self.refresh_button.setObjectName("Ghost")
        self.refresh_button.clicked.connect(self.reload)
        self.connect_button = QPushButton()
        self.connect_button.setObjectName("ManagementPrimary")
        self.connect_button.clicked.connect(self._open_connection_menu)
        self.header_actions.addWidget(self.connect_button)
        self.collection_toolbar = management_toolbar(self.search_edit, (self.refresh_button, self.allowlist_button), reference=True)

        self.table_card = QWidget()
        tbl_lay = QVBoxLayout(self.table_card)
        tbl_lay.setContentsMargins(0, 0, 0, 0)
        self.table = DataTable(["", "", "", "", ""])
        self.table.set_row_menu_provider(self._build_row_menu)
        self.filter_strip = ReferenceFilterStrip((("all", "management.reference.all"), ("approved", "management.reference.authorized"), ("pending", "management.reference.unauthorized")), self._set_reference_filter)
        self.collection_toolbar.body.addWidget(self.filter_strip)
        tbl_lay.addWidget(self.table, 1)
        self.empty_state = EmptyState("clients")
        self.selection_summary = SelectionSummary(self.table, 0, (1, 2, 3), (0, 1, 4), icon="clients")
        self.selection_summary.set_reference_fields(self._reference_client_fields)
        self.selection_summary.set_overview_extra("management.reference.client", "management.reference.client_desc", "management.reference.client_note", None)
        self.detail_tabs = ManagementTabs()
        client_actions = QWidget()
        action_layout = QVBoxLayout(client_actions)
        action_layout.setContentsMargins(4, 4, 4, 4)
        self.selected_details_btn = QPushButton()
        self.selected_details_btn.clicked.connect(self._show_selected_details)
        self.selected_permissions_btn = QPushButton()
        self.selected_permissions_btn.clicked.connect(self._edit_selected_permissions)
        action_layout.addWidget(self.selected_details_btn)
        action_layout.addWidget(self.selected_permissions_btn)
        self.refresh_hint = QLabel()
        self.refresh_hint.setObjectName("Hint")
        self.refresh_hint.setWordWrap(True)
        action_layout.addWidget(self.refresh_hint)
        action_layout.addStretch(1)
        self.detail_tabs.add_section(client_actions, "management.reference.permissions")
        activity = QWidget()
        activity_layout = QVBoxLayout(activity)
        self.activity_label = QLabel()
        self.activity_label.setTextFormat(Qt.TextFormat.PlainText)
        self.activity_label.setWordWrap(True)
        activity_layout.addWidget(self.activity_label)
        activity_layout.addStretch(1)
        self.detail_tabs.add_section(activity, "management.reference.activity")
        self.table.itemSelectionChanged.connect(self._sync_selected_actions)
        self.table.rows_filtered.connect(self._sync_selected_actions)
        self.clients_updated.connect(lambda _rows: self._sync_selected_actions())
        self.content.addWidget(management_split(
            collection_with_toolbar(self.collection_toolbar, management_list(self.table_card, self.empty_state)),
            selection_inspector(self.selection_summary, self.detail_tabs, overview_index=0, actions=("permissions", "revoke")),
        ), 1)
        self._sync_selected_actions()

        self.retranslate()
        self.reload()

    def resizeEvent(self, event: QResizeEvent | None) -> None:  # noqa: N802
        super().resizeEvent(event)
        if self.window().width() <= 1000:
            self.content.setContentsMargins(0, 14, 0, 6)

    def _open_connection_menu(self) -> None:
        menu = QMenu(self.connect_button)
        menu.addAction(tr("nav.connections"), self.connect_requested.emit)
        menu.addAction("Antigravity", self._show_antigravity_setup)
        menu.exec(self.connect_button.mapToGlobal(self.connect_button.rect().bottomLeft()))
        menu.deleteLater()

    def antigravity_config(self) -> str:
        url = self._endpoint_provider().strip()
        try:
            parsed = urlsplit(url)
            if parsed.scheme not in ("https", "http") or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
                return ""
            if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
                return ""
        except ValueError:
            return ""
        return json.dumps({"mcpServers": {"mcp-app": {"serverUrl": url}}}, ensure_ascii=False, indent=2)

    def _show_antigravity_setup(self) -> None:
        snippet = self.antigravity_config()
        if not snippet:
            self.status_message.emit(tr("clients.antigravity.no_url"), "info")
            self.connect_requested.emit()
            return
        dialog = SilentDialog(self)
        dialog.setWindowTitle("Antigravity · MCP App")
        dialog.resize(540, 380)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(18, 16, 18, 16)
        lead = QLabel(tr("clients.antigravity.steps"))
        lead.setWordWrap(True)
        lead.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(lead)
        config = QPlainTextEdit(snippet)
        config.setReadOnly(True)
        config.setObjectName("ConsoleLog")
        layout.addWidget(config, 1)
        copy = QPushButton(tr("common.copy"))
        copy.setObjectName("ManagementPrimary")
        copy.clicked.connect(lambda: (QGuiApplication.clipboard().setText(snippet), self.status_message.emit(tr("toast.copied"), "ok")))
        layout.addWidget(copy)
        dialog.exec()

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
                (tr("reference.public_address"), public_host),
                (tr("reference.last_activity"), "—"),
                ("Computer Use", "—")]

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
        self.selected_details_btn.setEnabled(entry is not None)
        self.selected_permissions_btn.setEnabled(bool(entry and entry.get("approved_at")))
        if entry is not None:
            registered = entry.get("registered_at")
            self.activity_label.setText(tr("management.reference.registered") + ": " + (datetime.fromtimestamp(registered).strftime("%d.%m.%Y %H:%M") if registered else "—"))
        else:
            self.activity_label.setText(tr("management.select_item"))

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
            self.table_card.hide()
            self.empty_state.show()
            self.clients_updated.emit([])
            return

        issuer, resource_url = canonical_oauth_urls(self._public_url)
        try:
            self._store = OAuthStore(self._store_path_fn(), issuer, resource_url, read_only=True)
            def_prof = self._default_profile_fn() if self._default_profile_fn is not None else None
            self._execution = ExecutionApprovals(self._store, default_profile=def_prof, read_only=True)
            clients = self._store.list_clients()
        except Exception:
            self.table.setRowCount(0)
            self.table_card.hide()
            self.empty_state.set_content(
                tr("clients.empty.none_title"),
                tr("clients.empty.none_desc"),
            )
            self.empty_state.show()
            self.clients_updated.emit([])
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
        when = datetime.fromtimestamp(approved).strftime("%d.%m.%Y %H:%M") if approved else "—"
        role_txt = tr("clients.no_access")
        if approved and self._execution is not None:
            role_txt = tr(f"clients.role.{self._execution.profile_for(cid)}")
        extra_uris = ""
        if self._store is not None:
            try:
                info = self._store.get_client(cid)
                if info is not None and info.redirect_uris:
                    extra_uris = "\n" + tr(
                        "clients.details.redirects",
                        uris=", ".join(str(u) for u in info.redirect_uris),
                    )
            except Exception:
                pass
        body = tr(
            "clients.details.body",
            name=cname,
            client_id=cid,
            status=tr("clients.status.approved" if approved else "clients.status.registered"),
            role=role_txt,
            approved_at=when,
        ) + extra_uris
        SilentMessageBox.information(self, tr("clients.menu.details"), body)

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
        self.detail_tabs.retranslate()
        self.selected_details_btn.setText(tr("clients.menu.details"))
        self.selected_permissions_btn.setText(tr("clients.menu.permissions"))
        self.selection_summary.refresh()
        self.search_edit.setPlaceholderText(tr("clients.search"))
        self.refresh_button.setText(tr("clients.refresh"))
        self.allowlist_button.setText(tr("home.access.allowlist_btn"))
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
