"""Security Center page: unified overview, client rights/tools, Computer Use, and security events."""
from __future__ import annotations

import json
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from PyQt6.QtCore import QSignalBlocker, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QResizeEvent
from PyQt6.QtWidgets import (
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from app.core.admin_client import AdminApiError
from app.core.logging_manager import get_logging_manager
from app.paths import user_data_dir
from app.ui import icons, theme
from app.ui.components.cards import Badge, Divider, FlowLayout, Section
from app.ui.components.context_menu import MenuActionSpec
from app.ui.components.modal_shell import StructuredInfoDialog
from app.ui.components.management_layout import (
    ManagementPanel,
    ManagementTabs,
    SelectionSummary,
    selection_inspector,
    compact_management_button,
    management_split,
    management_toolbar,
)
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.silent_dialog import SilentMessageBox
from app.ui.components.table import DataTable
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.i18n import tool_description, tr
from app.ui.oauth_execution_dialogs import ClientPermissionsDialog, TemporaryGrantDialog
from app.ui.pages.base import PageScaffold
from app.ui.security_center_widgets import (
    SecuritySnapshotWorker,
    fetch_security_state,
    format_client_activity,
    format_resource_summary,
    format_timestamp,
    format_tool_reasons,
    format_warning,
)
from backend.desktop.models import DesktopPolicy, DesktopPolicyStore, record_desktop_policy_audit
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_store import OAuthStore, canonical_oauth_urls
from backend.security_audit import SECURITY_AUDIT_FILENAME, SecurityAuditStore


def _button(text: str = "", obj_name: str | None = None) -> QPushButton:
    btn = QPushButton(text)
    if obj_name:
        btn.setObjectName(obj_name)
    return btn


def _status_badge(text: str = "", variant: str = "neutral") -> Badge:
    label = Badge(text, variant=variant)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setProperty("securityStatus", True)
    return label


def _detail_label(text: str) -> QLabel:
    # A single unbroken ID or reason must not push the revoke action out of view.
    label = QLabel()
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setText(re.sub(r"(\S{18})(?=\S)", r"\1" + "\u200b", text))
    label.setAccessibleName(text)
    label.setWordWrap(True)
    return label


class SecurityPage(PageScaffold):
    """Compact owner Security Center backed by OAuthStore, ExecutionApprovals, ToolRegistry, and Admin API."""

    access_profile_changed = pyqtSignal(int)
    allowlist_requested = pyqtSignal()
    clients_requested = pyqtSignal()
    desktop_policy_changed = pyqtSignal()
    emergency_action_requested = pyqtSignal(bool, str)
    security_mutated = pyqtSignal()

    def __init__(
        self,
        *,
        desktop_policy_path: Path | None = None,
        oauth_store_path: Path | None = None,
        oauth_url_provider: Callable[[], str] | None = None,
        default_profile_provider: Callable[[], str] | None = None,
        workspaces_path: Path | None = None,
        servers_path: Path | None = None,
        devices_path: Path | None = None,
        extensions_dir: Path | None = None,
        gateway_path: Path | None = None,
        security_audit_path: Path | None = None,
        execution_audit_path: Path | None = None,
        admin_client_provider: Callable[[], Any] | None = None,
        active_provider_fn: Callable[[], str] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(scroll=False, parent=parent)
        self._backend_name = (
            "Windows DPAPI + Credential Manager" if sys.platform == "win32" else "POSIX 0600 Fernet"
        )
        self._active_mode = "allowlist"
        self._loading_desktop = False
        base_dir = desktop_policy_path.parent.parent if desktop_policy_path else user_data_dir()
        self._desktop_store = DesktopPolicyStore(desktop_policy_path or (base_dir / "desktop" / "policy.json"))
        self._oauth_store_path = Path(oauth_store_path) if oauth_store_path else (base_dir / "oauth" / "connections.sqlite3")
        self._oauth_url_provider = oauth_url_provider
        self._default_profile_provider = default_profile_provider
        self._workspaces_path = Path(workspaces_path) if workspaces_path else None
        self._servers_path = Path(servers_path) if servers_path else None
        self._devices_path = Path(devices_path) if devices_path else None
        self._extensions_dir = Path(extensions_dir) if extensions_dir else None
        self._gateway_path = Path(gateway_path) if gateway_path else None
        self._security_audit_path = Path(security_audit_path) if security_audit_path else (base_dir / "logs" / SECURITY_AUDIT_FILENAME)
        self._execution_audit_path = Path(execution_audit_path) if execution_audit_path else (base_dir / "logs" / "mcp_execution_audit.jsonl")
        self._admin_client_provider = admin_client_provider
        self._active_provider_fn = active_provider_fn

        self._snapshot: dict[str, Any] = {}
        self._events_loaded: list[dict[str, Any]] = []
        self._events_has_more = False
        self._events_offset = 0
        self._events_page_size = 50
        self._events_meta: dict[str, Any] = {}
        self._selected_client_id = ""
        self._worker_seq = 0
        self._worker: SecuritySnapshotWorker | None = None
        self._mode_state = "unknown"

        self._build_header_bar()
        self.tabs = ManagementTabs(self)
        self._build_overview_tab()
        self._build_clients_tab()
        self._build_desktop_tab()
        self._build_events_tab()
        self.content.addWidget(self.tabs, 1)

        self.reload_desktop_policy()
        self.retranslate()

    def _build_header_bar(self) -> None:
        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.posture_badge = _status_badge()
        self.source_notice = QLabel()
        self.source_notice.setObjectName("Hint")
        self.source_notice.setTextFormat(Qt.TextFormat.PlainText)
        self.source_notice.setWordWrap(True)
        self.source_notice.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.refresh_btn = _button("", "Ghost")
        compact_management_button(self.refresh_btn)
        self.refresh_btn.clicked.connect(self.refresh_snapshot_sync)

        self.stop_access_btn = _button("", "Danger")
        compact_management_button(self.stop_access_btn)
        self.stop_access_btn.setObjectName("Danger")  # compact_management_button sets a neutral role.
        self.stop_access_btn.setProperty("securityStop", True)
        self.stop_access_btn.setIconSize(QSize(16, 16))
        self.stop_access_btn.setIcon(icons.vector_icon("stop", theme.ERR))
        self.stop_access_btn.clicked.connect(lambda: self.emergency_action_requested.emit(True, ""))

        self.resume_access_btn = _button("", "Secondary")
        compact_management_button(self.resume_access_btn)
        self.resume_access_btn.clicked.connect(lambda: self.emergency_action_requested.emit(False, ""))
        self.resume_access_btn.hide()

        bar.addWidget(self.posture_badge)
        bar.addWidget(self.source_notice, 1)
        self.header_actions.addWidget(self.refresh_btn)
        self.header_actions.addWidget(self.stop_access_btn)
        self.header_actions.addWidget(self.resume_access_btn)
        self.content.addLayout(bar)

    def resizeEvent(self, event: QResizeEvent | None) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._fit_header_actions()

    def _fit_header_actions(self) -> None:
        # Resume is a third action. Wrap the entire row before translations or large
        # type can clip any action; the order and tab chain stay the same.
        header = self._reference_header_layout
        margins = header.contentsMargins()
        available = self.width() - margins.left() - margins.right()
        title = self.title_label.fontMetrics().horizontalAdvance(self.title_label.text())
        stack = title + header.spacing() + self.header_actions.sizeHint().width() > available
        direction = QHBoxLayout.Direction.TopToBottom if stack else QHBoxLayout.Direction.LeftToRight
        if header.direction() != direction:
            header.setDirection(direction)

    def _make_kpi_card(self) -> tuple[ManagementPanel, QLabel, QLabel]:
        card = ManagementPanel()
        card.setProperty("flatPanel", True)
        card.body.setContentsMargins(10, 6, 10, 6)
        card.body.setSpacing(2)
        val = QLabel(tr("security.pilot.unknown"))
        val.setObjectName("PageTitle")
        lbl = QLabel()
        lbl.setObjectName("Hint")
        lbl.setWordWrap(True)
        card.body.addWidget(val)
        card.body.addWidget(lbl)
        return card, val, lbl

    @staticmethod
    def _detail_scroll() -> QScrollArea:
        # The same transparent viewport as the other inspectors. A default QScrollArea
        # repaints both its viewport and its content with the flat Window palette.
        scroll = QScrollArea()
        scroll.setObjectName("ReferenceOverview")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        return scroll

    def _build_overview_tab(self) -> None:
        scroll = self._detail_scroll()
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        host = QWidget()
        lay = QVBoxLayout(host)
        lay.setContentsMargins(0, 0, 0, 6)
        lay.setSpacing(10)

        kpi_strip = QFrame()
        kpi_strip.setObjectName("HomeKpiRow")
        self.summary_toggle = QToolButton()
        self.summary_toggle.setObjectName("SecuritySummary")
        self.summary_toggle.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.summary_toggle.setCheckable(True)
        self.summary_toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.summary_toggle.setArrowType(Qt.ArrowType.RightArrow)
        self.summary_toggle.toggled.connect(kpi_strip.setVisible)
        self.summary_toggle.toggled.connect(lambda opened: self.summary_toggle.setArrowType(
            Qt.ArrowType.DownArrow if opened else Qt.ArrowType.RightArrow))
        kpi_strip.hide()
        kpi_row = QHBoxLayout(kpi_strip)
        kpi_row.setContentsMargins(8, 6, 8, 6)
        kpi_row.setSpacing(8)
        self._kpi_clients_card, self.kpi_clients_val, self.kpi_clients_lbl = self._make_kpi_card()
        self._kpi_full_card, self.kpi_full_val, self.kpi_full_lbl = self._make_kpi_card()
        self._kpi_grants_card, self.kpi_grants_val, self.kpi_grants_lbl = self._make_kpi_card()
        self._kpi_denials_card, self.kpi_denials_val, self.kpi_denials_lbl = self._make_kpi_card()
        for card in (self._kpi_clients_card, self._kpi_full_card, self._kpi_grants_card, self._kpi_denials_card):
            kpi_row.addWidget(card, 1)

        self.warnings_section = Section(spacing=6)
        self.warnings_header = self.warnings_section.header
        self.warnings_container = QVBoxLayout()
        self.warnings_container.setContentsMargins(0, 0, 0, 0)
        self.warnings_container.setSpacing(4)
        self.warnings_section.body.addLayout(self.warnings_container)

        # Execution Access Policy (existing controls preserved verbatim)
        self.policy_section = Section(spacing=8)
        self.policy_header = self.policy_section.header
        self.mode_badge = Badge("safe", variant="ok")
        self.policy_header.right_box.addWidget(self.mode_badge)
        self.mode_badge.hide()

        self.access_label = QLabel()
        self.access_label.setObjectName("FieldLabel")

        self.access_profile = SafeComboBox()
        self.access_profile.addItem("", "safe")
        self.access_profile.addItem("", "allowlist")
        self.access_profile.addItem("", "full")
        self.access_profile.setCurrentIndex(1)
        self.access_profile.currentIndexChanged.connect(self.access_profile_changed.emit)
        self.access_label.setBuddy(self.access_profile)
        self.access_profile.setSizeAdjustPolicy(SafeComboBox.SizeAdjustPolicy.AdjustToContents)
        self.access_profile.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        policy_row = QFormLayout()
        policy_row.setContentsMargins(0, 0, 0, 0)
        policy_row.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        policy_row.addRow(self.access_label, self.access_profile)
        self.policy_section.body.addLayout(policy_row)
        self.access_profile_hint = QLabel()
        self.access_profile_hint.setObjectName("Hint")
        self.access_profile_hint.setWordWrap(True)
        self.policy_section.body.addWidget(self.access_profile_hint)
        self.policy_summary: dict[str, tuple[QLabel, QLabel]] = {}
        for name in ("oauth", "emergency"):
            line = QWidget()
            line.setObjectName("ReferenceKV")
            line.setMinimumHeight(38)
            row = QHBoxLayout(line)
            row.setContentsMargins(0, 7, 0, 7)
            key, value = QLabel(), QLabel()
            key.setObjectName("Hint")
            key.setWordWrap(True)
            key.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            value.setTextFormat(Qt.TextFormat.PlainText)
            # The status is a short, safety-relevant value: wrap the key, not the status.
            value.setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Preferred)
            value.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            row.addWidget(key, 1)
            row.addWidget(value)
            self.policy_section.body.addWidget(line)
            self.policy_summary[name] = key, value

        self.allowlist_rules_lbl = QLabel()
        self.allowlist_rules_lbl.setObjectName("Hint")
        self.allowlist_rules_lbl.setWordWrap(True)
        self.policy_section.body.addWidget(self.allowlist_rules_lbl)

        p_row = FlowLayout(spacing=8)
        self.allowlist_btn = _button("")
        self.allowlist_btn.clicked.connect(self.allowlist_requested.emit)
        self.clients_btn = _button("", "Secondary")
        self.clients_btn.clicked.connect(self.clients_requested.emit)
        p_row.addWidget(self.allowlist_btn)
        p_row.addWidget(self.clients_btn)
        self.policy_section.body.addLayout(p_row)

        self.secret_section = Section(spacing=6)
        self.secret_header = self.secret_section.header
        self.secret_desc = QLabel()
        self.secret_desc.setObjectName("Hint")
        self.secret_desc.setWordWrap(True)
        self.secret_section.body.addWidget(self.secret_desc)
        for panel in (self.policy_section, self.warnings_section, self.secret_section):
            panel.setObjectName("ReferenceSection")
            panel.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            panel.body.setContentsMargins(12, 10, 12, 10)
        lay.addWidget(self.policy_section)
        lay.addWidget(self.summary_toggle, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addWidget(kpi_strip)
        lay.addWidget(self.warnings_section)
        lay.addWidget(self.secret_section)
        lay.addStretch(1)
        QWidget.setTabOrder(self.access_profile, self.allowlist_btn)
        QWidget.setTabOrder(self.allowlist_btn, self.clients_btn)
        QWidget.setTabOrder(self.clients_btn, self.summary_toggle)

        scroll.setWidget(host)
        self.tabs.add_section(scroll, "security.tab.overview")

    def _build_client_permissions(self) -> None:
        self.reference_right = Section(spacing=10)
        profile_row = QHBoxLayout()
        self.reference_mode_label = QLabel()
        self.reference_mode_label.setObjectName("Hint")
        self.reference_mode_label.setWordWrap(True)
        profile_row.addWidget(self.reference_mode_label, 1)
        self.reference_client = QLabel()
        self.reference_client.setTextFormat(Qt.TextFormat.PlainText)
        self.reference_client.setWordWrap(True)
        self.reference_client.setObjectName("ReferenceValue")
        profile_row.addWidget(self.reference_client)
        self.reference_right.body.addLayout(profile_row)
        self.reference_access_table = DataTable(["", "", "", ""], minimum_rows=4)
        self.reference_access_table.verticalHeader().setDefaultSectionSize(37)
        for col in range(1, 4):
            self.reference_access_table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        self.reference_right.body.addWidget(self.reference_access_table)
        self.reference_policy_note = QLabel()
        self.reference_policy_note.setObjectName("Hint")
        self.reference_policy_note.setWordWrap(True)
        self.reference_right.body.addWidget(self.reference_policy_note)
        # One permissions action in the clients toolbar; do not duplicate it inside the inspector.
        self.reference_client_btn = self.client_perms_btn

    def _render_reference_permissions(self, cli: dict[str, Any] | None) -> None:
        self.reference_access_table.setRowCount(0)
        self.reference_client_btn.setEnabled(bool(cli and cli.get("approved")))
        self.reference_right.setVisible(cli is not None)
        self.reference_access_table.setVisible(bool(cli and cli.get("tools")) and self._mode_state != "corrupt")
        if cli is None:
            self.reference_client.clear()
            return
        if self._mode_state == "corrupt":
            self.reference_client.setText(tr("security.pilot.unknown"))
            return
        profile = cli.get("effective_profile")
        self.reference_client.setText(tr(f"clients.role.{profile}") if profile in ("safe", "allowlist", "full")
                                      else tr("security.pilot.unknown"))
        groups = (
            ("files", {"workspace_tree", "workspace_read_file", "workspace_write_file", "workspace_search", "workspace_apply_patch", "workspace_move_file", "workspace_delete_file", "sftp_list", "sftp_download", "sftp_upload"}),
            ("commands", {"oauth_windows_command", "oauth_ssh_command", "oauth_managed_server", "task_start", "workspace_run_task", "ssh_execute", "ssh_task_start"}),
            ("network", {"oauth_ssh_command", "ssh_execute", "ssh_task_start", "sftp_list", "sftp_download", "sftp_upload"}),
        )
        tools = [t for t in (cli.get("tools") or ()) if not t.get("is_gateway")]
        inventory = [(tr(f"security.reference.{key}"), [t for t in tools if t.get("name") in names])
                     for key, names in groups]
        inventory.append(("Computer Use", [t for t in tools if t.get("category") == "desktop"]))
        self.reference_access_table.setRowCount(len(inventory))
        for row, (category, matches) in enumerate(inventory):
            self.reference_access_table.setItem(row, 0, QTableWidgetItem(category))
            for col, status in enumerate(("allowed", "conditional", "denied"), 1):
                value = str(sum(t.get("status") == status for t in matches)) if matches else "—"
                self.reference_access_table.setItem(row, col, QTableWidgetItem(value))

    def _build_clients_tab(self) -> None:
        container = self._detail_scroll()
        container.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        client_body = QWidget()
        container.setWidget(client_body)
        lay = QVBoxLayout(client_body)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.setSpacing(8)

        self.clients_search_edit = QLineEdit()
        self.clients_search_edit.setObjectName("UiInput")
        self.clients_search_edit.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.clients_search_edit.textChanged.connect(self._filter_clients)

        self.client_perms_btn = _button("")
        self.client_open_clients_btn = _button("")
        self.client_perms_btn.clicked.connect(self._edit_selected_client_permissions)
        self.client_open_clients_btn.clicked.connect(self.clients_requested.emit)

        self.client_toolbar = management_toolbar(
            self.clients_search_edit,
            [self.client_open_clients_btn],
            reference=True, show_filter_button=False,
        )
        compact_management_button(self.client_perms_btn, primary=True)
        first_row = self.client_toolbar.body.itemAt(0).layout()
        if first_row is not None:
            first_row.addWidget(self.client_perms_btn)
        lay.addWidget(self.client_toolbar)

        self.clients_table = DataTable(["", "", "", "", ""], minimum_rows=3)
        self.clients_table.itemSelectionChanged.connect(self._on_client_selected)
        self.clients_table.set_row_menu_provider(self._client_row_menu)

        self.clients_state = QLabel()
        self.clients_state.setObjectName("Hint")
        self.clients_state.setWordWrap(True)
        self.clients_state.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.client_detail_tabs = ManagementTabs()
        overview = self._detail_scroll()
        overview.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        overview_body = QWidget()
        overview_layout = QVBoxLayout(overview_body)
        overview_layout.setContentsMargins(4, 8, 8, 4)
        overview_layout.setSpacing(10)
        self.client_meta_lbl = QLabel()
        self.client_activity_lbl = QLabel()
        self.client_resources_lbl = QLabel()
        self.client_section_labels = []
        self.client_dividers: list[QWidget] = []
        for key, value in (("security.client_section.access", self.client_meta_lbl),
                           ("security.client_section.activity", self.client_activity_lbl),
                           ("security.client_section.resources", self.client_resources_lbl)):
            heading = QLabel(tr(key))
            heading.setObjectName("SectionTitle")
            self.client_section_labels.append((heading, key))
            value.setWordWrap(True)
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            overview_layout.addWidget(heading)
            overview_layout.addWidget(value)
            divider = Divider()
            self.client_dividers.append(divider)
            overview_layout.addWidget(divider)
        self._build_client_permissions()
        overview_layout.addWidget(self.reference_right)
        overview_layout.addStretch(1)
        overview.setWidget(overview_body)
        self.client_detail_tabs.add_section(overview, "management.reference.overview")

        grants_page = self._detail_scroll()
        grants_body = QWidget()
        grants_outer = QVBoxLayout(grants_body)
        grants_outer.setContentsMargins(4, 8, 8, 4)
        self.grants_layout = QVBoxLayout()
        self.grants_layout.setContentsMargins(0, 0, 0, 0)
        self.grants_layout.setSpacing(8)
        grants_outer.addLayout(self.grants_layout)
        grants_outer.addStretch(1)
        grants_page.setWidget(grants_body)
        self.client_detail_tabs.add_section(grants_page, "security.client_section.grants")

        tools_page = QWidget()
        tools_layout = QVBoxLayout(tools_page)
        tools_layout.setContentsMargins(0, 8, 0, 0)
        tools_layout.setSpacing(8)
        self.tools_search_edit = QLineEdit()
        self.tools_search_edit.setObjectName("UiInput")
        self.tools_search_edit.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.tools_search_edit.textChanged.connect(self._filter_tools_table)
        tools_layout.addWidget(self.tools_search_edit)
        filter_row = QHBoxLayout()
        filter_row.setSpacing(6)
        self.tools_category_combo = SafeComboBox()
        self.tools_category_combo.currentIndexChanged.connect(self._filter_tools_table)
        self.tools_status_combo = SafeComboBox()
        for key in ("all", "allowed", "conditional", "denied"):
            self.tools_status_combo.addItem("", key)
        self.tools_status_combo.currentIndexChanged.connect(self._filter_tools_table)
        for combo in (self.tools_category_combo, self.tools_status_combo):
            combo.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
            filter_row.addWidget(combo, 1)
        tools_layout.addLayout(filter_row)
        self.tools_table = DataTable(["", "", "", "", ""])
        self.tools_table.setWordWrap(True)
        self.tools_table.setMinimumHeight(182)
        header = self.tools_table.horizontalHeader()
        for col in range(5):
            header.setSectionResizeMode(col, QHeaderView.ResizeMode.Stretch)
        self.tools_table.hideColumn(1)  # Category remains available in the filter and row tooltip.
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.tools_table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        tools_layout.addWidget(self.tools_table, 1)
        self.client_detail_tabs.insert_section(1, tools_page, "reference.tab.tools")
        list_host = QWidget()
        list_layout = QVBoxLayout(list_host)
        list_layout.setContentsMargins(0, 0, 0, 0)
        list_layout.setSpacing(4)
        list_layout.addWidget(self.clients_state)
        list_layout.addWidget(self.clients_table, 1)
        self.selection_summary = SelectionSummary(self.clients_table, 0, (1,), (0, 4), icon="security")
        self.selection_summary.field_panel.hide()
        # The inspector contains a four-column permissions table. On a narrow
        # canvas keep it below the client list instead of crushing each column.
        inspector = selection_inspector(self.selection_summary, self.client_detail_tabs)
        inspector.setMinimumHeight(400)
        split = management_split(list_host, inspector, wide_from=900)
        lay.addWidget(split, 1)
        self.tabs.add_section(container, "security.tab.clients")

    def _build_desktop_tab(self) -> None:
        scroll = self._detail_scroll()
        host = QWidget()
        lay = QVBoxLayout(host)
        lay.setContentsMargins(2, 6, 6, 6)
        lay.setSpacing(10)

        self.desktop_section = Section(spacing=8)
        self.desktop_header = self.desktop_section.header
        self.desktop_badge = _status_badge()
        self.desktop_header.right_box.addWidget(self.desktop_badge)

        self.desktop_enabled_sw = ToggleSwitch()
        self.desktop_screen_sw = ToggleSwitch()
        self.desktop_control_sw = ToggleSwitch()
        self.desktop_secrets_sw = ToggleSwitch()
        for switch in (self.desktop_enabled_sw, self.desktop_screen_sw, self.desktop_control_sw, self.desktop_secrets_sw):
            switch.setProperty("quietTrack", True)
        self.desktop_enabled_chk = self.desktop_enabled_sw
        self.desktop_screen_chk = self.desktop_screen_sw
        self.desktop_control_chk = self.desktop_control_sw
        self.desktop_secrets_chk = self.desktop_secrets_sw

        self.desktop_enabled_sw.toggled.connect(self._on_desktop_control_changed)
        self.desktop_section.body.addWidget(self.desktop_enabled_sw)

        dep_box = QVBoxLayout()
        dep_box.setContentsMargins(20, 2, 0, 2)
        dep_box.setSpacing(6)
        for sw in (self.desktop_screen_sw, self.desktop_control_sw, self.desktop_secrets_sw):
            sw.toggled.connect(self._on_desktop_control_changed)
            dep_box.addWidget(sw)
        self.desktop_section.body.addLayout(dep_box)

        d_form = QFormLayout()
        d_form.setContentsMargins(0, 4, 0, 0)
        d_form.setSpacing(8)
        d_form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        self.desktop_clients_edit = QLineEdit()
        self.desktop_clients_edit.setObjectName("UiInput")
        self.desktop_clients_edit.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.desktop_clients_edit.editingFinished.connect(self._on_desktop_control_changed)
        self.desktop_apps_edit = QLineEdit()
        self.desktop_apps_edit.setObjectName("UiInput")
        self.desktop_apps_edit.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.desktop_apps_edit.editingFinished.connect(self._on_desktop_control_changed)
        d_form.addRow(QLabel(), self.desktop_clients_edit)
        d_form.addRow(QLabel(), self.desktop_apps_edit)
        self._desktop_clients_lbl = d_form.labelForField(self.desktop_clients_edit)
        self._desktop_apps_lbl = d_form.labelForField(self.desktop_apps_edit)
        if isinstance(self._desktop_clients_lbl, QLabel):
            self._desktop_clients_lbl.setObjectName("FieldLabel")
        if isinstance(self._desktop_apps_lbl, QLabel):
            self._desktop_apps_lbl.setObjectName("FieldLabel")
        for label, field in ((self._desktop_clients_lbl, self.desktop_clients_edit),
                             (self._desktop_apps_lbl, self.desktop_apps_edit)):
            if isinstance(label, QLabel):
                label.setWordWrap(True)
                label.setBuddy(field)
        self.desktop_section.body.addLayout(d_form)

        self.desktop_clear_stop_btn = _button("", "Secondary")
        self.desktop_clear_stop_btn.clicked.connect(self.clear_emergency_stop)
        self.desktop_clear_stop_btn.hide()
        self.desktop_section.body.addWidget(self.desktop_clear_stop_btn, 0, Qt.AlignmentFlag.AlignLeft)

        self.desktop_refresh_hint = QLabel()
        self.desktop_refresh_hint.setObjectName("Hint")
        self.desktop_refresh_hint.setWordWrap(True)
        self.desktop_section.body.addWidget(self.desktop_refresh_hint)
        lay.addWidget(self.desktop_section)
        lay.addWidget(Divider())

        self.desktop_clients_lbl = QLabel()
        self.desktop_clients_lbl.setObjectName("FieldLabel")
        lay.addWidget(self.desktop_clients_lbl)
        self.desktop_clients_table = DataTable(["", "", ""], minimum_rows=3)
        lay.addWidget(self.desktop_clients_table)
        lay.addStretch(1)

        scroll.setWidget(host)
        self.tabs.add_section(scroll, "security.tab.desktop")

    def _build_events_tab(self) -> None:
        container = QWidget()
        lay = QVBoxLayout(container)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.setSpacing(8)

        self.events_search_edit = QLineEdit()
        self.events_search_edit.setObjectName("UiInput")
        self.events_search_edit.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.events_search_edit.editingFinished.connect(lambda: self.refresh_snapshot_sync())

        self.events_category_combo = SafeComboBox()
        for val in ("", "auth", "access", "policy", "revoke", "emergency", "desktop", "execution"):
            self.events_category_combo.addItem(val or tr("security.events.filter.all_cats"), val)
        self.events_category_combo.currentIndexChanged.connect(lambda _i: self._reload_events_reset())

        self.events_outcome_combo = SafeComboBox()
        for val in ("", "ok", "denied", "warn", "error"):
            self.events_outcome_combo.addItem(val or tr("security.events.filter.all_outcomes"), val)
        self.events_outcome_combo.currentIndexChanged.connect(lambda _i: self._reload_events_reset())

        self.events_load_more_btn = _button("", "Ghost")
        self.events_load_more_btn.clicked.connect(self._load_more_events)
        self.events_load_more_btn.setEnabled(False)

        toolbar = management_toolbar(
            self.events_search_edit,
            [self.events_load_more_btn],
            filters=[self.events_category_combo, self.events_outcome_combo],
            compact=True,
        )
        lay.addWidget(toolbar)

        self.malformed_banner = QLabel()
        self.malformed_banner.setObjectName("Hint")
        self.malformed_banner.setWordWrap(True)
        self.malformed_banner.hide()
        lay.addWidget(self.malformed_banner)

        self.events_state = QLabel()
        self.events_state.setObjectName("Hint")
        self.events_state.setWordWrap(True)
        self.events_state.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(self.events_state)
        self.events_table = DataTable(["", "", "", "", "", ""])
        lay.addWidget(self.events_table, 1)
        self.tabs.add_section(container, "security.tab.events")

    def mode_badge_state(self) -> str:
        return self._mode_state

    def reload_desktop_policy(self) -> DesktopPolicy:
        pol, self._desktop_read_error, _err = self._desktop_store.load_with_status()
        self._loading_desktop = True
        widgets = (
            self.desktop_enabled_sw,
            self.desktop_screen_sw,
            self.desktop_control_sw,
            self.desktop_secrets_sw,
            self.desktop_clients_edit,
            self.desktop_apps_edit,
        )
        for w in widgets:
            w.blockSignals(True)
        try:
            self.desktop_enabled_sw.setChecked(pol.enabled)
            self.desktop_screen_sw.setChecked(pol.allow_screen_capture)
            self.desktop_control_sw.setChecked(pol.allow_input_control)
            self.desktop_secrets_sw.setChecked(pol.allow_secret_typing)
            self.desktop_clients_edit.setText(", ".join(pol.allowed_clients))
            self.desktop_apps_edit.setText(", ".join(pol.allowed_apps))
        finally:
            for w in widgets:
                w.blockSignals(False)
            self._loading_desktop = False
        self._sync_desktop_toggle_states()
        self._refresh_desktop_badge(pol)
        return pol

    def _sync_desktop_toggle_states(self) -> None:
        master_on = self.desktop_enabled_sw.isChecked()
        control_on = master_on and self.desktop_control_sw.isChecked()
        self.desktop_screen_sw.setEnabled(master_on)
        self.desktop_control_sw.setEnabled(master_on)
        self.desktop_secrets_sw.setEnabled(control_on)

    def _refresh_desktop_badge(self, pol: DesktopPolicy) -> None:
        self.desktop_clear_stop_btn.setVisible(pol.emergency_stop)
        if self._desktop_read_error:
            self.desktop_badge.setText(tr("security.pilot.unknown"))
            self.desktop_badge.set_variant("warn")
        elif pol.emergency_stop:
            self.desktop_badge.setText(tr("security.desktop.status.stopped"))
            self.desktop_badge.set_variant("err")
        elif not pol.enabled:
            self.desktop_badge.setText(tr("security.desktop.status.off"))
            self.desktop_badge.set_variant("neutral")
        elif pol.allow_input_control:
            self.desktop_badge.setText(tr("security.desktop.status.control"))
            self.desktop_badge.set_variant("warn")
        elif pol.allow_screen_capture:
            self.desktop_badge.setText(tr("security.desktop.status.view"))
            self.desktop_badge.set_variant("neutral")
        else:
            self.desktop_badge.setText(tr("security.desktop.status.off"))
            self.desktop_badge.set_variant("neutral")

    def _on_desktop_control_changed(self, *_args: object) -> None:
        if not self._loading_desktop:
            self.save_desktop_policy()

    def save_desktop_policy(self) -> None:
        clients = tuple(dict.fromkeys(c.strip() for c in self.desktop_clients_edit.text().split(",") if c.strip()))
        apps = tuple(dict.fromkeys(a.strip() for a in self.desktop_apps_edit.text().split(",") if a.strip()))
        try:
            prev = self._desktop_store.load()
            pol = self._desktop_store.update(
                enabled=self.desktop_enabled_sw.isChecked(),
                allow_screen_capture=self.desktop_screen_sw.isChecked(),
                allow_input_control=self.desktop_control_sw.isChecked(),
                allow_secret_typing=self.desktop_secrets_sw.isChecked(),
                allowed_clients=clients,
                allowed_apps=apps,
            )
            record_desktop_policy_audit(
                self._desktop_store.path.with_name("desktop_policy_audit.jsonl"),
                prev,
                pol,
                actor="owner",
            )
            get_logging_manager().info(
                "computer_use",
                f"Computer Use policy updated live: enabled={pol.enabled} screen={pol.allow_screen_capture} "
                f"control={pol.allow_input_control} secrets={pol.allow_secret_typing} "
                f"clients={len(pol.allowed_clients)} apps={len(pol.allowed_apps)}",
                event_code="computer_use_policy_updated",
            )
        except Exception as exc:  # noqa: BLE001
            self.reload_desktop_policy()
            SilentMessageBox.warning(self, tr("security.desktop.title"), str(exc))
            return
        self._sync_desktop_toggle_states()
        self._refresh_desktop_badge(pol)
        self.desktop_policy_changed.emit()
        self.security_mutated.emit()

    def clear_emergency_stop(self) -> None:
        prev = self._desktop_store.load()
        pol = self._desktop_store.set_emergency_stop(False, "Owner cleared Computer Use emergency stop")
        record_desktop_policy_audit(
            self._desktop_store.path.with_name("desktop_policy_audit.jsonl"),
            prev,
            pol,
            actor="owner",
        )
        get_logging_manager().info(
            "computer_use",
            "Computer Use emergency stop cleared by owner",
            event_code="computer_use_emergency_cleared",
        )
        self.reload_desktop_policy()
        self._refresh_desktop_badge(pol)
        self.desktop_policy_changed.emit()
        self.security_mutated.emit()

    def set_access_mode(self, mode: str) -> None:
        self._active_mode = mode if mode in ("safe", "allowlist", "full") else "safe"
        variant = {"safe": "ok", "allowlist": "warn", "full": "err"}[self._active_mode]
        self.mode_badge.setText(tr(f"clients.role.{self._active_mode}"))
        self.mode_badge.set_variant(variant)
        self.access_profile_hint.setText(tr(f"home.access.hint.{self._active_mode}"))
        if hasattr(self, "policy_summary"):
            self._refresh_policy_summary()

    def _current_event_filters(self, *, offset: int = 0) -> dict[str, Any]:
        return {
            "category": str(self.events_category_combo.currentData() or ""),
            "outcome": str(self.events_outcome_combo.currentData() or ""),
            "query": self.events_search_edit.text().strip(),
            "offset": offset,
            "limit": self._events_page_size,
        }

    def _fetch_state(self, *, offset: int = 0) -> tuple[dict[str, Any], dict[str, Any]]:
        return fetch_security_state(
            admin_client_provider=self._admin_client_provider,
            desktop_policy_path=self._desktop_store.path,
            oauth_store_path=self._oauth_store_path,
            oauth_url_provider=self._oauth_url_provider,
            default_profile_provider=self._default_profile_provider,
            active_provider_fn=self._active_provider_fn,
            workspaces_path=self._workspaces_path,
            servers_path=self._servers_path,
            devices_path=self._devices_path,
            extensions_dir=self._extensions_dir,
            gateway_path=self._gateway_path,
            security_audit_path=self._security_audit_path,
            execution_audit_path=self._execution_audit_path,
            event_filters=self._current_event_filters(offset=offset),
        )

    def refresh_snapshot_sync(self) -> None:
        self._events_offset = 0
        self._events_loaded = []
        try:
            snap, evs = self._fetch_state(offset=0)
        except Exception:  # A failed read must not expose storage paths or retain a stale live result.
            snap, evs = {}, {}
        self._apply_snapshot_and_events(snap, evs, append_events=False)

    def refresh_snapshot_async(self) -> None:
        self.shutdown()
        self._events_offset = 0
        self._events_loaded = []
        self._worker_seq += 1
        seq = self._worker_seq
        worker = SecuritySnapshotWorker(
            seq=seq,
            snapshot_loader=lambda: self._fetch_state(offset=0)[0],
            events_loader=lambda: self._fetch_state(offset=0)[1],
            parent=self,
        )
        worker.loaded.connect(self._on_worker_loaded)
        worker.failed.connect(self._on_worker_failed)
        self._worker = worker
        worker.start()

    def _on_worker_loaded(self, seq: int, snap: dict[str, Any], evs: dict[str, Any]) -> None:
        if seq == self._worker_seq:
            self._apply_snapshot_and_events(snap, evs, append_events=False)

    def _on_worker_failed(self, seq: int, _detail: str) -> None:
        if seq == self._worker_seq:
            self._apply_snapshot_and_events({}, {}, append_events=False)

    def _reload_events_reset(self) -> None:
        self._events_offset = 0
        self._events_loaded = []
        try:
            _snap, evs = self._fetch_state(offset=0)
        except Exception:
            evs = {}
        self._render_events(evs, append=False)

    def _load_more_events(self) -> None:
        next_off = len(self._events_loaded)
        try:
            _snap, evs = self._fetch_state(offset=next_off)
        except Exception:
            # Keep the rows already read and the existing button available for retry.
            self.malformed_banner.setText(tr("security.pilot.source_unknown"))
            self.malformed_banner.show()
            return
        self._render_events(evs, append=True)

    def shutdown(self) -> None:
        self._worker_seq += 1
        if self._worker is not None and self._worker.isRunning():
            self._worker.wait(1500)
        self._worker = None

    def _apply_snapshot_and_events(
        self, snap: dict[str, Any], evs: dict[str, Any], *, append_events: bool
    ) -> None:
        self._snapshot = snap
        self.reload_desktop_policy()
        ov = snap.get("overview") or {}
        self._render_source(ov)
        profile = ov.get("default_profile")
        if profile in ("safe", "allowlist", "full") and self._mode_state in ("live", "offline"):
            # Displaying the authoritative default is not a user decision to change it.
            with QSignalBlocker(self.access_profile):
                self.access_profile.setCurrentIndex(self.access_profile.findData(profile))
            self.set_access_mode(profile)
        emg_active = (ov.get("emergency_stop") or {}).get("active") is True
        self.resume_access_btn.setVisible(emg_active)
        self._fit_header_actions()
        self._refresh_policy_summary()
        counts = ov.get("counts") or {}
        reliable = self._mode_state in ("live", "offline")
        unknown = tr("security.pilot.unknown")

        def count(key: str) -> str:
            value = counts.get(key) if reliable else None
            return str(value) if type(value) is int and value >= 0 else unknown

        approved, total = count("clients_approved"), count("clients_total")
        self.kpi_clients_val.setText(f"{approved}/{total}" if unknown not in (approved, total) else unknown)
        self.summary_toggle.setText(tr("security.pilot.summary_count", count=approved)
                                    if approved != unknown else tr("security.pilot.summary"))
        self.kpi_full_val.setText(count("full_access_clients"))
        self.kpi_grants_val.setText(count("active_temp_grants"))
        self.kpi_denials_val.setText(count("recent_denials"))
        al = ov.get("global_allowlist_counts") or {}
        self.allowlist_rules_lbl.setVisible(reliable and all(type(al.get(k)) is int for k in ("windows", "hosts", "ssh_commands")))
        if not self.allowlist_rules_lbl.isHidden():
            self.allowlist_rules_lbl.setText(tr("security.overview.allowlist_rules", windows=al["windows"],
                                                hosts=al["hosts"], ssh=al["ssh_commands"]))
        self._render_warnings(snap.get("warnings") or [])
        self._render_clients(snap.get("clients") or [])
        self._render_desktop_clients(snap.get("clients") or [])
        self._render_events(evs, append=append_events)

    def _render_source(self, overview: dict[str, Any]) -> None:
        self._mode_state = {"live": "live", "offline_readonly": "offline",
                            "corrupt": "corrupt"}.get(str(overview.get("mode")), "unknown")
        key = "security.pilot.unknown" if self._mode_state == "unknown" else f"security.mode.{self._mode_state}"
        self.posture_badge.setText(tr(key))
        self.posture_badge.set_variant({"live": "ok", "corrupt": "err", "offline": "warn"}.get(self._mode_state, "neutral"))
        self.source_notice.setText(tr(f"security.pilot.source_{self._mode_state}"))

    def _render_warnings(self, warnings: list[dict[str, Any]]) -> None:
        while self.warnings_container.count():
            item = self.warnings_container.takeAt(0)
            child = item.widget() if item is not None else None
            if child is not None:
                child.deleteLater()
        # The source status is already visible before the policy; do not repeat it here.
        warnings = [w for w in warnings if w.get("code") not in ("offline_readonly", "storage_corrupt")]
        self.warnings_section.setVisible(bool(warnings))
        for warn in warnings:
            variant, text = format_warning(warn)
            row = QWidget()
            rlay = QHBoxLayout(row)
            rlay.setContentsMargins(0, 0, 0, 0)
            rlay.setSpacing(6)
            badge = _status_badge(tr(f"security.severity.{variant}"), variant)
            lbl = _detail_label(text)
            rlay.addWidget(badge)
            rlay.addWidget(lbl, 1)
            self.warnings_container.addWidget(row)

    @staticmethod
    def _client_profile_source(cli: dict[str, Any]) -> str:
        key = f"security.source.{cli.get('profile_source') or ''}"
        label = tr(key)
        return label if label != key else tr("security.pilot.unknown")

    def _set_client_row(self, row_i: int, cli: dict[str, Any]) -> None:
        cid = str(cli.get("client_id") or "")
        cname = str(cli.get("client_name") or cid)
        item0 = QTableWidgetItem(cname)
        item0.setData(Qt.ItemDataRole.UserRole, cid)
        item0.setToolTip(f"{cname}\n{cid}")
        eff = str(cli.get("effective_profile") or "") if self._mode_state != "corrupt" else ""
        src = self._client_profile_source(cli)
        prof_txt = (f"{tr(f'clients.role.{eff}')} ({src})"
                    if eff in ("safe", "allowlist", "full") else tr("security.pilot.unknown"))
        dt_eff = self._desktop_level((cli.get("computer_use") or {}).get("effective")) if self._mode_state != "corrupt" else tr("security.pilot.unknown")
        act_txt = format_client_activity(cli.get("activity") or {}, approved=bool(cli.get("approved")))
        self.clients_table.setItem(row_i, 0, item0)
        profile_item = QTableWidgetItem(prof_txt)
        profile_item.setToolTip(prof_txt)
        self.clients_table.setItem(row_i, 1, profile_item)
        self.clients_table.setItem(row_i, 2, QTableWidgetItem(dt_eff))
        self.clients_table.setItem(row_i, 3, QTableWidgetItem(act_txt))
        self.clients_table.set_row_actions_cell(row_i, 4, tooltip=tr("common.actions"))

    def _render_clients(self, clients: list[dict[str, Any]]) -> None:
        self.clients_table.clear_cell_widgets()
        self.clients_table.setRowCount(len(clients))
        for row_i, cli in enumerate(clients):
            self._set_client_row(row_i, cli)
        self._filter_clients(self.clients_search_edit.text())
        if not clients:
            self._populate_client_inspector(None)
            return
        idx_map = {cli.get("client_id"): idx for idx, cli in enumerate(clients)}
        selected_row = idx_map.get(self._selected_client_id, 0)
        if self.clients_table.isRowHidden(selected_row):
            selected_row = next((i for i in range(len(clients)) if not self.clients_table.isRowHidden(i)), -1)
        if selected_row >= 0:
            self.clients_table.selectRow(selected_row)
            self._populate_client_inspector(clients[selected_row])
        else:
            self._populate_client_inspector(None)

    def _filter_clients(self, query: str) -> None:
        visible = self.clients_table.filter_rows(query)
        if not visible:
            self.clients_table.clearSelection()
        reliable = self._mode_state in ("live", "offline") and isinstance(self._snapshot.get("clients"), list)
        if not self.clients_table.rowCount():
            self.clients_state.setText(tr("security.pilot.clients_empty" if reliable else "security.pilot.source_unknown"))
        elif not visible:
            self.clients_state.setText(tr("management.filtered_empty"))
        self.clients_state.setVisible(not visible)
        self.clients_table.setVisible(bool(visible))

    def _selected_client(self) -> dict[str, Any] | None:
        row = self.clients_table.currentRow()
        clients = self._snapshot.get("clients") or []
        if (0 <= row < len(clients) and not self.clients_table.isRowHidden(row)
                and self.clients_table.selectionModel().hasSelection()):
            return clients[row]
        return None

    def _on_client_selected(self) -> None:
        cli = self._selected_client()
        self._selected_client_id = str(cli.get("client_id") or "") if cli else ""
        self._populate_client_inspector(cli)

    def _client_row_menu(self, row: int) -> list[MenuActionSpec]:
        clients = self._snapshot.get("clients") or []
        if not (0 <= row < len(clients)):
            return []
        cli = clients[row]
        self.clients_table.selectRow(row)
        approved = bool(cli.get("approved"))

        def current(callback: Callable[[], None]) -> Callable[[], None]:
            # A refresh can replace the client while the native menu is open.
            def invoke() -> None:
                if self._selected_client() is cli:
                    callback()
            return invoke

        return [
            MenuActionSpec("details", tr("security.clients.menu.details"), icon_name="info",
                           callback=current(lambda: self._show_client_diagnostics_dialog(cli))),
            MenuActionSpec("perms", tr("security.clients.btn.perms"), icon_name="shield",
                           callback=current(self._edit_selected_client_permissions), enabled=approved),
            MenuActionSpec("temp_grant", tr("security.clients.btn.grant_temp"), icon_name="key",
                           callback=current(self._issue_temp_grant_dialog), enabled=approved),
            MenuActionSpec("reset", tr("security.clients.btn.reset"), icon_name="refresh",
                           callback=current(self._reset_selected_client_overrides), enabled=approved,
                           danger=True, separator_before=True),
            MenuActionSpec("revoke", tr("security.clients.btn.revoke"), icon_name="trash",
                           callback=current(self._revoke_selected_client), danger=True),
        ]

    def _show_client_diagnostics_dialog(self, cli: dict[str, Any]) -> None:
        cid = str(cli.get("client_id") or "")
        cname = str(cli.get("client_name") or cid)
        toks = cli.get("tokens") or {}
        act = cli.get("activity") or {}
        src = self._client_profile_source(cli)
        exp = format_timestamp(toks.get("access_expires_at"))
        res_sum = format_resource_summary(cli.get("resource_access") or {})
        report = json.dumps(
            {
                "client_id": cid,
                "client_name": cname,
                "approved": bool(cli.get("approved")),
                "effective_profile": cli.get("effective_profile"),
                "profile_source": cli.get("profile_source"),
                "active_access_tokens": int(toks.get("active_access_count") or 0),
                "access_expires_at": exp,
                "last_token_issued_at": format_timestamp(act.get("last_token_issued_at")),
                "last_authenticated_request_at": format_timestamp(act.get("last_authenticated_request_at")),
                "resource_access": res_sum,
            },
            indent=2,
            ensure_ascii=False,
        )
        dlg = StructuredInfoDialog(
            title=tr("security.clients.menu.details"),
            header_title=cname,
            header_subtitle=tr(f"clients.role.{cli.get('effective_profile', 'safe')}"),
            icon_name="security",
            badge_text=tr("clients.status.approved" if cli.get("approved") else "clients.status.registered"),
            badge_variant="ok" if cli.get("approved") else "neutral",
            rows=(
                (tr("clients.col.id"), cid, True),
                (tr("clients.details.policy_source"), src, False),
                ("Active tokens", str(int(toks.get("active_access_count") or 0)), False),
                ("Expires", exp, False),
                ("Last token", format_timestamp(act.get("last_token_issued_at")), False),
                ("Last request", format_timestamp(act.get("last_authenticated_request_at")), False),
                (tr("security.client_section.resources"), res_sum, False),
            ),
            copy_report_text=report,
            primary_text=tr("modal.ok"),
            parent=self,
        )
        dlg.exec()

    def _populate_client_inspector(self, cli: dict[str, Any] | None) -> None:
        self._render_reference_permissions(cli)
        while self.grants_layout.count():
            it = self.grants_layout.takeAt(0)
            child = it.widget() if it is not None else None
            if child is not None:
                child.deleteLater()
        approved = bool(cli and cli.get("approved"))
        self.client_perms_btn.setEnabled(approved)
        if cli is None:
            self.client_meta_lbl.setText(tr("security.clients.select_hint"))
            self.client_activity_lbl.setText("")
            self.client_resources_lbl.setText("")
            self.tools_table.setRowCount(0)
            self.client_detail_tabs.set_section_available(1, False)
            self.client_detail_tabs.set_section_available(2, False)
            return

        src = self._client_profile_source(cli)
        toks = cli.get("tokens") or {}
        exp = format_timestamp(toks.get("access_expires_at"))
        override = cli.get("explicit_profile")
        explicit = tr(f"clients.role.{override}") if override in ("safe", "allowlist", "full") else (
            tr("security.source.inherited_default") if "explicit_profile" in cli else tr("security.pilot.unknown")
        )
        self.client_meta_lbl.setText(
            tr(
                "security.clients.meta.line",
                source=src,
                tokens=toks.get("active_access_count", tr("security.pilot.unknown")),
                expires=exp,
                explicit=explicit,
            )
        )
        act = cli.get("activity") or {}
        has_act = bool(act.get("last_token_issued_at") or act.get("last_authenticated_request_at"))
        if len(self.client_section_labels) >= 2:
            self.client_section_labels[1][0].setVisible(has_act)
            self.client_dividers[1].setVisible(has_act)
        self.client_activity_lbl.setVisible(has_act)
        self.client_activity_lbl.setText(
            tr(
                "security.clients.meta.activity",
                token_at=format_timestamp(act.get("last_token_issued_at")),
                req_at=format_timestamp(act.get("last_authenticated_request_at")),
            )
            if has_act
            else ""
        )
        res_summary = format_resource_summary(cli.get("resource_access") or {})
        has_res = bool(res_summary and res_summary != "—")
        if len(self.client_section_labels) >= 3:
            self.client_section_labels[2][0].setVisible(has_res)
            self.client_dividers[2].setVisible(has_res)
        self.client_resources_lbl.setVisible(has_res)
        self.client_resources_lbl.setText(
            tr("security.clients.meta.resources", summary=res_summary) if has_res else ""
        )
        grants = list(cli.get("temporary_grants") or [])
        tools = list(cli.get("tools") or [])
        self._render_client_temp_grants(grants)
        self._render_tools_table(tools)
        self.client_detail_tabs.set_section_available(1, bool(tools))
        self.client_detail_tabs.set_section_available(2, bool(grants))

    def _render_client_temp_grants(self, grants: list[dict[str, Any]]) -> None:
        if not grants:
            lbl = QLabel(tr("security.clients.grants_empty"))
            lbl.setObjectName("Hint")
            lbl.setWordWrap(True)
            self.grants_layout.addWidget(lbl)
            return
        for grant in grants:
            gid = str(grant.get("grant_id") or "")
            prof = str(grant.get("profile") or "allowlist")
            exp = format_timestamp(grant.get("expires_at"))
            row = QWidget()
            rlay = QHBoxLayout(row)
            rlay.setContentsMargins(0, 0, 0, 0)
            rlay.setSpacing(6)
            desc = _detail_label(f"{tr(f'clients.role.{prof}')} · {exp} · {grant.get('reason') or gid}")
            btn = _button(tr("security.clients.btn.revoke_grant"), "Secondary")
            compact_management_button(btn)
            btn.clicked.connect(lambda _c=False, grant_id=gid: self._revoke_temp_grant(grant_id))
            rlay.addWidget(desc, 1)
            rlay.addWidget(btn)
            self.grants_layout.addWidget(row)

    def _render_tools_table(self, tools: list[dict[str, Any]]) -> None:
        cur_cat = str(self.tools_category_combo.currentData() or "")
        cats = sorted({str(t.get("category") or "") for t in tools if t.get("category")})
        self.tools_category_combo.blockSignals(True)
        self.tools_category_combo.clear()
        self.tools_category_combo.addItem(tr("security.events.filter.all_cats"), "")
        for cat in cats:
            self.tools_category_combo.addItem(cat, cat)
        idx = self.tools_category_combo.findData(cur_cat)
        self.tools_category_combo.setCurrentIndex(max(idx, 0))
        self.tools_category_combo.blockSignals(False)

        self.tools_table.setRowCount(len(tools))
        for r, tool in enumerate(tools):
            tname = str(tool.get("name") or "")
            status = str(tool.get("status") or "denied")
            cat = str(tool.get("category") or "")
            desc = (
                str(tool.get("description") or "").strip()
                if tool.get("is_gateway")
                else tool_description(tname, str(tool.get("description") or "").strip())
            )
            name_item = QTableWidgetItem(tname)
            name_item.setData(Qt.ItemDataRole.UserRole, (cat, status))
            self.tools_table.setItem(r, 0, name_item)
            self.tools_table.setItem(r, 1, QTableWidgetItem(cat))
            self.tools_table.setItem(r, 2, QTableWidgetItem(desc or "—"))
            self.tools_table.setItem(r, 3, QTableWidgetItem(tr(f"security.clients.tools_status.{status}")))
            self.tools_table.setItem(r, 4, QTableWidgetItem(format_tool_reasons(tool.get("reasons") or ())))
            tip_parts = [tname]
            if desc:
                tip_parts.append(desc)
            if cat:
                tip_parts.append(f"{tr('security.clients.tools.col.category')}: {cat}")
            row_tip = "\n".join(tip_parts)
            for col in range(self.tools_table.columnCount()):
                item = self.tools_table.item(r, col)
                if item is not None:
                    item.setToolTip(row_tip)
        self._filter_tools_table()

    def _filter_tools_table(self, *_args: object) -> None:
        needle = self.tools_search_edit.text().strip().lower()
        cat_f = str(self.tools_category_combo.currentData() or "")
        st_f = str(self.tools_status_combo.currentData() or "all")
        for r in range(self.tools_table.rowCount()):
            it0 = self.tools_table.item(r, 0)
            cat, st = it0.data(Qt.ItemDataRole.UserRole) if it0 is not None else ("", "")
            ok_cat = not cat_f or cat == cat_f
            ok_st = st_f in ("", "all") or st == st_f
            ok_txt = True
            if needle:
                row_txt = " ".join(
                    self.tools_table.item(r, c).text().lower()
                    for c in range(self.tools_table.columnCount())
                    if self.tools_table.item(r, c) is not None
                )
                ok_txt = needle in row_txt
            self.tools_table.setRowHidden(r, not (ok_cat and ok_st and ok_txt))

    @staticmethod
    def _desktop_level(value: Any) -> str:
        if value == "off":
            value = "disabled"
        return tr(f"security.reference.desktop_{value}") if value in ("disabled", "view", "control") else tr("security.pilot.unknown")

    def _render_desktop_clients(self, clients: list[dict[str, Any]]) -> None:
        self.desktop_clients_table.setRowCount(len(clients))
        for r, cli in enumerate(clients):
            cu = cli.get("computer_use") or {}
            cname = str(cli.get("client_name") or cli.get("client_id") or "")
            self.desktop_clients_table.setItem(r, 0, QTableWidgetItem(cname))
            level = self._desktop_level(cu.get("effective")) if self._mode_state != "corrupt" else tr("security.pilot.unknown")
            self.desktop_clients_table.setItem(r, 1, QTableWidgetItem(level))
            ov = str(cu.get("override") or "inherit")
            self.desktop_clients_table.setItem(r, 2, QTableWidgetItem(tr(f"clients.perms.desktop.{ov}")))

    def _render_events(self, evs: dict[str, Any], *, append: bool) -> None:
        rows = list(evs.get("events") or ())
        self._events_loaded = (self._events_loaded + rows) if append else rows
        self._events_has_more = bool(evs.get("has_more"))
        self._events_meta = evs
        self.events_load_more_btn.setEnabled(self._events_has_more)

        malformed = int(evs.get("malformed_count") or 0)
        errors = [str(e) for e in (evs.get("read_errors") or ()) if str(e).strip()]
        if malformed > 0 or errors:
            self.malformed_banner.setText(
                tr("security.events.malformed_banner", malformed=malformed, errors=", ".join(errors) or "—")
            )
            self.malformed_banner.show()
        else:
            self.malformed_banner.hide()

        filters = self._current_event_filters()
        filtered = any(filters[k] for k in ("category", "outcome", "query"))
        known_empty = isinstance(evs.get("events"), list) and not errors and not malformed
        self.events_state.setText(tr("management.filtered_empty" if filtered else "security.pilot.audit_empty")
                                  if known_empty else tr("security.pilot.source_unknown"))
        self.events_state.setVisible(not self._events_loaded and not errors and not malformed)
        self.events_table.setVisible(bool(self._events_loaded))
        self.events_table.setRowCount(len(self._events_loaded))
        for r, ev in enumerate(self._events_loaded):
            self.events_table.setItem(r, 0, QTableWidgetItem(format_timestamp(ev.get("at"))))
            self.events_table.setItem(r, 1, QTableWidgetItem(str(ev.get("category") or "")))
            self.events_table.setItem(r, 2, QTableWidgetItem(str(ev.get("event") or "")))
            self.events_table.setItem(r, 3, QTableWidgetItem(str(ev.get("outcome") or "")))
            self.events_table.setItem(r, 4, QTableWidgetItem(str(ev.get("client_id") or "—")))
            self.events_table.setItem(r, 5, QTableWidgetItem(str(ev.get("reason") or "—")))

    def _open_local_oauth_writable(self) -> tuple[OAuthStore, ExecutionApprovals]:
        url = self._oauth_url_provider() if self._oauth_url_provider else ""
        if not url:
            url = OAuthStore.latest_persistent_resource_url(self._oauth_store_path)
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("OAuth URL unavailable")
        issuer, res_url = canonical_oauth_urls(url)
        store = OAuthStore(self._oauth_store_path, issuer, res_url, read_only=False)
        def_prof = self._default_profile_provider() if self._default_profile_provider else "allowlist"
        return store, ExecutionApprovals(store, default_profile=def_prof, read_only=False)

    def _local_audit(self) -> SecurityAuditStore:
        return SecurityAuditStore(self._security_audit_path)

    def _handle_conflict(self, exc: AdminApiError) -> bool:
        if exc.status_code == 409:
            self.refresh_snapshot_sync()
            SilentMessageBox.warning(self, tr("security.title"), tr("security.conflict_error"))
            return True
        return False

    def _call_admin_mutation(self, fn: Callable[[Any, str], Any]) -> bool:
        rev = str(self._snapshot.get("policy_revision") or "")
        adm = self._admin_client_provider() if self._admin_client_provider else None
        if adm is None:
            return False
        try:
            fn(adm, rev)
            self.refresh_snapshot_sync()
            self.security_mutated.emit()
            return True
        except AdminApiError as exc:
            if self._handle_conflict(exc):
                return True
            return False
        except Exception:  # noqa: BLE001
            return False

    def _issue_temp_grant_dialog(self) -> None:
        cli = self._selected_client()
        if cli is None:
            return
        cid = str(cli.get("client_id") or "")
        cname = str(cli.get("client_name") or cid)
        dlg = TemporaryGrantDialog(cid, cname, parent=self)
        if not dlg.exec():
            return
        data = dlg.payload()
        if self._call_admin_mutation(lambda adm, rev: adm.security_issue_temp_grant(cid, expected_revision=rev, **data)):
            return
        _st, app = self._open_local_oauth_writable()
        gid = app.grant_temporary_access(
            cid,
            profile=data["profile"],
            windows_commands=tuple(data["windows_commands"]),
            ssh_hosts=tuple(data["ssh_hosts"]),
            ttl_seconds=int(data["duration_minutes"]) * 60,
            reason=data["reason"],
        )
        self._local_audit().record_event(
            category="access",
            event="temp_grant_issued",
            outcome="warn",
            client_id=cid,
            actor="owner",
            reason=data["reason"] or "Temporary grant issued",
            details={"grant_id": gid, "profile": data["profile"]},
        )
        self.refresh_snapshot_sync()
        self.security_mutated.emit()

    def _revoke_temp_grant(self, grant_id: str) -> None:
        if self._call_admin_mutation(lambda adm, rev: adm.security_revoke_temp_grant(grant_id, expected_revision=rev)):
            return
        _st, app = self._open_local_oauth_writable()
        app.revoke_temporary_grant(grant_id)
        self._local_audit().record_event(
            category="access",
            event="temp_grant_revoked",
            outcome="ok",
            actor="owner",
            reason=f"Temporary grant {grant_id} revoked",
            details={"grant_id": grant_id},
        )
        self.refresh_snapshot_sync()
        self.security_mutated.emit()

    def _edit_selected_client_permissions(self) -> None:
        cli = self._selected_client()
        if cli is None:
            return
        cid = str(cli.get("client_id") or "")
        cname = str(cli.get("client_name") or cid)
        _st, app = self._open_local_oauth_writable()
        dlg = ClientPermissionsDialog(app, cid, cname, desktop_store=self._desktop_store, parent=self)
        if dlg.exec():
            self._local_audit().record_event(
                category="policy",
                event="client_policy_updated",
                outcome="ok",
                client_id=cid,
                actor="owner",
                reason="Client permissions updated from Security Center",
            )
            self.refresh_snapshot_sync()
            self.security_mutated.emit()

    def _reset_selected_client_overrides(self) -> None:
        cli = self._selected_client()
        if cli is None:
            return
        cid = str(cli.get("client_id") or "")
        cname = str(cli.get("client_name") or cid)
        ans = SilentMessageBox.question(
            self,
            tr("security.clients.btn.reset"),
            tr("security.clients.reset_confirm", name=cname),
            SilentMessageBox.StandardButton.Yes | SilentMessageBox.StandardButton.No,
            SilentMessageBox.StandardButton.No,
        )
        if ans != SilentMessageBox.StandardButton.Yes:
            return
        if self._call_admin_mutation(lambda adm, rev: adm.security_reset_client_overrides(cid, expected_revision=rev)):
            return
        _st, app = self._open_local_oauth_writable()
        app.clear_client_profile(cid)
        app.clear_client_allowlist(cid)
        app.clear_client_tool_policy(cid)
        app.revoke_client_temporary_grants(cid)
        self._desktop_store.set_client_override(cid, "inherit")
        self._local_audit().record_event(
            category="policy",
            event="client_overrides_reset",
            outcome="ok",
            client_id=cid,
            actor="owner",
            reason="Explicit client overrides reset",
        )
        self.refresh_snapshot_sync()
        self.security_mutated.emit()

    def _revoke_selected_client(self) -> None:
        cli = self._selected_client()
        if cli is None:
            return
        cid = str(cli.get("client_id") or "")
        cname = str(cli.get("client_name") or cid)
        ans = SilentMessageBox.question(
            self,
            tr("security.clients.btn.revoke"),
            tr("security.clients.revoke_confirm", name=cname),
            SilentMessageBox.StandardButton.Yes | SilentMessageBox.StandardButton.No,
            SilentMessageBox.StandardButton.No,
        )
        if ans != SilentMessageBox.StandardButton.Yes:
            return
        if self._call_admin_mutation(
            lambda adm, rev: adm.security_revoke_client(cid, reason="Revoked from Security Center", expected_revision=rev)
        ):
            return
        store, app = self._open_local_oauth_writable()
        app.revoke_client_temporary_grants(cid)
        store.revoke_client(cid)
        try:
            self._desktop_store.set_client_override(cid, "inherit")
        except ValueError:
            pass
        self._local_audit().record_event(
            category="revoke",
            event="client_revoked",
            outcome="warn",
            client_id=cid,
            actor="owner",
            reason="Revoked from Security Center",
        )
        self.refresh_snapshot_sync()
        self.security_mutated.emit()

    def _refresh_policy_summary(self) -> None:
        overview = self._snapshot.get("overview") or {}
        emergency = overview.get("emergency_stop") or {}
        self.policy_summary["oauth"][1].setText(tr("security.reference.oauth_required"))
        active = emergency.get("active")
        if isinstance(active, bool) and overview.get("mode") in ("offline_readonly", "live"):
            if overview.get("mode") == "offline_readonly":
                key = "security.pilot.snapshot_active" if active else "security.pilot.snapshot_inactive"
            else:
                key = "security.reference.emergency_on" if active else "security.reference.emergency_off"
        else:
            key = "security.pilot.unknown"
        self.policy_summary["emergency"][1].setText(tr(key))

    def _retranslate_overview(self) -> None:
        for field, (label, _) in self.policy_summary.items():
            label.setText(tr(f"security.reference.{field}"))
        self._refresh_policy_summary()
        self.kpi_clients_lbl.setText(tr("security.kpi.clients"))
        self.kpi_full_lbl.setText(tr("security.kpi.full_access"))
        self.kpi_grants_lbl.setText(tr("security.kpi.temp_grants"))
        self.kpi_denials_lbl.setText(tr("security.kpi.denials"))
        self.warnings_header.set_texts(tr("security.overview.warnings_title"), "")
        self.policy_header.set_texts(tr("security.pilot.default_title"))
        self.access_label.setText(tr("security.pilot.profile_label"))
        self.access_profile.setAccessibleName(tr("security.pilot.profile_label"))
        self.access_profile.blockSignals(True)
        for idx, key in enumerate(("safe", "allowlist", "full")):
            self.access_profile.setItemText(idx, tr(f"clients.role.{key}"))
            self.access_profile.setItemData(idx, tr(f"home.access.hint.{key}"), Qt.ItemDataRole.ToolTipRole)
        self.access_profile.blockSignals(False)
        self.set_access_mode(self._active_mode)
        self.allowlist_btn.setText(tr("home.access.allowlist_btn"))
        self.clients_btn.setText(tr("home.access.clients_btn"))
        self.secret_header.set_texts(tr("security.secrets.title"), "")
        self.secret_desc.setText(tr("security.secrets.desc", backend=self._backend_name))

    def _retranslate_clients_and_events(self) -> None:
        self.clients_search_edit.setPlaceholderText(tr("security.clients.search"))
        self.client_perms_btn.setText(tr("security.clients.btn.perms"))
        self.client_open_clients_btn.setText(tr("security.clients.btn.open_clients"))
        self.clients_table.setHorizontalHeaderLabels([
            tr("security.clients.col.name"),
            tr("security.clients.col.profile"),
            tr("security.clients.col.desktop"),
            tr("security.clients.col.activity"),
            "",
        ])
        self.tools_search_edit.setPlaceholderText(tr("security.clients.tools_search"))
        for idx, key in enumerate(("all", "allowed", "conditional", "denied")):
            self.tools_status_combo.setItemText(idx, tr(f"security.clients.tools_status.{key}"))
        self.tools_table.setHorizontalHeaderLabels([
            tr("security.clients.tools.col.name"),
            tr("security.clients.tools.col.category"),
            tr("security.clients.tools.col.desc"),
            tr("security.clients.tools.col.status"),
            tr("security.clients.tools.col.reason"),
        ])
        self.events_search_edit.setPlaceholderText(tr("security.events.search"))
        self.events_category_combo.setItemText(0, tr("security.events.filter.all_cats"))
        self.events_outcome_combo.setItemText(0, tr("security.events.filter.all_outcomes"))
        self.events_load_more_btn.setText(tr("security.events.load_more"))
        self.events_table.setHorizontalHeaderLabels([
            tr("security.events.col.time"),
            tr("security.events.col.category"),
            tr("security.events.col.event"),
            tr("security.events.col.outcome"),
            tr("security.events.col.client"),
            tr("security.events.col.reason"),
        ])

    def retranslate(self) -> None:
        self.set_header(tr("security.title"), tr("security.lead"))
        self.refresh_btn.setText(tr("security.btn.refresh"))
        self.stop_access_btn.setText(tr("security.btn.emergency_stop"))
        self.resume_access_btn.setText(tr("security.btn.emergency_resume"))
        for button, key in (
            (self.stop_access_btn, "security.btn.emergency_stop_hint"),
            (self.resume_access_btn, "security.btn.emergency_resume_hint"),
            (self.desktop_clear_stop_btn, "security.desktop.clear_stop_hint"),
        ):
            button.setToolTip(tr(key))
            button.setAccessibleDescription(tr(key))
        self.tabs.retranslate()
        self.client_detail_tabs.retranslate()
        self.client_toolbar.retranslate()
        for label, key in self.client_section_labels:
            label.setText(tr(key))
        self._retranslate_overview()
        self.reference_right.set_texts(tr("security.reference.permissions"))
        self.reference_access_table.setHorizontalHeaderLabels([
            tr("security.reference.category"), tr("security.pilot.allowed"),
            tr("security.pilot.conditional"), tr("security.pilot.denied"),
        ])
        self.reference_mode_label.setText(tr("security.pilot.client_profile"))
        self.reference_policy_note.setText(tr("security.reference.summary_note"))
        self.reference_client_btn.setText(tr("security.clients.btn.perms"))
        self._render_reference_permissions(self._selected_client())
        self._retranslate_clients_and_events()

        self.desktop_header.set_texts(tr("security.desktop.title"), tr("security.desktop.desc"))
        self.desktop_enabled_sw.setText(tr("security.desktop.enabled"))
        self.desktop_screen_sw.setText(tr("security.desktop.screen"))
        self.desktop_control_sw.setText(tr("security.desktop.control"))
        self.desktop_secrets_sw.setText(tr("security.desktop.secrets"))
        if isinstance(self._desktop_clients_lbl, QLabel):
            self._desktop_clients_lbl.setText(tr("security.desktop.clients"))
        if isinstance(self._desktop_apps_lbl, QLabel):
            self._desktop_apps_lbl.setText(tr("security.desktop.apps"))
        self.desktop_clear_stop_btn.setText(tr("security.desktop.clear_stop"))
        self.desktop_refresh_hint.setText(tr("security.desktop.autosave_hint"))
        self.desktop_clients_lbl.setText(tr("security.desktop.per_client_title"))
        self.desktop_clients_table.setHorizontalHeaderLabels([
            tr("security.desktop.col.client"),
            tr("security.desktop.col.effective"),
            tr("security.desktop.col.override"),
        ])
        self._apply_snapshot_and_events(self._snapshot,
                                        dict(self._events_meta, events=self._events_loaded) if self._events_meta else {},
                                        append_events=False)

    def apply_theme(self) -> None:
        self.stop_access_btn.setIcon(icons.vector_icon("stop", theme.ERR))
        self._fit_header_actions()
        for sw in (
            self.desktop_enabled_sw,
            self.desktop_screen_sw,
            self.desktop_control_sw,
            self.desktop_secrets_sw,
        ):
            sw.apply_theme()
        self.set_access_mode(self._active_mode)
        self._refresh_desktop_badge(self._desktop_store.load_with_status()[0])
