"""Server Manager page: profile registry, templates, readiness health, metrics, and redacted logs."""
from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path
from typing import Any, Literal

from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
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
from app.core.secret_store import SecretStore
from app.paths import user_data_dir
from app.ui import icons, theme
from app.ui.components.cards import EmptyState, SectionHeader
from app.ui.components.management_layout import ManagementTabs, management_list, management_split, management_toolbar
from app.ui.components.context_menu import AppContextMenu, MenuActionSpec, make_toolbar_menu_button
from app.ui.components.modal_shell import CollapsibleSection, ModalFooter, make_field_label
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.safe_spin import SafeDoubleSpinBox, SafeSpinBox
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.components.table import DataTable
from app.ui.i18n import tr
from app.ui.pages.base import PageScaffold
from backend.servers.manager import ServerManager
from backend.servers.models import (
    LIFECYCLES,
    READINESS_KINDS,
    RESTART_POLICIES,
    SERVER_MIN_PROFILES,
    TEMPLATES,
    ReadinessConfig,
    RestartConfig,
    ServerProfile,
    validate_server_name,
)
from backend.servers.store import ServerConfigStore, validate_dependencies
from backend.servers.templates import build_profile_from_template, list_templates
from backend.tasks.store import TaskStore
from backend.workspaces.models import WorkspaceProfile


def _parse_env_lines(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        if k.strip():
            out[k.strip()] = v.strip()
    return out


def _parse_csv(raw: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def _format_server_status(prof: ServerProfile, snap: dict[str, Any]) -> str:
    status_key = str(snap.get("status") or "stopped")
    status_label = tr(f"servers.status.{status_key}")
    if snap.get("running") and prof.readiness.kind != "none":
        health_suffix = "✓" if snap.get("healthy") else "!"
        return f"{status_label} [{health_suffix}]"
    return status_label


def _append_server_row(
    table: DataTable,
    idx: int,
    prof: ServerProfile,
    snap: dict[str, Any],
    server_manager: Any,
    linked_map: dict[str, list[str]] | None,
) -> None:
    name_item = QTableWidgetItem(prof.display_name or prof.name)
    name_item.setData(Qt.ItemDataRole.UserRole, prof.name)
    name_item.setToolTip(prof.name)

    endpoint = f"{prof.host}:{prof.port}" if prof.port else prof.host
    metrics_text = "—"
    if snap.get("running"):
        m = server_manager.metrics_server(prof.name, client_id="owner")
        metrics_text = f"{m.get('cpu_percent', 0.0):.1f}% / {m.get('memory_mb', 0.0):.1f} MB"
    deps_text = ", ".join(prof.depends_on) or "—"
    ws_list = linked_map.get(prof.name, []) if linked_map is not None else []
    if ws_list:
        deps_text = f"{deps_text} | ws:{','.join(ws_list)}"

    vals = (
        prof.template,
        prof.lifecycle,
        _format_server_status(prof, snap),
        endpoint,
        metrics_text,
        deps_text,
        prof.min_profile if prof.enabled else "disabled",
    )
    table.setItem(idx, 0, name_item)
    for col, txt in enumerate(vals, start=1):
        table.setItem(idx, col, QTableWidgetItem(txt))
    table.set_row_actions_cell(idx, 8, tooltip=tr("common.actions"))


def _append_missing_row(table: DataTable, row: int, mname: str) -> None:
    badge = tr("workspaces.servers.missing_badge")
    stale_item = QTableWidgetItem(f"{mname} [{badge}]")
    stale_item.setData(Qt.ItemDataRole.UserRole, mname)
    stale_item.setData(Qt.ItemDataRole.UserRole + 1, True)
    table.setItem(row, 0, stale_item)
    for col, txt in ((1, "—"), (2, "—"), (3, badge), (4, "—"), (5, "—"), (6, "—"), (7, "—")):
        table.setItem(row, col, QTableWidgetItem(txt))
    table.set_row_actions_cell(row, 8, tooltip=tr("common.actions"))


def populate_server_rows(
    table: DataTable,
    profiles: list[ServerProfile],
    snapshots: dict[str, dict[str, Any]],
    server_manager: Any,
    *,
    missing_names: tuple[str, ...] = (),
    linked_map: dict[str, list[str]] | None = None,
    selected_name: str | None = None,
) -> int:
    """Populate a server DataTable with sorted ServerProfiles and optional stale ref rows."""
    sorted_profiles = sorted(profiles, key=lambda p: p.name)
    table.setRowCount(len(sorted_profiles) + len(missing_names))
    restore_row = 0

    for idx, prof in enumerate(sorted_profiles):
        _append_server_row(table, idx, prof, snapshots.get(prof.name, {}), server_manager, linked_map)
        if selected_name and prof.name == selected_name:
            restore_row = idx

    base_idx = len(sorted_profiles)
    for offset, mname in enumerate(missing_names):
        _append_missing_row(table, base_idx + offset, mname)
    return restore_row


def fetch_server_logs_text(name: str, stream: str, server_manager: Any) -> str:
    safe_stream: Literal["stdout", "stderr"] = "stderr" if stream == "stderr" else "stdout"
    try:
        logs_res = server_manager.logs_server(
            name, client_id="owner", stream=safe_stream, offset=0, limit=16000
        )
        return str(logs_res.get("text") or tr("servers.details.no_logs"))
    except Exception:
        return tr("servers.details.no_logs")


def format_server_details(
    prof: ServerProfile,
    snap: dict[str, Any],
    server_manager: Any,
    redactor: SecretRedactor,
    *,
    linked_workspaces: list[str] | None = None,
) -> str:
    metrics = server_manager.metrics_server(prof.name, client_id="owner")
    health = server_manager.health_server(prof.name, client_id="owner", run_probe=False)
    summary: dict[str, Any] = {
        "name": prof.name,
        "template": prof.template,
        "lifecycle": prof.lifecycle,
        "argv_executable": prof.argv[0] if prof.argv else "",
        "cwd": prof.cwd,
        "status": snap.get("status", "stopped"),
        "pid": snap.get("pid"),
        "exit_code": snap.get("exit_code"),
        "restart_count": snap.get("restart_count", 0),
        "readiness": prof.readiness.to_dict(),
        "health": health,
        "metrics": metrics,
        "secret_env_refs": list(prof.env_secret_refs.values()),
        "last_error": snap.get("last_error", ""),
    }
    if linked_workspaces is not None:
        summary["linked_workspaces"] = list(linked_workspaces)
    return redactor.redact_text(json.dumps(summary, indent=2, ensure_ascii=False))


class ServerProfileDialog(SilentDialog):
    """Create or edit a managed ServerProfile without revealing saved SecretStore values."""

    def __init__(
        self,
        store: ServerConfigStore,
        *,
        existing: ServerProfile | None = None,
        is_new: bool = True,
        default_cwd: str = "",
        workspaces: dict[str, WorkspaceProfile] | None = None,
        selected_workspaces: tuple[str, ...] = (),
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._store = store
        self._base = existing or ServerProfile(name="")
        self._is_new = is_new
        self._workspaces = workspaces
        self.saved_profile: ServerProfile | None = None
        self.selected_workspaces: tuple[str, ...] = tuple(selected_workspaces)
        self.workspace_checks: dict[str, QCheckBox] = {}
        self.linked_workspaces_edit: QLineEdit | None = None

        self.setWindowTitle(tr("servers.dlg.title_add" if is_new else "servers.dlg.title_edit"))
        self.setMinimumWidth(560)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        # Row 1: Name + Template side-by-side
        row1 = QHBoxLayout()
        row1.setSpacing(10)

        name_col = QVBoxLayout()
        name_col.setSpacing(4)
        name_col.addWidget(make_field_label(tr("servers.dlg.name"), self))
        self.name_edit = QLineEdit(self._base.name, self)
        self.name_edit.setObjectName("ModalInput")
        self.name_edit.setReadOnly(not is_new)
        name_col.addWidget(self.name_edit)

        tpl_col = QVBoxLayout()
        tpl_col.setSpacing(4)
        tpl_col.addWidget(make_field_label(tr("servers.dlg.template"), self))
        self.template_combo = SafeComboBox(self)
        self.template_combo.setObjectName("ModalCombo")
        for tid in TEMPLATES:
            self.template_combo.addItem(tid, tid)
        self.template_combo.setCurrentIndex(max(self.template_combo.findData(self._base.template), 0))
        tpl_col.addWidget(self.template_combo)

        row1.addLayout(name_col, 3)
        row1.addLayout(tpl_col, 2)
        root.addLayout(row1)

        # Row 2: Executable + compact browse button
        root.addWidget(make_field_label(tr("servers.dlg.executable"), self))
        exe_row = QHBoxLayout()
        exe_row.setSpacing(6)
        self.exe_edit = QLineEdit(self._base.argv[0] if self._base.argv else sys.executable, self)
        self.exe_edit.setObjectName("ModalInput")
        self.exe_browse_btn = QPushButton(tr("servers.dlg.browse"), self)
        self.exe_browse_btn.setObjectName("ModalSecondary")
        self.exe_browse_btn.setAutoDefault(False)
        self.exe_browse_btn.setIcon(icons.vector_icon("folder", theme.TEXT_MUTED, 14))
        self.exe_browse_btn.clicked.connect(self._browse_exe)
        exe_row.addWidget(self.exe_edit, 1)
        exe_row.addWidget(self.exe_browse_btn)
        root.addLayout(exe_row)

        # Row 3: Arguments
        root.addWidget(make_field_label(tr("servers.dlg.args"), self))
        args_str = shlex.join(self._base.argv[1:]) if len(self._base.argv) > 1 else ""
        self.args_edit = QLineEdit(args_str, self)
        self.args_edit.setObjectName("ModalInput")
        root.addWidget(self.args_edit)

        # Row 4: Working Directory + compact browse button
        root.addWidget(make_field_label(tr("servers.dlg.cwd"), self))
        cwd_row = QHBoxLayout()
        cwd_row.setSpacing(6)
        initial_cwd = self._base.cwd or (default_cwd if is_new else "")
        self.cwd_edit = QLineEdit(initial_cwd, self)
        self.cwd_edit.setObjectName("ModalInput")
        self.cwd_browse_btn = QPushButton(tr("servers.dlg.browse"), self)
        self.cwd_browse_btn.setObjectName("ModalSecondary")
        self.cwd_browse_btn.setAutoDefault(False)
        self.cwd_browse_btn.setIcon(icons.vector_icon("folder", theme.TEXT_MUTED, 14))
        self.cwd_browse_btn.clicked.connect(self._browse_cwd)
        cwd_row.addWidget(self.cwd_edit, 1)
        cwd_row.addWidget(self.cwd_browse_btn)
        root.addLayout(cwd_row)

        # Row 5: Host + Port side-by-side
        net_row = QHBoxLayout()
        net_row.setSpacing(10)

        host_col = QVBoxLayout()
        host_col.setSpacing(4)
        host_col.addWidget(make_field_label(tr("servers.dlg.host"), self))
        self.host_edit = QLineEdit(self._base.host or "127.0.0.1", self)
        self.host_edit.setObjectName("ModalInput")
        host_col.addWidget(self.host_edit)

        port_col = QVBoxLayout()
        port_col.setSpacing(4)
        port_col.addWidget(make_field_label(tr("servers.dlg.port"), self))
        self.port_spin = SafeSpinBox(self)
        self.port_spin.setObjectName("ModalSpin")
        self.port_spin.setRange(0, 65535)
        self.port_spin.setSpecialValueText("—")
        self.port_spin.setValue(int(self._base.port or 0))
        port_col.addWidget(self.port_spin)

        net_row.addLayout(host_col, 2)
        net_row.addLayout(port_col, 1)
        root.addLayout(net_row)

        # Row 6: Interactive Linked Workspaces list (multi-select checkboxes)
        if workspaces is not None:
            root.addWidget(make_field_label(tr("servers.dlg.workspaces_list"), self))
            self.workspaces_scroll = QScrollArea(self)
            self.workspaces_scroll.setObjectName("ModalListBox")
            self.workspaces_scroll.setWidgetResizable(True)
            self.workspaces_scroll.setFrameShape(QFrame.Shape.NoFrame)
            ws_vp = QWidget(self.workspaces_scroll)
            ws_vp.setObjectName("ModalListViewport")
            ws_lay = QVBoxLayout(ws_vp)
            ws_lay.setContentsMargins(10, 8, 10, 8)
            ws_lay.setSpacing(4)

            selected_set = set(selected_workspaces)
            if workspaces:
                for wid, ws in sorted(workspaces.items(), key=lambda pair: (pair[1].name.lower(), pair[0])):
                    label = f"{ws.name} ({wid})" if ws.name and ws.name != wid else wid
                    chk = QCheckBox(label, ws_vp)
                    chk.setObjectName("ModalCheck")
                    chk.setToolTip(ws.root_path or wid)
                    chk.setChecked(wid in selected_set)
                    self.workspace_checks[wid] = chk
                    ws_lay.addWidget(chk)
            else:
                empty_ws = QLabel(tr("servers.dlg.workspaces_empty"), ws_vp)
                empty_ws.setObjectName("ModalMutedNote")
                ws_lay.addWidget(empty_ws)
            ws_lay.addStretch(1)
            self.workspaces_scroll.setWidget(ws_vp)
            self.workspaces_scroll.setMaximumHeight(124)
            self.workspaces_scroll.setMinimumHeight(min(124, max(44, len(workspaces) * 28 + 18)))
            root.addWidget(self.workspaces_scroll)

        # Row 7: Collapsible Advanced section
        self.advanced_section = CollapsibleSection(tr("modal.advanced"), expanded=False, parent=self)
        adv = self.advanced_section.content_layout

        adv_grid = QHBoxLayout()
        adv_grid.setSpacing(10)

        disp_col = QVBoxLayout()
        disp_col.setSpacing(4)
        disp_col.addWidget(make_field_label(tr("servers.dlg.display_name"), self))
        self.display_edit = QLineEdit(self._base.display_name, self)
        self.display_edit.setObjectName("ModalInput")
        disp_col.addWidget(self.display_edit)

        lc_col = QVBoxLayout()
        lc_col.setSpacing(4)
        lc_col.addWidget(make_field_label(tr("servers.dlg.lifecycle"), self))
        self.lifecycle_combo = SafeComboBox(self)
        self.lifecycle_combo.setObjectName("ModalCombo")
        for lc in LIFECYCLES:
            self.lifecycle_combo.addItem(lc, lc)
        self.lifecycle_combo.setCurrentIndex(max(self.lifecycle_combo.findData(self._base.lifecycle), 0))
        lc_col.addWidget(self.lifecycle_combo)

        mp_col = QVBoxLayout()
        mp_col.setSpacing(4)
        mp_col.addWidget(make_field_label(tr("servers.dlg.min_profile"), self))
        self.min_profile_combo = SafeComboBox(self)
        self.min_profile_combo.setObjectName("ModalCombo")
        for mp in SERVER_MIN_PROFILES:
            self.min_profile_combo.addItem(mp, mp)
        self.min_profile_combo.setCurrentIndex(
            max(self.min_profile_combo.findData(self._base.min_profile), 0)
        )
        mp_col.addWidget(self.min_profile_combo)

        adv_grid.addLayout(disp_col, 2)
        adv_grid.addLayout(lc_col, 1)
        adv_grid.addLayout(mp_col, 1)
        adv.addLayout(adv_grid)

        self._build_probe_and_restart_rows(adv)
        self._build_access_and_env_rows(adv, selected_workspaces)
        root.addWidget(self.advanced_section)

        # Footer
        primary_label = tr("servers.dlg.btn_add" if is_new else "servers.dlg.btn_save")
        self.footer = ModalFooter(
            cancel_text=tr("common.cancel"),
            primary_text=primary_label,
            parent=self,
        )
        self.cancel_btn = self.footer.cancel_btn
        self.save_btn = self.footer.primary_btn
        self.cancel_btn.clicked.connect(self.reject)
        self.save_btn.clicked.connect(self._on_accept)
        root.addWidget(self.footer)

    def _build_probe_and_restart_rows(self, adv: QVBoxLayout) -> None:
        adv.addWidget(make_field_label(tr("servers.dlg.readiness_kind"), self))
        probe_row = QHBoxLayout()
        probe_row.setSpacing(6)
        self.readiness_combo = SafeComboBox(self)
        self.readiness_combo.setObjectName("ModalCombo")
        for rk in READINESS_KINDS:
            self.readiness_combo.addItem(rk, rk)
        self.readiness_combo.setCurrentIndex(
            max(self.readiness_combo.findData(self._base.readiness.kind), 0)
        )
        self.health_path_edit = QLineEdit(self._base.readiness.http_path, self)
        self.health_path_edit.setObjectName("ModalInput")
        self.readiness_timeout_spin = SafeDoubleSpinBox(self)
        self.readiness_timeout_spin.setObjectName("ModalSpin")
        self.readiness_timeout_spin.setRange(1.0, 300.0)
        self.readiness_timeout_spin.setValue(self._base.readiness.timeout_seconds)
        probe_row.addWidget(self.readiness_combo, 1)
        probe_row.addWidget(self.health_path_edit, 2)
        probe_row.addWidget(self.readiness_timeout_spin, 1)
        adv.addLayout(probe_row)

        adv.addWidget(make_field_label(tr("servers.dlg.restart_policy"), self))
        restart_row = QHBoxLayout()
        restart_row.setSpacing(6)
        self.restart_combo = SafeComboBox(self)
        self.restart_combo.setObjectName("ModalCombo")
        for rp in RESTART_POLICIES:
            self.restart_combo.addItem(rp, rp)
        self.restart_combo.setCurrentIndex(max(self.restart_combo.findData(self._base.restart.policy), 0))
        self.max_restarts_spin = SafeSpinBox(self)
        self.max_restarts_spin.setObjectName("ModalSpin")
        self.max_restarts_spin.setRange(0, 50)
        self.max_restarts_spin.setValue(self._base.restart.max_attempts)
        self.backoff_spin = SafeDoubleSpinBox(self)
        self.backoff_spin.setObjectName("ModalSpin")
        self.backoff_spin.setRange(0.2, 60.0)
        self.backoff_spin.setValue(self._base.restart.base_backoff_seconds)
        restart_row.addWidget(self.restart_combo, 2)
        restart_row.addWidget(self.max_restarts_spin, 1)
        restart_row.addWidget(self.backoff_spin, 1)
        adv.addLayout(restart_row)

    def _build_access_and_env_rows(
        self,
        adv: QVBoxLayout,
        selected_workspaces: tuple[str, ...],
    ) -> None:
        dep_row = QHBoxLayout()
        dep_row.setSpacing(10)

        deps_col = QVBoxLayout()
        deps_col.setSpacing(4)
        deps_col.addWidget(make_field_label(tr("servers.dlg.deps"), self))
        self.deps_edit = QLineEdit(", ".join(self._base.depends_on), self)
        self.deps_edit.setObjectName("ModalInput")
        deps_col.addWidget(self.deps_edit)

        clients_col = QVBoxLayout()
        clients_col.setSpacing(4)
        clients_col.addWidget(make_field_label(tr("servers.dlg.allowed_clients"), self))
        self.allowed_clients_edit = QLineEdit(", ".join(self._base.allowed_clients), self)
        self.allowed_clients_edit.setObjectName("ModalInput")
        clients_col.addWidget(self.allowed_clients_edit)

        dep_row.addLayout(deps_col, 1)
        dep_row.addLayout(clients_col, 1)
        adv.addLayout(dep_row)

        adv.addWidget(make_field_label(tr("servers.dlg.pre_start_task"), self))
        self.pre_start_edit = QLineEdit(self._base.pre_start_task_command, self)
        self.pre_start_edit.setObjectName("ModalInput")
        adv.addWidget(self.pre_start_edit)

        env_row = QHBoxLayout()
        env_row.setSpacing(10)

        plain_col = QVBoxLayout()
        plain_col.setSpacing(4)
        plain_col.addWidget(make_field_label(tr("servers.dlg.plain_env"), self))
        self.plain_env_edit = QPlainTextEdit(
            "\n".join(f"{k}={v}" for k, v in sorted(self._base.env.items())),
            self,
        )
        self.plain_env_edit.setFixedHeight(64)
        plain_col.addWidget(self.plain_env_edit)

        sec_col = QVBoxLayout()
        sec_col.setSpacing(4)
        sec_col.addWidget(make_field_label(tr("servers.dlg.secret_env"), self))
        self.secret_env_edit = QPlainTextEdit(self)
        self.secret_env_edit.setFixedHeight(64)
        existing_keys = sorted(self._base.env_secret_refs)
        hint = (
            f"{tr('servers.dlg.secret_hint')} ({', '.join(existing_keys)})"
            if existing_keys
            else tr("servers.dlg.secret_hint")
        )
        self.secret_env_edit.setPlaceholderText(hint)
        sec_col.addWidget(self.secret_env_edit)

        env_row.addLayout(plain_col, 1)
        env_row.addLayout(sec_col, 1)
        adv.addLayout(env_row)

        flags_grid = QGridLayout()
        flags_grid.setContentsMargins(0, 2, 0, 0)
        flags_grid.setHorizontalSpacing(14)
        flags_grid.setVerticalSpacing(6)
        self.enabled_check = QCheckBox(tr("servers.dlg.enabled"), self)
        self.enabled_check.setObjectName("ModalCheck")
        self.enabled_check.setChecked(self._base.enabled)
        self.autostart_check = QCheckBox(tr("servers.dlg.autostart"), self)
        self.autostart_check.setObjectName("ModalCheck")
        self.autostart_check.setChecked(self._base.autostart)
        self.expose_check = QCheckBox(tr("servers.dlg.expose"), self)
        self.expose_check.setObjectName("ModalCheck")
        self.expose_check.setChecked(self._base.expose_externally)
        self.workspace_scoped_check = QCheckBox(tr("servers.dlg.workspace_scoped"), self)
        self.workspace_scoped_check.setObjectName("ModalCheck")
        self.workspace_scoped_check.setChecked(self._base.workspace_scoped or bool(selected_workspaces))
        flags_grid.addWidget(self.enabled_check, 0, 0)
        flags_grid.addWidget(self.autostart_check, 0, 1)
        flags_grid.addWidget(self.expose_check, 1, 0)
        flags_grid.addWidget(self.workspace_scoped_check, 1, 1)
        flags_grid.setColumnStretch(0, 1)
        flags_grid.setColumnStretch(1, 1)
        adv.addLayout(flags_grid)

    def _browse_exe(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, tr("servers.dlg.executable"))
        if path:
            self.exe_edit.setText(path)

    def _browse_cwd(self) -> None:
        path = QFileDialog.getExistingDirectory(self, tr("servers.dlg.cwd"))
        if path:
            self.cwd_edit.setText(path)

    def _build_profile_from_inputs(self, name: str, *, persist_secrets: bool = False) -> ServerProfile:
        exe = self.exe_edit.text().strip()
        extra_args = shlex.split(self.args_edit.text().strip()) if self.args_edit.text().strip() else []
        port_val = int(self.port_spin.value()) or None
        host = self.host_edit.text().strip() or "127.0.0.1"
        probe_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
        readiness = ReadinessConfig(
            kind=str(self.readiness_combo.currentData() or "none"),
            host=probe_host,
            port=port_val,
            http_path=self.health_path_edit.text().strip() or "/health",
            timeout_seconds=float(self.readiness_timeout_spin.value()),
        )
        restart = RestartConfig(
            policy=str(self.restart_combo.currentData() or "never"),
            max_attempts=int(self.max_restarts_spin.value()),
            base_backoff_seconds=float(self.backoff_spin.value()),
            max_backoff_seconds=max(float(self.backoff_spin.value()) * 4.0, 30.0),
        )
        secret_refs = dict(self._base.env_secret_refs)
        if persist_secrets:
            for k, v in _parse_env_lines(self.secret_env_edit.toPlainText()).items():
                secret_refs[k] = self._store.set_env_secret(name, k, v)
        return ServerProfile(
            name=name,
            display_name=self.display_edit.text().strip() or name,
            template=str(self.template_combo.currentData() or "custom"),
            template_params=dict(self._base.template_params),
            argv=tuple([exe, *extra_args]) if exe else (),
            cwd=self.cwd_edit.text().strip(),
            env=_parse_env_lines(self.plain_env_edit.toPlainText()),
            env_secret_refs=secret_refs,
            lifecycle=str(self.lifecycle_combo.currentData() or "controlled"),
            host=host,
            port=port_val,
            expose_externally=self.expose_check.isChecked(),
            readiness=readiness,
            depends_on=_parse_csv(self.deps_edit.text()),
            restart=restart,
            autostart=self.autostart_check.isChecked(),
            enabled=self.enabled_check.isChecked(),
            min_profile=str(self.min_profile_combo.currentData() or "full"),
            allowed_clients=_parse_csv(self.allowed_clients_edit.text()),
            allow_shared_control=self._base.allow_shared_control,
            workspace_scoped=self.workspace_scoped_check.isChecked(),
            pre_start_task_command=self.pre_start_edit.text().strip(),
            description=self._base.description,
        )

    def selected_workspace_ids(self) -> tuple[str, ...]:
        """Return currently checked workspace IDs from the interactive checklist."""
        if not self.workspace_checks:
            return self.selected_workspaces
        return tuple(wid for wid, chk in self.workspace_checks.items() if chk.isChecked())

    def _validate_selected_workspaces(self) -> tuple[str, ...]:
        if self._workspaces is None:
            return self.selected_workspaces
        chosen_ws = self.selected_workspace_ids()
        unknown_ws = [wid for wid in chosen_ws if wid not in self._workspaces]
        if unknown_ws:
            raise ValueError(f"Unknown workspace(s): {', '.join(unknown_ws)}")
        return chosen_ws

    def _on_accept(self) -> None:
        name = self.name_edit.text().strip()
        try:
            # Validate before persisting any secrets so failed/cancelled edits leave SecretStore untouched
            profile = self._build_profile_from_inputs(name, persist_secrets=False)
            profile.validate()
            profiles = self._store.load_profiles(strict=False)
            if self._is_new and profile.name in profiles:
                raise ValueError(f"Server '{profile.name}' already exists")
            profiles[profile.name] = profile
            validate_dependencies(profiles)
            chosen_ws = self._validate_selected_workspaces()
            profile = self._build_profile_from_inputs(name, persist_secrets=True)
            self.selected_workspaces = chosen_ws
        except Exception as exc:
            SilentMessageBox.warning(self, tr("servers.title"), str(exc))
            return
        self.saved_profile = profile
        self.accept()


class TemplateWizardDialog(SilentDialog):
    """Create a validated ServerProfile from one of the safe built-in templates."""

    def __init__(
        self,
        store: ServerConfigStore,
        *,
        default_cwd: str = "",
        workspaces: dict[str, WorkspaceProfile] | None = None,
        selected_workspaces: tuple[str, ...] = (),
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._store = store
        self._workspaces = workspaces
        self.saved_profile: ServerProfile | None = None
        self.selected_workspaces: tuple[str, ...] = tuple(selected_workspaces)
        self._templates = {item["template"]: item for item in list_templates() if item["template"] != "custom"}

        self.setWindowTitle(tr("servers.tpl.title"))
        self.setMinimumWidth(560)

        layout = QVBoxLayout(self)
        form = QFormLayout()
        form.setSpacing(8)

        self.name_edit = QLineEdit()
        self.name_edit.setObjectName("UiInput")
        form.addRow(tr("servers.dlg.name"), self.name_edit)

        self.template_combo = SafeComboBox()
        for tid, meta in self._templates.items():
            self.template_combo.addItem(str(meta["title"]), tid)
        self.template_combo.currentIndexChanged.connect(self._on_template_changed)
        form.addRow(tr("servers.dlg.template"), self.template_combo)

        cwd_row = QHBoxLayout()
        self.cwd_edit = QLineEdit(default_cwd)
        self.cwd_edit.setObjectName("UiInput")
        self.cwd_edit.textChanged.connect(self._update_preview)
        browse_cwd = QPushButton(tr("servers.dlg.browse"))
        browse_cwd.clicked.connect(self._browse_cwd)
        cwd_row.addWidget(self.cwd_edit, 1)
        cwd_row.addWidget(browse_cwd)
        form.addRow(tr("servers.dlg.cwd"), cwd_row)

        self.exe_edit = QLineEdit()
        self.exe_edit.setObjectName("UiInput")
        self.exe_edit.textChanged.connect(self._update_preview)
        form.addRow(tr("servers.dlg.executable"), self.exe_edit)

        self.entrypoint_edit = QLineEdit()
        self.entrypoint_edit.setObjectName("UiInput")
        self.entrypoint_edit.textChanged.connect(self._update_preview)
        form.addRow(tr("servers.tpl.entrypoint"), self.entrypoint_edit)

        net_row = QHBoxLayout()
        self.host_edit = QLineEdit("127.0.0.1")
        self.host_edit.setObjectName("UiInput")
        self.host_edit.textChanged.connect(self._update_preview)
        self.port_spin = SafeSpinBox()
        self.port_spin.setRange(0, 65535)
        self.port_spin.setSpecialValueText("—")
        self.port_spin.valueChanged.connect(self._update_preview)
        net_row.addWidget(self.host_edit, 2)
        net_row.addWidget(self.port_spin, 1)
        form.addRow(f"{tr('servers.dlg.host')} / {tr('servers.dlg.port')}", net_row)

        self.preview_edit = QLineEdit()
        self.preview_edit.setReadOnly(True)
        self.preview_edit.setObjectName("UiInput")
        form.addRow(tr("servers.tpl.preview"), self.preview_edit)

        self.linked_workspaces_edit: QLineEdit | None = None
        if workspaces is not None:
            self.linked_workspaces_edit = QLineEdit(", ".join(selected_workspaces))
            self.linked_workspaces_edit.setObjectName("UiInput")
            form.addRow(tr("servers.dlg.linked_workspaces"), self.linked_workspaces_edit)

        layout.addLayout(form)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self._on_template_changed()

    def _browse_cwd(self) -> None:
        path = QFileDialog.getExistingDirectory(self, tr("servers.dlg.cwd"))
        if path:
            self.cwd_edit.setText(path)

    def _on_template_changed(self) -> None:
        tid = str(self.template_combo.currentData() or "python_fastapi")
        meta = self._templates.get(tid, {})
        self.entrypoint_edit.setText(str(meta.get("default_entrypoint") or ""))
        self.port_spin.setValue(int(meta.get("default_port") or 0))
        self.exe_edit.setText(sys.executable if tid.startswith("python_") or tid == "static_http" else "")
        self._update_preview()

    def _build_candidate(self) -> ServerProfile:
        tid = str(self.template_combo.currentData() or "python_fastapi")
        port_val = int(self.port_spin.value()) or None
        return build_profile_from_template(
            name=self.name_edit.text().strip() or "preview_server",
            template=tid,
            cwd=self.cwd_edit.text().strip() or str(Path.cwd()),
            host=self.host_edit.text().strip() or "127.0.0.1",
            port=port_val,
            executable=self.exe_edit.text().strip(),
            entrypoint=self.entrypoint_edit.text().strip(),
        )

    def _update_preview(self) -> None:
        try:
            prof = self._build_candidate()
            self.preview_edit.setText(shlex.join(prof.argv))
        except Exception as exc:
            self.preview_edit.setText(f"[{type(exc).__name__}] {exc}")

    def _on_accept(self) -> None:
        try:
            name = self.name_edit.text().strip()
            if not name:
                raise ValueError("Server name is required")
            prof = self._build_candidate()
            profiles = self._store.load_profiles(strict=False)
            if prof.name in profiles:
                raise ValueError(f"Server '{prof.name}' already exists")
            profiles[prof.name] = prof
            validate_dependencies(profiles)
            if self.linked_workspaces_edit is not None and self._workspaces is not None:
                chosen_ws = _parse_csv(self.linked_workspaces_edit.text())
                unknown_ws = [wid for wid in chosen_ws if wid not in self._workspaces]
                if unknown_ws:
                    raise ValueError(f"Unknown workspace(s): {', '.join(unknown_ws)}")
                self.selected_workspaces = chosen_ws
        except Exception as exc:
            SilentMessageBox.warning(self, tr("servers.tpl.title"), str(exc))
            return
        self.saved_profile = prof
        self.accept()


class RenameServerDialog(SilentDialog):
    """Rename a stopped ServerProfile ID cleanly while keeping secrets and workspace links."""

    def __init__(
        self,
        old_name: str,
        existing_names: set[str] | tuple[str, ...],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._old_name = old_name
        self._existing = set(existing_names)
        self.new_name: str | None = None
        self.setWindowTitle(tr("servers.dlg.rename_title"))
        self.setMinimumWidth(420)

        layout = QVBoxLayout(self)
        form = QFormLayout()
        form.setSpacing(8)
        self.old_edit = QLineEdit(old_name)
        self.old_edit.setObjectName("UiInput")
        self.old_edit.setReadOnly(True)
        form.addRow(tr("servers.dlg.old_name"), self.old_edit)

        self.new_name_edit = QLineEdit(old_name)
        self.new_name_edit.setObjectName("UiInput")
        form.addRow(tr("servers.dlg.new_name"), self.new_name_edit)
        layout.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _on_accept(self) -> None:
        try:
            clean = validate_server_name(self.new_name_edit.text().strip())
            if clean == self._old_name:
                raise ValueError("New server ID must differ from current ID")
            if clean in self._existing:
                raise ValueError(f"Server '{clean}' already exists")
        except Exception as exc:
            SilentMessageBox.warning(self, tr("servers.dlg.rename_title"), str(exc))
            return
        self.new_name = clean
        self.accept()


class LinkServerDialog(SilentDialog):
    """Select an existing managed ServerProfile to link to the active workspace."""

    def __init__(self, available_servers: list[ServerProfile], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.selected_server: str | None = None
        self.setWindowTitle(tr("workspaces.dlg.link_title"))
        self.setMinimumWidth(420)

        layout = QVBoxLayout(self)
        form = QFormLayout()
        form.setSpacing(8)
        self.server_combo = SafeComboBox()
        for prof in sorted(available_servers, key=lambda p: p.name):
            endpoint = f" ({prof.host}:{prof.port})" if prof.port else ""
            self.server_combo.addItem(f"{prof.name}{endpoint}", prof.name)
        form.addRow(tr("workspaces.dlg.link_select"), self.server_combo)
        layout.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _on_accept(self) -> None:
        val = str(self.server_combo.currentData() or "").strip()
        if not val:
            SilentMessageBox.warning(self, tr("workspaces.dlg.link_title"), tr("workspaces.dlg.link_select"))
            return
        self.selected_server = val
        self.accept()


class ServersPage(PageScaffold):
    """GUI management page for local servers, templates, dependencies, readiness, metrics, and logs."""

    config_changed = pyqtSignal()
    status_message = pyqtSignal(str, str)

    def __init__(
        self,
        *,
        config_path: Path | None = None,
        secrets_dir: Path | None = None,
        tasks_db_path: Path | None = None,
        redactor: SecretRedactor | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(scroll=False, parent=parent)
        self.content.setSpacing(10)
        self._config_path = config_path or (user_data_dir() / "servers" / "managed_servers.json")
        secret_store = SecretStore(secrets_dir) if secrets_dir is not None else None
        self._redactor = redactor or SecretRedactor()
        self._tasks_db_path = tasks_db_path
        task_store = TaskStore(tasks_db_path) if (tasks_db_path and tasks_db_path.is_file()) else None
        self.store = ServerConfigStore(self._config_path, secret_store=secret_store)
        self.server_manager = ServerManager(
            self.store,
            redactor=self._redactor,
            task_store=task_store,
        )
        self._profiles: dict[str, ServerProfile] = {}
        self._snapshots: dict[str, dict[str, Any]] = {}

        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("UiInput")
        self.search_edit.textChanged.connect(lambda q: self.table.filter_rows(q))

        self.add_btn = self._make_btn(self.add_server, obj="Accent")
        self.refresh_btn = self._make_btn(self.reload)
        self.list_menu_btn = make_toolbar_menu_button(tr("common.actions"), parent=self)
        self.list_menu_btn.clicked.connect(self._open_list_menu)
        self.content.addWidget(management_toolbar(self.search_edit, (self.add_btn, self.refresh_btn, self.list_menu_btn)))

        self.table_card = QWidget()
        table_lay = QVBoxLayout(self.table_card)
        table_lay.setContentsMargins(0, 0, 0, 0)
        table_lay.setSpacing(0)
        self.table = DataTable(["", "", "", "", "", "", "", "", ""])
        self.table.setMinimumHeight(130)
        self.table.itemSelectionChanged.connect(self._on_selected)
        self.table.set_row_menu_provider(self._build_row_menu)
        table_lay.addWidget(self.table, 1)

        self.empty_state = EmptyState("servers")
        list_panel = management_list(self.table_card, self.empty_state)

        self.detail_tabs = ManagementTabs()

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
        self.detail_tabs.add_section(logs_pane, "servers.details.logs_title", self.logs_header, controls=True)

        info_pane = QWidget()
        info_lay = QVBoxLayout(info_pane)
        info_lay.setContentsMargins(10, 10, 10, 10)
        info_lay.setSpacing(6)
        self.info_header = SectionHeader()
        info_lay.addWidget(self.info_header)
        self.info_view = QPlainTextEdit()
        self.info_view.setObjectName("ConsoleLog")
        self.info_view.setReadOnly(True)
        info_lay.addWidget(self.info_view, 1)
        self.detail_tabs.add_section(info_pane, "servers.details.info_title", self.info_header)

        self.content.addWidget(management_split(list_panel, self.detail_tabs), 1)

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(1500)
        self._poll_timer.timeout.connect(self._on_poll)
        self._poll_timer.start()

        self.retranslate()
        self.apply_theme()
        self.reload()

    def _make_btn(self, slot, obj: str | None = None) -> QPushButton:  # noqa: ANN001
        btn = QPushButton()
        if obj:
            btn.setObjectName(obj)
        btn.clicked.connect(slot)
        return btn

    def _row_name(self, row: int) -> str | None:
        item = self.table.item(row, 0) if 0 <= row < self.table.rowCount() else None
        if item is None:
            return None
        val = item.data(Qt.ItemDataRole.UserRole)
        return str(val) if val else None

    def _selected_name(self) -> str | None:
        return self._row_name(self.table.currentRow())

    def _on_poll(self) -> None:
        if self.isVisible() or any(snap.get("running") or snap.get("status") == "restarting" for snap in self._snapshots.values()):
            self.reload()

    def reload(self) -> None:
        try:
            self._profiles = self.store.load_profiles(strict=False)
        except Exception:
            self._profiles = {}
        for secret in self.store.collect_secret_values():
            self._redactor.register(secret)
        items = self.server_manager.list_servers(client_id="owner")
        self._snapshots = {str(item["name"]): item for item in items}

        if not self._profiles:
            self.table.setRowCount(0)
            self.table_card.hide()
            self.empty_state.show()
            self._on_selected()
            return

        self.empty_state.hide()
        self.table_card.show()
        selected_name = self._selected_name()
        restore_row = populate_server_rows(
            self.table,
            list(self._profiles.values()),
            self._snapshots,
            self.server_manager,
            selected_name=selected_name,
        )
        self.table.filter_rows(self.search_edit.text())
        if self.table.rowCount() > 0:
            self.table.selectRow(restore_row)
        self._on_selected()

    def _on_selected(self) -> None:
        self._refresh_details()

    def _open_list_menu(self) -> None:
        specs = [
            MenuActionSpec(
                key="template",
                label=tr("servers.btn.template"),
                callback=self.add_from_template,
                icon_name="plus",
            ),
            MenuActionSpec(
                key="import",
                label=tr("servers.btn.import"),
                callback=self.import_legacy_json,
                icon_name="import",
            ),
        ]
        AppContextMenu.from_specs(specs, parent=self).exec_clamped(
            self.list_menu_btn.mapToGlobal(self.list_menu_btn.rect().bottomLeft())
        )

    def _build_row_menu(self, row: int) -> list[MenuActionSpec]:
        name = self._row_name(row)
        if not name or name not in self._profiles:
            return []
        running = bool(self._snapshots.get(name, {}).get("running"))
        return [
            MenuActionSpec(
                key="start",
                label=tr("servers.btn.start"),
                callback=lambda n=name: self._start_server(n),
                icon_name="play",
                enabled=not running,
            ),
            MenuActionSpec(
                key="stop",
                label=tr("servers.btn.stop"),
                callback=lambda n=name: self._stop_server(n),
                icon_name="stop",
                enabled=running,
            ),
            MenuActionSpec(
                key="restart",
                label=tr("servers.btn.restart"),
                callback=lambda n=name: self._restart_server(n),
                icon_name="refresh",
            ),
            MenuActionSpec(
                key="health",
                label=tr("servers.btn.health"),
                callback=lambda n=name: self._check_health_server(n),
                icon_name="shield",
                enabled=running,
            ),
            MenuActionSpec(
                key="edit",
                label=tr("servers.btn.edit"),
                callback=lambda n=name: self._edit_server(n),
                icon_name="edit",
                separator_before=True,
            ),
            MenuActionSpec(
                key="copy_id",
                label=tr("common.copy_id"),
                callback=lambda n=name: self._copy_server_id(n),
                icon_name="copy",
            ),
            MenuActionSpec(
                key="delete",
                label=tr("servers.btn.delete"),
                callback=lambda n=name: self._delete_server(n),
                icon_name="trash",
                enabled=not running,
                danger=True,
                separator_before=True,
            ),
        ]

    def _copy_server_id(self, name: str) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(name)
        self.status_message.emit(tr("common.copied_id", item_id=name), "info")

    def _refresh_details(self) -> None:
        name = self._selected_name()
        if not name or name not in self._profiles:
            self.logs_view.setPlainText(tr("servers.details.no_logs"))
            self.info_view.setPlainText(tr("servers.details.no_info"))
            return
        stream = "stderr" if self.stream_combo.currentData() == "stderr" else "stdout"
        self.logs_view.setPlainText(fetch_server_logs_text(name, stream, self.server_manager))
        prof = self._profiles[name]
        snap = self._snapshots.get(name, {})
        self.info_view.setPlainText(
            format_server_details(prof, snap, self.server_manager, self._redactor)
        )

    def add_server(self) -> None:
        dlg = ServerProfileDialog(self.store, is_new=True, parent=self)
        if dlg.exec() and dlg.saved_profile is not None:
            self.save_profile(dlg.saved_profile)

    def add_from_template(self) -> None:
        dlg = TemplateWizardDialog(self.store, parent=self)
        if dlg.exec() and dlg.saved_profile is not None:
            self.save_profile(dlg.saved_profile)

    def save_profile(self, profile: ServerProfile) -> None:
        self.store.upsert_profile(profile)
        self.config_changed.emit()
        self.status_message.emit(tr("servers.toast.saved", name=profile.name), "ok")
        self.reload()

    def _edit_server(self, name: str) -> None:
        if name not in self._profiles:
            return
        dlg = ServerProfileDialog(
            self.store, existing=self._profiles[name], is_new=False, parent=self
        )
        if dlg.exec() and dlg.saved_profile is not None:
            self.save_profile(dlg.saved_profile)

    def edit_selected(self) -> None:
        name = self._selected_name()
        if name:
            self._edit_server(name)

    def _delete_server(self, name: str) -> None:
        answer = SilentMessageBox.question(
            self,
            tr("servers.title"),
            tr("servers.delete.confirm", name=name),
            SilentMessageBox.StandardButton.Yes | SilentMessageBox.StandardButton.No,
            SilentMessageBox.StandardButton.No,
        )
        if answer != SilentMessageBox.StandardButton.Yes:
            return
        try:
            self.store.delete_profile(name)
            self.config_changed.emit()
            self.status_message.emit(tr("servers.toast.deleted", name=name), "info")
            self.reload()
        except Exception as exc:
            SilentMessageBox.warning(self, tr("servers.title"), str(exc))

    def delete_selected(self) -> None:
        name = self._selected_name()
        if name:
            self._delete_server(name)

    def import_legacy_json(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, tr("servers.btn.import"), "", "JSON Files (*.json);;All Files (*)"
        )
        if not path:
            return
        try:
            res = self.store.migrate_legacy_file(Path(path), create_backup=False)
            self.config_changed.emit()
            self.status_message.emit(
                tr("servers.toast.imported", count=len(res.get("imported", []))), "ok"
            )
            self.reload()
        except Exception as exc:
            SilentMessageBox.warning(self, tr("servers.title"), str(exc))

    def _start_server(self, name: str) -> None:
        try:
            self.server_manager.start_server(name, client_id="owner", wait_readiness=True)
            self.status_message.emit(tr("servers.toast.started", name=name), "ok")
        except Exception as exc:
            SilentMessageBox.warning(self, tr("servers.title"), self._redactor.redact_text(str(exc)))
        self.reload()

    def start_selected(self) -> None:
        name = self._selected_name()
        if name:
            self._start_server(name)

    def _stop_server(self, name: str) -> None:
        try:
            res = self.server_manager.stop_server(name, client_id="owner")
            if res.get("lifecycle") == "independent":
                self.status_message.emit(tr("servers.toast.independent_kept", name=name), "info")
            else:
                self.status_message.emit(tr("servers.toast.stopped", name=name), "info")
        except Exception as exc:
            SilentMessageBox.warning(self, tr("servers.title"), self._redactor.redact_text(str(exc)))
        self.reload()

    def stop_selected(self) -> None:
        name = self._selected_name()
        if name:
            self._stop_server(name)

    def _restart_server(self, name: str) -> None:
        try:
            self.server_manager.restart_server(name, client_id="owner", wait_readiness=True)
            self.status_message.emit(tr("servers.toast.restarted", name=name), "ok")
        except Exception as exc:
            SilentMessageBox.warning(self, tr("servers.title"), self._redactor.redact_text(str(exc)))
        self.reload()

    def restart_selected(self) -> None:
        name = self._selected_name()
        if name:
            self._restart_server(name)

    def _check_health_server(self, name: str) -> None:
        try:
            res = self.server_manager.health_server(name, client_id="owner", run_probe=True)
            lvl = "ok" if res.get("healthy") else "warn"
            self.status_message.emit(f"{name}: {res.get('detail', res.get('status'))}", lvl)
        except Exception as exc:
            SilentMessageBox.warning(self, tr("servers.title"), self._redactor.redact_text(str(exc)))
        self.reload()

    def check_health_selected(self) -> None:
        name = self._selected_name()
        if name:
            self._check_health_server(name)

    def start_autostart_servers(self) -> None:
        self.server_manager.start_autostart_servers()
        self.reload()

    def shutdown(self) -> None:
        self._poll_timer.stop()
        self.server_manager.close()

    def retranslate(self) -> None:
        self.set_header(tr("servers.title"), tr("servers.lead"))
        self.search_edit.setPlaceholderText(tr("servers.search"))
        self.add_btn.setText(tr("servers.btn.add"))
        self.refresh_btn.setText(tr("servers.btn.refresh"))
        self.list_menu_btn.setToolTip(tr("common.actions"))
        self.table.setHorizontalHeaderLabels(
            [
                tr("servers.col.name"),
                tr("servers.col.template"),
                tr("servers.col.lifecycle"),
                tr("servers.col.status"),
                tr("servers.col.endpoint"),
                tr("servers.col.metrics"),
                tr("servers.col.deps"),
                tr("servers.col.access"),
                "",
            ]
        )
        self.empty_state.set_content(tr("servers.empty.title"), tr("servers.empty.desc"))
        self.logs_header.set_texts(tr("servers.details.logs_title"))
        self.info_header.set_texts(tr("servers.details.info_title"))
        self.detail_tabs.retranslate()
        self.reload()

    def apply_theme(self) -> None:
        self.empty_state.apply_theme()
        mono = theme.FONT_MONO
        mono_px = max(9, theme.manager().ui_font_size - 2)
        for view in (self.logs_view, self.info_view):
            view.setStyleSheet(f"font-family: {mono}; font-size: {mono_px}px;")
