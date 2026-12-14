"""Devices GUI page: SSH/SFTP profiles, strict host keys, health, metrics & SFTP."""
from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from app.paths import user_data_dir
from app.ui.components.cards import EmptyState, FlowLayout, SectionHeader
from app.ui.components.context_menu import MenuActionSpec
from app.ui.components.management_layout import (
    compact_management_button, ManagementPanel, ManagementTabs, SelectionSummary, management_guide_button, collection_with_toolbar, management_split, management_toolbar, selection_inspector,
)
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.safe_spin import SafeSpinBox
from app.ui.components.modal_shell import ModalHeaderBar, ProfileForm
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.components.table import DataTable
from app.ui.i18n import tr
from app.ui.pages.base import PageScaffold
from app.ui.ssh_device_dialogs import HostKeyRotationDialog, SSHSetupGuideDialog
from app.ui.ssh_device_wizard import SSHDeviceWizardDialog
from backend.remote.manager import RemoteManager
from backend.remote.models import DevicePermissions, DeviceProfile
from backend.remote.store import DeviceStore


def _parse_csv(raw: str) -> tuple[str, ...]:
    return tuple(x.strip() for x in raw.split(",") if x.strip())


def _parse_lines(raw: str) -> tuple[str, ...]:
    return tuple(line.strip() for line in raw.splitlines() if line.strip())


class _DeviceActionWorker(QThread):
    """Non-blocking background worker for SSH device health/probe/metrics/services actions."""

    completed = pyqtSignal(str, str, object, str)

    def __init__(self, device_id: str, action: str, fn: Callable[[], dict[str, Any]], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.device_id = device_id
        self.action = action
        self._fn = fn

    def run(self) -> None:
        try:
            res = self._fn()
            self.completed.emit(self.device_id, self.action, res, "")
        except Exception as exc:  # noqa: BLE001
            self.completed.emit(self.device_id, self.action, None, str(exc))


class DeviceProfileDialog(SilentDialog):
    """Create or edit an SSH/SFTP DeviceProfile with strict host-key verification and SecretStore refs."""

    def __init__(
        self,
        store: DeviceStore,
        *,
        existing: DeviceProfile | None = None,
        is_new: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._store = store
        self._base = existing or DeviceProfile(device_id="srv1", name="Server 1", host="127.0.0.1")
        self._is_new = is_new
        self.saved_profile: DeviceProfile | None = None

        self.setWindowTitle(tr("devices.dlg.title"))
        self.setMinimumWidth(min(580, self.content_bounds().width()))
        self.resize(740, 650)
        self.header_bar = ModalHeaderBar(icon_name="", title=self.windowTitle(), parent=self)
        layout = ProfileForm(self, self.header_bar)
        form = layout.section(tr("modal.identity"))

        self.id_edit = QLineEdit(self._base.device_id if existing else "")
        self.id_edit.setObjectName("UiInput")
        self.id_edit.setReadOnly(not is_new)
        self.name_edit = QLineEdit(self._base.name if existing else "")
        self.name_edit.setObjectName("UiInput")
        self.group_edit = QLineEdit(self._base.group)
        self.group_edit.setObjectName("UiInput")
        self.host_edit = QLineEdit(self._base.host if existing else "")
        self.host_edit.setObjectName("UiInput")
        self.port_spin = SafeSpinBox()
        self.port_spin.setRange(1, 65535)
        self.port_spin.setValue(self._base.port)
        self.user_edit = QLineEdit(self._base.username)
        self.user_edit.setObjectName("UiInput")

        self.auth_combo = SafeComboBox()
        for mode in ("agent", "key", "password_ref"):
            self.auth_combo.addItem(mode, mode)
        self.auth_combo.setCurrentIndex(max(0, self.auth_combo.findData(self._base.auth_method)))

        self.key_path_edit = QLineEdit(self._base.key_path)
        self.key_path_edit.setObjectName("UiInput")
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.setObjectName("UiInput")
        self.password_edit.setPlaceholderText(tr("devices.dlg.password_hint"))
        self.known_hosts_edit = QLineEdit(self._base.known_hosts_path)
        self.known_hosts_edit.setObjectName("UiInput")
        self.sftp_roots_edit = QLineEdit(", ".join(self._base.allowed_sftp_roots))
        self.sftp_roots_edit.setObjectName("UiInput")
        self.commands_edit = QPlainTextEdit("\n".join(self._base.allowed_commands))
        self.commands_edit.setMaximumHeight(54)
        self.services_edit = QLineEdit(", ".join(self._base.allowed_services))
        self.services_edit.setObjectName("UiInput")
        self.clients_edit = QLineEdit(", ".join(self._base.allowed_clients))
        self.clients_edit.setObjectName("UiInput")

        self.min_profile_combo = SafeComboBox()
        self.min_profile_combo.addItem("Allowlist", "allowlist")
        self.min_profile_combo.addItem("Full Access", "full")
        self.min_profile_combo.setCurrentIndex(max(0, self.min_profile_combo.findData(self._base.min_profile)))

        perms = self._base.permissions
        self.perm_exec = QCheckBox("Execute")
        self.perm_exec.setChecked(perms.execute)
        self.perm_sftp_r = QCheckBox("SFTP Read")
        self.perm_sftp_r.setChecked(perms.sftp_read)
        self.perm_sftp_w = QCheckBox("SFTP Write")
        self.perm_sftp_w.setChecked(perms.sftp_write)
        self.perm_svc = QCheckBox("Services")
        self.perm_svc.setChecked(perms.service_control)
        self.perm_metrics = QCheckBox("Metrics")
        self.perm_metrics.setChecked(perms.metrics)
        self.perm_docker = QCheckBox("Docker")
        self.perm_docker.setChecked(perms.docker_read)
        self.enabled_chk = QCheckBox(tr("devices.dlg.enabled"))
        self.enabled_chk.setChecked(self._base.enabled)
        self.allow_oauth_chk = QCheckBox(tr("devices.dlg.allow_oauth_clients"))
        self.allow_oauth_chk.setChecked(False if is_new else self._base.allow_oauth_clients)

        perm_row = FlowLayout(spacing=8)
        for chk in (
            self.perm_exec,
            self.perm_sftp_r,
            self.perm_sftp_w,
            self.perm_svc,
            self.perm_metrics,
            self.perm_docker,
            self.enabled_chk,
        ):
            perm_row.addWidget(chk)

        form.addRow(tr("devices.dlg.id"), self.id_edit)
        form.addRow(tr("devices.dlg.name"), self.name_edit)
        form.addRow(tr("devices.dlg.group"), self.group_edit)

        form = layout.section(tr("modal.authentication"))
        form.addRow(tr("devices.dlg.host"), self.host_edit)
        form.addRow(tr("devices.dlg.port"), self.port_spin)
        form.addRow(tr("devices.dlg.user"), self.user_edit)
        form.addRow(tr("devices.dlg.auth"), self.auth_combo)
        form.addRow(tr("devices.dlg.key_path"), self.key_path_edit)
        form.addRow(tr("devices.dlg.password"), self.password_edit)
        form.addRow(tr("devices.dlg.known_hosts"), self.known_hosts_edit)

        form = layout.section(tr("modal.restrictions"))
        form.addRow(tr("devices.dlg.sftp_roots"), self.sftp_roots_edit)
        form.addRow(tr("devices.dlg.commands"), self.commands_edit)
        form.addRow(tr("devices.dlg.services"), self.services_edit)

        form = layout.section(tr("modal.access"))
        form.addRow(tr("devices.dlg.min_profile"), self.min_profile_combo)
        form.addRow(tr("devices.dlg.clients"), self.clients_edit)
        form.addRow(tr("devices.dlg.perms"), perm_row)
        form.addRow(self.allow_oauth_chk)
        self.allow_oauth_chk.toggled.connect(self._update_access_summary)
        self._update_access_summary(self.allow_oauth_chk.isChecked())


        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.add_actions(buttons)

    def _update_access_summary(self, enabled: bool) -> None:
        self.header_bar.set_content(subtitle=tr("modal.device_active" if enabled else "modal.access_disabled"))

    def _build_profile_from_inputs(self) -> DeviceProfile:
        dev_id = self.id_edit.text().strip()
        new_host = self.host_edit.text().strip()
        new_port = int(self.port_spin.value())
        endpoint_changed = (not self._is_new) and (new_host != self._base.host or new_port != self._base.port)
        pwd_ref = "" if endpoint_changed else self._base.password_ref
        raw_pwd = self.password_edit.text()
        if raw_pwd:
            pwd_ref = self._store.set_secret(dev_id, "password", raw_pwd)
        return DeviceProfile(
            device_id=dev_id,
            name=self.name_edit.text().strip() or dev_id,
            host=new_host,
            port=new_port,
            username=self.user_edit.text().strip(),
            group=self.group_edit.text().strip() or "default",
            auth_method=str(self.auth_combo.currentData() or "agent"),
            key_path=self.key_path_edit.text().strip(),
            password_ref=pwd_ref,
            passphrase_ref="" if endpoint_changed else self._base.passphrase_ref,
            known_hosts_path=self.known_hosts_edit.text().strip(),
            strict_host_key=True,
            allowed_sftp_roots=_parse_csv(self.sftp_roots_edit.text()),
            sftp_max_bytes=self._base.sftp_max_bytes,
            allowed_commands=_parse_lines(self.commands_edit.toPlainText()),
            allowed_services=_parse_csv(self.services_edit.text()),
            remote_workspace_root=self._base.remote_workspace_root,
            min_profile=str(self.min_profile_combo.currentData() or "allowlist"),
            allowed_clients=_parse_csv(self.clients_edit.text()),
            permissions=DevicePermissions(
                execute=self.perm_exec.isChecked(),
                sftp_read=self.perm_sftp_r.isChecked(),
                sftp_write=self.perm_sftp_w.isChecked(),
                service_control=self.perm_svc.isChecked(),
                metrics=self.perm_metrics.isChecked(),
                docker_read=self.perm_docker.isChecked(),
            ),
            enabled=self.enabled_chk.isChecked(),
            notes=self._base.notes,
            allow_oauth_clients=self.allow_oauth_chk.isChecked(),
            pinned_host_key_algorithm="" if endpoint_changed else self._base.pinned_host_key_algorithm,
            pinned_host_key_sha256="" if endpoint_changed else self._base.pinned_host_key_sha256,
            pinned_host_key_base64="" if endpoint_changed else self._base.pinned_host_key_base64,
            detected_os=self._base.detected_os,
            detected_capabilities=self._base.detected_capabilities,
        )

    def _on_accept(self) -> None:
        try:
            prof = self._build_profile_from_inputs()
            if self._is_new and prof.device_id in self._store.load_all(strict=True):
                raise ValueError(f"Device '{prof.device_id}' already exists")
        except Exception as exc:  # noqa: BLE001
            SilentMessageBox.warning(self, tr("devices.title"), str(exc))
            return
        self.saved_profile = prof
        self.password_edit.clear()
        self.accept()

    def reject(self) -> None:
        self.password_edit.clear()
        super().reject()


class DevicesPage(PageScaffold):
    """GUI manager for remote SSH/SFTP servers, known_hosts trust, metrics, SFTP & logs."""

    toast_requested = pyqtSignal(str)

    def __init__(
        self,
        *,
        config_path: Path | None = None,
        secrets_dir: Path | None = None,
        redactor: SecretRedactor | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(scroll=False, parent=parent)
        self.content.setSpacing(10)
        self._redactor = redactor or SecretRedactor()
        sec_store = SecretStore(secrets_dir) if secrets_dir is not None else None
        self.store = DeviceStore(config_path or (user_data_dir() / "remote" / "devices.json"), secret_store=sec_store)
        self.manager = RemoteManager(self.store, redactor=self._redactor)
        self._devices: list[dict[str, Any]] = []
        self._workers: list[_DeviceActionWorker] = []
        self._last_results: dict[str, str] = {}
        self._ext_manager: Any = None
        self._closing = False

        self.set_header(tr("devices.title"), tr("devices.lead"))

        self.guide_btn = management_guide_button("devices", self)

        self.search_input = QLineEdit()
        self.search_input.setObjectName("UiInput")
        self.search_input.setPlaceholderText(tr("devices.search"))
        self.search_input.textChanged.connect(self.refresh_all)

        self.add_btn = QPushButton(tr("devices.btn.add"))
        self.add_btn.setObjectName("Accent")
        self.add_btn.clicked.connect(self.add_device)
        self.refresh_btn = QPushButton(tr("devices.btn.refresh"))
        self.refresh_btn.setObjectName("Ghost")
        self.refresh_btn.clicked.connect(self.refresh_all)
        compact_management_button(self.add_btn, primary=True)
        self.header_actions.addWidget(self.add_btn)
        self.header_actions.addWidget(self.guide_btn)
        self.collection_toolbar = management_toolbar(
            self.search_input, (self.refresh_btn,), compact=True, reference=True, show_filter_button=False,
        )
        self.corrupt_banner = QLabel(tr("devices.corrupt_banner"))
        self.corrupt_banner.setObjectName("Hint")
        self.corrupt_banner.setWordWrap(True)
        self.corrupt_banner.hide()
        self.content.addWidget(self.corrupt_banner)

        top_pane = ManagementPanel()
        top_pane.setObjectName("ReferenceToolbar")
        top_pane.body.setContentsMargins(0, 0, 0, 0)
        top_lay = top_pane.body
        self._table_hdr = SectionHeader(tr("devices.table.title"))
        top_lay.addWidget(self._table_hdr)
        self._table_hdr.hide()
        self.table = DataTable([
            tr("devices.col.id"),
            tr("devices.col.name"),
            tr("devices.col.host"),
            tr("devices.col.group"),
            tr("devices.col.auth"),
            tr("devices.col.perms"),
            tr("reference.status"),
            "",
        ])
        self.table.setMinimumHeight(130)
        self.table.itemSelectionChanged.connect(self._refresh_details)
        self.table.set_row_menu_provider(self._build_row_menu)
        top_lay.addWidget(self.table, 1)
        self.empty_state = EmptyState("devices", tr("devices.empty.title"), tr("devices.empty.desc"))
        top_lay.addWidget(self.empty_state)
        top_lay.addStretch(1)
        bottom_pane = ManagementPanel()
        bottom_pane.setProperty("flatPanel", True)
        bottom_pane.body.setContentsMargins(0, 4, 0, 0)
        bottom_lay = bottom_pane.body
        self._output_hdr = SectionHeader(tr("devices.details.output"))
        bottom_lay.addWidget(self._output_hdr)
        self.output_view = QPlainTextEdit()
        self.output_view.setObjectName("ConsoleLog")
        self.output_view.setReadOnly(True)
        bottom_lay.addWidget(self.output_view, 1)
        self.selection_summary = SelectionSummary(self.table, 1, (2, 3, 4, 5), (1, 6, 7), icon="devices")
        self.selection_summary.set_reference_fields(self._reference_device_fields)
        self.selection_summary.set_overview_extra("management.reference.device", "management.reference.device_desc", "management.reference.device_note", None)
        self.detail_tabs = ManagementTabs()
        self.detail_tabs.add_section(bottom_pane, "management.reference.connection", self._output_hdr)
        capability_pane = QWidget()
        capability_layout = QVBoxLayout(capability_pane)
        cap_actions_row = QHBoxLayout()
        self.probe_btn = QPushButton(tr("devices.btn.probe"))
        self.probe_btn.setObjectName("Ghost")
        self.probe_btn.clicked.connect(self.probe_selected_capabilities)
        cap_actions_row.addWidget(self.probe_btn)
        cap_actions_row.addStretch(1)
        capability_layout.addLayout(cap_actions_row)
        self.capability_info = QPlainTextEdit()
        self.capability_info.setObjectName("ConsoleLog")
        self.capability_info.setReadOnly(True)
        capability_layout.addWidget(self.capability_info, 1)
        self.detail_tabs.add_section(capability_pane, "reference.capabilities")
        self.content.addWidget(management_split(
            collection_with_toolbar(self.collection_toolbar, top_pane), selection_inspector(self.selection_summary, self.detail_tabs, overview_index=0, actions=("health", "edit")),
        ), 1)
        self.refresh_all()

    def apply_theme(self) -> None:
        self.empty_state.apply_theme()

    @staticmethod
    def _matches_device_filter(dev: dict[str, Any], query: str) -> bool:
        if not query:
            return True
        haystack = (dev["device_id"], dev["name"], dev["host"], dev["group"])
        return any(query in field.lower() for field in haystack)

    def refresh_all(self) -> None:
        q = self.search_input.text().strip().lower()
        try:
            all_rows = self.manager.list_devices()["devices"]
            read_failed = False
        except ValueError:
            all_rows = []
            read_failed = True
        self.corrupt_banner.setVisible(read_failed)
        self._devices = [d for d in all_rows if self._matches_device_filter(d, q)]
        if all_rows and q and not self._devices:
            self.empty_state.set_content(tr("management.filtered_empty"), "")
        else:
            self.empty_state.set_content(tr("devices.empty.title"), tr("devices.empty.desc"))
        has_rows = bool(self._devices)
        self.table.setVisible(has_rows)
        self.empty_state.setVisible(not has_rows and not read_failed)
        self.table.setRowCount(len(self._devices))
        for row, dev in enumerate(self._devices):
            enabled_perms = [k for k, v in dev["permissions"].items() if v]
            endpoint = f"{dev['username']}@{dev['host']}:{dev['port']}" if dev["username"] else f"{dev['host']}:{dev['port']}"
            cells = [dev["device_id"], dev["name"], endpoint, dev["group"], dev["auth_method"], ", ".join(enabled_perms) or "read-only"]
            for col, val in enumerate(cells):
                self.table.setItem(row, col, QTableWidgetItem(val))
            status = QTableWidgetItem(tr("reference.enabled") if dev.get("enabled") else tr("reference.disabled"))
            status.setData(Qt.ItemDataRole.UserRole + 42, "info" if dev.get("enabled") else "idle")
            self.table.setItem(row, 6, status)
            self.table.set_row_actions_cell(row, 7, tooltip=tr("common.actions"))
        self.table.resizeColumnsToContents()
        self._refresh_details()

    def _reference_device_fields(self, row: int) -> list[tuple[str, str]]:
        if not 0 <= row < len(self._devices):
            return []
        dev = self._devices[row]
        trust = tr("reference.host_key_pinned") if dev.get("pinned_host_key_sha256") else "—"
        return [(tr("reference.os"), str(dev.get("detected_os") or "—")),
                (tr("reference.address"), str(dev.get("host") or "—")),
                (tr("reference.port"), str(dev.get("port") or "—")),
                (tr("reference.host_key"), trust),
                (tr("reference.status"), tr("reference.enabled") if dev.get("enabled") else tr("reference.disabled"))]

    def _row_id(self, row: int) -> str | None:
        if 0 <= row < len(self._devices):
            return str(self._devices[row]["device_id"])
        return None

    def _selected_id(self) -> str | None:
        return self._row_id(self.table.currentRow())

    def _build_row_menu(self, row: int) -> list[MenuActionSpec]:
        dev_id = self._row_id(row)
        if not dev_id:
            return []
        dev = self._devices[row] if 0 <= row < len(self._devices) else {}
        perms = dev.get("permissions") or {}
        det_os = str(dev.get("detected_os") or "").lower()
        caps = set(str(c) for c in (dev.get("detected_capabilities") or []))
        if det_os == "unknown":
            can_metrics = False
            can_services = False
        elif det_os == "linux":
            can_metrics = bool(perms.get("metrics")) and ("linux_metrics" in caps)
            can_services = bool(perms.get("service_control")) and bool({"linux_systemctl", "linux_service"} & caps)
        elif det_os == "windows":
            can_metrics = bool(perms.get("metrics")) and bool({"windows_metrics", "windows_powershell"} & caps)
            can_services = bool(perms.get("service_control")) and ("windows_sc" in caps)
        else:
            can_metrics = bool(perms.get("metrics"))
            can_services = bool(perms.get("service_control"))
        return [
            MenuActionSpec(
                key="health",
                label=tr("devices.btn.health"),
                callback=lambda d=dev_id: self._check_device_health(d),
                icon_name="shield",
            ),
            MenuActionSpec(
                key="probe",
                label=tr("devices.btn.probe"),
                callback=lambda d=dev_id: self._probe_device_capabilities(d),
                icon_name="eye",
            ),
            MenuActionSpec(
                key="metrics",
                label=tr("devices.btn.metrics"),
                callback=lambda d=dev_id: self._fetch_device_metrics(d),
                icon_name="eye",
                enabled=can_metrics,
            ),
            MenuActionSpec(
                key="services",
                label=tr("devices.btn.services"),
                callback=lambda d=dev_id: self._fetch_device_services(d),
                icon_name="eye",
                enabled=can_services,
            ),
            MenuActionSpec(
                key="edit",
                label=tr("devices.btn.edit"),
                callback=lambda d=dev_id: self._edit_device(d),
                icon_name="edit",
                separator_before=True,
            ),
            MenuActionSpec(
                key="rotate_key",
                label=tr("devices.btn.rotate_key"),
                callback=lambda d=dev_id: self._rotate_device_key(d),
                icon_name="shield",
            ),
            MenuActionSpec(
                key="copy_id",
                label=tr("common.copy_id"),
                callback=lambda d=dev_id: self._copy_device_id(d),
                icon_name="copy",
            ),
            MenuActionSpec(
                key="delete",
                label=tr("devices.btn.delete"),
                callback=lambda d=dev_id: self._delete_device(d),
                icon_name="trash",
                danger=True,
                separator_before=True,
            ),
        ]

    def _copy_device_id(self, dev_id: str) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(dev_id)
        self.toast_requested.emit(tr("common.copied_id", item_id=dev_id))

    def _refresh_details(self) -> None:
        dev_id = self._selected_id()
        if not dev_id:
            self.probe_btn.setEnabled(False)
            self.output_view.setPlainText("")
            self.capability_info.clear()
            return
        self.probe_btn.setEnabled(True)
        row = self.table.currentRow()
        device = self._devices[row] if 0 <= row < len(self._devices) else {}
        det_os = str(device.get("detected_os") or "—")
        detected = device.get("detected_capabilities") or []
        permissions = device.get("permissions") or {}
        lines = [
            f"{tr('reference.os')}: {det_os}",
            tr("reference.detected_capabilities") + ": " + (", ".join(map(str, detected)) or "—"),
        ]
        if det_os.lower() == "unknown":
            lines.append(tr("devices.unknown_os_note"))
        lines.append(tr("reference.configured_permissions") + ":")
        lines.extend(f"{key}: {tr('reference.enabled' if value else 'reference.disabled')}" for key, value in permissions.items())
        self.capability_info.setPlainText(self._redactor.redact_text(chr(10).join(lines)))
        logs = self.manager.get_logs(dev_id)
        last_out = self._last_results.get(dev_id, "")
        text_parts = []
        if last_out:
            text_parts.append(last_out)
        if logs:
            text_parts.append("\n".join(logs))
        self.output_view.setPlainText(self._redactor.redact_text("\n\n".join(text_parts)))

    def add_device(self) -> None:
        wiz = SSHDeviceWizardDialog(self.store, redactor=self._redactor, parent=self)
        res = wiz.exec()
        if res == SilentDialog.DialogCode.Accepted and wiz.committed_profile is not None:
            self.manager._register_secrets()
            self._dispatch_device_hook(
                device_id=wiz.committed_profile.device_id,
                name=wiz.committed_profile.name,
                os_type=wiz.committed_profile.os_type,
                state="added",
            )
            self.toast_requested.emit(tr("devices.toast.saved", name=wiz.committed_profile.name))
            self.refresh_all()
            return
        if wiz.manual_requested:
            self.add_device_manual()

    def add_device_manual(self) -> None:
        dlg = DeviceProfileDialog(self.store, is_new=True, parent=self)
        if dlg.exec() == SilentDialog.DialogCode.Accepted and dlg.saved_profile is not None:
            self.store.upsert(dlg.saved_profile)
            self.manager._register_secrets()
            self._dispatch_device_hook(
                device_id=dlg.saved_profile.device_id,
                name=dlg.saved_profile.name,
                os_type=dlg.saved_profile.os_type,
                state="added",
            )
            self.toast_requested.emit(tr("devices.toast.saved", name=dlg.saved_profile.name))
            self.refresh_all()

    def open_ssh_setup_guide(self) -> None:
        SSHSetupGuideDialog(self).exec()

    def _rotate_device_key(self, dev_id: str) -> None:
        existing = self.store.get(dev_id)
        if existing is None:
            return
        dlg = HostKeyRotationDialog(self.store, existing, parent=self)
        if dlg.exec() == SilentDialog.DialogCode.Accepted and dlg.rotated_profile is not None:
            self.toast_requested.emit(tr("devices.toast.rotated", name=dlg.rotated_profile.name))
            self.refresh_all()

    def _edit_device(self, dev_id: str) -> None:
        existing = self.store.get(dev_id)
        if existing is None:
            return
        dlg = DeviceProfileDialog(self.store, existing=existing, is_new=False, parent=self)
        if dlg.exec() == SilentDialog.DialogCode.Accepted and dlg.saved_profile is not None:
            self.store.upsert(dlg.saved_profile)
            self.manager._register_secrets()
            self._dispatch_device_hook(
                device_id=dlg.saved_profile.device_id,
                name=dlg.saved_profile.name,
                os_type=dlg.saved_profile.os_type,
                state="updated",
            )
            self.toast_requested.emit(tr("devices.toast.saved", name=dlg.saved_profile.name))
            self.refresh_all()

    def edit_selected(self) -> None:
        dev_id = self._selected_id()
        if dev_id:
            self._edit_device(dev_id)

    def _run_device_action(self, dev_id: str, action: str, fn: Callable[[], dict[str, Any]]) -> None:
        if self._closing:
            return
        self.output_view.setPlainText(tr("devices.probe.running", op=action, device=dev_id))
        worker = _DeviceActionWorker(dev_id, action, fn, parent=self)
        self._workers.append(worker)
        worker.completed.connect(self._on_device_action_done)
        worker.finished.connect(lambda w=worker: self._cleanup_worker(w))
        worker.start()

    def _cleanup_worker(self, worker: _DeviceActionWorker) -> None:
        if worker in self._workers:
            self._workers.remove(worker)
        worker.deleteLater()

    def _on_device_action_done(self, dev_id: str, action: str, result: object, error: str) -> None:
        if self._closing:
            return
        if error:
            text = self._redactor.redact_text(f"{action} denied/failed: {error}")
        else:
            text = self._redactor.redact_text(json.dumps(result, indent=2, ensure_ascii=False))
        self._last_results[dev_id] = text
        if action == "probe" and not error and isinstance(result, dict):
            self._dispatch_device_hook(
                device_id=dev_id,
                os_type=str(result.get("detected_os") or ""),
                state="probed",
            )
            self.toast_requested.emit(
                tr("devices.toast.probed", name=dev_id, os=str(result.get("detected_os") or "unknown"))
            )
            self.refresh_all()
        elif action == "health":
            self._dispatch_device_hook(
                device_id=dev_id,
                state="error" if error else "online",
            )
            if self._selected_id() == dev_id:
                self._refresh_details()
        elif self._selected_id() == dev_id:
            self._refresh_details()
        if self._selected_id() == dev_id:
            self.output_view.setPlainText(text)

    def _check_device_health(self, dev_id: str) -> None:
        self._run_device_action(dev_id, "health", lambda d=dev_id: self.manager.device_health(d))

    def check_selected_health(self) -> None:
        dev_id = self._selected_id()
        if dev_id:
            self._check_device_health(dev_id)

    def _probe_device_capabilities(self, dev_id: str) -> None:
        self._run_device_action(dev_id, "probe", lambda d=dev_id: self.manager.probe_capabilities(d))

    def probe_selected_capabilities(self) -> None:
        dev_id = self._selected_id()
        if dev_id:
            self._probe_device_capabilities(dev_id)

    def _fetch_device_metrics(self, dev_id: str) -> None:
        self._run_device_action(dev_id, "metrics", lambda d=dev_id: self.manager.remote_metrics(d))

    def fetch_selected_metrics(self) -> None:
        dev_id = self._selected_id()
        if dev_id:
            self._fetch_device_metrics(dev_id)

    def _fetch_device_services(self, dev_id: str) -> None:
        self._run_device_action(dev_id, "services", lambda d=dev_id: self.manager.remote_service_list(d))

    def fetch_selected_services(self) -> None:
        dev_id = self._selected_id()
        if dev_id:
            self._fetch_device_services(dev_id)

    def _delete_device(self, dev_id: str) -> None:
        prof = self.store.get(dev_id)
        self.store.remove(dev_id)
        self._last_results.pop(dev_id, None)
        self._dispatch_device_hook(
            device_id=dev_id,
            name=prof.name if prof is not None else "",
            os_type=prof.os_type if prof is not None else "",
            state="removed",
        )
        self.toast_requested.emit(tr("devices.toast.deleted", name=dev_id))
        self.refresh_all()

    def sync_extension_integrations(self, ext_manager: Any) -> None:
        self._ext_manager = ext_manager

    def _dispatch_device_hook(
        self,
        *,
        device_id: str,
        name: str = "",
        os_type: str = "",
        state: str = "",
    ) -> None:
        if self._ext_manager is None:
            return
        prof = self.store.get(device_id) if (not name or not os_type) else None
        try:
            self._ext_manager.dispatch_hook(
                "device.state_changed",
                {
                    "device_id": device_id,
                    "name": name or (prof.name if prof is not None else device_id),
                    "os_type": os_type or (prof.os_type if prof is not None else ""),
                    "state": state,
                },
            )
        except Exception:  # noqa: BLE001
            pass

    def delete_selected(self) -> None:
        dev_id = self._selected_id()
        if dev_id:
            self._delete_device(dev_id)

    def wait_for_pending_actions(self, timeout_ms: int = 5000) -> bool:
        """Pump events cleanly until all background SSH workers finish."""
        import time

        deadline = time.monotonic() + (max(50, timeout_ms) / 1000.0)
        while self._workers and time.monotonic() < deadline:
            QApplication.processEvents()
            for worker in list(self._workers):
                if worker.isRunning():
                    worker.wait(25)
                QApplication.processEvents()
        return not self._workers

    def shutdown(self) -> None:
        self._closing = True
        for worker in list(self._workers):
            if worker.isRunning():
                worker.wait(2000)
        self._workers.clear()
        self.manager.close()

    def retranslate(self) -> None:
        self.set_header(tr("devices.title"), tr("devices.lead"))
        self.guide_btn.setText(tr("management.guide.open"))
        self.search_input.setPlaceholderText(tr("devices.search"))
        self.add_btn.setText(tr("devices.btn.add"))
        self.refresh_btn.setText(tr("devices.btn.refresh"))
        self.probe_btn.setText(tr("devices.btn.probe"))
        self.corrupt_banner.setText(tr("devices.corrupt_banner"))
        self._table_hdr.set_texts(tr("devices.table.title"))
        self._output_hdr.set_texts(tr("devices.details.output"))
        self.empty_state.set_content(tr("devices.empty.title"), tr("devices.empty.desc"))
        self.table.setHorizontalHeaderLabels([
            tr("devices.col.id"),
            tr("devices.col.name"),
            tr("devices.col.host"),
            tr("devices.col.group"),
            tr("devices.col.auth"),
            tr("devices.col.perms"),
            tr("reference.status"),
            "",
        ])
        self.detail_tabs.retranslate()
        self.refresh_all()
