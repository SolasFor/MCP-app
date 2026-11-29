"""Reusable automation UI helpers: local fail-closed Playground runner and ScheduleDialog."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from PyQt6.QtWidgets import (
    QCheckBox,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.redaction import SecretRedactor
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.safe_spin import SafeSpinBox
from app.ui.components.silent_dialog import SilentDialog
from app.ui.i18n import tr
from backend.automation.scheduler import ScheduleSpec
from backend.tool_registry import DEFAULT_REGISTRY

_PROFILE_RANK = {"safe": 0, "allowlist": 1, "full": 2}


def _playground_server_info(
    _arguments: dict[str, Any], profile: str, _config_root: Path, _redactor: SecretRedactor
) -> dict[str, Any]:
    return {
        "allowed": True,
        "live_execution": True,
        "profile": profile,
        "tool_name": "server_info",
        "is_error": False,
        "content": [{"type": "text", "text": "MCP app ready; transport=streamable-http"}],
        "structured": {"status": "ready", "profile": profile},
    }


def _playground_device_list(
    _arguments: dict[str, Any], profile: str, config_root: Path, redactor: SecretRedactor
) -> dict[str, Any]:
    from backend.remote.manager import RemoteManager
    from backend.remote.store import DeviceStore

    mgr = RemoteManager(DeviceStore(config_root / "remote" / "devices.json"), redactor=redactor)
    data = mgr.list_devices(client_id="playground-preview", client_profile=profile, from_oauth=True)
    return {
        "allowed": True,
        "live_execution": True,
        "profile": profile,
        "tool_name": "device_list",
        "is_error": False,
        "structured": data,
    }


def _playground_workspace_list(
    _arguments: dict[str, Any], profile: str, config_root: Path, _redactor: SecretRedactor
) -> dict[str, Any]:
    from backend.workspaces.store import WorkspaceStore

    st = WorkspaceStore(config_root / "workspaces" / "workspaces.json")
    return {
        "allowed": True,
        "live_execution": True,
        "profile": profile,
        "tool_name": "workspace_list",
        "is_error": False,
        "structured": {"workspaces": [w.to_dict() for w in st.list_workspaces()]},
    }


def _playground_extension_list(
    _arguments: dict[str, Any], profile: str, config_root: Path, _redactor: SecretRedactor
) -> dict[str, Any]:
    from backend.extensions.store import ExtensionStore

    ext_st = ExtensionStore(config_root / "extensions")
    return {
        "allowed": True,
        "live_execution": True,
        "profile": profile,
        "tool_name": "extension_list",
        "is_error": False,
        "structured": {"extensions": [e.to_dict() for e in ext_st.list_records()]},
    }


def _playground_server_list(
    _arguments: dict[str, Any], profile: str, config_root: Path, _redactor: SecretRedactor
) -> dict[str, Any]:
    from backend.servers.store import ServerConfigStore

    srv_st = ServerConfigStore(config_root / "servers" / "managed_servers.json")
    return {
        "allowed": True,
        "live_execution": True,
        "profile": profile,
        "tool_name": "server_list",
        "is_error": False,
        "structured": {"servers": [s.to_dict() for s in srv_st.list_servers()]},
    }


_PLAYGROUND_HANDLERS: dict[
    str, Callable[[dict[str, Any], str, Path, SecretRedactor], dict[str, Any]]
] = {
    "server_info": _playground_server_info,
    "device_list": _playground_device_list,
    "workspace_list": _playground_workspace_list,
    "extension_list": _playground_extension_list,
    "server_list": _playground_server_list,
}


def run_local_playground_call(
    tool_name: str,
    arguments: dict[str, Any],
    profile: str,
    *,
    config_root: Path,
    redactor: SecretRedactor,
) -> dict[str, Any]:
    """Safely test-run read-only/local registry tools in Playground with fail-closed profile checks."""
    if profile not in _PROFILE_RANK:
        return {
            "allowed": False,
            "live_execution": True,
            "profile": profile,
            "tool_name": tool_name,
            "error": f"Unknown profile: {profile!r}",
        }
    spec = DEFAULT_REGISTRY._specs.get(tool_name)
    if spec is None:
        return {
            "allowed": False,
            "live_execution": True,
            "profile": profile,
            "tool_name": tool_name,
            "error": f"Unknown MCP tool: {tool_name!r}",
        }
    if _PROFILE_RANK[profile] < _PROFILE_RANK.get(spec.min_profile, 99):
        return {
            "allowed": False,
            "live_execution": True,
            "profile": profile,
            "tool_name": tool_name,
            "is_error": True,
            "error": (
                f"Denied: tool '{tool_name}' requires profile '{spec.min_profile}' "
                f"(selected: '{profile}')"
            ),
        }

    handler = _PLAYGROUND_HANDLERS.get(tool_name)
    if handler is not None:
        return handler(arguments, profile, config_root, redactor)
    return {
        "allowed": True,
        "live_execution": True,
        "profile": profile,
        "tool_name": tool_name,
        "is_error": False,
        "content": [
            {
                "type": "text",
                "text": (
                    f"Authorized under profile '{profile}' (min_profile='{spec.min_profile}'). "
                    f"Run MCP server via Start/headless for full live runtime execution of '{tool_name}'."
                ),
            }
        ],
        "arguments": dict(arguments),
    }


class ScheduleDialog(SilentDialog):
    """Modal editor for creating a ScheduleSpec."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("automation.dlg.title"))
        self.setMinimumWidth(480)
        self.saved_spec: ScheduleSpec | None = None

        layout = QVBoxLayout(self)
        form = QFormLayout()
        form.setSpacing(6)

        self.id_edit = QLineEdit()
        self.id_edit.setObjectName("UiInput")
        self.id_edit.setPlaceholderText("daily-health")
        self.name_edit = QLineEdit()
        self.name_edit.setObjectName("UiInput")
        self.trigger_combo = SafeComboBox()
        for kind in ("cron", "interval", "startup", "event"):
            self.trigger_combo.addItem(kind, kind)
        self.cron_edit = QLineEdit("*/5 * * * *")
        self.cron_edit.setObjectName("UiInput")
        self.interval_spin = SafeSpinBox()
        self.interval_spin.setRange(5, 86400)
        self.interval_spin.setValue(300)
        self.event_edit = QLineEdit()
        self.event_edit.setObjectName("UiInput")
        self.event_edit.setPlaceholderText("tunnel.started")
        self.tz_edit = QLineEdit("UTC")
        self.tz_edit.setObjectName("UiInput")
        self.tool_combo = SafeComboBox()
        for tname in sorted(DEFAULT_REGISTRY.registered_names()):
            self.tool_combo.addItem(tname, tname)
        self.args_edit = QLineEdit("{}")
        self.args_edit.setObjectName("UiInput")
        self.misfire_combo = SafeComboBox()
        for pol in ("skip", "coalesce", "run_once"):
            self.misfire_combo.addItem(pol, pol)
        self.conc_combo = SafeComboBox()
        for pol in ("forbid", "allow"):
            self.conc_combo.addItem(pol, pol)
        self.safe_retry_chk = QCheckBox(tr("automation.dlg.safe_retry"))
        self.retries_spin = SafeSpinBox()
        self.retries_spin.setRange(0, 3)

        form.addRow(tr("automation.dlg.id"), self.id_edit)
        form.addRow(tr("automation.dlg.name"), self.name_edit)
        form.addRow(tr("automation.dlg.trigger"), self.trigger_combo)
        form.addRow(tr("automation.dlg.cron"), self.cron_edit)
        form.addRow(tr("automation.dlg.interval"), self.interval_spin)
        form.addRow(tr("automation.dlg.event"), self.event_edit)
        form.addRow(tr("automation.dlg.tz"), self.tz_edit)
        form.addRow(tr("automation.dlg.tool"), self.tool_combo)
        form.addRow(tr("automation.dlg.args"), self.args_edit)
        form.addRow(tr("automation.dlg.misfire"), self.misfire_combo)
        form.addRow(tr("automation.dlg.concurrency"), self.conc_combo)
        form.addRow("", self.safe_retry_chk)
        form.addRow(tr("automation.dlg.retries"), self.retries_spin)
        layout.addLayout(form)

        self.err_lbl = QLabel()
        self.err_lbl.setObjectName("Error")
        self.err_lbl.setWordWrap(True)
        layout.addWidget(self.err_lbl)

        btns = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        btns.accepted.connect(self._accept)
        btns.rejected.connect(self.reject)
        layout.addWidget(btns)

    def _accept(self) -> None:
        try:
            args = json.loads(self.args_edit.text().strip() or "{}")
            if not isinstance(args, dict):
                raise ValueError("Arguments JSON must be an object")
            self.saved_spec = ScheduleSpec(
                schedule_id=self.id_edit.text().strip(),
                name=self.name_edit.text().strip() or self.id_edit.text().strip(),
                trigger_type=str(self.trigger_combo.currentData()),
                tool_name=str(self.tool_combo.currentData()),
                arguments=args,
                cron_expr=self.cron_edit.text().strip(),
                interval_seconds=int(self.interval_spin.value()),
                event_name=self.event_edit.text().strip(),
                timezone_name=self.tz_edit.text().strip() or "UTC",
                misfire_policy=str(self.misfire_combo.currentData()),
                concurrency_policy=str(self.conc_combo.currentData()),
                safe_retry=self.safe_retry_chk.isChecked(),
                max_retries=int(self.retries_spin.value()),
            )
            self.accept()
        except Exception as exc:  # noqa: BLE001
            self.err_lbl.setText(str(exc))
