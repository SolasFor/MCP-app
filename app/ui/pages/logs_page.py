"""Logs page: compact LogViewerWidget plus existing Monitoring & Audit / Diagnostics export tab."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Callable

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.core.admin_client import AdminBackendUnavailableError, LocalAdminClient
from app.core.atomic_io import atomic_write_text
from app.core.redaction import SecretRedactor
from app.paths import automation_dir_path, user_data_dir
from app.ui import tokens
from app.ui.components.cards import Divider, Section
from app.ui.components.log_viewer import LogViewerWidget
from app.ui.components.management_layout import ManagementTabs, management_split
from app.ui.i18n import tr
from app.ui.pages.base import PageScaffold
from backend.automation.monitoring import (
    MetricsRegistry,
    collect_system_snapshot,
    export_redacted_diagnostics,
    filter_audit_entries,
)


class LogsPage(PageScaffold):
    """Application log viewer and compact loopback Monitoring/Diagnostics view."""

    status_message = pyqtSignal(str, str)

    def __init__(
        self,
        *,
        config_root: Path | None = None,
        automation_dir: Path | None = None,
        redactor: SecretRedactor | None = None,
        admin_client_provider: Callable[[], LocalAdminClient | None] | None = None,
        backend_running_checker: Callable[[], bool] | None = None,
        metrics_registry: MetricsRegistry | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(scroll=False, parent=parent)
        self.content.setContentsMargins(0, 4, 0, 14)
        self.content.setSpacing(10)
        self._config_root = Path(config_root) if config_root else user_data_dir()
        self._automation_dir = (
            Path(automation_dir) if automation_dir else automation_dir_path(self._config_root)
        )
        self._redactor = redactor or SecretRedactor()
        self._admin_client_provider = admin_client_provider
        self._backend_running_checker = backend_running_checker
        self.metrics = metrics_registry or MetricsRegistry()

        self.tabs = ManagementTabs()
        self.viewer = LogViewerWidget()
        self.tabs.add_section(self.viewer, "logs.tab.live")
        self.tabs.add_section(self._build_monitoring_tab(), "automation.tab.monitoring")
        self.tabs.currentChanged.connect(self._on_tab_changed)
        self.content.addWidget(self.tabs, 1)

        self.retranslate()
        self.apply_theme()
        self.refresh_monitoring()

    def _build_monitoring_tab(self) -> QWidget:
        page = QWidget()
        col = QVBoxLayout(page)
        col.setContentsMargins(0, 10, 0, 0)
        col.setSpacing(10)

        self._admin_notice_lbl = QLabel()
        self._admin_notice_lbl.setWordWrap(True)
        self._admin_notice_lbl.setObjectName("Hint")
        col.addWidget(self._admin_notice_lbl)
        col.addWidget(Divider())

        controls = QHBoxLayout()
        controls.setSpacing(8)
        self.audit_filter_input = QLineEdit()
        self.audit_filter_input.setObjectName("UiInput")
        self.audit_filter_input.setClearButtonEnabled(True)
        self.audit_filter_input.textChanged.connect(self.refresh_monitoring)
        controls.addWidget(self.audit_filter_input, 1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(6)
        self.mon_refresh_btn = QPushButton()
        self.mon_refresh_btn.setObjectName("Ghost")
        self.mon_refresh_btn.clicked.connect(self.refresh_monitoring)
        self.mon_export_btn = QPushButton()
        self.mon_export_btn.setObjectName("Accent")
        self.mon_export_btn.clicked.connect(self._on_export_diagnostics_clicked)
        btn_row.addWidget(self.mon_refresh_btn)
        btn_row.addWidget(self.mon_export_btn)
        controls.addLayout(btn_row)
        col.addLayout(controls)

        snap_sec = Section(spacing=6)
        self._snap_hdr = snap_sec.header
        self.metrics_view = QPlainTextEdit()
        self.metrics_view.setObjectName("ConsoleLog")
        self.metrics_view.setReadOnly(True)
        snap_sec.body.addWidget(self.metrics_view, 1)

        audit_sec = Section(spacing=6)
        self._audit_hdr = audit_sec.header
        self.audit_view = QPlainTextEdit()
        self.audit_view.setObjectName("ConsoleLog")
        self.audit_view.setReadOnly(True)
        audit_sec.body.addWidget(self.audit_view, 1)

        col.addWidget(management_split(snap_sec, audit_sec), 1)
        return page

    def _on_tab_changed(self, idx: int) -> None:
        if idx == 1:
            self.refresh_monitoring()

    def _get_admin_client(self) -> LocalAdminClient | None:
        if self._backend_running_checker is not None and not self._backend_running_checker():
            return None
        if self._admin_client_provider is None:
            return None
        return self._admin_client_provider()

    def _read_audit_lines(self) -> list[str]:
        candidates = (
            self._config_root / "server" / "mcp_audit.log",
            self._config_root / "mcp_audit.log",
        )
        for p in candidates:
            if p.is_file():
                try:
                    return p.read_text(encoding="utf-8", errors="replace").splitlines()[-500:]
                except OSError:
                    pass
        return []

    def _collect_snapshot(self) -> dict[str, Any]:
        client = self._get_admin_client()
        if client is not None:
            try:
                return client.get_monitoring(timeout=3.0)
            except (AdminBackendUnavailableError, OSError, ValueError):
                pass
        return collect_system_snapshot(self.metrics)

    def refresh_monitoring(self) -> None:
        snap = self._collect_snapshot()
        rendered = json.dumps(snap, indent=2, ensure_ascii=False)
        self.metrics_view.setPlainText(self._redactor.redact_text(rendered))
        filtered = filter_audit_entries(
            self._read_audit_lines(),
            query=self.audit_filter_input.text().strip(),
            limit=100,
        )
        if filtered:
            cleaned = "\n".join(self._redactor.redact_text(line) for line in filtered)
            self.audit_view.setPlainText(cleaned)
        else:
            self.audit_view.setPlainText(tr("automation.mon.no_audit"))

    def export_diagnostics(self, dest_path: Path | None = None) -> str:
        snap = self._collect_snapshot()
        bundle = export_redacted_diagnostics(
            snap,
            audit_lines=self._read_audit_lines(),
            redactor=self._redactor,
        )
        out = (
            Path(dest_path)
            if dest_path is not None
            else (self._automation_dir / f"diagnostics-{int(time.time())}.json")
        )
        atomic_write_text(out, bundle, encoding="utf-8", restrict_acl=True)
        if dest_path is None:
            self.metrics_view.setPlainText(bundle)
        self.status_message.emit(tr("automation.toast.diag_exported", path=str(out)), "ok")
        return bundle

    def _on_export_diagnostics_clicked(self) -> None:
        dest, _ = QFileDialog.getSaveFileName(
            self,
            tr("automation.mon.export"),
            str(self._automation_dir / f"diagnostics-{int(time.time())}.json"),
            "JSON (*.json)",
        )
        if not dest:
            return
        try:
            self.export_diagnostics(Path(dest))
        except Exception as exc:  # noqa: BLE001
            err = self._redactor.redact_text(str(exc)) or type(exc).__name__
            self.status_message.emit(err, "error")

    def retranslate(self) -> None:
        self.set_header(tr("logs.title"), "")
        self.viewer.retranslate()
        self.tabs.retranslate()
        self._admin_notice_lbl.setText(tr("automation.mon.admin_notice"))
        self.audit_filter_input.setPlaceholderText(tr("automation.mon.audit_filter"))
        self.mon_refresh_btn.setText(tr("automation.mon.refresh"))
        self.mon_export_btn.setText(tr("automation.mon.export"))
        self._snap_hdr.set_texts(tr("automation.mon.snapshot_title"))
        self._audit_hdr.set_texts(tr("automation.mon.audit_title"))

    def apply_theme(self) -> None:
        self.viewer.apply_theme()
        mono = tokens.FONT_MONO
        for view in (self.metrics_view, self.audit_view):
            view.setStyleSheet(f"font-family: {mono}; font-size: 11px;")
