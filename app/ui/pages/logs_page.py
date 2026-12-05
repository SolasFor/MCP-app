"""Logs page: existing application log viewer and read-only redacted audit."""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtWidgets import (
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.core.admin_client import LocalAdminClient
from app.core.redaction import SecretRedactor
from app.paths import user_data_dir
from app.ui import theme
from app.ui.components.cards import Section
from app.ui.components.log_viewer import LogViewerWidget
from app.ui.components.management_layout import ManagementTabs
from app.ui.i18n import tr
from app.ui.pages.base import PageScaffold
from backend.automation.monitoring import (
    MetricsRegistry,
    filter_audit_entries,
)


class LogsPage(PageScaffold):
    """Application log viewer and read-only audit."""

    status_message = pyqtSignal(str, str)

    def __init__(
        self,
        *,
        config_root: Path | None = None,
        automation_dir: Path | None = None,
        logs_dir: Path | None = None,
        redactor: SecretRedactor | None = None,
        admin_client_provider: Callable[[], LocalAdminClient | None] | None = None,
        backend_running_checker: Callable[[], bool] | None = None,
        metrics_registry: MetricsRegistry | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(scroll=False, parent=parent)
        self.content.setContentsMargins(0, 20, 0, 18)
        self.content.setSpacing(10)
        self._config_root = Path(config_root) if config_root else user_data_dir()
        self._logs_dir = Path(logs_dir) if logs_dir is not None else self._config_root / "logs"
        self._redactor = redactor or SecretRedactor()
        self.tabs = ManagementTabs()
        self.tabs.setObjectName("ReferenceLogTabs")
        self.viewer = LogViewerWidget()
        self.header_actions.addWidget(self.viewer.clear_btn)
        self.viewer.clear_btn.setFixedHeight(34)
        self.viewer.audit_requested.connect(lambda: self.tabs.setCurrentIndex(1))
        self.tabs.add_section(self.viewer, "logs.tab.live")
        self.tabs.add_section(self._build_audit_tab(), "logs.tab.audit")
        self.tabs.tabBar().hide()
        self.tabs.currentChanged.connect(self._on_tab_changed)
        self.content.addWidget(self.tabs, 1)

        self.retranslate()
        self.apply_theme()
        self.refresh_audit()

    def _build_audit_tab(self) -> QWidget:
        page = QWidget()
        col = QVBoxLayout(page)
        col.setContentsMargins(0, 10, 0, 0)
        col.setSpacing(10)

        controls = QHBoxLayout()
        controls.setSpacing(8)
        self.back_to_logs_btn = QPushButton()
        self.back_to_logs_btn.clicked.connect(lambda: self.tabs.setCurrentIndex(0))
        controls.addWidget(self.back_to_logs_btn)
        self.audit_filter_input = QLineEdit()
        self.audit_filter_input.setObjectName("UiInput")
        self.audit_filter_input.setClearButtonEnabled(True)
        self.audit_filter_input.textChanged.connect(self.refresh_audit)
        controls.addWidget(self.audit_filter_input, 1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(6)
        self.mon_refresh_btn = QPushButton()
        self.mon_refresh_btn.setObjectName("Ghost")
        self.mon_refresh_btn.clicked.connect(self.refresh_audit)
        btn_row.addWidget(self.mon_refresh_btn)
        controls.addLayout(btn_row)
        col.addLayout(controls)

        audit_sec = Section(spacing=6)
        self._audit_hdr = audit_sec.header
        self.audit_view = QPlainTextEdit()
        self.audit_view.setObjectName("ConsoleLog")
        self.audit_view.setReadOnly(True)
        audit_sec.body.addWidget(self.audit_view, 1)

        col.addWidget(audit_sec, 1)
        return page

    def _on_tab_changed(self, idx: int) -> None:
        self.viewer.clear_btn.setVisible(idx == 0)
        if idx == 1:
            self.refresh_audit()


    def _read_audit_lines(self) -> list[str]:
        candidates = (
            self._logs_dir / "mcp_audit.log",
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


    def refresh_audit(self) -> None:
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



    def retranslate(self) -> None:
        self.set_header(tr("logs.title"), tr("logs.reference.lead"))
        self.viewer.retranslate()
        self.tabs.retranslate()
        self.back_to_logs_btn.setText(tr("logs.tab.live"))
        self.audit_filter_input.setPlaceholderText(tr("automation.mon.audit_filter"))
        self.mon_refresh_btn.setText(tr("automation.mon.refresh"))
        self._audit_hdr.set_texts(tr("automation.mon.audit_title"))

    def apply_theme(self) -> None:
        self.viewer.apply_theme()
        mono = theme.FONT_MONO
        mono_px = max(9, theme.manager().ui_font_size - 2)
        for view in (self.audit_view,):
            view.setStyleSheet(f"font-family: {mono}; font-size: {mono_px}px;")
