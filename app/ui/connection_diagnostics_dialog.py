"""Non-blocking connection diagnostics dialog with redacted report export."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from PyQt6.QtCore import QThread, Qt, pyqtSignal
from PyQt6.QtGui import QGuiApplication
from PyQt6.QtWidgets import (
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app import __version__
from app.core.diagnostics import (
    ProbeResult,
    build_diagnostic_report,
    export_diagnostic_report,
    probe_connection,
)
from app.core.redaction import SecretRedactor
from app.paths import user_data_dir
from app.ui import icons, theme
from app.ui.components.modal_shell import ModalFooter, ModalHeaderBar, ModalNotice
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.i18n import tr


# The probe API returns human-readable labels, not localized role IDs. Preserve
# raw results in the log and export, including any future/unknown checks.
_CHECK_ROLES = {
    "Локальный сервер": "local",
    "Публичный HTTPS": "public",
    "OAuth discovery": "oauth",
    "MCP initialize (локально)": "mcp",
    "Конфигурация": "config",
}


class DiagnosticWorker(QThread):
    results_ready = pyqtSignal(object)
    provider_result_ready = pyqtSignal(object)

    def __init__(
        self,
        public_url: str,
        local_port: int,
        health_path: str,
        owner_token: str,
        parent: QWidget | None = None,
        *,
        provider_probe_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(parent)
        self.public_url = public_url
        self.local_port = local_port
        self.health_path = health_path
        self.owner_token = owner_token
        self.provider_probe_fn = provider_probe_fn

    def run(self) -> None:
        try:
            results = probe_connection(
                self.public_url,
                self.local_port,
                self.health_path,
                self.owner_token,
            )
        except Exception as error:
            results = [
                ProbeResult(
                    tr("diag.title"),
                    False,
                    f"{type(error).__name__}",
                )
            ]
        finally:
            self.owner_token = ""

        provider_payload: dict[str, Any] | None = None
        if self.provider_probe_fn is not None:
            try:
                raw_supp = self.provider_probe_fn()
                if isinstance(raw_supp, dict):
                    provider_payload = raw_supp
            except Exception as exc:  # noqa: BLE001
                provider_payload = {
                    "source": "core",
                    "fallback_reason": str(exc) or type(exc).__name__,
                }
        self.provider_result_ready.emit(provider_payload)
        self.results_ready.emit(results)


class ConnectionDiagnosticsDialog(SilentDialog):
    def __init__(
        self,
        public_url: str,
        port: int,
        health_path: str,
        owner_token: str,
        parent: QWidget | None = None,
        *,
        tunnel_mode: str = "",
        tunnel_protocol: str = "",
        recent_logs: tuple[str, ...] = (),
        provider_probe_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("diag.title"))
        self.setMinimumWidth(min(520, self.content_bounds().width()))
        self._worker: DiagnosticWorker | None = None
        self._params = (public_url, port, health_path)
        self._initial_token = owner_token
        self._results: list[ProbeResult] = []
        self._provider_result: dict[str, Any] | None = None
        self._provider_probe_fn = provider_probe_fn
        self._tunnel_mode = tunnel_mode
        self._tunnel_protocol = tunnel_protocol
        self._recent_logs = list(recent_logs)
        self._secrets_for_redaction = [owner_token] if owner_token else []
        self._redactor = SecretRedactor(self._secrets_for_redaction)

        self._started = False
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)
        large = theme.manager().ui_font_size >= 16
        self.resize(732 if large else 680, 500 if large else 448)
        self.header_bar = ModalHeaderBar(icon_name="", title=tr("diag.header"), parent=self)
        self.address = QLineEdit(self._display_address(public_url, port))
        self.address.setObjectName("DiagnosticAddress")
        self.address.setReadOnly(True)
        self.address.setCursorPosition(0)
        self.address.setAccessibleName(tr("diag.endpoint"))
        self.address.setPlaceholderText(tr("diag.config_error"))
        self.address.setMinimumWidth(min(350, max(
            220, self.address.fontMetrics().horizontalAdvance(self.address.text()) + 20,
        )))
        self.copy_button = QPushButton()
        self.copy_button.setObjectName("ModalGhostBtn")
        self.copy_button.setAutoDefault(True)
        self.copy_button.setIcon(icons.vector_icon("copy", theme.TEXT_MUTED, 16))
        self.copy_button.setAccessibleName(tr("diag.copy_url"))
        self.copy_button.setToolTip(tr("diag.copy_url"))
        self.copy_button.setEnabled(bool(self.address.text()))
        self.copy_button.clicked.connect(self._copy_url)
        self.header_bar.subtitle_row.addWidget(self.address)
        self.header_bar.subtitle_row.addWidget(self.copy_button)
        self.header_bar.subtitle_row.addStretch(1)
        root.addWidget(self.header_bar)

        self.notice = ModalNotice(self)
        self.notice.set_content(tr("diag.running_short"), tr("diag.running_detail"), variant="neutral")
        root.addWidget(self.notice)
        self.stack = QStackedWidget(self)
        self.checks = QFrame()
        self.checks.setObjectName("DiagnosticPanel")
        self.checks.setAccessibleName(tr("diag.results"))
        self.grid = QGridLayout(self.checks)
        self.grid.setContentsMargins(14, 2, 14, 2)
        self.grid.setHorizontalSpacing(12)
        self.grid.setVerticalSpacing(0)
        self.grid.setColumnStretch(1, 1)
        self.grid.setColumnStretch(2, 1)
        self.placeholder = QLabel(tr("diag.placeholder"))
        self.placeholder.setObjectName("ModalMutedNote")
        self.placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.grid.addWidget(self.placeholder, 0, 0, 1, 3)
        self.stack.addWidget(self.scroll_body(self.checks))

        self.details = QPlainTextEdit(self)
        self.details.setAccessibleName(tr("diag.details_log"))
        self.details.setObjectName("ConsoleLog")
        self.details.setReadOnly(True)
        self.details.setTabChangesFocus(True)
        self.stack.addWidget(self.details)
        root.addWidget(self.stack, 1)

        privacy = QHBoxLayout()
        self.shield = QLabel()
        privacy.addWidget(self.shield)
        token_note = QLabel(tr("diag.protected"))
        token_note.setObjectName("ModalMutedNote")
        token_note.setWordWrap(True)
        privacy.addWidget(token_note, 1)
        root.addLayout(privacy)

        self.footer = ModalFooter(
            cancel_text=tr("diag.btn_save"), primary_text=tr("diag.btn_close"), parent=self,
        )
        self.log_button = QPushButton(tr("diag.open_log"), self.footer)
        self.log_button.setObjectName("ModalGhostBtn")
        self.log_button.setAutoDefault(True)
        self.log_button.setCheckable(True)
        self.log_button.setEnabled(False)
        self.log_button.toggled.connect(self._show_log)
        self.footer.left_slot.addWidget(self.log_button)
        self.save_report_button = self.footer.cancel_btn
        self.save_report_button.clicked.connect(self.save_report)
        self.close_button = self.footer.primary_btn
        self.close_button.setMinimumWidth(104)
        self.close_button.clicked.connect(self.accept)
        root.addWidget(self.footer)
        self.setTabOrder(self.copy_button, self.details)
        self.setTabOrder(self.details, self.log_button)
        self.setTabOrder(self.log_button, self.save_report_button)
        theme.manager().theme_changed.connect(self._refresh_icons)
        self._refresh_icons()
        self.start_checks()

    def _display_address(self, url: str, port: int) -> str:
        if not url:
            return f"http://127.0.0.1:{port}"
        try:
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                return ""
            clean = parts._replace(netloc=parts.netloc.rsplit("@", 1)[-1], query="", fragment="")
            return self._redactor.redact_text(clean.geturl())
        except ValueError:
            return ""

    def _copy_url(self) -> None:
        clipboard = QGuiApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(self.address.text())

    def _refresh_icons(self) -> None:
        self.shield.setPixmap(icons.vector_icon("shield_check", theme.TEXT_MUTED, 16).pixmap(16, 16))
        self.copy_button.setIcon(icons.vector_icon("copy", theme.TEXT_MUTED, 16))
        self.log_button.setIcon(icons.vector_icon(
            "chevron-left" if self.log_button.isChecked() else "logs", theme.TEXT_MUTED, 16,
        ))
        for mark in self.checks.findChildren(QLabel, "DiagnosticMark"):
            passed = mark.property("passed")
            icon = icons.vector_icon("check_circle" if passed else "warning", theme.OK if passed else theme.ERR, 19)
            mark.setPixmap(icon.pixmap(19, 19))

    def _show_log(self, visible: bool) -> None:
        self.stack.setCurrentIndex(int(visible))
        self.log_button.setText(tr("diag.back" if visible else "diag.open_log"))
        self._refresh_icons()
        if visible:
            self.details.setFocus()

    def start_checks(self) -> None:
        # The owner token is intentionally cleared immediately after this one run.
        if self._started:
            return
        self._started = True
        self.save_report_button.setEnabled(False)
        self.close_button.setEnabled(False)
        self.details.clear()
        self._provider_result = None
        self._worker = DiagnosticWorker(
            *self._params,
            self._initial_token,
            self,
            provider_probe_fn=self._provider_probe_fn,
        )
        self._initial_token = ""
        self._worker.provider_result_ready.connect(self._store_provider_result)
        self._worker.results_ready.connect(self._display_results)
        self._worker.finished.connect(self._finish)
        self._worker.start()

    def _store_provider_result(self, payload: object) -> None:
        self._provider_result = dict(payload) if isinstance(payload, dict) else None

    def _add_row(self, index: int, item: ProbeResult) -> None:
        row = 2 * index
        if index:
            line = QFrame()
            line.setObjectName("DiagnosticDivider")
            line.setFixedHeight(1)
            self.grid.addWidget(line, row - 1, 0, 1, 3)
        mark = QLabel()
        mark.setObjectName("DiagnosticMark")
        mark.setProperty("passed", item.passed)
        mark.setFixedSize(20, 20)
        self.grid.addWidget(mark, row, 0)

        kind = _CHECK_ROLES.get(item.label)
        name = tr(f"diag.{kind}") if kind else self._redactor.redact_text(item.label)
        value = self._redactor.redact_text(item.message)
        state = tr("diag.ok_state" if item.passed else "diag.error_state")
        if item.passed and value == "HTTP 200, status=ok":
            value = "HTTP 200"
        elif item.passed and kind == "oauth":
            value = tr("diag.checked")
        elif item.passed and kind == "mcp":
            value = value.removeprefix("MCP initialize: ")
        if not value or len(value) > 46 or "\n" in value:
            value = state
        title = QLabel(name)
        title.setObjectName("DiagnosticCheck")
        result = QLabel(value)
        result.setObjectName("DiagnosticValue" if item.passed else "DiagnosticError")
        result.setAccessibleName(f"{name}: {state} · {value}")
        result.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        for column, label in enumerate((title, result), 1):
            label.setTextFormat(Qt.TextFormat.PlainText)
            label.setWordWrap(True)
            label.setMinimumHeight(36)
            self.grid.addWidget(label, row, column)
        self.grid.setRowStretch(row, 1)

    def _summarize(self, results: list[ProbeResult], provider_warning: bool) -> None:
        failed = [item for item in results if not item.passed]
        passed = len(results) - len(failed)
        count = tr("diag.passed", passed=passed, total=len(results)) if results else ""
        heading = tr("diag.empty")
        detail = tr("diag.fallback")
        if not results:
            self.placeholder.setText(heading)
        elif not failed:
            heading = tr("diag.pass")
            if provider_warning:
                detail = tr("diag.supplement_issue")
            elif self._provider_result and self._provider_result.get("checks"):
                detail = tr("diag.supplement")
            else:
                detail = tr("diag.running_detail")
        else:
            kind = _CHECK_ROLES.get(failed[0].label)
            heading = tr("diag.issue", count=len(failed))
            if kind and len(failed) == 1:
                heading = tr(f"diag.{kind}_error")
            if kind in ("public", "local"):
                detail = tr(f"diag.{kind}_step")
            if kind == "public" and len(failed) == 1 and failed[0].message.startswith("HTTP 5"):
                heading = tr("diag.public_down")
        variant = "ok" if results and not failed and not provider_warning else "warn"
        self.notice.set_content(heading, detail, variant=variant, count=count)

    def _display_results(self, results: list[ProbeResult]) -> None:
        self._results = list(results)
        self.placeholder.setVisible(not results)
        lines: list[str] = []
        for index, item in enumerate(results):
            self._add_row(index, item)
            marker = "✓" if item.passed else "✖"
            lines.append(f"{marker} {item.label}: {item.message}")
        if any(not item.passed and _CHECK_ROLES.get(item.label) == "public" for item in results):
            lines.append("\n" + tr("diag.hint_public_fail"))
        provider_warning = False
        supp = self._provider_result
        if isinstance(supp, dict):
            source = str(supp.get("source") or "core")
            checks = supp.get("checks")
            if source != "core" and isinstance(checks, list) and checks:
                prov_title = str(supp.get("provider_title") or source)
                lines.append("\n" + tr("diag.provider_section", provider=prov_title))
                if supp.get("summary"):
                    lines.append(f"  {supp['summary']}")
                for chk in checks:
                    if isinstance(chk, dict):
                        provider_warning |= not bool(chk.get("ok"))
                        c_mark = "✓" if chk.get("ok") else "✖"
                        lines.append(f"{c_mark} {chk.get('name', '')}: {chk.get('detail', '')}")
            elif source == "core" and supp.get("fallback_reason"):
                provider_warning = True
                lines.append("\n" + tr("diag.provider_fallback", reason=str(supp["fallback_reason"])))

        if self._recent_logs:
            lines.extend(("", tr("diag.details_log"), *self._recent_logs[-40:]))
        if not results:
            lines.insert(0, tr("diag.empty"))
        self._summarize(results, provider_warning)
        self._refresh_icons()
        self.log_button.setEnabled(True)

        # A single plain-text document keeps the first check in view, preserves
        # selection/copy, and never treats provider text as rich content.
        self.details.setPlainText(self._redactor.redact_text("\n".join(lines)))

    def _finish(self) -> None:
        worker = self._worker
        self._worker = None
        if worker is not None:
            worker.deleteLater()
        self.save_report_button.setEnabled(bool(self._results))
        self.close_button.setEnabled(True)

    def save_report(self) -> None:
        default_path = str(user_data_dir() / "diagnostic-report.json")
        dest, _ = QFileDialog.getSaveFileName(
            self,
            tr("diag.save_title"),
            default_path,
            "JSON (*.json)",
        )
        if not dest:
            return
        public_url, port, health_path = self._params
        report = build_diagnostic_report(
            app_version=__version__,
            public_url=public_url,
            local_port=port,
            health_path=health_path,
            tunnel_mode=self._tunnel_mode,
            tunnel_protocol=self._tunnel_protocol,
            probe_results=self._results,
            recent_logs=self._recent_logs,
            secrets_to_redact=self._secrets_for_redaction,
            extension_diagnostics=self._provider_result,
        )
        try:
            export_diagnostic_report(Path(dest), report)
        except OSError as exc:
            SilentMessageBox.warning(
                self, tr("diag.title"), tr("diag.save_error", err=type(exc).__name__)
            )
            return
        SilentMessageBox.information(
            self,
            tr("diag.title"),
            tr("diag.save_ok"),
        )

    def reject(self) -> None:
        if self._worker is not None:
            self.notice.detail_label.setText(tr("diag.wait_close"))
            return
        super().reject()

    def accept(self) -> None:
        if self._worker is not None:
            self.notice.detail_label.setText(tr("diag.wait_close"))
            return
        super().accept()

    def closeEvent(self, event) -> None:  # noqa: N802
        if self._worker is not None:
            event.ignore()
            self.notice.detail_label.setText(tr("diag.wait_close"))
            return
        super().closeEvent(event)
