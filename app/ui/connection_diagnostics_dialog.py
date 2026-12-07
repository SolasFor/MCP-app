"""Non-blocking connection diagnostics dialog with redacted report export."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from PyQt6.QtCore import QThread, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QFileDialog,
    QLabel,
    QPushButton,
    QTextEdit,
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
from app.paths import user_data_dir
from app.ui.components.cards import Divider
from app.ui.components.modal_shell import CollapsibleSection, ModalFooter, ModalHeaderBar
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.i18n import tr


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
        self.setMinimumWidth(520)
        self.resize(660, 480)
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

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 14)
        root.setSpacing(12)

        self.header_bar = ModalHeaderBar(
            icon_name="connections",
            title=tr("diag.header"),
            subtitle=public_url or f"http://127.0.0.1:{port}",
            parent=self,
        )
        root.addWidget(self.header_bar)
        root.addWidget(Divider(self))

        summary = QLabel(tr("diag.summary"), self)
        summary.setObjectName("ModalMutedNote")
        summary.setTextFormat(Qt.TextFormat.PlainText)
        summary.setWordWrap(True)
        root.addWidget(summary)

        self.details = QTextEdit(self)
        self.details.setObjectName("ConsoleLog")
        self.details.setReadOnly(True)
        self.details.setPlaceholderText(tr("diag.placeholder"))
        root.addWidget(self.details, 1)

        self.status = QLabel("", self)
        self.status.setObjectName("Hint")
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        root.addWidget(self.status)

        if self._recent_logs:
            self.recent_section = CollapsibleSection(tr("diag.details_log"), expanded=False, parent=self)
            recent_view = QTextEdit(self.recent_section)
            recent_view.setObjectName("ConsoleLog")
            recent_view.setReadOnly(True)
            recent_view.setMaximumHeight(110)
            recent_view.setPlainText("\n".join(self._recent_logs[-40:]))
            self.recent_section.content_layout.addWidget(recent_view)
            root.addWidget(self.recent_section)

        self.footer = ModalFooter(
            cancel_text=tr("diag.btn_close"),
            primary_text=tr("diag.btn_run"),
            parent=self,
        )
        self.save_report_button = QPushButton(tr("diag.btn_save"), self.footer)
        self.save_report_button.setObjectName("ModalSecondary")
        self.save_report_button.setAutoDefault(False)
        self.save_report_button.setMinimumHeight(34)
        self.save_report_button.setEnabled(False)
        self.save_report_button.clicked.connect(self.save_report)
        self.footer.left_slot.addWidget(self.save_report_button)

        self.close_button = self.footer.cancel_btn
        self.start_button = self.footer.primary_btn
        self.close_button.clicked.connect(self.accept)
        self.start_button.clicked.connect(self.start_checks)
        root.addWidget(self.footer)

        self.start_checks()

    def start_checks(self) -> None:
        if self._worker is not None:
            return
        self.start_button.setEnabled(False)
        self.save_report_button.setEnabled(False)
        self.close_button.setEnabled(False)
        self.status.setText(tr("diag.running"))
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

    def _display_results(self, results: list[ProbeResult]) -> None:
        self._results = list(results)
        for item in results:
            marker = "✓" if item.passed else "✖"
            self.details.append(f"{marker} {item.label}: {item.message}")
        passed = sum(item.passed for item in results)
        self.status.setText(tr("diag.passed", passed=passed, total=len(results)))
        self.header_bar.set_content(
            badge_text=f"{passed}/{len(results)}",
            badge_variant="ok" if passed == len(results) else "warn",
        )
        if passed != len(results):
            self.details.append("\n" + tr("diag.hint_public_fail"))
        supp = self._provider_result
        if isinstance(supp, dict):
            source = str(supp.get("source") or "core")
            checks = supp.get("checks")
            if source != "core" and isinstance(checks, list) and checks:
                prov_title = str(supp.get("provider_title") or source)
                self.details.append("\n" + tr("diag.provider_section", provider=prov_title))
                if supp.get("summary"):
                    self.details.append(f"  {supp['summary']}")
                for chk in checks:
                    if isinstance(chk, dict):
                        c_mark = "✓" if chk.get("ok") else "✖"
                        self.details.append(f"{c_mark} {chk.get('name', '')}: {chk.get('detail', '')}")
            elif source == "core" and supp.get("fallback_reason"):
                self.details.append("\n" + tr("diag.provider_fallback", reason=str(supp["fallback_reason"])))

    def _finish(self) -> None:
        worker = self._worker
        self._worker = None
        if worker is not None:
            worker.deleteLater()
        self.start_button.setEnabled(False)  # session token intentionally erased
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
            self.status.setText(tr("diag.wait_close"))
            return
        super().reject()

    def accept(self) -> None:
        if self._worker is not None:
            self.status.setText(tr("diag.wait_close"))
            return
        super().accept()

    def closeEvent(self, event) -> None:  # noqa: N802
        if self._worker is not None:
            event.ignore()
            self.status.setText(tr("diag.wait_close"))
            return
        super().closeEvent(event)
