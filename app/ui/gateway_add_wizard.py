"""Unified MCP Server Add & Import modal (Manual / From AI Clients / Import JSON) for MCP Gateway."""
from __future__ import annotations

import asyncio
import inspect
import json
import shlex
import threading
import uuid
import webbrowser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from PyQt6.QtCore import QSize, Qt, QThread, pyqtSignal
from PyQt6.QtGui import QCloseEvent
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app.core.redaction import SecretRedactor
from app.ui import icons, theme
from app.ui.components.modal_shell import (
    CollapsibleSection,
    ModalFooter,
    ModalSegmentBar,
    PasswordLineEdit,
    PathBrowseRow,
    StructuredKeyValueEditor,
    WrappedCheckBox,
    make_field_label,
)
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.safe_spin import SafeDoubleSpinBox
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.i18n import LANG_EN, i18n, tr
from backend.gateway.client_configs import (
    DetectedClientSource,
    ParsedImportCandidate,
    detect_ai_client_configs,
    parse_config_file,
    parse_config_text,
)
from backend.gateway.discovery import (
    RemoteProbeResult,
    SecretStoreOAuthTokenStorage,
    inspect_stdio_runtime,
    probe_remote_mcp_url,
    probe_stdio_mcp_server,
    run_upstream_oauth_flow,
)
from backend.gateway.models import (
    AUTH_BEARER,
    AUTH_HEADERS,
    AUTH_NONE,
    GATEWAY_POLICY_VERSION,
    ISOLATION_PER_CLIENT,
    ISOLATION_SHARED,
    SERVER_ID_RE,
    TRANSPORT_SSE,
    TRANSPORT_STDIO,
    TRANSPORT_STREAMABLE_HTTP,
    UpstreamServerProfile,
    normalize_server_id,
)
from backend.gateway.security import (
    DEDUP_EXACT,
    DEDUP_ID_CONFLICT,
    DEDUP_POTENTIAL,
    allocate_unique_server_id,
    classify_server_dedup,
    detect_untrusted_launcher,
    validate_upstream_url,
)
from backend.gateway.store import GatewayConfigConflictError, GatewayConfigStore

AUTH_UI_OAUTH = "oauth"


def _normalize_url_for_cred_binding(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        return ""
    parts = urlsplit(raw)
    if not parts.scheme or not parts.netloc:
        return raw.rstrip("/")
    path = parts.path.rstrip("/")
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{path}{query}"


class _CancelableAsyncWorker(QThread):
    """QThread running an asyncio coroutine with cooperative + event-loop task cancellation."""

    def __init__(self, coro_fn: Any, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._coro_fn = coro_fn
        self.cancel_event = threading.Event()
        self._state_lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task[Any] | None = None

    def request_cancel(self) -> None:
        self.cancel_event.set()
        with self._state_lock:
            loop = self._loop
            task = self._task
        if loop is not None and task is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(task.cancel)
            except RuntimeError:
                pass

    def _run_coro(self) -> Any:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            coro = self._coro_fn(self.cancel_event)
            with self._state_lock:
                self._loop = loop
                self._task = loop.create_task(coro)
            task = self._task
            return loop.run_until_complete(task)
        finally:
            try:
                pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
                for t in pending:
                    t.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            except Exception:  # noqa: BLE001
                pass
            with self._state_lock:
                self._loop = None
                self._task = None
            asyncio.set_event_loop(None)
            loop.close()


class _ProbeWorker(_CancelableAsyncWorker):
    finished_probe = pyqtSignal(object)

    def run(self) -> None:
        try:
            res = self._run_coro()
        except asyncio.CancelledError:
            return
        except Exception as exc:  # noqa: BLE001
            res = RemoteProbeResult(status="error", message=f"{type(exc).__name__}: {exc}")
        if not self.cancel_event.is_set():
            self.finished_probe.emit(res)


class _OAuthWorker(_CancelableAsyncWorker):
    finished_oauth = pyqtSignal(object)

    def run(self) -> None:
        try:
            out = self._run_coro()
        except asyncio.CancelledError:
            return
        except Exception as exc:  # noqa: BLE001
            out = (RemoteProbeResult(status="error", message=str(exc)), "")
        if not self.cancel_event.is_set():
            self.finished_oauth.emit(out)


def _parse_csv(raw: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def _split_args(raw: str) -> tuple[str, ...]:
    text = (raw or "").strip()
    if not text:
        return ()
    try:
        tokens = shlex.split(text, posix=False)
    except ValueError:
        tokens = text.split()
    cleaned: list[str] = []
    for tok in tokens:
        if len(tok) >= 2 and ((tok[0] == '"' and tok[-1] == '"') or (tok[0] == "'" and tok[-1] == "'")):
            cleaned.append(tok[1:-1])
        else:
            cleaned.append(tok)
    return tuple(cleaned)


class GatewayManualForm(QWidget):
    """Reusable manual/edit upstream MCP server form matching the agreed reference."""

    validity_changed = pyqtSignal()

    def __init__(
        self,
        store: GatewayConfigStore,
        *,
        existing: UpstreamServerProfile | None = None,
        is_new: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.store = store
        self._expected_stamp = self.store.expected_stamp()
        self._base = existing or UpstreamServerProfile(server_id="", name="")
        self._is_new = is_new
        self._id_manually_edited = not is_new or bool(self._base.server_id)
        has_existing_oauth = (
            not is_new
            and bool(self._base.auth_secret_ref)
            and self._base.auth_mode == AUTH_BEARER
            and (
                "_oauth_" in self._base.auth_secret_ref
                or self.store.secrets.get_secret("external_oauth", f"gateway_{self._base.server_id}_oauth_tokens")
                is not None
            )
        )
        self._has_existing_oauth = has_existing_oauth
        self._oauth_secret_ref = self._base.auth_secret_ref if has_existing_oauth else ""
        self._oauth_staging_id = ""
        self._oauth_staging_lock = threading.Lock()
        self._pending_oauth_staging_ids: set[str] = set()
        self._in_flight_oauth_staging_id = ""
        self._in_flight_oauth_sid = ""
        self._in_flight_oauth_url = ""
        self._oauth_bound_sid = self._base.server_id if has_existing_oauth else ""
        self._oauth_bound_url = (
            _normalize_url_for_cred_binding(self._base.url) if has_existing_oauth else ""
        )
        self._closing = False
        self._probe_generation = 0
        self._oauth_generation = 0
        self._probe_worker: _ProbeWorker | None = None
        self._oauth_worker: _OAuthWorker | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(10)

        # Name
        root.addWidget(make_field_label(tr("gateway.modal.name"), self))
        self.name_edit = QLineEdit(self._base.name, self)
        self.name_edit.setObjectName("ModalInput")
        self.name_edit.setPlaceholderText("Remote MCP")
        self.name_edit.textChanged.connect(self._on_name_changed)
        root.addWidget(self.name_edit)

        # Transport segmented strip (Stdio | Streamable HTTP | SSE)
        root.addWidget(make_field_label(tr("gateway.modal.transport"), self))
        self.transport_bar = ModalSegmentBar(
            (
                (TRANSPORT_STDIO, tr("gateway.modal.transport.stdio")),
                (TRANSPORT_STREAMABLE_HTTP, tr("gateway.modal.transport.streamable_http")),
                (TRANSPORT_SSE, tr("gateway.modal.transport.sse")),
            ),
            self,
        )
        initial_transport = (
            self._base.transport
            if (not is_new and self._base.transport in (TRANSPORT_STDIO, TRANSPORT_STREAMABLE_HTTP, TRANSPORT_SSE))
            else TRANSPORT_STREAMABLE_HTTP
        )
        self.transport_bar.set_current(initial_transport, emit=False)
        self.transport_bar.changed.connect(self._sync_transport_visibility)
        root.addWidget(self.transport_bar)

        # ---- Stdio group ----
        self.stdio_container = QWidget(self)
        stdio_l = QVBoxLayout(self.stdio_container)
        stdio_l.setContentsMargins(0, 0, 0, 0)
        stdio_l.setSpacing(8)

        stdio_l.addWidget(make_field_label(tr("gateway.dlg.command"), self.stdio_container))
        self.cmd_row = PathBrowseRow(
            mode="file",
            dialog_title=tr("gateway.dlg.command"),
            placeholder="python / npx / uvx / C:\\path\\server.exe",
            parent=self.stdio_container,
        )
        self.cmd_row.setText(self._base.command)
        self.cmd_edit = self.cmd_row.edit
        self.cmd_row.textChanged.connect(lambda _t: self._on_form_edited())
        stdio_l.addWidget(self.cmd_row)

        stdio_l.addWidget(make_field_label(tr("gateway.dlg.args"), self.stdio_container))
        args_text = shlex.join(self._base.args) if self._base.args else ""
        self.args_edit = QLineEdit(args_text, self.stdio_container)
        self.args_edit.setObjectName("ModalInput")
        self.args_edit.textChanged.connect(lambda _t: self._on_form_edited())
        stdio_l.addWidget(self.args_edit)

        stdio_l.addWidget(make_field_label(tr("gateway.dlg.cwd"), self.stdio_container))
        self.cwd_row = PathBrowseRow(
            mode="dir",
            dialog_title=tr("gateway.dlg.cwd"),
            parent=self.stdio_container,
        )
        self.cwd_row.setText(self._base.cwd)
        self.cwd_edit = self.cwd_row.edit
        self.cwd_row.textChanged.connect(lambda _t: self._on_form_edited())
        stdio_l.addWidget(self.cwd_row)

        stdio_l.addWidget(make_field_label(tr("gateway.modal.env"), self.stdio_container))
        self.env_editor = StructuredKeyValueEditor(
            key_placeholder="ENV_VAR",
            value_placeholder="value",
            allow_secret_toggle=True,
            all_secret=False,
            parent=self.stdio_container,
        )
        self.env_editor.set_entries(
            plain=self._base.env,
            secret_keys=list(self._base.env_secret_refs),
        )
        stdio_l.addWidget(self.env_editor)
        root.addWidget(self.stdio_container)

        # ---- Remote HTTP / SSE group ----
        self.remote_container = QWidget(self)
        rem_l = QVBoxLayout(self.remote_container)
        rem_l.setContentsMargins(0, 0, 0, 0)
        rem_l.setSpacing(8)

        rem_l.addWidget(make_field_label(tr("gateway.modal.url"), self.remote_container))
        self.url_edit = QLineEdit(self._base.url, self.remote_container)
        self.url_edit.setObjectName("ModalInput")
        self.url_edit.setPlaceholderText("https://example.com/mcp")
        self.url_edit.textChanged.connect(self._on_url_changed)
        rem_l.addWidget(self.url_edit)

        rem_l.addWidget(make_field_label(tr("gateway.modal.auth"), self.remote_container))
        self.auth_combo = SafeComboBox(self.remote_container)
        self.auth_combo.setObjectName("ModalCombo")
        self.auth_combo.addItem(tr("gateway.modal.auth.none"), AUTH_NONE)
        self.auth_combo.addItem(tr("gateway.modal.auth.bearer"), AUTH_BEARER)
        self.auth_combo.addItem(tr("gateway.modal.auth.headers"), AUTH_HEADERS)
        self.auth_combo.addItem(tr("gateway.modal.auth.oauth"), AUTH_UI_OAUTH)
        init_auth = self._base.auth_mode if self._base.auth_mode in (AUTH_NONE, AUTH_BEARER, AUTH_HEADERS) else AUTH_NONE
        if self._has_existing_oauth:
            init_auth = AUTH_UI_OAUTH
        self.auth_combo.setCurrentIndex(max(self.auth_combo.findData(init_auth), 0))
        self.auth_combo.currentIndexChanged.connect(self._sync_auth_visibility)
        rem_l.addWidget(self.auth_combo)

        # Bearer panel
        self.bearer_panel = QWidget(self.remote_container)
        b_l = QVBoxLayout(self.bearer_panel)
        b_l.setContentsMargins(0, 0, 0, 0)
        b_l.setSpacing(4)
        b_l.addWidget(make_field_label(tr("gateway.modal.token"), self.bearer_panel))
        bearer_hint = (
            tr("modal.kv.saved_secret_hint")
            if self._base.auth_secret_ref and self._base.auth_mode == AUTH_BEARER
            else "Bearer token"
        )
        self.bearer_edit = PasswordLineEdit(bearer_hint, self.bearer_panel)
        b_l.addWidget(self.bearer_edit)
        rem_l.addWidget(self.bearer_panel)

        # Secret headers panel
        self.headers_panel = QWidget(self.remote_container)
        h_l = QVBoxLayout(self.headers_panel)
        h_l.setContentsMargins(0, 0, 0, 0)
        h_l.setSpacing(4)
        h_l.addWidget(make_field_label(tr("gateway.modal.headers"), self.headers_panel))
        self.headers_editor = StructuredKeyValueEditor(
            key_placeholder="X-API-Key",
            value_placeholder="secret value",
            allow_secret_toggle=False,
            all_secret=True,
            parent=self.headers_panel,
        )
        self.headers_editor.set_entries(secret_keys=list(self._base.headers_secret_refs))
        h_l.addWidget(self.headers_editor)
        rem_l.addWidget(self.headers_panel)

        # OAuth panel
        self.oauth_panel = QWidget(self.remote_container)
        o_l = QVBoxLayout(self.oauth_panel)
        o_l.setContentsMargins(0, 0, 0, 0)
        o_l.setSpacing(6)
        self.oauth_status_lbl = QLabel(
            tr("gateway.modal.oauth_status_saved" if self._oauth_secret_ref else "gateway.modal.oauth_status_none"),
            self.oauth_panel,
        )
        self.oauth_status_lbl.setObjectName("ModalMutedNote")
        self.oauth_status_lbl.setWordWrap(True)
        self.oauth_btn = QPushButton(tr("gateway.wizard.btn.oauth"), self.oauth_panel)
        self.oauth_btn.setObjectName("ModalSecondary")
        self.oauth_btn.setAutoDefault(False)
        self.oauth_btn.clicked.connect(self._run_oauth)
        o_l.addWidget(self.oauth_status_lbl)
        o_l.addWidget(self.oauth_btn, 0, Qt.AlignmentFlag.AlignLeft)
        rem_l.addWidget(self.oauth_panel)

        root.addWidget(self.remote_container)

        # Min profile + Timeout row
        pol_row = QHBoxLayout()
        pol_row.setSpacing(10)

        prof_col = QVBoxLayout()
        prof_col.setSpacing(4)
        prof_col.addWidget(make_field_label(tr("gateway.modal.min_profile"), self))
        self.profile_combo = SafeComboBox(self)
        self.profile_combo.setObjectName("ModalCombo")
        for pid in ("safe", "allowlist", "full"):
            self.profile_combo.addItem(tr(f"clients.role.{pid}"), pid)
        init_prof = self._base.min_profile if self._base.min_profile in ("safe", "allowlist", "full") else "allowlist"
        self.profile_combo.setCurrentIndex(max(self.profile_combo.findData(init_prof), 0))
        prof_col.addWidget(self.profile_combo)

        to_col = QVBoxLayout()
        to_col.setSpacing(4)
        to_col.addWidget(make_field_label(tr("gateway.modal.timeout"), self))
        self.timeout_spin = SafeDoubleSpinBox(self)
        self.timeout_spin.setObjectName("ModalSpin")
        self.timeout_spin.setRange(1.0, 600.0)
        self.timeout_spin.setDecimals(0)
        self.timeout_spin.setValue(float(self._base.timeout_seconds or 30.0))
        to_col.addWidget(self.timeout_spin)

        pol_row.addLayout(prof_col, 1)
        pol_row.addLayout(to_col, 1)
        root.addLayout(pol_row)

        # Collapsible Advanced section
        self.advanced_section = CollapsibleSection(tr("modal.advanced"), expanded=False, parent=self)
        adv = self.advanced_section.content_layout

        id_iso_row = QHBoxLayout()
        id_iso_row.setSpacing(10)
        id_col = QVBoxLayout()
        id_col.setSpacing(4)
        id_col.addWidget(make_field_label(tr("gateway.dlg.id"), self))
        self.id_edit = QLineEdit(self._base.server_id, self)
        self.id_edit.setObjectName("ModalInput")
        self.id_edit.setReadOnly(not is_new)
        self.id_edit.textEdited.connect(self._on_id_edited)
        id_col.addWidget(self.id_edit)

        iso_col = QVBoxLayout()
        iso_col.setSpacing(4)
        iso_col.addWidget(make_field_label(tr("gateway.dlg.isolation"), self))
        self.isolation_combo = SafeComboBox(self)
        self.isolation_combo.setObjectName("ModalCombo")
        for iid in (ISOLATION_PER_CLIENT, ISOLATION_SHARED):
            self.isolation_combo.addItem(tr(f"gateway.isolation.{iid}"), iid)
        self.isolation_combo.setCurrentIndex(
            max(self.isolation_combo.findData(self._base.session_isolation), 0)
        )
        iso_col.addWidget(self.isolation_combo)

        id_iso_row.addLayout(id_col, 1)
        id_iso_row.addLayout(iso_col, 1)
        adv.addLayout(id_iso_row)

        tools_row = QHBoxLayout()
        tools_row.setSpacing(10)
        allow_col = QVBoxLayout()
        allow_col.setSpacing(4)
        allow_col.addWidget(make_field_label(tr("gateway.dlg.allowed_tools"), self))
        self.allowed_tools_edit = QLineEdit(", ".join(self._base.allowed_tools), self)
        self.allowed_tools_edit.setObjectName("ModalInput")
        allow_col.addWidget(self.allowed_tools_edit)

        deny_col = QVBoxLayout()
        deny_col.setSpacing(4)
        deny_col.addWidget(make_field_label(tr("gateway.dlg.denied_tools"), self))
        self.denied_tools_edit = QLineEdit(", ".join(self._base.denied_tools), self)
        self.denied_tools_edit.setObjectName("ModalInput")
        deny_col.addWidget(self.denied_tools_edit)
        tools_row.addLayout(allow_col, 1)
        tools_row.addLayout(deny_col, 1)
        adv.addLayout(tools_row)

        flags_row1 = QHBoxLayout()
        flags_row1.setSpacing(12)
        self.allow_local_chk = QCheckBox(tr("gateway.dlg.allow_local"), self)
        self.allow_local_chk.setObjectName("ModalCheck")
        self.allow_local_chk.setChecked(self._base.allow_local_endpoint)
        self.allow_local_chk.toggled.connect(lambda _c: self._update_precheck_banner())
        self.allow_redirects_chk = QCheckBox(tr("gateway.dlg.allow_redirects"), self)
        self.allow_redirects_chk.setObjectName("ModalCheck")
        self.allow_redirects_chk.setChecked(self._base.allow_redirects)
        flags_row1.addWidget(self.allow_local_chk)
        flags_row1.addWidget(self.allow_redirects_chk)
        flags_row1.addStretch(1)
        adv.addLayout(flags_row1)

        flags_row2 = QHBoxLayout()
        flags_row2.setSpacing(12)
        self.enabled_chk = QCheckBox(tr("gateway.dlg.enabled"), self)
        self.enabled_chk.setObjectName("ModalCheck")
        self.enabled_chk.setChecked(self._base.enabled if not is_new else False)
        self.autostart_chk = QCheckBox(tr("gateway.dlg.autostart"), self)
        self.autostart_chk.setObjectName("ModalCheck")
        self.autostart_chk.setChecked(self._base.autostart if not is_new else False)
        flags_row2.addWidget(self.enabled_chk)
        flags_row2.addWidget(self.autostart_chk)
        flags_row2.addStretch(1)
        adv.addLayout(flags_row2)

        adv.addWidget(make_field_label(tr("gateway.dlg.notes"), self))
        self.notes_edit = QLineEdit(self._base.notes, self)
        self.notes_edit.setObjectName("ModalInput")
        adv.addWidget(self.notes_edit)

        root.addWidget(self.advanced_section)

        # Read-only static pre-check banner (never spawns processes or hits network)
        self.precheck_lbl = QLabel("", self)
        self.precheck_lbl.setObjectName("ModalBannerWarn")
        self.precheck_lbl.setWordWrap(True)
        self.precheck_lbl.hide()
        root.addWidget(self.precheck_lbl)

        # Probe result banner (hidden until explicit "Test" click)
        self.probe_status_lbl = QLabel("", self)
        self.probe_status_lbl.setObjectName("ModalMutedNote")
        self.probe_status_lbl.setWordWrap(True)
        self.probe_status_lbl.hide()
        root.addWidget(self.probe_status_lbl)

        # Trust confirmation
        self.approve_chk = QCheckBox(tr("gateway.modal.trust_confirm"), self)
        self.approve_chk.setObjectName("ModalCheck")
        self.approve_chk.setChecked(self._base.approved_by_owner if not is_new else False)
        self.approve_chk.toggled.connect(lambda _c: self.validity_changed.emit())
        root.addWidget(self.approve_chk)

        self._sync_transport_visibility(initial_transport)
        self._sync_auth_visibility()
        self._update_precheck_banner()

    def _on_form_edited(self) -> None:
        self._update_precheck_banner()
        self.validity_changed.emit()

    def _on_name_changed(self, text: str) -> None:
        if self._is_new and not self._id_manually_edited:
            slug = normalize_server_id(text) if text.strip() else ""
            self.id_edit.blockSignals(True)
            self.id_edit.setText(slug)
            self.id_edit.blockSignals(False)
        self._invalidate_oauth_if_unbound()
        self._update_precheck_banner()
        self.validity_changed.emit()

    def _on_id_edited(self, text: str) -> None:
        self._id_manually_edited = bool(text.strip())
        self._invalidate_oauth_if_unbound()
        self._update_precheck_banner()
        self.validity_changed.emit()

    def _on_url_changed(self, _text: str) -> None:
        self._invalidate_oauth_if_unbound()
        self._update_precheck_banner()
        self.validity_changed.emit()

    def _update_precheck_banner(self) -> None:
        if not hasattr(self, "precheck_lbl"):
            return
        transport = self.current_transport()
        sid = self._resolve_target_server_id()
        warnings: list[str] = []
        errors: list[str] = []

        if self._is_new and sid and self.store.get(sid) is not None:
            errors.append(tr("gateway.modal.id_conflict", sid=sid))

        if transport == TRANSPORT_STDIO:
            cmd = self.cmd_edit.text().strip()
            args = _split_args(self.args_edit.text())
            cwd = self.cwd_edit.text().strip()
            if cmd:
                rt = inspect_stdio_runtime(cmd, args, cwd)
                if not rt.ok:
                    warnings.append(rt.error_message)
                if detect_untrusted_launcher(cmd, args):
                    warnings.append(tr("gateway.precheck.launcher_warn", command=cmd))
            cand = UpstreamServerProfile(
                server_id=sid or "cand",
                name=self.name_edit.text().strip() or "cand",
                transport=TRANSPORT_STDIO,
                command=cmd,
                args=args,
                cwd=cwd,
            )
        else:
            url = self.url_edit.text().strip()
            allow_local = self.allow_local_chk.isChecked()
            if url:
                try:
                    validate_upstream_url(url, allow_local_endpoint=allow_local)
                except ValueError as exc:
                    errors.append(str(exc))
            ui_auth = str(self.auth_combo.currentData() or AUTH_NONE)
            if ui_auth == AUTH_BEARER and not self.bearer_edit.text().strip() and (
                self._is_new or self._base.auth_mode != AUTH_BEARER or not self._base.auth_secret_ref
            ):
                warnings.append(tr("gateway.precheck.bearer_empty"))
            elif ui_auth == AUTH_HEADERS:
                _p, new_h, pres_h = self.headers_editor.collect(self._base.headers_secret_refs)
                if not new_h and not pres_h:
                    warnings.append(tr("gateway.precheck.headers_empty"))
            cand = UpstreamServerProfile(
                server_id=sid or "cand",
                name=self.name_edit.text().strip() or "cand",
                transport=transport,
                url=url,
                auth_mode=AUTH_BEARER if ui_auth in (AUTH_BEARER, AUTH_UI_OAUTH) else ui_auth,
            )

        existing = [p for p in self.store.list_profiles() if self._is_new or p.server_id != self._base.server_id]
        if (transport == TRANSPORT_STDIO and cand.command) or (transport != TRANSPORT_STDIO and cand.url):
            dedup = classify_server_dedup(cand, existing)
            if dedup.kind == DEDUP_EXACT and dedup.matched_server_id:
                warnings.append(tr("gateway.precheck.dedup_exact", existing=dedup.matched_server_id))
            elif dedup.kind == DEDUP_POTENTIAL and dedup.matched_server_id:
                warnings.append(
                    tr("gateway.precheck.dedup_potential", existing=dedup.matched_server_id, reason=dedup.reason)
                )

        if errors:
            self.precheck_lbl.setObjectName("ModalBannerErr")
            self.precheck_lbl.setText("\n".join(errors + warnings))
            self.precheck_lbl.show()
        elif warnings:
            self.precheck_lbl.setObjectName("ModalBannerWarn")
            self.precheck_lbl.setText("\n".join(warnings))
            self.precheck_lbl.show()
        else:
            self.precheck_lbl.hide()

    def _resolve_target_server_id(self) -> str:
        if not self._is_new:
            return self._base.server_id
        raw_id = self.id_edit.text().strip().lower()
        if raw_id:
            return raw_id
        basis = (
            self.name_edit.text().strip()
            or (urlsplit(self.url_edit.text().strip()).hostname or "")
        )
        return normalize_server_id(basis) if basis else ""

    def _is_oauth_bound_to(self, sid: str, url: str) -> bool:
        return bool(
            self._oauth_secret_ref
            and sid
            and self._oauth_bound_sid == sid
            and self._oauth_bound_url == _normalize_url_for_cred_binding(url)
        )

    def _cleanup_staging_id(self, staging_id: str) -> None:
        if not staging_id:
            return
        try:
            SecretStoreOAuthTokenStorage(self.store.secrets, staging_id).cleanup()
        finally:
            with self._oauth_staging_lock:
                self._pending_oauth_staging_ids.discard(staging_id)
                if self._oauth_staging_id == staging_id:
                    self._oauth_staging_id = ""

    def _cleanup_staged_oauth(self, *, keep_id: str = "") -> None:
        with self._oauth_staging_lock:
            candidates = list(self._pending_oauth_staging_ids)
            if self._oauth_staging_id and self._oauth_staging_id not in candidates:
                candidates.append(self._oauth_staging_id)
        for sid in candidates:
            if keep_id and sid == keep_id:
                continue
            self._cleanup_staging_id(sid)

    def _stop_oauth_worker_and_cleanup(self, *, timeout_ms: int = 3000) -> None:
        with self._oauth_staging_lock:
            in_flight_id = self._in_flight_oauth_staging_id
        worker = self._oauth_worker
        still_running = False
        if worker is not None:
            if worker.isRunning():
                worker.request_cancel()
                if not worker.wait(timeout_ms):
                    still_running = True
                    if in_flight_id:
                        worker.finished.connect(
                            lambda sid=in_flight_id: self._cleanup_staging_id(sid)
                        )
                    worker.setParent(None)
                    worker.finished.connect(worker.deleteLater)
            self._oauth_worker = None
        if not still_running:
            with self._oauth_staging_lock:
                self._in_flight_oauth_staging_id = ""
                self._in_flight_oauth_sid = ""
                self._in_flight_oauth_url = ""
            if in_flight_id:
                self._cleanup_staging_id(in_flight_id)

    def _invalidate_oauth_if_unbound(self) -> None:
        target_sid = self._resolve_target_server_id()
        norm_url = _normalize_url_for_cred_binding(self.url_edit.text())
        with self._oauth_staging_lock:
            in_flight_id = self._in_flight_oauth_staging_id
            in_flight_sid = self._in_flight_oauth_sid
            in_flight_url = self._in_flight_oauth_url
        in_flight_mismatch = bool(
            in_flight_id and (target_sid != in_flight_sid or norm_url != in_flight_url)
        )
        bound_mismatch = bool(
            (self._oauth_staging_id or self._oauth_secret_ref)
            and (target_sid != self._oauth_bound_sid or norm_url != self._oauth_bound_url)
        )
        if not in_flight_mismatch and not bound_mismatch:
            return
        self._oauth_generation += 1
        if in_flight_mismatch:
            self._stop_oauth_worker_and_cleanup(timeout_ms=2000)
            self.oauth_btn.setEnabled(True)
        self._cleanup_staged_oauth(keep_id=self._in_flight_oauth_staging_id)
        self._oauth_secret_ref = ""
        self._oauth_bound_sid = ""
        self._oauth_bound_url = ""
        self.oauth_status_lbl.setText(tr("gateway.modal.oauth_status_invalidated"))

    def _show_probe_error(self, message: str) -> None:
        self.probe_status_lbl.setObjectName("ModalStatusErr")
        self.probe_status_lbl.setText(message)
        self.probe_status_lbl.show()
        top = self.window()
        if top is not None:
            top.setProperty("_mcp_theme_version", None)
            theme.apply_to_widget(top)
            top.adjustSize()

    def current_transport(self) -> str:
        return self.transport_bar.current_key() or TRANSPORT_STREAMABLE_HTTP

    def _sync_transport_visibility(self, transport: str) -> None:
        is_stdio = transport == TRANSPORT_STDIO
        self.stdio_container.setVisible(is_stdio)
        self.remote_container.setVisible(not is_stdio)
        self.allow_local_chk.setVisible(not is_stdio)
        self.allow_redirects_chk.setVisible(not is_stdio)
        if not is_stdio:
            self._sync_auth_visibility()
        self._update_precheck_banner()
        top = self.window()
        if top is not None:
            top.adjustSize()
        self.validity_changed.emit()

    def _sync_auth_visibility(self) -> None:
        auth = str(self.auth_combo.currentData() or AUTH_NONE)
        self.bearer_panel.setVisible(auth == AUTH_BEARER)
        self.headers_panel.setVisible(auth == AUTH_HEADERS)
        self.oauth_panel.setVisible(auth == AUTH_UI_OAUTH)
        self._update_precheck_banner()
        top = self.window()
        if top is not None:
            top.adjustSize()

    def is_ready_to_save(self) -> bool:
        if not self.name_edit.text().strip():
            return False
        if self._is_new and not self.approve_chk.isChecked():
            return False
        if self.current_transport() == TRANSPORT_STDIO:
            return bool(self.cmd_edit.text().strip())
        return bool(self.url_edit.text().strip())

    def test_connection(self) -> None:
        """Explicit owner-triggered connectivity test (never runs automatically)."""
        if self._probe_worker is not None and self._probe_worker.isRunning():
            return
        transport = self.current_transport()
        self._probe_generation += 1
        gen = self._probe_generation

        if transport == TRANSPORT_STDIO:
            cmd = self.cmd_edit.text().strip()
            args = _split_args(self.args_edit.text())
            cwd = self.cwd_edit.text().strip()
            plain_env, new_sec, preserved_env = self.env_editor.collect(self._base.env_secret_refs)
            env = dict(plain_env)
            if not self._is_new and cmd == self._base.command:
                for ek, eref in preserved_env.items():
                    ev = self.store.secrets.resolve_ref(eref)
                    if ev is not None:
                        env[ek] = ev
            env.update(new_sec)
            coro_fn = lambda _cancel: probe_stdio_mcp_server(cmd, args, cwd=cwd, env=env, timeout=12.0)  # noqa: E731
        else:
            url = self.url_edit.text().strip()
            ui_auth = str(self.auth_combo.currentData() or AUTH_NONE)
            allow_local = self.allow_local_chk.isChecked()
            allow_redirects = self.allow_redirects_chk.isChecked()
            url_changed = (
                not self._is_new
                and _normalize_url_for_cred_binding(url) != _normalize_url_for_cred_binding(self._base.url)
            )
            bearer = ""
            headers_to_send: dict[str, str] | None = None

            if ui_auth == AUTH_NONE:
                bearer = ""
                headers_to_send = None
            elif ui_auth == AUTH_BEARER:
                typed = self.bearer_edit.text().strip()
                if typed:
                    bearer = typed
                elif (
                    not self._is_new
                    and not self._has_existing_oauth
                    and self._base.auth_mode == AUTH_BEARER
                    and self._base.auth_secret_ref
                ):
                    if url_changed:
                        self._show_probe_error(tr("gateway.modal.probe_url_changed_secret_blocked"))
                        return
                    bearer = self.store.secrets.resolve_ref(self._base.auth_secret_ref) or ""
            elif ui_auth == AUTH_HEADERS:
                _ph, new_hdrs, preserved_hdrs = self.headers_editor.collect(self._base.headers_secret_refs)
                resolved_hdrs: dict[str, str] = {}
                if preserved_hdrs:
                    if url_changed:
                        self._show_probe_error(tr("gateway.modal.probe_url_changed_secret_blocked"))
                        return
                    for hk, href in preserved_hdrs.items():
                        hv = self.store.secrets.resolve_ref(href)
                        if hv:
                            resolved_hdrs[hk] = hv
                resolved_hdrs.update(new_hdrs)
                headers_to_send = resolved_hdrs or None
            elif ui_auth == AUTH_UI_OAUTH:
                sid = self._resolve_target_server_id()
                if url_changed and not self._oauth_staging_id:
                    self._show_probe_error(tr("gateway.modal.probe_url_changed_secret_blocked"))
                    return
                if self._is_oauth_bound_to(sid, url):
                    bearer = self.store.secrets.resolve_ref(self._oauth_secret_ref) or ""

            probe_timeout = float(self.timeout_spin.value() or 10.0)

            def _make_remote_probe(
                _cancel: threading.Event,
                _u: str = url,
                _b: str = bearer,
                _h: dict[str, str] | None = headers_to_send,
                _t: str = transport,
                _al: bool = allow_local,
                _ar: bool = allow_redirects,
                _to: float = probe_timeout,
            ) -> Any:
                kwargs: dict[str, Any] = {
                    "bearer_token": _b,
                    "allow_local_endpoint": _al,
                    "allow_redirects": _ar,
                    "timeout": min(_to, 10.0),
                }
                if _h is not None:
                    kwargs["headers"] = _h
                try:
                    sig = inspect.signature(probe_remote_mcp_url)
                    if "preferred_transport" in sig.parameters or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                    ):
                        kwargs["preferred_transport"] = _t
                except (TypeError, ValueError):
                    kwargs["preferred_transport"] = _t
                return probe_remote_mcp_url(_u, **kwargs)

            coro_fn = _make_remote_probe

        self.probe_status_lbl.setObjectName("ModalMutedNote")
        self.probe_status_lbl.setText(tr("gateway.wizard.probing"))
        self.probe_status_lbl.show()
        self._probe_worker = _ProbeWorker(coro_fn, self)
        self._probe_worker.finished_probe.connect(lambda res, g=gen: self._on_probe_done(g, res))
        self._probe_worker.start()

    def _on_probe_done(self, gen: int, result: object) -> None:
        if self._closing or gen != self._probe_generation:
            return
        if not isinstance(result, RemoteProbeResult):
            return
        if result.status == "ok":
            self.probe_status_lbl.setObjectName("ModalStatusOk")
            self.probe_status_lbl.setText(
                f"OK · {result.transport} · {len(result.tools)} tools"
            )
        else:
            self.probe_status_lbl.setObjectName("ModalStatusErr")
            self.probe_status_lbl.setText(f"{result.status}: {result.message}")
        self.probe_status_lbl.show()
        top = self.window()
        if top is not None:
            top.setProperty("_mcp_theme_version", None)
            theme.apply_to_widget(top)
            top.adjustSize()

    def _run_oauth(self) -> None:
        if self._oauth_worker is not None and self._oauth_worker.isRunning():
            return
        url = self.url_edit.text().strip()
        if not url:
            SilentMessageBox.warning(self, self.windowTitle(), tr("gateway.wizard.need_url"))
            return
        allow_local = self.allow_local_chk.isChecked()
        try:
            validate_upstream_url(url, allow_local_endpoint=allow_local)
        except ValueError as exc:
            SilentMessageBox.warning(self, self.windowTitle(), str(exc))
            return

        sid = self._resolve_target_server_id()
        if not sid or not SERVER_ID_RE.fullmatch(sid):
            SilentMessageBox.warning(self, self.windowTitle(), tr("gateway.modal.id_conflict", sid=sid))
            return
        if self._is_new and self.store.get(sid) is not None:
            SilentMessageBox.warning(self, self.windowTitle(), tr("gateway.modal.id_conflict", sid=sid))
            return

        self._cleanup_staged_oauth()
        self._oauth_generation += 1
        gen = self._oauth_generation
        staging_id = f"staging_{uuid.uuid4().hex[:16]}"
        bound_sid = sid
        bound_url = _normalize_url_for_cred_binding(url)
        with self._oauth_staging_lock:
            self._pending_oauth_staging_ids.add(staging_id)
            self._in_flight_oauth_staging_id = staging_id
            self._in_flight_oauth_sid = bound_sid
            self._in_flight_oauth_url = bound_url

        self.oauth_btn.setEnabled(False)
        self.oauth_status_lbl.setText(tr("gateway.wizard.oauth_waiting"))

        async def _flow(cancel_event: threading.Event):
            kwargs: dict[str, Any] = {
                "server_id": staging_id,
                "secret_store": self.store.secrets,
                "open_browser_fn": webbrowser.open,
                "allow_local_endpoint": allow_local,
            }
            try:
                sig = inspect.signature(run_upstream_oauth_flow)
                if "cancel_event" in sig.parameters or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                ):
                    kwargs["cancel_event"] = cancel_event
            except (TypeError, ValueError):
                pass
            try:
                out = await run_upstream_oauth_flow(url, **kwargs)
            except BaseException:
                self._cleanup_staging_id(staging_id)
                raise
            is_ok = (
                isinstance(out, tuple)
                and len(out) == 2
                and bool(out[1])
                and isinstance(out[0], RemoteProbeResult)
                and out[0].status == "ok"
            )
            if cancel_event.is_set() or not is_ok:
                self._cleanup_staging_id(staging_id)
            return out

        def _done(pair: object) -> None:
            with self._oauth_staging_lock:
                if self._in_flight_oauth_staging_id == staging_id:
                    self._in_flight_oauth_staging_id = ""
                    self._in_flight_oauth_sid = ""
                    self._in_flight_oauth_url = ""
            if (
                self._closing
                or gen != self._oauth_generation
                or bound_sid != self._resolve_target_server_id()
                or bound_url != _normalize_url_for_cred_binding(self.url_edit.text())
            ):
                self._cleanup_staging_id(staging_id)
                if not self._closing:
                    self.oauth_btn.setEnabled(True)
                    if gen == self._oauth_generation:
                        self.oauth_status_lbl.setText(tr("gateway.modal.oauth_status_invalidated"))
                return

            self.oauth_btn.setEnabled(True)
            if isinstance(pair, tuple) and len(pair) == 2:
                res, ref = pair
                if ref and isinstance(res, RemoteProbeResult) and res.status == "ok":
                    self._oauth_staging_id = staging_id
                    self._oauth_bound_sid = bound_sid
                    self._oauth_bound_url = bound_url
                    self._oauth_secret_ref = str(ref)
                    self.oauth_status_lbl.setText(tr("gateway.modal.oauth_status_staged"))
                    return
                self._cleanup_staging_id(staging_id)
                if isinstance(res, RemoteProbeResult):
                    self.oauth_status_lbl.setText(res.message or tr("gateway.modal.oauth_status_none"))
                else:
                    self.oauth_status_lbl.setText(tr("gateway.modal.oauth_status_none"))
            else:
                self._cleanup_staging_id(staging_id)

        self._oauth_worker = _OAuthWorker(_flow, self)
        self._oauth_worker.finished_oauth.connect(_done)
        self._oauth_worker.start()

    def shutdown_workers(self, *, cleanup_staged: bool = False, timeout_ms: int = 3000) -> None:
        """Cooperatively cancel background workers and optionally wipe uncommitted staged OAuth secrets."""
        self._closing = True
        self._probe_generation += 1
        self._oauth_generation += 1
        probe_w = self._probe_worker
        if probe_w is not None:
            if probe_w.isRunning():
                probe_w.request_cancel()
                if not probe_w.wait(timeout_ms):
                    probe_w.setParent(None)
                    probe_w.finished.connect(probe_w.deleteLater)
            self._probe_worker = None
        self._stop_oauth_worker_and_cleanup(timeout_ms=timeout_ms)
        if cleanup_staged:
            self._cleanup_staged_oauth(keep_id=self._in_flight_oauth_staging_id)

    def save_to_store(self) -> UpstreamServerProfile | None:
        """Validate, check ID uniqueness on create, preserve untouched secrets, and persist."""
        name = self.name_edit.text().strip()
        raw_id = self.id_edit.text().strip().lower()
        sid = self._base.server_id if not self._is_new else normalize_server_id(raw_id or name)
        if not sid or not SERVER_ID_RE.fullmatch(sid):
            SilentMessageBox.warning(self, self.windowTitle(), tr("gateway.modal.id_conflict", sid=sid))
            return None
        if self._is_new and self.store.get(sid) is not None:
            SilentMessageBox.warning(self, self.windowTitle(), tr("gateway.modal.id_conflict", sid=sid))
            return None

        transport = self.current_transport()
        is_stdio = transport == TRANSPORT_STDIO
        ui_auth = str(self.auth_combo.currentData() or AUTH_NONE)

        # Only serialize fields relevant to the active transport (unsaved off-transport edits remain in UI only)
        if is_stdio:
            plain_env, new_secret_env, preserved_env_refs = self.env_editor.collect(
                self._base.env_secret_refs
            )
            command = self.cmd_edit.text().strip()
            args = _split_args(self.args_edit.text())
            cwd = self.cwd_edit.text().strip()
            url = self._base.url if not self._is_new else ""
            auth_mode = self._base.auth_mode if not self._is_new else AUTH_NONE
            auth_secret_ref = self._base.auth_secret_ref
            headers_secret_refs = dict(self._base.headers_secret_refs)
            bearer_token = None
            secret_headers = None
            allow_local = self._base.allow_local_endpoint if not self._is_new else False
            allow_redirects = self._base.allow_redirects if not self._is_new else False
        else:
            plain_env = dict(self._base.env) if not self._is_new else {}
            preserved_env_refs = dict(self._base.env_secret_refs) if not self._is_new else {}
            new_secret_env = {}
            command = self._base.command if not self._is_new else ""
            args = self._base.args if not self._is_new else ()
            cwd = self._base.cwd if not self._is_new else ""
            url = self.url_edit.text().strip()
            allow_local = self.allow_local_chk.isChecked()
            allow_redirects = self.allow_redirects_chk.isChecked()
            url_changed = (
                not self._is_new
                and _normalize_url_for_cred_binding(url) != _normalize_url_for_cred_binding(self._base.url)
            )

            if ui_auth == AUTH_NONE:
                auth_mode = AUTH_NONE
                auth_secret_ref = ""
                headers_secret_refs = {}
                bearer_token = None
                secret_headers = None
            elif ui_auth == AUTH_BEARER:
                auth_mode = AUTH_BEARER
                typed_bearer = self.bearer_edit.text().strip()
                if (
                    not typed_bearer
                    and not self._has_existing_oauth
                    and self._base.auth_mode == AUTH_BEARER
                    and self._base.auth_secret_ref
                ):
                    if url_changed:
                        SilentMessageBox.warning(
                            self, self.windowTitle(), tr("gateway.modal.save_url_changed_secret_blocked")
                        )
                        return None
                    auth_secret_ref = self._base.auth_secret_ref
                else:
                    auth_secret_ref = ""
                bearer_token = typed_bearer or None
                headers_secret_refs = {}
                secret_headers = None
            elif ui_auth == AUTH_UI_OAUTH:
                headers_secret_refs = {}
                bearer_token = None
                secret_headers = None
                if url_changed and not self._oauth_staging_id:
                    SilentMessageBox.warning(
                        self, self.windowTitle(), tr("gateway.modal.save_url_changed_secret_blocked")
                    )
                    return None
                if self._is_oauth_bound_to(sid, url):
                    auth_mode = AUTH_BEARER
                    auth_secret_ref = self._oauth_secret_ref
                else:
                    auth_mode = AUTH_NONE
                    auth_secret_ref = ""
            else:  # AUTH_HEADERS
                auth_mode = AUTH_HEADERS
                auth_secret_ref = ""
                bearer_token = None
                _ph, new_hdrs, preserved_hdr_refs = self.headers_editor.collect(
                    self._base.headers_secret_refs
                )
                if preserved_hdr_refs and url_changed:
                    SilentMessageBox.warning(
                        self, self.windowTitle(), tr("gateway.modal.save_url_changed_secret_blocked")
                    )
                    return None
                headers_secret_refs = preserved_hdr_refs
                secret_headers = new_hdrs or None

        allowed_tools = _parse_csv(self.allowed_tools_edit.text())
        denied_tools = _parse_csv(self.denied_tools_edit.text())
        restrict_tools = bool(allowed_tools) or (
            self._base.restrict_tools and allowed_tools == self._base.allowed_tools
        )
        profile = UpstreamServerProfile(
            server_id=sid,
            name=name,
            transport=transport,
            enabled=self.enabled_chk.isChecked(),
            autostart=self.autostart_chk.isChecked(),
            command=command,
            args=args,
            cwd=cwd,
            env=plain_env,
            env_secret_refs=preserved_env_refs,
            url=url,
            auth_mode=auth_mode,
            auth_secret_ref=auth_secret_ref,
            headers_secret_refs=headers_secret_refs,
            allow_local_endpoint=allow_local,
            allow_redirects=allow_redirects,
            session_isolation=str(self.isolation_combo.currentData() or ISOLATION_PER_CLIENT),
            min_profile=str(self.profile_combo.currentData() or "allowlist"),
            allowed_clients=self._base.allowed_clients,
            allowed_tools=allowed_tools,
            denied_tools=denied_tools,
            timeout_seconds=float(self.timeout_spin.value()),
            max_response_bytes=self._base.max_response_bytes,
            approved_by_owner=self.approve_chk.isChecked(),
            notes=self.notes_edit.text().strip(),
            policy_version=GATEWAY_POLICY_VERSION,
            restrict_clients=self._base.restrict_clients,
            denied_clients=self._base.denied_clients,
            restrict_tools=restrict_tools,
            client_tool_policies=dict(self._base.client_tool_policies),
        )
        # Validate profile + URL AND verify store revision BEFORE promoting staged OAuth secrets
        pre_errors = self.store.validate_profile(profile)
        if pre_errors:
            SilentMessageBox.warning(self, self.windowTitle(), "\n".join(pre_errors))
            return None
        try:
            self.store.assert_writable(expected_stamp=self._expected_stamp)
        except GatewayConfigConflictError as exc:
            SilentMessageBox.warning(
                self,
                self.windowTitle(),
                tr("gateway.conflict.modal", reason=SecretRedactor().redact_text(str(exc))),
            )
            return None
        except (ValueError, OSError) as exc:
            SilentMessageBox.warning(
                self,
                self.windowTitle(),
                tr("gateway.modal.import_storage_error", reason=SecretRedactor().redact_text(str(exc))),
            )
            return None

        target_storage: SecretStoreOAuthTokenStorage | None = None
        prev_oauth_snap: dict[str, str | None] | None = None
        orig_staging_id = ""
        prev_secret_ref = self._oauth_secret_ref
        redactor = SecretRedactor()
        if bearer_token:
            redactor.register(bearer_token, allow_short=True)
        for sec_v in (new_secret_env or {}).values():
            if sec_v:
                redactor.register(sec_v, allow_short=True)
        for sec_v in (secret_headers or {}).values():
            if sec_v:
                redactor.register(sec_v, allow_short=True)

        def _add_snapshot_secrets(snap: dict[str, str | None]) -> None:
            for val in snap.values():
                if not val:
                    continue
                redactor.register(val, allow_short=True)
                try:
                    parsed = json.loads(val)
                except ValueError:
                    continue
                if isinstance(parsed, dict):
                    for sub_v in parsed.values():
                        if isinstance(sub_v, str) and sub_v:
                            redactor.register(sub_v, allow_short=True)

        def _rollback_target_oauth() -> None:
            if orig_staging_id and target_storage is not None and prev_oauth_snap is not None:
                try:
                    target_storage.restore(prev_oauth_snap)
                except Exception:  # noqa: BLE001
                    pass
                self._oauth_staging_id = orig_staging_id
                self._oauth_secret_ref = prev_secret_ref

        try:
            if (
                not is_stdio
                and ui_auth == AUTH_UI_OAUTH
                and self._oauth_staging_id
                and self._is_oauth_bound_to(sid, url)
            ):
                orig_staging_id = self._oauth_staging_id
                staging_storage = SecretStoreOAuthTokenStorage(self.store.secrets, orig_staging_id)
                target_storage = SecretStoreOAuthTokenStorage(self.store.secrets, sid)
                prev_oauth_snap = target_storage.snapshot()
                _add_snapshot_secrets(prev_oauth_snap)
                _add_snapshot_secrets(staging_storage.snapshot())
                promoted_ref = staging_storage.promote_to(sid, delete_staging=False)
                self._oauth_secret_ref = promoted_ref
                profile = UpstreamServerProfile.from_dict({**profile.to_dict(), "auth_secret_ref": promoted_ref})

            errors = self.store.upsert(
                profile,
                secret_env=new_secret_env or None,
                bearer_token=bearer_token,
                secret_headers=secret_headers,
                expected_stamp=self._expected_stamp,
            )
        except Exception as exc:  # noqa: BLE001
            _rollback_target_oauth()
            safe_reason = redactor.redact_text(str(exc))
            key = "gateway.conflict.modal" if isinstance(exc, GatewayConfigConflictError) else "gateway.modal.import_storage_error"
            SilentMessageBox.warning(
                self, self.windowTitle(), tr(key, reason=safe_reason)
            )
            return None

        if errors:
            _rollback_target_oauth()
            safe_errs = redactor.redact_text("\n".join(errors))
            SilentMessageBox.warning(self, self.windowTitle(), safe_errs)
            return None

        if orig_staging_id:
            self._cleanup_staging_id(orig_staging_id)
        self._expected_stamp = self.store.expected_stamp()
        self._cleanup_staged_oauth()
        return self.store.get(profile.server_id)


class AddMcpServerWizard(SilentDialog):
    """Unified 3-mode Add & Import MCP Server modal (Manual / From AI Clients / Import JSON)."""

    MODE_MANUAL = "manual"
    MODE_CLIENT = "client"
    MODE_JSON = "json"
    # Backwards-compatible aliases
    MODE_URL = MODE_MANUAL
    MODE_FILE = MODE_JSON
    MODE_TEMPLATE = MODE_MANUAL

    def __init__(
        self,
        store: GatewayConfigStore,
        *,
        initial_mode: str = MODE_MANUAL,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.store = store
        self._expected_stamp = self.store.expected_stamp()
        self.saved_server_ids: list[str] = []
        self.discovered_tools_by_server: dict[str, list[str]] = {}
        self._detected_sources: list[DetectedClientSource] = []
        self._client_candidates: list[ParsedImportCandidate] = []
        self._json_candidates: list[ParsedImportCandidate] = []
        self._client_checks: list[tuple[ParsedImportCandidate, QCheckBox]] = []
        self._json_checks: list[tuple[ParsedImportCandidate, QCheckBox]] = []
        self._review_items: list[dict[str, object]] = []
        self._active_review_idx: int = 0
        self._source_mode_before_review: str = self.MODE_JSON
        self._in_review = False

        bounds = self.content_bounds()
        self.setMinimumWidth(min(560, bounds.width()))
        self.setMinimumHeight(min(560, bounds.height()))
        self.setMaximumHeight(bounds.height())
        self.resize(580, min(650, bounds.height()))

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        # Top mode switcher (Вручную | Из AI-клиентов | Импорт JSON)
        self.mode_bar = ModalSegmentBar(
            (
                (self.MODE_MANUAL, tr("gateway.modal.mode.manual")),
                (self.MODE_CLIENT, tr("gateway.modal.mode.client")),
                (self.MODE_JSON, tr("gateway.modal.mode.json")),
            ),
            self,
        )
        self.mode_bar.changed.connect(self.set_mode)
        root.addWidget(self.mode_bar)

        self.stack = QStackedWidget(self)
        self.stack.addWidget(self._build_manual_page())   # 0
        self.stack.addWidget(self._build_client_page())   # 1
        self.stack.addWidget(self.scroll_body(self._build_json_page()))     # 2
        self.stack.addWidget(self.scroll_body(self._build_review_page()))   # 3
        root.addWidget(self.stack, 1)

        self.footer = ModalFooter(
            cancel_text=tr("common.cancel"),
            primary_text=tr("gateway.modal.btn_add"),
            parent=self,
        )
        self.back_btn = QPushButton(tr("gateway.modal.btn_back"), self.footer)
        self.back_btn.setObjectName("ModalSecondary")
        self.back_btn.setAutoDefault(False)
        self.back_btn.clicked.connect(self._exit_review)
        self.back_btn.hide()

        self.test_btn = QPushButton(tr("gateway.modal.btn_test"), self.footer)
        self.test_btn.setObjectName("ModalGhostBtn")
        self.test_btn.setAutoDefault(False)
        self.test_btn.clicked.connect(self.manual_form.test_connection)

        self.footer.left_slot.addWidget(self.back_btn)
        self.footer.left_slot.addWidget(self.test_btn)

        self.cancel_btn = self.footer.cancel_btn
        self.primary_btn = self.footer.primary_btn
        self.cancel_btn.clicked.connect(self.reject)
        self.primary_btn.clicked.connect(self._on_primary_clicked)
        root.addWidget(self.footer)

        mapped_mode = {
            self.MODE_MANUAL: self.MODE_MANUAL,
            self.MODE_CLIENT: self.MODE_CLIENT,
            self.MODE_JSON: self.MODE_JSON,
            "url": self.MODE_MANUAL,
            "file": self.MODE_JSON,
        }.get(initial_mode, self.MODE_MANUAL)
        self.set_mode(mapped_mode)

    # ------------------------------------------------------------------ pages
    def _build_manual_page(self) -> QWidget:
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setObjectName("ModalListViewport")
        host = QWidget(scroll)
        host.setObjectName("ModalListViewport")
        lay = QVBoxLayout(host)
        lay.setContentsMargins(0, 2, 0, 2)
        lay.setSpacing(0)
        self.manual_form = GatewayManualForm(self.store, is_new=True, parent=host)
        self.manual_form.validity_changed.connect(self._sync_footer_state)
        lay.addWidget(self.manual_form)
        lay.addStretch(1)
        scroll.setWidget(host)
        return scroll

    def _build_client_page(self) -> QWidget:
        w = QWidget(self)
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 2, 0, 0)
        lay.setSpacing(8)

        lay.addWidget(make_field_label(tr("gateway.modal.client_source"), w))
        self.client_combo = SafeComboBox(w)
        self.client_combo.setObjectName("ModalCombo")
        self.client_combo.currentIndexChanged.connect(self._on_client_source_changed)
        lay.addWidget(self.client_combo)

        self.rescan_clients_btn = QPushButton(tr("gateway.modal.client_refresh"), w)
        self.rescan_clients_btn.setObjectName("ModalSecondary")
        self.rescan_clients_btn.setAutoDefault(False)
        self.rescan_clients_btn.setIcon(icons.vector_icon("refresh", theme.TEXT_MUTED, 14))
        self.rescan_clients_btn.setIconSize(QSize(14, 14))
        self.rescan_clients_btn.clicked.connect(self._scan_ai_clients)
        lay.addWidget(self.rescan_clients_btn)

        self.client_status_lbl = QLabel("", w)
        self.client_status_lbl.setObjectName("ModalMutedNote")
        self.client_status_lbl.setWordWrap(True)
        lay.addWidget(self.client_status_lbl)

        self.client_list_hdr = make_field_label(tr("gateway.modal.client_detected"), w)
        lay.addWidget(self.client_list_hdr)

        self.client_scroll = QScrollArea(w)
        self.client_scroll.setObjectName("ModalListBox")
        self.client_scroll.setWidgetResizable(True)
        self.client_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.client_list_vp = QWidget(self.client_scroll)
        self.client_list_vp.setObjectName("ModalListViewport")
        self.client_list_lay = QVBoxLayout(self.client_list_vp)
        self.client_list_lay.setContentsMargins(10, 6, 10, 6)
        self.client_list_lay.setSpacing(0)
        self.client_scroll.setWidget(self.client_list_vp)
        lay.addWidget(self.client_scroll, 1)

        note = QLabel(tr("gateway.modal.client_footer_note"), w)
        note.setObjectName("ModalMutedNote")
        note.setWordWrap(True)
        lay.addWidget(note)
        return w

    def _build_json_page(self) -> QWidget:
        w = QWidget(self)
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 2, 0, 0)
        lay.setSpacing(8)

        lay.addWidget(make_field_label(tr("gateway.modal.json_prompt"), w))

        code_card = QFrame(w)
        code_card.setObjectName("ModalCodeCard")
        cc_lay = QVBoxLayout(code_card)
        cc_lay.setContentsMargins(0, 0, 0, 0)
        cc_lay.setSpacing(0)

        code_hdr = QFrame(code_card)
        code_hdr.setObjectName("ModalCodeHeader")
        hdr_row = QHBoxLayout(code_hdr)
        hdr_row.setContentsMargins(10, 6, 8, 6)
        hdr_row.setSpacing(6)
        code_icon = QLabel(code_hdr)
        code_icon.setPixmap(icons.vector_icon("code", theme.TEXT_MUTED, 14).pixmap(14, 14))
        code_lbl = QLabel("JSON / TOML", code_hdr)
        code_lbl.setObjectName("ModalFieldLabel")

        self.format_json_btn = QPushButton("", code_hdr)
        self.format_json_btn.setObjectName("ModalGhostBtn")
        self.format_json_btn.setAutoDefault(False)
        self.format_json_btn.setIcon(icons.vector_icon("format", theme.TEXT_MUTED, 14))
        self.format_json_btn.setToolTip(tr("gateway.modal.btn_format"))
        self.format_json_btn.clicked.connect(self._format_json_text)

        self.copy_json_btn = QPushButton("", code_hdr)
        self.copy_json_btn.setObjectName("ModalGhostBtn")
        self.copy_json_btn.setAutoDefault(False)
        self.copy_json_btn.setIcon(icons.vector_icon("copy", theme.TEXT_MUTED, 14))
        self.copy_json_btn.setToolTip(tr("common.copy"))
        self.copy_json_btn.clicked.connect(self._copy_json_text)

        hdr_row.addWidget(code_icon)
        hdr_row.addWidget(code_lbl)
        hdr_row.addStretch(1)
        hdr_row.addWidget(self.format_json_btn)
        hdr_row.addWidget(self.copy_json_btn)
        cc_lay.addWidget(code_hdr)

        self.json_edit = QPlainTextEdit(code_card)
        self.json_edit.setObjectName("ModalCodeEditor")
        self.json_edit.setMinimumHeight(150)
        self.json_edit.setPlaceholderText(
            '{\n  "mcpServers": {\n    "filesystem": {\n      "command": "npx",\n      "args": ["-y", "@modelcontextprotocol/server-filesystem"]\n    }\n  }\n}'
        )
        self.json_edit.textChanged.connect(self._parse_json_live)
        cc_lay.addWidget(self.json_edit)
        lay.addWidget(code_card)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.paste_json_btn = QPushButton(tr("gateway.modal.btn_paste"), w)
        self.paste_json_btn.setObjectName("ModalSecondary")
        self.paste_json_btn.setAutoDefault(False)
        self.paste_json_btn.setIcon(icons.vector_icon("clipboard", theme.TEXT_MUTED, 14))
        self.paste_json_btn.clicked.connect(self._paste_json_clipboard)

        self.open_json_btn = QPushButton(tr("gateway.modal.btn_open_json"), w)
        self.open_json_btn.setObjectName("ModalSecondary")
        self.open_json_btn.setAutoDefault(False)
        self.open_json_btn.setIcon(icons.vector_icon("folder", theme.TEXT_MUTED, 14))
        self.open_json_btn.clicked.connect(self._open_json_file)

        btn_row.addWidget(self.paste_json_btn)
        btn_row.addWidget(self.open_json_btn)
        btn_row.addStretch(1)
        lay.addLayout(btn_row)

        self.json_status_lbl = QLabel("", w)
        self.json_status_lbl.setObjectName("ModalMutedNote")
        self.json_status_lbl.setWordWrap(True)
        lay.addWidget(self.json_status_lbl)

        self.json_scroll = QScrollArea(w)
        self.json_scroll.setObjectName("ModalListBox")
        self.json_scroll.setWidgetResizable(True)
        self.json_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.json_list_vp = QWidget(self.json_scroll)
        self.json_list_vp.setObjectName("ModalListViewport")
        self.json_list_lay = QVBoxLayout(self.json_list_vp)
        self.json_list_lay.setContentsMargins(10, 6, 10, 6)
        self.json_list_lay.setSpacing(0)
        self.json_scroll.setWidget(self.json_list_vp)
        self.json_scroll.hide()
        lay.addWidget(self.json_scroll, 1)
        return w

    def _build_review_page(self) -> QWidget:
        w = QWidget(self)
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 2, 0, 0)
        lay.setSpacing(8)

        self.review_heading_lbl = QLabel("", w)
        self.review_heading_lbl.setObjectName("ModalItemTitle")
        lay.addWidget(self.review_heading_lbl)

        self.review_selector_scroll = QScrollArea(w)
        self.review_selector_scroll.setObjectName("ModalListBox")
        self.review_selector_scroll.setWidgetResizable(True)
        self.review_selector_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.review_selector_scroll.setMinimumHeight(84)
        self.review_selector_scroll.setMaximumHeight(112)
        self.review_selector_vp = QWidget(self.review_selector_scroll)
        self.review_selector_vp.setObjectName("ModalListViewport")
        self.review_selector_lay = QVBoxLayout(self.review_selector_vp)
        self.review_selector_lay.setContentsMargins(8, 6, 8, 6)
        self.review_selector_lay.setSpacing(4)
        self.review_selector_scroll.setWidget(self.review_selector_vp)
        lay.addWidget(self.review_selector_scroll)

        # Editable review fields for currently selected candidate
        form_box = QWidget(w)
        fl = QVBoxLayout(form_box)
        fl.setContentsMargins(0, 2, 0, 2)
        fl.setSpacing(6)

        row_top = QHBoxLayout()
        row_top.setSpacing(8)
        n_col = QVBoxLayout()
        n_col.setSpacing(3)
        n_col.addWidget(make_field_label(tr("gateway.modal.name"), form_box))
        self.rev_name_edit = QLineEdit(form_box)
        self.rev_name_edit.setObjectName("ModalInput")
        self.rev_name_edit.textChanged.connect(self._on_review_field_edited)
        n_col.addWidget(self.rev_name_edit)

        i_col = QVBoxLayout()
        i_col.setSpacing(3)
        i_col.addWidget(make_field_label(tr("gateway.dlg.id"), form_box))
        self.rev_id_edit = QLineEdit(form_box)
        self.rev_id_edit.setObjectName("ModalInput")
        self.rev_id_edit.textChanged.connect(self._on_review_field_edited)
        i_col.addWidget(self.rev_id_edit)

        row_top.addLayout(n_col, 1)
        row_top.addLayout(i_col, 1)
        fl.addLayout(row_top)

        self.rev_target_lbl = make_field_label(tr("gateway.dlg.command"), form_box)
        fl.addWidget(self.rev_target_lbl)
        self.rev_target_edit = QLineEdit(form_box)
        self.rev_target_edit.setObjectName("ModalInput")
        self.rev_target_edit.textChanged.connect(self._on_review_field_edited)
        fl.addWidget(self.rev_target_edit)

        self.rev_args_lbl = make_field_label(tr("gateway.dlg.args"), form_box)
        fl.addWidget(self.rev_args_lbl)
        self.rev_args_edit = QLineEdit(form_box)
        self.rev_args_edit.setObjectName("ModalInput")
        self.rev_args_edit.textChanged.connect(self._on_review_field_edited)
        fl.addWidget(self.rev_args_edit)

        self.rev_cwd_lbl = make_field_label(tr("gateway.dlg.cwd"), form_box)
        fl.addWidget(self.rev_cwd_lbl)
        self.rev_cwd_row = PathBrowseRow(
            mode="dir",
            dialog_title=tr("gateway.dlg.cwd"),
            parent=form_box,
        )
        self.rev_cwd_edit = self.rev_cwd_row.edit
        self.rev_cwd_row.textChanged.connect(self._on_review_field_edited)
        fl.addWidget(self.rev_cwd_row)

        row_pol = QHBoxLayout()
        row_pol.setSpacing(8)
        p_col = QVBoxLayout()
        p_col.setSpacing(3)
        p_col.addWidget(make_field_label(tr("gateway.modal.min_profile"), form_box))
        self.rev_profile_combo = SafeComboBox(form_box)
        self.rev_profile_combo.setObjectName("ModalCombo")
        for pid in ("safe", "allowlist", "full"):
            self.rev_profile_combo.addItem(tr(f"clients.role.{pid}"), pid)
        self.rev_profile_combo.currentIndexChanged.connect(self._on_review_field_edited)
        p_col.addWidget(self.rev_profile_combo)

        t_col = QVBoxLayout()
        t_col.setSpacing(3)
        t_col.addWidget(make_field_label(tr("gateway.modal.timeout"), form_box))
        self.rev_timeout_spin = SafeDoubleSpinBox(form_box)
        self.rev_timeout_spin.setObjectName("ModalSpin")
        self.rev_timeout_spin.setRange(1.0, 600.0)
        self.rev_timeout_spin.setDecimals(0)
        self.rev_timeout_spin.valueChanged.connect(self._on_review_field_edited)
        t_col.addWidget(self.rev_timeout_spin)

        row_pol.addLayout(p_col, 1)
        row_pol.addLayout(t_col, 1)
        fl.addLayout(row_pol)

        self.rev_allow_local_chk = QCheckBox(tr("gateway.dlg.allow_local"), form_box)
        self.rev_allow_local_chk.setObjectName("ModalCheck")
        self.rev_allow_local_chk.toggled.connect(self._on_review_field_edited)
        fl.addWidget(self.rev_allow_local_chk)

        self.rev_warnings_lbl = QLabel("", form_box)
        self.rev_warnings_lbl.setObjectName("ModalBannerWarn")
        self.rev_warnings_lbl.setWordWrap(True)
        self.rev_warnings_lbl.hide()
        fl.addWidget(self.rev_warnings_lbl)

        self.rev_conflict_lbl = QLabel("", form_box)
        self.rev_conflict_lbl.setObjectName("ModalBannerErr")
        self.rev_conflict_lbl.setWordWrap(True)
        self.rev_conflict_lbl.hide()
        fl.addWidget(self.rev_conflict_lbl)

        self.rev_conflict_actions = QWidget(form_box)
        ca_row = QHBoxLayout(self.rev_conflict_actions)
        ca_row.setContentsMargins(0, 0, 0, 0)
        ca_row.setSpacing(8)
        self.rev_new_id_btn = QPushButton(tr("gateway.modal.btn_assign_unique_id"), self.rev_conflict_actions)
        self.rev_new_id_btn.setObjectName("ModalSecondary")
        self.rev_new_id_btn.setAutoDefault(False)
        self.rev_new_id_btn.clicked.connect(self._assign_unique_id_to_active_review_item)
        self.rev_skip_item_btn = QPushButton(tr("gateway.modal.btn_skip_item"), self.rev_conflict_actions)
        self.rev_skip_item_btn.setObjectName("ModalGhostBtn")
        self.rev_skip_item_btn.setAutoDefault(False)
        self.rev_skip_item_btn.clicked.connect(self._skip_active_review_item)
        ca_row.addWidget(self.rev_new_id_btn)
        ca_row.addWidget(self.rev_skip_item_btn)
        ca_row.addStretch(1)
        self.rev_conflict_actions.hide()
        fl.addWidget(self.rev_conflict_actions)

        lay.addWidget(form_box)

        self.rev_import_secrets_chk = WrappedCheckBox("", w)
        self.rev_import_secrets_chk.setObjectName("ModalCheck")
        self.rev_import_secrets_chk.setChecked(False)
        self.rev_import_secrets_chk.hide()
        lay.addWidget(self.rev_import_secrets_chk)

        self.rev_approve_stdio_chk = WrappedCheckBox(tr("gateway.modal.review_approve_stdio_chk"), w)
        self.rev_approve_stdio_chk.setObjectName("ModalCheck")
        self.rev_approve_stdio_chk.setChecked(False)
        self.rev_approve_stdio_chk.hide()
        lay.addWidget(self.rev_approve_stdio_chk)

        self.rev_confirm_chk = WrappedCheckBox(tr("gateway.modal.review_confirm_chk"), w)
        self.rev_confirm_chk.setObjectName("ModalCheck")
        self.rev_confirm_chk.setChecked(False)
        self.rev_confirm_chk.toggled.connect(self._sync_footer_state)
        lay.addWidget(self.rev_confirm_chk)
        lay.addStretch(1)
        return w

    # ------------------------------------------------------------------ mode switching
    def set_mode(self, mode: str) -> None:
        self._in_review = False
        self._current_mode = mode if mode in (self.MODE_MANUAL, self.MODE_CLIENT, self.MODE_JSON) else self.MODE_MANUAL
        self.mode_bar.setVisible(True)
        self.mode_bar.set_current(self._current_mode, emit=False)
        self.back_btn.hide()

        idx_map = {self.MODE_MANUAL: 0, self.MODE_CLIENT: 1, self.MODE_JSON: 2}
        self.stack.setCurrentIndex(idx_map[self._current_mode])

        if self._current_mode == self.MODE_MANUAL:
            self.setWindowTitle(tr("gateway.modal.title_add"))
            self.test_btn.show()
            self.primary_btn.setText(tr("gateway.modal.btn_add"))
        else:
            self.setWindowTitle(tr("gateway.modal.title_import"))
            self.test_btn.hide()
            self.primary_btn.setText(tr("gateway.modal.btn_continue"))

        if self._current_mode == self.MODE_CLIENT and self.client_combo.count() == 0:
            self._scan_ai_clients()
        self._sync_footer_state()
        self.adjustSize()

    def _sync_footer_state(self) -> None:
        if self._in_review:
            self.primary_btn.setEnabled(self._validate_review_items() and self.rev_confirm_chk.isChecked())
        elif self._current_mode == self.MODE_MANUAL:
            self.primary_btn.setEnabled(self.manual_form.is_ready_to_save())
        elif self._current_mode == self.MODE_CLIENT:
            self.primary_btn.setEnabled(bool(self._selected_candidates(self._client_checks)))
        else:
            self.primary_btn.setEnabled(bool(self._selected_candidates(self._json_checks)))

    # ------------------------------------------------------------------ candidate rows
    @staticmethod
    def _clear_layout(lay: QVBoxLayout) -> None:
        while lay.count():
            item = lay.takeAt(0)
            w = item.widget() if item is not None else None
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()

    def _populate_candidate_rows(
        self,
        lay: QVBoxLayout,
        vp: QWidget,
        candidates: list[ParsedImportCandidate],
        target_checks: list[tuple[ParsedImportCandidate, QCheckBox]],
        *,
        show_target: bool,
    ) -> None:
        self._clear_layout(lay)
        target_checks.clear()
        for cand in candidates:
            p = cand.profile
            row_frame = QFrame(vp)
            row_frame.setObjectName("ModalListRow")
            row_l = QHBoxLayout(row_frame)
            row_l.setContentsMargins(4, 8, 4, 8)
            row_l.setSpacing(10)

            chk = QCheckBox(row_frame)
            chk.setObjectName("ModalCheck")
            is_blocking_dup = cand.dedup_kind in (DEDUP_EXACT, DEDUP_ID_CONFLICT) or bool(cand.duplicate_of)
            chk.setChecked(not is_blocking_dup)
            chk.toggled.connect(lambda _c: self._sync_footer_state())
            row_l.addWidget(chk, 0, Qt.AlignmentFlag.AlignVCenter)

            text_col = QVBoxLayout()
            text_col.setContentsMargins(0, 0, 0, 0)
            text_col.setSpacing(2)
            title_lbl = QLabel(p.name or p.server_id, row_frame)
            title_lbl.setObjectName("ModalItemTitle")
            transport_lbl = tr(f"gateway.modal.transport.{p.transport}")
            if show_target:
                target = p.command if p.transport == TRANSPORT_STDIO else p.url
                sub_text = f"{transport_lbl} · {target}" if target else transport_lbl
            else:
                sub_text = transport_lbl
            if cand.dedup_kind == DEDUP_EXACT and cand.matched_server_id:
                sub_text = f"{sub_text} · {tr('gateway.dedup.exact', existing=cand.matched_server_id)}"
            elif cand.dedup_kind == DEDUP_ID_CONFLICT and cand.matched_server_id:
                sub_text = f"{sub_text} · {tr('gateway.dedup.id_conflict', existing=cand.matched_server_id)}"
            elif cand.dedup_kind == DEDUP_POTENTIAL and cand.matched_server_id:
                sub_text = f"{sub_text} · {tr('gateway.dedup.potential', existing=cand.matched_server_id)}"
            elif cand.duplicate_of:
                sub_text = f"{sub_text} · {tr('gateway.modal.duplicate_tag', existing=cand.duplicate_of)}"
            if cand.validation_errors:
                sub_text = f"{sub_text} · {cand.validation_errors[0]}"
            sub_lbl = QLabel(sub_text, row_frame)
            sub_lbl.setObjectName("ModalMutedNote")
            sub_lbl.setWordWrap(True)
            text_col.addWidget(title_lbl)
            text_col.addWidget(sub_lbl)
            row_l.addLayout(text_col, 1)

            right_icon = QLabel(row_frame)
            has_warn = is_blocking_dup or cand.dedup_kind == DEDUP_POTENTIAL or bool(cand.validation_errors)
            icon_name = "warning" if has_warn else "gateway"
            icon_color = (theme.ERR if cand.validation_errors else theme.WARN) if has_warn else theme.TEXT_MUTED
            right_icon.setPixmap(icons.vector_icon(icon_name, icon_color, 15).pixmap(15, 15))
            row_l.addWidget(right_icon, 0, Qt.AlignmentFlag.AlignVCenter)

            lay.addWidget(row_frame)
            target_checks.append((cand, chk))
        lay.addStretch(1)

    @staticmethod
    def _selected_candidates(
        checks: list[tuple[ParsedImportCandidate, QCheckBox]],
    ) -> list[ParsedImportCandidate]:
        return [cand for cand, chk in checks if chk.isChecked()]

    # ------------------------------------------------------------------ AI Clients (E1)
    def _scan_ai_clients(self) -> None:
        all_sources = detect_ai_client_configs()
        # Show ONLY actually detected sources with existing config files
        self._detected_sources = [
            src for src in all_sources if src.exists and src.config_path is not None
        ]
        self.client_combo.blockSignals(True)
        self.client_combo.clear()
        is_en = i18n.language == LANG_EN
        for src in self._detected_sources:
            label = src.display_name_en if is_en else src.display_name_ru
            self.client_combo.addItem(label, src.client_key)
        self.client_combo.blockSignals(False)
        self._on_client_source_changed()

    def _on_client_source_changed(self) -> None:
        self._clear_layout(self.client_list_lay)
        self._client_checks.clear()
        self._client_candidates = []

        idx = self.client_combo.currentIndex()
        if idx < 0 or idx >= len(self._detected_sources):
            self.client_status_lbl.setText(tr("gateway.modal.client_none_found"))
            self.client_scroll.hide()
            self._sync_footer_state()
            return

        src = self._detected_sources[idx]
        if not src.exists or src.config_path is None or not src.config_path.is_file():
            self.client_status_lbl.setText(tr("gateway.wizard.client_no_file"))
            self.client_scroll.hide()
            self._sync_footer_state()
            return

        try:
            cands = parse_config_file(
                src.config_path,
                store=self.store,
                source_name=src.display_name_en,
            )
        except Exception as exc:  # noqa: BLE001
            self.client_status_lbl.setObjectName("ModalStatusErr")
            self.client_status_lbl.setText(tr("gateway.modal.json_parse_error", reason=str(exc)))
            self.client_scroll.hide()
            self._sync_footer_state()
            return

        self._client_candidates = cands
        if not cands:
            self.client_status_lbl.setObjectName("ModalMutedNote")
            self.client_status_lbl.setText(tr("gateway.import.no_servers"))
            self.client_scroll.hide()
        else:
            self.client_status_lbl.setObjectName("ModalMutedNote")
            self.client_status_lbl.setText(tr("gateway.modal.json_found", count=len(cands)))
            self.client_scroll.show()
            self._populate_candidate_rows(
                self.client_list_lay,
                self.client_list_vp,
                cands,
                self._client_checks,
                show_target=False,
            )
        self._sync_footer_state()

    # ------------------------------------------------------------------ JSON Import (E2)
    def _paste_json_clipboard(self) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            txt = cb.text()
            if txt:
                self.json_edit.setPlainText(txt)

    def _copy_json_text(self) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self.json_edit.toPlainText())

    def _format_json_text(self) -> None:
        raw = self.json_edit.toPlainText().strip()
        if not raw:
            return
        try:
            obj = json.loads(raw)
            self.json_edit.setPlainText(json.dumps(obj, indent=2, ensure_ascii=False))
        except ValueError:
            pass

    def _open_json_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            tr("gateway.modal.btn_open_json"),
            "",
            "MCP Config (*.json *.toml);;All Files (*)",
        )
        if not path:
            return
        try:
            content = Path(path).read_text(encoding="utf-8", errors="replace")
            self.json_edit.setPlainText(content)
        except OSError as exc:
            self.json_status_lbl.setObjectName("ModalStatusErr")
            self.json_status_lbl.setText(str(exc))

    def _parse_json_live(self) -> None:
        raw = self.json_edit.toPlainText().strip()
        self._clear_layout(self.json_list_lay)
        self._json_checks.clear()
        self._json_candidates = []
        if not raw:
            self.json_status_lbl.setObjectName("ModalMutedNote")
            self.json_status_lbl.setText("")
            self.json_scroll.hide()
            self._sync_footer_state()
            return
        try:
            cands = parse_config_text(raw, source_name="json_paste", store=self.store)
        except Exception as exc:  # noqa: BLE001
            self.json_status_lbl.setObjectName("ModalStatusErr")
            self.json_status_lbl.setText(tr("gateway.modal.json_parse_error", reason=str(exc)))
            self.json_scroll.hide()
            self._sync_footer_state()
            return

        self._json_candidates = cands
        if not cands:
            self.json_status_lbl.setObjectName("ModalMutedNote")
            self.json_status_lbl.setText(tr("gateway.import.no_servers"))
            self.json_scroll.hide()
        else:
            self.json_status_lbl.setObjectName("ModalMutedNote")
            self.json_status_lbl.setText(tr("gateway.modal.json_found", count=len(cands)))
            self.json_scroll.show()
            self._populate_candidate_rows(
                self.json_list_lay,
                self.json_list_vp,
                cands,
                self._json_checks,
                show_target=True,
            )
        self._sync_footer_state()

    # ------------------------------------------------------------------ Import Step 2: Review & Edit (E3)
    def _enter_review(self, source_mode: str, selected: list[ParsedImportCandidate]) -> None:
        self._source_mode_before_review = source_mode
        self._in_review = True
        self._review_items = []
        for cand in selected:
            p = cand.profile
            self._review_items.append(
                {
                    "candidate": cand,
                    "server_id": p.server_id,
                    "name": p.name,
                    "transport": p.transport,
                    "target": p.command if p.transport == TRANSPORT_STDIO else p.url,
                    "args": shlex.join(p.args) if p.args else "",
                    "cwd": p.cwd,
                    "min_profile": p.min_profile if p.min_profile in ("safe", "allowlist", "full") else "allowlist",
                    "timeout": float(p.timeout_seconds or 30.0),
                    "allow_local": bool(p.allow_local_endpoint),
                    "warnings": list(cand.warnings),
                }
            )
        self._active_review_idx = 0
        self.mode_bar.hide()
        self.test_btn.hide()
        self.back_btn.show()
        self.primary_btn.setText(tr("gateway.modal.btn_import"))
        self.setWindowTitle(tr("gateway.modal.title_import"))
        self.review_heading_lbl.setText(
            tr("gateway.modal.review_title", count=len(self._review_items))
        )

        # Secret import explicit opt-in checkbox (names only, never values!)
        secret_keys: list[str] = []
        for cand in selected:
            for k in sorted(cand.secret_env):
                secret_keys.append(k)
            if cand.bearer_token:
                secret_keys.append("Authorization")
            for k in sorted(cand.secret_headers):
                secret_keys.append(k)
        unique_secret_keys = list(dict.fromkeys(secret_keys))
        if unique_secret_keys:
            self.rev_import_secrets_chk.setText(
                tr("gateway.modal.review_secrets_chk", keys=", ".join(unique_secret_keys))
            )
            self.rev_import_secrets_chk.setChecked(False)
            self.rev_import_secrets_chk.show()
        else:
            self.rev_import_secrets_chk.setChecked(False)
            self.rev_import_secrets_chk.hide()

        has_stdio = any(cand.profile.transport == TRANSPORT_STDIO for cand in selected)
        self.rev_approve_stdio_chk.setChecked(False)
        self.rev_approve_stdio_chk.setVisible(has_stdio)

        self.rev_confirm_chk.setChecked(False)
        self._rebuild_review_selector()
        self._load_review_item(0)
        self.stack.setCurrentIndex(3)
        self._sync_footer_state()
        self.adjustSize()

    def _exit_review(self) -> None:
        self.set_mode(self._source_mode_before_review)

    def _assign_unique_id_to_active_review_item(self) -> None:
        if not (0 <= self._active_review_idx < len(self._review_items)):
            return
        item = self._review_items[self._active_review_idx]
        taken = {p.server_id for p in self.store.list_profiles()}
        for idx, other in enumerate(self._review_items):
            if idx != self._active_review_idx:
                sid = str(other.get("server_id") or "").strip().lower()
                if sid:
                    taken.add(sid)
        new_id = allocate_unique_server_id(str(item.get("server_id") or item.get("name") or "server"), taken)
        item["server_id"] = new_id
        self.rev_id_edit.setText(new_id)

    def _skip_active_review_item(self) -> None:
        if not (0 <= self._active_review_idx < len(self._review_items)):
            return
        self._review_items.pop(self._active_review_idx)
        if not self._review_items:
            self._exit_review()
            return
        self._active_review_idx = min(self._active_review_idx, len(self._review_items) - 1)
        self.review_heading_lbl.setText(
            tr("gateway.modal.review_title", count=len(self._review_items))
        )
        has_stdio = any(it.get("transport") == TRANSPORT_STDIO for it in self._review_items)
        self.rev_approve_stdio_chk.setVisible(has_stdio)
        if not has_stdio:
            self.rev_approve_stdio_chk.setChecked(False)
        self._rebuild_review_selector()
        self._load_review_item(self._active_review_idx)
        self._sync_footer_state()

    def _rebuild_review_selector(self) -> None:
        self._clear_layout(self.review_selector_lay)
        if len(self._review_items) <= 1:
            self.review_selector_scroll.hide()
            return
        self.review_selector_scroll.show()
        for idx, item in enumerate(self._review_items):
            btn = QPushButton(
                f"{item['name']} ({item['server_id']}) · {item['transport']}",
                self.review_selector_vp,
            )
            btn.setObjectName("ModalSegmentBtn")
            btn.setCheckable(True)
            btn.setChecked(idx == self._active_review_idx)
            btn.setAutoDefault(False)
            btn.clicked.connect(lambda _c=False, i=idx: self._load_review_item(i))
            self.review_selector_lay.addWidget(btn)
        self.review_selector_lay.addStretch(1)

    def _load_review_item(self, idx: int) -> None:
        if not (0 <= idx < len(self._review_items)):
            return
        self._active_review_idx = idx
        item = self._review_items[idx]
        is_stdio = item["transport"] == TRANSPORT_STDIO

        for w in (
            self.rev_name_edit,
            self.rev_id_edit,
            self.rev_target_edit,
            self.rev_args_edit,
            self.rev_cwd_edit,
            self.rev_profile_combo,
            self.rev_timeout_spin,
            self.rev_allow_local_chk,
        ):
            w.blockSignals(True)

        self.rev_name_edit.setText(str(item["name"]))
        self.rev_id_edit.setText(str(item["server_id"]))
        self.rev_target_lbl.setText(tr("gateway.dlg.command" if is_stdio else "gateway.modal.url"))
        self.rev_target_edit.setText(str(item["target"]))
        self.rev_args_lbl.setVisible(is_stdio)
        self.rev_args_edit.setVisible(is_stdio)
        self.rev_args_edit.setText(str(item["args"]))
        self.rev_cwd_lbl.setVisible(is_stdio)
        self.rev_cwd_row.setVisible(is_stdio)
        self.rev_cwd_edit.setText(str(item["cwd"]))
        self.rev_profile_combo.setCurrentIndex(
            max(self.rev_profile_combo.findData(str(item["min_profile"])), 0)
        )
        self.rev_timeout_spin.setValue(float(item["timeout"]))  # type: ignore[arg-type]
        self.rev_allow_local_chk.setVisible(not is_stdio)
        self.rev_allow_local_chk.setChecked(bool(item["allow_local"]))

        for w in (
            self.rev_name_edit,
            self.rev_id_edit,
            self.rev_target_edit,
            self.rev_args_edit,
            self.rev_cwd_edit,
            self.rev_profile_combo,
            self.rev_timeout_spin,
            self.rev_allow_local_chk,
        ):
            w.blockSignals(False)

        warnings = [str(x) for x in (item["warnings"] or [])]  # type: ignore[attr-defined]
        if warnings:
            self.rev_warnings_lbl.setText("\n".join(warnings))
            self.rev_warnings_lbl.show()
        else:
            self.rev_warnings_lbl.hide()

        self._rebuild_review_selector()
        self._validate_review_items()

    def _on_review_field_edited(self, *_args: object) -> None:
        if not (0 <= self._active_review_idx < len(self._review_items)):
            return
        item = self._review_items[self._active_review_idx]
        item["name"] = self.rev_name_edit.text().strip()
        item["server_id"] = self.rev_id_edit.text().strip().lower()
        item["target"] = self.rev_target_edit.text().strip()
        item["args"] = self.rev_args_edit.text().strip()
        item["cwd"] = self.rev_cwd_edit.text().strip()
        item["min_profile"] = str(self.rev_profile_combo.currentData() or "allowlist")
        item["timeout"] = float(self.rev_timeout_spin.value())
        item["allow_local"] = self.rev_allow_local_chk.isChecked()
        self._sync_footer_state()

    def _prepare_review_batch(
        self,
        *,
        import_secrets: bool,
        approve_stdio_execution: bool = False,
    ) -> tuple[
        list[
            tuple[
                UpstreamServerProfile,
                dict[str, str] | None,
                str | None,
                dict[str, str] | None,
            ]
        ],
        list[str],
    ]:
        seen_ids: set[str] = set()
        errors: list[str] = []
        entries: list[
            tuple[
                UpstreamServerProfile,
                dict[str, str] | None,
                str | None,
                dict[str, str] | None,
            ]
        ] = []
        for item in self._review_items:
            cand = item["candidate"]
            assert isinstance(cand, ParsedImportCandidate)
            sid = str(item["server_id"]).strip().lower()
            label = str(item["name"] or sid or "<unnamed>")
            if not sid:
                errors.append(tr("gateway.modal.id_conflict", sid=""))
            elif self.store.get(sid) is not None:
                errors.append(tr("gateway.modal.id_conflict", sid=sid))
            elif sid in seen_ids:
                errors.append(tr("gateway.modal.id_duplicate_batch", sid=sid))
            if sid:
                seen_ids.add(sid)

            is_stdio = cand.profile.transport == TRANSPORT_STDIO
            prof_dict = {
                **cand.profile.to_dict(),
                "server_id": sid,
                "name": str(item["name"]) or sid,
                "command": str(item["target"]) if is_stdio else "",
                "args": list(_split_args(str(item["args"]))) if is_stdio else [],
                "cwd": str(item.get("cwd") or "") if is_stdio else "",
                "url": "" if is_stdio else str(item["target"]),
                "min_profile": str(item["min_profile"]),
                "timeout_seconds": float(item["timeout"]),  # type: ignore[arg-type]
                "allow_local_endpoint": False if is_stdio else bool(item["allow_local"]),
                "enabled": False,
                "autostart": False,
                # Separate config saving from STDIO execution approval: imported STDIO remains
                # unapproved until explicitly confirmed by the owner.
                "approved_by_owner": bool(approve_stdio_execution) if is_stdio else True,
            }
            if not import_secrets and cand.profile.auth_mode in (AUTH_BEARER, AUTH_HEADERS):
                prof_dict["auth_mode"] = AUTH_NONE
            prof = UpstreamServerProfile.from_dict(prof_dict)
            for msg in self.store.validate_profile(prof):
                errors.append(f"{label} ({sid or '?'}): {msg}")
            entries.append(
                (
                    prof,
                    (cand.secret_env or None) if import_secrets else None,
                    cand.bearer_token if import_secrets else None,
                    (cand.secret_headers or None) if import_secrets else None,
                )
            )
        return entries, list(dict.fromkeys(errors))

    def _validate_review_items(self) -> bool:
        if not self._review_items:
            self.rev_conflict_lbl.hide()
            self.rev_conflict_actions.hide()
            return False
        _entries, errors = self._prepare_review_batch(
            import_secrets=self.rev_import_secrets_chk.isChecked(),
            approve_stdio_execution=self.rev_approve_stdio_chk.isChecked(),
        )
        if errors:
            self.rev_conflict_lbl.setText("\n".join(errors))
            self.rev_conflict_lbl.show()
            self.rev_conflict_actions.show()
            return False
        self.rev_conflict_lbl.hide()
        self.rev_conflict_actions.hide()
        return True

    def done(self, result: int) -> None:
        self.manual_form.shutdown_workers(cleanup_staged=(result != int(QDialog.DialogCode.Accepted)))
        super().done(result)

    def closeEvent(self, event: QCloseEvent | None) -> None:  # noqa: N802
        self.manual_form.shutdown_workers(
            cleanup_staged=(self.result() != int(QDialog.DialogCode.Accepted))
        )
        super().closeEvent(event)

    # ------------------------------------------------------------------ primary action
    def _on_primary_clicked(self) -> None:
        if not self._in_review and self._current_mode == self.MODE_MANUAL:
            prof = self.manual_form.save_to_store()
            if prof is not None:
                self.saved_server_ids = [prof.server_id]
                self.accept()
            return

        if not self._in_review:
            checks = self._client_checks if self._current_mode == self.MODE_CLIENT else self._json_checks
            selected = self._selected_candidates(checks)
            if not selected:
                SilentMessageBox.warning(self, self.windowTitle(), tr("gateway.import.no_servers"))
                return
            self._enter_review(self._current_mode, selected)
            return

        if not self.rev_confirm_chk.isChecked():
            SilentMessageBox.warning(self, self.windowTitle(), tr("gateway.wizard.need_approval"))
            return
        import_secrets = self.rev_import_secrets_chk.isChecked()
        approve_stdio = self.rev_approve_stdio_chk.isChecked()
        prepared, pre_errors = self._prepare_review_batch(
            import_secrets=import_secrets,
            approve_stdio_execution=approve_stdio,
        )
        if pre_errors:
            self.rev_conflict_lbl.setText("\n".join(pre_errors))
            self.rev_conflict_lbl.show()
            SilentMessageBox.warning(self, self.windowTitle(), "\n".join(pre_errors))
            return

        try:
            batch_errors = self.store.upsert_batch(
                prepared,
                require_new=True,
                expected_stamp=self._expected_stamp,
            )
        except GatewayConfigConflictError as exc:
            msg = tr("gateway.conflict.modal", reason=SecretRedactor().redact_text(str(exc)))
            self.rev_conflict_lbl.setText(msg)
            self.rev_conflict_lbl.show()
            SilentMessageBox.warning(self, self.windowTitle(), msg)
            return
        except Exception as exc:  # noqa: BLE001
            SilentMessageBox.warning(
                self,
                self.windowTitle(),
                tr("gateway.modal.import_storage_error", reason=SecretRedactor().redact_text(str(exc))),
            )
            return

        if batch_errors:
            self.rev_conflict_lbl.setText("\n".join(batch_errors))
            self.rev_conflict_lbl.show()
            SilentMessageBox.warning(self, self.windowTitle(), "\n".join(batch_errors))
            return

        self.saved_server_ids = [prof.server_id for prof, _se, _b, _sh in prepared]
        self.accept()
