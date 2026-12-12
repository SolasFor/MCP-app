"""Connections & Transports page: flat hairline sections for providers, owner token, and proxy."""
from __future__ import annotations

from datetime import datetime

from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtGui import QAction, QGuiApplication, QKeyEvent, QMouseEvent, QResizeEvent
from PyQt6.QtWidgets import (
    QBoxLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app.config import (
    PROVIDER_CF_NAMED,
    PROVIDER_CF_QUICK,
    PROVIDER_NGROK,
    PROVIDER_LOCAL,
    PROVIDER_TAILSCALE,
)
from app.ui import icons, theme
from app.ui.components.cards import Badge, Divider, ErrorBanner, FlowLayout, Section
from app.ui.components.context_menu import menu_icon
from app.ui.i18n import LANG_EN, i18n, tr
from app.ui.pages.base import PageScaffold
from app.ui.proxy_page import ProxyPage
from app.ui.widgets import StatusDot


def _button(text: str = "", obj_name: str | None = None) -> QPushButton:
    btn = QPushButton(text)
    if obj_name:
        btn.setObjectName(obj_name)
    if obj_name in ("Link", "SubtleLink"):
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
    return btn


_PROVIDER_SPEC = (
    (PROVIDER_CF_QUICK, "cf_quick"),
    (PROVIDER_CF_NAMED, "cf_named"),
    (PROVIDER_NGROK, "ngrok"),
    (PROVIDER_TAILSCALE, "tailscale"),
)


_PROVIDER_LABELS = {
    PROVIDER_CF_QUICK: "Cloudflare Quick Tunnel",
    PROVIDER_CF_NAMED: "Cloudflare Named Tunnel",
    PROVIDER_NGROK: "ngrok",
    PROVIDER_TAILSCALE: "Tailscale Funnel",
    PROVIDER_LOCAL: "Localhost",
}


def _known_reason_text(reason: str) -> str:
    from app.ui.i18n import _STRINGS

    clean = str(reason or "").strip()
    if not clean:
        return ""
    key = f"conn.recovery.reason.{clean}"
    if key in _STRINGS.get(i18n.language, {}):
        return tr(key)
    return clean


def friendly_connection_summary(state: str, reason: str) -> str:
    """Return concise localized human-readable summary for the current connection state."""
    reason_txt = _known_reason_text(reason)
    if state == "healthy":
        return tr("conn.status.friendly.healthy")
    if state == "stopped":
        return tr("conn.status.friendly.stopped")
    if state == "backoff":
        base = tr("conn.status.friendly.backoff")
        return f"{base} ({reason_txt})" if reason_txt else base
    if state == "degraded":
        return tr("conn.status.friendly.degraded", reason=reason_txt or tr("conn.recovery.state.degraded"))
    if state == "blocked":
        return tr("conn.status.friendly.blocked", reason=reason_txt or tr("conn.recovery.state.blocked"))
    if state == "exhausted":
        return tr("conn.status.friendly.exhausted", reason=reason_txt or tr("conn.recovery.state.exhausted"))
    return tr("conn.status.friendly.unknown")


def format_connection_history_entry(row: dict) -> tuple[str, str]:
    """Return `(localized_line, raw_diagnostic)` for one ConnectionHistory row."""
    ts = float(row.get("ts") or 0.0)
    stamp = datetime.fromtimestamp(ts).strftime("%d.%m %H:%M:%S") if ts > 0 else "—"
    provider_id = str(row.get("provider") or "")
    provider_lbl = _PROVIDER_LABELS.get(provider_id, provider_id or "—")
    event = str(row.get("event") or "")
    result = str(row.get("result") or "")
    reason = str(row.get("reason") or "")

    from app.ui.i18n import _STRINGS

    state_key = f"conn.recovery.state.{event}"
    ev_txt = tr(state_key) if state_key in _STRINGS.get(i18n.language, {}) else event
    reason_txt = _known_reason_text(reason)
    marker = "✓" if result == "ok" else ("⚠" if result == "warn" else "✖")
    en = i18n.language == LANG_EN
    sep = " — " if reason_txt else ""
    summary = f"{stamp} {marker} {provider_lbl}: {ev_txt}{sep}{reason_txt}".strip()
    raw = " · ".join(p for p in (provider_id, event, result, reason) if p)
    if raw and not reason_txt:
        summary = f"{stamp} {marker} {provider_lbl}: {ev_txt or ('event' if en else 'событие')}"
    if raw:
        summary += f"  [{raw}]"
    return summary, raw


class ProviderChoiceRow(QFrame):
    """Select exactly one provider through the existing confirmation handler."""

    selected = pyqtSignal()

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("ProviderRow")
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setCursor(Qt.CursorShape.ArrowCursor)
        self.setProperty("selected", False)

    def mouseReleaseEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event is not None and event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            if not self.property("selected"):
                self.selected.emit()
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event: QKeyEvent | None) -> None:  # noqa: N802
        if event is not None and event.key() in (Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_Enter):
            if not self.property("selected"):
                self.selected.emit()
            event.accept()
            return
        super().keyPressEvent(event)

    def set_selected(self, selected: bool) -> None:
        if bool(self.property("selected")) != selected:
            self.setProperty("selected", selected)
            self.style().unpolish(self)
            self.style().polish(self)


class ConnectionsPage(PageScaffold):
    """Transport provider selector/diagnostics, owner Bearer token editor, and proxy settings."""

    provider_selected = pyqtSignal(str)
    provider_configure_requested = pyqtSignal(str)
    provider_diagnose_requested = pyqtSignal(str)
    provider_guide_requested = pyqtSignal(str, arguments=["provider_id"])
    purge_openai_secret_requested = pyqtSignal()
    token_edited = pyqtSignal(str)
    token_save_requested = pyqtSignal()
    token_generate_requested = pyqtSignal()
    copy_requested = pyqtSignal(str, object)
    retry_requested = pyqtSignal()
    stop_requested = pyqtSignal()
    diagnostics_requested = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(scroll=True, parent=parent)
        self._migration_source = ""
        # The complete connection form lives in a single, softly outlined surface.
        outer_content = self.content
        self.connection_panel = QFrame()
        self.connection_panel.setObjectName("ConnectionPanel")
        self.content = QVBoxLayout(self.connection_panel)
        self.canvas_layout.setContentsMargins(24, 0, 24, 0)
        self.content.setContentsMargins(0, 0, 0, 0)
        self.content.setSpacing(18)
        outer_content.addWidget(self.connection_panel)
        outer_content.addStretch(1)

        self.migration_banner = ErrorBanner()
        self.purge_openai_secret_btn = _button("", "Danger")
        self.purge_openai_secret_btn.clicked.connect(self.purge_openai_secret_requested.emit)
        self.migration_banner.actions_layout.addWidget(self.purge_openai_secret_btn)
        self.migration_banner.hide()
        self.content.addWidget(self.migration_banner)

        self.diagnostics_button = _button("", "ManagementAction")
        self.diagnostics_button.clicked.connect(self.diagnostics_requested.emit)
        self.header_actions.addWidget(self.diagnostics_button)
        self.header_stop = _button("", "Danger")
        self.header_stop.setProperty("serviceStop", True)
        self.header_stop.clicked.connect(self.stop_requested.emit)
        self.header_actions.addWidget(self.header_stop)
        self._snapshot: dict = {}
        self.active_section = Section(spacing=6)
        self.active_title = self.active_section.header
        self.connection_dot = StatusDot(diameter=7)
        self.active_title.right_box.setSpacing(3)
        self.active_title.right_box.addWidget(self.connection_dot)
        self.connection_state = Badge()
        self.connection_state.setProperty("connectionStatus", True)
        self.active_title.right_box.addWidget(self.connection_state)
        self.friendly_status_lbl = QLabel()
        self.friendly_status_lbl.setObjectName("Hint")
        self.friendly_status_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.friendly_status_lbl.setWordWrap(True)
        self.active_section.body.addWidget(self.friendly_status_lbl)
        endpoint_row = QHBoxLayout()
        self.endpoint = QLineEdit()
        self.endpoint.setReadOnly(True)
        self.endpoint.setObjectName("Mono")
        self.endpoint.setMinimumWidth(0)
        self.endpoint.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.copy_endpoint = _button()
        self.copy_endpoint.clicked.connect(lambda: self.copy_requested.emit("url", self.copy_endpoint))
        endpoint_row.addWidget(self.endpoint, 1)
        endpoint_row.addWidget(self.copy_endpoint)
        self.endpoint_label = QLabel()
        self.endpoint_label.setObjectName("Hint")
        self.active_section.body.addWidget(self.endpoint_label)
        self.active_section.body.addLayout(endpoint_row)
        self.connection_fields: dict[str, tuple[QLabel, QLabel]] = {}
        for field in ("local", "tunnel", "public", "auth", "latency"):
            row = QWidget()
            row.setObjectName("ReferenceKV")
            row.setMinimumHeight(38)
            layout = QHBoxLayout(row)
            layout.setContentsMargins(0, 7, 0, 7)
            key, val = QLabel(), QLabel()
            key.setObjectName("Hint")
            val.setObjectName("ReferenceValue")
            val.setTextFormat(Qt.TextFormat.PlainText)
            val.setWordWrap(True)
            val.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            layout.addWidget(key, 2)
            layout.addWidget(val, 3)
            self.active_section.body.addWidget(row)
            self.connection_fields[field] = key, val
        self.measurements = QLabel()
        self.measurements.setObjectName("Hint")
        self.measurements.setWordWrap(True)
        self.active_section.body.addWidget(self.measurements)
        self.url_warning = QLabel()
        self.url_warning.setObjectName("Warning")
        self.url_warning.setWordWrap(True)
        self.url_warning.hide()
        self.active_section.body.addWidget(self.url_warning)
        self.recovery_inline_lbl = QLabel()
        self.recovery_inline_lbl.setObjectName("Hint")
        self.recovery_inline_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.recovery_inline_lbl.setWordWrap(True)
        self.recovery_inline_lbl.hide()
        self.active_section.body.addWidget(self.recovery_inline_lbl)


        # --- Section 1: Compact, aligned transport rows
        self.providers_section = Section(spacing=6)
        self.providers_header = self.providers_section.header

        # provider_id -> (key, name_label, active_badge, select_btn, menu_btn, menu)
        self.provider_rows: dict[
            str,
            tuple[str, QLabel, Badge, QPushButton, QPushButton, QMenu],
        ] = {}
        list_col = QVBoxLayout()
        list_col.setContentsMargins(0, 2, 0, 0)
        list_col.setSpacing(0)
        self._providers_layout = list_col
        self._provider_widgets: dict[str, ProviderChoiceRow] = {}
        self._provider_descriptions: dict[str, QLabel] = {}
        for pid, key in _PROVIDER_SPEC:
            row_w = ProviderChoiceRow()
            row_w.selected.connect(lambda p=pid: self.provider_selected.emit(p))
            row_w.setMinimumHeight(58)
            row = QHBoxLayout(row_w)
            row.setContentsMargins(7, 7, 7, 7)
            row.setSpacing(11)

            name = QLabel()
            name.setObjectName("ProviderName")
            name.setWordWrap(True)
            name.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            name.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            active_badge = Badge("", variant="ok")
            active_badge.setObjectName("Hint")
            active_badge.hide()
            badge_slot = QWidget()
            badge_slot.setFixedWidth(76)
            badge_layout = QHBoxLayout(badge_slot)
            badge_layout.setContentsMargins(0, 0, 0, 0)
            badge_layout.addStretch(1)
            badge_layout.addWidget(active_badge)

            select_btn = _button("", "ProviderSelect")
            select_btn.setCheckable(True)
            select_btn.setFixedSize(15, 15)
            select_btn.clicked.connect(lambda _c=False, p=pid: self.provider_selected.emit(p))
            menu_btn = _button("", "ProviderMenu")
            menu_btn.setFixedSize(24, 25)
            menu_btn.setIconSize(QSize(15, 15))
            menu_btn.setIcon(icons.vector_icon("more", theme.TEXT_MUTED, 15))
            menu_btn.setCursor(Qt.CursorShape.ArrowCursor)
            menu = QMenu(menu_btn)
            configure = QAction(menu)
            menu.addAction(configure)
            configure.triggered.connect(lambda _c=False, p=pid: self.provider_configure_requested.emit(p))
            diagnose = QAction(menu)
            menu.addAction(diagnose)
            diagnose.triggered.connect(lambda _c=False, p=pid: self.provider_diagnose_requested.emit(p))
            menu.addSeparator()
            guide = QAction(menu)
            menu.addAction(guide)
            guide.triggered.connect(lambda _c=False, p=pid: self.provider_guide_requested.emit(p))
            menu_btn.setMenu(menu)
            row_w.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            row_w.customContextMenuRequested.connect(
                lambda pos, w=row_w, m=menu: m.popup(w.mapToGlobal(pos))
            )

            row.addWidget(select_btn, 0)
            labels = QVBoxLayout()
            labels.setSpacing(1)
            labels.addWidget(name)
            desc = QLabel()
            desc.setObjectName("Hint")
            desc.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            desc.setWordWrap(True)
            self._provider_descriptions[pid] = desc
            labels.addWidget(desc)
            row.addLayout(labels, 1)
            # The selection radio is the visible status; retain the state label for accessibility.
            badge_slot.setParent(row_w)
            badge_slot.hide()
            row.addWidget(menu_btn, 0)
            list_col.addWidget(row_w)
            self._provider_widgets[pid] = row_w
            self.provider_rows[pid] = (key, name, active_badge, select_btn, menu_btn, menu)
        # Reference order is Named, Quick, ngrok, Tailscale (the selected entry never moves).
        list_col.removeWidget(self._provider_widgets[PROVIDER_CF_NAMED])
        list_col.insertWidget(0, self._provider_widgets[PROVIDER_CF_NAMED])
        self.providers_section.body.addLayout(list_col)
        self.provider_note = QLabel()
        self.provider_note.setObjectName("Hint")
        self.provider_note.setWordWrap(True)
        self.providers_section.body.addWidget(self.provider_note)

        recovery_actions = FlowLayout(spacing=8)
        self.retry_button = _button()
        self.retry_button.clicked.connect(self.retry_requested.emit)
        recovery_actions.addWidget(self.retry_button)
        self.active_section.body.addLayout(recovery_actions)

        self.connection_columns = QBoxLayout(QBoxLayout.Direction.TopToBottom)
        self.connection_columns.setSpacing(18)
        status_column = QVBoxLayout()
        status_column.setSpacing(16)
        status_column.addWidget(self.active_section)
        status_column.addStretch(1)
        provider_column = QVBoxLayout()
        provider_column.setSpacing(16)
        provider_column.addWidget(self.providers_section)
        provider_column.addStretch(1)
        self.connection_columns.addLayout(status_column, 140)
        self.connection_columns.addLayout(provider_column, 100)
        for panel in (self.active_section, self.providers_section):
            panel.setObjectName("ReferenceSection")
            panel.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            panel.body.setContentsMargins(16, 14, 16, 14)
            panel.body.setSpacing(0)
        self.content.addLayout(self.connection_columns)
        self.content.addWidget(Divider())

        # --- Section 2: MCP Owner Token
        self.token_section = Section(spacing=8)
        self.token_header = self.token_section.header

        t_input_row = QHBoxLayout()
        t_input_row.setSpacing(6)
        self.token_edit = QLineEdit()
        self.token_edit.setObjectName("OwnerTokenInput")
        self.token_edit.setFixedHeight(36)
        self.token_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.token_edit.setMinimumWidth(140)
        self.token_edit.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.token_edit.textEdited.connect(self.token_edited.emit)
        self.token_edit.returnPressed.connect(self.token_save_requested.emit)
        self.token_eye = _button("", "OwnerTokenIcon")
        self.token_eye.setFixedSize(29, 29)
        self.token_eye.setIconSize(QSize(15, 15))
        self.token_eye.clicked.connect(self.toggle_token_visibility)
        self.token_copy = _button("", "OwnerTokenIcon")
        self.token_copy.setFixedSize(29, 29)
        self.token_copy.setIconSize(QSize(15, 15))
        self.token_copy.setProperty("iconOnly", True)
        self.token_copy.clicked.connect(lambda: self.copy_requested.emit("token", self.token_copy))
        t_input_row.addWidget(self.token_edit, 1)
        t_input_row.addWidget(self.token_eye, 0)
        t_input_row.addWidget(self.token_copy, 0)
        self.token_section.body.addLayout(t_input_row)

        t_actions = FlowLayout(spacing=6)
        self.token_paste = _button("", "Ghost")
        self.token_paste.clicked.connect(self._paste_token)
        self.token_gen = _button("")
        self.token_gen.clicked.connect(self.token_generate_requested.emit)
        self.token_save = _button("", "Accent")
        self.token_save.clicked.connect(self.token_save_requested.emit)
        self.token_save.hide()
        # Keep paste/generate available in the token field's context menu.
        # The explicit Save action appears only for unsaved edits.
        self.token_paste.setParent(self)
        self.token_gen.setParent(self)
        self.token_paste.hide()
        self.token_gen.hide()
        t_actions.addWidget(self.token_save)
        self.token_section.body.addLayout(t_actions)
        self.token_edit.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.token_edit.customContextMenuRequested.connect(self._open_token_menu)

        self.token_error = QLabel("")
        self.token_error.setObjectName("Error")
        self.token_error.setWordWrap(True)
        self.token_error.hide()
        self.token_section.body.addWidget(self.token_error)

        self.token_warning = QLabel("")
        self.token_warning.setObjectName("Hint")
        self.token_warning.setWordWrap(True)
        self.token_warning.hide()
        self.token_section.body.addWidget(self.token_warning)
        self.content.addWidget(self.token_section)

        self.content.addWidget(Divider())

        # --- Section 3: Proxy
        self.proxy_section = Section(spacing=8)
        self.proxy_section.setObjectName("ReferenceSection")
        self.proxy_section.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.proxy_section.body.setContentsMargins(16, 14, 16, 14)
        self.proxy_title = self.proxy_section.header.title_label
        self.proxy_page = ProxyPage()
        self.proxy_section.body.addWidget(self.proxy_page)
        self.content.addWidget(self.proxy_section)

        self.retranslate()
        self.apply_theme()

    def resizeEvent(self, event: QResizeEvent | None) -> None:  # noqa: N802
        super().resizeEvent(event)
        if hasattr(self, "connection_columns"):
            direction = (QBoxLayout.Direction.LeftToRight if self.width() >= 650
                         else QBoxLayout.Direction.TopToBottom)
            if self.connection_columns.direction() != direction:
                self.connection_columns.setDirection(direction)

    def _open_token_menu(self, pos) -> None:  # noqa: ANN001
        menu = self.token_edit.createStandardContextMenu()
        menu.addSeparator()
        editable = self.token_edit.isEnabled() and not self.token_edit.isReadOnly()
        paste = menu.addAction(menu_icon("clipboard"), tr("conn.token.paste_all"))
        paste.setEnabled(editable and self.token_paste.isEnabled())
        paste.triggered.connect(self.token_paste.click)
        generate = menu.addAction(menu_icon("key"), tr("conn.token.generate_new"))
        generate.setEnabled(editable and self.token_gen.isEnabled())
        generate.triggered.connect(self.token_gen.click)
        menu.exec(self.token_edit.mapToGlobal(pos))
        menu.deleteLater()

    def _paste_token(self) -> None:
        clip = QGuiApplication.clipboard()
        raw = clip.text().rstrip("\r\n") if clip is not None else ""
        if raw == "":
            return
        self.token_edit.setText(raw)
        self.token_edited.emit(raw)

    def set_token_visible(self, visible: bool) -> None:
        self.token_edit.setEchoMode(
            QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
        )
        label = tr("conn.token.hide" if visible else "conn.token.show")
        self.token_eye.setToolTip(label)
        self.token_eye.setAccessibleName(label)
        self.token_eye.setIcon(icons.vector_icon("eye", theme.ACCENT if visible else theme.TEXT_MUTED, 15))

    def toggle_token_visibility(self) -> None:
        self.set_token_visible(self.token_edit.echoMode() == QLineEdit.EchoMode.Password)

    def refresh_providers(
        self,
        *,
        active_provider: str,
        statuses: dict[str, dict] | None = None,  # noqa: ARG002
        has_domain: bool = False,  # noqa: ARG002
    ) -> None:
        for pid, (_key, _name, active_badge, select_btn, _cfg, _diag) in self.provider_rows.items():
            is_active = pid == active_provider
            active_badge.setVisible(is_active)
            if is_active:
                active_badge.setText(tr("conn.badge.active"))
                active_badge.set_variant("neutral")
            select_btn.setChecked(is_active)
            select_btn.setEnabled(not is_active)
            self._provider_widgets[pid].set_selected(is_active)

    def refresh_recovery(self, snapshot: dict) -> None:
        self._snapshot = snapshot
        state = snapshot.get("state", "stopped")
        provider = snapshot.get("provider", "")
        names = dict(_PROVIDER_SPEC)
        provider_name = tr(f"conn.provider.{names[provider]}") if provider in names else tr("conn.provider.none")
        self.active_title.set_texts(tr("conn.reference.active"))
        self.endpoint_label.setText(tr("conn.reference.local_endpoint" if provider == PROVIDER_LOCAL else "conn.reference.endpoint"))
        self.connection_state.setText(tr(f"conn.recovery.state.{state}"))
        variant = ("ok" if state == "healthy" else "err" if state in ("blocked", "exhausted")
                   else "neutral" if state == "stopped" else "warn")
        self.connection_state.set_variant(variant)
        self.connection_dot.set_state({"ok": theme.OK, "warn": theme.WARN, "err": theme.ERR}.get(variant, theme.IDLE))
        url = snapshot.get("url", "") or (snapshot.get("local_url", "") if provider == PROVIDER_LOCAL else "")
        self.endpoint.setPlaceholderText(tr("conn.reference.waiting_endpoint"))
        self.endpoint.setText(url)
        self.endpoint.setToolTip(url)
        self.copy_endpoint.setEnabled(bool(url))
        self.retry_button.setVisible(state in ("blocked", "exhausted", "degraded", "offline", "unknown", "backoff"))
        self.header_stop.setVisible(bool(snapshot.get("wanted")))
        endpoint_visible = bool(url) or state != "stopped"
        for widget in (self.endpoint_label, self.endpoint, self.copy_endpoint):
            widget.setVisible(endpoint_visible)
        self.retry_button.setEnabled(state in ("blocked", "exhausted", "degraded", "offline", "unknown", "backoff"))
        delay = snapshot.get("next_delay")
        reason = str(snapshot.get("reason") or "")
        attempt = int(snapshot.get("attempt", 0) or 0)
        max_attempts = int(snapshot.get("max_attempts", 5) or 5)

        self.friendly_status_lbl.setText(friendly_connection_summary(state, reason))
        self.friendly_status_lbl.setVisible(state != "stopped")
        if state == "healthy":
            self.friendly_status_lbl.setStyleSheet(f"color: {theme.TEXT}; font-weight: 500;")
        elif state in ("blocked", "exhausted"):
            self.friendly_status_lbl.setStyleSheet(f"color: {theme.ERR}; font-weight: 500;")
        elif state in ("degraded", "backoff", "offline", "unknown"):
            self.friendly_status_lbl.setStyleSheet(f"color: {theme.WARN}; font-weight: 500;")
        else:
            self.friendly_status_lbl.setStyleSheet("")

        reason_text = _known_reason_text(reason) if reason else tr("conn.recovery.no_error")
        recovery_active = (
            state not in ("stopped", "healthy")
            or attempt > 0
            or delay is not None
            or bool(reason)
        )
        inline_text = (
            tr("conn.recovery.detail", attempt=attempt, maximum=max_attempts, reason=reason_text)
            + (tr("conn.recovery.next", seconds=f"{delay:.1f}") if delay is not None else "")
        )
        self.recovery_inline_lbl.setText(inline_text)
        self.recovery_inline_lbl.setVisible(recovery_active and (bool(reason) or delay is not None or attempt > 0))
        unknown = tr("conn.recovery.unmeasured")
        uptime, latency, failures = (snapshot.get(key) for key in ("uptime", "latency_ms", "failures"))
        self.measurements.setText(tr("conn.recovery.measurements",
                                    uptime=f"{uptime:.0f} s" if uptime is not None else unknown,
                                    latency=f"{latency:.0f} ms" if latency is not None else unknown,
                                    failures=str(failures) if failures is not None else unknown)
                                  + (" · " + tr("conn.recovery.stale") if snapshot.get("stale") else ""))
        self.measurements.setVisible(bool(snapshot.get("stale") or (failures and int(failures) > 0)))
        observations = snapshot.get("observations") or {}
        def observed(target: str) -> str:
            result = observations.get(target)
            if result == "healthy":
                return tr("conn.recovery.state.healthy")
            if result == "stale":
                return tr("conn.recovery.stale")
            return tr(f"conn.recovery.reason.{result}") if result else unknown
        local_url = str(snapshot.get("local_url") or "")
        local_detail = "\n".join(part for part in (observed("local") if observations.get("local") else "", local_url) if part)
        has_measurement = latency is not None or uptime is not None
        latency_detail = f"{latency:.0f} ms" if latency is not None else "—"
        uptime_detail = f"{uptime:.0f} s" if uptime is not None else "—"
        values = {
            "local": local_detail or unknown, "tunnel": provider_name,
            "public": observed("public"), "auth": observed("auth"),
            "latency": f"{latency_detail} / {uptime_detail}" if has_measurement else unknown,
        }
        present = {"local": bool(local_detail), "tunnel": bool(provider), "public": bool(observations.get("public")),
                   "auth": bool(observations.get("auth")), "latency": has_measurement}
        for field, (key, val) in self.connection_fields.items():
            key.parentWidget().setVisible(state != "stopped" or present[field])
            key.setText(tr(f"conn.reference.{field}"))
            val.setText(values[field])
            if field == "local":
                val.setToolTip(local_url)

        self.url_warning.setVisible(bool(snapshot.get("url_changed")))
        self.url_warning.setText(tr("conn.recovery.url_changed"))
        self.url_warning.setStyleSheet(f"color: {theme.WARN};")
        self.retry_button.setText(tr("conn.recovery.retry"))
        self.copy_endpoint.setText(tr("conn.recovery.copy"))

    def refresh_transport_status(self, *, is_quick: bool, has_domain: bool) -> None:
        self.refresh_providers(
            active_provider=PROVIDER_CF_QUICK if is_quick else PROVIDER_CF_NAMED,
            has_domain=has_domain,
        )

    def set_legacy_openai_migration(
        self,
        *,
        migrated: bool,
        has_secret: bool,
        migrated_from: str = "",
    ) -> None:
        self._migration_source = migrated_from or ("openai_tunnel" if (migrated or has_secret) else "")
        self.migration_banner.setVisible(bool(migrated or has_secret or self._migration_source == "local_only"))
        self.purge_openai_secret_btn.setVisible(has_secret)
        banner_key = (
            "conn.local_removed.banner"
            if self._migration_source == "local_only" and not has_secret
            else "conn.openai_removed.banner"
        )
        self.migration_banner.message_label.setText(tr(banner_key))

    def retranslate(self) -> None:
        self.set_header(tr("conn.title"), tr("conn.reference.lead"))
        banner_key = (
            "conn.local_removed.banner"
            if self._migration_source == "local_only"
            else "conn.openai_removed.banner"
        )
        self.migration_banner.message_label.setText(tr(banner_key))
        self.purge_openai_secret_btn.setText(tr("conn.openai_removed.purge_btn"))
        self.providers_header.set_texts(tr("conn.reference.method"))
        self.provider_note.setText(tr("conn.reference.provider_note"))
        self.diagnostics_button.setText(tr("conn.reference.diagnostics"))
        self.header_stop.setText(tr("home.btn.stop"))
        for _pid, (key, name, active_badge, select_btn, menu_btn, menu) in self.provider_rows.items():
            text = tr(f"conn.provider.{key}")
            name.setText({"cf_named":"Cloudflare Named Tunnel", "cf_quick":"Cloudflare Quick Tunnel", "ngrok":"ngrok", "tailscale":"Tailscale Funnel"}[key])
            name.setToolTip(text)
            self._provider_descriptions[_pid].setText(tr(f"conn.reference.provider.{key}"))
            active_badge.setText(tr("conn.badge.active"))
            select_btn.setToolTip(tr("conn.btn.select") + ": " + text)
            select_btn.setAccessibleName(tr("conn.btn.select") + ": " + text)
            self._provider_widgets[_pid].setAccessibleName(tr("conn.btn.select") + ": " + text)
            menu_btn.setToolTip(tr("conn.btn.more"))
            menu_btn.setAccessibleName(f"{text}: {tr('conn.btn.more')}")
            menu.setAccessibleName(menu_btn.accessibleName())
            configure, diagnose, _, guide = menu.actions()
            configure.setText(tr("conn.btn.configure"))
            diagnose.setText(tr("conn.btn.diagnose"))
            guide.setText(tr("conn.btn.guide"))
        self.token_header.set_texts(tr("conn.token.title"))
        self.token_edit.setToolTip(tr("conn.token.hint"))
        self.token_edit.setPlaceholderText(tr("conn.token.placeholder"))
        visible = self.token_edit.echoMode() == QLineEdit.EchoMode.Normal
        label = tr("conn.token.hide" if visible else "conn.token.show")
        self.token_eye.setToolTip(label)
        self.token_eye.setAccessibleName(label)
        self.token_eye.setIcon(icons.vector_icon("eye", theme.ACCENT if visible else theme.TEXT_MUTED, 15))
        self.token_paste.setText(tr("conn.token.paste"))
        self.token_save.setText(tr("conn.token.save"))
        self.token_copy.setToolTip(tr("conn.token.copy"))
        self.token_copy.setAccessibleName(tr("conn.token.copy"))
        self.token_gen.setText(tr("conn.token.gen"))
        self.proxy_title.setText(tr("conn.proxy.title"))
        self.proxy_page.retranslate()
        self.refresh_recovery(self._snapshot)

    def apply_theme(self) -> None:
        self.migration_banner.apply_theme()
        self.header_stop.setIcon(icons.vector_icon("stop", theme.TEXT_MUTED, 14))
        for _pid, (_k, _n, active_badge, _s, menu_btn, menu) in self.provider_rows.items():
            active_badge.set_variant("neutral")
            menu_btn.setIcon(icons.vector_icon("more", theme.TEXT_MUTED, 15))
            configure, diagnose, _, guide = menu.actions()
            configure.setIcon(menu_icon("settings"))
            diagnose.setIcon(menu_icon("activity"))
            guide.setIcon(menu_icon("info"))
        self.token_copy.setIcon(icons.vector_icon("copy", theme.TEXT_MUTED, 15))
        self.set_token_visible(self.token_edit.echoMode() == QLineEdit.EchoMode.Normal)
        self.refresh_recovery(self._snapshot)
