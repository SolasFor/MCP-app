"""Minimalist Home page matching the approved visual reference."""
from __future__ import annotations

from datetime import datetime

from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtGui import QResizeEvent
from PyQt6.QtWidgets import QBoxLayout, QGridLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from app.ui import icons, theme
from app.ui.components.cards import Card, CopyField, Divider, ErrorBanner, Section
from app.ui.i18n import tr
from app.ui.pages.base import PageScaffold
from app.ui.widgets import StatusDot, StatusRow


def _button(text: str = "", obj_name: str | None = None) -> QPushButton:
    btn = QPushButton(text)
    if obj_name:
        btn.setObjectName(obj_name)
    if obj_name in ("Link", "SubtleLink"):
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
    return btn


class HomePage(PageScaffold):
    """Primary operational view: server hero card, connection URL bar, and real component statuses."""

    toggle_requested = pyqtSignal()
    emergency_stop_requested = pyqtSignal()
    open_page_requested = pyqtSignal(str)
    domain_wizard_requested = pyqtSignal()
    connection_diagnostics_requested = pyqtSignal()
    copy_requested = pyqtSignal(str, object)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(scroll=True, parent=parent)
        self._is_running = False
        self.open_connection_btn = _button("", "ManagementAction")
        self.open_connection_btn.setFixedHeight(34)
        self.open_connection_btn.clicked.connect(lambda: self.open_page_requested.emit("connections"))
        self.header_actions.addWidget(self.open_connection_btn)

        # --- Hero Server Status Card (single card on Home)
        self.hero_card = Card(margins=(18, 17, 18, 17), spacing=0)
        self.hero_card.setMinimumHeight(83)
        hero_row = QHBoxLayout()
        hero_row.setContentsMargins(0, 0, 0, 0)
        hero_row.setSpacing(16)

        left_col = QVBoxLayout()
        left_col.setContentsMargins(0, 0, 0, 0)
        left_col.setSpacing(3)

        status_line = QHBoxLayout()
        status_line.setContentsMargins(0, 0, 0, 0)
        status_line.setSpacing(8)
        self.hero_dot = StatusDot(diameter=7)
        self.hero_icon = QLabel()
        self.hero_icon.setObjectName("ReferenceHeroIcon")
        self.hero_icon.setFixedSize(34, 34)
        self.hero_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._hero_color = theme.IDLE
        self._hero_healthy = False
        hero_row.addWidget(self.hero_icon)
        self.status_title_lbl = QLabel()
        self.status_title_lbl.setObjectName("HeroStatusTitle")
        status_line.addWidget(self.status_title_lbl, 1)
        left_col.addLayout(status_line)

        self.local_addr_lbl = QLabel()
        self.local_addr_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.local_addr_lbl.setWordWrap(True)
        self.local_addr_lbl.setMinimumWidth(0)
        self.local_addr_lbl.setObjectName("ServiceDetail")
        self.local_addr_lbl.setContentsMargins(0, 0, 0, 0)
        address_line = QHBoxLayout()
        address_line.setSpacing(8)
        address_line.addWidget(self.local_addr_lbl, 1)

        self.tunnel_status_lbl = QLabel()
        self.tunnel_status_lbl.setObjectName("Hint")
        self.tunnel_status_lbl.setContentsMargins(0, 0, 0, 0)
        address_line.addWidget(self.tunnel_status_lbl)
        left_col.addLayout(address_line)

        hero_row.addLayout(left_col, 1)

        self.toggle_btn = _button("", "Primary")
        self.toggle_btn.setMinimumWidth(78)
        self.toggle_btn.setMinimumHeight(34)
        self.toggle_btn.setIconSize(QSize(13, 13))
        self.toggle_btn.clicked.connect(self.toggle_requested.emit)
        hero_row.addWidget(self.hero_dot, 0, Qt.AlignmentFlag.AlignVCenter)
        hero_row.addWidget(self.toggle_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        self.hero_card.body.addLayout(hero_row)
        self.content.addWidget(self.hero_card)

        # --- Conditional Actionable Error Banner
        self.error_banner = ErrorBanner()
        self.err_logs_btn = _button("", "Link")
        self.err_logs_btn.clicked.connect(lambda: self.open_page_requested.emit("logs"))
        self.err_proxy_btn = _button("", "Link")
        self.err_proxy_btn.clicked.connect(lambda: self.open_page_requested.emit("connections"))
        self.err_domain_btn = _button("", "Link")
        self.err_domain_btn.clicked.connect(self.domain_wizard_requested.emit)
        for btn in (self.err_logs_btn, self.err_proxy_btn, self.err_domain_btn):
            self.error_banner.actions_layout.addWidget(btn)
        self.error_banner.hide()
        self.content.addWidget(self.error_banner)

        self.metrics_title = QLabel()
        self.metrics_title.setObjectName("SectionTitle")
        metrics_header = QHBoxLayout()
        metrics_header.addWidget(self.metrics_title, 1)
        self.metrics_tag = QLabel()
        self.metrics_tag.setObjectName("Hint")
        metrics_header.addWidget(self.metrics_tag)
        self.content.addLayout(metrics_header)
        self.metrics_grid = QGridLayout()
        self.metrics_grid.setSpacing(12)
        self.metrics_grid.setContentsMargins(0, 0, 0, 0)
        self.metric_panels: list[Section] = []
        self.metric_values: dict[str, QLabel] = {}
        self.metric_hints: dict[str, QLabel] = {}
        for index, key in enumerate(("cpu", "ram", "uptime", "requests")):
            panel = Section(spacing=6)
            panel.setObjectName("ReferenceSection")
            panel.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            panel.body.setContentsMargins(16, 15, 16, 15)
            panel.setMinimumHeight(111)
            panel.header.title_label.setObjectName("Hint")
            value = QLabel("—")
            value.setObjectName("ReferenceMetricValue")
            hint = QLabel()
            hint.setObjectName("Caption")
            hint.setWordWrap(True)
            panel.body.addWidget(value)
            panel.body.addWidget(hint)
            self.metrics_grid.addWidget(panel, 0, index)
            self.metric_panels.append(panel)
            self.metric_values[key] = value
            self.metric_hints[key] = hint
        self.content.addLayout(self.metrics_grid)

        # --- Connection URL section (flat, cardless)
        url_block = QVBoxLayout()
        url_block.setContentsMargins(0, 4, 0, 0)
        url_block.setSpacing(8)
        self.url_section_lbl = QLabel()
        self.url_section_lbl.setObjectName("SectionTitle")
        url_block.addWidget(self.url_section_lbl)

        self.copy_field = CopyField()
        self.copy_field.copy_clicked.connect(lambda _val, btn: self.copy_requested.emit("url", btn))
        url_block.addWidget(self.copy_field)

        # Backwards-compatible button aliases used by MainWindow / tests
        self.ov_copy = self.copy_field.copy_button
        self.url_copy = self.copy_field.copy_button
        self.url_panel = Section(spacing=6)
        self.url_panel.header.hide()
        self.url_panel.setObjectName("ReferenceSection")
        self.url_panel.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.url_panel.body.setContentsMargins(16, 12, 16, 12)
        self.url_panel.body.addLayout(url_block)

        # --- Component Status flat list (hairline rows, no outer card)
        comp_block = QVBoxLayout()
        comp_block.setContentsMargins(0, 6, 0, 0)
        comp_block.setSpacing(2)
        self.components_section_lbl = QLabel()
        self.components_section_lbl.setObjectName("SectionTitle")
        comp_block.addWidget(self.components_section_lbl)
        comp_block.addSpacing(6)

        self.server_row = StatusRow("")
        self.tunnel_row = StatusRow("")
        self.oauth_row = StatusRow("")
        comp_block.addWidget(self.server_row)
        comp_block.addWidget(Divider())
        comp_block.addWidget(self.tunnel_row)
        comp_block.addWidget(Divider())
        comp_block.addWidget(self.oauth_row)
        self.component_panel = Section(spacing=6)
        self.component_panel.header.hide()
        self.component_panel.setObjectName("ReferenceSection")
        self.component_panel.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.component_panel.body.setContentsMargins(16, 16, 16, 16)
        self.component_panel.body.addLayout(comp_block)

        # --- Footer actions: secondary diagnostics link + conditional emergency stop
        footer_row = QHBoxLayout()
        footer_row.setContentsMargins(0, 2, 0, 0)
        footer_row.setSpacing(12)
        self.connection_diagnostics_btn = _button("", "SubtleLink")
        self.connection_diagnostics_btn.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        self.connection_diagnostics_btn.setIconSize(QSize(13, 13))
        self.connection_diagnostics_btn.clicked.connect(self.connection_diagnostics_requested.emit)
        footer_row.addWidget(self.connection_diagnostics_btn, 0, Qt.AlignmentFlag.AlignLeft)
        footer_row.addStretch(1)

        self.emergency_btn = _button("", "Danger")
        self.emergency_btn.clicked.connect(self.emergency_stop_requested.emit)
        self.emergency_btn.hide()
        footer_row.addWidget(self.emergency_btn, 0, Qt.AlignmentFlag.AlignRight)
        self.component_panel.body.addLayout(footer_row)
        self.component_panel.body.addStretch(1)
        self.activity_panel = Section(spacing=10)
        self.activity_panel.setObjectName("ReferenceSection")
        self.activity_panel.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.activity_panel.body.setContentsMargins(16, 16, 16, 16)
        self.activity_panel.setMinimumHeight(265)
        self.activity_hint = QLabel()
        self.activity_hint.setObjectName("Hint")
        self.activity_hint.setWordWrap(True)
        self.activity_panel.body.addWidget(self.activity_hint)
        self.activity_empty = QLabel()
        self.activity_empty.setObjectName("ReferenceEmptyChart")
        self.activity_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.activity_empty.setWordWrap(True)
        self.activity_empty.setMinimumHeight(130)
        self.activity_panel.body.addWidget(self.activity_empty, 1)
        self.recent_panel = Section(spacing=6)
        self.recent_panel.setObjectName("ReferenceSection")
        self.recent_panel.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.recent_panel.body.setContentsMargins(16, 16, 16, 16)
        self.recent_rows: list[tuple[QLabel, QLabel, QLabel]] = []
        for _ in range(3):
            row = QWidget()
            row.setObjectName("ReferenceKV")
            row.setMinimumHeight(42)
            layout = QHBoxLayout(row)
            layout.setContentsMargins(0, 0, 0, 0)
            glyph, message, stamp = QLabel(), QLabel(), QLabel()
            glyph.setFixedSize(17, 17)
            message.setTextFormat(Qt.TextFormat.PlainText)
            message.setWordWrap(True)
            stamp.setObjectName("Hint")
            layout.addWidget(glyph)
            layout.addWidget(message, 1)
            layout.addWidget(stamp)
            self.recent_panel.body.addWidget(row)
            self.recent_rows.append((glyph, message, stamp))
        self.dashboard_columns = QBoxLayout(QBoxLayout.Direction.LeftToRight)
        self.dashboard_columns.setSpacing(18)
        self.dashboard_columns.addWidget(self.activity_panel, 115)
        self.dashboard_columns.addWidget(self.component_panel, 100)
        self.content.addLayout(self.dashboard_columns)
        self.content.addWidget(self.recent_panel)
        # Keep legacy copy-field state for shortcuts; never show a duplicate endpoint card.
        self.url_panel.setParent(self)
        self.url_panel.hide()
        self.content.addStretch(1)
        self._recent_events: list[dict] = []
        self.retranslate()
        self.apply_theme()

    def resizeEvent(self, event: QResizeEvent | None) -> None:  # noqa: N802
        super().resizeEvent(event)
        if not hasattr(self, "dashboard_columns"):
            return
        narrow = self.width() < 650
        self.dashboard_columns.setDirection(QBoxLayout.Direction.TopToBottom if narrow else QBoxLayout.Direction.LeftToRight)
        for i, panel in enumerate(self.metric_panels):
            self.metrics_grid.addWidget(panel, i // 2 if narrow else 0, i % 2 if narrow else i)

    def set_recovery_snapshot(self, snapshot: dict) -> None:
        self._recent_events = list(reversed(snapshot.get("history") or []))[:3]
        self._render_recent()
        uptime = snapshot.get("uptime")
        if isinstance(uptime, (int, float)) and uptime >= 0:
            minutes = int(uptime) // 60
            self.metric_values["uptime"].setText(f"{minutes // 60}h {minutes % 60:02d}m")
        else:
            self.metric_values["uptime"].setText("—")

    def _render_recent(self) -> None:
        for index, (glyph, message, stamp) in enumerate(self.recent_rows):
            row = glyph.parentWidget()
            if index < len(self._recent_events):
                event = self._recent_events[index]
                healthy = event.get("result") == "ok"
                glyph.setPixmap(icons.vector_icon("check" if healthy else "info", theme.OK if healthy else theme.TEXT_MUTED, 17).pixmap(17, 17))
                message.setText(f"{event.get('event', '')} · {event.get('provider', '')}")
                stamp.setText(datetime.fromtimestamp(event["ts"]).strftime("%H:%M:%S"))
                row.show()
            elif index == 0 and not self._recent_events:
                glyph.setPixmap(icons.vector_icon("info", theme.TEXT_MUTED, 17).pixmap(17, 17))
                message.setText(tr("conn.recovery.empty_history"))
                stamp.clear()
                row.show()
            else:
                row.hide()

    def set_hero_status(
        self,
        *,
        title: str,
        dot_color: str,
        pending: bool,
        local_addr: str,
        tunnel_line: str,
        running: bool,
    ) -> None:
        self._is_running = running
        self.hero_dot.set_state(dot_color, pending)
        self._hero_color = dot_color
        self._hero_healthy = running and dot_color == theme.OK and not pending
        self._refresh_hero_icon()
        self.status_title_lbl.setText(title)
        self.local_addr_lbl.setText(local_addr)
        self.local_addr_lbl.setToolTip(local_addr)
        self.tunnel_status_lbl.setText(tunnel_line)
        self._refresh_toggle_icon()

    def set_endpoint(self, full_url: str, *, display_text: str | None = None, muted: bool = False) -> None:
        self.copy_field.set_value(full_url, display_text=display_text, muted=muted)

    def _refresh_hero_icon(self) -> None:
        self.hero_icon.setPixmap(icons.vector_icon("check" if self._hero_healthy else "info", theme.OK if self._hero_healthy else theme.TEXT_MUTED, 22).pixmap(22, 22))

    def _refresh_toggle_icon(self) -> None:
        icon_name = "stop" if self._is_running else "play"
        self.toggle_btn.setIcon(icons.vector_icon(icon_name, theme.ACCENT_TEXT, 12))

    def retranslate(self) -> None:
        self.set_header(tr("home.title"), tr("home.lead"))
        self.open_connection_btn.setText(tr("home.reference.connection"))
        self.metrics_title.setText(tr("home.reference.system"))
        self.metrics_tag.setText(tr("home.reference.unavailable"))
        self.activity_panel.set_texts(tr("home.reference.activity"))
        self.activity_hint.setText(tr("home.reference.unavailable"))
        self.activity_empty.setText(tr("home.reference.activity_empty"))
        self.recent_panel.set_texts(tr("home.reference.recent"))
        self._render_recent()
        for panel, key in zip(self.metric_panels, self.metric_values, strict=True):
            panel.set_texts(tr(f"home.reference.{key}"))
            self.metric_hints[key].setText(tr("home.reference.uptime_hint" if key == "uptime" else "home.reference.unavailable"))
        self.url_section_lbl.setText(tr("home.url.section"))
        self.copy_field.set_button_text(tr("common.copy"))
        self.copy_field.set_placeholder(tr("home.url.placeholder_quick"))
        self.components_section_lbl.setText(tr("home.components.section"))
        self.server_row.set_title(tr("home.srv.mcp"))
        self.tunnel_row.set_title(tr("home.srv.tunnel"))
        self.oauth_row.set_title(tr("home.srv.oauth"))
        self.connection_diagnostics_btn.setText(tr("home.diag_link"))
        self.emergency_btn.setText(tr("home.btn.emergency"))
        self.emergency_btn.setToolTip(tr("home.btn.emergency_tip"))

        self.error_banner.message_label.setText(tr("home.err.banner"))
        self.err_logs_btn.setText(tr("home.err.logs"))
        self.err_proxy_btn.setText(tr("home.err.proxy"))
        self.err_domain_btn.setText(tr("home.err.domain"))
        self.apply_theme()

    def apply_theme(self) -> None:
        self.error_banner.apply_theme()
        self._refresh_toggle_icon()
        self._refresh_hero_icon()
        self._render_recent()
        self.connection_diagnostics_btn.setIcon(icons.vector_icon("chevron-right", theme.TEXT_MUTED, 13))
