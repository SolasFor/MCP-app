"""Minimalist Home page matching the approved visual reference with real N08 telemetry."""
from __future__ import annotations

import time
from datetime import datetime
from typing import Any

from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtGui import QIcon, QResizeEvent
from PyQt6.QtWidgets import QBoxLayout, QButtonGroup, QFrame, QGridLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from app.ui import icons, theme
from app.ui.components.cards import Card, CopyField, Divider, ErrorBanner, Section
from app.ui.home_telemetry import ActivityChartWidget, MetricLoadBar
from app.ui.i18n import LANG_RU, i18n, tr
from app.ui.pages.base import PageScaffold
from app.ui.widgets import StatusDot, StatusRow


def _button(text: str = "", obj_name: str | None = None) -> QPushButton:
    btn = QPushButton(text)
    if obj_name:
        btn.setObjectName(obj_name)
    if obj_name in ("Link", "SubtleLink"):
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
    return btn


def _format_duration(seconds: object) -> str:
    if not isinstance(seconds, (int, float)) or isinstance(seconds, bool) or seconds < 0:
        return "—"
    total = int(seconds)
    if total < 60:
        return tr("home.telemetry.dur_sec", s=total)
    if total < 3600:
        return tr("home.telemetry.dur_min", m=total // 60, s=total % 60)
    if total < 86400:
        return tr("home.telemetry.dur_hr", h=total // 3600, m=(total % 3600) // 60)
    return tr("home.telemetry.dur_day", d=total // 86400, h=(total % 86400) // 3600)


class HomePage(PageScaffold):
    """Primary operational view: server hero card, connection URL bar, and real component statuses."""

    toggle_requested = pyqtSignal()
    emergency_stop_requested = pyqtSignal()
    open_page_requested = pyqtSignal(str)
    domain_wizard_requested = pyqtSignal()
    connection_diagnostics_requested = pyqtSignal()
    copy_requested = pyqtSignal(str, object)
    chart_range_changed = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(scroll=True, parent=parent)
        self._is_running = False
        self.open_connection_btn = _button("", "ManagementAction")
        self.open_connection_btn.setFixedHeight(34)
        self.open_connection_btn.clicked.connect(lambda: self.open_page_requested.emit("connections"))
        self.header_actions.addWidget(self.open_connection_btn)

        # --- Hero Server Status Card (single card on Home)
        self.hero_card = Card(margins=(18, 14, 18, 14), spacing=0)
        self.hero_card.setProperty("statusSurface", True)
        self.hero_card.setMinimumHeight(76)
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
        self.hero_icon.hide()
        self._hero_color = theme.IDLE
        self._hero_healthy = False
        self.status_title_lbl = QLabel()
        self.status_title_lbl.setObjectName("HeroStatusTitle")
        self.status_title_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.status_title_lbl.setWordWrap(True)
        status_line.addWidget(self.hero_dot, 0, Qt.AlignmentFlag.AlignVCenter)
        status_line.addWidget(self.status_title_lbl, 1)
        left_col.addLayout(status_line)

        self.local_addr_lbl = QLabel()
        self.local_addr_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.local_addr_lbl.setWordWrap(True)
        self.local_addr_lbl.setMinimumWidth(0)
        self.local_addr_lbl.setObjectName("ServiceDetail")
        self.local_addr_lbl.setContentsMargins(0, 0, 0, 0)
        address_line = QHBoxLayout()
        address_line.setContentsMargins(self.hero_dot.width() + status_line.spacing(), 0, 0, 0)
        address_line.setSpacing(8)
        address_line.addWidget(self.local_addr_lbl, 1)

        self.tunnel_status_lbl = QLabel()
        self.tunnel_status_lbl.setObjectName("Hint")
        self.tunnel_status_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.tunnel_status_lbl.setWordWrap(True)
        self.tunnel_status_lbl.setContentsMargins(0, 0, 0, 0)
        address_line.addWidget(self.tunnel_status_lbl)
        left_col.addLayout(address_line)

        hero_row.addLayout(left_col, 1)

        self.toggle_btn = _button("", "Primary")
        self.toggle_btn.setMinimumWidth(78)
        self.toggle_btn.setMinimumHeight(34)
        self.toggle_btn.setIconSize(QSize(13, 13))
        self.toggle_btn.clicked.connect(self.toggle_requested.emit)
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
        metrics_header.addWidget(self.metrics_title)
        self.metrics_tag = QLabel()
        self.metrics_tag.setObjectName("Hint")
        self.metrics_tag.setWordWrap(True)
        metrics_header.addWidget(self.metrics_tag, 1)
        self.content.addLayout(metrics_header)
        self.metrics_strip = QFrame()
        self.metrics_strip.setObjectName("HomeKpiRow")
        self.metrics_grid = QGridLayout(self.metrics_strip)
        self.metrics_grid.setSpacing(6)
        self.metrics_grid.setContentsMargins(6, 4, 6, 4)
        self.metric_panels: list[Section] = []
        self.metric_values: dict[str, QLabel] = {}
        self.metric_hints: dict[str, QLabel] = {}
        self.metric_bars: dict[str, MetricLoadBar] = {}
        for index, key in enumerate(("cpu", "ram", "uptime", "requests")):
            panel = Section(spacing=4)
            panel.setObjectName("ReferenceSection")
            panel.setProperty("flatPanel", True)
            panel.body.setContentsMargins(10, 8, 10, 8)
            panel.setMinimumHeight(92)
            panel.header.title_label.setObjectName("HomeMetricLabel")
            value = QLabel("—")
            value.setObjectName("ReferenceMetricValue")
            panel.body.addWidget(value)
            if key in ("cpu", "ram"):
                bar = MetricLoadBar()
                panel.body.addWidget(bar)
                self.metric_bars[key] = bar
            hint = QLabel()
            hint.setObjectName("Caption")
            hint.setWordWrap(True)
            panel.body.addWidget(hint)
            self.metrics_grid.addWidget(panel, 0, index)
            self.metric_panels.append(panel)
            self.metric_values[key] = value
            self.metric_hints[key] = hint
        self.content.addWidget(self.metrics_strip)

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
        self.gateway_row = StatusRow("")
        self.oauth_row = StatusRow("")
        self.clients_row = StatusRow("")
        self.tasks_row = StatusRow("")
        comp_block.addWidget(self.server_row)
        comp_block.addWidget(Divider())
        comp_block.addWidget(self.tunnel_row)
        comp_block.addWidget(Divider())
        comp_block.addWidget(self.gateway_row)
        comp_block.addWidget(Divider())
        comp_block.addWidget(self.oauth_row)
        comp_block.addWidget(Divider())
        comp_block.addWidget(self.clients_row)
        comp_block.addWidget(Divider())
        comp_block.addWidget(self.tasks_row)
        self.component_panel = Section(spacing=6)
        self.component_panel.header.hide()
        self.component_panel.setObjectName("ReferenceSection")
        self.component_panel.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.component_panel.body.setContentsMargins(16, 12, 16, 12)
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
        self.activity_panel = Section(spacing=8)
        self.activity_panel.setObjectName("ReferenceSection")
        self.activity_panel.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.activity_panel.body.setContentsMargins(16, 12, 16, 12)
        self.activity_panel.setMinimumHeight(230)

        self._chart_range = "3m"
        self.range_group = QFrame()
        self.range_group.setObjectName("RangeGroup")
        rg_lay = QHBoxLayout(self.range_group)
        rg_lay.setContentsMargins(2, 2, 2, 2)
        rg_lay.setSpacing(2)
        self._range_btn_group = QButtonGroup(self)
        self._range_btn_group.setExclusive(True)
        self.range_buttons: dict[str, QPushButton] = {}
        for rk in ("3m", "15m", "1h", "6h"):
            chip = QPushButton(tr(f"home.chart.range.{rk}"))
            chip.setObjectName("RangeChip")
            chip.setCheckable(True)
            chip.clicked.connect(lambda _c=False, key=rk: self.set_chart_range(key, emit=True))
            self._range_btn_group.addButton(chip)
            self.range_buttons[rk] = chip
            rg_lay.addWidget(chip)
        self.range_buttons["3m"].setChecked(True)
        self.activity_panel.header.right_box.addWidget(self.range_group)

        self.activity_hint = QLabel()
        self.activity_hint.setObjectName("Hint")
        self.activity_hint.setWordWrap(True)
        self.activity_panel.body.addWidget(self.activity_hint)
        self.activity_chart = ActivityChartWidget()
        self.activity_panel.body.addWidget(self.activity_chart, 1)
        self.activity_empty = QLabel()
        self.activity_empty.setObjectName("ReferenceEmptyChart")
        self.activity_empty.setParent(self)
        self.activity_empty.hide()
        self.recent_panel = Section(spacing=4)
        self.recent_panel.setObjectName("ReferenceSection")
        self.recent_panel.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.recent_panel.body.setContentsMargins(14, 10, 14, 10)
        self.recent_rows: list[tuple[QLabel, QLabel, QLabel]] = []
        for _ in range(3):
            row = QWidget()
            row.setObjectName("ReferenceKV")
            row.setMinimumHeight(34)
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
        self.dashboard_columns.setSpacing(14)
        self.dashboard_columns.addWidget(self.activity_panel, 115)
        self.dashboard_columns.addWidget(self.component_panel, 100)
        self.content.addLayout(self.dashboard_columns)
        self.content.addWidget(self.recent_panel)

        # Optional owner opt-in extension widget slot (disabled by default; never displaces N08).
        self.extension_widgets_host = QFrame()
        self.extension_widgets_host.setObjectName("HomeExtWidgetStrip")
        ext_host_lay = QVBoxLayout(self.extension_widgets_host)
        ext_host_lay.setContentsMargins(14, 10, 14, 10)
        ext_host_lay.setSpacing(8)
        self.extension_widgets_title = QLabel()
        self.extension_widgets_title.setObjectName("SectionTitle")
        ext_host_lay.addWidget(self.extension_widgets_title)
        self.extension_widgets_grid = QHBoxLayout()
        self.extension_widgets_grid.setContentsMargins(0, 0, 0, 0)
        self.extension_widgets_grid.setSpacing(12)
        ext_host_lay.addLayout(self.extension_widgets_grid)
        self.extension_widgets_host.hide()
        self.content.addWidget(self.extension_widgets_host)

        # Keep legacy copy-field state for shortcuts; never show a duplicate endpoint card.
        self.url_panel.setParent(self)
        self.url_panel.hide()
        self.content.addStretch(1)
        self._recent_events: list[dict] = []
        self._telemetry_state: dict[str, Any] = {
            "state": "stopped",
            "snapshot": None,
            "offline": {},
            "fetched_at": 0.0,
        }
        self.retranslate()
        self.apply_theme()

    def resizeEvent(self, event: QResizeEvent | None) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._update_responsive_layout()

    def _update_responsive_layout(self) -> None:
        if not hasattr(self, "dashboard_columns"):
            return
        threshold = 760 + max(0, theme.manager().font_size_delta) * 14
        narrow = self.width() < threshold
        self.dashboard_columns.setDirection(
            QBoxLayout.Direction.TopToBottom if narrow else QBoxLayout.Direction.LeftToRight
        )
        for i, panel in enumerate(self.metric_panels):
            self.metrics_grid.addWidget(panel, i // 2 if narrow else 0, i % 2 if narrow else i)

    def apply_telemetry_state(self, payload: dict[str, Any]) -> None:
        self._telemetry_state = dict(payload or {})
        self._render_telemetry()

    def _render_telemetry(self) -> None:
        payload = self._telemetry_state
        state = str(payload.get("state") or "stopped")
        snap = payload.get("snapshot")
        offline = payload.get("offline") or {}
        fetched_at = payload.get("fetched_at")
        show_metrics = state in ("live", "stale") and isinstance(snap, dict)
        self.metrics_tag.setAlignment(Qt.AlignmentFlag.AlignVCenter | (
            Qt.AlignmentFlag.AlignRight if show_metrics else Qt.AlignmentFlag.AlignLeft
        ))
        for widget in (self.metrics_title, self.metrics_strip, self.activity_panel):
            widget.setVisible(show_metrics)

        if state == "stale" and isinstance(snap, dict):
            ts_raw = float(fetched_at or snap.get("collected_at") or time.time())
            ts_str = datetime.fromtimestamp(ts_raw).strftime("%H:%M:%S")
            stale_tag = tr("home.telemetry.stale_tag", ts=ts_str)
            self.metrics_tag.setText(stale_tag)
            self.metrics_tag.setStyleSheet(f"color: {theme.WARN};")
            for key in ("cpu", "ram", "uptime", "requests"):
                self.metric_values[key].setText("—")
                self.metric_hints[key].setText(stale_tag)
            self.metric_bars["cpu"].set_value(None)
            self.metric_bars["ram"].set_value(None)
            c_msg = tr("home.telemetry.chart_stale", ts=ts_str)
            self.activity_hint.setText(c_msg)
            self.activity_empty.setText(c_msg)
            self.activity_chart.set_data(mode="stale", buckets=[], empty_message=c_msg)
            stale_short = tr("home.telemetry.stale_short")
            for row in (self.gateway_row, self.clients_row, self.tasks_row):
                row.set_state(stale_short, theme.WARN)
                row.set_subtitle("")
            return

        if state == "live" and isinstance(snap, dict):
            ts_raw = float(fetched_at or snap.get("collected_at") or time.time())
            ts_str = datetime.fromtimestamp(ts_raw).strftime("%H:%M:%S")
            sys_d = snap.get("system") or {}
            avail = sys_d.get("available") or {}
            mcp_d = snap.get("mcp") or {}
            clients_d = snap.get("clients") or {}
            tasks_d = snap.get("tasks") or {}
            gw_d = snap.get("gateway") or {}

            self.metrics_tag.setStyleSheet("")
            if avail.get("disk") and sys_d.get("disk_free_gb") is not None:
                self.metrics_tag.setText(
                    tr("home.telemetry.disk_tag", free=f"{float(sys_d['disk_free_gb']):.1f}", ts=ts_str)
                )
            else:
                self.metrics_tag.setText(tr("home.telemetry.disk_na", ts=ts_str))

            # CPU
            if avail.get("cpu") and sys_d.get("cpu_percent") is not None:
                cpu = float(sys_d["cpu_percent"])
                self.metric_values["cpu"].setText(f"{cpu:.1f}%")
                self.metric_bars["cpu"].set_value(cpu)
                if avail.get("process") and sys_d.get("process_cpu_percent") is not None:
                    self.metric_hints["cpu"].setText(
                        tr("home.telemetry.cpu_hint", proc=f"{float(sys_d['process_cpu_percent']):.1f}")
                    )
                else:
                    self.metric_hints["cpu"].setText(tr("home.telemetry.cpu_host_only"))
            else:
                self.metric_values["cpu"].setText("—")
                self.metric_bars["cpu"].set_value(None)
                self.metric_hints["cpu"].setText(tr("home.telemetry.source_unavailable"))

            # RAM
            if (
                avail.get("ram")
                and sys_d.get("ram_used_mb") is not None
                and sys_d.get("ram_total_mb") is not None
            ):
                used_gb = float(sys_d["ram_used_mb"]) / 1024.0
                total_gb = float(sys_d["ram_total_mb"]) / 1024.0
                pct = float(sys_d.get("ram_percent") or 0.0)
                unit = "ГБ" if i18n.language == LANG_RU else "GB"
                self.metric_values["ram"].setText(f"{used_gb:.1f} {unit}")
                self.metric_bars["ram"].set_value(pct)
                if avail.get("process") and sys_d.get("process_ram_mb") is not None:
                    self.metric_hints["ram"].setText(
                        tr(
                            "home.telemetry.ram_hint",
                            pct=f"{pct:.0f}",
                            total=f"{total_gb:.1f}",
                            proc=f"{float(sys_d['process_ram_mb']):.0f}",
                        )
                    )
                else:
                    self.metric_hints["ram"].setText(
                        tr("home.telemetry.ram_host_only", pct=f"{pct:.0f}", total=f"{total_gb:.1f}")
                    )
            else:
                self.metric_values["ram"].setText("—")
                self.metric_bars["ram"].set_value(None)
                self.metric_hints["ram"].setText(tr("home.telemetry.source_unavailable"))

            # Uptime
            self.metric_values["uptime"].setText(_format_duration(mcp_d.get("uptime_seconds")))
            pid_val = sys_d.get("pid") or mcp_d.get("pid") or "—"
            if avail.get("disk") and sys_d.get("disk_free_gb") is not None:
                self.metric_hints["uptime"].setText(
                    tr(
                        "home.telemetry.uptime_pid_disk",
                        pid=pid_val,
                        free=f"{float(sys_d['disk_free_gb']):.1f}",
                    )
                )
            else:
                self.metric_hints["uptime"].setText(tr("home.telemetry.uptime_pid_only", pid=pid_val))

            # Requests
            total_req = int(mcp_d.get("total_requests", 0) or 0)
            err_req = int(mcp_d.get("error_requests", 0) or 0)
            rpm = float(mcp_d.get("requests_per_minute", 0.0) or 0.0)
            avg_ms = float(mcp_d.get("avg_latency_ms", 0.0) or 0.0)
            p95_ms = float(mcp_d.get("p95_latency_ms", 0.0) or 0.0)
            err_pct = round((err_req * 100.0 / total_req), 1) if total_req > 0 else 0.0
            self.metric_values["requests"].setText(str(total_req))
            self.metric_hints["requests"].setText(
                tr("home.telemetry.requests_hint", rpm=f"{rpm:.1f}", err=err_req)
            )

            req_win = mcp_d.get("window_requests")
            err_win = mcp_d.get("window_errors")
            win_p95 = mcp_d.get("window_p95_latency_ms")
            rk = str(mcp_d.get("range") or self._chart_range or "3m")
            cov = mcp_d.get("coverage_ratio")
            if isinstance(req_win, int) and isinstance(err_win, int):
                cov_note = ""
                if isinstance(cov, (int, float)) and float(cov) < 0.99:
                    cov_note = tr("home.chart.coverage_partial", pct=int(round(float(cov) * 100.0)))
                self.activity_hint.setText(
                    tr(
                        "home.chart.summary_window",
                        range=tr(f"home.chart.range.{rk}"),
                        requests=req_win,
                        errors=err_win,
                        p95=f"{float(win_p95 if win_p95 is not None else p95_ms):.1f} ms",
                        coverage=cov_note,
                    )
                )
            else:
                self.activity_hint.setText(
                    tr(
                        "home.telemetry.kpi_live",
                        rpm=f"{rpm:.1f}",
                        avg=f"{avg_ms:.1f}",
                        p95=f"{p95_ms:.1f}",
                        err=err_req,
                        pct=f"{err_pct:.1f}",
                    )
                )
            c_msg = tr("home.telemetry.chart_idle")
            self.activity_empty.setText(c_msg)
            self.activity_chart.set_data(
                mode="live",
                buckets=list(mcp_d.get("series") or ()),
                empty_message=c_msg,
                range_key=rk,
            )

            # Gateway row
            cfg_cnt = int(gw_d.get("configured", 0) or 0)
            en_cnt = int(gw_d.get("enabled", 0) or 0)
            conn_cnt = int(gw_d.get("connected", 0) or 0)
            err_cnt = int(gw_d.get("error", 0) or 0)
            tools_cnt = int(gw_d.get("tools", 0) or 0)
            if cfg_cnt == 0:
                self.gateway_row.set_state(tr("home.telemetry.gw_none"), theme.IDLE)
                self.gateway_row.set_subtitle("")
            elif err_cnt > 0:
                self.gateway_row.set_state(tr("home.telemetry.gw_error", error=err_cnt), theme.ERR)
                self.gateway_row.set_subtitle(
                    tr("home.telemetry.gw_tools_sub", tools=tools_cnt, configured=cfg_cnt)
                )
            elif en_cnt == 0:
                self.gateway_row.set_state(tr("status.service.stopped"), theme.IDLE)
                self.gateway_row.set_subtitle(
                    tr("home.telemetry.gw_stopped_sub", enabled=en_cnt, configured=cfg_cnt)
                )
            elif conn_cnt > 0:
                self.gateway_row.set_state(
                    tr("home.telemetry.gw_connected", connected=conn_cnt, enabled=en_cnt),
                    theme.OK,
                )
                self.gateway_row.set_subtitle(
                    tr("home.telemetry.gw_tools_sub", tools=tools_cnt, configured=cfg_cnt)
                )
            else:
                self.gateway_row.set_state(
                    tr("home.telemetry.gw_ready", enabled=en_cnt),
                    theme.OK if tools_cnt > 0 else theme.IDLE,
                )
                self.gateway_row.set_subtitle(
                    tr("home.telemetry.gw_tools_sub", tools=tools_cnt, configured=cfg_cnt)
                )

            # Clients row
            reg = int(clients_d.get("registered", 0) or 0)
            app = int(clients_d.get("approved", 0) or 0)
            act = int(clients_d.get("active", 0) or 0)
            last_act = clients_d.get("last_activity_at")
            if act > 0:
                self.clients_row.set_state(tr("home.telemetry.clients_active", active=act), theme.OK)
            else:
                self.clients_row.set_state(tr("home.telemetry.clients_idle"), theme.IDLE)
            if isinstance(last_act, (int, float)):
                act_ts = datetime.fromtimestamp(float(last_act)).strftime("%H:%M:%S")
                self.clients_row.set_subtitle(
                    tr("home.telemetry.clients_sub_live", approved=app, registered=reg, ts=act_ts)
                )
            else:
                self.clients_row.set_subtitle(
                    tr("home.telemetry.clients_sub_idle", approved=app, registered=reg)
                )

            # Tasks row
            running = int(tasks_d.get("running", 0) or 0)
            queued = int(tasks_d.get("queued", 0) or 0)
            done = int(tasks_d.get("succeeded", 0) or 0)
            failed = int(tasks_d.get("failed", 0) or 0) + int(tasks_d.get("interrupted", 0) or 0)
            if running > 0 and queued > 0:
                self.tasks_row.set_state(
                    tr("home.telemetry.tasks_active", running=running, queued=queued), theme.OK
                )
            elif running > 0:
                self.tasks_row.set_state(tr("home.telemetry.tasks_running_only", running=running), theme.OK)
            elif queued > 0:
                self.tasks_row.set_state(tr("home.telemetry.tasks_queued_only", queued=queued), theme.WARN)
            else:
                self.tasks_row.set_state(tr("home.telemetry.tasks_idle"), theme.IDLE)
            if done > 0 or failed > 0:
                self.tasks_row.set_subtitle(tr("home.telemetry.tasks_sub_counts", done=done, failed=failed))
            else:
                self.tasks_row.set_subtitle(tr("home.telemetry.tasks_sub_empty"))
            return

        # Stopped or Starting (never show stale/zero server telemetry as live)
        is_starting = state == "starting"
        self.metrics_tag.setStyleSheet("")
        if state == "stopped":
            self.metrics_tag.setText(tr("home.telemetry.after_start"))
        elif is_starting:
            self.metrics_tag.setText(tr("home.telemetry.waiting_server"))
        else:
            self.metrics_tag.setText(tr("home.telemetry.source_unavailable"))
        for key in ("cpu", "ram", "uptime", "requests"):
            self.metric_values[key].setText("—")
        self.metric_bars["cpu"].set_value(None)
        self.metric_bars["ram"].set_value(None)
        hint_key = "home.telemetry.waiting_server" if is_starting else "home.reference.unavailable"
        for key in ("cpu", "ram", "requests"):
            self.metric_hints[key].setText(tr(hint_key))
        self.metric_hints["uptime"].setText(
            tr("home.telemetry.waiting_server" if is_starting else "home.reference.uptime_hint")
        )
        self.activity_hint.setText(tr(hint_key))
        c_msg = tr("home.telemetry.chart_starting" if is_starting else "home.telemetry.chart_stopped")
        self.activity_empty.setText(c_msg)
        self.activity_chart.set_data(
            mode="starting" if is_starting else "stopped",
            buckets=[],
            empty_message=c_msg,
            range_key=self._chart_range,
        )

        # Offline read-only counts for Gateway / AI Clients / Tasks
        gw_off = offline.get("gateway") if isinstance(offline, dict) else None
        if isinstance(gw_off, dict) and int(gw_off.get("configured", 0) or 0) > 0:
            self.gateway_row.set_state(tr("status.service.stopped"), theme.IDLE)
            self.gateway_row.set_subtitle(
                tr(
                    "home.telemetry.gw_stopped_sub",
                    enabled=int(gw_off.get("enabled", 0) or 0),
                    configured=int(gw_off.get("configured", 0) or 0),
                )
            )
        else:
            self.gateway_row.set_state(tr("home.telemetry.gw_none"), theme.IDLE)
            self.gateway_row.set_subtitle("")

        cli_off = offline.get("clients") if isinstance(offline, dict) else None
        self.clients_row.set_state(
            tr("home.telemetry.clients_idle" if is_starting else "home.telemetry.clients_stopped"),
            theme.IDLE,
        )
        if isinstance(cli_off, dict) and cli_off.get("registered") is not None:
            self.clients_row.set_subtitle(
                tr(
                    "home.telemetry.clients_sub_idle",
                    approved=int(cli_off.get("approved") or 0),
                    registered=int(cli_off.get("registered") or 0),
                )
            )
        else:
            self.clients_row.set_subtitle("")

        tsk_off = offline.get("tasks") if isinstance(offline, dict) else None
        self.tasks_row.set_state(
            tr("home.telemetry.tasks_idle" if is_starting else "home.telemetry.tasks_stopped"),
            theme.IDLE,
        )
        if isinstance(tsk_off, dict):
            done = int(tsk_off.get("succeeded", 0) or 0)
            failed = int(tsk_off.get("failed", 0) or 0) + int(tsk_off.get("interrupted", 0) or 0)
            if done > 0 or failed > 0:
                self.tasks_row.set_subtitle(tr("home.telemetry.tasks_sub_counts", done=done, failed=failed))
            else:
                self.tasks_row.set_subtitle(tr("home.telemetry.tasks_sub_empty"))
        else:
            self.tasks_row.set_subtitle("")

    def set_recovery_snapshot(self, snapshot: dict) -> None:
        self._recent_events = list(reversed(snapshot.get("history") or []))[:3]
        self._render_recent()
        if str(self._telemetry_state.get("state") or "stopped") not in ("live", "stale"):
            if not self._is_running:
                self.metric_values["uptime"].setText("—")
            else:
                uptime = snapshot.get("uptime")
                if isinstance(uptime, (int, float)) and uptime >= 0:
                    self.metric_values["uptime"].setText(_format_duration(uptime))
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
        self.toggle_btn.setIcon(QIcon())

    def set_chart_range(self, range_key: str, *, emit: bool = False) -> None:
        clean = str(range_key or "3m").strip().lower()
        if clean not in self.range_buttons:
            clean = "3m"
        self._chart_range = clean
        btn = self.range_buttons[clean]
        btn.blockSignals(True)
        btn.setChecked(True)
        btn.blockSignals(False)
        if emit:
            self.chart_range_changed.emit(clean)

    def retranslate(self) -> None:
        self.set_header(tr("home.title"), tr("home.lead"))
        self.open_connection_btn.setText(tr("home.reference.connection"))
        self.metrics_title.setText(tr("home.reference.system"))
        self.activity_panel.set_texts(tr("home.reference.activity"))
        for rk, btn in self.range_buttons.items():
            btn.setText(tr(f"home.chart.range.{rk}"))
        self.recent_panel.set_texts(tr("home.reference.recent"))
        self._render_recent()
        for panel, key in zip(self.metric_panels, self.metric_values, strict=True):
            panel.set_texts(tr(f"home.reference.{key}"))
        self.url_section_lbl.setText(tr("home.url.section"))
        self.copy_field.set_button_text(tr("common.copy"))
        self.copy_field.set_placeholder(tr("home.url.placeholder_quick"))
        self.components_section_lbl.setText(tr("home.components.section"))
        self.server_row.set_title(tr("home.srv.mcp"))
        self.tunnel_row.set_title(tr("home.srv.tunnel"))
        self.gateway_row.set_title(tr("home.telemetry.srv.gateway"))
        self.oauth_row.set_title(tr("home.srv.oauth"))
        self.clients_row.set_title(tr("home.telemetry.srv.clients"))
        self.tasks_row.set_title(tr("home.telemetry.srv.tasks"))
        self.connection_diagnostics_btn.setText(tr("home.diag_link"))
        self.emergency_btn.setText(tr("home.btn.emergency"))
        self.emergency_btn.setToolTip(tr("home.btn.emergency_tip"))

        self.error_banner.message_label.setText(tr("home.err.banner"))
        self.err_logs_btn.setText(tr("home.err.logs"))
        self.err_proxy_btn.setText(tr("home.err.proxy"))
        self.err_domain_btn.setText(tr("home.err.domain"))
        self.extension_widgets_title.setText(tr("home.ext_widgets.title"))
        self.apply_theme()

    def set_extension_widget_cards(self, widgets: list[QWidget]) -> None:
        """Render optional owner-enabled bounded extension widgets without displacing N08."""
        while self.extension_widgets_grid.count():
            item = self.extension_widgets_grid.takeAt(0)
            w = item.widget() if item is not None else None
            if w is not None:
                w.hide()
                w.deleteLater()
        if not widgets:
            self.extension_widgets_host.hide()
            return
        for widget in widgets[:4]:
            self.extension_widgets_grid.addWidget(widget, 1)
        self.extension_widgets_host.show()

    def apply_theme(self) -> None:
        self.error_banner.apply_theme()
        self.emergency_btn.setIcon(icons.vector_icon("warning", theme.ERR, 16))
        self._refresh_toggle_icon()
        self._refresh_hero_icon()
        self._render_recent()
        self._render_telemetry()
        for bar in self.metric_bars.values():
            bar.update()
        self.activity_chart.update()
        self.connection_diagnostics_btn.setIcon(icons.vector_icon("chevron-right", theme.TEXT_MUTED, 13))
