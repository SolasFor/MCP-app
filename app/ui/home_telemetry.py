"""Native PyQt6 telemetry widgets, read-only offline counters, and background Home poller."""
from __future__ import annotations

import atexit
import inspect
import sqlite3
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from PyQt6.QtCore import QCoreApplication, QObject, QPointF, QRectF, Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QLinearGradient, QMouseEvent, QPainter, QPainterPath, QPen, QPolygonF
from PyQt6.QtWidgets import QSizePolicy, QToolTip, QWidget

from app.core.admin_client import LocalAdminClient
from app.ui import theme, tokens as tok
from app.ui.i18n import tr
from backend.gateway.models import UpstreamServerProfile
from backend.oauth_store import canonical_oauth_urls
from backend.tasks.store import TaskStore


class MetricLoadBar(QWidget):
    """Crisp 4 px horizontal utilization bar using active theme tokens."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._percent: float | None = None
        self.setFixedHeight(4)
        self.setMinimumWidth(40)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    @property
    def percent(self) -> float | None:
        return self._percent

    def set_value(self, percent: float | None) -> None:
        if percent is None:
            new_val = None
        else:
            new_val = max(0.0, min(100.0, float(percent)))
        if new_val != self._percent:
            self._percent = new_val
            self.update()

    def paintEvent(self, _event) -> None:  # noqa: ANN001
        w = float(self.width())
        h = float(self.height())
        if w <= 1.0 or h <= 1.0:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(theme.CONTROL))
        painter.drawRoundedRect(QRectF(0.0, 0.0, w, h), 2.0, 2.0)
        if self._percent is not None and self._percent > 0.0:
            fill_w = max(4.0, w * (self._percent / 100.0))
            if self._percent >= 90.0:
                painter.setBrush(QColor(theme.ERR))
            elif self._percent >= 70.0:
                painter.setBrush(QColor(theme.WARN))
            else:
                painter.setBrush(theme.island_edge_brush(QPointF(), QPointF(fill_w, 0.0)))
            painter.drawRoundedRect(QRectF(0.0, 0.0, min(w, fill_w), h), 2.0, 2.0)
        painter.end()


class ActivityChartWidget(QWidget):
    """Native QPainter request-activity and error chart (zero WebEngine/external deps)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._mode = "stopped"
        self._range_key = "3m"
        self._buckets: list[dict[str, Any]] = []
        self._empty_message = ""
        self._peak_requests = 0
        self._hit_buckets: list[tuple[float, dict[str, Any]]] = []
        self._hover_idx: int | None = None
        self.setMouseTracking(True)
        self.setMinimumHeight(148)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def range_key(self) -> str:
        return self._range_key

    @property
    def buckets(self) -> list[dict[str, Any]]:
        return list(self._buckets)

    @property
    def peak_requests(self) -> int:
        return self._peak_requests

    @property
    def empty_message(self) -> str:
        return self._empty_message

    def set_data(
        self,
        *,
        mode: str,
        buckets: list[dict[str, Any]] | None = None,
        empty_message: str = "",
        range_key: str = "3m",
    ) -> None:
        clean_mode = mode if mode in ("stopped", "starting", "stale", "unavailable", "live") else "stopped"
        self._mode = clean_mode
        self._range_key = range_key if range_key in ("3m", "15m", "1h", "6h") else "3m"
        self._buckets = [dict(b) for b in (buckets or ())]
        self._empty_message = empty_message
        collected_reqs = [
            max(0, int(b.get("requests", 0) or 0))
            for b in self._buckets
            if bool(b.get("collected", True))
        ]
        self._peak_requests = max(collected_reqs, default=0)
        self.update()

    def _format_bucket_time(self, ts: float, *, tooltip: bool = False) -> str:
        fmt = "%H:%M:%S" if (self._range_key == "3m" or tooltip) else "%H:%M"
        return datetime.fromtimestamp(float(ts)).strftime(fmt)

    def _tooltip_for_bucket(self, b: dict[str, Any]) -> str:
        ts_val = b.get("ts")
        t_str = self._format_bucket_time(float(ts_val), tooltip=True) if isinstance(ts_val, (int, float)) else "—"
        if not bool(b.get("collected", True)):
            return tr("home.chart.tooltip_empty", time=t_str)
        reqs = max(0, int(b.get("requests", 0) or 0))
        errs = max(0, int(b.get("errors", 0) or 0))
        avg = float(b.get("avg_ms", 0.0) or 0.0)
        lat_str = f"{avg:.1f} ms" if reqs > 0 else "—"
        return tr("home.chart.tooltip_point", time=t_str, requests=reqs, errors=errs, latency=lat_str)

    def mouseMoveEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event is None or self._mode != "live" or not self._hit_buckets:
            super().mouseMoveEvent(event)
            return
        mx = float(event.position().x())
        nearest_idx, nearest = min(
            enumerate(self._hit_buckets),
            key=lambda pair: abs(pair[1][0] - mx),
        )
        if nearest_idx != self._hover_idx:
            self._hover_idx = nearest_idx
            self.update()
        tip = self._tooltip_for_bucket(nearest[1])
        QToolTip.showText(event.globalPosition().toPoint(), tip, self)
        super().mouseMoveEvent(event)

    def leaveEvent(self, event) -> None:  # noqa: N802, ANN001
        if self._hover_idx is not None:
            self._hover_idx = None
            self.update()
        QToolTip.hideText()
        super().leaveEvent(event)

    def _mono_axis_font(self) -> QFont:
        mgr = theme.manager()
        font = QFont()
        clean = mgr.mono_font_family
        families = [clean, *tok.MONO_FAMILIES] if clean else list(tok.MONO_FAMILIES)
        font.setFamilies(families)
        font.setPixelSize(max(9, 10 + mgr.font_size_delta))
        theme.apply_font_style_to_qfont(font, mgr.mono_font_family, mgr.mono_font_style, mono=True)
        return font

    def paintEvent(self, _event) -> None:  # noqa: ANN001
        w = self.width()
        h = self.height()
        if w < 24 or h < 24:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        # Hairline top & bottom rule framing chart region cleanly without nested borders.
        painter.setPen(QPen(QColor(theme.HAIRLINE), 1.0))
        painter.drawLine(QPointF(0.0, 0.5), QPointF(float(w), 0.5))
        painter.drawLine(QPointF(0.0, float(h) - 0.5), QPointF(float(w), float(h) - 0.5))

        if self._mode != "live" or not self._buckets:
            painter.setPen(QColor(theme.TEXT_MUTED))
            painter.setFont(self.font())
            rect = QRectF(12.0, 8.0, max(10.0, float(w - 24)), max(10.0, float(h - 16)))
            painter.drawText(
                rect,
                int(Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap),
                self._empty_message,
            )
            painter.end()
            return

        axis_font = self._mono_axis_font()
        painter.setFont(axis_font)
        fm = painter.fontMetrics()
        axis_h = fm.height() + 6
        top_pad = fm.height() + 4
        left_pad = 6.0
        right_pad = 6.0
        plot_w = max(20.0, float(w) - left_pad - right_pad)
        plot_h = max(24.0, float(h) - float(top_pad) - float(axis_h))
        plot_top = float(top_pad)
        plot_bottom = plot_top + plot_h

        # Gridlines at top, mid, baseline.
        grid_pen = QPen(QColor(theme.HAIRLINE), 1.0)
        painter.setPen(grid_pen)
        painter.drawLine(QPointF(left_pad, plot_top), QPointF(left_pad + plot_w, plot_top))
        painter.drawLine(
            QPointF(left_pad, plot_top + plot_h * 0.5),
            QPointF(left_pad + plot_w, plot_top + plot_h * 0.5),
        )
        painter.drawLine(QPointF(left_pad, plot_bottom), QPointF(left_pad + plot_w, plot_bottom))

        peak = self._peak_requests
        painter.setPen(QColor(theme.TEXT_FAINT))
        painter.drawText(
            QRectF(left_pad, 2.0, plot_w, float(fm.height())),
            int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
            f"max {peak}" if peak > 0 else "0 req",
        )

        # Bottom time axis (start, middle, end).
        n = len(self._buckets)
        indices = (0, n // 2, n - 1) if n >= 3 else ((0, n - 1) if n == 2 else (0,))
        labels: list[tuple[int, str]] = []
        for idx in indices:
            ts = self._buckets[idx].get("ts")
            if isinstance(ts, (int, float)):
                labels.append((idx, self._format_bucket_time(float(ts), tooltip=False)))
        if len(labels) >= 2:
            painter.drawText(
                QRectF(left_pad, plot_bottom + 3.0, plot_w * 0.34, float(fm.height())),
                int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter),
                labels[0][1],
            )
            if len(labels) == 3:
                painter.drawText(
                    QRectF(left_pad + plot_w * 0.33, plot_bottom + 3.0, plot_w * 0.34, float(fm.height())),
                    int(Qt.AlignmentFlag.AlignCenter | Qt.AlignmentFlag.AlignVCenter),
                    labels[1][1],
                )
            painter.drawText(
                QRectF(left_pad + plot_w * 0.66, plot_bottom + 3.0, plot_w * 0.34, float(fm.height())),
                int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter),
                labels[-1][1],
            )
        elif len(labels) == 1:
            painter.drawText(
                QRectF(left_pad, plot_bottom + 3.0, plot_w, float(fm.height())),
                int(Qt.AlignmentFlag.AlignCenter | Qt.AlignmentFlag.AlignVCenter),
                labels[0][1],
            )

        y_scale = float(max(1, peak))
        hit_buckets: list[tuple[float, dict[str, Any]]] = []
        collected_points: list[tuple[int, QPointF, dict[str, Any]]] = []
        uncollected_xs: list[float] = []

        for idx, b in enumerate(self._buckets):
            frac_x = (float(idx) / float(n - 1)) if n > 1 else 0.5
            x = left_pad + frac_x * plot_w
            hit_buckets.append((x, b))
            if bool(b.get("collected", True)):
                req = max(0, int(b.get("requests", 0) or 0))
                y = plot_bottom - (float(req) / y_scale) * (plot_h - 4.0)
                collected_points.append((idx, QPointF(x, y), b))
            else:
                uncollected_xs.append(x)
        self._hit_buckets = hit_buckets

        # Distinct dashed region for pre-startup uncollected history (never plotted as zero traffic)
        if uncollected_xs:
            ux0 = uncollected_xs[0]
            ux1 = collected_points[0][1].x() if collected_points else uncollected_xs[-1]
            shade = QColor(theme.TEXT_FAINT)
            shade.setAlpha(18)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(shade)
            painter.drawRect(QRectF(ux0, plot_top, max(2.0, ux1 - ux0), plot_h))
            dash_pen = QPen(QColor(theme.TEXT_FAINT), 1.0, Qt.PenStyle.DashLine)
            painter.setPen(dash_pen)
            painter.drawLine(QPointF(ux0, plot_bottom - 1.0), QPointF(ux1, plot_bottom - 1.0))
            if collected_points:
                painter.drawLine(QPointF(ux1, plot_top), QPointF(ux1, plot_bottom))

        if peak <= 0:
            # Flat calm baseline across collected uptime + honest idle caption.
            if collected_points:
                cx0 = collected_points[0][1].x()
                cx1 = collected_points[-1][1].x()
            else:
                cx0, cx1 = left_pad, left_pad + plot_w
            base_pen = QPen(QColor(theme.BORDER_STRONG), 1.5)
            painter.setPen(base_pen)
            painter.drawLine(QPointF(cx0, plot_bottom - 1.0), QPointF(cx1, plot_bottom - 1.0))
            if self._empty_message:
                painter.setFont(self.font())
                painter.setPen(QColor(theme.TEXT_MUTED))
                painter.drawText(
                    QRectF(left_pad + 8.0, plot_top + 4.0, max(10.0, plot_w - 16.0), max(10.0, plot_h - 10.0)),
                    int(Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap),
                    self._empty_message,
                )
            painter.end()
            return

        if len(collected_points) >= 2:
            pts_only = [pt for _, pt, _ in collected_points]
            fill_poly = QPolygonF(
                [QPointF(pts_only[0].x(), plot_bottom), *pts_only, QPointF(pts_only[-1].x(), plot_bottom)]
            )
            active = theme.manager().tokens
            if not active.forced_colors:
                tint = QColor(active.island_edge[0])
                tint.setAlpha(52)
                fill = QLinearGradient(0.0, plot_top, 0.0, plot_bottom)
                fill.setColorAt(0.0, tint)
                tint.setAlpha(0)
                fill.setColorAt(1.0, tint)
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(fill)
                painter.drawPolygon(fill_poly)

            path = QPainterPath(pts_only[0])
            for pt in pts_only[1:]:
                path.lineTo(pt)
            line_pen = QPen(theme.island_edge_brush(QPointF(left_pad, 0.0), QPointF(left_pad + plot_w, 0.0)), 2.0)
            line_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            line_pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(line_pen)
            painter.drawPath(path)
        elif collected_points:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(theme.manager().tokens.island_edge[1]))
            painter.drawEllipse(collected_points[0][1], 3.0, 3.0)

        # Overlay error spikes discretely when errors > 0.
        err_color = QColor(theme.ERR)
        err_pen = QPen(err_color, 2.0)
        err_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        for _idx, pt, b in collected_points:
            errs = max(0, int(b.get("errors", 0) or 0))
            if errs <= 0:
                continue
            ey = plot_bottom - (float(min(errs, peak)) / y_scale) * (plot_h - 4.0)
            painter.setPen(err_pen)
            painter.drawLine(QPointF(pt.x(), plot_bottom), QPointF(pt.x(), ey))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(err_color)
            painter.drawEllipse(QPointF(pt.x(), ey), 2.5, 2.5)

        if self._hover_idx is not None and 0 <= self._hover_idx < len(hit_buckets):
            hx, hb = hit_buckets[self._hover_idx]
            painter.setPen(QPen(QColor(theme.BORDER_STRONG), 1.0))
            painter.drawLine(QPointF(hx, plot_top), QPointF(hx, plot_bottom))
            if bool(hb.get("collected", True)):
                hreq = max(0, int(hb.get("requests", 0) or 0))
                hy = plot_bottom - (float(hreq) / y_scale) * (plot_h - 4.0)
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QColor(theme.TEXT_STRONG))
                painter.drawEllipse(QPointF(hx, hy), 3.5, 3.5)

        painter.end()


def read_offline_counts(
    *,
    oauth_store_path: Path | None,
    oauth_url: str,
    tasks_db_path: Path | None,
    gateway_config_path: Path | None,
) -> dict[str, Any]:
    """Read-only aggregate counts used strictly when backend is stopped; creates no files/keys."""
    clients_info: dict[str, int | None] = {"registered": None, "approved": None}
    if oauth_store_path is not None and Path(oauth_store_path).is_file():
        try:
            resolved = Path(oauth_store_path).expanduser().resolve()
            conn = sqlite3.connect(f"file:{resolved.as_posix()}?mode=ro", uri=True, timeout=1.0)
            try:
                issuer = ""
                if oauth_url:
                    try:
                        issuer, _ = canonical_oauth_urls(oauth_url)
                    except ValueError:
                        issuer = ""
                if issuer:
                    row = conn.execute(
                        "SELECT count(*), coalesce(sum(CASE WHEN approved_at IS NOT NULL THEN 1 ELSE 0 END), 0) "
                        "FROM clients WHERE issuer = ?",
                        (issuer,),
                    ).fetchone()
                else:
                    row = conn.execute(
                        "SELECT count(*), coalesce(sum(CASE WHEN approved_at IS NOT NULL THEN 1 ELSE 0 END), 0) "
                        "FROM clients"
                    ).fetchone()
                if row is not None:
                    clients_info = {"registered": int(row[0] or 0), "approved": int(row[1] or 0)}
            finally:
                conn.close()
        except (sqlite3.Error, OSError):
            pass

    tasks_info = TaskStore.read_status_counts_ro(tasks_db_path) if tasks_db_path is not None else None

    gw_info: dict[str, int] | None = None
    if gateway_config_path is not None:
        gpath = Path(gateway_config_path)
        if not gpath.exists():
            gw_info = {"configured": 0, "enabled": 0}
        elif gpath.is_file():
            try:
                import json

                raw = json.loads(gpath.read_text(encoding="utf-8-sig"))
                servers = raw.get("servers") if isinstance(raw, dict) else None
                if isinstance(servers, dict):
                    configured = 0
                    enabled = 0
                    for sid, entry in servers.items():
                        if not isinstance(entry, dict):
                            continue
                        prof = UpstreamServerProfile.from_dict({"server_id": sid, **entry})
                        if not prof.validate():
                            configured += 1
                            if prof.enabled and prof.approved_by_owner:
                                enabled += 1
                    gw_info = {"configured": configured, "enabled": enabled}
            except (OSError, ValueError):
                gw_info = None

    return {"clients": clients_info, "tasks": tasks_info, "gateway": gw_info}


class HomeTelemetryWorker(QThread):
    """Single-flight QThread fetching loopback Admin API telemetry off the GUI thread."""

    loaded = pyqtSignal(int, dict)
    failed = pyqtSignal(int, str)

    def __init__(
        self,
        *,
        generation: int,
        fetcher: Callable[[], dict[str, Any]],
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._generation = generation
        self._fetcher = fetcher

    def run(self) -> None:
        try:
            snap = self._fetcher()
            if not isinstance(snap, dict):
                raise ValueError("Telemetry response must be a JSON object")
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(self._generation, f"{type(exc).__name__}: {exc}")
            return
        self.loaded.emit(self._generation, snap)


_ACTIVE_TELEMETRY_WORKERS: set[HomeTelemetryWorker] = set()


class _TelemetryWorkerReaper(QObject):
    """Reaps finished detached telemetry QThreads safely on the GUI thread."""

    reap_requested = pyqtSignal(object)

    def __init__(self) -> None:
        super().__init__()
        self.reap_requested.connect(self._on_reap, Qt.ConnectionType.QueuedConnection)

    def _on_reap(self, worker: object) -> None:
        if isinstance(worker, HomeTelemetryWorker):
            try:
                if worker.isRunning():
                    worker.wait(50)
                if not worker.isRunning():
                    worker.deleteLater()
                    _ACTIVE_TELEMETRY_WORKERS.discard(worker)
            except RuntimeError:
                _ACTIVE_TELEMETRY_WORKERS.discard(worker)


_WORKER_REAPER: _TelemetryWorkerReaper | None = None


def _get_worker_reaper() -> _TelemetryWorkerReaper | None:
    global _WORKER_REAPER
    if _WORKER_REAPER is None and QCoreApplication.instance() is not None:
        _WORKER_REAPER = _TelemetryWorkerReaper()
    return _WORKER_REAPER


def _drain_telemetry_workers_at_exit(max_wait_ms: int = 1500) -> None:
    deadline = time.monotonic() + (max(0, int(max_wait_ms)) / 1000.0)
    for worker in list(_ACTIVE_TELEMETRY_WORKERS):
        try:
            if worker.isRunning():
                rem_ms = max(0, int((deadline - time.monotonic()) * 1000.0))
                if rem_ms > 0:
                    worker.wait(rem_ms)
            if not worker.isRunning():
                _ACTIVE_TELEMETRY_WORKERS.discard(worker)
        except RuntimeError:
            _ACTIVE_TELEMETRY_WORKERS.discard(worker)


atexit.register(_drain_telemetry_workers_at_exit)


class HomeTelemetryController(QObject):
    """Gated lifecycle controller polling backend telemetry only while Home is visible and active."""

    POLL_INTERVAL_MS = 2500
    STALE_FAILURE_THRESHOLD = 2

    telemetry_updated = pyqtSignal(dict)

    def __init__(
        self,
        *,
        admin_client_provider: Callable[[], LocalAdminClient | None],
        offline_counts_provider: Callable[[], dict[str, Any]] | None = None,
        poll_interval_ms: int = POLL_INTERVAL_MS,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._admin_client_provider = admin_client_provider
        self._offline_counts_provider = offline_counts_provider
        self._timer = QTimer(self)
        self._timer.setInterval(max(200, int(poll_interval_ms)))
        self._timer.timeout.connect(self.refresh_now)

        self._window_visible = False
        self._page_active = True
        self._backend_running = False
        self._range_key = "3m"
        self._generation = 0
        self._in_flight = False
        self._worker: HomeTelemetryWorker | None = None
        self._last_instance_id = ""
        self._consecutive_failures = 0
        self._last_live_snapshot: dict[str, Any] | None = None
        self._last_updated_wall = 0.0
        self._shutting_down = False

    def _read_offline(self) -> dict[str, Any]:
        if self._offline_counts_provider is None:
            return {}
        try:
            return dict(self._offline_counts_provider() or {})
        except Exception:  # noqa: BLE001
            return {}

    def set_range(self, range_key: str, *, trigger_now: bool = True) -> None:
        clean = str(range_key or "3m").strip().lower()
        if clean not in ("3m", "15m", "1h", "6h"):
            clean = "3m"
        if clean == self._range_key:
            return
        self._range_key = clean
        if trigger_now and self._backend_running and self._window_visible and self._page_active:
            self._generation += 1
            self._in_flight = False
            self.refresh_now()

    def _emit_stopped(self) -> None:
        self.telemetry_updated.emit(
            {
                "state": "stopped",
                "snapshot": None,
                "offline": self._read_offline(),
                "fetched_at": 0.0,
            }
        )

    def _emit_starting(self) -> None:
        self.telemetry_updated.emit(
            {
                "state": "starting",
                "snapshot": None,
                "offline": self._read_offline(),
                "fetched_at": 0.0,
            }
        )

    def set_context(
        self,
        *,
        window_visible: bool | None = None,
        page_active: bool | None = None,
        backend_running: bool | None = None,
        trigger_now: bool = False,
    ) -> None:
        if self._shutting_down:
            return
        prev_running = self._backend_running
        if window_visible is not None:
            self._window_visible = bool(window_visible)
        if page_active is not None:
            self._page_active = bool(page_active)
        if backend_running is not None:
            self._backend_running = bool(backend_running)

        if not self._backend_running:
            self._timer.stop()
            if prev_running or self._last_live_snapshot is not None or trigger_now:
                self._generation += 1
                self._last_instance_id = ""
                self._consecutive_failures = 0
                self._last_live_snapshot = None
                self._last_updated_wall = 0.0
                self._emit_stopped()
            elif not self._window_visible and not self._page_active:
                pass
            return

        if not prev_running:
            self._generation += 1
            self._consecutive_failures = 0
            self._last_live_snapshot = None
            self._last_updated_wall = 0.0
            self._emit_starting()

        should_poll = self._window_visible and self._page_active and self._backend_running
        if should_poll:
            if not self._timer.isActive():
                self._timer.start()
            if trigger_now or not prev_running:
                self.refresh_now()
        else:
            self._timer.stop()

    def refresh_now(self) -> None:
        if self._shutting_down:
            return
        if not self._backend_running:
            self._emit_stopped()
            return
        if not (self._window_visible and self._page_active):
            return
        if self._in_flight:
            return
        adm = self._admin_client_provider()
        if adm is None:
            if self._last_live_snapshot is None:
                self._emit_starting()
            return
        gen = self._generation
        range_key = self._range_key
        self._in_flight = True

        def _fetch(client=adm, rk=range_key) -> dict[str, Any]:
            try:
                params = inspect.signature(client.telemetry_snapshot).parameters
                if "range_key" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
                    return client.telemetry_snapshot(range_key=rk, timeout=1.5)
            except (TypeError, ValueError):
                pass
            return client.telemetry_snapshot(timeout=1.5)

        worker = HomeTelemetryWorker(
            generation=gen,
            fetcher=_fetch,
            parent=None,
        )
        _ACTIVE_TELEMETRY_WORKERS.add(worker)
        reaper = _get_worker_reaper()
        if reaper is not None:
            worker.finished.connect(lambda w=worker: reaper.reap_requested.emit(w))
        worker.loaded.connect(self._on_loaded)
        worker.failed.connect(self._on_failed)
        worker.finished.connect(self._on_worker_finished)
        self._worker = worker
        worker.start()

    def _on_loaded(self, generation: int, snap: dict[str, Any]) -> None:
        if self._shutting_down or generation != self._generation or not self._backend_running:
            return
        inst = str((snap.get("mcp") or {}).get("instance_id") or "")
        inst_changed = bool(self._last_instance_id and inst and inst != self._last_instance_id)
        if inst:
            self._last_instance_id = inst
        self._consecutive_failures = 0
        self._last_live_snapshot = snap
        self._last_updated_wall = time.time()
        self.telemetry_updated.emit(
            {
                "state": "live",
                "snapshot": snap,
                "fetched_at": self._last_updated_wall,
                "instance_changed": inst_changed,
            }
        )

    def _on_failed(self, generation: int, reason: str) -> None:
        if self._shutting_down or generation != self._generation or not self._backend_running:
            return
        self._consecutive_failures += 1
        if (
            self._last_live_snapshot is not None
            and self._consecutive_failures >= self.STALE_FAILURE_THRESHOLD
        ):
            self.telemetry_updated.emit(
                {
                    "state": "stale",
                    "snapshot": self._last_live_snapshot,
                    "fetched_at": self._last_updated_wall,
                    "error": reason,
                }
            )
        elif self._last_live_snapshot is None:
            self._emit_starting()

    def _on_worker_finished(self) -> None:
        self._in_flight = False
        sender = self.sender()
        if sender is self._worker:
            self._worker = None

    def shutdown(self, wait_ms: int = 100) -> bool:
        self._shutting_down = True
        self._generation += 1
        self._timer.stop()
        worker = self._worker
        self._worker = None
        self._in_flight = False
        if worker is None:
            return True
        for sig, slot in (
            (worker.loaded, self._on_loaded),
            (worker.failed, self._on_failed),
            (worker.finished, self._on_worker_finished),
        ):
            try:
                sig.disconnect(slot)
            except (TypeError, RuntimeError):
                pass
        worker.requestInterruption()
        if worker.isRunning():
            timeout = max(0, int(wait_ms))
            stopped = bool(worker.wait(timeout)) if timeout > 0 else not worker.isRunning()
            if not stopped:
                return False
        worker.deleteLater()
        _ACTIVE_TELEMETRY_WORKERS.discard(worker)
        return True
