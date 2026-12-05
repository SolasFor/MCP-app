"""Native PyQt6 telemetry widgets, read-only offline counters, and background Home poller."""
from __future__ import annotations

import atexit
import sqlite3
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from PyQt6.QtCore import QCoreApplication, QObject, QPointF, QRectF, Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen, QPolygonF
from PyQt6.QtWidgets import QSizePolicy, QWidget

from app.core.admin_client import LocalAdminClient
from app.ui import theme, tokens as tok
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
            if self._percent >= 90.0:
                fill_hex = theme.ERR
            elif self._percent >= 70.0:
                fill_hex = theme.WARN
            else:
                fill_hex = theme.OK
            fill_w = max(4.0, w * (self._percent / 100.0))
            painter.setBrush(QColor(fill_hex))
            painter.drawRoundedRect(QRectF(0.0, 0.0, min(w, fill_w), h), 2.0, 2.0)
        painter.end()


class ActivityChartWidget(QWidget):
    """Native QPainter request-activity and error chart (zero WebEngine/external deps)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._mode = "stopped"
        self._buckets: list[dict[str, Any]] = []
        self._empty_message = ""
        self._peak_requests = 0
        self.setMinimumHeight(148)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    @property
    def mode(self) -> str:
        return self._mode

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
    ) -> None:
        clean_mode = mode if mode in ("stopped", "starting", "stale", "unavailable", "live") else "stopped"
        self._mode = clean_mode
        self._buckets = [dict(b) for b in (buckets or ())]
        self._empty_message = empty_message
        self._peak_requests = max(
            (max(0, int(b.get("requests", 0) or 0)) for b in self._buckets),
            default=0,
        )
        self.update()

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
                labels.append((idx, datetime.fromtimestamp(float(ts)).strftime("%H:%M:%S")))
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

        if peak <= 0:
            # Flat calm baseline + honest idle caption.
            base_pen = QPen(QColor(theme.BORDER_STRONG), 1.5)
            painter.setPen(base_pen)
            painter.drawLine(QPointF(left_pad, plot_bottom - 1.0), QPointF(left_pad + plot_w, plot_bottom - 1.0))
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

        y_scale = float(max(1, peak))
        points: list[QPointF] = []
        for idx, b in enumerate(self._buckets):
            req = max(0, int(b.get("requests", 0) or 0))
            frac_x = (float(idx) / float(n - 1)) if n > 1 else 0.5
            x = left_pad + frac_x * plot_w
            y = plot_bottom - (float(req) / y_scale) * (plot_h - 4.0)
            points.append(QPointF(x, y))

        if len(points) >= 2:
            fill_poly = QPolygonF(
                [QPointF(points[0].x(), plot_bottom), *points, QPointF(points[-1].x(), plot_bottom)]
            )
            fill_color = QColor(theme.OK)
            fill_color.setAlpha(38)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(fill_color)
            painter.drawPolygon(fill_poly)

            path = QPainterPath(points[0])
            for pt in points[1:]:
                path.lineTo(pt)
            line_pen = QPen(QColor(theme.OK), 2.0)
            line_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            line_pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(line_pen)
            painter.drawPath(path)
        elif points:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(theme.OK))
            painter.drawEllipse(points[0], 3.0, 3.0)

        # Overlay error spikes discretely when errors > 0.
        err_color = QColor(theme.ERR)
        err_pen = QPen(err_color, 2.0)
        err_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        for idx, b in enumerate(self._buckets):
            errs = max(0, int(b.get("errors", 0) or 0))
            if errs <= 0:
                continue
            pt = points[idx]
            ey = plot_bottom - (float(min(errs, peak)) / y_scale) * (plot_h - 4.0)
            painter.setPen(err_pen)
            painter.drawLine(QPointF(pt.x(), plot_bottom), QPointF(pt.x(), ey))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(err_color)
            painter.drawEllipse(QPointF(pt.x(), ey), 2.5, 2.5)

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
        self._in_flight = True
        worker = HomeTelemetryWorker(
            generation=gen,
            fetcher=lambda c=adm: c.telemetry_snapshot(timeout=1.5),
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
