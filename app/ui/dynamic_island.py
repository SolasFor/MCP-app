"""Native PyQt6 Dynamic Island — MacBook-style Notch & Capsule overlay with controlled neon accents.

Event-driven architecture:
- Subscribes to loopback Admin SSE (``GET /api/v1/activity/stream``) when enabled and backend is active.
- Multi-source 9-state connection model separating local backend, public tunnel, public endpoint,
  loopback SSE stream, external AI agents, and individual extensions with health-aligned grace & debounce.
- Receives direct in-process signals from ``ServiceManager``, ``ExtensionManager`` (SDK 1.6),
  ``ToastManager``, and verified local owner confirmation callbacks.
- Zero active timers, zero background threads, and zero extra CPU/RAM load when disabled; zero idle animation load.
- Compatible with Windows 10/11 multi-monitor physical/logical DPI (100-200%), YASB, GlazeWM,
  fullscreen foreground apps, and system tray.
"""
from __future__ import annotations

from backend.agent_compatibility import (
    is_bound_cancel_source, is_session_snapshot_widget, requires_task_bound_cancel,
)

import atexit
import codecs
from collections import deque
from collections.abc import Callable
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, replace
from html import escape
import json
import math
import _socket
import socket
import sys
import threading
import time
from types import EllipsisType
from typing import Any
import weakref

from PyQt6.QtCore import (
    QEasingCurve,
    QEvent,
    QObject,
    QSignalBlocker,
    QPointF,
    QRect,
    QRectF,
    QSize,
    Qt,
    QThread,
    QTimer,
    QVariantAnimation,
    pyqtSignal,
)
from PyQt6.QtGui import (
    QAction,
    QColor,
    QContextMenuEvent,
    QCursor,
    QEnterEvent,
    QFocusEvent,
    QFont,
    QFontMetrics,
    QGuiApplication,
    QKeyEvent,
    QLinearGradient,
    QMouseEvent,
    QPainter,
    QPainterPath,
    QPen,
    QRadialGradient,
    QScreen,
    QWheelEvent,
)
from PyQt6.QtWidgets import (
    QApplication,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLayout,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app.config import (
    ISLAND_DENSITIES,
    ISLAND_EVENT_CATEGORIES,
    ISLAND_IDLE_MODES,
    ISLAND_NEON_LEVELS,
    ISLAND_STYLES,
    PROVIDER_LOCAL,
    PROVIDER_NONE,
    Settings,
)
from app.core.admin_client import AdminApiError, AdminBackendUnavailableError
from app.core.redaction import SecretRedactor
from app.ui import icons, theme
from app.ui.agent_session_snapshot import agent_session_counts
from app.ui.components.island_attention import AttentionEntry, AttentionIndex, IslandAttention
from app.ui.components.codex_review import OwnerReviews, ReviewCard
from app.ui.components.island_workspace import (
    IslandPanelText, IslandPromptEdit, IslandSearchEdit, IslandTimeline, SessionSelectButton,
    event_clock, plain, terminal_history_row,
)
from app.ui.i18n import i18n, tr
from app.ui.island_session_journal import history_source_label
from backend.activity_bus import (
    ACTIVE_ITEM_STATES,
    TERMINAL_ITEM_STATES,
    ActivityEvent,
    acp_event_cancel_payload,
    extension_cancel_target,
)

WS_EX_TOOLWINDOW = 0x00000080
WS_EX_NOACTIVATE = 0x08000000
GWL_EXSTYLE = -20
MONITOR_DEFAULTTONULL = 0x00000000
MONITOR_DEFAULTTONEAREST = 0x00000002
CCHDEVICENAME = 32

_SHELL_WINDOW_CLASSES = frozenset(
    {
        "Progman",
        "WorkerW",
        "Shell_TrayWnd",
        "Shell_SecondaryTrayWnd",
    }
)

# Reference Obsidian and Porcelain, with the application's semantic states.
@dataclass(frozen=True)
class IslandVisualTokens:
    bg: str = "#08080A"
    elevated: str = "#1D1D1F"
    elevated_hover: str = "#2D2D2F"
    hairline: str = "#1E1E22"
    text_primary: str = "#FFFFFF"
    text_secondary: str = "#9B9BA5"
    cyan: str = "#4CC9F0"
    electric_blue: str = "#8CA7A8"
    violet: str = "#A6B4AF"
    success: str = "#8BC6A7"
    attention: str = "#FFC46B"
    error: str = "#EE9096"
    idle_dot: str = "#919C99"


ISLAND_PALETTE = IslandVisualTokens()
_PORCELAIN = IslandVisualTokens(
    bg="#F5F6F8", elevated="#E6E7E9", elevated_hover="#DBDCDE", hairline="#D8DBE1",
    text_primary="#14161A", text_secondary="#5B6270", cyan="#156170", electric_blue="#22538B",
    violet="#664793", success="#106341", attention="#824D00", error="#A52B34", idle_dot="#5B6270",
)
MINIMAL_IDLE_SIZE = (106, 24)
_IDLE_PANEL = (380, 184)
_RECEIPT_GAP = 12


def island_palette() -> IslandVisualTokens:
    t = theme.manager().tokens
    if t.forced_colors:
        return IslandVisualTokens(
            bg=t.bg, elevated=t.workspace_panel, elevated_hover=t.control_hover, hairline=t.text_strong,
            text_primary=t.text_strong, text_secondary=t.text, cyan=t.text, electric_blue=t.text,
            violet=t.text, success=t.ok, attention=t.warn, error=t.err, idle_dot=t.text,
        )
    return _PORCELAIN if t.name == "light" else ISLAND_PALETTE


def _island_surface(painter: QPainter, path: QPainterPath, rect: QRectF, *, strong: bool) -> None:
    """One silhouette at every size, with depth below rather than a white top strip."""
    palette = island_palette()
    base = QColor(palette.bg)
    if theme.manager().tokens.forced_colors:
        painter.fillPath(path, base)
        return
    base.setAlpha(245)
    painter.fillPath(path, base)
    depth = QLinearGradient(rect.topLeft(), rect.bottomLeft())
    shade = (0.085 if strong else 0.06) * (0.55 if palette is _PORCELAIN else 1.0) * 245
    for stop, weight in ((0.0, 0.0), (0.45, 0.25), (1.0, 1.0)):
        depth.setColorAt(stop, QColor(0, 0, 0, round(shade * weight)))
    painter.fillPath(path, depth)


def _accent_bloom(painter: QPainter, path: QPainterPath, rect: QRectF, *, dashboard: bool) -> None:
    if theme.manager().tokens.forced_colors:
        return
    painter.save()
    painter.setClipPath(path, Qt.ClipOperation.IntersectClip)
    painter.translate(rect.center().x(), rect.top())
    painter.scale(rect.width() * 0.75, rect.height() * 1.15)
    bloom = QRadialGradient(QPointF(0, 0), 1.0)
    alpha = 0.055 if dashboard else 0.075
    bloom.setColorAt(0, QColor(76, 201, 240, round(245 * alpha)))
    bloom.setColorAt(1, QColor(76, 201, 240, 0))
    painter.fillRect(QRectF(-1, 0, 2, 1), bloom)
    painter.restore()


def _smooth_fade(t: float) -> float:
    t = min(1.0, max(0.0, t))
    return t * t * (3.0 - 2.0 * t)


# Explicit 9-state connection model (Stage 1.2)
ISLAND_CONNECTION_STATES: tuple[str, ...] = (
    "stopped",
    "starting",
    "connecting",
    "connected",
    "reconnecting",
    "degraded",
    "disconnected",
    "blocked",
    "error",
)

# Health-check aligned grace & debounce durations (Stage 1.2):
# - STARTUP_GRACE_S = 30.0s matches ServiceManager.TUNNEL_STARTUP_GRACE_MS (30_000 ms)
# - TRANSIENT_DEBOUNCE_S = 6.0s matches HealthMonitor HEALTH_RESTART_THRESHOLD (3 * 2.0s)
STARTUP_GRACE_S = 30.0
TRANSIENT_DEBOUNCE_S = 6.0


class _MONITORINFOEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("rcMonitor", wintypes.RECT),
        ("rcWork", wintypes.RECT),
        ("dwFlags", wintypes.DWORD),
        ("szDevice", wintypes.WCHAR * CCHDEVICENAME),
    ]


def _apply_win32_passive_tool_styles(hwnd: int, *, passive: bool = True) -> None:
    """Apply WS_EX_TOOLWINDOW and (when passive) WS_EX_NOACTIVATE so GlazeWM ignores tiling and focus never steals."""
    if sys.platform != "win32" or not hwnd:
        return
    try:
        user32 = ctypes.windll.user32
        is_64 = ctypes.sizeof(ctypes.c_void_p) == 8
        get_fn = user32.GetWindowLongPtrW if is_64 else user32.GetWindowLongW
        set_fn = user32.SetWindowLongPtrW if is_64 else user32.SetWindowLongW
        get_fn.argtypes = [wintypes.HWND, ctypes.c_int]
        get_fn.restype = ctypes.c_ssize_t
        set_fn.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_ssize_t]
        set_fn.restype = ctypes.c_ssize_t
        cur = get_fn(wintypes.HWND(hwnd), GWL_EXSTYLE)
        if passive:
            desired = cur | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE
        else:
            desired = (cur | WS_EX_TOOLWINDOW) & ~WS_EX_NOACTIVATE
        if desired != cur:
            set_fn(wintypes.HWND(hwnd), GWL_EXSTYLE, desired)
    except Exception:  # noqa: BLE001
        pass


def rect_covers_monitor_fullscreen(
    win_rect: tuple[int, int, int, int],
    mon_rect: tuple[int, int, int, int],
    *,
    tolerance_px: int = 2,
) -> bool:
    """Pure coordinate check verifying a window rect covers the full physical monitor bounds."""
    wl, wt, wr, wb = win_rect
    ml, mt, mr, mb = mon_rect
    if (mr - ml) <= 0 or (mb - mt) <= 0:
        return False
    return (
        wl <= ml + tolerance_px
        and wt <= mt + tolerance_px
        and wr >= mr - tolerance_px
        and wb >= mb - tolerance_px
    )


def _screen_matches_win32_monitor(
    screen: QScreen,
    mon_device: str,
    mon_rect: tuple[int, int, int, int],
) -> bool:
    """Match a Qt QScreen against Win32 MONITORINFOEXW across 100-200% DPI and multi-monitor offsets."""
    scr_name = (screen.name() or "").strip().lower()
    dev_name = (mon_device or "").strip().lower()
    if scr_name and dev_name and scr_name == dev_name:
        return True
    s_geo = screen.geometry()
    dpr = max(1.0, float(screen.devicePixelRatio() or 1.0))
    ml, mt, mr, mb = mon_rect
    mw, mh = mr - ml, mb - mt
    for scale in (dpr, 1.0):
        sw = int(round(s_geo.width() * scale))
        sh = int(round(s_geo.height() * scale))
        sx_scaled = int(round(s_geo.left() * scale))
        sy_scaled = int(round(s_geo.top() * scale))
        size_ok = abs(sw - mw) <= 4 and abs(sh - mh) <= 4
        origin_ok = (
            (abs(sx_scaled - ml) <= 8 and abs(sy_scaled - mt) <= 8)
            or (abs(s_geo.left() - ml) <= 8 and abs(s_geo.top() - mt) <= 8)
        )
        if size_ok and origin_ok:
            return True
    return False


def detect_win32_fullscreen_on_screen(screen: QScreen | None, own_hwnds: set[int]) -> bool:
    """Detect whether the real foreground Win32 window covers ``screen`` in fullscreen mode."""
    if sys.platform != "win32" or screen is None:
        return False
    try:
        user32 = ctypes.windll.user32
        fg_fn = user32.GetForegroundWindow
        fg_fn.argtypes = []
        fg_fn.restype = wintypes.HWND
        raw_fg = fg_fn()
        fg = int(raw_fg or 0) & 0xFFFFFFFFFFFFFFFF
        norm_own = {int(h) & 0xFFFFFFFFFFFFFFFF for h in own_hwnds}
        if not fg or fg in norm_own:
            return False
        hwnd_fg = wintypes.HWND(fg)
        if not user32.IsWindowVisible(hwnd_fg) or user32.IsIconic(hwnd_fg):
            return False
        cls_buf = ctypes.create_unicode_buffer(64)
        user32.GetClassNameW(hwnd_fg, cls_buf, 64)
        if cls_buf.value in _SHELL_WINDOW_CLASSES:
            return False
        rect = wintypes.RECT()
        if not user32.GetWindowRect(hwnd_fg, ctypes.byref(rect)):
            return False
        win_tuple = (int(rect.left), int(rect.top), int(rect.right), int(rect.bottom))

        # Primary Win32 physical-coordinate path via MonitorFromWindow + GetMonitorInfoW
        mon_fn = user32.MonitorFromWindow
        mon_fn.argtypes = [wintypes.HWND, wintypes.DWORD]
        mon_fn.restype = wintypes.HMONITOR
        hmon = mon_fn(hwnd_fg, MONITOR_DEFAULTTONEAREST)
        if hmon:
            info = _MONITORINFOEXW()
            info.cbSize = ctypes.sizeof(_MONITORINFOEXW)
            info_fn = user32.GetMonitorInfoW
            info_fn.argtypes = [wintypes.HMONITOR, ctypes.c_void_p]
            info_fn.restype = wintypes.BOOL
            if info_fn(wintypes.HMONITOR(hmon), ctypes.byref(info)):
                mon_tuple = (
                    int(info.rcMonitor.left),
                    int(info.rcMonitor.top),
                    int(info.rcMonitor.right),
                    int(info.rcMonitor.bottom),
                )
                if _screen_matches_win32_monitor(screen, info.szDevice, mon_tuple):
                    if rect_covers_monitor_fullscreen(win_tuple, mon_tuple, tolerance_px=2):
                        return True
                    # Fallback for DPI-virtualized foreground apps reporting logical bounds
                    s_geo = screen.geometry()
                    log_tuple = (
                        s_geo.left(),
                        s_geo.top(),
                        s_geo.left() + s_geo.width(),
                        s_geo.top() + s_geo.height(),
                    )
                    if rect_covers_monitor_fullscreen(win_tuple, log_tuple, tolerance_px=2):
                        return True
                return False

        # Secondary fallback if MonitorFromWindow unavailable
        dpr = max(1.0, float(screen.devicePixelRatio() or 1.0))
        s_geo = screen.geometry()
        for scale in (dpr, 1.0):
            scaled_mon = (
                int(round(s_geo.left() * scale)),
                int(round(s_geo.top() * scale)),
                int(round((s_geo.left() + s_geo.width()) * scale)),
                int(round((s_geo.top() + s_geo.height()) * scale)),
            )
            if rect_covers_monitor_fullscreen(win_tuple, scaled_mon, tolerance_px=2):
                return True
    except Exception:  # noqa: BLE001
        return False
    return False


def format_factual_duration(
    *,
    started_at: float = 0.0,
    duration_ms: int | None = None,
    now: float | None = None,
) -> str:
    """Format actual task/tool duration without inventing progress percentages."""
    if duration_ms is not None and duration_ms >= 0:
        if duration_ms < 1000:
            return f"{duration_ms}ms"
        total_s = max(1, int(round(duration_ms / 1000.0)))
    elif started_at > 0.0:
        cur = now if now is not None else time.time()
        total_s = max(0, int(cur - started_at))
    else:
        return ""
    if total_s < 60:
        return f"{total_s}s"
    mins, secs = divmod(total_s, 60)
    if mins < 60:
        return f"{mins}m {secs:02d}s"
    hours, rem_m = divmod(mins, 60)
    return f"{hours}h {rem_m:02d}m"


def _lerp_color(c1: QColor, c2: QColor, t: float) -> QColor:
    clamped = max(0.0, min(1.0, float(t)))
    return QColor(
        int(round(c1.red() + (c2.red() - c1.red()) * clamped)),
        int(round(c1.green() + (c2.green() - c1.green()) * clamped)),
        int(round(c1.blue() + (c2.blue() - c1.blue()) * clamped)),
        int(round(c1.alpha() + (c2.alpha() - c1.alpha()) * clamped)),
    )


def build_notch_painter_path(body_rect: QRectF, *, ear_radius: float = 11.0, bottom_radius: float = 15.0) -> QPainterPath:
    """Build organic MacBook-style Notch path with concave top Bezier ears and rounded bottom corners."""
    left = body_rect.left()
    right = body_rect.right()
    top = body_rect.top()
    bottom = body_rect.bottom()
    h = max(12.0, bottom - top)
    w = max(24.0, right - left)
    ear = max(4.0, min(ear_radius, h * 0.44))
    br = max(6.0, min(bottom_radius, h * 0.50, w * 0.35))

    path = QPainterPath()
    path.moveTo(left - ear, top)
    # Top-left concave Bezier transition into left vertical wall
    path.cubicTo(
        QPointF(left - ear * 0.30, top),
        QPointF(left, top + ear * 0.32),
        QPointF(left, top + ear),
    )
    path.lineTo(left, bottom - br)
    # Bottom-left smooth rounded corner
    path.cubicTo(
        QPointF(left, bottom - br * 0.42),
        QPointF(left + br * 0.42, bottom),
        QPointF(left + br, bottom),
    )
    path.lineTo(right - br, bottom)
    # Bottom-right smooth rounded corner
    path.cubicTo(
        QPointF(right - br * 0.42, bottom),
        QPointF(right, bottom - br * 0.42),
        QPointF(right, bottom - br),
    )
    path.lineTo(right, top + ear)
    # Top-right concave Bezier transition back to top edge
    path.cubicTo(
        QPointF(right, top + ear * 0.32),
        QPointF(right + ear * 0.30, top),
        QPointF(right + ear, top),
    )
    path.closeSubpath()
    return path


def paint_mcp_glyph(painter: QPainter, rect: QRectF, color: QColor) -> None:
    """Paint a crisp minimalist MCP geometric vector glyph without raster blur."""
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    pen = QPen(color, 1.55, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)

    cx = rect.center().x()
    cy = rect.center().y()
    r = min(rect.width(), rect.height()) * 0.40
    # Dual interlocking node arches representing MCP host <-> client bridge
    left_arch = QPainterPath()
    left_arch.moveTo(cx - r, cy + r * 0.65)
    left_arch.lineTo(cx - r, cy - r * 0.25)
    left_arch.cubicTo(
        QPointF(cx - r, cy - r * 0.85),
        QPointF(cx - r * 0.08, cy - r * 0.85),
        QPointF(cx - r * 0.08, cy - r * 0.15),
    )
    left_arch.lineTo(cx - r * 0.08, cy + r * 0.65)

    right_arch = QPainterPath()
    right_arch.moveTo(cx - r * 0.08, cy - r * 0.15)
    right_arch.cubicTo(
        QPointF(cx - r * 0.08, cy - r * 0.85),
        QPointF(cx + r, cy - r * 0.85),
        QPointF(cx + r, cy - r * 0.25),
    )
    right_arch.lineTo(cx + r, cy + r * 0.65)

    painter.drawPath(left_arch)
    painter.drawPath(right_arch)
    painter.restore()


def _paint_idle_handle(painter: QPainter, rect: QRectF, *, docked: bool, level: str) -> QPainterPath:
    """A single pull affordance. Server status remains available in the passive host's hint."""
    path = QPainterPath()
    if docked:
        left, right, top, bottom = rect.left(), rect.right(), rect.top(), rect.bottom()
        # Let the lip join the work-area edge, even when the monitor origin isn't (0, 0).
        ear = min(13.0, rect.width() / 6)
        inset = min(21.0, rect.width() / 3)
        path.moveTo(left - ear, top)
        path.cubicTo(left + 3, top, left - 2, bottom, left + inset, bottom)
        path.lineTo(right - inset, bottom)
        path.cubicTo(right + 2, bottom, right - 3, top, right + ear, top)
        path.closeSubpath()
    else:
        radius = rect.height() / 2
        path.addRoundedRect(rect, radius, radius)

    tokens = theme.manager().tokens
    if level != "off":
        # A short falloff fits inside the existing 5 px around the notch ears.
        _island_edge_light(painter, path, rect, strength=1.6 if level == "expressive" else 1.0, spread=0.9)
    _island_surface(painter, path, rect, strong=True)
    _accent_bloom(painter, path, rect, dashboard=True)
    outline = island_palette().hairline
    painter.strokePath(path, QPen(QColor(outline), 1.0))

    # One static horizontal grip, not an arrow or a server/activity indicator.
    half = min(17.0, rect.width() * 0.25)
    start = rect.center() - QPointF(half, 0)
    end = rect.center() + QPointF(half, 0)
    ink = QColor(tokens.text_strong if tokens.forced_colors else tokens.text_muted)
    pen = QPen(ink, 3.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    if level != "off":
        grip = _island_edge_gradient(QRectF(start, end))
        tint = QColor(tokens.text_strong)
        grip.setStops([(at, _lerp_color(color, tint, 0.25 if tokens.name == "dark" else 0.5))
                       for at, color in grip.stops()])
        pen.setBrush(grip)
    painter.setPen(pen)
    painter.drawLine(start, end)
    return path


def resolve_state_neon_colors(
    underlying_state: str,
    *,
    expanded: bool = False,
) -> tuple[QColor, QColor, QColor, bool]:
    """Return (primary_color, secondary_color, tertiary_color, is_neon_active) for state."""
    p = island_palette()
    if underlying_state in ("tool_running", "background_task", "agent_working", "parallel_tasks", "client_connecting"):
        return QColor(p.cyan), QColor(p.electric_blue), QColor(p.violet), True
    if underlying_state == "connecting":
        return QColor(p.cyan), QColor(p.electric_blue), QColor(p.cyan), True
    if underlying_state in ("reconnecting", "degraded", "awaiting_confirmation"):
        att = QColor(p.attention)
        return att, _lerp_color(att, QColor(p.electric_blue), 0.2), att, True
    if underlying_state == "completed":
        ok = QColor(p.success)
        return ok, _lerp_color(ok, QColor(p.cyan), 0.35), ok, True
    if underlying_state in ("error", "connection_lost", "blocked"):
        err = QColor(p.error)
        return err, _lerp_color(err, QColor(p.violet), 0.2), err, True
    if expanded:
        hl = QColor("#2B3350")
        return hl, QColor("#364066"), hl, False
    quiet = QColor(p.hairline)
    return quiet, quiet, quiet, False


def _island_edge_gradient(rect: QRectF) -> QLinearGradient:
    glow = QLinearGradient(rect.topLeft(), rect.bottomRight())
    glow.setColorAt(0, QColor("#68BAFF"))
    glow.setColorAt(0.52, QColor("#8099FF"))
    glow.setColorAt(1, QColor("#AC87FF"))
    return glow


def _island_edge_light(
    painter: QPainter, shape: QPainterPath, rect: QRectF, *, strength: float, spread: float,
) -> None:
    """Static, tapered exterior light. The opaque workspace covers the inner half."""
    glow = _island_edge_gradient(rect)
    painter.save()
    # Stock vector strokes keep this in the existing paint pass. Never sample
    # the desktop, blur the conversation or start a separate glow timer.
    if rect.top() > 0:
        spread = min(spread, rect.top() / 5)  # Floating: fit the fixed upper inset.
    for radius, opacity in ((10, 0.018), (8, 0.035), (6, 0.065), (4, 0.095), (2.5, 0.13), (1.25, 0.16)):
        painter.setOpacity(opacity * strength)
        pen = QPen(glow, radius * spread)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.strokePath(shape, pen)
    painter.restore()


def paint_island_chrome(
    painter: QPainter,
    *,
    body_rect: QRectF,
    style: str,
    neon_level: str,
    underlying_state: str,
    expanded: bool,
    docked_top: bool,
    pulse_phase: float = 0.0,
    glow_override: QColor | None = None,
    minimal_idle: bool = False,
) -> QPainterPath:
    """Continuous rounded silhouette shared by the overlay and the settings preview."""
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    is_notch = (style in ISLAND_STYLES and style == "notch") or style not in ISLAND_STYLES
    tokens = theme.manager().tokens
    level = neon_level if neon_level in ISLAND_NEON_LEVELS else "soft"
    if tokens.forced_colors:
        level = "off"
    if minimal_idle and underlying_state == "idle" and not expanded:
        shape_path = _paint_idle_handle(painter, body_rect, docked=is_notch and docked_top, level=level)
        painter.restore()
        return shape_path

    ear_r = 12.0 if expanded else (10.0 if body_rect.height() <= 34.0 else 11.5)
    bot_r = 22.0 if expanded else min(16.0, body_rect.height() * 0.46)

    if is_notch and docked_top:
        shape_path = build_notch_painter_path(body_rect, ear_radius=ear_r, bottom_radius=bot_r)
    else:
        shape_path = QPainterPath()
        rad = min(44.0, body_rect.height() * 0.5, body_rect.width() * 0.5)
        shape_path.addRoundedRect(body_rect, rad, rad)

    _, _, _, neon_active = resolve_state_neon_colors(underlying_state)
    pulse_boost = 0.85 + 0.15 * math.sin(pulse_phase * math.pi * 2.0) if neon_active and not expanded else 1.0

    # Seven quadratic steps, clipped to the available transparent window inset.
    # The attached notch keeps its ears and has a shallower, bounded shadow.
    attached = is_notch and docked_top
    if not tokens.forced_colors:
        spread = 5.0 if attached else 14.0
        offset = 0.35 * spread
        for i in range(6, 0, -1):
            t = i / 7
            grow = spread * t
            shadow = body_rect.adjusted(-grow, 0 if attached else offset - grow * 0.55, grow, grow + offset)
            if attached:
                sh = build_notch_painter_path(shadow, ear_radius=ear_r, bottom_radius=bot_r + grow)
            else:
                sh = QPainterPath()
                sh.addRoundedRect(shadow, rad + grow, rad + grow)
            painter.fillPath(sh, QColor(0, 0, 0, round(48 * (1 - t) ** 2)))

    # Neon is an explicit user choice. Never tint text or add a second inner border.
    if (expanded or neon_active) and level != "off":
        _island_edge_light(painter, shape_path, body_rect, strength=pulse_boost * (
                               1.6 if level == "expressive" else 1.0 if attached else 0.28),
                           spread=2.0 if expanded else 1.45)
    _island_surface(painter, shape_path, body_rect, strong=expanded or underlying_state == "idle")
    _accent_bloom(painter, shape_path, body_rect, dashboard=expanded or underlying_state == "idle")
    edge = QColor(island_palette().hairline)
    if neon_active and not expanded and level != "off":
        accent = QColor(glow_override) if glow_override is not None else QColor("#94A9F5")
        edge = _lerp_color(edge, accent, (0.25 if level == "soft" else 0.50) * pulse_boost)
    rim_pen = QPen(edge, 1.0)

    painter.setPen(rim_pen)
    if is_notch and docked_top:
        # Clip top 1.2 px so the flush top attachment blends seamlessly into the screen/YASB edge
        painter.save()
        painter.setClipRect(QRectF(0.0, body_rect.top() + 1.1, painter.device().width(), painter.device().height()))
        painter.drawPath(shape_path)
        painter.restore()
    else:
        painter.drawPath(shape_path)

    painter.restore()
    return shape_path


MAX_SSE_SNAPSHOT_BYTES = 262_144
MAX_SSE_EVENT_BYTES = 16_384


class SseStreamDecoder:
    """Incremental UTF-8 SSE framing decoder operating on HTTP-decoded chunks."""

    def __init__(
        self,
        *,
        max_snapshot_bytes: int = MAX_SSE_SNAPSHOT_BYTES,
        max_event_bytes: int = MAX_SSE_EVENT_BYTES,
    ) -> None:
        self._max_snapshot_bytes = max(4096, int(max_snapshot_bytes))
        self._max_event_bytes = max(1024, int(max_event_bytes))
        self._hard_cap = max(self._max_snapshot_bytes, self._max_event_bytes)
        self._utf8 = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._line_buf: str = ""
        self._pending_cr: bool = False
        self._discarding_line: bool = False
        self._oversize_event: bool = False
        self._event_type: str = "message"
        self._data_lines: list[str] = []
        self._data_bytes: int = 0

    def _current_limit(self) -> int:
        if self._event_type == "snapshot":
            return self._max_snapshot_bytes
        if self._event_type == "message":
            return self._hard_cap
        return self._max_event_bytes

    def _process_line(self, line: str, out: list[tuple[str, dict[str, Any]]]) -> None:
        if not line:
            if not self._oversize_event and self._data_lines:
                joined = "\n".join(self._data_lines)
                eff_limit = (
                    self._max_snapshot_bytes
                    if self._event_type == "snapshot"
                    else self._max_event_bytes
                )
                if len(joined.encode("utf-8")) <= eff_limit:
                    try:
                        parsed = json.loads(joined)
                    except ValueError:
                        parsed = None
                    if isinstance(parsed, dict):
                        out.append((self._event_type, parsed))
            self._event_type = "message"
            self._data_lines.clear()
            self._data_bytes = 0
            self._oversize_event = False
            return

        if self._oversize_event:
            return
        if line.startswith(":"):
            return

        if ":" in line:
            field_name, _, value = line.partition(":")
            if value.startswith(" "):
                value = value[1:]
        else:
            field_name, value = line, ""

        if field_name == "event":
            self._event_type = value.strip() or "message"
            if self._data_bytes > self._current_limit():
                self._oversize_event = True
                self._data_lines.clear()
        elif field_name == "data":
            val_bytes = len(value.encode("utf-8")) + (1 if self._data_lines else 0)
            if self._data_bytes + val_bytes > self._current_limit():
                self._oversize_event = True
                self._data_lines.clear()
                return
            self._data_lines.append(value)
            self._data_bytes += val_bytes

    def feed(self, raw_bytes: bytes, *, final: bool = False) -> list[tuple[str, dict[str, Any]]]:
        text = self._utf8.decode(raw_bytes, final=final)
        out: list[tuple[str, dict[str, Any]]] = []
        if not text and not final:
            return out

        idx = 0
        n = len(text)
        if self._pending_cr:
            self._pending_cr = False
            if idx < n and text[idx] == "\n":
                idx += 1

        while idx < n:
            nl_pos = text.find("\n", idx)
            cr_pos = text.find("\r", idx)
            if nl_pos == -1 and cr_pos == -1:
                rem = text[idx:]
                if not self._discarding_line:
                    if len(self._line_buf) + len(rem) > self._hard_cap:
                        self._line_buf = ""
                        self._discarding_line = True
                        self._oversize_event = True
                        self._data_lines.clear()
                    else:
                        self._line_buf += rem
                break

            if nl_pos != -1 and (cr_pos == -1 or nl_pos < cr_pos):
                brk = nl_pos
                next_idx = nl_pos + 1
            else:
                brk = cr_pos
                if cr_pos + 1 < n:
                    next_idx = cr_pos + 2 if text[cr_pos + 1] == "\n" else cr_pos + 1
                else:
                    self._pending_cr = True
                    next_idx = n

            seg = text[idx:brk]
            idx = next_idx
            if self._discarding_line:
                self._discarding_line = False
                self._line_buf = ""
                continue
            if len(self._line_buf) + len(seg) > self._hard_cap:
                self._line_buf = ""
                self._oversize_event = True
                self._data_lines.clear()
                continue
            full_line = self._line_buf + seg if self._line_buf else seg
            self._line_buf = ""
            self._process_line(full_line, out)

        if final and (self._line_buf or self._discarding_line):
            if not self._discarding_line and self._line_buf:
                self._process_line(self._line_buf, out)
            self._line_buf = ""
            self._discarding_line = False
        return out


class _AdminActivityStreamThread(QThread):
    """Event-driven SSE listener reading HTTP-decoded chunks (zero idle CPU polling)."""

    snapshot_received = pyqtSignal(int, dict)
    event_received = pyqtSignal(int, dict)
    stream_disconnected = pyqtSignal(int, str)

    def __init__(
        self,
        admin_client_provider: Callable[[], Any],
        *,
        generation: int,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.generation = int(generation)
        self._provider = admin_client_provider
        self._stop_flag = threading.Event()
        self._conn_lock = threading.Lock()
        self._conn: Any = None
        self._sock: socket.socket | None = None

    @property
    def is_stopping(self) -> bool:
        return self._stop_flag.is_set()

    def _register_socket(self, conn: Any, sock: socket.socket) -> None:
        with self._conn_lock:
            if self._stop_flag.is_set():
                try:
                    sock.close()
                except OSError:
                    pass
                raise OSError("SSE stream worker stopped")
            self._conn = conn
            self._sock = sock

    def request_stop(self) -> None:
        self._stop_flag.set()
        with self._conn_lock:
            conn = self._conn
            sock = self._sock
            self._conn = None
            self._sock = None
        targets: list[socket.socket] = []
        if sock is not None:
            targets.append(sock)
        if conn is not None:
            conn_sock = getattr(conn, "sock", None)
            if isinstance(conn_sock, socket.socket) and conn_sock not in targets:
                targets.append(conn_sock)
        for s in targets:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                _socket.socket.close(s)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

    def run(self) -> None:
        backoff = 0.25
        while not self._stop_flag.is_set():
            client = self._provider()
            if client is None:
                if self._stop_flag.wait(0.5):
                    break
                continue
            conn = None
            resp = None
            try:
                try:
                    conn, resp = client.open_activity_stream(
                        connect_timeout=3.0,
                        read_timeout=30.0,
                        stop_event=self._stop_flag,
                        on_socket_created=self._register_socket,
                    )
                except TypeError:
                    conn, resp = client.open_activity_stream(connect_timeout=3.0, read_timeout=30.0)
                with self._conn_lock:
                    if self._stop_flag.is_set():
                        conn.close()
                        break
                    self._conn = conn
                    if getattr(conn, "sock", None) is not None:
                        self._sock = conn.sock
                backoff = 0.25
                decoder = SseStreamDecoder()
                read_chunk = getattr(resp, "read1", None) or resp.read
                while not self._stop_flag.is_set():
                    raw_chunk = read_chunk(4096)
                    if not raw_chunk:
                        for ev_type, parsed in decoder.feed(b"", final=True):
                            if self._stop_flag.is_set():
                                break
                            if ev_type == "snapshot":
                                self.snapshot_received.emit(self.generation, parsed)
                            else:
                                self.event_received.emit(self.generation, parsed)
                        break
                    for ev_type, parsed in decoder.feed(raw_chunk):
                        if self._stop_flag.is_set():
                            break
                        if ev_type == "snapshot":
                            self.snapshot_received.emit(self.generation, parsed)
                        else:
                            self.event_received.emit(self.generation, parsed)
            except (AdminBackendUnavailableError, AdminApiError, OSError, TimeoutError) as exc:
                if not self._stop_flag.is_set():
                    self.stream_disconnected.emit(self.generation, str(exc))
            except Exception as exc:  # noqa: BLE001
                if not self._stop_flag.is_set():
                    self.stream_disconnected.emit(self.generation, type(exc).__name__)
            finally:
                with self._conn_lock:
                    self._conn = None
                    self._sock = None
                if conn is not None:
                    try:
                        conn.close()
                    except OSError:
                        pass
            if self._stop_flag.wait(backoff):
                break
            backoff = min(4.0, backoff * 2.0)


_ACTIVE_STREAM_WORKERS_LOCK = threading.Lock()
_ACTIVE_STREAM_WORKERS: set[_AdminActivityStreamThread] = set()


def _worker_alive(worker: _AdminActivityStreamThread | None) -> bool:
    if worker is None:
        return False
    try:
        return bool(worker.isRunning())
    except RuntimeError:
        return False


def _reap_stream_worker(worker: _AdminActivityStreamThread) -> None:
    if _worker_alive(worker):
        return
    with _ACTIVE_STREAM_WORKERS_LOCK:
        _ACTIVE_STREAM_WORKERS.discard(worker)
    try:
        worker.deleteLater()
    except RuntimeError:
        pass


def global_active_stream_worker_count() -> int:
    """Return accurate count of all currently running SSE stream workers (including detached ones)."""
    with _ACTIVE_STREAM_WORKERS_LOCK:
        workers = list(_ACTIVE_STREAM_WORKERS)
    running = 0
    for worker in workers:
        if _worker_alive(worker):
            running += 1
        else:
            with _ACTIVE_STREAM_WORKERS_LOCK:
                _ACTIVE_STREAM_WORKERS.discard(worker)
    return running


def _drain_stream_workers_at_exit(max_wait_ms: int = 2000) -> None:
    deadline = time.monotonic() + (max(0, int(max_wait_ms)) / 1000.0)
    with _ACTIVE_STREAM_WORKERS_LOCK:
        workers = list(_ACTIVE_STREAM_WORKERS)
    for worker in workers:
        try:
            worker.request_stop()
        except Exception:  # noqa: BLE001
            pass
    for worker in workers:
        try:
            if worker.isRunning():
                rem_ms = max(0, int((deadline - time.monotonic()) * 1000.0))
                if rem_ms > 0:
                    worker.wait(rem_ms)
            if not worker.isRunning():
                with _ACTIVE_STREAM_WORKERS_LOCK:
                    _ACTIVE_STREAM_WORKERS.discard(worker)
        except RuntimeError:
            with _ACTIVE_STREAM_WORKERS_LOCK:
                _ACTIVE_STREAM_WORKERS.discard(worker)


atexit.register(_drain_stream_workers_at_exit)


class _McpGlyphWidget(QWidget):
    """Lightweight vector glyph widget for compact Notch idle/connecting/active header."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(16, 16)
        self._color = QColor(ISLAND_PALETTE.text_primary)
        self._icon_name = ""

    def set_visual(self, *, icon_name: str = "", color_hex: str = ISLAND_PALETTE.text_primary) -> None:
        new_c = QColor(color_hex)
        if self._icon_name == icon_name and self._color == new_c:
            return
        self._icon_name = icon_name
        self._color = new_c
        self.update()

    def paintEvent(self, _event: Any) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        if not self._icon_name or self._icon_name == "island":
            paint_mcp_glyph(painter, QRectF(self.rect()), self._color)
        else:
            pix = icons.vector_icon(self._icon_name, self._color.name(), 15).pixmap(QSize(15, 15))
            painter.drawPixmap(0, 0, pix)
        painter.end()


class _ActivityWaveWidget(QWidget):
    """Lightweight 3-bar vector activity wave driven by _pulse_phase (zero timers, zero fake %)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(13, 14)
        self._phase = 0.0
        self._color = QColor(ISLAND_PALETTE.cyan)

    def set_wave(self, phase: float, color_hex: str = ISLAND_PALETTE.cyan) -> None:
        self._phase = float(phase)
        self._color = QColor(color_hex)
        self.update()

    def paintEvent(self, _event: Any) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(self._color)
        offsets = (0.0, 0.33, 0.66)
        xs = (1.5, 5.5, 9.5)
        for idx, x in enumerate(xs):
            amp = 0.42 + 0.58 * (0.5 + 0.5 * math.sin((self._phase + offsets[idx]) * math.pi * 2.0))
            bar_h = max(3.5, min(11.5, 11.5 * amp))
            y = (self.height() - bar_h) * 0.5
            painter.drawRoundedRect(QRectF(x, y, 2.2, bar_h), 1.1, 1.1)
        painter.end()


class _ParallelDotsWidget(QWidget):
    """Segmented neon indicator dots for parallel active tasks (LH-09)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedHeight(10)
        self._count = 0
        self._active = 0

    def set_state(self, count: int, active_idx: int) -> None:
        shown = max(0, min(4, int(count)))
        act = max(0, min(max(0, shown - 1), int(active_idx)))
        if shown == self._count and act == self._active:
            return
        self._count = shown
        self._active = act
        self.setFixedWidth(max(12, shown * 7 + 2))
        self.update()

    def paintEvent(self, _event: Any) -> None:  # noqa: N802
        if self._count < 2:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(Qt.PenStyle.NoPen)
        cy = self.height() * 0.5
        for idx in range(self._count):
            is_cur = idx == self._active
            c = QColor(island_palette().cyan if is_cur else island_palette().text_secondary)
            if not is_cur:
                c.setAlpha(115)
            painter.setBrush(c)
            r = 2.6 if is_cur else 1.9
            cx = 4.0 + idx * 6.8
            painter.drawEllipse(QPointF(cx, cy), r, r)
        painter.end()


class _SessionLine(QLabel):
    """Elide against the actual column left by a localized, variable-width status."""

    optional = False

    def bind(self, value: str) -> None:
        self.setAccessibleName(value)
        if self.isVisible():
            self._fit()
        else:
            self.setText(value)

    def _fit(self) -> None:
        value = self.accessibleName()
        text = self.fontMetrics().elidedText(value, Qt.TextElideMode.ElideRight, self.width())
        self.setText("" if self.optional and text != value else text)

    def resizeEvent(self, event: Any) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._fit()


class _PressButton(QPushButton):
    """Capture one press per physical gesture, even if the pointer leaves and returns."""

    def mouseMoveEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        # Qt updates down/hover normally, but its synthetic released/pressed
        # pair during a drag must not re-arm a command against a new target.
        with QSignalBlocker(self):
            super().mouseMoveEvent(event)


class _WidgetButton(_PressButton):
    """Keep both actions reachable and expose the full name at any panel width."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)

    def bind(self, text: str) -> None:
        self.setAccessibleName(text)
        self.setToolTip(f"<qt>{escape(text)}</qt>")
        self._elide()

    def _elide(self) -> None:
        text = self.fontMetrics().elidedText(self.accessibleName(), Qt.TextElideMode.ElideRight, max(0, self.width() - 20))
        self.setText(text.replace("&", "&&"))

    def resizeEvent(self, event: Any) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._elide()


class _IslandWidgetCard(QFrame):
    """Compact declarative Extension Island Widget card inside Live Hub (LH-04)."""

    open_clicked = pyqtSignal(str)
    action_clicked = pyqtSignal(str, str, dict)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._nav_page_id = ""
        self._ext_id = ""
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 5, 8, 5)
        lay.setSpacing(3)

        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.setSpacing(6)
        self.dot = QLabel(self)
        self.dot.setFixedSize(6, 6)
        self.title_btn = _WidgetButton(self)
        self.title_btn.clicked.connect(self._on_open)
        self.value_lbl = _SessionLine(self)
        self.value_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.value_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        top.addWidget(self.dot, 0, Qt.AlignmentFlag.AlignVCenter)
        top.addWidget(self.title_btn, 3)
        top.addWidget(self.value_lbl, 2)
        lay.addLayout(top)
        self.diagnostic = IslandPanelText(self)
        self.diagnostic.hide()
        lay.addWidget(self.diagnostic)

        self.sub_lbl = _SessionLine(self)
        self.sub_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.sub_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.sub_lbl.hide()
        lay.addWidget(self.sub_lbl)
        actions = QHBoxLayout()
        self.act_btns = [_WidgetButton(self), _WidgetButton(self)]
        self._actions: dict[_WidgetButton, str] = {}
        self._pressed_button: _WidgetButton | None = None
        for ab in self.act_btns:
            ab.pressed.connect(lambda button=ab: setattr(self, "_pressed_button", button))
            ab.clicked.connect(lambda _checked=False, button=ab: self._on_action(button))
            ab.hide()
            actions.addWidget(ab, 1)
        lay.addLayout(actions)

    def _on_action(self, button: _WidgetButton) -> None:
        pressed, self._pressed_button = self._pressed_button, None
        action = self._actions.get(button)
        if pressed is button and action and button.isVisible() and button.isEnabled():
            extension, action_id, params, _label = json.loads(action)
            self.action_clicked.emit(extension, action_id, params)

    def hideEvent(self, event: Any) -> None:  # noqa: N802
        self._pressed_button = None
        super().hideEvent(event)

    def _on_open(self) -> None:
        if self._nav_page_id:
            self.open_clicked.emit(self._nav_page_id)

    def bind_card(self, card: dict[str, Any]) -> None:
        p = theme.manager().tokens
        self._ext_id = str(card.get("extension_id") or "").strip()
        self._nav_page_id = str(card.get("nav_page_id") or "extensions").strip()
        title = str(card.get("title") or self._ext_id or "Widget").strip()
        avail = str(card.get("availability") or "ready").strip().lower()
        is_avail = avail in ("ready", "available", "degraded")
        tone = str(card.get("tone") or "").strip().lower()
        status = str(card.get("status") or tone or "idle").strip().lower()
        status_colors = {
            "ok": p.ok, "ready": p.ok, "running": p.focus_ring, "accent": p.focus_ring,
            "warn": p.warn, "warning": p.warn, "degraded": p.warn, "err": p.err, "error": p.err,
        }
        dot_c = p.idle if not is_avail else status_colors.get(status, status_colors.get(tone, p.idle))
        self.dot.setStyleSheet(f"background-color: {dot_c}; border-radius: 3px;")
        self.title_btn.bind(title)
        self.title_btn.setEnabled(is_avail and bool(self._nav_page_id))

        if not is_avail:
            reason = str(
                card.get("availability_reason")
                or card.get("unavailable_reason")
                or tr("island.widgets.unavailable")
            ).strip()
            self.value_lbl.hide()
            self.diagnostic.setText(plain(reason, 180))
            self.diagnostic.show()
            self.sub_lbl.hide()
        else:
            self.diagnostic.hide()
            self.diagnostic.clear()
            self.value_lbl.show()
            cval = str(card.get("compact_value") or card.get("status") or "").strip()
            self.value_lbl.bind(cval)
            metrics = card.get("metrics") if isinstance(card.get("metrics"), list) else []
            parts: list[str] = []
            for m in metrics[:3]:
                if isinstance(m, dict):
                    ml = str(m.get("label") or "").strip()
                    mv = str(m.get("value") or "").strip()
                    if ml and mv:
                        parts.append(f"{ml}: {mv}")
            if not parts:
                items = card.get("items") if isinstance(card.get("items"), list) else []
                for it in items[:2]:
                    if isinstance(it, dict) and it.get("title"):
                        parts.append(str(it["title"]).strip())
            if not parts and card.get("subtitle"):
                parts.append(str(card["subtitle"]).strip())
            if parts:
                self.sub_lbl.bind(" · ".join(parts))
                self.sub_lbl.show()
            else:
                self.sub_lbl.hide()

        raw_actions = card.get("actions")
        actions = raw_actions if is_avail and isinstance(raw_actions, list) else []
        for idx, ab in enumerate(self.act_btns):
            if idx < len(actions) and isinstance(actions[idx], dict):
                act = actions[idx]
                act_id = str(act.get("id") or act.get("action_id") or "").strip()
                lbl = str(act.get("label") or act_id).strip()
                raw_prm = act.get("payload") if isinstance(act.get("payload"), dict) else act.get("params")
                params = dict(raw_prm or {}) if isinstance(raw_prm, dict) else {}
                if act.get("dangerous"):
                    params["__dangerous__"] = True
                ext_id = self._ext_id
                if ext_id and act_id:
                    # Freeze the exact rendered command. Python equality merges
                    # True/1/1.0 and ±0.0; a shallow copy also aliases list values.
                    try:
                        target = json.dumps((ext_id, act_id, params, lbl), sort_keys=True, allow_nan=False)
                    except (TypeError, ValueError, RecursionError):
                        target = ""  # Never dispatch an unrepresentable action.
                    if target:
                        if self._pressed_button is ab and self._actions.get(ab) != target:
                            self._pressed_button = None
                        self._actions[ab] = target
                        ab.bind(lbl)
                        ab.show()
                        continue
            if self._pressed_button is ab:
                self._pressed_button = None
            self._actions.pop(ab, None)
            ab.hide()


class _AgentSessionRow(QFrame):
    """One focus target for a live or observation-only session."""

    open_clicked = pyqtSignal(str, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._session_id = ""
        self._row_key = ""
        self._nav_page_id = ""
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        self.title_btn = SessionSelectButton(self)
        self.title_btn.setCheckable(True)
        self.title_btn.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.title_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._pressed_key = self._hint = ""
        self.title_btn.pressed.connect(lambda: setattr(self, "_pressed_key", self._row_key))
        self.title_btn.clicked.connect(self._select_current)
        row.addWidget(self.title_btn)
        content = QHBoxLayout(self.title_btn)
        content.setContentsMargins(10, 8, 10, 8)
        content.setSpacing(8)
        self.dot = QLabel(self.title_btn)
        self.dot.setFixedSize(6, 6)
        self.caption_lbl = _SessionLine(self.title_btn)
        self.status_lbl = QLabel(self.title_btn)
        self.activity_lbl = _SessionLine(self.title_btn)
        self.activity_lbl.optional = True  # Never show half of a hint or timestamp.
        self.detail_lbl = _SessionLine(self.title_btn)
        for label in (self.dot, self.caption_lbl, self.status_lbl, self.activity_lbl, self.detail_lbl):
            label.setTextFormat(Qt.TextFormat.PlainText)
            label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        # One compact source selector, not another vertical feed of full-width cards.
        text = QVBoxLayout()
        text.setSpacing(2)
        for label in (self.caption_lbl, self.detail_lbl, self.activity_lbl):
            label.setMinimumWidth(0)
            label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        text.addWidget(self.caption_lbl)
        text.addWidget(self.detail_lbl)
        footer = QHBoxLayout()
        footer.setSpacing(4)
        footer.addWidget(self.status_lbl)
        footer.addWidget(self.activity_lbl, 1)
        self.activity_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        text.addLayout(footer)
        content.addWidget(self.dot)
        content.addLayout(text, 1)

    def set_clock(self, clock: str) -> None:
        caption = self._hint or clock
        self.activity_lbl.bind(caption)
        self.activity_lbl.setVisible(bool(caption))
        self.activity_lbl.setAccessibleDescription(tr("island.cards.when", time=clock) if clock else "")

    def _select_current(self) -> None:
        armed, self._pressed_key = self._pressed_key, ""
        if armed and armed == self._row_key:
            self.open_clicked.emit(armed, "")

    def bind_session(self, sess: dict[str, Any], *, provider_available: bool, supports_resume: bool) -> None:
        self._session_id = str(sess.get("session_id") or "")
        self._row_key = str(sess.get("session_key") or "")
        self._bind_contents(sess, provider_available, supports_resume)

    @staticmethod
    def status_key(status: str) -> str:
        return {
            "starting": "servers.status.starting",
            "running": "tasks.status.running",
            "queued": "tasks.status.queued",
            "awaiting_confirmation": "island.state.awaiting_confirmation",
            "completed": "island.state.completed",
            "cancelled": "tasks.status.cancelled",
            "failed": "tasks.status.failed",
            "disconnected": "island.conn.disconnected",
            "idle": "island.agents.status.idle",
            "ready": "island.agents.status.ready",
            "suspended": "island.agents.status.suspended",
        }.get(status, "island.agents.status.unknown")

    def _bind_contents(self, sess: dict[str, Any], provider_available: bool, supports_resume: bool) -> None:
        p = theme.manager().tokens
        status = str(sess.get("status") or "unknown")
        key = self.status_key(status)
        colors = {
            "running": p.focus_ring, "starting": p.focus_ring, "awaiting_confirmation": p.warn,
            "disconnected": p.warn, "completed": p.ok, "failed": p.err,
        }
        color = colors.get(status, p.idle)
        self.dot.setStyleSheet(f"background-color: {color}; border-radius: 3px;")
        self.status_lbl.setText(tr(key))

        agent = plain(sess.get("agent_name") or sess.get("agent_id"), 48)
        title = plain(sess.get("title"))
        if not title or (title == self._session_id and sess.get("source_kind")):
            ordinal = plain(sess.get("session_label"), 8)
            title = tr("island.workspace.scope_num", label=ordinal) if ordinal.isascii() and ordinal.isdecimal() else tr("island.workspace.session")
        label = " · ".join(filter(None, (agent, title)))
        hook = sess.get("source_kind") == "hook"
        project = plain(sess.get("project") or sess.get("workspace"))
        last = "" if hook else plain(sess.get("last_event"), 100)
        if last == sess.get("task_status"):
            last = ""
        detail = " · ".join(filter(None, (project, last)))
        hint = ""
        if hook:
            hint = tr("island.cards.observe")
        elif provider_available and DynamicIslandWindow._input_ready(sess):
            hint = tr("island.cards.reply")
        elif provider_available and supports_resume and sess.get("resumable") is True and not sess.get("action_pending"):
            hint = tr("island.hub.agent_resume")
        self._hint = hint
        fm = QFontMetrics(self.title_btn.font())
        self.title_btn.setText(fm.elidedText(label, Qt.TextElideMode.ElideRight, 220).replace("&", "&&"))
        self.caption_lbl.bind(title)
        self.title_btn.setAccessibleName(label + " · " + tr(key))
        self.detail_lbl.bind(" · ".join(filter(None, (agent, detail))))
        self.title_btn.setAccessibleDescription(" · ".join(filter(None, (detail, hint))))
        self.detail_lbl.setVisible(bool(agent or detail))
        # Tooltip text can contain untrusted markup; never pass provider strings as rich text.
        self.setToolTip("<qt>" + "<br>".join(escape(x) for x in (label, tr(key), detail) if x) + "</qt>")

        self.title_btn.setEnabled(bool(self._row_key))
        self.title_btn.setCursor(Qt.CursorShape.PointingHandCursor if self._row_key else Qt.CursorShape.ArrowCursor)



class _ApprovalReviewList(QWidget):
    """Read-only projection; opening a native review does not make a decision."""

    open_requested = pyqtSignal(str)

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.initialized = False
        self._rows: dict[str, tuple[str, str, str, bool]] | None = None
        self._armed = ""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(3)
        bar = QHBoxLayout()
        self.title = QLabel(self)
        self.title.setTextFormat(Qt.TextFormat.PlainText)
        self.title.setWordWrap(True)  # Leave the review action intact on narrow screens at large text.
        self.review_btn = QPushButton(self)
        self.review_btn.setMinimumHeight(24)
        self.review_btn.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.review_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.review_btn.pressed.connect(self._arm)
        self.review_btn.clicked.connect(self._request_open)
        bar.addWidget(self.title, 1)
        bar.addWidget(self.review_btn)
        layout.addLayout(bar)
        self.status = IslandPanelText(self)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        layout.addWidget(self.status)
        self.items = QListWidget(self)
        self.items.setUniformItemSizes(True)
        self.items.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.items.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.items.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.items.currentRowChanged.connect(self._selection_changed)
        self.items.itemActivated.connect(lambda _item: self._open_selected_inline())
        self.items.itemClicked.connect(lambda _item: self._open_selected_inline())
        layout.addWidget(self.items)
        self.hide()

    @property
    def pending_count(self) -> int:
        return len(self._rows or {})

    @staticmethod
    def _normalize(rows: list[dict[str, Any]] | None) -> dict[str, tuple[str, str, str, bool]] | None:
        # Broker supplies localized/redacted labels. Only the display projection may enter Qt.
        if not isinstance(rows, list) or len(rows) > 256:
            return None
        out: dict[str, tuple[str, str, str, bool]] = {}
        for row in rows:
            if not isinstance(row, dict):
                return None
            key, source, action = (row.get(k) for k in ("request_id", "source_label", "action_label"))
            workspace = row.get("workspace_label") or ""
            if not isinstance(key, str) or not key or len(key) > 256 or not key.isprintable():
                return None
            if not all(isinstance(v, str) and len(v) <= 256 for v in (source, action, workspace)):
                return None
            labels = tuple(" ".join(v.split()) for v in (source, action, workspace))
            if not labels[0] or not labels[1]:
                return None
            item = (labels[0], labels[1], labels[2], row.get("can_open") is True)
            if key in out and out[key] != item:
                return None  # Duplicate with conflicting identity/authority is not an empty queue.
            out[key] = item
        return out

    def set_requests(self, rows: list[dict[str, Any]] | None) -> None:
        normalized = self._normalize(rows)
        if self.initialized and self._rows == normalized:
            return
        self.initialized = True
        old_key = self._selected_id()
        held_focus = self.items.hasFocus() or self.review_btn.hasFocus()
        self._armed = ""
        self._rows = normalized
        self.items.blockSignals(True)
        try:
            self.items.clear()
            index = 0
            for i, (key, (source, action, workspace, _)) in enumerate((normalized or {}).items()):
                label = " · ".join(x for x in (source, action, workspace) if x)
                item = QListWidgetItem(label, self.items)
                item.setData(Qt.ItemDataRole.UserRole, key)
                item.setData(Qt.ItemDataRole.AccessibleTextRole, label)
                item.setToolTip(f"<qt>{escape(label)}</qt>")
                if key == old_key:
                    index = i
            if self.pending_count:
                self.items.setCurrentRow(index)
        finally:
            self.items.blockSignals(False)
        self.items.setVisible(bool(self.pending_count))
        self.fit_rows()
        self.review_btn.setVisible(bool(self.pending_count))
        self._selection_changed()
        self.retranslate()
        self.setVisible(normalized != {} or held_focus)
        if held_focus and not self.pending_count:
            self.status.setFocus(Qt.FocusReason.OtherFocusReason)

    def fit_rows(self) -> None:
        if self.pending_count:
            self.items.doItemsLayout()
            row_h = max(26, self.items.sizeHintForRow(0) + 4, self.items.fontMetrics().height() + 8)
            self.items.setFixedHeight(row_h * min(3, self.pending_count) + 6)

    def retranslate(self) -> None:
        self.title.setText(tr("island.approvals.title"))
        self.items.setAccessibleName(self.title.text())
        self.review_btn.setText(tr("island.workspace.review_details"))
        self.review_btn.setAccessibleName(self.review_btn.text())
        self.status.setText(tr("island.approvals.unavailable" if self._rows is None else "island.approvals.empty"))
        self.status.setVisible(not self.pending_count)
        self.title.setVisible(self._rows is None or bool(self.pending_count))

    def _open_selected_inline(self) -> None:
        key = self._selected_id()
        if key and key in (self._rows or {}):
            self.open_requested.emit(key)

    def _selected_id(self) -> str:
        item = self.items.currentItem()
        return str(item.data(Qt.ItemDataRole.UserRole)) if item is not None else ""

    def _selection_changed(self) -> None:
        self._armed = ""
        key = self._selected_id()
        entry = (self._rows or {}).get(key)
        self.review_btn.setEnabled(bool(entry and entry[3]))

    def _arm(self) -> None:
        self._armed = self._selected_id() if self.review_btn.isEnabled() else ""

    def _request_open(self) -> None:
        key, self._armed = self._armed, ""
        if key and key == self._selected_id() and self.review_btn.isEnabled() and key in (self._rows or {}):
            self.open_requested.emit(key)


# Retain the two controller routes for existing callers. History is an inline
# disclosure, not a second workspace or a primary navigation control.
HUB_SECTIONS: tuple[str, ...] = ("now", "history")


class DynamicIslandWindow(QWidget):
    """Frameless passive floating window rendering MacBook-style Notch / Capsule & MCP Live Hub."""

    expand_toggled = pyqtSignal(bool)
    prev_requested = pyqtSignal()
    next_requested = pyqtSignal()
    open_requested = pyqtSignal()
    open_main_requested = pyqtSignal()
    cancel_requested = pyqtSignal()
    confirm_requested = pyqtSignal()
    reject_requested = pyqtSignal()
    recent_item_clicked = pyqtSignal(object)
    hub_section_changed = pyqtSignal(str)
    server_action_requested = pyqtSignal(str)
    activity_center_requested = pyqtSignal()
    quick_ai_requested = pyqtSignal()
    screen_capture_requested = pyqtSignal()
    command_palette_requested = pyqtSignal()
    hooks_setup_requested = pyqtSignal()
    island_settings_requested = pyqtSignal()
    idle_mode_selected = pyqtSignal(str)
    idle_pin_toggled = pyqtSignal(bool)
    style_mode_selected = pyqtSignal(str)
    widget_open_requested = pyqtSignal(str)
    widget_action_requested = pyqtSignal(str, str, dict)
    agent_session_open_requested = pyqtSignal(str, str)
    agent_session_cancel_requested = pyqtSignal(str)
    agent_session_resume_requested = pyqtSignal(str)
    inline_prompt_submitted = pyqtSignal(str, str)
    approval_open_requested = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        self._expanded = False
        self._panel_theme_pending = True
        self._interactive_input_active = False
        self._approval_keyboard_active = False
        self._switching_window_flags = False
        super().__init__(None)
        self._owner_ref = weakref.ref(parent) if parent is not None else None
        self.setObjectName("DynamicIslandWindow")
        self._passive_flags = (
            Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.WindowDoesNotAcceptFocus
        )
        self._interactive_flags = (
            Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
        )
        self.setWindowFlags(self._passive_flags)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._hub_section = "now"
        self._detail_kind = ""
        self._detail_key = ""
        self._return_session = ""
        self._armed_cancel = ""
        self._action_pending = ""
        self._published_history: list[dict[str, Any]] = []
        self._session_receipts: dict[str, list[tuple[str, str]]] = {}
        self._local_history_items: list[tuple[int, str, str, float]] = []
        self._action_feedback: dict[str, str] = {}
        self._composing = ""
        self._drafts: dict[str, str] = {}  # Current authorized lifecycles only; never serialized.
        self._send_armed = ""
        self._control_armed: tuple[str, str, bool] | None = None
        self._external_armed: tuple[str, str] | None = None
        self._underlying_state = "idle"
        self._connection_state = "stopped"
        self._connection_detail = ""
        self._backend_running = False
        self._style_mode = Settings.island_style
        self._neon_level = Settings.island_neon_level
        self._density = Settings.island_density
        self._idle_mode = Settings.island_idle_mode
        self._idle_pinned = Settings.island_idle_pinned
        self._idle_authorized_clients = 0
        self._has_client_count = False
        self._quiet_acp = False
        self._idle_active_tasks = 0
        self._idle_last_result = ""
        self._idle_widget_summary = ""
        self._unread_notifications = 0
        self._server_action_pending = False
        self._server_facets: dict[str, str] = {
            "backend": "",
            "tunnel": "none",
            "endpoint": "none",
            "sse": "",
            "uptime": "—",
            "mcp_calls": "",
            "telemetry": "",
        }
        self._widget_cards_data: list[dict[str, Any]] = []
        self._agent_sessions_data: list[dict[str, Any]] = []
        self._agent_page = 0
        self._agent_pages = 1
        self._agent_columns = 3
        self._has_session_heading = False
        self._agent_counts = (0, 0)
        self._showing_agent_summary = False
        self._agent_supports_resume = False
        self._agent_provider_available = False
        self._external_agents_summary = ""

        self._expand_trigger = "click"
        self._animations_enabled = True
        self._position_mode = "top_center"
        self._margin_top = 0
        self._margin_x = 16
        self._target_screen: QScreen | None = None
        self._current_event: ActivityEvent | None = None
        self._pressed_activity: tuple[QPushButton, ActivityEvent | None, dict[str, str]] | None = None
        self._wheel_delta = 0
        self._wheel_at = self._wheel_step = 0.0
        self._recent_events: list[ActivityEvent] = []
        self._observed_counts = (0, 0)
        self._side_span = 0
        self._attention_index = AttentionIndex()
        self._display_live = True
        self._active_count = 0
        self._active_index = 0
        self._has_real_confirm = False

        self._pulse_phase: float = 0.0
        self._current_glow_color = QColor(island_palette().hairline)
        self._target_glow_color = QColor(island_palette().hairline)

        self._hover_timer = QTimer(self)
        self._hover_timer.setSingleShot(True)
        self._hover_timer.setInterval(180)
        self._hover_timer.timeout.connect(self._on_hover_expand_timeout)
        self._hover_exit_timer = QTimer(self)
        self._hover_exit_timer.setSingleShot(True)
        self._hover_exit_timer.setInterval(440)
        self._hover_exit_timer.timeout.connect(self._verify_hover_exit)
        self._hover_anchor = QRect()
        self._keyboard_navigation = False
        self._hover_menu = False

        # Cohesive 180-320 ms motion system (Stage 3.5 & LH-09)
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(240)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._on_anim_size)
        self._anim.finished.connect(self._finish_morph)
        self._morphing = False

        self._glow_anim = QVariantAnimation(self)
        self._glow_anim.setDuration(220)
        self._glow_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._glow_anim.valueChanged.connect(self._on_glow_anim_step)

        self._pulse_anim = QVariantAnimation(self)
        self._pulse_anim.setDuration(1700)
        self._pulse_anim.setStartValue(0.0)
        self._pulse_anim.setEndValue(1.0)
        self._pulse_anim.setLoopCount(-1)
        self._pulse_anim.valueChanged.connect(self._on_pulse_step)

        self._target_body_size = QSize(128, 30)
        self._current_body_size = QSize(128, 30)
        self._target_rect = QRect(0, 0, 164, 40)

        self._build_ui()
        self.apply_theme()
        self.retranslate()

    @property
    def is_expanded(self) -> bool:
        return self._expanded

    @property
    def hub_section(self) -> str:
        return self._hub_section

    @property
    def interactive_input_active(self) -> bool:
        return self._interactive_input_active

    @property
    def visual_state(self) -> str:
        return "expanded" if self._expanded else self._underlying_state

    @property
    def style_mode(self) -> str:
        return self._style_mode

    @property
    def neon_level(self) -> str:
        return self._neon_level

    @property
    def density(self) -> str:
        return self._density

    def _is_docked_notch(self) -> bool:
        return self._style_mode == "notch" and self._margin_top <= 2

    def _chrome_margins(self) -> tuple[int, int, int, int]:
        left, top, right, bottom = self._frame_insets()
        if self._position_mode == "top_right":
            left += self._side_span
        else:
            right += self._side_span
        return left, top, right, bottom

    def _frame_insets(self) -> tuple[int, int, int, int]:
        """Return (left, top, right, bottom) transparent padding around body_rect for ears + shadow."""
        # The top and side insets are anchors, so keep them unchanged when
        # toggling. Only a flush notch needs extra clearance under its halo.
        if self._style_mode == "notch":
            if self._is_docked_notch():
                return (18, 0, 18, 11 if self._expanded else 8)
            return (18, 5, 18, 8)
        return (14, 5, 14, 15)

    def _build_ui(self) -> None:
        self.setMinimumSize(64, 24)
        self._root_layout = QVBoxLayout(self)
        self._root_layout.setSizeConstraint(QLayout.SizeConstraint.SetNoConstraint)
        self._root_layout.setContentsMargins(28, 4, 28, 12)
        self._root_layout.setSpacing(0)

        # Compact Notch / Capsule view
        self.compact_host = QWidget(self)
        self.compact_host.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        c_row = QHBoxLayout(self.compact_host)
        c_row.setContentsMargins(4, 0, 4, 0)
        c_row.setSpacing(9)

        self.compact_icon = _McpGlyphWidget(self.compact_host)
        self.compact_divider = QFrame(self.compact_host)
        self.compact_divider.setFixedSize(1, 18)
        self.compact_divider.hide()
        self.compact_prefix = QLabel(self.compact_host)
        self.compact_prefix.setTextFormat(Qt.TextFormat.PlainText)
        self.compact_prefix.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.compact_prefix.hide()
        self.compact_wave = _ActivityWaveWidget(self.compact_host)
        self.compact_wave.hide()
        self.compact_label = QLabel(self.compact_host)
        self.compact_label.setTextFormat(Qt.TextFormat.PlainText)
        self.compact_sub_label = QLabel(self.compact_host)
        self.compact_sub_label.setTextFormat(Qt.TextFormat.PlainText)
        self.compact_sub_label.hide()

        self.compact_parallel_dots = _ParallelDotsWidget(self.compact_host)
        self.compact_parallel_dots.hide()

        self.compact_count_badge = QPushButton(self.compact_host)
        self.compact_count_badge.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.compact_count_badge.setCursor(Qt.CursorShape.PointingHandCursor)
        self.compact_count_badge.setFixedHeight(18)
        self.compact_count_badge.clicked.connect(lambda _c=False: self.next_requested.emit())
        self.compact_count_badge.hide()

        self.compact_duration = QLabel(self.compact_host)
        self.compact_duration.setTextFormat(Qt.TextFormat.PlainText)
        self.compact_duration.hide()

        self.compact_reject_btn = _PressButton("✕", self.compact_host)
        self.compact_reject_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.compact_reject_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.compact_reject_btn.setFixedSize(22, 20)
        self._bind_activity_button(self.compact_reject_btn, self.reject_requested.emit)
        self.compact_reject_btn.hide()

        self.compact_confirm_btn = _PressButton("✓", self.compact_host)
        self.compact_confirm_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.compact_confirm_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.compact_confirm_btn.setFixedSize(24, 20)
        self._bind_activity_button(self.compact_confirm_btn, self.confirm_requested.emit)
        self.compact_confirm_btn.hide()

        self.compact_dot = QLabel(self.compact_host)
        self.compact_dot.setFixedSize(7, 7)

        c_row.addWidget(self.compact_dot, 0, Qt.AlignmentFlag.AlignVCenter)
        c_row.addWidget(self.compact_prefix, 0, Qt.AlignmentFlag.AlignVCenter)
        c_row.addWidget(self.compact_divider, 0, Qt.AlignmentFlag.AlignVCenter)
        c_row.addWidget(self.compact_icon, 0, Qt.AlignmentFlag.AlignVCenter)
        c_row.addWidget(self.compact_wave, 0, Qt.AlignmentFlag.AlignVCenter)
        c_row.addWidget(self.compact_label, 1, Qt.AlignmentFlag.AlignVCenter)
        c_row.addWidget(self.compact_sub_label, 0, Qt.AlignmentFlag.AlignVCenter)
        c_row.addWidget(self.compact_parallel_dots, 0, Qt.AlignmentFlag.AlignVCenter)
        c_row.addWidget(self.compact_count_badge, 0, Qt.AlignmentFlag.AlignVCenter)
        c_row.addWidget(self.compact_duration, 0, Qt.AlignmentFlag.AlignVCenter)
        c_row.addWidget(self.compact_reject_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        c_row.addWidget(self.compact_confirm_btn, 0, Qt.AlignmentFlag.AlignVCenter)

        # Expanded interactive Live Hub Notch panel view (LH-02)
        self.expanded_host = QWidget(self)
        self.expanded_host.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.expanded_host.hide()
        self._exp_layout = QVBoxLayout(self.expanded_host)
        self._exp_layout.setContentsMargins(6, 5, 6, 5)
        self._exp_layout.setSpacing(10)

        # Uptime takes the place of the reference clock. Its source is the
        # existing controller snapshot, never a second clock or polling task.
        self.idle_face = QWidget(self.expanded_host)
        face = QVBoxLayout(self.idle_face)
        face.setContentsMargins(0, 0, 0, 0)
        face.setSpacing(0)
        face.addStretch()
        self.idle_heading = QLabel(self.idle_face)
        self.idle_caption = _SessionLine(self.idle_face)
        for field in (self.idle_heading, self.idle_caption):
            field.setTextFormat(Qt.TextFormat.PlainText)
            field.setAlignment(Qt.AlignmentFlag.AlignCenter)
            field.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            face.addWidget(field)
        face.addStretch()
        self.idle_face.hide()
        self._exp_layout.addWidget(self.idle_face, 1)

        self._rail = hdr = QHBoxLayout()
        hdr.setContentsMargins(2, 0, 2, 0)
        hdr.setSpacing(6)
        self.exp_icon = _McpGlyphWidget(self.expanded_host)
        self.exp_state_label = IslandPanelText(self.expanded_host)
        self.exp_state_label.setTextFormat(Qt.TextFormat.PlainText)

        self.exp_duration = QLabel(self.expanded_host)
        self.exp_duration.setTextFormat(Qt.TextFormat.PlainText)

        # Dedicated task switcher hit-zone for mouse wheel (LH-02)
        self.switch_box = QWidget(self.expanded_host)
        sw_lay = QHBoxLayout(self.switch_box)
        sw_lay.setContentsMargins(0, 0, 0, 0)
        sw_lay.setSpacing(3)
        self.prev_btn = self._make_btn("‹", self.prev_requested.emit, fixed_w=22)
        self.switch_label = QLabel(self.switch_box)
        self.switch_label.setTextFormat(Qt.TextFormat.PlainText)
        self.next_btn = self._make_btn("›", self.next_requested.emit, fixed_w=22)
        sw_lay.addWidget(self.prev_btn)
        sw_lay.addWidget(self.switch_label)
        sw_lay.addWidget(self.next_btn)

        self.server_status_btn = self._make_btn("", self._show_server)
        self.server_status_btn.setCheckable(True)
        self.exp_dot = QLabel(self.server_status_btn)
        self.exp_dot.setFixedSize(10, 10)
        self.exp_dot.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        dot_layout = QHBoxLayout(self.server_status_btn)
        dot_layout.setContentsMargins(0, 0, 0, 0)
        dot_layout.addWidget(self.exp_dot, 0, Qt.AlignmentFlag.AlignCenter)
        self.connection_notice = _SessionLine(self.expanded_host)
        self.connection_notice.setTextFormat(Qt.TextFormat.PlainText)
        self.connection_notice.setMinimumWidth(0)
        self.connection_notice.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        hdr.addWidget(self.server_status_btn)
        hdr.addWidget(self.connection_notice, 3)
        hdr.addStretch(1)
        self.side_result = _SessionLine(self.expanded_host)
        self.side_result.setTextFormat(Qt.TextFormat.PlainText)
        self.side_result.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.side_result.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.side_result.hide()
        hdr.addWidget(self.side_result)
        self._exp_layout.addLayout(hdr)

        self.session_search = IslandSearchEdit()
        self.session_search.setMaxLength(160)
        self.session_search.setClearButtonEnabled(True)
        self.session_search.edit_requested.connect(self._open_session_search)
        self.session_search.textChanged.connect(self._filter_sessions)
        self.session_search.returnPressed.connect(self._choose_search_result)
        self.session_search.setMaximumWidth(276)
        self.session_search.setMinimumWidth(60)
        hdr.addWidget(self.session_search, 2)
        self.body_scroll = QScrollArea(self.expanded_host)
        self.body_scroll.setWidgetResizable(True)
        self.body_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.body_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.body_scroll.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.body_scroll.viewport().setAutoFillBackground(False)
        content = QWidget()
        content.setAutoFillBackground(False)
        self.body_layout = QVBoxLayout(content)
        self.body_layout.setContentsMargins(0, 0, 3, 0)
        self.body_layout.setSpacing(12)
        self.body_scroll.setWidget(content)
        self._exp_layout.addWidget(self.body_scroll, 1)
        bar = self.body_scroll.verticalScrollBar()
        if bar is not None:
            bar.rangeChanged.connect(self._keep_editor_on_screen)

        # --- SECTION 1: ACTIVITY + PINNED WIDGETS ---
        self.sec_activity_box = QWidget(self.expanded_host)
        act_col = QVBoxLayout(self.sec_activity_box)
        act_col.setContentsMargins(0, 0, 0, 0)
        act_col.setSpacing(6)

        self.exp_activity_card = QFrame(self.sec_activity_box)
        card_lay = QVBoxLayout(self.exp_activity_card)
        card_lay.setContentsMargins(4, 0, 4, 2)
        card_lay.setSpacing(5)

        self.exp_source_label = IslandPanelText(self.exp_activity_card)
        self.exp_source_label.setTextFormat(Qt.TextFormat.PlainText)
        meta = QHBoxLayout()
        meta.addWidget(self.exp_icon)
        meta.addWidget(self.exp_source_label, 1)
        meta.addWidget(self.exp_duration)
        meta.addWidget(self.switch_box)
        card_lay.addLayout(meta)
        card_lay.addWidget(self.exp_state_label)

        self.exp_title = IslandPanelText(self.exp_activity_card)
        self.exp_title.setTextFormat(Qt.TextFormat.PlainText)
        self.exp_title.setWordWrap(True)
        card_lay.addWidget(self.exp_title)

        self.exp_detail = IslandPanelText(self.exp_activity_card)
        self.exp_detail.setTextFormat(Qt.TextFormat.PlainText)
        self.exp_detail.setWordWrap(True)
        card_lay.addWidget(self.exp_detail)

        self.exp_preview_frame = QFrame(self.exp_activity_card)
        p_lay = QVBoxLayout(self.exp_preview_frame)
        p_lay.setContentsMargins(8, 4, 8, 4)
        p_lay.setSpacing(0)
        self.exp_preview_label = IslandPanelText(self.exp_preview_frame)
        self.exp_preview_label.setTextFormat(Qt.TextFormat.PlainText)
        self.exp_preview_label.setWordWrap(True)
        p_lay.addWidget(self.exp_preview_label)
        self.exp_preview_frame.hide()
        card_lay.addWidget(self.exp_preview_frame)
        act_col.addWidget(self.exp_activity_card)

        actions = QHBoxLayout()
        actions.setContentsMargins(2, 0, 2, 0)
        actions.setSpacing(6)
        self.cancel_btn = _PressButton()
        self.confirm_btn = _PressButton()
        self.reject_btn = _PressButton()
        self._bind_activity_button(self.cancel_btn, self.cancel_requested.emit)
        self._bind_activity_button(self.confirm_btn, self.confirm_requested.emit)
        self._bind_activity_button(self.reject_btn, self.reject_requested.emit)
        self.now_summary = IslandPanelText(self.exp_activity_card)
        actions.addWidget(self.now_summary, 1)
        actions.addWidget(self.cancel_btn)
        actions.addWidget(self.reject_btn)
        actions.addWidget(self.confirm_btn)
        card_lay.addLayout(actions)

        self.exp_widgets_box = QWidget(self.sec_activity_box)
        w_lay = QVBoxLayout(self.exp_widgets_box)
        w_lay.setContentsMargins(0, 0, 0, 0)
        w_lay.setSpacing(4)
        self.exp_widgets_hdr = QLabel(self.exp_widgets_box)
        self.exp_widgets_hdr.setTextFormat(Qt.TextFormat.PlainText)
        w_lay.addWidget(self.exp_widgets_hdr)
        self._widget_cards: list[_IslandWidgetCard] = []
        for _ in range(3):
            wc = _IslandWidgetCard(self.exp_widgets_box)
            wc.open_clicked.connect(self._on_widget_card_open)
            wc.action_clicked.connect(self.widget_action_requested.emit)
            wc.hide()
            w_lay.addWidget(wc)
            self._widget_cards.append(wc)
        self.exp_widgets_box.hide()
        act_col.addWidget(self.exp_widgets_box)

        # --- SECTION 2: AI AGENTS & SESSIONS (LH-03) ---
        self.sec_agents_box = QWidget(self.expanded_host)
        ag_col = self._feed = QVBoxLayout(self.sec_agents_box)
        ag_col.setContentsMargins(0, 0, 0, 0)
        ag_col.setSpacing(6)
        self.attention = IslandAttention()
        # QPushButton's default Minimum policy treats an entire receipt as an
        # unbreakable minimum and silently pushes the right edge off a narrow screen.
        self.attention.completed.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.attention.changed.connect(self._attention_resized)
        self.attention.expired.connect(self._attention_expired)
        ag_col.addWidget(self.sec_activity_box)
        ag_col.addWidget(self.attention)
        self.codex_card: ReviewCard | None = None

        self.approval_queue = _ApprovalReviewList(self.sec_agents_box)
        self.approval_queue.open_requested.connect(self._open_approval_review)
        ag_col.addWidget(self.approval_queue)

        self.agents_title = QLabel(self.sec_agents_box)
        self.agents_title.setTextFormat(Qt.TextFormat.PlainText)
        hdr.insertWidget(1, self.agents_title)
        self.session_dock = QWidget(self.sec_agents_box)
        dock = QVBoxLayout(self.session_dock)
        dock.setContentsMargins(0, 0, 0, 0)
        dock.setSpacing(6)
        ag_col.addWidget(self.session_dock)
        self.agents_empty_label = IslandPanelText(self.session_dock)
        self.agents_empty_label.setTextFormat(Qt.TextFormat.PlainText)
        self.agents_empty_label.setWordWrap(True)
        dock.addWidget(self.agents_empty_label)
        sources = self._sources = QHBoxLayout()
        sources.setSpacing(6)
        dock.addLayout(sources)
        self._agent_rows: list[_AgentSessionRow] = []
        for _ in range(3):
            ar = _AgentSessionRow(self.session_dock)
            ar.open_clicked.connect(self._on_agent_session_open)
            ar.hide()
            sources.addWidget(ar, 1)
            self._agent_rows.append(ar)

        self.agent_pager = QWidget(self.sec_agents_box)
        pager = QHBoxLayout(self.agent_pager)
        pager.setContentsMargins(0, 0, 0, 0)
        pager.setSpacing(3)
        self.agent_page_label = QLabel(self.agent_pager)
        self.agent_prev_btn = self._make_btn("‹", lambda: self._render_agent_page(-1), fixed_w=26)
        self.agent_next_btn = self._make_btn("›", lambda: self._render_agent_page(1), fixed_w=26)
        pager.addStretch(1)
        pager.addWidget(self.agent_prev_btn)
        pager.addWidget(self.agent_page_label)
        pager.addWidget(self.agent_next_btn)
        self.agent_pager.hide()
        hdr.addWidget(self.agent_pager)
        self.idle_log = self._make_btn("", self._open_journal)
        self.idle_log.hide()
        hdr.addWidget(self.idle_log)
        hdr.insertStretch(0, 0)
        self.recent_btn = self._make_btn("", self._toggle_recent)
        self.recent_btn.setCheckable(True)
        self.recent_btn.hide()
        dock.addWidget(self.recent_btn, 0, Qt.AlignmentFlag.AlignLeft)

        self.agents_external_label = IslandPanelText(self.sec_agents_box)
        self.agents_external_label.setTextFormat(Qt.TextFormat.PlainText)
        self.agents_external_label.setWordWrap(True)
        dock.addWidget(self.agents_external_label)

        self.sec_agents_box.hide()
        self.body_layout.addWidget(self.sec_agents_box)

        # --- SECTION 3: SERVER & TELEMETRY (LH-02, LH-07) ---
        self.sec_server_box = QWidget(self.expanded_host)
        srv_col = QVBoxLayout(self.sec_server_box)
        srv_col.setContentsMargins(0, 0, 0, 0)
        srv_col.setSpacing(5)

        self.srv_reason = IslandPanelText()
        srv_col.addWidget(self.srv_reason)
        self.srv_facets_card = QWidget()
        self._srv_grid = QGridLayout(self.srv_facets_card)
        self._srv_grid.setContentsMargins(0, 2, 0, 2)
        self._srv_grid.setSpacing(6)
        self._srv_cells: dict[str, QFrame] = {}
        self._srv_layout: tuple[tuple[str, ...], int] | None = None
        self.srv_labels: dict[str, IslandPanelText] = {}
        self.srv_states: dict[str, IslandPanelText] = {}
        for part in ("backend", "tunnel", "endpoint", "sse"):
            tile = QFrame(self.srv_facets_card)
            tile.setObjectName("IslandService")
            body = QVBoxLayout(tile)
            body.setContentsMargins(8, 5, 8, 5)
            body.setSpacing(2)
            self._srv_cells[part] = tile
            self.srv_labels[part] = IslandPanelText()
            self.srv_states[part] = IslandPanelText()
            body.addWidget(self.srv_labels[part])
            body.addWidget(self.srv_states[part])
        self.srv_facets_label = self.srv_labels["backend"]
        srv_col.addWidget(self.srv_facets_card)
        self.srv_counters_label = IslandPanelText()
        self.srv_telemetry_label = IslandPanelText()
        srv_col.addWidget(self.srv_counters_label)
        srv_col.addWidget(self.srv_telemetry_label)

        self._srv_actions = srv_btns = QHBoxLayout()
        srv_btns.setContentsMargins(0, 0, 0, 0)
        srv_btns.setSpacing(5)
        self.srv_start_btn = self._make_btn("", lambda: self._request_server_action("start"))
        self.srv_stop_btn = self._make_btn("", lambda: self._request_server_action("stop"))
        self.srv_restart_btn = self._make_btn("", lambda: self._request_server_action("restart"))
        self.srv_pending_lbl = QLabel(self.sec_server_box)
        self.srv_pending_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.srv_pending_lbl.hide()
        srv_btns.addWidget(self.srv_start_btn)
        srv_btns.addWidget(self.srv_stop_btn)
        srv_btns.addWidget(self.srv_restart_btn)
        srv_btns.addWidget(self.srv_pending_lbl)
        srv_btns.addStretch(1)
        srv_col.insertLayout(1, srv_btns)
        self.sec_server_box.hide()

        self.detail_box = QFrame()
        self.detail_box.setObjectName("IslandPanel")
        dl = QVBoxLayout(self.detail_box)
        dl.setContentsMargins(10, 7, 10, 8)
        dl.setSpacing(5)
        self.detail_back_btn = self._make_btn("", self._back_inline)
        self.history_for_btn = self._make_btn("", lambda: self.set_hub_section("history"))
        self.session_facts = IslandPanelText()
        self.detail_source = IslandPanelText()
        self.detail_title = IslandPanelText()
        self.detail_text = IslandPanelText()
        self.detail_status = QLabel()
        self.detail_status.setTextFormat(Qt.TextFormat.PlainText)
        self.preview_caption = QLabel()
        self.result_preview = IslandPanelText()
        for label in (self.detail_title, self.detail_source, self.detail_text, self.preview_caption, self.result_preview):
            label.setTextFormat(Qt.TextFormat.PlainText)
            label.setWordWrap(True)
        context = self._detail_header = QHBoxLayout()
        self.detail_back_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        context.addWidget(self.detail_back_btn, 0, Qt.AlignmentFlag.AlignLeft)
        context.addWidget(self.detail_source)
        context.addStretch(1)
        context.addWidget(self.detail_status)
        context.addWidget(self.history_for_btn)
        dl.addLayout(context)
        dl.addWidget(self.detail_title)
        dl.addWidget(self.sec_server_box)
        dl.addWidget(self.session_facts)
        for label in (self.detail_text, self.preview_caption, self.result_preview):
            dl.addWidget(label)
        self.detail_actions = QHBoxLayout()
        self.detail_stop_btn = self._make_btn("", lambda: self._activate_session_control("cancel"))
        self.detail_resume_btn = self._make_btn("", lambda: self._activate_session_control("resume"))
        self.detail_stop_btn.pressed.connect(lambda: self._arm_session_control("cancel"))
        self.detail_resume_btn.pressed.connect(lambda: self._arm_session_control("resume"))
        self.detail_keep_btn = self._make_btn("", self._keep_session)
        for b in (self.detail_stop_btn, self.detail_resume_btn, self.detail_keep_btn):
            self.detail_actions.addWidget(b)
        # A Workspaces review is the only contextual escape. Never repurpose
        # a pressed review button as an unrelated application shortcut.
        self.open_app_btn = self._make_btn("", self._open_explicit)
        self.open_app_btn.pressed.connect(self._arm_external)
        self.detail_actions.addWidget(self.open_app_btn)
        self.detail_actions.addStretch(1)
        dl.addLayout(self.detail_actions)
        self.inline_prompt_row = QWidget()
        inline = QHBoxLayout(self.inline_prompt_row)
        inline.setContentsMargins(0, 0, 0, 0)
        inline.setSpacing(6)
        self.inline_prompt_input = IslandPromptEdit()
        self.inline_prompt_input.edit_requested.connect(lambda: self._focus_input(self.inline_prompt_input))
        self.inline_prompt_input.textChanged.connect(self._draft_changed)
        self.inline_prompt_input.limit_reached.connect(self._prompt_limit)
        self.inline_prompt_input.submit_requested.connect(self._submit_inline_prompt)
        self.inline_prompt_send_btn = self._make_btn("↑", self._submit_armed_prompt)
        self.inline_prompt_send_btn.pressed.connect(lambda: setattr(self, "_send_armed", self._composing))
        inline.addWidget(self.inline_prompt_input, 1)
        inline.addWidget(self.inline_prompt_send_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        self.inline_prompt_row.hide()
        dl.addWidget(self.inline_prompt_row)
        # Keep a single editor at a stable position below the switcher.
        ag_col.addWidget(self.detail_box)
        self.detail_box.hide()
        self.timeline = IslandTimeline(header=context)
        self.timeline.changed.connect(self._timeline_resized)
        self.timeline.hide()
        dl.addWidget(self.timeline)
        self.body_layout.addStretch(1)

        self.journal_action = QAction(self)
        self.journal_action.triggered.connect(self._open_journal)
        self.open_app_action = QAction(self)
        self.open_app_action.triggered.connect(self._open_application)
        for button in self.expanded_host.findChildren(QPushButton):
            button.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        for control in content.findChildren(QWidget):
            if control.focusPolicy() != Qt.FocusPolicy.NoFocus:
                control.installEventFilter(self)
        QWidget.setTabOrder(self.session_search, self.confirm_btn)
        for control in (self.compact_count_badge, self.switch_box, self.switch_label,
                        self.compact_confirm_btn, self.compact_reject_btn):
            control.installEventFilter(self)

        self._root_layout.addWidget(self.compact_host)
        self._root_layout.addWidget(self.expanded_host)

    def set_codex_receipt(self, owner: OwnerReviews | None) -> None:
        if not self.codex_card:
            if owner is None:
                return
            self.codex_card = ReviewCard(self.sec_agents_box)
            self.codex_card.resized.connect(self._attention_resized)
            self._feed.insertWidget(self._feed.indexOf(self.attention) + 1, self.codex_card)
        self.codex_card.sync(owner)
        self.codex_card.setVisible(owner is not None and self._hub_section == "now")
        self._sync_idle_face()
        self._attention_resized()

    def _attention_resized(self) -> None:
        if self._expanded and self._hub_section == "now" and self.isVisible():
            self._relayout_geometry(animate=self._morphing)

    def _attention_expired(self) -> None:
        self._refresh_timeline()
        self._sync_idle_face()
        self._attention_resized()

    def _refresh_timeline(self) -> None:
        if not self._display_live:
            return
        extra = {"turn_completed", "turn_failed", "turn_cancelled", "send_accepted", "cancel_accepted",
                 "resume_accepted", "action_failed", "outcome_unknown", "observed"}
        states = {"unknown", "idle", "ready", "running", "starting", "queued", "awaiting_confirmation",
                  "completed", "failed", "cancelled", "suspended", "disconnected"}
        visible: list[dict[str, Any]] = []
        now = time.time()
        index = self._attention_index
        attention = [
            AttentionEntry(f"owner:{seq}", tr("island.attention.owner", number=seq), tr("island.state.awaiting_confirmation"),
                           stamp, tr("island.attention.owner_note"), priority=0)
            for seq, stamp in index.waiting
        ]
        seen_sessions: set[str] = set()
        for item in self._published_history:
            if not isinstance(item, dict):
                continue
            st, key, sid = item.get("status"), item.get("event_id"), item.get("session_key")
            if not (isinstance(key, str) and key and isinstance(sid, str) and sid and isinstance(st, str) and st in states | extra):
                continue
            ordinal = item.get("session_label")
            caption = ""
            if isinstance(ordinal, str) and len(ordinal) <= 8 and ordinal.isascii() and ordinal.isdecimal():
                caption = tr("island.workspace.scope_num", label=ordinal)
            title = tr("island.workspace." + st if st in extra else _AgentSessionRow.status_key(st))
            note = "feedback.accepted" if st.endswith("_accepted") else "history_state"
            source = history_source_label(item.get("source_label"))
            if sid not in seen_sessions and st == "awaiting_confirmation" and self._agent_provider_available:
                current = self._lookup_session(sid)
                stamp = item.get("occurred_at")
                if (caption and current.get("source_kind") == "provider" and current.get("status") == st
                        and current.get("session_label") == ordinal and isinstance(stamp, (int, float))
                        and not isinstance(stamp, bool) and 0 < stamp <= now):
                    attention.append(AttentionEntry("s:" + key, source + " · " + caption, title, stamp,
                                                    tr("island.attention.provider_note"), priority=0))
            if st in states:  # A turn or RPC receipt is not a change of the session's state.
                seen_sessions.add(sid)
            visible.append({"event_id": "s:" + key, "session_key": sid, "title": title,
                            "source_label": source, "session_label": caption,
                            "is_error": st in ("turn_failed", "action_failed", "failed", "disconnected"),
                            "summary": tr("island.workspace." + note), "occurred_at": item.get("occurred_at")})
        # Compare only observations already collected for this launch. Never attach
        # today's diagnostic message to a different incident from the journal.
        previous: dict[int, str] = {}
        prior = ""
        for seq, kind, state, _ in reversed(self._local_history_items):
            if kind == "server" and state in ISLAND_CONNECTION_STATES:
                if prior and prior != state:
                    previous[seq] = tr("island.history.prior", state=tr("island.conn." + prior))
                prior = state
        for seq, kind, state, ts in self._local_history_items:
            if kind != "review" and not (kind == "server" and state in ISLAND_CONNECTION_STATES):
                continue
            title = tr("island.workspace.review_seen") if kind == "review" else tr("island.conn." + state)
            source = tr("nav.workspaces" if kind == "review" else "island.workspace.server")
            visible.append({"event_id": "local:" + str(seq), "source_key": "local:" + kind, "title": title,
                            "is_error": state in ("disconnected", "degraded", "blocked", "error"),
                            "summary": previous.get(seq, ""), "source_label": source, "occurred_at": ts})
        for event in self._recent_events:
            ms = event.duration_ms
            duration = format_factual_duration(duration_ms=ms) if type(ms) is int and ms >= 0 else ""
            row = terminal_history_row(event, duration)
            if row is not None:
                if reference := index.reference(event):
                    row["reference"] = reference
                    row["event_id"] += ":" + str(index.number(event))
                visible.append(row)
                if result_entry := index.result(event, row, now):
                    attention.append(result_entry)
        self.attention.set_entries(attention, now)
        visible.sort(key=lambda it: it["occurred_at"] if isinstance(it["occurred_at"], (int, float)) else 0, reverse=True)
        self.timeline.set_rows(visible[:128])
        # Use only journal-projected facts, never an inferred duration or raw provider payload.
        self._session_receipts.clear()
        for entry in visible[:128]:
            target = entry.get("session_key")
            stamp = entry.get("occurred_at")
            if not target or not isinstance(stamp, (float, int)) or isinstance(stamp, bool) or not 0 < stamp <= now:
                continue
            clock = event_clock(stamp)
            fact = (clock, entry["title"])
            recent = self._session_receipts.setdefault(target, [])
            if clock and len(recent) < 3 and fact not in recent:
                recent.append(fact)
        for row in self._agent_rows:
            receipts = self._session_receipts.get(row._row_key, [])
            row.set_clock(receipts[0][0] if receipts else "")
        tasks, calls = self._observed_counts
        parts = []
        if tasks:
            parts.append(tr("island.workspace.now_tasks", count=tasks))
        if calls:
            parts.append(tr("island.workspace.now_calls", count=calls))
        latest = next((r for r in visible if r["event_id"].startswith("m:")), None)
        if latest and not any(e.key == latest["event_id"] for e in attention) and (stamp := event_clock(latest["occurred_at"])):
            result = latest["title"]
            if result in (tr("island.state.error"), tr("island.state.completed")):
                result = latest["source_label"] + ": " + result
            parts.append(tr("island.workspace.now_result", time=stamp, result=result))
        self.now_summary.setText(" · ".join(parts) or tr("island.workspace.now_hint"))
        self.now_summary.setVisible(bool(parts) or not (attention or self._agent_sessions_data or self._agent_provider_available))

    def _timeline_resized(self) -> None:
        if self._expanded and self._hub_section == "history" and self.isVisible():
            self._relayout_geometry(animate=self._morphing)

    def _on_widget_card_open(self, page_id: str) -> None:
        # Widget actions still use their real renderer; its title is an inline summary.
        if any(card.get("nav_page_id") == page_id for card in self._widget_cards_data):
            self._show_detail("widget", page_id)

    @staticmethod
    def _session_key(item: dict[str, Any]) -> str:
        return str(item.get("session_key") or "")

    def _lookup_session(self, key: str) -> dict[str, Any]:
        matches = [x for x in self._agent_sessions_data if self._session_key(x) == key]
        return matches[0] if len(matches) == 1 else {}

    def _on_agent_session_open(self, key: str, _nav_page_id: str) -> None:
        if self._detail_kind == "session" and self._detail_key == key:
            self.set_hub_section("agents")
        elif self._lookup_session(key):
            self._show_detail("session", key)

    def _open_journal(self) -> None:
        self.set_expanded(True, animate=False)
        self._detail_kind = self._detail_key = ""
        self.set_hub_section("history")
        self.timeline.combo.setFocus(Qt.FocusReason.OtherFocusReason)

    def _show_server(self) -> None:
        if self._detail_kind == "server" and self._hub_section == "now":
            self._back_inline()
        else:
            self._show_detail("server", "")

    def _show_detail(self, kind: str, key: str) -> None:
        self._control_armed = None
        self._detail_kind, self._detail_key = kind, key
        self._armed_cancel = ""
        self._bind_draft("")
        self._return_session = ""
        self._hub_section = "now"
        self._sync_views()
        compose = self._keyboard_navigation or (self._expand_trigger == "click" and self._interactive_input_active)
        focus = self.inline_prompt_input if compose and self._composing else self.detail_back_btn
        focus.setFocus(Qt.FocusReason.OtherFocusReason)

    def _history_for_session(self) -> None:
        if self._detail_kind not in ("session", "review", "server"):
            return
        kind = self._detail_kind
        self._return_session = kind
        self._armed_cancel = ""
        scope = self._detail_key if kind == "session" else "local:" + kind
        caption = "" if kind == "session" else tr("nav.workspaces" if kind == "review" else "island.workspace.server")
        self.timeline.select_scope(scope, caption)
        self._hub_section = "history"
        self._sync_views()
        self.timeline.combo.setFocus(Qt.FocusReason.OtherFocusReason)

    def _can_control(self, row: dict[str, Any], action: str) -> bool:
        if not row or row.get("source_kind") == "hook" or not self._agent_provider_available or not self._session_key(row):
            return False
        states = (("running", "starting", "queued", "awaiting_confirmation") if action == "cancel" else ("idle", "ready", "suspended", "completed", "failed", "cancelled"))
        return (row.get("status") in states and row.get("cancellable" if action == "cancel" else "resumable") is True
                and (action == "cancel" or self._agent_supports_resume))

    def _session_control_target(self, operation: str) -> str:
        row = self._lookup_session(self._detail_key)
        if operation == "cancel" and "cancel_key" in row:
            return str(row["cancel_key"] or "")
        return self._session_key(row)

    def _arm_session_control(self, operation: str) -> None:
        self._control_armed = (operation, self._session_control_target(operation), bool(self._armed_cancel))

    def _activate_session_control(self, operation: str) -> None:
        expected, self._control_armed = self._control_armed, None
        if self._detail_kind != "session" or expected != (operation, self._session_control_target(operation), bool(self._armed_cancel)):
            return
        if operation == "cancel":
            self._stop_detail()
        elif operation == "resume":
            self._resume_detail()

    def _stop_detail(self) -> None:
        key = self._detail_key
        row = self._lookup_session(key)
        if self._detail_kind != "session" or not self._can_control(row, "cancel") or row.get("action_pending") is True or self._action_pending == key:
            return
        target = self._session_control_target("cancel")
        if not target:
            return
        if self._armed_cancel != target:
            self._armed_cancel = target
            self._render_detail()
            self.detail_keep_btn.setFocus(Qt.FocusReason.OtherFocusReason)
            return
        self._armed_cancel = ""
        self._action_pending = key
        self._render_detail()
        self.agent_session_cancel_requested.emit(target)

    def _keep_session(self) -> None:
        self._armed_cancel = ""
        self._render_detail()
        self.detail_stop_btn.setFocus(Qt.FocusReason.OtherFocusReason)

    def _resume_detail(self) -> None:
        key = self._detail_key
        if self._detail_kind == "session" and self._action_pending != key and self._lookup_session(key).get("action_pending") is not True and self._can_control(self._lookup_session(key), "resume"):
            self._action_pending = key
            self._render_detail()
            self.agent_session_resume_requested.emit(key)

    def _render_detail(self) -> None:
        kind = self._detail_kind if self._hub_section == "now" else ""
        key = self._detail_key if kind else ""
        source = title = message = preview = state = ""
        row = self._lookup_session(key) if kind == "session" else {}
        if kind == "session":
            title = plain(row.get("title"))
            if not title or title == row.get("session_id"):
                title = tr("island.workspace.session")
            source = " · ".join(filter(None, (plain(row.get("agent_name")), plain(row.get("project") or row.get("workspace")))))
            if row:
                state = str(row.get("status") or "unknown")
                if row.get("source_kind") != "hook" and row.get("status") != "disconnected":
                    preview = plain(row.get("result_preview"), 180)
                last = plain(row.get("last_event"), 180) if row.get("source_kind") != "hook" else ""
                if last == row.get("task_status"):
                    last = ""
                reason = tr("island.workspace.hook_only") if row.get("source_kind") == "hook" or row.get("status") == "observed" else ""
                message = "\n".join(dict.fromkeys(v for v in (last if last != preview else "", reason) if v))
            else:
                message = tr("island.workspace.session_gone")
        elif kind == "review":
            item = (self.approval_queue._rows or {}).get(key)
            if item:
                source = " · ".join(v for v in (item[0], item[2]) if v)
                title = item[1]
                message = tr("island.workspace.review_note")
            else:
                message = tr("island.workspace.gone_review")
        elif kind == "widget":
            card = next((c for c in self._widget_cards_data if c.get("nav_page_id") == key), {})
            title = plain(card.get("title"))
            message = plain(card.get("compact_value")) or plain(card.get("status")) or tr("island.workspace.no_details")
        elif kind == "server":
            title = tr("island.server.headline", state=self._facet_text(self._connection_state))
            latest = next((event for event in self._local_history_items if event[1] == "server"), None)
            if latest and latest[2] == self._connection_state and (clock := event_clock(latest[3])):
                source = tr("island.server.since", time=clock)
            self._refresh_server_section_labels()
        # The selected row is the header of its open card. Repeat a label
        # only if the row could not display it (or is no longer on this page).
        if row:
            anchor = next((r for r in self._agent_rows if r._row_key == key and not r.isHidden()), None)
            if anchor is not None:
                # Measure against the final strip, not the preceding frame.
                screen = self._target_screen or QGuiApplication.primaryScreen()
                available = screen.availableGeometry().width() if screen else 1280
                left, _, right, _ = self._frame_insets()
                width = min(724 if self._density == "comfortable" else 708, available - left - right - 24)
                count = sum(not r.isHidden() for r in self._agent_rows)
                # Account for the frame padding, the dock, button insets and 6 px gaps.
                gutter = 39 if self._density == "comfortable" else 35
                room = max(0, (width - gutter + 6) // max(1, count) - 40)
                state = ""
                if anchor.caption_lbl.fontMetrics().horizontalAdvance(anchor.caption_lbl.accessibleName()) <= room:
                    title = ""
                if anchor.detail_lbl.fontMetrics().horizontalAdvance(anchor.detail_lbl.accessibleName()) <= room:
                    source = ""
        facts = self._session_receipts.get(key, []) if row else []
        self.session_facts.setText("    ·    ".join(f"{clock}  {label}" for clock, label in facts))
        self.session_facts.setVisible(bool(facts) and self._hub_section == "now")
        self.history_for_btn.setVisible(self._hub_section == "now" and
                                        (kind in ("server", "review") or bool(facts)))
        feedback = self._action_feedback.get(key, "")
        if feedback and row:
            message += "\n" + tr("island.workspace.feedback." + feedback)
        confirm_stop = bool(kind == "session" and self._armed_cancel and self._armed_cancel == self._session_control_target("cancel"))
        if confirm_stop:
            message = tr("island.workspace.stop_confirm")
        elif self._action_pending and self._action_pending == key:
            message = tr("island.workspace.pending")
        for label, text in ((self.detail_title, title), (self.detail_source, source), (self.detail_text, message)):
            label.setText(text)
            label.setVisible(bool(text))
        self.detail_status.setText(tr(_AgentSessionRow.status_key(state)) if state else "")
        self.detail_status.setVisible(bool(state))
        tokens = theme.manager().tokens
        colors = {"failed": tokens.err, "awaiting_confirmation": tokens.warn, "disconnected": tokens.warn}
        status_style = f"color:{colors.get(state, tokens.text_muted)};"
        if self.detail_status.styleSheet() != status_style:
            self.detail_status.setStyleSheet(status_style)
        review = (self.approval_queue._rows or {}).get(key) if kind == "review" and self._hub_section == "now" else None
        self.open_app_btn.setVisible(bool(review and review[3]))
        self.open_app_btn.setText(tr("island.workspace.review_external") if review and review[3] else "")
        pending = bool(key and (self._action_pending == key or row.get("action_pending") is True))
        can_send = bool(kind == "session" and self._agent_provider_available and not pending and self._input_ready(row))
        self._bind_draft(key if can_send and self._hub_section == "now" else "")
        self.inline_prompt_row.setVisible(can_send and self._hub_section == "now")
        self.result_preview.setText(preview)
        self.result_preview.setVisible(bool(preview))
        self.preview_caption.setVisible(bool(preview))
        if can_send:
            agent_caption = plain(row.get("agent_name"), 48) or tr("island.workspace.session")
            self.inline_prompt_input.setPlaceholderText(tr("island.workspace.message_for", agent=agent_caption))
            self.inline_prompt_input.setAccessibleName(self.inline_prompt_input.placeholderText())
        self.detail_stop_btn.setVisible(kind == "session" and self._can_control(row, "cancel") and not pending)
        self.detail_stop_btn.setText(tr("island.workspace.stop_yes" if confirm_stop else "island.workspace.stop"))
        self.detail_resume_btn.setVisible(kind == "session" and self._can_control(row, "resume") and not pending)
        self.detail_keep_btn.setVisible(confirm_stop)

    def _back_inline(self) -> bool:
        if self._hub_section == "history":
            if self.timeline.back():
                return True
            if self._return_session:
                self._show_detail(self._return_session, self._detail_key)
                self.history_for_btn.setFocus(Qt.FocusReason.OtherFocusReason)
                return True
            self.set_hub_section("now")
            self.server_status_btn.setFocus(Qt.FocusReason.OtherFocusReason)
            return True
        if not self._detail_kind and self.attention.back():
            return True
        if self._armed_cancel:
            self._keep_session()
            return True
        if self._detail_kind and self._hub_section == "now":
            kind, key = self._detail_kind, self._detail_key
            self.set_hub_section("now")
            target = next((r.title_btn for r in self._agent_rows if r._row_key == key), None) if kind == "session" else None
            (target or (self.approval_queue.items if kind == "review" else self.server_status_btn)).setFocus(Qt.FocusReason.OtherFocusReason)
            return True
        return False

    def _external_target(self) -> tuple[str, str] | None:
        key = self._detail_key if self._detail_kind == "review" and self._hub_section == "now" else ""
        item = (self.approval_queue._rows or {}).get(key)
        return ("review", key) if key and item and item[3] else None

    def _arm_external(self) -> None:
        self._external_armed = self._external_target()

    def _open_explicit(self) -> None:
        armed, self._external_armed = self._external_armed, None
        if not armed or armed != self._external_target():
            return
        self.set_expanded(False, animate=False)
        self.approval_open_requested.emit(armed[1])

    def _open_application(self) -> None:
        self.set_expanded(False, animate=False)
        self.open_main_requested.emit()

    def _request_server_action(self, action: str) -> None:
        allowed = ("stop", "restart") if self._backend_running else ("start",)
        if (self._server_action_pending or action not in allowed
                or self._detail_kind != "server" or not self.sec_server_box.isVisible()):
            return
        self.server_action_requested.emit(action)

    def set_server_action_pending(self, pending: bool) -> None:
        if self._server_action_pending == bool(pending):
            return
        self._server_action_pending = bool(pending)
        self.srv_pending_lbl.setVisible(self._server_action_pending)
        self._sync_server_buttons()
        if self._expanded and self.sec_server_box.isVisible():
            self._relayout_geometry(animate=self._morphing)

    def _sync_server_buttons(self) -> None:
        busy = self._server_action_pending
        self.srv_start_btn.setVisible(not busy and not self._backend_running)
        self.srv_stop_btn.setVisible(not busy and self._backend_running)
        self.srv_restart_btn.setVisible(not busy and self._backend_running)
        self.srv_start_btn.setEnabled(not busy and not self._backend_running)
        self.srv_stop_btn.setEnabled(not busy and self._backend_running)
        self.srv_restart_btn.setEnabled(not busy and self._backend_running)

    def _result_label(self, receipt: ActivityEvent | None) -> str:
        """A short receipt for A, never a second actionable command next to B."""
        if (receipt is None or self._current_event is None or self._active_count < 1
                or self._underlying_state not in ("tool_running", "background_task", "agent_working", "parallel_tasks")
                or self._current_event.state == "awaiting_confirmation" or self._has_real_confirm
                or self._attention_index.waiting or not self.approval_queue.isHidden()
                or self._current_event.event_id == receipt.event_id
                or not any(receipt is e for e in self._recent_events)):
            return ""
        now = time.time()
        if not 0 <= now - receipt.updated_at < (5.5 if receipt.state == "error" else 3.2):
            return ""
        row = terminal_history_row(receipt, "")
        entry = self._attention_index.result(receipt, row, now) if row else None
        if not entry:
            return ""
        state = tr("island.state.error" if receipt.state == "error" else "island.state.completed")
        return entry.source + " · " + state

    def _sync_side_result(self) -> None:
        text = self.side_result.accessibleName()
        screen = self._target_screen or QGuiApplication.primaryScreen()
        available = screen.availableGeometry().width() if screen else 1280
        width = min(192, self.side_result.fontMetrics().horizontalAdvance(text) + 26)
        # On smaller monitors the same factual receipt is still in Attention.
        # A separate floating pill never covers or displaces a confirmation.
        span = 0
        if text and not self._expanded:
            gap = (width + _RECEIPT_GAP) * (2 if self._position_mode == "top_center" else 1)
            if available >= 396 + gap + self._margin_x:
                span = width + _RECEIPT_GAP
        if span != self._side_span:
            self._side_span = span
            self._sync_root_margins()
        visible = (bool(text) and self._expanded and self._hub_section == "now" and available >= 420
                   and self._detail_kind not in ("review", "server"))
        if visible and available < 720:
            width = min(width, max(68, available - (360 if self._detail_kind else 412)))
        self.side_result.setVisible(visible)
        if visible:
            self.side_result.setFixedWidth(width)
            self.side_result.setText(self.side_result.fontMetrics().elidedText(
                text, Qt.TextElideMode.ElideRight, width - 18))

    def _keep_editor_on_screen(self, _low: int, _high: int) -> None:
        # A new result can insert Attention above the selected row. Preserve
        # the bound editor; never steer focus, dispatch or dismiss an approval.
        if (self._expanded and self._detail_kind == "session" and self._composing
                and self.inline_prompt_row.isVisible()
                and self._underlying_state != "awaiting_confirmation"):
            self.body_scroll.ensureWidgetVisible(self.inline_prompt_row, 0, 6)

    def _surface_rects(self) -> tuple[QRectF, QRectF]:
        left, top, right, bottom = self._chrome_margins()
        body = QRectF(float(left), float(top), max(24.0, self.width() - left - right),
                      max(16.0, self.height() - top - bottom))
        if not self._side_span:
            return body, QRectF()
        width = self._side_span - _RECEIPT_GAP
        x = body.left() - self._side_span if self._position_mode == "top_right" else body.right() + _RECEIPT_GAP
        return body, QRectF(x, body.top(), width, min(36.0, body.height()))

    @staticmethod
    def _no_acp_snapshot(card: dict[str, Any]) -> bool:
        # The host fallback supplies a title; ACP's passive renderer supplies
        # a status. Neither observation is a failure or evidence of zero sessions.
        if (not is_session_snapshot_widget(card.get("extension_id"), card.get("widget_id"))
                or card.get("availability") != "unavailable"
                or any(card.get(k) for k in ("availability_reason", "unavailable_reason", "subtitle",
                                             "compact_value", "metrics", "items", "actions"))):
            return False
        return (plain(card.get("title")), plain(card.get("status"))) in {
            ("No agent snapshot", ""), ("Нет сведений о сеансе", ""),
            ("ACP Connector", "No snapshot"), ("ACP Connector", "Нет сведений о сеансе"),
        }

    def _sync_idle_face(self) -> None:
        # A missing review source, a live extension and a server problem all
        # take precedence over decoration. Never replace the actual editor.
        landing = (
            self._display_live and self._hub_section == "now" and not self._detail_kind
            and self._underlying_state == "idle" and self._current_event is None
            and not self._agent_sessions_data and not self._agent_provider_available
            and not self._external_agents_summary and not self._widget_cards_data
            and not self.attention._rows and not (self.codex_card and self.codex_card.owner)
            and self.approval_queue.isHidden() and not any(self._observed_counts)
            and self._connection_state in ("connected", "stopped")
        )
        self.idle_face.setVisible(landing)
        self.idle_log.setVisible(self._hub_section == "now" and not self._detail_kind)
        self.idle_log.setText(tr("island.cards.journal" if landing else "island.hub.tab.history"))
        self.body_scroll.setVisible(not landing)
        self._rail.setStretch(0, int(landing))
        self.exp_dot.setVisible(not landing)
        self.connection_notice.setVisible(not landing and self._connection_state != "connected")
        self.server_status_btn.setText(tr("island.workspace.server") if landing else "")
        side = self.server_status_btn.height()
        self.server_status_btn.setFixedWidth(
            self.server_status_btn.fontMetrics().horizontalAdvance(self.server_status_btn.text()) + 32
            if landing else side
        )
        self.now_summary.setVisible(self._hub_section == "now" and not self._detail_kind
                                    and self.now_summary.text() != tr("island.workspace.now_hint"))
        if not landing:
            return
        state = tr("island.conn." + self._connection_state)
        uptime = self._server_facets["uptime"].strip() if self._backend_running else ""
        has_time = uptime not in ("", "—", "-") and self._connection_state == "connected"
        headline = uptime if has_time else state
        subtitle = tr("island.idle.server_clients_fmt", count=self._idle_authorized_clients) if self._backend_running else "MCP"
        calls = self._server_facets["mcp_calls"].strip()
        if self._backend_running and calls not in ("", "0", "—", "-"):
            subtitle += "  ·  " + tr("island.hub.server.requests") + ": " + calls
        elif has_time:
            subtitle = tr("island.server.uptime") + "  ·  " + subtitle
        if self._recent_events and self.now_summary.text() != tr("island.workspace.now_hint"):
            subtitle = self.now_summary.text()
        if self._quiet_acp:
            headline = "ACP"
            subtitle = tr("island.acp.no_snapshot")
        font = QFont(self.font())
        font.setWeight(QFont.Weight.DemiBold)
        font.setPixelSize(30 if self._quiet_acp else 56 if has_time else 42)
        bound = _IDLE_PANEL[0] - 64
        width = QFontMetrics(font).horizontalAdvance(headline)
        if width > bound:
            font.setPixelSize(max(self.font().pixelSize(), int(font.pixelSize() * bound / width)))
        self.idle_heading.setFont(font)
        self.idle_heading.setAccessibleName(headline)
        self.idle_heading.setText(QFontMetrics(font).elidedText(headline, Qt.TextElideMode.ElideRight, bound))
        self.idle_caption.bind(subtitle)
        self.idle_caption.setToolTip(escape(subtitle))

    def _sync_views(self, *, relayout: bool = True) -> None:
        now = self._hub_section == "now"
        # Explicit navigation wins over background updates. Only an outstanding decision
        # may coexist with the selected dashboard; it never becomes a session action.
        primary = now and not self._detail_kind
        confirmation = bool(self._current_event and self._current_event.state == "awaiting_confirmation")
        alert = confirmation or primary and (
            self._current_event is not None or self._underlying_state in (
                "blocked", "connecting", "connection_lost", "reconnecting", "degraded", "error", "awaiting_confirmation"
            )
        )
        widgets = primary and bool(self._widget_cards_data) and not confirmation
        self.sec_activity_box.setVisible(alert or widgets)
        self.exp_activity_card.setVisible(alert)
        self.exp_widgets_box.setVisible(widgets)
        self.exp_widgets_hdr.setVisible(widgets and len(self._widget_cards_data) > 1)
        self.sec_agents_box.show()
        self._sync_side_result()
        entries = self.attention._rows
        # The companion receipt is already displayed on the fixed rail. Avoid
        # inserting a second copy above an editor or changing its scroll offset.
        duplicate = len(entries) == 1 and entries[0].priority == 2 and not self.side_result.isHidden()
        urgent = any(entry.priority == 0 for entry in entries)
        self.attention.setVisible(now and (urgent or primary and bool(entries) and not duplicate))
        if self.codex_card:
            self.codex_card.setVisible(primary and self.codex_card.owner is not None)
            if not primary:
                self.codex_card.collapse()
        active = self._detail_key if self._detail_kind == "session" else ""
        self.session_dock.setVisible((now or not self._return_session) and bool(self._agent_sessions_data or self._agent_provider_available
                                                  or self._external_agents_summary or self.session_search.text()))
        self.agents_title.setVisible(now and self._has_session_heading and self._agent_columns > 1 and self.side_result.isHidden())
        self.agent_pager.setVisible(now and self._agent_pages > 1)
        for row in self._agent_rows:
            row.title_btn.setChecked(bool(active and row._row_key == active and not row.isHidden()))
        server = self._detail_kind == "server"
        self.server_status_btn.setChecked(server)
        self.sec_server_box.setVisible(now and server)
        self.detail_box.setVisible(not now or bool(self._detail_kind))
        self.detail_back_btn.setText(tr("island.cards.fold_card" if now and not server else "island.workspace.back"))
        self.history_for_btn.setText(tr("island.hub.tab.history" if server else "island.cards.events"))
        self.exp_state_label.setVisible(alert and self.exp_state_label.text() not in (tr("island.workspace.title"), self.exp_title.text()))
        self.session_search.setVisible(now and not server and bool(self._agent_sessions_data or self.session_search.text()))
        self.timeline.filters.setVisible(not now)
        self._detail_header.setStretch(2, int(now))
        self.timeline.setVisible(not now)
        # Keep the selected view first, without hiding live sessions or taking
        # focus from an editor when background observations arrive.
        first = not now or server
        if first != (self._feed.indexOf(self.detail_box) < self._feed.indexOf(self.session_dock)):
            self._feed.removeWidget(self.detail_box)
            self._feed.insertWidget(self._feed.indexOf(self.session_dock) + int(not first), self.detail_box)
        self._render_detail()
        self._sync_idle_face()
        if relayout and self._expanded and self.isVisible():
            self._relayout_geometry(animate=self._morphing)
            self.update()

    def set_hub_section(self, section: str) -> None:
        if section == "history" and self._hub_section == "now" and self._detail_kind in ("session", "review", "server"):
            self._history_for_session()
            self.hub_section_changed.emit("history")
            return
        if (section == "now" and self._hub_section == "history" and self._return_session and
                (self._return_session != "session" or self._lookup_session(self._detail_key))):
            self._show_detail(self._return_session, self._detail_key)
            self.hub_section_changed.emit("now")
            return
        if section != "now":
            self.attention.back()
        self._hub_section = "history" if section == "history" else "now"
        self._detail_kind = "server" if section == "server" else ""
        self._detail_key = self._return_session = self._armed_cancel = ""
        self._bind_draft("")
        if self._hub_section == "history":
            self.timeline.select_scope()
        self._sync_views()
        self.hub_section_changed.emit(self._hub_section)

    def _open_approval_review(self, request_id: str) -> None:
        if request_id in (self.approval_queue._rows or {}):
            self._show_detail("review", request_id)

    def focus_approval_queue(self) -> None:
        """Explicit command-palette entry; background updates never take focus."""
        if not self.approval_queue.initialized:
            self.approval_queue.set_requests(None)
        self.approval_queue.show()  # Explicit keyboard review also reports a known-empty queue.
        self.set_hub_section("now")
        self.set_expanded(True, animate=False)
        self.show()
        self.set_interactive_input_mode(True, approvals=True)
        # Explicit keyboard review goes from the queue to the current review.
        QWidget.setTabOrder(self.approval_queue.items, self.approval_queue.review_btn)

    def set_interactive_input_mode(
        self, active: bool, *, approvals: bool = False, target: QWidget | None = None,
    ) -> None:
        """Take focus only for an explicit click, editor, or keyboard command."""
        want = bool(active) and (self._expanded or target is self)
        self._keyboard_navigation = want and target is None
        approvals = bool(want and approvals)
        if want == self._interactive_input_active and approvals == self._approval_keyboard_active:
            return
        self._interactive_input_active = want
        self._approval_keyboard_active = approvals
        self._switching_window_flags = True
        try:
            self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, not want)
            self.setFocusPolicy(Qt.FocusPolicy.StrongFocus if want else Qt.FocusPolicy.NoFocus)
            flags = self._interactive_flags if want else self._passive_flags
            handle = self.windowHandle()
            if handle is None:
                self.setWindowFlags(flags)
            else:
                # QWidget.setWindowFlags hides and re-shows the tool, finishing a
                # live morph and stealing activation back from the destination.
                # Toggle just this flag in place and keep QWidget in sync.
                handle.setFlag(Qt.WindowType.WindowDoesNotAcceptFocus, not want)
                self.overrideWindowFlags(flags)
            if self.isVisible():
                _apply_win32_passive_tool_styles(int(self.winId()), passive=not want)
            if not want:
                focused = self.focusWidget()
                if focused is not None:
                    focused.clearFocus()
            elif self.isVisible():
                self.activateWindow()
                if target is None:
                    if approvals:
                        target = self.approval_queue.items if self.approval_queue.pending_count else self.approval_queue.status
                    elif self._composing:
                        target = self.inline_prompt_input
                    elif self._hub_section == "history":
                        target = self.timeline.combo
                    else:
                        target = self.session_search if self.session_search.isVisible() else self.server_status_btn
                target.setFocus(Qt.FocusReason.ShortcutFocusReason)
        finally:
            self._switching_window_flags = False

    def _focus_input(self, target: QWidget) -> None:
        if self._expanded and target.isVisible():
            self.set_interactive_input_mode(True, target=target)
            target.setFocus(Qt.FocusReason.MouseFocusReason)

    def _open_session_search(self) -> None:
        if self._detail_kind:
            self.set_hub_section("now")
        self._focus_input(self.session_search)

    def _filter_sessions(self, _text: str) -> None:
        self._agent_page = 0
        if self._detail_kind:
            self.set_hub_section("now")
        self._render_agent_page()
        if self._expanded and self.isVisible():
            self._relayout_geometry(animate=False)

    def _choose_search_result(self) -> None:
        visible = [r for r in self._agent_rows if r.isVisible() and r._row_key]
        if visible:
            visible[0].title_btn.setFocus(Qt.FocusReason.OtherFocusReason)
            visible[0].title_btn.click()
            if self._interactive_input_active and self._composing:
                self.inline_prompt_input.setFocus(Qt.FocusReason.OtherFocusReason)

    @staticmethod
    def _input_ready(row: dict[str, Any]) -> bool:
        return (bool(row) and row.get("source_kind") != "hook" and row.get("can_send") is True
                and row.get("status") in ("idle", "ready") and row.get("action_pending") is not True)

    def _bind_draft(self, key: str) -> None:
        if self._composing == key:
            return
        self._composing = key
        self._send_armed = ""
        # Clear both the document and its undo stack before painting a different target.
        with QSignalBlocker(self.inline_prompt_input):
            self.inline_prompt_input.setPlainText(self._drafts.get(key, ""))
        self._draft_changed()

    def _draft_changed(self) -> None:
        key, value = self._composing, self.inline_prompt_input.toPlainText()
        if key and self._agent_provider_available and self._input_ready(self._lookup_session(key)):
            if value and len(value) <= self.inline_prompt_input.LIMIT:
                self._drafts[key] = value
            else:
                self._drafts.pop(key, None)
        self.inline_prompt_send_btn.setEnabled(bool(key and value.strip() and len(value) <= self.inline_prompt_input.LIMIT))
        if key and len(value) > self.inline_prompt_input.LIMIT:
            self._prompt_limit()

    def _prompt_limit(self) -> None:
        self.detail_text.setText(tr("island.workspace.prompt_limit"))
        self.detail_text.show()

    def _submit_armed_prompt(self) -> None:
        armed, self._send_armed = self._send_armed, ""
        if armed and armed == self._composing:
            self._submit_inline_prompt()

    def _submit_inline_prompt(self) -> None:
        key = self._composing
        if (not key or key != self._detail_key or self._detail_kind != "session" or self._hub_section != "now"
                or self._action_pending == key or not self._agent_provider_available or not self._input_ready(self._lookup_session(key))):
            return
        text = self.inline_prompt_input.toPlainText()
        if not text.strip() or len(text) > self.inline_prompt_input.LIMIT:
            self._prompt_limit()
            return
        self._drafts.pop(key, None)
        self._action_pending = key
        self._bind_draft("")
        self._render_detail()
        self.inline_prompt_submitted.emit(key, text)

    def _bind_activity_button(self, button: QPushButton, action: Callable[[], None]) -> None:
        # The same button may show two different requests between mouse-down and
        # release. Snapshot identity, not a reusable display name or event ID.
        def arm() -> None:
            event = self._current_event
            self._pressed_activity = (button, event, dict(event.cancel_target) if event else {})

        def dispatch() -> None:
            target, self._pressed_activity = self._pressed_activity, None
            if (target and target[0] is button and target[1] is self._current_event
                    and self._current_event and target[2] == self._current_event.cancel_target
                    and button.isVisible() and button.isEnabled()):
                action()

        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.pressed.connect(arm)
        button.clicked.connect(dispatch)

    def _make_btn(
        self,
        text: str,
        slot: Callable[[], None],
        *,
        fixed_w: int | None = None,
    ) -> QPushButton:
        btn = _PressButton(text, self.expanded_host)
        btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setFixedHeight(23)
        if fixed_w is not None:
            btn.setFixedWidth(fixed_w)
        btn.clicked.connect(lambda _checked=False: slot())
        return btn

    def stop_timers_and_animations(self) -> None:
        self._hover_exit_timer.stop()
        self._hover_timer.stop()
        self._display_live = False
        self._pressed_activity = None
        self._wheel_delta = 0
        self.attention.set_entries([], time.time())
        self.side_result.bind("")
        self.side_result.hide()
        self._sync_idle_face()
        if self.codex_card:
            self.codex_card.sync(None)
        self._sync_side_result()
        self._attention_index = AttentionIndex()
        self._recent_events.clear()
        self._observed_counts = (0, 0)
        self.timeline.set_rows([])
        self._session_receipts.clear()
        self.session_facts.clear()
        self.now_summary.clear()
        self.now_summary.hide()
        self._settle_motion()

    def _settle_motion(self) -> None:
        """Settle paused clocks and compact status transitions, not just the open panel."""
        self._glow_anim.stop()
        self._current_glow_color = QColor(self._target_glow_color)
        self._pulse_anim.stop()
        self._pulse_phase = 0.0
        if self._morphing or self._anim.state() != QVariantAnimation.State.Stopped:
            self._anim.stop()
            self._current_body_size = QSize(self._target_body_size)
            self.setGeometry(self._target_rect)
            self._finish_morph()

    def active_timer_count(self) -> int:
        count = 0
        for t in (self._hover_timer, self._hover_exit_timer, self.attention._expiry):
            try:
                if t.isActive():
                    count += 1
            except RuntimeError:
                pass
        for anim in (self._anim, self._glow_anim, self._pulse_anim):
            try:
                if anim.state() == QVariantAnimation.State.Running:
                    count += 1
            except RuntimeError:
                pass
        return count

    def set_layout_preferences(
        self,
        *,
        screen: QScreen | None,
        position: str,
        margin_top: int,
        margin_x: int,
        expand_trigger: str,
        animations_enabled: bool,
        # Low-level rendering parameters remain available for isolated paint
        # tests. The application only forwards placement and input settings.
        style_mode: str = Settings.island_style,
        neon_level: str = Settings.island_neon_level,
        density: str = Settings.island_density,
        idle_mode: str = Settings.island_idle_mode,
        idle_pinned: bool = Settings.island_idle_pinned,
    ) -> None:
        if screen is not self._target_screen or position != self._position_mode or margin_top != self._margin_top:
            self._hover_anchor = QRect()
            self._hover_exit_timer.stop()
        self._target_screen = screen
        self._position_mode = position
        self._margin_top = margin_top
        self._margin_x = margin_x
        self._expand_trigger = expand_trigger
        self._animations_enabled = animations_enabled
        self._style_mode = style_mode if style_mode in ISLAND_STYLES else Settings.island_style
        self._neon_level = neon_level if neon_level in ISLAND_NEON_LEVELS else "soft"
        self._density = density if density in ISLAND_DENSITIES else "compact"
        self._idle_mode = idle_mode if idle_mode in ISLAND_IDLE_MODES else Settings.island_idle_mode
        self._idle_pinned = bool(idle_pinned)
        self._exp_layout.setSpacing(12 if self._density == "comfortable" else 10)
        self._sync_side_result()
        self._sync_root_margins()
        self._sync_pulse_animation()
        if self.isVisible():
            motion = self._animations_enabled and theme.animations_enabled()
            if not motion:
                self._glow_anim.stop()
                self._current_glow_color = QColor(self._target_glow_color)
            self._relayout_geometry(animate=False, preserve_target=motion)
            self.update()

    def _sync_root_margins(self) -> None:
        cl, ct, cr, cb = self._chrome_margins()
        pad_x = 12 if self._density == "comfortable" else 10
        if self._expanded:
            pad_y = 9 if self._density == "comfortable" else 7
            self._root_layout.setContentsMargins(cl + pad_x, ct + pad_y, cr + pad_x, cb + pad_y + 1)
        else:
            pad_y = 4 if self._density == "comfortable" else 3
            self._root_layout.setContentsMargins(cl + pad_x, ct + pad_y, cr + pad_x, cb + pad_y)

    def set_expanded(self, expanded: bool, *, animate: bool = True) -> None:
        new_val = bool(expanded)
        if new_val == self._expanded:
            return
        self._pressed_activity = None
        self._wheel_delta = 0
        if not new_val and self._interactive_input_active:
            self.set_interactive_input_mode(False)
        if not new_val:
            if self.codex_card:
                self.codex_card.collapse()
            self.attention.back()
            self._detail_kind = self._detail_key = self._return_session = self._armed_cancel = ""
            self._bind_draft("")
            self._hub_section = "now"
        self._hover_exit_timer.stop()
        self._hover_anchor = QRect(self.geometry()) if new_val else QRect()
        self._expanded = new_val
        self.setAccessibleName(tr("island.action.collapse" if new_val else "island.ctx.expand"))
        if new_val:
            self._glow_anim.stop()
            self._current_glow_color = QColor(self._target_glow_color)
        self._sync_pulse_animation()
        self.compact_host.setVisible(not new_val)
        if new_val and self._panel_theme_pending:
            self._apply_panel_theme()  # Before the first frame and the layout/animation measurement.
        self.expanded_host.setVisible(new_val)
        if new_val:
            self._sync_views(relayout=False)
        self._sync_side_result()
        self._sync_root_margins()
        anim_ok = bool(getattr(theme, "animations_enabled", lambda: True)())
        self._relayout_geometry(animate=animate and self._animations_enabled and anim_ok, morph=True)
        self.update()
        self.expand_toggled.emit(new_val)

    def update_idle_summary_data(
        self,
        *,
        authorized_clients: int = 0,
        active_tasks: int = 0,
        last_result: str = "",
        widget_summary: str = "",
        unread_notifications: int = 0,
    ) -> None:
        self._has_client_count = True
        self._idle_authorized_clients = max(0, int(authorized_clients))
        self._idle_active_tasks = max(0, int(active_tasks))
        self._idle_last_result = str(last_result or "").strip()
        self._idle_widget_summary = str(widget_summary or "").strip()
        self._unread_notifications = max(0, int(unread_notifications))

    def update_live_hub_panels(
        self,
        *,
        widget_cards: list[dict[str, Any]] | None = None,
        agent_sessions: list[dict[str, Any]] | None = None,
        agent_supports_resume: bool = False,
        agent_provider_available: bool = False,
        external_agents_summary: str = "",
        approval_requests: list[dict[str, Any]] | None | EllipsisType = ...,
        server_facets: dict[str, str] | None = None,
        history_items: list[dict[str, Any]] | None = None,
        action_feedback: dict[str, Any] | None = None,
    ) -> None:
        if widget_cards is not None:
            cards = widget_cards[:3]
            self._widget_cards_data = [card for card in cards if not self._no_acp_snapshot(card)]
            self._quiet_acp = len(self._widget_cards_data) != len(cards)
            if self._widget_cards_data:
                for idx, wc in enumerate(self._widget_cards):
                    if idx < len(self._widget_cards_data):
                        wc.bind_card(self._widget_cards_data[idx])
                        wc.show()
                    else:
                        wc.hide()
                self.exp_widgets_box.show()
            else:
                for wc in self._widget_cards:
                    wc.hide()
                self.exp_widgets_box.hide()

        if agent_sessions is not None:
            self._agent_sessions_data = list(agent_sessions)
            if not self._agent_sessions_data:
                with QSignalBlocker(self.session_search):
                    self.session_search.clear()
                self._agent_page = 0
            self._agent_counts = agent_session_counts(self._agent_sessions_data)
            self._agent_supports_resume = bool(agent_supports_resume)
            self._agent_provider_available = bool(agent_provider_available)
            self._drafts = {k: v for k, v in self._drafts.items()
                            if self._agent_provider_available and self._input_ready(self._lookup_session(k))}
            self._render_agent_page()
            if self._armed_cancel and (self._armed_cancel != self._session_control_target("cancel")
                                       or not self._can_control(self._lookup_session(self._detail_key), "cancel")):
                self._armed_cancel = ""
                self._control_armed = None

        if history_items is not None:
            self._published_history = list(history_items[:128])
        if history_items is not None or agent_sessions is not None:
            self._refresh_timeline()
        if action_feedback is not None:
            key = action_feedback.get("session_key")
            state = action_feedback.get("state")
            if isinstance(key, str) and state in ("pending", "accepted", "failed", "unknown", "unavailable"):
                self._action_feedback = {key: state}
                if state != "pending" and key == self._action_pending:
                    self._action_pending = ""
            elif not action_feedback:
                self._action_feedback.clear()
                self._action_pending = ""
        if approval_requests is not ...:
            self.approval_queue.set_requests(approval_requests if isinstance(approval_requests, list) else None)

        if agent_sessions is not None or external_agents_summary:
            self._external_agents_summary = external_agents_summary
            self.agents_external_label.setText(external_agents_summary.replace(" · ", "\n"))
            self.agents_external_label.setVisible(bool(external_agents_summary))

        if server_facets is not None:
            self._server_facets.update(server_facets)
            self._refresh_server_section_labels()

        self._sync_views()

    def _toggle_recent(self) -> None:
        self._agent_page = 0
        self._render_agent_page(show_recent=self.recent_btn.isChecked())
        self.set_hub_section("agents")
        if self.recent_btn.isChecked():
            self.body_scroll.ensureWidgetVisible(self.recent_btn)

    def _fit_session_dock(self, width: int) -> None:
        # Budget for the chosen font, not today's titles or incoming receipts.
        # Each button has a 34 px inset (padding, dot, gap) plus a 6 px gutter.
        row = self._agent_rows[0]
        title = min(row.caption_lbl.fontMetrics().horizontalAdvance("0" * 18), 13 * row.caption_lbl.font().pixelSize())
        status = row.status_lbl.fontMetrics().horizontalAdvance(tr("island.state.awaiting_confirmation"))
        columns = max(1, min(len(self._agent_rows), (width - 34) // (title + 40)))
        # A large fallback font may need the full row for a translated state.
        # Don't change the page size or stack the sources above a bound editor.
        stacked = not self._detail_kind and status + 40 > (width - 42) // columns
        self._sources.setDirection(QHBoxLayout.Direction.TopToBottom if stacked else QHBoxLayout.Direction.LeftToRight)
        wrap = status + 40 > (width - 42) // (1 if stacked else columns)
        if wrap != row.status_lbl.wordWrap():
            for item in self._agent_rows:
                item.status_lbl.setWordWrap(wrap)
                item.status_lbl.setMinimumHeight(2 * item.status_lbl.fontMetrics().lineSpacing() if wrap else 0)
        if columns != self._agent_columns:
            self._agent_page = self._agent_page * self._agent_columns // columns
            self._agent_columns = columns
            self._render_agent_page()
            if self._detail_kind == "session":
                self._render_detail()
        self._sources.setSpacing(self.body_layout.spacing() if stacked else 6)
        self._rail.setSpacing(3 if width < 500 else 6)
        short = tr("logs.filter.search")
        self.session_search.setMinimumWidth(self.session_search.fontMetrics().horizontalAdvance(short) + 24)
        self.session_search.setPlaceholderText(short if width < 680 else self.session_search.accessibleName())

    def _render_agent_page(self, step: int = 0, *, show_recent: bool = False) -> None:
        query = self.session_search.text().strip().casefold()
        active: list[dict[str, Any]] = []
        closed: list[dict[str, Any]] = []
        for entry in self._agent_sessions_data:
            done = entry.get("status") in ("completed", "cancelled") and not entry.get("resumable")
            (closed if done else active).append(entry)
        if not closed:
            self.recent_btn.setChecked(False)
        self.recent_btn.setVisible(bool(closed) and not query)
        expanded = self.recent_btn.isChecked()
        self.recent_btn.setText(tr("island.cards.fold") if expanded else tr("island.cards.recent", count=len(closed)))
        rows = active + closed if query or expanded else active
        if query:
            rows = [r for r in rows if query in " ".join((plain(r.get("title")), plain(r.get("agent_name")),
                    plain(r.get("project") or r.get("workspace")), tr(_AgentSessionRow.status_key(str(r.get("status")))))).casefold()]
        size, total = self._agent_columns, len(rows)
        if not step and not show_recent and self._detail_kind == "session":
            for i, entry in enumerate(rows):
                if self._session_key(entry) == self._detail_key:
                    self._agent_page = i // size
                    break
        last = max(0, (total - 1) // size)
        self._agent_pages = last + 1
        if show_recent and closed:
            self._agent_page = len(active) // size
        self._agent_page = min(last, max(0, self._agent_page + step))
        start = self._agent_page * size
        for i, row in enumerate(self._agent_rows, start):
            visible = i < min(total, start + size)
            data = rows[i] if visible else {}
            row.bind_session(data, provider_available=self._agent_provider_available,
                             supports_resume=self._agent_supports_resume)
            receipts = self._session_receipts.get(row._row_key, [])
            row.set_clock(receipts[0][0] if receipts else "")
            row.setVisible(visible)
            row.title_btn.setChecked(visible and self._detail_kind == "session" and row._row_key == self._detail_key)
        empty = "island.workspace.no_sessions_match" if query else ("island.agents.empty" if self._agent_provider_available else "island.agents.unavailable")
        self.agents_empty_label.setText(tr(empty))
        self.agents_title.setText(f"{tr('island.workspace.sessions')} · {total}" if total else tr("island.workspace.sessions"))
        self._has_session_heading = bool(total or query or self._agent_provider_available)
        self.agents_title.setVisible(self._hub_section == "now" and self._has_session_heading and size > 1 and self.side_result.isHidden())
        self.agents_empty_label.setVisible(not total and bool(query or (self._agent_provider_available and not closed)))
        self.agent_pager.setVisible(self._hub_section == "now" and last > 0)
        self.agent_prev_btn.setEnabled(self._agent_page > 0)
        self.agent_next_btn.setEnabled(self._agent_page < last)
        self.agent_page_label.setText(f"{self._agent_page + 1}/{last + 1}")
        if step:
            self.set_hub_section("agents")

    def _refresh_connection_indicator(self) -> None:
        state = self._connection_state if self._connection_state in ISLAND_CONNECTION_STATES else "stopped"
        label = tr("island.conn." + state)
        problem = {"blocked", "degraded", "disconnected", "error", "reconnecting"}
        if state in problem:
            for part in ("backend", "tunnel", "endpoint", "sse"):
                if self._server_facets.get(part) in problem:
                    label = tr("island.server." + part) + " · " + label
                    break
        caption = tr("island.cards.manage") + " · " + label
        self.server_status_btn.setAccessibleName(caption)
        self.server_status_btn.setToolTip(caption)
        self.connection_notice.bind(label if state != "connected" else "")
        self.connection_notice.setVisible(self.idle_face.isHidden() and state != "connected")
        tokens = theme.manager().tokens
        color = tokens.ok if state == "connected" else (tokens.warn if state in problem else tokens.idle)
        style = f"background-color:{color}; border-radius:5px;"
        if self.exp_dot.styleSheet() != style:
            self.exp_dot.setStyleSheet(style)

    @staticmethod
    def _facet_text(state: str) -> str:
        if state in ISLAND_CONNECTION_STATES:
            return tr("island.conn." + state)
        if state == "stopping":
            return tr("extensions.status.stopping")
        return tr("island.server." + (state if state in {"offline", "probing", "running", "unprobed"} else "unknown"))

    def _refresh_server_section_labels(self) -> None:
        self._refresh_connection_indicator()
        sf = self._server_facets
        palette = island_palette()
        for part in self._srv_cells:
            state = sf.get(part)
            if part == "backend" and not state:
                state = "running" if self._backend_running else "stopped"
            visible = bool(state and state != "none")
            self._srv_cells[part].setVisible(visible)
            self.srv_labels[part].setText(tr("island.server." + part))
            label = self.srv_states[part]
            label.setText(self._facet_text(state) if state and visible else "")
            color = palette.text_primary
            if state in ("error", "blocked", "disconnected"):
                color = palette.error
            elif state in ("reconnecting", "offline", "degraded"):
                color = palette.attention
            style = f"color:{color};"
            if label.styleSheet() != style:
                label.setStyleSheet(style)
        reason = ""
        if self._connection_state not in ("connected", "stopped"):
            reason = plain(self._connection_detail, 180)
        self.srv_reason.setText(reason)
        self.srv_reason.setVisible(bool(reason))

        facts: list[str] = []
        if self._backend_running:
            uptime = plain(sf.get("uptime"), 32)
            if uptime not in ("", "—", "-"):
                facts.append(tr("island.server.live", time=uptime))
            calls = plain(sf.get("mcp_calls"), 32)
            if calls not in ("", "—", "-"):
                facts.append(tr("island.hub.server.requests") + ": " + calls)
            if self._has_client_count:
                facts.append(tr("island.server.count", count=self._idle_authorized_clients))
        self.srv_counters_label.setText("   ·   ".join(facts))
        self.srv_counters_label.setVisible(bool(facts))
        telemetry = plain(sf.get("telemetry"), 180) if self._backend_running else ""
        self.srv_telemetry_label.setText(telemetry)
        self.srv_telemetry_label.setVisible(bool(telemetry))
        self._sync_server_buttons()

    def _fit_service_tiles(self, width: int) -> None:
        # Large fallback fonts can make both commands wider than the viewport.
        actions = self._srv_actions
        required = self.srv_stop_btn.sizeHint().width() + self.srv_restart_btn.sizeHint().width() + actions.spacing()
        direction = QHBoxLayout.Direction
        actions.setDirection(direction.TopToBottom if required > width - 76 else direction.LeftToRight)
        parts = tuple(k for k, box in self._srv_cells.items() if not box.isHidden())
        columns = min(len(parts), 2 if width < 630 or self.font().pixelSize() > 15 else 4)
        if self._srv_layout == (parts, columns):
            return
        self._srv_layout = (parts, columns)
        for box in self._srv_cells.values():
            self._srv_grid.removeWidget(box)
        for col in range(4):
            self._srv_grid.setColumnStretch(col, int(col < columns))
        for n, part in enumerate(parts):
            row, col = divmod(n, columns)
            span = columns - col if n == len(parts) - 1 else 1
            self._srv_grid.addWidget(self._srv_cells[part], row, col, 1, span)

    def _minimal_idle(self) -> bool:
        return (
            self._idle_mode == "minimal" and self._underlying_state == "idle"
            and self._current_event is None and not self._showing_agent_summary
        )

    def _resolve_idle_compact_text(self) -> str:
        mode = self._idle_mode if self._idle_mode in ISLAND_IDLE_MODES else "minimal"
        if mode == "minimal":
            return ""
        if mode == "server_clients":
            if not self._backend_running:
                return tr("island.idle.server_stopped")
            return tr("island.idle.server_clients_fmt", count=self._idle_authorized_clients)
        if mode == "active_tasks":
            if self._idle_active_tasks > 0:
                return tr("island.idle.active_tasks_fmt", count=self._idle_active_tasks)
            return tr("island.idle.no_activity" if self._backend_running else "island.idle.server_stopped")
        if mode == "last_result":
            if self._idle_last_result:
                return self._idle_last_result
            if self._recent_events:
                rev = self._recent_events[0]
                mark = "✕" if rev.state == "error" else "✓"
                ts = time.strftime("%H:%M", time.localtime(rev.updated_at or time.time()))
                return f"{mark} {rev.localized_title(i18n.language)} · {ts}"
            return tr("island.idle.no_activity")
        if mode == "extension_widget":
            return self._idle_widget_summary or tr("island.idle.widget_unavailable")
        return ""

    @staticmethod
    def _friendly_source_tag(ev: ActivityEvent | None) -> str:
        if ev is None:
            return "MCP APP"
        src = (ev.source or "").strip()
        if src.startswith("ext:"):
            return src[4:].replace("_", " ").upper()
        mapping = {
            "mcp_core": "MCP CORE",
            "mcp_gateway": "MCP GATEWAY",
            "task_manager": "TASK MANAGER",
            "extensions": "EXTENSIONS",
            "oauth": "OAUTH 2.1",
            "codex": "OPENAI CODEX",
            "claude_code": "CLAUDE CODE",
            "antigravity": "ANTIGRAVITY",
            "remote_devices": "REMOTE SSH",
            "local:owner_auth": "OWNER AUTH",
            "local:task": "LOCAL TASK",
            "mcp_app": "MCP APP",
        }
        return mapping.get(src, src.upper() or "MCP APP")

    def _sync_pulse_animation(self) -> None:
        anim_ok = bool(getattr(theme, "animations_enabled", lambda: True)())
        should_pulse = (
            self.isVisible()
            and not self._expanded
            and self._animations_enabled
            and anim_ok
            and self._neon_level == "expressive"
            and self._underlying_state in (
                "connecting",
                "reconnecting",
                "client_connecting",
                "tool_running",
                "background_task",
                "agent_working",
                "parallel_tasks",
                "awaiting_confirmation",
            )
        )
        if should_pulse:
            if self._pulse_anim.state() == QVariantAnimation.State.Stopped:
                self._pulse_anim.start()
        else:
            self._pulse_anim.stop()
            self._pulse_phase = 0.0

    def _transition_glow_color(self, next_color: QColor, *, animate: bool) -> None:
        if not animate or not self.isVisible():
            self._glow_anim.stop()
            self._target_glow_color = QColor(next_color)
            self._current_glow_color = QColor(next_color)
            return
        if next_color == self._target_glow_color:
            return
        start_c = QColor(self._current_glow_color)
        self._target_glow_color = QColor(next_color)
        self._glow_anim.stop()
        self._glow_anim.setStartValue(0.0)
        self._glow_anim.setEndValue(1.0)
        self._glow_start_color = start_c
        self._glow_anim.start()

    def _on_glow_anim_step(self, value: Any) -> None:
        t = float(value) if isinstance(value, (int, float)) else 1.0
        start_c = getattr(self, "_glow_start_color", self._current_glow_color)
        self._current_glow_color = _lerp_color(start_c, self._target_glow_color, t)
        self.update()

    def _on_pulse_step(self, value: Any) -> None:
        if isinstance(value, (int, float)):
            self._pulse_phase = float(value)
            if not self.compact_wave.isHidden():
                self.compact_wave.set_wave(self._pulse_phase, self._current_glow_color.name())
            self.update()

    def update_presentation(
        self,
        *,
        underlying_state: str,
        backend_running: bool,
        current_event: ActivityEvent | None,
        active_count: int,
        active_index: int,
        has_real_confirm: bool,
        connection_state: str = "",
        connection_detail: str = "",
        show_agent_counts: bool = True,
        recent_events: list[ActivityEvent] | None = None,
        observed_counts: tuple[int, int] = (0, 0),
        secondary_event: ActivityEvent | None = None,
        now: float | None = None,
    ) -> None:
        self._underlying_state = underlying_state
        if connection_state:
            self._connection_state = connection_state
        else:
            self._connection_state = "connected" if backend_running else "stopped"
        if connection_detail:
            connection_detail = SecretRedactor().redact_text(connection_detail)
        self._connection_detail = connection_detail
        self._backend_running = backend_running
        self._current_event = current_event
        self._recent_events = list(recent_events or [])
        self._observed_counts = observed_counts
        self._active_count = active_count
        self._active_index = active_index
        self._has_real_confirm = has_real_confirm
        side_receipt = self._result_label(secondary_event)
        self.side_result.bind(side_receipt)
        self.side_result.setToolTip(side_receipt)

        dot_hex, icon_name, state_text = self._resolve_state_visuals()
        dot_style = f"background-color: {dot_hex}; border-radius: 3px;"
        self.compact_dot.setStyleSheet(dot_style)
        self._refresh_connection_indicator()

        glyph_hex = island_palette().text_primary if underlying_state == "idle" else dot_hex
        self.compact_icon.set_visual(icon_name=icon_name if underlying_state != "idle" else "", color_hex=glyph_hex)
        self.exp_icon.set_visual(icon_name=icon_name if underlying_state != "idle" else "", color_hex=dot_hex)

        show_wave = underlying_state in ("tool_running", "background_task", "agent_working", "parallel_tasks")
        self.compact_wave.setVisible(show_wave and self._neon_level == "expressive")
        if show_wave:
            self.compact_wave.set_wave(self._pulse_phase, dot_hex)

        lang = i18n.language
        dur_txt = ""
        source_tag = self._friendly_source_tag(current_event)
        if (current_event and current_event.state == "awaiting_confirmation" and has_real_confirm
                and current_event.source == "local:owner_auth"):
            source_tag = tr("island.attention.owner", number=current_event.seq)
        elif current_event and (reference := self._attention_index.reference(current_event)):
            source_tag += " · " + reference
        compact_text = ""
        summary_description = ""
        pending_reviews = self.approval_queue.pending_count if show_agent_counts else 0
        self._showing_agent_summary = bool(
            show_agent_counts and underlying_state == "idle" and current_event is None
            and (any(self._agent_counts) or pending_reviews)
        )
        # A passive hint only. Safety, connection and confirmation events keep their original layout.
        show_review_hint = bool(
            pending_reviews and current_event is not None
            and underlying_state in ("tool_running", "background_task", "agent_working", "parallel_tasks")
            and current_event.state not in ("awaiting_confirmation", "blocked", "error", "connection_lost")
            and current_event.category not in ("clients", "connections")
        )
        self.compact_sub_label.setText(f"◷ {pending_reviews}" if show_review_hint else "")
        self.compact_sub_label.setAccessibleName(tr("island.approvals.compact", count=pending_reviews) if show_review_hint else "")
        self.compact_sub_label.setVisible(show_review_hint)

        if current_event is not None:
            raw_title = current_event.localized_title(lang) or state_text
            raw_detail = current_event.localized_detail(lang)
            dur_txt = format_factual_duration(
                started_at=current_event.started_at,
                duration_ms=current_event.duration_ms,
                now=now,
            )
            preview = current_event.result_preview
            if current_event.category == "agents" or current_event.source in ("codex", "claude_code", "antigravity"):
                # Hook free text is never a transcript or a safe operational title.
                raw_title, raw_detail, preview = state_text, "", ""
            compact_text = raw_title
        else:
            preview = ""
            if underlying_state in ("connection_lost", "blocked"):
                key = "island.conn.blocked" if underlying_state == "blocked" else "island.state.connection_lost"
                raw_title = tr(key)
                raw_detail = connection_detail or tr(
                    "island.conn.detail.blocked" if underlying_state == "blocked" else "island.connection_lost.detail"
                )
                compact_text = raw_title
                source_tag = "CONNECTIONS"
            elif underlying_state == "error":
                raw_title = tr("island.conn.error")
                raw_detail = connection_detail or tr("island.conn.detail.error")
                compact_text = raw_title
                source_tag = "MCP CORE"
            elif underlying_state == "connecting":
                is_starting = self._connection_state == "starting"
                raw_title = tr("island.conn.starting" if is_starting else "island.conn.connecting")
                raw_detail = connection_detail or tr(
                    "island.conn.detail.starting" if is_starting else "island.conn.detail.connecting"
                )
                compact_text = raw_title
                source_tag = "CONNECTIONS"
            elif underlying_state == "reconnecting":
                raw_title = tr("island.conn.reconnecting")
                raw_detail = connection_detail or tr("island.conn.detail.reconnecting")
                compact_text = raw_title
                source_tag = "CONNECTIONS"
            elif underlying_state == "degraded":
                raw_title = tr("island.conn.degraded")
                raw_detail = connection_detail or tr("island.conn.detail.degraded")
                compact_text = raw_title
                source_tag = "CONNECTIONS"
            else:
                raw_title = tr("island.state.idle" if backend_running else "island.state.idle_stopped")
                raw_detail = tr("island.idle.detail_running" if backend_running else "island.idle.detail_stopped")
                if self._showing_agent_summary:
                    running, attention = self._agent_counts
                    parts = []
                    if pending_reviews:
                        parts.append(tr("island.approvals.compact", count=pending_reviews))
                    if attention:
                        parts.append(tr("island.workspace.attention_count", count=attention))
                    if running:
                        parts.append(tr("island.workspace.running_count", count=running))
                    compact_text = parts[0] if parts else ""
                    if len(parts) > 1:
                        secondary = " · ".join(parts[1:])
                        self.compact_sub_label.setText(secondary)
                        self.compact_sub_label.setAccessibleName(secondary)
                        self.compact_sub_label.show()
                    summary_description = " · ".join(filter(None, (
                        tr("island.agents.counts", running=running, attention=attention) if running or attention else "",
                        tr("island.approvals.compact", count=pending_reviews) if pending_reviews else "",
                    )))
                    if pending_reviews or attention:
                        self.compact_dot.setStyleSheet(f"background-color: {island_palette().attention}; border-radius: 3px;")
                    state_text = tr("island.hub.agents_sessions" if any(self._agent_counts) else "island.approvals.title")
                else:
                    compact_text = self._resolve_idle_compact_text()
                    if self._idle_pinned and compact_text:
                        compact_text = f"📌 {compact_text}"
                source_tag = "MCP APP"

        fm = QFontMetrics(self.compact_label.font())
        self.compact_label.setAccessibleName(summary_description or compact_text)
        self.compact_label.setToolTip(summary_description)
        if compact_text:
            elide_px = 250 if (underlying_state == "idle" and current_event is None) else 215
            self.compact_label.setText(fm.elidedText(compact_text, Qt.TextElideMode.ElideRight, elide_px))
            self.compact_label.show()
        else:
            self.compact_label.clear()
            self.compact_label.hide()

        if active_count >= 2:
            self.compact_parallel_dots.set_state(active_count, active_index)
            self.compact_parallel_dots.hide()
            self.compact_count_badge.setText(f"{active_index + 1}/{active_count}")
            self.compact_count_badge.show()
        else:
            self.compact_parallel_dots.hide()
            self.compact_count_badge.hide()

        if dur_txt:
            self.compact_duration.setText(dur_txt)
            self.compact_duration.show()
            self.exp_duration.setText(dur_txt)
            self.exp_duration.show()
        else:
            self.compact_duration.hide()
            self.exp_duration.hide()

        can_confirm = bool(
            current_event is not None
            and current_event.state == "awaiting_confirmation"
            and has_real_confirm
        )
        self.compact_confirm_btn.setVisible(can_confirm)
        self.compact_reject_btn.setVisible(can_confirm)
        self.compact_dot.setVisible(not can_confirm and (self._showing_agent_summary or underlying_state != "idle"))
        minimal = self._minimal_idle()
        # Two balanced slots and a single divider. The count denotes
        # authorized clients, never online presence.
        strip = (not minimal and not self._showing_agent_summary and underlying_state == "idle"
                 and self._idle_mode == "server_clients" and not self._idle_pinned and current_event is None)
        self.compact_prefix.setVisible(strip)
        self.compact_divider.setVisible(strip)
        self.compact_icon.setVisible(not minimal and not self._showing_agent_summary
                                     and underlying_state == "idle" and (not strip or self._backend_running))
        if strip:
            uptime = self._server_facets["uptime"].strip() if self._backend_running else ""
            prefix = "MCP" if uptime in ("", "-", "—") else uptime
            label = str(self._idle_authorized_clients) if self._backend_running else tr("island.conn.stopped")
            prefix = fm.elidedText(prefix, Qt.TextElideMode.ElideRight, 112)
            self.compact_prefix.setText(prefix)
            self.compact_label.setText(label)
            self.compact_label.setToolTip(compact_text)
            self.compact_icon.set_visual(icon_name="clients", color_hex=island_palette().cyan)
        # The overlay must stay passive. Surface the existing menu / palette action
        # without adding a focusable child or stealing focus from another window.
        prompt = tr("island.ctx.expand") if (minimal or strip) else ""
        status = raw_detail if minimal else (compact_text if strip else "")
        self.compact_host.setAccessibleName(prompt)
        self.compact_host.setAccessibleDescription(status or side_receipt)
        self.compact_host.setToolTip(f"{status}\n{prompt}" if minimal else status)
        self.compact_host.setCursor(Qt.CursorShape.PointingHandCursor if prompt else Qt.CursorShape.ArrowCursor)

        self.exp_state_label.setText(state_text if underlying_state in ("blocked", "connection_lost", "error", "awaiting_confirmation", "degraded", "reconnecting") else tr("island.workspace.title"))
        self.exp_source_label.setText(source_tag)
        self.exp_title.setText(raw_title)

        detail_line = raw_detail
        if current_event is not None and current_event.state == "awaiting_confirmation" and not has_real_confirm:
            note_key = (
                "island.confirm.browser_oauth"
                if current_event.confirmation_note == "browser_oauth"
                else "island.confirm.external_cli"
            )
            extra = tr(note_key)
            detail_line = f"{raw_detail} — {extra}" if raw_detail else extra
        self.exp_detail.setText(detail_line)
        self.exp_detail.setVisible(bool(detail_line))

        if preview:
            is_truncated = len(preview) >= 278 or preview.endswith("…")
            p_fm = QFontMetrics(self.exp_preview_label.font())
            shown_prev = p_fm.elidedText(preview, Qt.TextElideMode.ElideRight, 420)
            if is_truncated and tr("activity_center.truncated") not in shown_prev:
                shown_prev = f"{shown_prev} {tr('activity_center.truncated')}"
            self.exp_preview_label.setText(shown_prev)
            self.exp_preview_frame.show()
        else:
            self.exp_preview_label.clear()
            self.exp_preview_frame.hide()

        self._refresh_timeline()

        multi = active_count >= 2
        self.switch_box.setVisible(multi)
        self.prev_btn.setVisible(multi)
        self.switch_label.setVisible(multi)
        self.next_btn.setVisible(multi)
        if multi:
            self.switch_label.setText(f"{active_index + 1}/{active_count}")

        cancellable = bool(current_event is not None and current_event.cancellable)
        self.cancel_btn.setVisible(cancellable)
        self.confirm_btn.setVisible(can_confirm)
        self.reject_btn.setVisible(can_confirm)
        self._sync_server_buttons()
        self._sync_views(relayout=False)

        anim_ok = bool(getattr(theme, "animations_enabled", lambda: True)())
        do_anim = self.isVisible() and self._animations_enabled and anim_ok
        # The expanded surface is the application workspace, not the compact neon indicator.
        target_c1, _, _, _ = resolve_state_neon_colors(underlying_state)
        self._transition_glow_color(target_c1, animate=do_anim and not self._expanded)
        self._relayout_geometry(animate=do_anim)
        self._sync_pulse_animation()
        self.update()

    def _resolve_state_visuals(self) -> tuple[str, str, str]:
        p = island_palette()
        st = self._underlying_state
        ev = self._current_event
        ev_icon = ev.icon if ev is not None and ev.icon else ""
        if st == "awaiting_confirmation":
            return p.attention, ev_icon or "shield", tr("island.state.awaiting_confirmation")
        if st == "blocked":
            return p.error, "shield", tr("island.conn.blocked")
        if st == "connection_lost":
            return p.error, "connections", tr("island.state.connection_lost")
        if st == "error":
            return p.error, ev_icon or "alert", tr("island.state.error")
        if st == "completed":
            return p.success, ev_icon or "check", tr("island.state.completed")
        if st == "connecting":
            key = "island.conn.starting" if self._connection_state == "starting" else "island.conn.connecting"
            return p.cyan, "connections", tr(key)
        if st == "reconnecting":
            return p.attention, "connections", tr("island.conn.reconnecting")
        if st == "degraded":
            return p.attention, "connections", tr("island.conn.degraded")
        if st == "parallel_tasks":
            return p.cyan, ev_icon or "activity", tr("island.state.parallel_tasks", count=max(2, self._active_count))
        if st == "agent_working":
            return p.cyan, ev_icon or "bot", tr("island.state.agent_working")
        if st == "background_task":
            return p.electric_blue, ev_icon or "tasks", tr("island.state.background_task")
        if st == "tool_running":
            return p.cyan, ev_icon or "wrench", tr("island.state.tool_running")
        if st == "client_connecting":
            return p.violet, ev_icon or "clients", tr("island.state.client_connecting")
        if self._backend_running:
            return p.success, "island", tr("island.state.idle")
        return p.idle_dot, "island", tr("island.state.idle_stopped")

    def retranslate(self) -> None:
        if self.codex_card:
            self.codex_card.sync(self.codex_card.owner)
        self.cancel_btn.setText(tr("island.action.cancel"))
        self.confirm_btn.setText(tr("island.action.confirm"))
        self.reject_btn.setText(tr("island.action.reject"))
        self.compact_confirm_btn.setToolTip(tr("island.action.confirm"))
        self.compact_reject_btn.setToolTip(tr("island.action.reject"))
        self.open_app_action.setText(tr("island.workspace.open_app"))
        self.setAccessibleName(tr("island.action.collapse" if self._expanded else "island.ctx.expand"))
        self.compact_count_badge.setAccessibleName(tr("island.action.next"))
        self.compact_count_badge.setToolTip(tr("island.action.next"))
        self.prev_btn.setAccessibleName(tr("island.action.prev"))
        self.next_btn.setAccessibleName(tr("island.action.next"))
        self.prev_btn.setToolTip(tr("island.action.prev"))
        self.next_btn.setToolTip(tr("island.action.next"))
        self.exp_widgets_hdr.setText(tr("island.widgets.title"))
        self.journal_action.setText(tr("island.cards.journal"))
        self.idle_log.setText(self.journal_action.text())
        self.history_for_btn.setText(tr("island.cards.events"))
        for button, key in ((self.agent_prev_btn, "island.agents.prev_page"), (self.agent_next_btn, "island.agents.next_page")):
            button.setToolTip(tr(key))
            button.setAccessibleName(tr(key))
        self.detail_back_btn.setText(tr("island.workspace.back"))
        self.session_search.setPlaceholderText(tr("island.workspace.search_sessions"))
        self.session_search.setAccessibleName(self.session_search.placeholderText())
        self.preview_caption.setText(tr("island.workspace.preview_caption"))
        self.detail_keep_btn.setText(tr("island.workspace.keep"))
        self.detail_resume_btn.setText(tr("island.hub.agent_resume"))
        self.inline_prompt_send_btn.setAccessibleName(tr("island.workspace.send"))
        self.inline_prompt_send_btn.setToolTip(tr("island.workspace.send_shortcut"))
        self.inline_prompt_input.setToolTip(tr("island.workspace.send_shortcut"))
        self.inline_prompt_input.setAccessibleName(tr("island.workspace.compose"))
        self._render_agent_page()
        self.approval_queue.retranslate()
        self.timeline.retranslate()
        self._refresh_timeline()
        self._sync_views()

        self.srv_start_btn.setText(tr("island.server.action.start"))
        self.srv_stop_btn.setText(tr("island.server.action.stop"))
        self.srv_restart_btn.setText(tr("island.server.action.restart"))
        self.srv_pending_lbl.setText(tr("island.server.action.pending"))
        self._refresh_server_section_labels()


    def apply_theme(self) -> None:
        base = theme.role_font("body")
        base.setPixelSize(max(13, base.pixelSize()))
        self.setFont(base)
        strong = QFont(base)
        strong.setWeight(QFont.Weight.DemiBold)
        self.compact_label.setFont(strong)
        self.compact_prefix.setFont(strong)
        palette = island_palette()
        self.compact_host.setStyleSheet(
            f"QLabel {{color:{palette.text_primary}; background:transparent;}}"
            f"QPushButton {{color:{palette.text_primary}; background:{palette.elevated};"
            " border:0; border-radius:9px; padding:0 4px;}"
            f"QPushButton:hover {{background:{palette.elevated_hover};}}"
        )
        self.compact_divider.setStyleSheet(f"background:{palette.hairline}; border:0;")
        self.compact_duration.setStyleSheet(f"color:{palette.text_secondary};")
        # Applying QSS repolishes the entire panel. While collapsed, keep only a dirty
        # bit: no queued callbacks, stale token snapshots or work on hidden cards.
        self._panel_theme_pending = True
        if self._expanded:
            self._apply_panel_theme()
        self.update()

    def _apply_panel_theme(self) -> None:
        self._panel_theme_pending = False
        p = theme.manager().tokens
        base = self.font()
        strong = self.compact_label.font()
        section = theme.role_font("section")
        palette = island_palette()
        border = p.workspace_outline if p.forced_colors else "transparent"
        self.expanded_host.setStyleSheet(
            theme.scrollbar_stylesheet(p)
            + f"QWidget {{color:{palette.text_primary}; background:transparent;}}"
            f"QFrame#IslandPanel {{background:{palette.elevated}; border:1px solid {border}; border-radius:16px;}}"
            f"QPushButton {{color:{palette.text_primary}; background:{palette.elevated}; border:1px solid {border};"
            " border-radius:13px; padding:2px 9px;}"
            f"QPushButton:hover {{background:{palette.elevated_hover};}}"
            f"QPushButton:pressed {{background:{p.control_pressed};}}"
            f"QPushButton:disabled {{color:{p.disabled_text};}}"
            f"QLineEdit, QPlainTextEdit, QListWidget, QComboBox {{background:{palette.elevated}; color:{p.text_strong};"
            f"border:1px solid {border}; border-radius:12px; padding:4px 8px; selection-background-color:{p.active}; selection-color:{p.selection_text};}}"
            f"QListWidget {{padding:1px;}} QListWidget::item {{padding:3px 6px;}}"
            f"QAbstractItemView {{background:{palette.elevated}; color:{palette.text_primary}; selection-background-color:{p.active}; selection-color:{p.selection_text};}}"
            f"QPushButton:focus, QListWidget:focus, QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus {{border-color:{p.focus_ring};}}"
            "QScrollArea {border:0; background:transparent;}"
        )
        for heading in (self.exp_title, self.agents_title, self.approval_queue.title, self.exp_widgets_hdr, self.detail_title):
            heading.setFont(section)
            heading.setStyleSheet(f"color:{p.text_strong};")
        self.exp_state_label.setFont(strong)
        self.server_status_btn.setFont(strong)
        secondary = f"color:{palette.text_secondary};"
        self.idle_heading.setStyleSheet(f"color:{palette.text_primary};")
        self.idle_caption.setStyleSheet(secondary)
        self.side_result.setStyleSheet(
            f"background:{palette.elevated}; color:{palette.text_primary}; border-radius:13px; padding:4px 8px;"
        )
        for label in (self.exp_source_label, self.exp_duration, self.exp_detail, self.detail_source, self.preview_caption,
                      self.session_facts, self.connection_notice,
                      self.now_summary, self.agents_empty_label, self.agents_external_label, self.timeline.empty,
                      *self.srv_labels.values(),
                      self.srv_counters_label, self.srv_telemetry_label, self.agent_page_label, self.approval_queue.status):
            label.setStyleSheet(secondary)
        button_h = max(28, QFontMetrics(base).height() + 10)
        self.srv_pending_lbl.setFixedHeight(button_h)
        for button in self.expanded_host.findChildren(QPushButton):
            if not isinstance(button, SessionSelectButton):
                button.setFixedHeight(button_h)
        for button in (self.prev_btn, self.next_btn, self.agent_prev_btn, self.agent_next_btn):
            button.setFixedWidth(button_h)
            button.setStyleSheet("QPushButton {padding:0;}")
        # Hiding search during drill-down must not change the rail height.
        self.server_status_btn.setFixedSize(button_h + 4, button_h + 4)
        self.session_search.setFixedHeight(button_h + 4)
        self._refresh_connection_indicator()
        for button in (self.open_app_btn, self.server_status_btn, self.idle_log, self.detail_back_btn, self.history_for_btn, self.recent_btn):
            button.setStyleSheet(
                f"QPushButton {{background:transparent; color:{palette.text_secondary if button is self.open_app_btn else palette.text_primary}; border:1px solid transparent; padding:2px 4px;}}"
                f"QPushButton:hover {{background:{palette.elevated_hover};}} QPushButton:focus {{border-color:{p.focus_ring};}}"
            )
        for row in self._agent_rows:
            row.title_btn.setStyleSheet(
                f"QPushButton {{background:{palette.elevated}; border:1px solid {border}; border-radius:16px; padding:0;}}"
                f"QPushButton:hover, QPushButton:checked {{background:{palette.elevated_hover};}} QPushButton:focus {{border-color:{p.focus_ring};}}"
            )
            row.caption_lbl.setFont(strong)
            row.caption_lbl.setStyleSheet(f"color:{p.text_strong};")
            row.detail_lbl.setStyleSheet(secondary)
            row.status_lbl.setStyleSheet(secondary)
            row.activity_lbl.setStyleSheet(secondary)
        self.inline_prompt_input.setFixedHeight(max(64, 2 * QFontMetrics(base).height() + 22))
        self.inline_prompt_send_btn.setFixedSize(button_h + 6, button_h + 6)
        self.inline_prompt_send_btn.setStyleSheet(
            f"QPushButton {{background:{p.btn_emphasis}; color:{p.btn_emphasis_text}; border:1px solid {p.btn_emphasis_border}; font-weight:700;}}"
            f"QPushButton:hover {{background:{p.btn_emphasis_hover};}} QPushButton:focus {{border-color:{p.focus_ring};}}"
            f"QPushButton:disabled {{background:{p.workspace_inset}; color:{p.disabled_text}; border-color:{p.workspace_outline};}}"
        )
        for btn, key in ((self.prev_btn, "island.action.prev"), (self.next_btn, "island.action.next")):
            btn.setAccessibleName(tr(key))
        self.approval_queue.fit_rows()
        self.timeline.fit_rows()
        self.timeline.caption.setFont(strong)
        for tile in self._srv_cells.values():
            tile.setStyleSheet(f"QFrame#IslandService {{background:{palette.elevated_hover}; border-radius:10px;}}")
        for value in self.srv_states.values():
            value.setFont(strong)
        if self.attention.isVisible():
            self.attention.sync_style()
        self._render_agent_page()
        for widget, data in zip(self._widget_cards, self._widget_cards_data, strict=False):
            widget.bind_card(data)
        self._render_detail()
        self._sync_idle_face()
        self._sync_side_result()
        # Resolve the re-polished header now, not on the next status tick.
        self._exp_layout.activate()

    def _compute_desired_body_size(self, avail: QRect) -> QSize:
        fm = QFontMetrics(self.compact_label.font())
        comfort_pad_h = 4 if self._density == "comfortable" else 0
        comfort_pad_w = 22 if self._density == "comfortable" else 0

        if not self._expanded:
            if self._underlying_state == "idle" and self._current_event is None:
                if self.compact_label.isHidden():
                    width, height = MINIMAL_IDLE_SIZE
                    left, top, right, bottom = self._chrome_margins()
                    return QSize(
                        min(width + comfort_pad_w // 2, max(24, avail.width() - left - right)),
                        min(height + comfort_pad_h // 2, max(16, avail.height() - top - bottom)),
                    )
                idle_tw = fm.horizontalAdvance(self.compact_label.text())
                sub_w = 0 if self.compact_sub_label.isHidden() else self.compact_sub_label.sizeHint().width() + 9
                idle_w = min(280, max(72, idle_tw + sub_w + 66 + comfort_pad_w // 2))
                limit_w = max(24, avail.width() - 40)
                if not self.compact_prefix.isHidden():
                    prefix_w = fm.horizontalAdvance(self.compact_prefix.text()) + 8
                    slot = max(61, prefix_w, idle_tw + (29 if self._backend_running else 6))
                    # Cap numbers, not the localized stopped status in a wide font.
                    if self._backend_running:
                        slot = min(116, slot)
                    idle_w = 2 * slot + 48
                    # When space is tight, borrow padding from the short MCP prefix.
                    deficit = max(0, idle_w - limit_w) if not self._backend_running else 0
                    self.compact_prefix.setFixedWidth(max(min(prefix_w, slot), slot - deficit))
                idle_w = min(idle_w + idle_w % 2, limit_w)
                idle_h = max(36, fm.height() + 14) + comfort_pad_h
                # The floating rim also occupies vertical space, including
                # when a screen reports a transiently tiny work area.
                _, top, _, bottom = self._chrome_margins()
                return QSize(idle_w, min(idle_h, max(16, avail.height() - top - bottom)))

            is_active_wide = self._underlying_state in (
                "tool_running",
                "background_task",
                "agent_working",
                "parallel_tasks",
                "awaiting_confirmation",
                "client_connecting",
            )
            h = max(40 if is_active_wide else 34, fm.height() + (20 if is_active_wide else 16)) + comfort_pad_h
            text_w = fm.horizontalAdvance(self.compact_label.text()) if not self.compact_label.isHidden() else 0
            extra_w = 68 + (18 if not self.compact_wave.isHidden() else 0)
            if not self.compact_parallel_dots.isHidden():
                extra_w += self.compact_parallel_dots.width() + 6
            if not self.compact_sub_label.isHidden():
                extra_w += self.compact_sub_label.sizeHint().width() + 6
            if not self.compact_count_badge.isHidden():
                extra_w += fm.horizontalAdvance(self.compact_count_badge.text()) + 28
            if not self.compact_duration.isHidden():
                metrics = self.compact_duration.fontMetrics()
                widest = max(metrics.horizontalAdvance(str(d)) for d in range(10))
                extra_w += sum(widest if c.isdigit() else metrics.horizontalAdvance(c)
                               for c in self.compact_duration.text()) + 16
            if not self.compact_confirm_btn.isHidden():
                extra_w += 58
            min_w = (228 if is_active_wide else 176) + (comfort_pad_w // 2)
            max_w = (372 if self._underlying_state == "awaiting_confirmation" else 334) + (comfort_pad_w // 2)
            w = max(min_w, min(max_w, text_w + extra_w, max(200, avail.width() - 64)))
            return QSize(w + w % 2, h)

        # Keep the same horizontal footprint across the live, history and
        # detail views; only constrain it when the available work area is small.
        target_w = 724 if self._density == "comfortable" else 708
        if (self._hub_section == "now" and self._detail_kind != "server"
                and self.session_dock.isHidden() and self.approval_queue.isHidden()
                and self.exp_widgets_box.isHidden() and not (self.codex_card and self.codex_card.owner)):
            target_w = 540 + comfort_pad_w
        left, top, right, bottom = self._chrome_margins()
        if not self.idle_face.isHidden():
            w, h = (380, 132) if self._quiet_acp else _IDLE_PANEL
            return QSize(min(w, max(100, avail.width() - left - right - 12)),
                         min(h + comfort_pad_h, max(75, avail.height() - top - bottom - self._margin_top - 12)))
        width = max(100, min(target_w, avail.width() - left - right - 24))
        # Measure visible controls and wrapped text at the final column width. Fixed
        # allowances clipped the pager with a search field and left dead space without it.
        # Flush child size-hint changes before sizing the parent. With a hidden
        # detail or history page Qt otherwise reuses the previous page's height.
        if not self.sec_server_box.isHidden():
            self._fit_service_tiles(width)
            for tile in self._srv_cells.values():
                if not tile.isHidden() and (layout := tile.layout()) is not None:
                    layout.activate()
            self._srv_grid.activate()
        if not self.session_dock.isHidden():
            self._fit_session_dock(width)
        if not self.sec_agents_box.isHidden():
            for row in self._agent_rows:
                if not row.isHidden():
                    row.title_btn.layout().activate()
                    row.layout().activate()
            self.approval_queue.layout().activate()
        for page in (self.sec_server_box, self.timeline, self.detail_box, self.session_dock, self.sec_activity_box, self.sec_agents_box):
            if not page.isHidden():
                page.layout().activate()
        self.body_layout.activate()
        root = self._root_layout.contentsMargins()
        panel = self._exp_layout.contentsMargins()
        content_width = width + left + right - root.left() - root.right() - panel.left() - panel.right()
        area_height = max(self.body_layout.minimumSize().height(), self.body_layout.heightForWidth(max(1, content_width)))
        outer = self._exp_layout.sizeHint().height() - self.body_scroll.sizeHint().height()
        outer += root.top() + root.bottom() - top - bottom
        limit = max(75, avail.height() - max(12, self._margin_top) - top - bottom - 8)
        # Extra cards scroll inside the body instead of growing into a tall
        # stack. Never hide navigation or shrink individual rows to make it fit.
        # On a small display let an inline reply use the last couple of lines
        # rather than clipping the submit button inside a second scroll area.
        floor = 368 if self._composing else 320
        limit = min(limit, max(floor, round(width * 0.53)))
        return QSize(width, min(max(112, outer + area_height + 2), limit))

    def _window_rect_for_body_size(self, body_sz: QSize, avail: QRect) -> QRect:
        cl, ct, cr, cb = self._chrome_margins()
        total_w = body_sz.width() + cl + cr
        total_h = body_sz.height() + ct + cb
        if self._position_mode == "top_left":
            x = avail.left() + max(0, self._margin_x - cl)
        elif self._position_mode == "top_right":
            x = avail.right() - total_w - max(0, self._margin_x - cr) + 1
        else:
            # Centre the primary pill, not its short-lived adjacent receipt.
            x = avail.left() + (avail.width() - total_w + self._side_span) // 2

        if self._style_mode == "notch":
            y = avail.top() + max(0, self._margin_top)
        else:
            y = avail.top() + max(6, self._margin_top)

        x = max(avail.left(), min(x, avail.right() - total_w + 1))
        y = max(avail.top(), min(y, avail.bottom() - total_h + 1))
        return QRect(x, y, total_w, total_h)

    def compute_target_rect(self) -> QRect:
        screen = self._target_screen or QGuiApplication.primaryScreen()
        avail = screen.availableGeometry() if screen is not None else QRect(0, 0, 1280, 800)
        body_sz = self._compute_desired_body_size(avail)
        self._target_body_size = body_sz
        return self._window_rect_for_body_size(body_sz, avail)

    def _relayout_geometry(
        self, *, animate: bool, morph: bool = False, preserve_target: bool = False,
    ) -> None:
        screen = self._target_screen or QGuiApplication.primaryScreen()
        avail = screen.availableGeometry() if screen is not None else QRect(0, 0, 1280, 800)
        target_body = self._compute_desired_body_size(avail)
        target = self._window_rect_for_body_size(target_body, avail)
        # A status/uptime tick during a transition must neither snap to the end nor
        # restart the clock. Reversals, on the other hand, always start at the live frame.
        if (
            (animate or preserve_target)
            and self._anim.state() != QVariantAnimation.State.Stopped
            and target == self._target_rect
        ):
            return
        self._target_rect = target
        self._target_body_size = target_body
        cur = self.geometry()
        self._anim.stop()
        # A side receipt changes the transparent frame only. An animation
        # between identical main sizes has no valueChanged frames to move it.
        if (not animate or not self.isVisible() or cur.width() <= 10 or cur == target
                or (not self._morphing and not morph and self._current_body_size == target_body)):
            self._current_body_size = QSize(target_body)
            self.setGeometry(target)
            self._finish_morph()
            return
        if morph or self._morphing:
            self._morphing = True
            # Lay out children once, at full width, with no narrow rewrap or
            # offscreen copy of the conversation during the size animation.
            self._root_layout.setEnabled(False)
            self.compact_host.hide()
            self._position_reveal()
        start = QSize(self._current_body_size)
        with QSignalBlocker(self._anim):
            self._anim.setStartValue(start)
            self._anim.setEndValue(target_body)
            self._anim.setCurrentTime(0)
        self._anim.start()

    def _position_reveal(self) -> None:
        if not self._expanded or not self._morphing:
            return
        target = self._target_rect
        host = QRect(target.left() - self.x(), target.top() - self.y(), target.width(), target.height())
        panel = host.marginsRemoved(self._root_layout.contentsMargins())
        self.expanded_host.setGeometry(panel)
        # Reveal only when the complete anchored panel fits the frame. Before
        # then no partially hidden action can be clicked or invoked by a key.
        ready = self.rect().adjusted(5, 3, -5, -5).contains(panel)
        self.expanded_host.setEnabled(ready)
        self.expanded_host.setVisible(ready)

    def _finish_morph(self) -> None:
        if not self._morphing:
            return
        self._morphing = False
        self.expanded_host.setEnabled(True)
        self.expanded_host.setVisible(self._expanded)
        self.compact_host.setVisible(not self._expanded)
        self._root_layout.setEnabled(True)
        self._root_layout.invalidate()
        self._root_layout.activate()
        self.update()

    def _on_anim_size(self, value: Any) -> None:
        if isinstance(value, QSize):
            if self._morphing:
                # Let the sides lead on open and close last on collapse. The
                # smooth offset is zero at both ends, including on reversals.
                start = self._anim.startValue().width()
                delta = self._target_body_size.width() - start
                if delta:
                    progress = (value.width() - start) / delta
                    lead = round(abs(delta) * 0.64 * progress * (1.0 - progress))
                    value = QSize(value.width() + lead, value.height())
            self._current_body_size = QSize(value)
            screen = self._target_screen or QGuiApplication.primaryScreen()
            avail = screen.availableGeometry() if screen is not None else QRect(0, 0, 1280, 800)
            self.setGeometry(self._window_rect_for_body_size(value, avail))
            self._position_reveal()

    def showEvent(self, event: Any) -> None:  # noqa: N802
        super().showEvent(event)
        try:
            _apply_win32_passive_tool_styles(int(self.winId()), passive=not self._interactive_input_active)
        except Exception:  # noqa: BLE001
            pass
        self._sync_pulse_animation()

    def hideEvent(self, event: Any) -> None:  # noqa: N802
        super().hideEvent(event)
        self._settle_motion()
        self._hover_timer.stop()
        self._hover_exit_timer.stop()
        if not self._switching_window_flags and self._interactive_input_active:
            self.set_interactive_input_mode(False)

    def closeEvent(self, event: Any) -> None:  # noqa: N802
        self._drafts.clear()
        self._bind_draft("")
        super().closeEvent(event)

    def eventFilter(self, obj: QObject | None, event: QEvent | None) -> bool:  # noqa: N802
        if self._pressed_activity and obj is self._pressed_activity[0] and event is not None:
            if (event.type() in (QEvent.Type.UngrabMouse, QEvent.Type.Hide, QEvent.Type.WindowDeactivate,
                                 QEvent.Type.FocusOut, QEvent.Type.EnabledChange)
                    or isinstance(event, QMouseEvent) and event.type() == QEvent.Type.MouseButtonRelease
                    and not self._pressed_activity[0].rect().contains(event.position().toPoint())):
                self._pressed_activity = None
        # Handle the actual local switcher first: otherwise the enclosing scroll
        # area's viewport consumes the wheel before it reaches wheelEvent.
        if obj in (self.compact_count_badge, self.switch_box, self.prev_btn, self.next_btn, self.switch_label):
            if isinstance(event, QWheelEvent) and self._active_count > 1 and isinstance(obj, QWidget) and obj.isVisible():
                return self._step_from_wheel(event)
            if (isinstance(event, QKeyEvent) and event.type() == QEvent.Type.KeyPress
                    and event.modifiers() == Qt.KeyboardModifier.NoModifier and obj in (self.prev_btn, self.next_btn)
                    and event.key() in (Qt.Key.Key_Left, Qt.Key.Key_Right) and self._active_count > 1):
                (self.prev_requested if event.key() == Qt.Key.Key_Left else self.next_requested).emit()
                return True
        # Entering from the fixed rail bypasses QScrollArea.focusNextPrevChild.
        # Don't shift a mouse target between press and release.
        if (isinstance(event, QFocusEvent) and event.type() == QEvent.Type.FocusIn
                and event.reason() != Qt.FocusReason.MouseFocusReason
                and self._expanded and not self._morphing
                and isinstance(obj, QWidget) and obj.isVisible() and obj.hasFocus()):
            self.body_scroll.ensureWidgetVisible(obj, 0, 6)
        return super().eventFilter(obj, event)

    def event(self, event: QEvent | None) -> bool:
        # QWidget dispatches WindowDeactivate via event(), not changeEvent().
        # An owned popup and our own native flag changes are not outside clicks.
        if (event is not None and event.type() == QEvent.Type.WindowDeactivate and self._expanded
                and not self._switching_window_flags and not self._hover_menu
                and QApplication.activePopupWidget() is None):
            if self._expand_trigger == "hover" and self._inside_hover_envelope():
                self.set_interactive_input_mode(False)
            else:
                self.set_expanded(False)
        return super().event(event)

    def keyPressEvent(self, event: QKeyEvent | None) -> None:  # noqa: N802
        if event is not None and event.key() == Qt.Key.Key_Escape:
            self._hover_timer.stop()
            if self._expanded and self._back_inline():
                event.accept()
                return
            if self._interactive_input_active:
                self.set_interactive_input_mode(False)
            if self._expanded:
                self.set_expanded(False)
            event.accept()
            return
        super().keyPressEvent(event)

    def _holds_hover(self) -> bool:
        editing = self._interactive_input_active and self.focusWidget() in (self.session_search, self.inline_prompt_input)
        return editing or self._keyboard_navigation or self._hover_menu or QApplication.activePopupWidget() is not None

    def _inside_hover_envelope(self) -> bool:
        # QRect and QCursor use Qt global logical coordinates, also on negative-origin monitors.
        # Deliberately independent of Win32 alpha, animation frame and child hover status.
        pos = QCursor.pos()
        return any(rect.isValid() and rect.adjusted(-3, -2, 3, 3).contains(pos)
                   for rect in (self._hover_anchor, self.geometry(), self._target_rect))

    def _verify_hover_exit(self) -> None:
        self._hover_exit_timer.stop()
        if (self._expanded and self._expand_trigger == "hover" and not self._holds_hover()
                and not self._inside_hover_envelope()):
            self.set_expanded(False)

    def enterEvent(self, event: QEnterEvent | None) -> None:  # noqa: N802
        super().enterEvent(event)
        self._hover_exit_timer.stop()
        if self._expand_trigger == "hover" and not self._expanded:
            self._hover_timer.start()

    def leaveEvent(self, event: QEvent | None) -> None:  # noqa: N802
        super().leaveEvent(event)
        self._hover_timer.stop()
        if self._expand_trigger == "hover" and self._expanded and not self._holds_hover():
            self._hover_exit_timer.start()

    def _on_hover_expand_timeout(self) -> None:
        if self._expand_trigger == "hover" and not self._expanded and self.geometry().contains(QCursor.pos()):
            self.set_expanded(True)

    def _toggle_from_user(self) -> None:
        if not self._expanded and self._expand_trigger == "click":
            # Activate the compact window before the morph. A passive tool never
            # gets a deactivate event when the next click lands in another app.
            self.set_interactive_input_mode(True, target=self)
        self.set_expanded(not self._expanded)

    def mousePressEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event is not None and event.button() == Qt.MouseButton.LeftButton:
            hit = self.childAt(event.position().toPoint())
            # Only bare chrome toggles. A child's ignored press (a list, an
            # editor, disabled controls) must never become a second action.
            chrome = hit in (None, self.expanded_host, self.exp_dot) if self._expanded else not isinstance(hit, QPushButton)
            if self._expand_trigger == "click" and chrome:
                self._toggle_from_user()
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseDoubleClickEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event is not None and event.button() == Qt.MouseButton.LeftButton:
            event.accept()  # The first press already handled the gesture.
            return
        super().mouseDoubleClickEvent(event)

    def is_point_over_task_switcher(self, pos: Any) -> bool:
        """Return True only if ``pos`` (in window coordinates) lies inside the task switcher area."""
        if self._active_count < 2:
            return False
        pt = pos.toPoint() if hasattr(pos, "toPoint") else pos
        if not self._expanded:
            if self.compact_count_badge.isHidden():
                return False
            top_left = self.compact_count_badge.mapTo(self, self.compact_count_badge.rect().topLeft())
            rect = QRect(top_left, self.compact_count_badge.size()).adjusted(-6, -4, 6, 4)
            return rect.contains(pt)
        if self.switch_box.isHidden() or self.exp_activity_card.isHidden() or self._hub_section != "now":
            return False
        top_left = self.switch_box.mapTo(self, self.switch_box.rect().topLeft())
        rect = QRect(top_left, self.switch_box.size()).adjusted(-4, -4, 4, 4)
        return rect.contains(pt)

    def _step_from_wheel(self, event: QWheelEvent) -> bool:
        delta = event.angleDelta().y()
        if not delta or event.modifiers() != Qt.KeyboardModifier.NoModifier:
            return False
        now = time.monotonic()
        # Windhawk timing: forget stale motion, collect high-resolution deltas,
        # and never queue a run of unintentional page changes after inertia.
        if now - self._wheel_at > 0.220 or delta * self._wheel_delta < 0:
            self._wheel_delta = 0
        self._wheel_at = now
        self._wheel_delta = max(-120, min(120, self._wheel_delta + delta))
        if abs(self._wheel_delta) == 120 and now - self._wheel_step >= (0.200 if abs(delta) < 120 else 0.085):
            self._wheel_step = now
            self._wheel_delta = 0
            (self.prev_requested if delta > 0 else self.next_requested).emit()
        event.accept()
        return True

    def wheelEvent(self, event: QWheelEvent | None) -> None:  # noqa: N802
        if event is not None and self.is_point_over_task_switcher(event.position()) and self._step_from_wheel(event):
            return
        if event is not None:
            event.ignore()

    def build_context_menu(self) -> QMenu:
        # ThemeManager styles QMenu and every nested native popup on polish/show.
        menu = QMenu(self)
        act_toggle = QAction(
            tr("island.action.collapse" if self._expanded else "island.ctx.expand"),
            menu,
        )
        act_toggle.triggered.connect(self._toggle_from_user)
        menu.addAction(act_toggle)

        key_action = QAction(tr("island.workspace.keyboard"), menu)
        def keyboard() -> None:
            self.set_expanded(True, animate=False)
            self.set_interactive_input_mode(True)
        key_action.triggered.connect(keyboard)
        menu.addAction(key_action)
        menu.addAction(self.journal_action)
        menu.addAction(self.open_app_action)
        return menu

    def contextMenuEvent(self, event: QContextMenuEvent | None) -> None:  # noqa: N802
        if event is None:
            return
        menu = self.build_context_menu()
        self._hover_menu = True
        self._hover_exit_timer.stop()
        try:
            menu.exec(event.globalPos())
        finally:
            self._hover_menu = False
            menu.deleteLater()
            if self._expanded and self._expand_trigger == "hover" and not self._holds_hover():
                self._hover_exit_timer.start()
        event.accept()

    def _page_position(self) -> tuple[int, int]:
        if self._hub_section == "now" and self._active_count > 1 and not self.exp_activity_card.isHidden():
            return self._active_index, self._active_count
        if not self.agent_pager.isHidden():
            return self._agent_page, self._agent_pages
        return 0, 1

    def _paint_page_position(self, painter: QPainter, body: QRectF) -> None:
        # Mirror real switchers, not a fictional five-page menu. More than
        # nine pages already have an exact numeric pager and need no dot wall.
        page, count = self._page_position()
        if not (1 < count <= 9 and 0 <= page < count and body.height() >= count * 9 + 44):
            return
        painter.save()
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(island_palette().text_primary))
        x, top = body.right() - 10.0, body.center().y() - 4.5 * (count - 1)
        for n in range(count):
            active = n == page
            painter.setOpacity(0.90 if active else 0.22)
            half = 4.7 if active else 2.5
            painter.drawRoundedRect(QRectF(x - 2.5, top + 9 * n - half, 5.0, 2 * half), 2.5, 2.5)
        painter.restore()

    def _paint_reveal(self, painter: QPainter, rect: QRectF, path: QPainterPath) -> None:
        """Dissolve projected facts only. Never cache or paint hidden prompts or live approval controls."""
        palette = island_palette()
        painter.save()
        painter.setClipPath(path)
        height = rect.height()
        collapsed = _smooth_fade((70 - height) / 30)
        revealed = _smooth_fade((height - 56) / 64)
        if collapsed:
            painter.setOpacity(collapsed)
            painter.setPen(QColor(palette.text_primary))
            painter.setFont(self.compact_label.font())
            if self._minimal_idle():
                painter.setPen(QPen(QColor(palette.text_secondary), 3.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
                painter.drawLine(rect.center() - QPointF(17, 0), rect.center() + QPointF(17, 0))
            elif not self.compact_prefix.isHidden():
                slot = self.compact_prefix.width()
                cx = rect.center().x()
                painter.fillRect(QRectF(cx, rect.center().y() - 9, 1, 18), QColor(palette.hairline))
                painter.drawText(QRectF(cx - slot - 9, rect.top(), slot, height),
                                 Qt.AlignmentFlag.AlignCenter, self.compact_prefix.text())
                offset = 10
                if not self.compact_icon.isHidden():
                    glyph = icons.vector_icon("clients", palette.cyan, 15).pixmap(QSize(15, 15))
                    painter.drawPixmap(round(cx + offset), round(rect.center().y() - 7.5), glyph)
                    offset += 25
                painter.drawText(QRectF(cx + offset, rect.top(), slot, height),
                                 Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, self.compact_label.text())
            else:
                painter.drawText(rect.adjusted(14, 0, -14, 0), Qt.AlignmentFlag.AlignCenter,
                                 self.compact_label.text())
        if revealed:
            painter.setOpacity(revealed)
            painter.setPen(QColor(palette.text_primary))
            if not self.idle_face.isHidden():
                # Dashboard typography is anchored to its final top edge, not
                # rescaled or reflowed with each intermediate window frame.
                base = rect.top() + _IDLE_PANEL[1] / 2 - 32
                painter.setFont(self.idle_heading.font())
                painter.drawText(QRectF(rect.left(), base - 34, rect.width(), 68),
                                 Qt.AlignmentFlag.AlignCenter, self.idle_heading.text())
                painter.setFont(self.idle_caption.font())
                painter.setPen(QColor(palette.text_secondary))
                painter.drawText(QRectF(rect.left(), base + 35, rect.width(), 24),
                                 Qt.AlignmentFlag.AlignCenter, self.idle_caption.accessibleName())
            else:
                # A real status can be shown before its controls can be safely hit.
                title = self._resolve_state_visuals()[2]
                if self._hub_section == "history":
                    title = tr("island.cards.journal")
                elif not self.agents_title.isHidden() and self._underlying_state == "idle":
                    title = self.agents_title.text()
                painter.setFont(self.agents_title.font())
                painter.drawText(rect.adjusted(20, 0, -20, 0), Qt.AlignmentFlag.AlignCenter, title)
        painter.restore()

    def paintEvent(self, _event: Any) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        body_rect, receipt = self._surface_rects()
        path = paint_island_chrome(
            painter,
            body_rect=body_rect,
            style=self._style_mode,
            neon_level=self._neon_level,
            underlying_state=self._underlying_state,
            expanded=self._expanded or self._morphing,
            docked_top=self._is_docked_notch(),
            pulse_phase=self._pulse_phase,
            minimal_idle=self._minimal_idle(),
        )
        if not self.idle_face.isHidden() and (self._expanded or self._morphing) and not theme.manager().tokens.forced_colors:
            painter.save()
            painter.setClipPath(path)
            painter.setOpacity(_smooth_fade((body_rect.height() - 56) / 64) if self._neon_level != "off" else 0.0)
            center = body_rect.center()
            painter.translate(center.x(), body_rect.top() + _IDLE_PANEL[1] / 2 - 8)
            painter.scale(150.0, 70.0)
            glow = QRadialGradient(QPointF(0, 0), 1)
            glow.setColorAt(0, QColor(76, 201, 240, 61 if theme.manager().tokens.name == "dark" else 30))
            glow.setColorAt(1, QColor(76, 201, 240, 0))
            painter.fillRect(QRectF(-1, -1, 2, 2), glow)
            painter.restore()
        if self._morphing and self.expanded_host.isHidden():
            self._paint_reveal(painter, body_rect, path)
        elif self._expanded:
            self._paint_page_position(painter, body_rect)
        if not receipt.isEmpty() and not self._morphing:
            paint_island_chrome(painter, body_rect=receipt, style="capsule", neon_level="off",
                                underlying_state="idle", expanded=False, docked_top=False)
            painter.setPen(QColor(island_palette().text_primary))
            painter.setFont(self.side_result.font())
            label = self.side_result.fontMetrics().elidedText(
                self.side_result.accessibleName(), Qt.TextElideMode.ElideRight, round(receipt.width()) - 24)
            painter.drawText(receipt, Qt.AlignmentFlag.AlignCenter, label)
        painter.end()


@dataclass
class _BoundConfirmation:
    on_approve: Callable[[], None]
    on_reject: Callable[[], None]


class ConnectionStateTracker:
    """Multi-source 9-state connection model with health-check aligned grace and debounce (Stage 1)."""

    def __init__(
        self,
        *,
        startup_grace_s: float = STARTUP_GRACE_S,
        transient_debounce_s: float = TRANSIENT_DEBOUNCE_S,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self._startup_grace_s = max(1.0, float(startup_grace_s))
        self._transient_debounce_s = max(0.5, float(transient_debounce_s))
        self._now_fn = monotonic_fn

        self.state: str = "stopped"
        self.reason: str = ""
        self.local_backend: str = "stopped"
        self.public_tunnel: str = "none"
        self.public_endpoint: str = "none"
        self.sse_stream: str = "stopped"
        self.agents: dict[str, str] = {}
        self.extensions: dict[str, str] = {}

        self._active_provider: str = PROVIDER_LOCAL
        self._run_started_at: float = 0.0
        self._ever_connected_in_run: bool = False
        self._blip_started_at: float = 0.0
        self._pending_deadline: float = 0.0
        self._last_snapshot_args: dict[str, Any] = {}

    @property
    def pending_deadline(self) -> float:
        return self._pending_deadline

    def source_matrix(self) -> dict[str, Any]:
        return {
            "connection_state": self.state,
            "reason": self.reason,
            "local_backend": self.local_backend,
            "public_tunnel": self.public_tunnel,
            "public_endpoint": self.public_endpoint,
            "sse_stream": self.sse_stream,
            "agents": dict(self.agents),
            "extensions": dict(self.extensions),
        }

    def set_sse_state(self, sse_state: str) -> None:
        if sse_state in ("stopped", "connecting", "connected", "reconnecting"):
            self.sse_stream = sse_state

    def set_agent_state(self, agent_id: str, readiness: str) -> None:
        clean = str(agent_id or "").strip().lower()
        if clean:
            self.agents[clean] = str(readiness or "unavailable").strip().lower()

    def set_extension_state(self, ext_id: str, ext_state: str) -> None:
        clean = str(ext_id or "").strip()
        if clean:
            self.extensions[clean] = str(ext_state or "disabled").strip().lower()

    def evaluate_deadline(self) -> bool:
        """Re-evaluate state if a startup grace or transient debounce timer has expired."""
        if self._pending_deadline <= 0.0 or not self._last_snapshot_args:
            return False
        if self._now_fn() + 0.005 < self._pending_deadline:
            return False
        prev = (self.state, self.reason)
        self.update(**self._last_snapshot_args)
        return (self.state, self.reason) != prev

    def update(
        self,
        *,
        want_running: bool,
        overall: str,
        recovery_phase: str,
        provider: str,
        backend_running: bool,
        server_proc_state: str = "",
        tunnel_proc_state: str = "",
        public_observation: str = "",
        auth_observation: str = "",
        blocked_reason: str = "",
        last_error: str = "",
        auto_restart: bool = True,
        provider_switching: bool = False,
        server_restarting: bool = False,
    ) -> str:
        now = self._now_fn()
        self._last_snapshot_args = {
            "want_running": want_running,
            "overall": overall,
            "recovery_phase": recovery_phase,
            "provider": provider,
            "backend_running": backend_running,
            "server_proc_state": server_proc_state,
            "tunnel_proc_state": tunnel_proc_state,
            "public_observation": public_observation,
            "auth_observation": auth_observation,
            "blocked_reason": blocked_reason,
            "last_error": last_error,
            "auto_restart": auto_restart,
            "provider_switching": provider_switching,
            "server_restarting": server_restarting,
        }
        self._pending_deadline = 0.0

        ov = (overall or "").strip().lower()
        phase = (recovery_phase or "").strip().lower()
        prov = (provider or PROVIDER_LOCAL).strip().lower()
        srv_st = (server_proc_state or ("running" if backend_running else "stopped")).strip().lower()
        tun_st = (tunnel_proc_state or "stopped").strip().lower()
        uses_public = prov not in (PROVIDER_LOCAL, PROVIDER_NONE, "")

        # Detect provider switch while active -> grant fresh startup grace without false error
        if prov != self._active_provider:
            self._active_provider = prov
            if want_running or provider_switching:
                self._run_started_at = now
                self._ever_connected_in_run = False
                self._blip_started_at = 0.0

        # 1. Update separate subsystem facets truthfully
        if srv_st == "running" and backend_running:
            self.local_backend = "connected"
        elif server_restarting or (want_running and phase in ("backoff", "recovering") and not backend_running):
            self.local_backend = "reconnecting"
        elif srv_st == "starting" or (want_running and not backend_running and ov == "starting"):
            self.local_backend = "starting"
        elif srv_st == "stopping" or ov == "stopping":
            self.local_backend = "stopping"
        elif srv_st == "failed":
            self.local_backend = "error"
        else:
            self.local_backend = "stopped"

        if not uses_public:
            self.public_tunnel = "none"
            self.public_endpoint = "none"
        else:
            if blocked_reason or phase == "blocked":
                self.public_tunnel = "blocked"
            elif tun_st == "running":
                self.public_tunnel = "connected"
            elif phase in ("backoff", "recovering"):
                self.public_tunnel = "reconnecting"
            elif tun_st == "starting" or (want_running and ov == "starting"):
                self.public_tunnel = "starting"
            elif tun_st == "failed":
                self.public_tunnel = "error"
            else:
                self.public_tunnel = "stopped"

            if blocked_reason or phase == "blocked":
                self.public_endpoint = "blocked"
            elif phase == "offline":
                self.public_endpoint = "offline"
            elif public_observation == "healthy" and (auth_observation in ("healthy", "")):
                self.public_endpoint = "connected"
            elif public_observation in ("", "stale") and want_running:
                self.public_endpoint = "probing"
            elif want_running:
                self.public_endpoint = "degraded"
            else:
                self.public_endpoint = "unprobed"

        # 2. Immediate confirmed blocks & unrecoverable errors (zero grace delay!)
        if blocked_reason or phase == "blocked":
            self._blip_started_at = 0.0
            self.state = "blocked"
            self.reason = blocked_reason or last_error or tr("island.conn.detail.blocked")
            return self.state

        if ov == "error" or phase == "exhausted":
            self._blip_started_at = 0.0
            self.state = "error"
            self.reason = last_error or tr("island.conn.detail.error")
            return self.state

        # 3. Provider switch / deliberate restart in flight
        if provider_switching or server_restarting:
            self.state = "reconnecting" if self._ever_connected_in_run else "connecting"
            self.reason = ""
            return self.state

        # 4. Intentional stop / idle
        if not want_running:
            self._run_started_at = 0.0
            self._ever_connected_in_run = False
            self._blip_started_at = 0.0
            self.sse_stream = "stopped"
            self.state = "stopped"
            self.reason = ""
            return self.state

        # Start of a new wanted run
        if self._run_started_at <= 0.0:
            self._run_started_at = now
            self._ever_connected_in_run = False
            self._blip_started_at = 0.0

        # 5. Confirmed healthy connected state
        local_healthy = self.local_backend == "connected"
        fully_healthy = (
            phase == "healthy"
            or (not uses_public and local_healthy and ov == "running")
        )
        if fully_healthy:
            self._ever_connected_in_run = True
            self._blip_started_at = 0.0
            self.state = "connected"
            self.reason = ""
            return self.state

        # 6. Active ServiceManager backoff/recovery
        if phase in ("backoff", "recovering"):
            self.state = "reconnecting"
            self.reason = last_error
            return self.state

        # 7. Unrecoverable process crash when auto_restart is disabled
        if not auto_restart and (srv_st == "failed" or (uses_public and tun_st == "failed")):
            self.state = "error"
            self.reason = last_error or tr("island.conn.detail.error")
            return self.state

        # 8. Initial cold-start / Quick-Tunnel DNS propagation grace window
        if not self._ever_connected_in_run:
            elapsed_start = now - self._run_started_at
            if phase == "starting" and not backend_running and tun_st != "running":
                self.state = "starting"
                self.reason = ""
                return self.state
            if phase in ("starting", "unknown") or elapsed_start < self._startup_grace_s:
                if elapsed_start < self._startup_grace_s and phase in ("degraded", "offline"):
                    self._pending_deadline = self._run_started_at + self._startup_grace_s
                self.state = "connecting"
                self.reason = ""
                return self.state
            # Startup grace expired without ever connecting
            if phase == "offline" or not local_healthy:
                self.state = "disconnected"
                self.reason = last_error or tr("island.connection_lost.detail")
                return self.state
            self.state = "degraded"
            self.reason = last_error or tr("island.conn.detail.degraded")
            return self.state

        # 9. Already connected earlier in this run -> apply health-aligned transient debounce
        if self._blip_started_at <= 0.0:
            self._blip_started_at = now
        blip_elapsed = now - self._blip_started_at
        if blip_elapsed < self._transient_debounce_s:
            self._pending_deadline = self._blip_started_at + self._transient_debounce_s
            self.state = "reconnecting"
            self.reason = last_error
            return self.state

        if phase == "offline" or not local_healthy:
            self.state = "disconnected"
            self.reason = last_error or tr("island.connection_lost.detail")
            return self.state

        self.state = "degraded"
        self.reason = last_error or tr("island.conn.detail.degraded")
        return self.state


class DynamicIslandController(QObject):
    """Central event-driven state machine for Dynamic Island."""

    state_changed = pyqtSignal(str)
    approval_open_requested = pyqtSignal(str)
    connection_state_changed = pyqtSignal(str)
    navigate_requested = pyqtSignal(str, dict)
    status_toast_requested = pyqtSignal(str, str)
    event_ingested = pyqtSignal(object)
    widget_updated = pyqtSignal(str, str)
    extension_cleared = pyqtSignal(str)
    _resync_snapshot_ready = pyqtSignal(int, dict)

    def __init__(
        self,
        *,
        settings: Settings,
        admin_client_provider: Callable[[], Any],
        backend_running_checker: Callable[[], bool],
        extension_action_invoker: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None,
        fullscreen_checker: Callable[[QScreen | None], bool] | None = None,
        sound_player: Callable[[str], None] | None = None,
        redactor: SecretRedactor | None = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
        parent_window: QWidget | None = None,
    ) -> None:
        super().__init__(parent_window)
        self._settings = settings
        self._admin_client_provider = admin_client_provider
        self._backend_running_checker = backend_running_checker
        self._extension_action_invoker = extension_action_invoker
        self._fullscreen_checker = fullscreen_checker
        self._sound_player = sound_player
        self._redactor = redactor or SecretRedactor()
        self._monotonic_fn = monotonic_fn
        self._parent_window_ref = weakref.ref(parent_window) if parent_window is not None else None
        weak_self = weakref.ref(self)

        self.window = DynamicIslandWindow(parent_window)
        self.window.approval_open_requested.connect(self.approval_open_requested.emit)
        self.window.expand_toggled.connect(
            lambda exp, ws=weak_self: (inst := ws()) is not None and inst._on_window_expand_toggled(exp)
        )
        self.window.prev_requested.connect(
            lambda ws=weak_self: (inst := ws()) is not None and inst.select_previous_task()
        )
        self.window.next_requested.connect(
            lambda ws=weak_self: (inst := ws()) is not None and inst.select_next_task()
        )
        self.window.cancel_requested.connect(
            lambda ws=weak_self: (inst := ws()) is not None and inst._on_cancel_clicked()
        )
        self.window.confirm_requested.connect(
            lambda ws=weak_self: (inst := ws()) is not None and inst._on_confirm_clicked()
        )
        self.window.reject_requested.connect(
            lambda ws=weak_self: (inst := ws()) is not None and inst._on_reject_clicked()
        )
        self._server_uptime_text: str = "—"
        self._server_mcp_calls_text: str = "0"
        self._server_telemetry_text: str = ""

        self._conn_tracker = ConnectionStateTracker(monotonic_fn=monotonic_fn)
        self._active_items: dict[str, ActivityEvent] = {}
        self._recent_history: deque[ActivityEvent] = deque(maxlen=6)
        self._local_timeline: deque[tuple[int, str, str, float]] = deque(maxlen=32)
        self._local_timeline_seq = 0
        self._ingest_seq: int = 0
        self._transient_event: ActivityEvent | None = None
        self._connection_lost_reason: str = ""
        self._selected_index: int = 0
        self._confirm_handlers: dict[str, _BoundConfirmation] = {}
        self._local_cancel_handlers: dict[str, Callable[[], None]] = {}
        self._fullscreen_suppressed: bool = False
        self._backend_running: bool = bool(backend_running_checker())
        if self._backend_running:
            self._conn_tracker.update(
                want_running=True,
                overall="running",
                recovery_phase="healthy",
                provider=PROVIDER_LOCAL,
                backend_running=True,
            )
        self._shutting_down: bool = False
        self._last_emitted_state: str = "idle"
        self._last_emitted_conn_state: str = self._conn_tracker.state
        self._screen_signals_connected: bool = False

        self._coalesce_timer = QTimer(self)
        self._coalesce_timer.setSingleShot(True)
        self._coalesce_timer.setInterval(24)
        self._coalesce_timer.timeout.connect(self._refresh_ui_now)

        self._elapsed_timer = QTimer(self)
        self._elapsed_timer.setInterval(1000)
        self._elapsed_timer.timeout.connect(self._refresh_ui_now)

        self._transient_timer = QTimer(self)
        self._transient_timer.setSingleShot(True)
        self._transient_timer.timeout.connect(self._clear_transient_event)

        self._conn_debounce_timer = QTimer(self)
        self._conn_debounce_timer.setSingleShot(True)
        self._conn_debounce_timer.timeout.connect(self._on_conn_debounce_timeout)

        self._fullscreen_timer = QTimer(self)
        self._fullscreen_timer.setInterval(1500)
        self._fullscreen_timer.timeout.connect(self._check_fullscreen_state)

        self._stream_worker: _AdminActivityStreamThread | None = None
        self._stream_generation: int = 0
        self._owned_workers: set[_AdminActivityStreamThread] = set()
        self._resync_threads_lock = threading.Lock()
        self._resync_threads: set[threading.Thread] = set()
        self._resync_in_flight: bool = False
        self._backend_event_ids: set[str] = set()
        self._gui_ext_event_ids: set[str] = set()
        self._backend_instance_id: str = ""
        self._last_backend_seq: int = 0
        self._resync_snapshot_ready.connect(
            lambda gen, snap: self._on_stream_snapshot(gen, snap, authoritative_resync=True)
        )

        def _screen_slot(*_args: Any) -> None:
            inst = weak_self()
            if inst is not None:
                inst._on_screens_changed()

        self._weak_screen_slot = _screen_slot
        owned_workers = self._owned_workers
        screen_slot = self._weak_screen_slot
        island_win = self.window

        def _on_controller_destroyed(*_args: Any) -> None:
            for w in list(owned_workers):
                try:
                    w.request_stop()
                except Exception:  # noqa: BLE001
                    pass
            try:
                island_win.stop_timers_and_animations()
                island_win.close()
                island_win.deleteLater()
            except RuntimeError:
                pass
            app = QGuiApplication.instance()
            if isinstance(app, QGuiApplication):
                for sig in (app.screenAdded, app.screenRemoved, app.primaryScreenChanged):
                    try:
                        sig.disconnect(screen_slot)
                    except (TypeError, RuntimeError):
                        pass

        self.destroyed.connect(_on_controller_destroyed)
        if parent_window is not None:
            parent_window.destroyed.connect(_on_controller_destroyed)
        weakref.finalize(self, _on_controller_destroyed)

        self.apply_settings(settings)

    @property
    def enabled(self) -> bool:
        return bool(self._settings.island_enabled) and not self._shutting_down

    @property
    def connection_state(self) -> str:
        return self._conn_tracker.state

    def source_states(self) -> dict[str, Any]:
        return self._conn_tracker.source_matrix()

    def recent_items(self) -> list[ActivityEvent]:
        return list(self._recent_history)

    @property
    def underlying_state(self) -> str:
        filtered = self._visible_active_items()
        cats = self._enabled_categories()
        conn_enabled = "connections" in cats
        cst = self._conn_tracker.state

        for item in filtered:
            if item.state == "awaiting_confirmation":
                return "awaiting_confirmation"
        if conn_enabled:
            if cst == "blocked":
                return "blocked"
            if cst == "error":
                return "error"
            if cst == "disconnected" or self._connection_lost_reason:
                return "connection_lost"
        for item in filtered:
            if item.state == "connection_lost":
                return "connection_lost"
        if len(filtered) >= 2:
            return "parallel_tasks"
        if len(filtered) == 1:
            return filtered[0].state
        if conn_enabled:
            if cst in ("starting", "connecting"):
                return "connecting"
            if cst == "reconnecting":
                return "reconnecting"
            if cst == "degraded":
                return "degraded"
        if self._transient_event is not None and self._transient_event.category in cats:
            return self._transient_event.state
        return "idle"

    @property
    def visual_state(self) -> str:
        return "expanded" if self.window.is_expanded else self.underlying_state

    def active_items(self) -> list[ActivityEvent]:
        return self._visible_active_items()

    def active_stream_worker_count(self) -> int:
        """Return exact number of still-running SSE stream and resync threads for this controller."""
        running = 0
        for w in list(self._owned_workers):
            try:
                if w.isRunning():
                    running += 1
                else:
                    self._owned_workers.discard(w)
                    if self._stream_worker is w:
                        self._stream_worker = None
                    _reap_stream_worker(w)
            except RuntimeError:
                self._owned_workers.discard(w)
                if self._stream_worker is w:
                    self._stream_worker = None
        with self._resync_threads_lock:
            alive_resync = {t for t in self._resync_threads if t.is_alive()}
            self._resync_threads = alive_resync
            running += len(alive_resync)
        return running

    def active_timer_count(self) -> int:
        """Return total active QTimers, animations, and still-running background stream threads."""
        try:
            total = self.window.active_timer_count()
        except RuntimeError:
            total = 0
        for timer in (
            self._coalesce_timer,
            self._elapsed_timer,
            self._transient_timer,
            self._conn_debounce_timer,
            self._fullscreen_timer,
        ):
            try:
                if timer.isActive():
                    total += 1
            except RuntimeError:
                pass
        total += self.active_stream_worker_count()
        return total

    def _enabled_categories(self) -> set[str]:
        return set(self._settings.island_categories) & set(ISLAND_EVENT_CATEGORIES)

    def _visible_active_items(self) -> list[ActivityEvent]:
        cats = self._enabled_categories()
        items = [ev for ev in self._active_items.values() if ev.category in cats]
        items.sort(key=lambda ev: (0 if ev.state == "awaiting_confirmation" else 1, ev.seq))
        return items

    def resolve_target_screen(self) -> QScreen | None:
        app = QGuiApplication.instance()
        if app is None:
            return None
        screens = QGuiApplication.screens()
        pref = (self._settings.island_monitor or "primary").strip()
        if pref == "active":
            at_cursor = QGuiApplication.screenAt(QCursor.pos())
            if at_cursor is not None:
                return at_cursor
            pw = self._parent_window_ref() if self._parent_window_ref is not None else None
            if pw is not None and pw.screen() is not None:
                return pw.screen()
        elif pref != "primary":
            for scr in screens:
                if scr.name() == pref:
                    return scr
        return QGuiApplication.primaryScreen() or (screens[0] if screens else None)

    def apply_settings(self, settings: Settings) -> None:
        self._settings = settings
        cats = self._enabled_categories()
        self._local_timeline = deque((r for r in self._local_timeline if settings.island_enabled and ("agents" if r[1] == "review" else "connections") in cats), maxlen=32)
        self.window._local_history_items = list(self._local_timeline)
        if not settings.island_enabled or "agents" not in cats:
            self.window.update_live_hub_panels(agent_sessions=[], history_items=[], action_feedback={})
            if self.window.approval_queue.initialized:
                self.window.approval_queue.set_requests(None)
        if not settings.island_enabled or self._shutting_down:
            self._stop_all_runtime()
            return

        self._connect_screen_signals()
        self.window.set_layout_preferences(
            screen=self.resolve_target_screen(),
            position=settings.island_position,
            margin_top=settings.island_margin_top,
            margin_x=settings.island_margin_x,
            expand_trigger=settings.island_expand_trigger,
            animations_enabled=settings.island_animations_enabled,
        )
        if settings.island_hide_fullscreen:
            self._check_fullscreen_state()
            if not self._fullscreen_timer.isActive():
                self._fullscreen_timer.start()
        else:
            self._fullscreen_timer.stop()
            self._fullscreen_suppressed = False

        self._sync_stream_worker()
        self._refresh_ui_now()

    def _connect_screen_signals(self) -> None:
        if self._screen_signals_connected:
            return
        app = QGuiApplication.instance()
        if isinstance(app, QGuiApplication):
            app.screenAdded.connect(self._weak_screen_slot)
            app.screenRemoved.connect(self._weak_screen_slot)
            app.primaryScreenChanged.connect(self._weak_screen_slot)
            self._screen_signals_connected = True

    def _disconnect_screen_signals(self) -> None:
        if not self._screen_signals_connected:
            return
        app = QGuiApplication.instance()
        if isinstance(app, QGuiApplication):
            for sig in (app.screenAdded, app.screenRemoved, app.primaryScreenChanged):
                try:
                    sig.disconnect(self._weak_screen_slot)
                except (TypeError, RuntimeError):
                    pass
        self._screen_signals_connected = False

    def _on_screens_changed(self, *_args: Any) -> None:
        if not self.enabled:
            return
        self.window.set_layout_preferences(
            screen=self.resolve_target_screen(),
            position=self._settings.island_position,
            margin_top=self._settings.island_margin_top,
            margin_x=self._settings.island_margin_x,
            expand_trigger=self._settings.island_expand_trigger,
            animations_enabled=self._settings.island_animations_enabled,
        )

    def _stop_all_runtime(self) -> None:
        self._coalesce_timer.stop()
        self._elapsed_timer.stop()
        self._transient_timer.stop()
        self._conn_debounce_timer.stop()
        self._fullscreen_timer.stop()
        self._stop_stream_worker()
        self._disconnect_screen_signals()
        self.window.stop_timers_and_animations()
        if self.window.approval_queue.initialized:
            self.window.approval_queue.set_requests(None)
        if self.window.is_expanded:
            self.window.set_expanded(False, animate=False)
        self.window.hide()

    def shutdown(self) -> None:
        self._shutting_down = True
        self._stop_all_runtime()
        self._confirm_handlers.clear()
        self._local_cancel_handlers.clear()
        self.window.close()

    def set_agent_readiness(self, agent_id: str, readiness: str) -> None:
        """Update an individual AI agent's state without altering global backend connection health."""
        self._conn_tracker.set_agent_state(agent_id, readiness)

    def set_extension_runtime_state(self, ext_id: str, ext_state: str) -> None:
        """Update an individual extension's runtime state without altering global backend connection health."""
        self._conn_tracker.set_extension_state(ext_id, ext_state)

    def _arm_conn_debounce_timer(self) -> None:
        deadline = self._conn_tracker.pending_deadline
        if not self.enabled or deadline <= 0.0:
            self._conn_debounce_timer.stop()
            return
        rem_ms = max(25, int(round((deadline - self._monotonic_fn()) * 1000.0)))
        self._conn_debounce_timer.start(rem_ms)

    def _on_conn_debounce_timeout(self) -> None:
        if not self.enabled:
            return
        prev_st = self._conn_tracker.state
        if self._conn_tracker.evaluate_deadline():
            self._apply_post_connection_transition(prev_st)
        self._arm_conn_debounce_timer()

    def evaluate_connection_timers(self) -> None:
        """Deterministically evaluate pending startup-grace or transient-debounce transitions (for tests/clocks)."""
        prev_st = self._conn_tracker.state
        if self._conn_tracker.evaluate_deadline():
            self._apply_post_connection_transition(prev_st)
        self._arm_conn_debounce_timer()

    def _apply_post_connection_transition(self, prev_conn_state: str) -> None:
        cur = self._conn_tracker.state
        if self.enabled and prev_conn_state != cur and cur in ISLAND_CONNECTION_STATES and "connections" in self._enabled_categories():
            self._remember_local_observation("server", cur)
        clean_reason = self._redactor.redact_text(self._conn_tracker.reason) if self._conn_tracker.reason else ""
        if cur in ("disconnected", "blocked", "error"):
            self._connection_lost_reason = clean_reason or tr("island.connection_lost.detail")
            if prev_conn_state != cur:
                self._maybe_play_sound(important=True)
        else:
            self._connection_lost_reason = ""

        if cur == "stopped":
            self._clear_inflight_backend_items()

        if cur != self._last_emitted_conn_state:
            self._last_emitted_conn_state = cur
            self.connection_state_changed.emit(cur)

        if self.enabled:
            self._sync_stream_worker()
            self._refresh_ui_now()
        else:
            self._stop_stream_worker()

    def _clear_inflight_backend_items(self) -> None:
        for eid in list(self._backend_event_ids):
            self._active_items.pop(eid, None)
        self._backend_event_ids.clear()
        for eid in [
            k
            for k, v in self._active_items.items()
            if not v.source.startswith("local:") and k not in self._gui_ext_event_ids
        ]:
            self._active_items.pop(eid, None)
        self._last_backend_seq = 0
        self._backend_instance_id = ""

    def update_connection_snapshot(
        self,
        *,
        want_running: bool,
        overall: str,
        recovery_phase: str,
        provider: str,
        backend_running: bool,
        server_proc_state: str = "",
        tunnel_proc_state: str = "",
        public_observation: str = "",
        auth_observation: str = "",
        blocked_reason: str = "",
        last_error: str = "",
        auto_restart: bool = True,
        provider_switching: bool = False,
        server_restarting: bool = False,
    ) -> str:
        """Ingest multi-source ServiceManager snapshot into the 9-state connection model."""
        self._backend_running = bool(backend_running)
        prev_st = self._conn_tracker.state
        new_st = self._conn_tracker.update(
            want_running=want_running,
            overall=overall,
            recovery_phase=recovery_phase,
            provider=provider,
            backend_running=backend_running,
            server_proc_state=server_proc_state,
            tunnel_proc_state=tunnel_proc_state,
            public_observation=public_observation,
            auth_observation=auth_observation,
            blocked_reason=self._redactor.redact_text(blocked_reason) if blocked_reason else "",
            last_error=self._redactor.redact_text(last_error) if last_error else "",
            auto_restart=auto_restart,
            provider_switching=provider_switching,
            server_restarting=server_restarting,
        )
        self._arm_conn_debounce_timer()
        self._apply_post_connection_transition(prev_st)
        return new_st

    def set_backend_state(self, *, running: bool, connection_lost: bool = False, reason: str = "") -> None:
        """Backward-compatible wrapper mapping boolean running/connection_lost onto the 9-state tracker."""
        self._backend_running = bool(running)
        prev_st = self._conn_tracker.state
        if connection_lost:
            clean_r = self._redactor.redact_text(reason or tr("island.connection_lost.detail"))
            self._conn_tracker.state = "disconnected"
            self._conn_tracker.reason = clean_r
            self._conn_tracker.local_backend = "connected" if running else "error"
            self._conn_debounce_timer.stop()
            self._apply_post_connection_transition(prev_st)
            return
        if running:
            self.update_connection_snapshot(
                want_running=True,
                overall="running",
                recovery_phase="healthy",
                provider=PROVIDER_LOCAL,
                backend_running=True,
                server_proc_state="running",
            )
        else:
            self.update_connection_snapshot(
                want_running=False,
                overall="stopped",
                recovery_phase="stopped",
                provider=PROVIDER_LOCAL,
                backend_running=False,
                server_proc_state="stopped",
            )

    def _on_worker_finished_gui(self, worker: _AdminActivityStreamThread) -> None:
        self._owned_workers.discard(worker)
        if self._stream_worker is worker:
            self._stream_worker = None
        _reap_stream_worker(worker)
        if self.enabled and self._backend_running and self.active_stream_worker_count() == 0:
            self._sync_stream_worker()

    def _sync_stream_worker(self) -> None:
        if not self.enabled or not self._backend_running:
            self._conn_tracker.set_sse_state("stopped")
            self._stop_stream_worker()
            return

        for w in list(self._owned_workers):
            if not _worker_alive(w):
                self._owned_workers.discard(w)
                if self._stream_worker is w:
                    self._stream_worker = None
                _reap_stream_worker(w)

        if (
            self._stream_worker is not None
            and _worker_alive(self._stream_worker)
            and not self._stream_worker.is_stopping
            and self._stream_worker.generation == self._stream_generation
        ):
            return

        stale_running = [w for w in list(self._owned_workers) if _worker_alive(w)]
        if stale_running:
            for w in stale_running:
                w.request_stop()
            deadline = time.monotonic() + 0.4
            for w in stale_running:
                rem_ms = max(1, int((deadline - time.monotonic()) * 1000.0))
                try:
                    w.wait(rem_ms)
                except RuntimeError:
                    pass
                if not _worker_alive(w):
                    self._owned_workers.discard(w)
                    if self._stream_worker is w:
                        self._stream_worker = None
                    _reap_stream_worker(w)
            if any(_worker_alive(w) for w in list(self._owned_workers)):
                return

        self._stream_generation += 1
        gen = self._stream_generation
        self._last_backend_seq = 0
        self._conn_tracker.set_sse_state("connecting")
        weak_self = weakref.ref(self)
        holder: list[_AdminActivityStreamThread | None] = [None]

        def _provider_proxy() -> Any:
            inst = weak_self()
            w_cur = holder[0]
            if inst is None or not inst.enabled or inst._stream_generation != gen:
                if w_cur is not None:
                    w_cur.request_stop()
                return None
            return inst._admin_client_provider()

        def _on_snap(ev_gen: int, snap: dict[str, Any]) -> None:
            inst = weak_self()
            if inst is not None:
                inst._on_stream_snapshot(ev_gen, snap)

        def _on_ev(ev_gen: int, raw: dict[str, Any]) -> None:
            inst = weak_self()
            if inst is not None:
                inst._on_stream_event(ev_gen, raw)

        def _on_disc(ev_gen: int, _err: str) -> None:
            inst = weak_self()
            if inst is not None and ev_gen == inst._stream_generation and inst._backend_running:
                # SSE stream drop while backend is running enters silent SSE reconnecting, NOT system connection loss!
                inst._conn_tracker.set_sse_state("reconnecting")

        def _on_done() -> None:
            w_cur = holder[0]
            inst = weak_self()
            if w_cur is not None:
                if inst is not None:
                    inst._on_worker_finished_gui(w_cur)
                else:
                    _reap_stream_worker(w_cur)

        worker = _AdminActivityStreamThread(_provider_proxy, generation=gen, parent=None)
        holder[0] = worker
        worker.snapshot_received.connect(_on_snap)
        worker.event_received.connect(_on_ev)
        worker.stream_disconnected.connect(_on_disc)
        worker.finished.connect(_on_done)
        with _ACTIVE_STREAM_WORKERS_LOCK:
            _ACTIVE_STREAM_WORKERS.add(worker)
        self._owned_workers.add(worker)
        self._stream_worker = worker
        worker.start()

    def _stop_stream_worker(self, *, wait_ms: int = 2000) -> bool:
        self._stream_generation += 1
        workers = list(self._owned_workers)
        if self._stream_worker is not None and self._stream_worker not in workers:
            workers.append(self._stream_worker)
        for worker in workers:
            worker.request_stop()
        deadline = time.monotonic() + (max(0, int(wait_ms)) / 1000.0)
        all_stopped = True
        for worker in workers:
            if _worker_alive(worker):
                rem_ms = max(0, int((deadline - time.monotonic()) * 1000.0))
                if rem_ms > 0:
                    try:
                        worker.wait(rem_ms)
                    except RuntimeError:
                        pass
            if not _worker_alive(worker):
                self._owned_workers.discard(worker)
                if self._stream_worker is worker:
                    self._stream_worker = None
                _reap_stream_worker(worker)
            else:
                all_stopped = False
        with self._resync_threads_lock:
            resync_list = list(self._resync_threads)
        for rt in resync_list:
            rem_s = max(0.0, deadline - time.monotonic())
            if rem_s > 0:
                rt.join(timeout=rem_s)
            if not rt.is_alive():
                with self._resync_threads_lock:
                    self._resync_threads.discard(rt)
            else:
                all_stopped = False
        return all_stopped

    def _trigger_snapshot_resync(self, expected_gen: int) -> None:
        """Perform a single-flight one-shot snapshot reconciliation on SSE sequence gap (zero polling)."""
        if not self.enabled or expected_gen != self._stream_generation:
            return
        with self._resync_threads_lock:
            if self._resync_in_flight:
                return
            self._resync_in_flight = True
        weak_self = weakref.ref(self)

        def _run_resync() -> None:
            cur_t = threading.current_thread()
            try:
                inst = weak_self()
                if inst is None or not inst.enabled or inst._stream_generation != expected_gen:
                    return
                client = inst._admin_client_provider()
                if client is None or not hasattr(client, "activity_snapshot"):
                    return
                snap = client.activity_snapshot(timeout=2.5)
                inst2 = weak_self()
                if (
                    inst2 is not None
                    and inst2.enabled
                    and inst2._stream_generation == expected_gen
                    and isinstance(snap, dict)
                ):
                    inst2._resync_snapshot_ready.emit(expected_gen, snap)
            except Exception:  # noqa: BLE001
                pass
            finally:
                inst3 = weak_self()
                if inst3 is not None:
                    with inst3._resync_threads_lock:
                        inst3._resync_in_flight = False
                        inst3._resync_threads.discard(cur_t)

        t = threading.Thread(target=_run_resync, name="mcp-island-snapshot-resync", daemon=True)
        with self._resync_threads_lock:
            self._resync_threads.add(t)
        t.start()

    def _on_stream_snapshot(
        self,
        generation: int,
        snap: dict[str, Any],
        *,
        authoritative_resync: bool = False,
    ) -> None:
        if generation != self._stream_generation or not self.enabled or not isinstance(snap, dict):
            return
        self._conn_tracker.set_sse_state("connected")
        inst_id = str(snap.get("instance_id") or "").strip()
        raw_seq = snap.get("seq")
        snap_seq = int(raw_seq) if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) else 0
        if (
            not authoritative_resync
            and inst_id
            and self._backend_instance_id
            and inst_id == self._backend_instance_id
            and snap_seq < self._last_backend_seq
        ):
            return
        if inst_id:
            self._backend_instance_id = inst_id
        self._last_backend_seq = max(0, snap_seq)

        raw_active = snap.get("active")
        if isinstance(raw_active, list):
            preserved: dict[str, ActivityEvent] = {}
            old_orders: dict[str, int] = {}
            for k, v in self._active_items.items():
                old_orders[k] = v.seq
                if (
                    k in self._confirm_handlers
                    or k in self._local_cancel_handlers
                    or (k in self._gui_ext_event_ids and k not in self._backend_event_ids)
                ):
                    preserved[k] = v
            self._active_items = preserved
            self._backend_event_ids.clear()
            for item in raw_active:
                if isinstance(item, dict):
                    try:
                        ev = ActivityEvent.from_dict(item, redactor=self._redactor)
                        if ev.state in ACTIVE_ITEM_STATES:
                            if ev.event_id in old_orders:
                                order_seq = old_orders[ev.event_id]
                            else:
                                self._ingest_seq += 1
                                order_seq = self._ingest_seq
                            self._active_items[ev.event_id] = replace(ev, seq=order_seq)
                            self._backend_event_ids.add(ev.event_id)
                    except ValueError:
                        continue
            self._schedule_refresh()

    def _on_stream_event(self, generation: int, raw: dict[str, Any]) -> None:
        if generation != self._stream_generation or not self.enabled or not isinstance(raw, dict):
            return
        self._conn_tracker.set_sse_state("connected")
        raw_seq = raw.get("seq")
        ev_seq = int(raw_seq) if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) else 0
        gap_detected = False
        if ev_seq > 0:
            if self._last_backend_seq > 0 and ev_seq <= self._last_backend_seq:
                return
            if self._last_backend_seq > 0 and ev_seq > self._last_backend_seq + 1:
                gap_detected = True
            else:
                self._last_backend_seq = ev_seq
        try:
            ev = ActivityEvent.from_dict(raw, redactor=self._redactor)
        except ValueError:
            if gap_detected:
                self._trigger_snapshot_resync(generation)
            return
        if ev.state in ACTIVE_ITEM_STATES:
            self._backend_event_ids.add(ev.event_id)
        else:
            self._backend_event_ids.discard(ev.event_id)
        self.ingest_event(ev)
        if gap_detected:
            self._trigger_snapshot_resync(generation)

    def ingest_event_dict(self, raw: dict[str, Any]) -> None:
        if not isinstance(raw, dict):
            return
        try:
            ev = ActivityEvent.from_dict(raw, redactor=self._redactor)
        except ValueError:
            return
        self.ingest_event(ev)

    def ingest_extension_notification(self, ext_event: dict[str, Any]) -> None:
        """Directly ingest validated SDK 1.6 extension notifications emitted in the GUI ExtensionManager."""
        if not isinstance(ext_event, dict):
            return
        ext_id = str(ext_event.get("extension_id") or "").strip()
        state = str(ext_event.get("state") or "").strip().lower()
        if ext_id and state == "widget_updated":
            wid = str(ext_event.get("widget_id") or "").strip()
            if wid:
                self.widget_updated.emit(ext_id, wid)
            return
        event_id = str(ext_event.get("event_id") or "").strip()
        if not ext_id or not event_id:
            return
        if state == "extension_cleared":
            self.set_extension_runtime_state(ext_id, "disabled")
            self.clear_extension_events(ext_id)
            self.extension_cleared.emit(ext_id)
            return
        if state == "running":
            state = "background_task"
        self.set_extension_runtime_state(ext_id, "error" if state == "error" else "running")
        page_id = str(ext_event.get("page_id") or "").strip()
        nav_page = f"ext:{ext_id}:{page_id}" if page_id else "extensions"
        cancel_target = extension_cancel_target(ext_event, state)
        cancellable = bool(cancel_target)
        open_params = dict(ext_event.get("open_params") or {}) if isinstance(ext_event.get("open_params"), dict) else {}
        sid = str(ext_event.get("session_id") or "").strip()
        if sid and "session_id" not in open_params:
            open_params["session_id"] = sid[:96]
        prev = self._active_items.get(event_id)
        raw_cat = str(ext_event.get("category") or "").strip().lower()
        prev_cat = prev.category if prev is not None else ""
        cat = "agents" if raw_cat == "agents" or state == "agent_working" or prev_cat == "agents" else "extensions"
        now = time.time()
        started_raw = ext_event.get("started_at")
        started_at = (
            float(started_raw)
            if isinstance(started_raw, (int, float)) and started_raw > 0
            else (prev.started_at if prev is not None and prev.started_at > 0 else (now if state in ACTIVE_ITEM_STATES else 0.0))
        )
        dur_raw = ext_event.get("duration_ms")
        dur_ms = (
            int(dur_raw)
            if isinstance(dur_raw, int) and dur_raw >= 0
            else (max(0, int((now - started_at) * 1000)) if state in TERMINAL_ITEM_STATES and started_at > 0 else None)
        )
        if state in ACTIVE_ITEM_STATES:
            self._gui_ext_event_ids.add(event_id)
        else:
            self._gui_ext_event_ids.discard(event_id)
        self.ingest_event_dict(
            {
                "seq": int(now * 1000) & 0x7FFFFFFF,
                "event_id": event_id,
                "category": cat,
                "state": state,
                "source": f"ext:{ext_id}",
                "title": str(ext_event.get("title") or (prev.title if prev else ext_id)),
                "titles": ext_event.get("titles") if isinstance(ext_event.get("titles"), dict) else (prev.titles if prev else {}),
                "detail": str(ext_event.get("detail") or ""),
                "details": ext_event.get("details") if isinstance(ext_event.get("details"), dict) else {},
                "result_preview": str(ext_event.get("result_preview") or ""),
                "icon": str(ext_event.get("icon") or ("bot" if cat == "agents" else "extensions")),
                "started_at": started_at,
                "updated_at": now,
                "duration_ms": dur_ms,
                "cancellable": cancellable,
                "cancel_kind": "extension_action" if cancellable else "",
                "cancel_target": cancel_target,
                "nav_page_id": nav_page,
                "open_params": open_params,
            }
        )

    def clear_extension_events(self, ext_id: str) -> None:
        prefix = f"ext:{ext_id}"
        removed = False
        for eid in [k for k, v in self._active_items.items() if v.source == prefix or k.startswith(f"{prefix}:")]:
            self._active_items.pop(eid, None)
            self._gui_ext_event_ids.discard(eid)
            self._backend_event_ids.discard(eid)
            removed = True
        if self._transient_event is not None and self._transient_event.source == prefix:
            self._transient_event = None
            self._transient_timer.stop()
            removed = True
        if removed and self.enabled:
            self._schedule_refresh()

    def request_local_confirmation(
        self,
        *,
        event_id: str,
        title: str,
        detail: str = "",
        category: str = "clients",
        nav_page_id: str = "security",
        on_approve: Callable[[], None],
        on_reject: Callable[[], None],
    ) -> ActivityEvent:
        """Register a genuine Core owner authorization request backed by real callbacks."""
        if not callable(on_approve) or not callable(on_reject):
            raise ValueError("Real on_approve and on_reject authorization callbacks are required")
        self._confirm_handlers[event_id] = _BoundConfirmation(on_approve=on_approve, on_reject=on_reject)
        ev = ActivityEvent.from_dict(
            {
                "seq": int(time.time() * 1000) & 0x7FFFFFFF,
                "event_id": event_id,
                "category": category,
                "state": "awaiting_confirmation",
                "source": "local:owner_auth",
                "title": title,
                "detail": detail,
                "icon": "shield",
                "started_at": time.time(),
                "nav_page_id": nav_page_id,
            },
            redactor=self._redactor,
        )
        ev = replace(ev, confirmation_supported=True)
        self.ingest_event(ev)
        return ev

    def register_local_cancellable_task(
        self,
        *,
        event_id: str,
        title: str,
        detail: str = "",
        category: str = "tasks",
        state: str = "background_task",
        nav_page_id: str = "tasks",
        on_cancel: Callable[[], None],
    ) -> ActivityEvent:
        self._local_cancel_handlers[event_id] = on_cancel
        ev = ActivityEvent.from_dict(
            {
                "seq": int(time.time() * 1000) & 0x7FFFFFFF,
                "event_id": event_id,
                "category": category,
                "state": state,
                "source": "local:task",
                "title": title,
                "detail": detail,
                "icon": "tasks",
                "started_at": time.time(),
                "cancellable": True,
                "cancel_kind": "local_callback",
                "cancel_target": {"event_id": event_id},
                "nav_page_id": nav_page_id,
            },
            redactor=self._redactor,
        )
        self.ingest_event(ev)
        return ev

    def _remember_local_observation(self, kind: str, status: str) -> None:
        self._local_timeline_seq += 1
        self._local_timeline.appendleft((self._local_timeline_seq, kind, status, time.time()))

    def _record_recent_history(self, ev: ActivityEvent) -> None:
        previous = next((e for e in self._recent_history if e.event_id == ev.event_id), None)
        self._recent_history = deque(
            [ev, *(x for x in self._recent_history if x.event_id != ev.event_id)][:6],
            maxlen=6,
        )
        self.window._attention_index.note_terminal(ev, previous, self._recent_history)

    def ingest_event(self, ev: ActivityEvent) -> None:
        if ev.state in TERMINAL_ITEM_STATES and ev.category in ("tasks", "mcp_tools"):
            # Reject a replay before it can retire a more recent job or poison its history slot.
            if not 0 <= ev.updated_at <= time.time():
                return
            previous = self._active_items.get(ev.event_id) or next(
                (e for e in self._recent_history if e.event_id == ev.event_id), None
            )
            if previous and previous.source == ev.source and previous.category == ev.category:
                if previous.updated_at > ev.updated_at > 0:
                    return
                if (previous.state == ev.state == "error" and previous.started_at == ev.started_at
                        and ev.source == "task_manager" and 0 < ev.seq <= previous.seq):
                    return
        if ev.source in ("codex", "claude_code", "antigravity"):
            if ev.state in ACTIVE_ITEM_STATES:
                self._conn_tracker.set_agent_state(ev.source, "active")
            elif ev.state in TERMINAL_ITEM_STATES:
                self._conn_tracker.set_agent_state(ev.source, "connected")

        if ev.state == "clear" or ev.state in ACTIVE_ITEM_STATES:
            self.window._attention_index.forget(ev.event_id)
        if ev.state == "clear":
            self._active_items.pop(ev.event_id, None)
            self._backend_event_ids.discard(ev.event_id)
            self._gui_ext_event_ids.discard(ev.event_id)
            self._confirm_handlers.pop(ev.event_id, None)
            self._local_cancel_handlers.pop(ev.event_id, None)
            if self._transient_event is not None and self._transient_event.event_id == ev.event_id:
                self._transient_event = None
                self._transient_timer.stop()
            if self.enabled:
                self._schedule_refresh()
            return

        if ev.state in ACTIVE_ITEM_STATES:
            prev = self._active_items.get(ev.event_id)
            if prev is not None:
                order_seq = prev.seq
                if ev.started_at <= 0 < prev.started_at:
                    ev = replace(ev, started_at=prev.started_at)
            else:
                self._ingest_seq += 1
                order_seq = self._ingest_seq
            ev = replace(ev, seq=order_seq)
            if ev.event_id in self._confirm_handlers:
                ev = replace(ev, confirmation_supported=True)
            self._active_items[ev.event_id] = ev
            if ev.state in ("awaiting_confirmation", "connection_lost"):
                self._maybe_play_sound(important=True)
        elif ev.state in TERMINAL_ITEM_STATES:
            # Keep B selected when A finishes before it in the visible carousel.
            # Never reinterpret a confirmation or cross its priority boundary.
            if self._selected_index > 0 and ev.category in ("tasks", "mcp_tools"):
                visible = self._visible_active_items()
                if (self._selected_index < len(visible) and visible[0].state != "awaiting_confirmation"
                        and any(item.event_id == ev.event_id for item in visible[:self._selected_index])):
                    self._selected_index -= 1
            prev = self._active_items.pop(ev.event_id, None)
            self._backend_event_ids.discard(ev.event_id)
            self._gui_ext_event_ids.discard(ev.event_id)
            self._confirm_handlers.pop(ev.event_id, None)
            self._local_cancel_handlers.pop(ev.event_id, None)
            if prev is not None and ev.duration_ms is None and prev.started_at > 0:
                ev = replace(ev, duration_ms=max(0, int((time.time() - prev.started_at) * 1000)))
            if ev.category in self._enabled_categories():
                self._record_recent_history(ev)
                self._transient_event = ev
                if self.enabled:
                    hold_ms = 5500 if ev.state == "error" else 3200
                    self._transient_timer.start(hold_ms)
                self._maybe_play_sound(important=(ev.state == "error"))

        if ev.state in ACTIVE_ITEM_STATES or ev.state in TERMINAL_ITEM_STATES:
            self.event_ingested.emit(ev)

        if self.enabled:
            self._schedule_refresh()

    def _clear_transient_event(self) -> None:
        self._transient_event = None
        if self.enabled:
            self._refresh_ui_now()

    def select_next_task(self) -> None:
        items = self._visible_active_items()
        if len(items) >= 2:
            self._selected_index = (self._selected_index + 1) % len(items)
            self._refresh_ui_now()

    def select_previous_task(self) -> None:
        items = self._visible_active_items()
        if len(items) >= 2:
            self._selected_index = (self._selected_index - 1) % len(items)
            self._refresh_ui_now()

    def _current_display_event(self) -> tuple[ActivityEvent | None, int, int]:
        items = self._visible_active_items()
        if items:
            self._selected_index = max(0, min(self._selected_index, len(items) - 1))
            return items[self._selected_index], len(items), self._selected_index
        self._selected_index = 0
        if self._transient_event is not None and self._transient_event.category in self._enabled_categories():
            return self._transient_event, 0, 0
        return None, 0, 0

    def _schedule_refresh(self) -> None:
        if self.enabled and not self._coalesce_timer.isActive():
            self._coalesce_timer.start()

    def _check_fullscreen_state(self) -> None:
        if not self.enabled or not self._settings.island_hide_fullscreen:
            if self._fullscreen_suppressed:
                self._fullscreen_suppressed = False
                self._refresh_ui_now()
            return
        scr = self.resolve_target_screen()
        if self._fullscreen_checker is not None:
            is_fs = bool(self._fullscreen_checker(scr))
        else:
            own_hwnds: set[int] = set()
            pw = self._parent_window_ref() if self._parent_window_ref is not None else None
            for w in (self.window, pw):
                if w is not None:
                    try:
                        own_hwnds.add(int(w.winId()))
                    except Exception:  # noqa: BLE001
                        pass
            is_fs = detect_win32_fullscreen_on_screen(scr, own_hwnds)
        if is_fs != self._fullscreen_suppressed:
            self._fullscreen_suppressed = is_fs
            self._refresh_ui_now()

    def _refresh_ui_now(self) -> None:
        if not self.enabled:
            self._stop_all_runtime()
            return

        cur_ev, active_count, active_idx = self._current_display_event()
        active = self._visible_active_items()
        has_timed_active = any(ev.started_at > 0 for ev in active)
        if has_timed_active:
            if not self._elapsed_timer.isActive():
                self._elapsed_timer.start()
        else:
            self._elapsed_timer.stop()

        u_state = self.underlying_state
        has_confirm = bool(cur_ev is not None and cur_ev.event_id in self._confirm_handlers)
        conn_detail = self._connection_lost_reason or self._conn_tracker.reason
        cats = self._enabled_categories()
        visible_recent = [ev for ev in self._recent_history if ev.category in cats]
        self.window._display_live = True
        self.window._attention_index.sync(active, visible_recent, self._confirm_handlers)
        self.window._local_history_items = [r for r in self._local_timeline if ("agents" if r[1] == "review" else "connections") in cats]

        self.window.update_live_hub_panels(
            server_facets={
                "backend": self._conn_tracker.local_backend,
                "tunnel": self._conn_tracker.public_tunnel,
                "endpoint": self._conn_tracker.public_endpoint,
                "sse": self._conn_tracker.sse_stream,
                "uptime": self._server_uptime_text,
                "mcp_calls": self._server_mcp_calls_text,
                "telemetry": self._server_telemetry_text,
            }
        )
        self.window.update_presentation(
            underlying_state=u_state,
            backend_running=self._backend_running,
            current_event=cur_ev,
            active_count=active_count,
            active_index=active_idx,
            has_real_confirm=has_confirm,
            connection_state=self._conn_tracker.state,
            connection_detail=conn_detail,
            show_agent_counts="agents" in cats,
            recent_events=visible_recent,
            secondary_event=(self._transient_event if self._transient_timer.isActive()
                             and not any(ev.state == "awaiting_confirmation" for ev in active) else None),
            observed_counts=(
                sum(ev.category == "tasks" and ev.state == "background_task" for ev in active),
                sum(ev.category == "mcp_tools" and ev.state == "tool_running" for ev in active),
            ),
        )

        should_show = not self._fullscreen_suppressed and (
            self._settings.island_display_mode == "always"
            or u_state != "idle"
            or ("agents" in cats and (any(self.window._agent_counts) or self.window.approval_queue.pending_count))
            or self.window.is_expanded
        )
        if should_show:
            if not self.window.isVisible():
                self.window.setGeometry(self.window.compute_target_rect())
                self.window.show()
            self.window._sync_pulse_animation()
        else:
            if self.window.is_expanded:
                self.window.set_expanded(False, animate=False)
            self.window.hide()
            if u_state == "idle" and self._settings.island_display_mode == "active_only":
                # There is no idle presentation in this mode. Do not leave
                # stale text or server counts on the hidden accessible surface.
                self.window.compact_prefix.clear()
                self.window.compact_label.clear()
                self.window.compact_label.setAccessibleName("")
                self.window.compact_label.setToolTip("")
                self.window.compact_host.setAccessibleDescription("")
                self.window.compact_host.setToolTip("")

        v_state = self.visual_state
        if v_state != self._last_emitted_state:
            self._last_emitted_state = v_state
            self.state_changed.emit(v_state)

    def _on_window_expand_toggled(self, _expanded: bool) -> None:
        v_state = self.visual_state
        if v_state != self._last_emitted_state:
            self._last_emitted_state = v_state
            self.state_changed.emit(v_state)

    def _on_cancel_clicked(self) -> None:
        cur_ev, _, _ = self._current_display_event()
        if cur_ev is None or cur_ev is not self.window._current_event or not cur_ev.cancellable:
            return
        if cur_ev.cancel_kind == "local_callback":
            cb = self._local_cancel_handlers.pop(cur_ev.event_id, None)
            if cb is not None:
                cb()
            self.ingest_event(
                replace(
                    cur_ev,
                    state="completed",
                    cancellable=False,
                    detail="Cancelled",
                )
            )
            return
        if cur_ev.cancel_kind == "backend_task":
            tid = str(cur_ev.cancel_target.get("task_id") or "").strip()
            client = self._admin_client_provider()
            if tid and client is not None:
                threading.Thread(
                    target=self._cancel_backend_task_bg,
                    args=(client, tid),
                    daemon=True,
                ).start()
            return
        if cur_ev.cancel_kind == "extension_action" and self._extension_action_invoker is not None:
            ext_id = str(cur_ev.cancel_target.get("ext_id") or "").strip()
            act_id = str(cur_ev.cancel_target.get("action_id") or "").strip()
            if requires_task_bound_cancel(ext_id) or is_bound_cancel_source(cur_ev.source):
                payload = acp_event_cancel_payload(cur_ev.source, cur_ev.event_id, cur_ev.cancel_target)
                if not payload:
                    return
            else:
                payload = dict(cur_ev.open_params)
                payload["event_id"] = cur_ev.event_id
            if ext_id and act_id:
                threading.Thread(
                    target=self._invoke_ext_cancel_bg,
                    args=(ext_id, act_id, payload),
                    daemon=True,
                ).start()

    def _cancel_backend_task_bg(self, client: Any, task_id: str) -> None:
        try:
            client.cancel_task(task_id, timeout=5.0)
        except Exception as exc:  # noqa: BLE001
            self.status_toast_requested.emit(self._redactor.redact_text(str(exc)), "error")

    def _invoke_ext_cancel_bg(self, ext_id: str, action_id: str, payload: dict[str, Any]) -> None:
        if self._extension_action_invoker is None:
            return
        try:
            self._extension_action_invoker(ext_id, action_id, payload)
        except Exception as exc:  # noqa: BLE001
            self.status_toast_requested.emit(self._redactor.redact_text(str(exc)), "error")

    def _on_confirm_clicked(self) -> None:
        cur_ev, _, _ = self._current_display_event()
        if cur_ev is None or cur_ev is not self.window._current_event or cur_ev.state != "awaiting_confirmation":
            return
        bound = self._confirm_handlers.pop(cur_ev.event_id, None)
        if bound is None:
            return
        try:
            bound.on_approve()
            self.ingest_event(replace(cur_ev, state="completed", confirmation_supported=False))
        except Exception as exc:  # noqa: BLE001
            self.ingest_event(
                replace(
                    cur_ev,
                    state="error",
                    detail=self._redactor.redact_text(str(exc)),
                    confirmation_supported=False,
                )
            )

    def _on_reject_clicked(self) -> None:
        cur_ev, _, _ = self._current_display_event()
        if cur_ev is None or cur_ev is not self.window._current_event or cur_ev.state != "awaiting_confirmation":
            return
        bound = self._confirm_handlers.pop(cur_ev.event_id, None)
        if bound is None:
            return
        try:
            bound.on_reject()
        finally:
            self.ingest_event(
                replace(
                    cur_ev,
                    state="error",
                    detail=tr("island.action.reject"),
                    confirmation_supported=False,
                )
            )

    def _maybe_play_sound(self, *, important: bool) -> None:
        if not self.enabled:
            return
        mode = self._settings.island_sound_mode
        if mode == "off":
            return
        if mode == "important" and not important:
            return
        if self._sound_player is not None:
            try:
                self._sound_player("important" if important else "normal")
            except Exception:  # noqa: BLE001
                pass
            return
        if sys.platform == "win32":
            try:
                import winsound

                winsound.MessageBeep(
                    winsound.MB_ICONEXCLAMATION if important else winsound.MB_OK
                )
            except Exception:  # noqa: BLE001
                pass

    def update_idle_metrics(
        self,
        *,
        authorized_clients: int = 0,
        active_tasks: int = 0,
        last_result: str = "",
        widget_summary: str = "",
        unread_notifications: int = 0,
        uptime_text: str = "",
        mcp_calls_text: str = "",
        telemetry_text: str = "",
    ) -> None:
        """Update factual idle & server metrics without triggering timers when island is disabled."""
        if uptime_text:
            self._server_uptime_text = str(uptime_text)
        elif not self._backend_running:
            self._server_uptime_text = "—"
        if mcp_calls_text:
            self._server_mcp_calls_text = str(mcp_calls_text)
        if telemetry_text is not None:
            self._server_telemetry_text = str(telemetry_text)
        total_active = max(int(active_tasks), len(self._visible_active_items()))
        self.window.update_idle_summary_data(
            authorized_clients=authorized_clients,
            active_tasks=total_active,
            last_result=last_result,
            widget_summary=widget_summary,
            unread_notifications=unread_notifications,
        )
        if self.enabled:
            self._schedule_refresh()

    def update_live_hub_panels(
        self,
        *,
        widget_cards: list[dict[str, Any]] | None = None,
        agent_sessions: list[dict[str, Any]] | None = None,
        agent_supports_resume: bool = False,
        agent_provider_available: bool = False,
        external_agents_summary: str = "",
        approval_requests: list[dict[str, Any]] | None | EllipsisType = ...,
        history_items: list[dict[str, Any]] | None = None,
        action_feedback: dict[str, Any] | None = None,
    ) -> None:
        if not self.enabled or "agents" not in self._enabled_categories():
            if approval_requests is not ...:
                approval_requests = None
            if agent_sessions is not None:
                agent_sessions = []
            if history_items is not None:
                history_items = []
            if action_feedback is not None:
                action_feedback = {}
        if self.enabled and "agents" in self._enabled_categories() and isinstance(approval_requests, list):
            incoming = _ApprovalReviewList._normalize(approval_requests)
            if incoming is not None:
                current = self.window.approval_queue._rows or {}
                for _ in incoming.keys() - current.keys():
                    self._remember_local_observation("review", "observed")
        self.window.update_live_hub_panels(
            widget_cards=widget_cards,
            agent_sessions=agent_sessions,
            agent_supports_resume=agent_supports_resume,
            agent_provider_available=agent_provider_available,
            external_agents_summary=external_agents_summary,
            approval_requests=approval_requests,
            history_items=history_items,
            action_feedback=action_feedback,
        )
        if self.enabled and (agent_sessions is not None or approval_requests is not ...):
            self._schedule_refresh()

    def apply_theme(self) -> None:
        self.window.apply_theme()
        if self.enabled:
            self._refresh_ui_now()

    def retranslate(self) -> None:
        self.window.retranslate()
        if self.enabled:
            self._refresh_ui_now()
