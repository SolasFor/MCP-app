"""Vector line icons and a shared layered mark for the app, tray and Windows shell."""
from __future__ import annotations

import math
import struct
from functools import lru_cache
from pathlib import Path

from PyQt6.QtCore import QBuffer, QByteArray, QIODevice, QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap, QPolygonF

from PyQt6.QtSvg import QSvgRenderer

from app.paths import resource_dir
from app.ui import theme
from app.ui.reference_icons import ALIASES, PATHS

_APP_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)
_TRAY_SIZES = (16, 20, 24, 32, 40, 48, 64)
_ICO_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)


# Muted island hues hold contrast on both taskbars. The capsule is negative space,
# not a status light. Keep the master inline so Qt and make_assets need no data file.
_APP_MARK_SVG = b"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
<defs>
<linearGradient id="cap">
<stop offset="0" stop-color="#4383D0"/><stop offset=".52" stop-color="#5E75D4"/><stop offset="1" stop-color="#8861CE"/>
</linearGradient>
<linearGradient id="base">
<stop offset="0" stop-color="#3C75BC"/><stop offset=".52" stop-color="#5D69C1"/><stop offset="1" stop-color="#795EBB"/>
</linearGradient>
</defs>
<path fill="url(#cap)" fill-rule="evenodd" d="M26 5Q32 2 38 5L58 16Q64 20 58 24L38 35Q32 38 26 35L6 24Q0 20 6 16ZM24 16H40A4 4 0 0 1 40 24H24A4 4 0 0 1 24 16Z"/>
<path fill="url(#base)" d="M8 33L26 43Q32 46 38 43L56 33Q61 30 61 36V38Q61 43 56 46L38 56Q32 60 26 56L8 46Q3 43 3 38V36Q3 30 8 33Z"/>
</svg>"""


@lru_cache(maxsize=1)
def _custom_base() -> QPixmap | None:
    path = resource_dir() / "assets" / "icon.ico"
    if not path.is_file():
        return None
    pixmap = QPixmap(str(path))
    return None if pixmap.isNull() else pixmap


def _draw_logo(p: QPainter, size: int, *, badged: bool = False) -> None:
    custom = _custom_base()
    if custom is not None:
        p.drawPixmap(
            0,
            0,
            custom.scaled(
                size,
                size,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            ),
        )
        return

    # Stop the tray mark at the badge centre so the ring clears the lower chevron.
    extent = size * 0.78 if badged else size
    QSvgRenderer(QByteArray(_APP_MARK_SVG)).render(p, QRectF(0, 0, extent, extent))


def _render(size: int, status_color: str | None, ring_bg: str | None = None) -> QPixmap:
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    p = QPainter(pixmap)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    _draw_logo(p, size, badged=bool(status_color))

    if status_color:
        diameter = size * 0.44
        ring = max(1.0, size * 0.08)
        dot = QRectF(size - diameter, size - diameter, diameter, diameter)
        dot = dot.adjusted(ring / 2, ring / 2, -ring / 2, -ring / 2)
        p.setPen(QPen(QColor(ring_bg or theme.BG), ring))
        p.setBrush(QColor(status_color))
        p.drawEllipse(dot)

    p.end()
    return pixmap


@lru_cache(maxsize=1)
def app_icon() -> QIcon:
    """Application window and taskbar icon."""
    icon = QIcon()
    for size in _APP_SIZES:
        icon.addPixmap(_render(size, None))
    return icon


@lru_cache(maxsize=32)
def status_icon(color: str, ring_bg: str = "") -> QIcon:
    """Tray icon with colored status dot keyed by dot color and ring background."""
    ring = ring_bg or theme.BG
    icon = QIcon()
    for size in _TRAY_SIZES:
        icon.addPixmap(_render(size, color, ring))
    return icon


def _draw_vector_glyph(p: QPainter, name: str, s: float, pen: QPen, fill: QColor) -> None:
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)

    if name == "home":
        path = QPainterPath(QPointF(s * 0.16, s * 0.46))
        path.lineTo(QPointF(s * 0.50, s * 0.18))
        path.lineTo(QPointF(s * 0.84, s * 0.46))
        path.lineTo(QPointF(s * 0.78, s * 0.46))
        path.lineTo(QPointF(s * 0.78, s * 0.82))
        path.lineTo(QPointF(s * 0.58, s * 0.82))
        path.lineTo(QPointF(s * 0.58, s * 0.60))
        path.lineTo(QPointF(s * 0.42, s * 0.60))
        path.lineTo(QPointF(s * 0.42, s * 0.82))
        path.lineTo(QPointF(s * 0.22, s * 0.82))
        path.lineTo(QPointF(s * 0.22, s * 0.46))
        path.closeSubpath()
        p.drawPath(path)
    elif name == "connections":
        # Clean diagonal chain link
        p.save()
        p.translate(s * 0.50, s * 0.50)
        p.rotate(-45.0)
        p.drawRoundedRect(QRectF(-s * 0.34, -s * 0.12, s * 0.28, s * 0.24), s * 0.11, s * 0.11)
        p.drawRoundedRect(QRectF(s * 0.06, -s * 0.12, s * 0.28, s * 0.24), s * 0.11, s * 0.11)
        p.drawLine(QPointF(-s * 0.12, 0.0), QPointF(s * 0.12, 0.0))
        p.restore()
    elif name == "proxy":
        # Bidirectional horizontal arrows
        p.drawLine(QPointF(s * 0.20, s * 0.34), QPointF(s * 0.78, s * 0.34))
        p.drawLine(QPointF(s * 0.64, s * 0.20), QPointF(s * 0.78, s * 0.34))
        p.drawLine(QPointF(s * 0.64, s * 0.48), QPointF(s * 0.78, s * 0.34))
        p.drawLine(QPointF(s * 0.80, s * 0.66), QPointF(s * 0.22, s * 0.66))
        p.drawLine(QPointF(s * 0.36, s * 0.52), QPointF(s * 0.22, s * 0.66))
        p.drawLine(QPointF(s * 0.36, s * 0.80), QPointF(s * 0.22, s * 0.66))
    elif name == "clients":
        p.drawEllipse(QRectF(s * 0.34, s * 0.18, s * 0.32, s * 0.32))
        arc = QPainterPath(QPointF(s * 0.18, s * 0.82))
        arc.cubicTo(QPointF(s * 0.22, s * 0.56), QPointF(s * 0.78, s * 0.56), QPointF(s * 0.82, s * 0.82))
        p.drawPath(arc)
    elif name == "gateway":
        p.drawRoundedRect(QRectF(s * 0.18, s * 0.22, s * 0.24, s * 0.56), 2, 2)
        p.drawRoundedRect(QRectF(s * 0.58, s * 0.22, s * 0.24, s * 0.56), 2, 2)
        p.drawLine(QPointF(s * 0.42, s * 0.40), QPointF(s * 0.58, s * 0.40))
        p.drawLine(QPointF(s * 0.42, s * 0.60), QPointF(s * 0.58, s * 0.60))
    elif name == "tasks":
        p.drawRoundedRect(QRectF(s * 0.22, s * 0.18, s * 0.56, s * 0.64), 2, 2)
        p.drawLine(QPointF(s * 0.35, s * 0.40), QPointF(s * 0.65, s * 0.40))
        p.drawLine(QPointF(s * 0.35, s * 0.58), QPointF(s * 0.57, s * 0.58))
    elif name == "servers":
        p.drawRoundedRect(QRectF(s * 0.18, s * 0.20, s * 0.64, s * 0.24), 2, 2)
        p.drawRoundedRect(QRectF(s * 0.18, s * 0.56, s * 0.64, s * 0.24), 2, 2)
        p.drawPoint(QPointF(s * 0.30, s * 0.32))
        p.drawPoint(QPointF(s * 0.30, s * 0.68))
    elif name == "workspaces":
        path = QPainterPath(QPointF(s * 0.16, s * 0.26))
        path.lineTo(QPointF(s * 0.40, s * 0.26))
        path.lineTo(QPointF(s * 0.48, s * 0.36))
        path.lineTo(QPointF(s * 0.84, s * 0.36))
        path.lineTo(QPointF(s * 0.84, s * 0.78))
        path.lineTo(QPointF(s * 0.16, s * 0.78))
        path.closeSubpath()
        p.drawPath(path)
    elif name in ("devices", "monitor"):
        p.drawRoundedRect(QRectF(s * 0.16, s * 0.22, s * 0.68, s * 0.46), 2, 2)
        p.drawLine(QPointF(s * 0.36, s * 0.80), QPointF(s * 0.64, s * 0.80))
        p.drawLine(QPointF(s * 0.50, s * 0.68), QPointF(s * 0.50, s * 0.80))
    elif name == "extensions":
        p.drawRoundedRect(QRectF(s * 0.20, s * 0.20, s * 0.26, s * 0.26), 2, 2)
        p.drawRoundedRect(QRectF(s * 0.54, s * 0.20, s * 0.26, s * 0.26), 2, 2)
        p.drawRoundedRect(QRectF(s * 0.20, s * 0.54, s * 0.26, s * 0.26), 2, 2)
        p.drawRoundedRect(QRectF(s * 0.54, s * 0.54, s * 0.26, s * 0.26), 2, 2)
    elif name == "automation":
        # Crisp lightning bolt matching reference image
        path = QPainterPath(QPointF(s * 0.54, s * 0.14))
        path.lineTo(QPointF(s * 0.24, s * 0.54))
        path.lineTo(QPointF(s * 0.48, s * 0.54))
        path.lineTo(QPointF(s * 0.42, s * 0.86))
        path.lineTo(QPointF(s * 0.76, s * 0.46))
        path.lineTo(QPointF(s * 0.52, s * 0.46))
        path.closeSubpath()
        p.drawPath(path)
    elif name in ("security", "shield"):
        path = QPainterPath(QPointF(s * 0.50, s * 0.16))
        path.lineTo(QPointF(s * 0.80, s * 0.28))
        path.lineTo(QPointF(s * 0.78, s * 0.56))
        path.cubicTo(QPointF(s * 0.74, s * 0.72), QPointF(s * 0.58, s * 0.80), QPointF(s * 0.50, s * 0.84))
        path.cubicTo(QPointF(s * 0.42, s * 0.80), QPointF(s * 0.26, s * 0.72), QPointF(s * 0.22, s * 0.56))
        path.lineTo(QPointF(s * 0.20, s * 0.28))
        path.closeSubpath()
        p.drawPath(path)
    elif name in ("logs", "terminal"):
        p.drawRoundedRect(QRectF(s * 0.20, s * 0.16, s * 0.60, s * 0.68), 2, 2)
        p.drawLine(QPointF(s * 0.34, s * 0.36), QPointF(s * 0.66, s * 0.36))
        p.drawLine(QPointF(s * 0.34, s * 0.52), QPointF(s * 0.66, s * 0.52))
        p.drawLine(QPointF(s * 0.34, s * 0.68), QPointF(s * 0.54, s * 0.68))
    elif name == "settings":
        # Crisp gear with 8 subtle teeth
        cx, cy = s * 0.50, s * 0.50
        p.drawEllipse(QRectF(s * 0.38, s * 0.38, s * 0.24, s * 0.24))
        p.drawEllipse(QRectF(s * 0.24, s * 0.24, s * 0.52, s * 0.52))
        for i in range(8):
            angle = math.radians(i * 45.0)
            p.drawLine(
                QPointF(cx + math.cos(angle) * s * 0.28, cy + math.sin(angle) * s * 0.28),
                QPointF(cx + math.cos(angle) * s * 0.38, cy + math.sin(angle) * s * 0.38),
            )
    elif name == "search":
        p.drawEllipse(QRectF(s * 0.18, s * 0.18, s * 0.46, s * 0.46))
        p.drawLine(QPointF(s * 0.58, s * 0.58), QPointF(s * 0.82, s * 0.82))
    elif name == "sidebar":
        p.drawRoundedRect(QRectF(s * 0.16, s * 0.20, s * 0.68, s * 0.60), 2, 2)
        p.drawLine(QPointF(s * 0.38, s * 0.20), QPointF(s * 0.38, s * 0.80))
    elif name == "sun":
        p.drawEllipse(QRectF(s * 0.32, s * 0.32, s * 0.36, s * 0.36))
        for x1, y1, x2, y2 in (
            (0.50, 0.12, 0.50, 0.22),
            (0.50, 0.78, 0.50, 0.88),
            (0.12, 0.50, 0.22, 0.50),
            (0.78, 0.50, 0.88, 0.50),
        ):
            p.drawLine(QPointF(s * x1, s * y1), QPointF(s * x2, s * y2))
    elif name == "moon":
        path = QPainterPath(QPointF(s * 0.64, s * 0.22))
        path.cubicTo(QPointF(s * 0.42, s * 0.24), QPointF(s * 0.28, s * 0.46), QPointF(s * 0.38, s * 0.66))
        path.cubicTo(QPointF(s * 0.46, s * 0.80), QPointF(s * 0.68, s * 0.82), QPointF(s * 0.78, s * 0.68))
        path.cubicTo(QPointF(s * 0.60, s * 0.68), QPointF(s * 0.50, s * 0.46), QPointF(s * 0.64, s * 0.22))
        p.drawPath(path)
    elif name == "warning":
        path = QPainterPath(QPointF(s * 0.50, s * 0.18))
        path.lineTo(QPointF(s * 0.84, s * 0.80))
        path.lineTo(QPointF(s * 0.16, s * 0.80))
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(s * 0.50, s * 0.42), QPointF(s * 0.50, s * 0.60))
        p.drawPoint(QPointF(s * 0.50, s * 0.70))
    elif name == "close":
        p.drawLine(QPointF(s * 0.26, s * 0.26), QPointF(s * 0.74, s * 0.74))
        p.drawLine(QPointF(s * 0.74, s * 0.26), QPointF(s * 0.26, s * 0.74))
    elif name == "check":
        p.drawLine(QPointF(s * 0.20, s * 0.54), QPointF(s * 0.42, s * 0.74))
        p.drawLine(QPointF(s * 0.42, s * 0.74), QPointF(s * 0.80, s * 0.28))
    elif name == "refresh":
        p.drawArc(QRectF(s * 0.20, s * 0.20, s * 0.60, s * 0.60), 30 * 16, 280 * 16)
        p.drawLine(QPointF(s * 0.72, s * 0.20), QPointF(s * 0.78, s * 0.38))
    elif name == "play":
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(fill)
        poly = QPolygonF([
            QPointF(s * 0.28, s * 0.20),
            QPointF(s * 0.80, s * 0.50),
            QPointF(s * 0.28, s * 0.80),
        ])
        p.drawPolygon(poly)
    elif name == "pause":
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(fill)
        p.drawRoundedRect(QRectF(s * 0.28, s * 0.22, s * 0.16, s * 0.56), 1.5, 1.5)
        p.drawRoundedRect(QRectF(s * 0.56, s * 0.22, s * 0.16, s * 0.56), 1.5, 1.5)
    elif name == "send":
        path = QPainterPath(QPointF(s * 0.16, s * 0.48))
        path.lineTo(QPointF(s * 0.84, s * 0.18))
        path.lineTo(QPointF(s * 0.56, s * 0.84))
        path.lineTo(QPointF(s * 0.46, s * 0.54))
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(s * 0.84, s * 0.18), QPointF(s * 0.46, s * 0.54))
    elif name == "stop":
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(fill)
        p.drawRoundedRect(QRectF(s * 0.24, s * 0.24, s * 0.52, s * 0.52), 2.0, 2.0)
    elif name == "chevron-right":
        p.drawLine(QPointF(s * 0.38, s * 0.24), QPointF(s * 0.64, s * 0.50))
        p.drawLine(QPointF(s * 0.64, s * 0.50), QPointF(s * 0.38, s * 0.76))
    elif name == "copy":
        p.drawRoundedRect(QRectF(s * 0.34, s * 0.34, s * 0.46, s * 0.48), 2, 2)
        path = QPainterPath(QPointF(s * 0.64, s * 0.34))
        path.lineTo(QPointF(s * 0.64, s * 0.20))
        path.lineTo(QPointF(s * 0.20, s * 0.20))
        path.lineTo(QPointF(s * 0.20, s * 0.66))
        path.lineTo(QPointF(s * 0.34, s * 0.66))
        p.drawPath(path)
    elif name == "more":
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(fill)
        r = max(1.3, s * 0.085)
        for cx in (0.24, 0.50, 0.76):
            p.drawEllipse(QPointF(s * cx, s * 0.50), r, r)
    elif name == "edit":
        path = QPainterPath(QPointF(s * 0.22, s * 0.78))
        path.lineTo(QPointF(s * 0.28, s * 0.56))
        path.lineTo(QPointF(s * 0.68, s * 0.16))
        path.lineTo(QPointF(s * 0.84, s * 0.32))
        path.lineTo(QPointF(s * 0.44, s * 0.72))
        path.closeSubpath()
        p.drawPath(path)
    elif name == "trash":
        p.drawLine(QPointF(s * 0.20, s * 0.30), QPointF(s * 0.80, s * 0.30))
        p.drawLine(QPointF(s * 0.38, s * 0.30), QPointF(s * 0.38, s * 0.20))
        p.drawLine(QPointF(s * 0.62, s * 0.30), QPointF(s * 0.62, s * 0.20))
        p.drawLine(QPointF(s * 0.38, s * 0.20), QPointF(s * 0.62, s * 0.20))
        p.drawRoundedRect(QRectF(s * 0.28, s * 0.30, s * 0.44, s * 0.52), 1.8, 1.8)
        p.drawLine(QPointF(s * 0.42, s * 0.42), QPointF(s * 0.42, s * 0.70))
        p.drawLine(QPointF(s * 0.58, s * 0.42), QPointF(s * 0.58, s * 0.70))
    elif name == "info":
        p.drawEllipse(QRectF(s * 0.18, s * 0.18, s * 0.64, s * 0.64))
        p.drawLine(QPointF(s * 0.50, s * 0.44), QPointF(s * 0.50, s * 0.68))
        p.drawPoint(QPointF(s * 0.50, s * 0.32))
    elif name == "export":
        p.drawLine(QPointF(s * 0.50, s * 0.58), QPointF(s * 0.50, s * 0.18))
        p.drawLine(QPointF(s * 0.34, s * 0.34), QPointF(s * 0.50, s * 0.18))
        p.drawLine(QPointF(s * 0.66, s * 0.34), QPointF(s * 0.50, s * 0.18))
        path = QPainterPath(QPointF(s * 0.20, s * 0.62))
        path.lineTo(QPointF(s * 0.20, s * 0.80))
        path.lineTo(QPointF(s * 0.80, s * 0.80))
        path.lineTo(QPointF(s * 0.80, s * 0.62))
        p.drawPath(path)
    elif name == "import":
        p.drawLine(QPointF(s * 0.50, s * 0.18), QPointF(s * 0.50, s * 0.60))
        p.drawLine(QPointF(s * 0.34, s * 0.44), QPointF(s * 0.50, s * 0.60))
        p.drawLine(QPointF(s * 0.66, s * 0.44), QPointF(s * 0.50, s * 0.60))
        path = QPainterPath(QPointF(s * 0.20, s * 0.62))
        path.lineTo(QPointF(s * 0.20, s * 0.80))
        path.lineTo(QPointF(s * 0.80, s * 0.80))
        path.lineTo(QPointF(s * 0.80, s * 0.62))
        p.drawPath(path)
    elif name == "power":
        p.drawArc(QRectF(s * 0.22, s * 0.24, s * 0.56, s * 0.56), 125 * 16, 290 * 16)
        p.drawLine(QPointF(s * 0.50, s * 0.16), QPointF(s * 0.50, s * 0.48))
    elif name == "plus":
        p.drawLine(QPointF(s * 0.50, s * 0.20), QPointF(s * 0.50, s * 0.80))
        p.drawLine(QPointF(s * 0.20, s * 0.50), QPointF(s * 0.80, s * 0.50))
    elif name == "folder":
        path = QPainterPath(QPointF(s * 0.16, s * 0.28))
        path.lineTo(QPointF(s * 0.42, s * 0.28))
        path.lineTo(QPointF(s * 0.50, s * 0.38))
        path.lineTo(QPointF(s * 0.84, s * 0.38))
        path.lineTo(QPointF(s * 0.84, s * 0.78))
        path.lineTo(QPointF(s * 0.16, s * 0.78))
        path.closeSubpath()
        p.drawPath(path)
    elif name == "eye":
        path = QPainterPath(QPointF(s * 0.14, s * 0.50))
        path.cubicTo(QPointF(s * 0.30, s * 0.24), QPointF(s * 0.70, s * 0.24), QPointF(s * 0.86, s * 0.50))
        path.cubicTo(QPointF(s * 0.70, s * 0.76), QPointF(s * 0.30, s * 0.76), QPointF(s * 0.14, s * 0.50))
        p.drawPath(path)
        p.drawEllipse(QRectF(s * 0.40, s * 0.40, s * 0.20, s * 0.20))
    elif name == "eye_off":
        path = QPainterPath(QPointF(s * 0.14, s * 0.50))
        path.cubicTo(QPointF(s * 0.30, s * 0.24), QPointF(s * 0.70, s * 0.24), QPointF(s * 0.86, s * 0.50))
        path.cubicTo(QPointF(s * 0.70, s * 0.76), QPointF(s * 0.30, s * 0.76), QPointF(s * 0.14, s * 0.50))
        p.drawPath(path)
        p.drawEllipse(QRectF(s * 0.40, s * 0.40, s * 0.20, s * 0.20))
        p.drawLine(QPointF(s * 0.18, s * 0.82), QPointF(s * 0.82, s * 0.18))
    elif name == "zip":
        doc = QPainterPath(QPointF(s * 0.26, s * 0.14))
        doc.lineTo(QPointF(s * 0.62, s * 0.14))
        doc.lineTo(QPointF(s * 0.78, s * 0.30))
        doc.lineTo(QPointF(s * 0.78, s * 0.86))
        doc.lineTo(QPointF(s * 0.26, s * 0.86))
        doc.closeSubpath()
        p.drawPath(doc)
        p.drawLine(QPointF(s * 0.62, s * 0.14), QPointF(s * 0.62, s * 0.30))
        p.drawLine(QPointF(s * 0.62, s * 0.30), QPointF(s * 0.78, s * 0.30))
        for zy in (0.28, 0.40, 0.52):
            p.drawLine(QPointF(s * 0.44, s * zy), QPointF(s * 0.52, s * zy))
            p.drawLine(QPointF(s * 0.52, s * (zy + 0.06)), QPointF(s * 0.60, s * (zy + 0.06)))
        p.drawRoundedRect(QRectF(s * 0.44, s * 0.64, s * 0.16, s * 0.14), 1.5, 1.5)
    elif name == "chevron-down":
        p.drawLine(QPointF(s * 0.24, s * 0.38), QPointF(s * 0.50, s * 0.64))
        p.drawLine(QPointF(s * 0.50, s * 0.64), QPointF(s * 0.76, s * 0.38))
    elif name == "clipboard":
        p.drawRoundedRect(QRectF(s * 0.24, s * 0.22, s * 0.52, s * 0.64), 2, 2)
        p.drawRoundedRect(QRectF(s * 0.38, s * 0.14, s * 0.24, s * 0.14), 1.5, 1.5)
    elif name == "code":
        p.drawLine(QPointF(s * 0.34, s * 0.30), QPointF(s * 0.16, s * 0.50))
        p.drawLine(QPointF(s * 0.16, s * 0.50), QPointF(s * 0.34, s * 0.70))
        p.drawLine(QPointF(s * 0.66, s * 0.30), QPointF(s * 0.84, s * 0.50))
        p.drawLine(QPointF(s * 0.84, s * 0.50), QPointF(s * 0.66, s * 0.70))
        p.drawLine(QPointF(s * 0.56, s * 0.24), QPointF(s * 0.44, s * 0.76))
    elif name == "format":
        p.drawLine(QPointF(s * 0.20, s * 0.28), QPointF(s * 0.80, s * 0.28))
        p.drawLine(QPointF(s * 0.32, s * 0.50), QPointF(s * 0.80, s * 0.50))
        p.drawLine(QPointF(s * 0.20, s * 0.72), QPointF(s * 0.68, s * 0.72))
    elif name == "check_circle":
        p.drawEllipse(QRectF(s * 0.16, s * 0.16, s * 0.68, s * 0.68))
        p.drawLine(QPointF(s * 0.34, s * 0.52), QPointF(s * 0.46, s * 0.64))
        p.drawLine(QPointF(s * 0.46, s * 0.64), QPointF(s * 0.68, s * 0.38))
    elif name == "shield_alert":
        path = QPainterPath(QPointF(s * 0.50, s * 0.16))
        path.lineTo(QPointF(s * 0.80, s * 0.28))
        path.lineTo(QPointF(s * 0.78, s * 0.56))
        path.cubicTo(QPointF(s * 0.74, s * 0.72), QPointF(s * 0.58, s * 0.80), QPointF(s * 0.50, s * 0.84))
        path.cubicTo(QPointF(s * 0.42, s * 0.80), QPointF(s * 0.26, s * 0.72), QPointF(s * 0.22, s * 0.56))
        path.lineTo(QPointF(s * 0.20, s * 0.28))
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(s * 0.50, s * 0.36), QPointF(s * 0.50, s * 0.56))
        p.drawPoint(QPointF(s * 0.50, s * 0.66))
    elif name == "shield_check":
        path = QPainterPath(QPointF(s * 0.50, s * 0.16))
        path.lineTo(QPointF(s * 0.80, s * 0.28))
        path.lineTo(QPointF(s * 0.78, s * 0.56))
        path.cubicTo(QPointF(s * 0.74, s * 0.72), QPointF(s * 0.58, s * 0.80), QPointF(s * 0.50, s * 0.84))
        path.cubicTo(QPointF(s * 0.42, s * 0.80), QPointF(s * 0.26, s * 0.72), QPointF(s * 0.22, s * 0.56))
        path.lineTo(QPointF(s * 0.20, s * 0.28))
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(s * 0.36, s * 0.52), QPointF(s * 0.46, s * 0.62))
        p.drawLine(QPointF(s * 0.46, s * 0.62), QPointF(s * 0.66, s * 0.40))
    elif name in ("pin", "pin_off"):
        path = QPainterPath(QPointF(s * 0.34, s * 0.18))
        path.lineTo(QPointF(s * 0.66, s * 0.18))
        path.lineTo(QPointF(s * 0.62, s * 0.44))
        path.lineTo(QPointF(s * 0.74, s * 0.56))
        path.lineTo(QPointF(s * 0.26, s * 0.56))
        path.lineTo(QPointF(s * 0.38, s * 0.44))
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(s * 0.50, s * 0.56), QPointF(s * 0.50, s * 0.84))
        if name == "pin_off":
            p.drawLine(QPointF(s * 0.20, s * 0.80), QPointF(s * 0.80, s * 0.20))
    elif name == "activity":
        path = QPainterPath(QPointF(s * 0.14, s * 0.52))
        path.lineTo(QPointF(s * 0.32, s * 0.52))
        path.lineTo(QPointF(s * 0.42, s * 0.22))
        path.lineTo(QPointF(s * 0.58, s * 0.78))
        path.lineTo(QPointF(s * 0.68, s * 0.52))
        path.lineTo(QPointF(s * 0.86, s * 0.52))
        p.drawPath(path)
    elif name == "island":
        p.drawRoundedRect(QRectF(s * 0.14, s * 0.32, s * 0.72, s * 0.36), s * 0.18, s * 0.18)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(fill)
        p.drawEllipse(QPointF(s * 0.32, s * 0.50), s * 0.06, s * 0.06)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawLine(QPointF(s * 0.46, s * 0.50), QPointF(s * 0.70, s * 0.50))
    elif name == "chevron-left":
        p.drawLine(QPointF(s * 0.62, s * 0.24), QPointF(s * 0.36, s * 0.50))
        p.drawLine(QPointF(s * 0.36, s * 0.50), QPointF(s * 0.62, s * 0.76))
    elif name == "chevron-up":
        p.drawLine(QPointF(s * 0.24, s * 0.62), QPointF(s * 0.50, s * 0.36))
        p.drawLine(QPointF(s * 0.50, s * 0.36), QPointF(s * 0.76, s * 0.62))
    elif name == "bot":
        p.drawRoundedRect(QRectF(s * 0.20, s * 0.30, s * 0.60, s * 0.48), 3, 3)
        p.drawLine(QPointF(s * 0.50, s * 0.16), QPointF(s * 0.50, s * 0.30))
        p.drawPoint(QPointF(s * 0.38, s * 0.52))
        p.drawPoint(QPointF(s * 0.62, s * 0.52))
        p.drawLine(QPointF(s * 0.38, s * 0.64), QPointF(s * 0.62, s * 0.64))
    elif name in ("puzzle", "key"):
        p.drawRoundedRect(QRectF(s * 0.22, s * 0.22, s * 0.56, s * 0.56), 2.5, 2.5)
        p.drawEllipse(QRectF(s * 0.42, s * 0.42, s * 0.16, s * 0.16))
    else:
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(fill)
        p.drawEllipse(QRectF(s * 0.34, s * 0.34, s * 0.32, s * 0.32))


@lru_cache(maxsize=512)
def vector_icon(name: str, color: str, size: int = 16) -> QIcon:
    """Create a crisp 1x/2x vector icon using QPainter."""
    icon = QIcon()
    for scale in (1, 2):
        px = size * scale
        pm = QPixmap(px, px)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        qcolor = QColor(color)
        pen = QPen(qcolor, 1.5 * scale)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        path = PATHS.get(ALIASES.get(name, name))
        if path is not None:
            svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
                   f'<path d="{path}" stroke="{qcolor.name()}" fill="none" stroke-width="1.65" '
                   'stroke-linecap="round" stroke-linejoin="round"/></svg>')
            QSvgRenderer(QByteArray(svg.encode("ascii"))).render(p, QRectF(0, 0, px, px))
        else:
            _draw_vector_glyph(p, name, float(px), pen, qcolor)
        p.end()
        pm.setDevicePixelRatio(float(scale))
        icon.addPixmap(pm)
    return icon


def write_ico(target: Path) -> None:
    """Write multi-resolution .ico for PyInstaller and Inno Setup."""
    frames: list[tuple[int, bytes]] = []
    for size in _ICO_SIZES:
        data = QByteArray()
        buffer = QBuffer(data)
        buffer.open(QIODevice.OpenModeFlag.WriteOnly)
        _render(size, None).toImage().save(buffer, "PNG")
        buffer.close()
        frames.append((size, bytes(data)))

    header = struct.pack("<HHH", 0, 1, len(frames))
    offset = len(header) + 16 * len(frames)
    entries, blobs = b"", b""
    for size, png in frames:
        dim = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset)
        blobs += png
        offset += len(png)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(header + entries + blobs)
