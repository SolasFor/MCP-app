"""ThemeManager (Dark / Light / System) and QSS styling in minimalist graphite desktop style."""
from __future__ import annotations

import hashlib
import os
import re
import sys
from functools import lru_cache
from pathlib import Path
from string import Template

from PyQt6.QtCore import QEvent, QObject, QPointF, QRect, QRectF, Qt, pyqtSignal
from PyQt6.QtGui import (
    QBrush, QColor, QFont, QFontDatabase, QGradient, QGuiApplication, QImage, QLinearGradient, QPainter, QPalette, QPen,
    QRadialGradient,
)
from PyQt6.QtWidgets import QApplication, QDialog, QLabel, QMenu, QStyleFactory, QWidget

from app.config import (
    DEFAULT_UI_FONT_SIZE,
    MAX_UI_FONT_SIZE,
    MIN_UI_FONT_SIZE,
    sanitize_font_family,
    sanitize_font_style,
)
from app.ui import tokens as tok
from app.ui.i18n import tr

THEME_SYSTEM = "system"
THEME_DARK = "dark"
THEME_LIGHT = "light"
THEME_MODES = (THEME_SYSTEM, THEME_DARK, THEME_LIGHT)

# Dynamic active color tokens synced on every theme switch.
BG = tok.DARK_TOKENS.bg
SIDEBAR = tok.DARK_TOKENS.sidebar
SURFACE = tok.DARK_TOKENS.surface
ELEVATED = tok.DARK_TOKENS.elevated
CONTROL = tok.DARK_TOKENS.control
CONTROL_HOVER = tok.DARK_TOKENS.control_hover
CONTROL_PRESSED = tok.DARK_TOKENS.control_pressed
ACTIVE = tok.DARK_TOKENS.active
INPUT = tok.DARK_TOKENS.input
HAIRLINE = tok.DARK_TOKENS.hairline
BORDER = tok.DARK_TOKENS.border
BORDER_STRONG = tok.DARK_TOKENS.border_strong
TEXT_STRONG = tok.DARK_TOKENS.text_strong
TEXT = tok.DARK_TOKENS.text
TEXT_MUTED = tok.DARK_TOKENS.text_muted
TEXT_FAINT = tok.DARK_TOKENS.text_faint
ACCENT = tok.DARK_TOKENS.accent
ACCENT_HOVER = tok.DARK_TOKENS.accent_hover
ACCENT_STRONG = tok.DARK_TOKENS.accent_strong
ACCENT_PRESSED = tok.DARK_TOKENS.accent_pressed
ACCENT_TEXT = tok.DARK_TOKENS.accent_text
ACCENT_SOFT_BG = tok.DARK_TOKENS.accent_soft_bg
ACCENT_SOFT_BORDER = tok.DARK_TOKENS.accent_soft_border
BTN_EMPHASIS = tok.DARK_TOKENS.btn_emphasis
BTN_EMPHASIS_HOVER = tok.DARK_TOKENS.btn_emphasis_hover
BTN_EMPHASIS_PRESSED = tok.DARK_TOKENS.btn_emphasis_pressed
BTN_EMPHASIS_BORDER = tok.DARK_TOKENS.btn_emphasis_border
BTN_EMPHASIS_TEXT = tok.DARK_TOKENS.btn_emphasis_text
LINK = tok.DARK_TOKENS.link
REFERENCE_BLUE = "#98B5D9"
OK = tok.DARK_TOKENS.ok
OK_SOFT_BG = tok.DARK_TOKENS.ok_soft_bg
OK_SOFT_BORDER = tok.DARK_TOKENS.ok_soft_border
WARN = tok.DARK_TOKENS.warn
WARN_SOFT_BG = tok.DARK_TOKENS.warn_soft_bg
WARN_SOFT_BORDER = tok.DARK_TOKENS.warn_soft_border
ERR = tok.DARK_TOKENS.err
ERR_SOFT_BG = tok.DARK_TOKENS.err_soft_bg
ERR_SOFT_BORDER = tok.DARK_TOKENS.err_soft_border
IDLE = tok.DARK_TOKENS.idle

SUCCESS = OK
WARNING = WARN
ERROR = ERR

PENDING = {"starting", "degraded", "stopping"}
SERIF_FAMILIES = list(tok.SANS_FAMILIES)
SANS_FAMILIES = list(tok.SANS_FAMILIES)
FONT_SERIF = tok.FONT_UI
FONT_UI = tok.FONT_UI
FONT_MONO = tok.FONT_MONO

OVERALL: dict[str, tuple[str, str]] = {}
SERVICE: dict[str, tuple[str, str]] = {}
LOG_SOURCES: dict[str, tuple[str, str]] = {}


def _sync_globals(active: tok.ThemeTokens) -> None:
    global BG, SIDEBAR, SURFACE, ELEVATED, CONTROL, CONTROL_HOVER, CONTROL_PRESSED, ACTIVE, INPUT
    global HAIRLINE, BORDER, BORDER_STRONG, TEXT_STRONG, TEXT, TEXT_MUTED, TEXT_FAINT
    global ACCENT, ACCENT_HOVER, ACCENT_STRONG, ACCENT_PRESSED, ACCENT_TEXT
    global ACCENT_SOFT_BG, ACCENT_SOFT_BORDER
    global BTN_EMPHASIS, BTN_EMPHASIS_HOVER, BTN_EMPHASIS_PRESSED, BTN_EMPHASIS_BORDER, BTN_EMPHASIS_TEXT
    global LINK, OK, OK_SOFT_BG, OK_SOFT_BORDER, WARN, WARN_SOFT_BG, WARN_SOFT_BORDER
    global ERR, ERR_SOFT_BG, ERR_SOFT_BORDER, IDLE, SUCCESS, WARNING, ERROR
    global OVERALL, SERVICE, LOG_SOURCES, REFERENCE_BLUE

    BG = active.bg
    SIDEBAR = active.sidebar
    SURFACE = active.surface
    ELEVATED = active.elevated
    CONTROL = active.control
    CONTROL_HOVER = active.control_hover
    CONTROL_PRESSED = active.control_pressed
    ACTIVE = active.active
    INPUT = active.input
    HAIRLINE = active.hairline
    BORDER = active.border
    BORDER_STRONG = active.border_strong
    TEXT_STRONG = active.text_strong
    TEXT = active.text
    TEXT_MUTED = active.text_muted
    TEXT_FAINT = active.text_faint
    ACCENT = active.accent
    ACCENT_HOVER = active.accent_hover
    ACCENT_STRONG = active.accent_strong
    ACCENT_PRESSED = active.accent_pressed
    ACCENT_TEXT = active.accent_text
    ACCENT_SOFT_BG = active.accent_soft_bg
    ACCENT_SOFT_BORDER = active.accent_soft_border
    BTN_EMPHASIS = active.btn_emphasis
    BTN_EMPHASIS_HOVER = active.btn_emphasis_hover
    BTN_EMPHASIS_PRESSED = active.btn_emphasis_pressed
    BTN_EMPHASIS_BORDER = active.btn_emphasis_border
    BTN_EMPHASIS_TEXT = active.btn_emphasis_text
    LINK = active.link
    REFERENCE_BLUE = active.link if active.forced_colors else ("#98B5D9" if active.name == "dark" else "#315C91")
    OK = active.ok
    OK_SOFT_BG = active.ok_soft_bg
    OK_SOFT_BORDER = active.ok_soft_border
    WARN = active.warn
    WARN_SOFT_BG = active.warn_soft_bg
    WARN_SOFT_BORDER = active.warn_soft_border
    ERR = active.err
    ERR_SOFT_BG = active.err_soft_bg
    ERR_SOFT_BORDER = active.err_soft_border
    IDLE = active.idle
    SUCCESS = OK
    WARNING = WARN
    ERROR = ERR

    OVERALL = {
        "stopped": (tr("status.overall.stopped"), IDLE),
        "starting": (tr("status.overall.starting"), WARN),
        "running": (tr("status.overall.running"), OK),
        "degraded": (tr("status.overall.degraded"), WARN),
        "stopping": (tr("status.overall.stopping"), WARN),
        "error": (tr("status.overall.error"), ERR),
    }
    SERVICE = {
        "stopped": (tr("status.service.stopped"), IDLE),
        "starting": (tr("status.service.starting"), WARN),
        "running": (tr("status.service.running"), OK),
        "stopping": (tr("status.service.stopping"), WARN),
        "failed": (tr("status.service.failed"), ERR),
    }
    LOG_SOURCES = {
        "server": ("backend", TEXT_STRONG),
        "backend": ("backend", TEXT_STRONG),
        "tunnel": ("tunnel", OK),
        "app": ("app", TEXT_MUTED),
        "oauth": ("oauth", TEXT_STRONG),
        "proxy": ("proxy", TEXT_MUTED),
        "computer_use": ("desktop", WARN),
        "gateway": ("gateway", TEXT_STRONG),
        "tasks": ("tasks", TEXT),
        "servers": ("servers", TEXT),
        "workspaces": ("work", TEXT),
        "extensions": ("ext", TEXT_STRONG),
        "ssh": ("ssh", WARN),
        "automation": ("auto", OK),
        "errors": ("errors", ERR),
        "crash": ("crash", ERR),
    }


_sync_globals(tok.DARK_TOKENS)


def animations_enabled() -> bool:
    """Return True only when OS reduced-motion is off and platform is interactive."""
    if QApplication.platformName() in ("offscreen", "minimal"):
        return False
    if sys.platform == "win32":
        try:
            import ctypes

            enabled = ctypes.c_int(1)
            # SPI_GETCLIENTAREAANIMATION = 0x1042
            if ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(enabled), 0):
                return bool(enabled.value)
        except (AttributeError, OSError):
            pass
    return True


def overall_label_color(state: str) -> tuple[str, str]:
    color = {
        "stopped": IDLE,
        "starting": WARN,
        "running": OK,
        "degraded": WARN,
        "stopping": WARN,
        "error": ERR,
    }.get(state, IDLE)
    return tr(f"status.overall.{state}"), color


def service_label_color(state: str) -> tuple[str, str]:
    color = {
        "stopped": IDLE,
        "starting": WARN,
        "running": OK,
        "stopping": WARN,
        "failed": ERR,
    }.get(state, IDLE)
    return tr(f"status.service.{state}"), color


def detect_system_theme() -> str:
    """Detect Windows/Qt system theme preference (`dark` or `light`)."""
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            ) as key:
                value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
                return THEME_LIGHT if int(value) == 1 else THEME_DARK
        except OSError:
            pass
    app = QGuiApplication.instance()
    if app is not None:
        try:
            scheme = app.styleHints().colorScheme()
            if scheme == Qt.ColorScheme.Light:
                return THEME_LIGHT
            if scheme == Qt.ColorScheme.Dark:
                return THEME_DARK
        except AttributeError:
            pass
    return THEME_DARK


def _windows_contrast_colors() -> dict[str, str] | None:
    """Read only the active Win32 contrast colours (never change OS preferences)."""
    if sys.platform != "win32" or os.environ.get("QT_QPA_PLATFORM") in ("offscreen", "minimal"):
        return None
    import ctypes
    from ctypes import wintypes

    class HighContrast(ctypes.Structure):
        _fields_ = [("size", wintypes.UINT), ("flags", wintypes.DWORD), ("scheme", wintypes.LPWSTR)]

    try:
        api = ctypes.windll.user32
        data = HighContrast()
        data.size = ctypes.sizeof(data)
        if not api.SystemParametersInfoW(0x0042, data.size, ctypes.byref(data), 0) or not (data.flags & 1):
            return None
        roles = {"window": 5, "text": 8, "control": 15, "control_text": 18,
                 "highlight": 13, "highlight_text": 14, "disabled": 17, "link": 26}
        colors = {}
        for name, index in roles.items():
            color = int(api.GetSysColor(index))
            colors[name] = f"#{color & 255:02x}{color >> 8 & 255:02x}{color >> 16 & 255:02x}"
        return colors
    except (AttributeError, OSError):
        return None


def resolve_tokens(mode: str) -> tuple[str, tok.ThemeTokens]:
    if colors := _windows_contrast_colors():
        active = tok.system_contrast_tokens(colors)
        return active.name, active
    resolved = detect_system_theme() if mode == THEME_SYSTEM else (
        THEME_LIGHT if mode == THEME_LIGHT else THEME_DARK
    )
    return resolved, (tok.LIGHT_TOKENS if resolved == THEME_LIGHT else tok.DARK_TOKENS)


@lru_cache(maxsize=8)
def _workspace_brush(stops: tuple[str, str, str]) -> QBrush:
    if stops[0] == stops[1] == stops[2]:
        return QBrush(QColor(stops[0]))
    gradient = QLinearGradient(0.0, 0.0, 1.0, 1.0)
    gradient.setCoordinateMode(QGradient.CoordinateMode.ObjectBoundingMode)
    for at, color in zip((0.0, 0.55, 1.0), stops, strict=True):
        gradient.setColorAt(at, QColor(color))
    return QBrush(gradient)


def workspace_brush(active: tok.ThemeTokens | None = None) -> QBrush:
    """Paint once per top-level window. Never restart the gradient inside a scroll viewport."""
    return QBrush(_workspace_brush((active or manager().tokens).workspace_stops))


@lru_cache(maxsize=4)
def _workspace_bloom(mode: str) -> QBrush:
    """A feathered pool of light behind the toolbar, not one gradient per panel."""
    glow = QRadialGradient(0.5, 0.0, 0.48)
    glow.setCoordinateMode(QGradient.CoordinateMode.ObjectBoundingMode)
    glow.setColorAt(0.0, QColor(76, 201, 240, 20 if mode == THEME_DARK else 24))
    glow.setColorAt(1.0, QColor(76, 201, 240, 0))
    return QBrush(glow)


def island_edge_brush(start: QPointF, end: QPointF) -> QBrush:
    """One directional accent for selection and data, never for an error or warning."""
    active = manager().tokens
    if active.forced_colors:
        return QBrush(QColor(active.text_strong))
    gradient = QLinearGradient(start, end)
    for position, color in zip((0.0, 0.52, 1.0), active.island_edge, strict=True):
        gradient.setColorAt(position, QColor(color))
    return QBrush(gradient)


def paint_workspace(painter: QPainter, rect: QRect) -> None:
    """Always use the full window rectangle, even for a partial repaint."""
    current = manager().tokens
    painter.fillRect(rect, workspace_brush(current))
    if not current.forced_colors:
        painter.fillRect(rect, _workspace_bloom(current.name))


# All profiles include the same scrollbar rules. Keep the 14+ logical-pixel
# hit area. Inset only the handle: a padding clip squares off its rounded ends.
_SHARED_SCROLL_QSS = """
QScrollBar:vertical { background: transparent; width: $SCROLL_EXTENT; margin: 2px 0; }
QScrollBar:horizontal { background: transparent; height: $SCROLL_EXTENT; margin: 0 2px; }
QScrollBar::handle:vertical { background: $SCROLL_THUMB; border: none;
    margin: 3px; border-radius: 4px; min-height: $SCROLL_THUMB_MIN; }
QScrollBar::handle:horizontal { background: $SCROLL_THUMB; border: none;
    margin: 3px; border-radius: 4px; min-width: $SCROLL_THUMB_MIN; }
QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover,
QScrollBar::handle:vertical:pressed, QScrollBar::handle:horizontal:pressed { background: $SCROLL_THUMB_HOVER; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: none; }
"""


def _scrollbar_values(current: tok.ThemeTokens) -> dict[str, str]:
    mgr = manager()
    return {
        "SCROLL_THUMB": current.scroll_thumb,
        "SCROLL_THUMB_HOVER": current.scroll_thumb_hover,
        "SCROLL_EXTENT": f"{tok.SCROLLBAR_EXTENT + max(0, mgr.font_size_delta // 2)}px",
        "SCROLL_THUMB_MIN": f"{tok.SCROLLBAR_THUMB_MIN}px",
    }


def scrollbar_stylesheet(active: tok.ThemeTokens | None = None) -> str:
    """Shared scrollbar rules for lightweight overlays without loading the full window style."""
    return Template(_SHARED_SCROLL_QSS).substitute(_scrollbar_values(active or manager().tokens))


_COMBO_POPUP_QSS = """
QComboBox QAbstractItemView {
    background: $ELEVATED;
    color: $TEXT_STRONG;
    border: 1px solid $BORDER_STRONG;
    selection-background-color: $ACTIVE;
    selection-color: $SELECTION_TEXT;
}
QComboBox QAbstractItemView::item:selected { background: $ACTIVE; color: $SELECTION_TEXT; }
QComboBox QAbstractItemView::item:disabled { color: $DISABLED_TEXT; }
QComboBox#ThemeCombo:disabled { color: $DISABLED_TEXT; border-color: $HAIRLINE; }
"""


_NAV_QSS = """
QPushButton#Nav {
    background: transparent;
    border: 2px solid transparent;
    border-radius: $RADIUS_CONTROL;
    padding: 0 7px;
    min-height: 30px;
    text-align: left;
    color: $TEXT_MUTED;
    font-weight: 500;
    font-size: 13px;
}
QPushButton#Nav:hover { background: $CONTROL; color: $TEXT_STRONG; }
QPushButton#Nav:checked { background: $ACTIVE; color: $SELECTION_TEXT; font-weight: $FONT_SECTION_WEIGHT; }
QPushButton#Nav:pressed { background: $CONTROL_PRESSED; color: $CONTROL_TEXT; }
QPushButton#Nav:focus { border-color: $FOCUS_RING; }
QPushButton#Nav[collapsed="true"] { padding: 0; text-align: center; }
"""


def _build_qss() -> Template:
    return Template("""
* { outline: none; }
QWidget { color: $TEXT; font-family: $FONT_UI; font-weight: $FONT_UI_WEIGHT; font-style: $FONT_UI_STYLE; font-size: $SIZE_BODY; }
QMainWindow, QDialog, QWidget#Canvas { background: $BG; }
QScrollArea#Page, QScrollArea#Page > QWidget, QScrollArea#Page > QWidget > QWidget {
    background: $BG;
    border: none;
}
QWidget#Canvas[workspaceBackdrop="true"], QScrollArea#Page[workspaceBackdrop="true"],
QScrollArea#Page[workspaceBackdrop="true"] > QWidget, QScrollArea#Page[workspaceBackdrop="true"] > QWidget > QWidget,
QScrollArea#NavScroll, QScrollArea#NavScroll > QWidget, QScrollArea#NavScroll > QWidget > QWidget {
    background: transparent;
    border: none;
}

/* ---------- sidebar & utility topbar ---------- */
QFrame#Sidebar {
    background: transparent;
    border: none;
    border-right: 1px solid $HAIRLINE;
}
QFrame#TopBar { background: transparent; border: none; }
QFrame#ReferenceFooter { background: transparent; border-top: 1px solid $HAIRLINE; }
QFrame#ReferenceFooter QLabel { color: $TEXT_MUTED; font-size: 10px; }
QLabel#TopBarBrand { color: $TEXT_STRONG; font-size: 12px; }
QPushButton#DesktopIndicator { background: $WORKSPACE_INSET; border: 1px solid $WORKSPACE_OUTLINE; border-radius: $RADIUS_MD; padding: 3px 7px; min-height: 0; color: $TEXT_MUTED; font-size: 11px; }
QPushButton#DesktopIndicator[desktopState="active"], QPushButton#DesktopIndicator[desktopState="blocked"] { color: $ERR; border-color: $ERR; }
QPushButton#DesktopIndicator[desktopState="control"] { color: $WARN; }
QPushButton#DesktopIndicator[desktopState="view"] { color: $OK; }
QPushButton#DesktopIndicator:hover { background: $CONTROL; border-color: $BORDER; }
QPushButton#DesktopIndicator:focus { border: 2px solid $FOCUS_RING; padding: 2px 6px; }
QWidget#ReferenceCategories { border-right: 1px solid $HAIRLINE; }
""" + _NAV_QSS + """
QPushButton#ExtNavChild {
    background: transparent;
    border: none;
    border-radius: $RADIUS_SM;
    padding: 4px 8px 4px 26px;
    min-height: 28px;
    text-align: left;
    color: $TEXT_MUTED;
    font-weight: 400;
    font-size: 12px;
}
QPushButton#ExtNavChild:hover { background: $CONTROL; color: $TEXT_STRONG; }
QPushButton#ExtNavChild:pressed { background: $CONTROL_PRESSED; }
QPushButton#ExtNavChild:focus { border: 2px solid $FOCUS_RING; }
QPushButton#ExtNavChild:checked { background: $ACTIVE; color: $SELECTION_TEXT; font-weight: $FONT_SECTION_WEIGHT; }
QPushButton#ExtNavExpand {
    background: transparent;
    border: none;
    border-radius: $RADIUS_SM;
    padding: 0;
    min-width: 22px;
    max-width: 22px;
    min-height: 22px;
    max-height: 22px;
}
QPushButton#ExtNavExpand:hover { background: $CONTROL; }
QPushButton#ExtNavExpand:focus { border: 2px solid $FOCUS_RING; }
QFrame#SidebarFooter {
    background: transparent;
    border: none;
}
QPushButton#SettingsCategory {
    text-align: left;
    padding: 7px 10px;
    min-height: 22px;
    background: transparent;
    border: 1px solid transparent;
    border-radius: $RADIUS_CONTROL;
    color: $TEXT_MUTED;
}
QPushButton#SettingsCategory:checked { background: $ACTIVE; color: $SELECTION_TEXT; font-weight: $FONT_SECTION_WEIGHT; }
QPushButton#SettingsCategory:hover:!checked { background: $CONTROL_HOVER; color: $CONTROL_TEXT; }
QPushButton#SettingsCategory:focus { border: 2px solid $FOCUS_RING; }
QLabel#NavGroup { color: $TEXT_FAINT; font-size: 10px; font-weight: $FONT_EMPHASIS_WEIGHT; }
QLabel#SidebarStatus {
    color: $TEXT_MUTED;
    font-size: 12px;
    font-weight: 400;
}

/* Reference layout surfaces: actual native widgets, not embedded HTML. */
QWidget#ReferencePageHeader { border-bottom: 1px solid $HAIRLINE; }
QFrame#ReferenceInspector, QWidget#ReferenceSection {
    background: $WORKSPACE_PANEL; border: 1px solid $WORKSPACE_OUTLINE; border-radius: $RADIUS_CARD;
}
QFrame#ReferenceInspector[flatPanel="true"], QWidget#ReferenceSection[flatPanel="true"] {
    background: transparent; border: none; border-radius: 0;
}
QFrame#ReferenceToolbar, QFrame#ConnectionPanel { background: transparent; border: none; }
QPushButton#ReferenceQuickLink {
    background: transparent; border: none; border-bottom: 1px solid $HAIRLINE;
    color: $TEXT; text-align: left; padding: 10px 0; border-radius: 0;
}
QPushButton#ReferenceQuickLink:hover { background: $CONTROL; }
QPushButton#ReferenceQuickLink:focus { border: 2px solid $FOCUS_RING; border-radius: $RADIUS_SM; }
QLabel#ReferenceHeroIcon { background: $ACTIVE; border-radius: 17px; }
QLabel#ReferenceMetricValue { font-size: 25px; font-weight: $FONT_TITLE_WEIGHT; color: $TEXT_STRONG; }
QLabel#ReferenceEmptyChart { color: $TEXT_MUTED; border-top: 1px solid $HAIRLINE; border-bottom: 1px solid $HAIRLINE; }
QPushButton#ReferenceFilterButton { background: $CONTROL; border: 1px solid $BORDER; border-radius: $RADIUS_CONTROL; padding: 0 10px; color: $TEXT_MUTED; font-size: 11px; }
QPushButton#ReferenceFilterButton:focus { border: 2px solid $FOCUS_RING; }
QWidget#ReferenceFilterStrip { border-bottom: 1px solid $HAIRLINE; }
QPushButton#ReferenceFilterTab {
    background: transparent;
    border: none;
    border-bottom: 2px solid transparent;
    border-top-left-radius: $RADIUS_SM;
    border-top-right-radius: $RADIUS_SM;
    border-bottom-left-radius: 0;
    border-bottom-right-radius: 0;
    padding: 8px 6px;
    color: $TEXT_MUTED;
    font-size: 12px;
}
QPushButton#ReferenceFilterTab:hover { background: $CONTROL_HOVER; color: $CONTROL_TEXT; }
QPushButton#ReferenceFilterTab:checked { border-bottom-color: $TAB_MARK; color: $TEXT_STRONG; font-weight: $FONT_SECTION_WEIGHT; }
QPushButton#ReferenceFilterTab:focus { background: $ACTIVE; color: $SELECTION_TEXT; border-bottom-color: $FOCUS_RING; }
QLabel#ReferenceAvatar { background: $ACTIVE; border-radius: 7px; }
QPushButton#ReferenceInspectorMenu { border: 1px solid transparent; background: transparent; padding: 0; border-radius: $RADIUS_SM; }
QPushButton#ReferenceInspectorMenu:hover { background: $CONTROL_HOVER; border-color: $BORDER; }
QPushButton#ReferenceInspectorMenu:focus { border: 2px solid $FOCUS_RING; border-radius: $RADIUS_SM; }
QLabel#ReferenceInspectorTitle { font-size: 16px; font-weight: $FONT_SECTION_WEIGHT; color: $TEXT_STRONG; }
QLabel#ReferenceValue { font-size: 12.5px; color: $TEXT; }
QWidget#ReferenceKV { border-bottom: 1px solid $HAIRLINE; }
QFrame#ReferenceInspector QTabWidget::pane { padding-top: 8px; }
QDialog#ReferenceConfirmation, QDialog#ReferenceModal { background: $SURFACE; }
QDialog#ReferenceModal QPushButton { border-radius: $RADIUS_CONTROL; }
QDialog#ReferenceModal QGroupBox { margin-top: 12px; padding: 10px 8px 8px; }
QLabel#ReferenceDialogIcon { background: $ACTIVE; border-radius: $RADIUS_MD; }
QLabel#ReferenceDialogHeadline { font-size: 16px; font-weight: $FONT_SECTION_WEIGHT; color: $TEXT_STRONG; }
QLabel#ReferenceDialogMessage { font-size: 13px; color: $TEXT; }
QLabel#ReferenceCompactHeading { font-size: 12px; font-weight: $FONT_SECTION_WEIGHT; color: $TEXT_STRONG; border-top: 1px solid $HAIRLINE; padding-top: 4px; }
QLabel#ReferenceCompactCallout { font-size: 11px; color: $TEXT_MUTED; background: $WORKSPACE_INSET; border: 1px solid $HAIRLINE; border-left: 2px solid $BORDER_STRONG; border-radius: $RADIUS_SM; padding: 5px 8px; }
QLabel#ReferenceDetailHeading { font-size: 13px; font-weight: $FONT_SECTION_WEIGHT; color: $TEXT_STRONG; border-top: 1px solid $HAIRLINE; padding-top: 15px; }
QLabel#ReferenceToolName { font-family: $FONT_MONO; font-weight: $FONT_MONO_WEIGHT; font-style: $FONT_MONO_STYLE; font-size: 12px; color: $TEXT_STRONG; }
QLabel#ReferenceDetailText { font-size: 11.5px; color: $TEXT_MUTED; }
QLabel#ReferenceWorkspaceCode { background: $INPUT; border: 1px solid $HAIRLINE; border-radius: $RADIUS_CONTROL; padding: 12px; font-family: $FONT_MONO; font-weight: $FONT_MONO_WEIGHT; font-style: $FONT_MONO_STYLE; font-size: 11.5px; color: $TEXT_MUTED; min-height: 38px; }
QLabel#ReferenceDetailCode { background: $INPUT; border: 1px solid $HAIRLINE; border-radius: $RADIUS_CONTROL; padding: 12px; font-family: $FONT_MONO; font-weight: $FONT_MONO_WEIGHT; font-style: $FONT_MONO_STYLE; font-size: 11.5px; color: $TEXT_MUTED; min-height: 70px; }
QLabel#ReferenceRecordCount { font-size: 11px; color: $TEXT_MUTED; padding: 0 2px; }
QFrame#ReferenceInspector QTabBar::tab { padding: 8px 4px; margin-right: 8px; font-size: 12px; font-weight: $FONT_UI_WEIGHT; min-width: 0; }
QFrame#ReferenceInspector QTabBar::tab:selected { font-weight: $FONT_SECTION_WEIGHT; }
QScrollArea#ReferenceOverview, QScrollArea#ReferenceOverview > QWidget, QScrollArea#ReferenceOverview > QWidget > QWidget { background: transparent; border: none; }
QTableWidget[referenceCompact="true"] QHeaderView::section { font-weight: $FONT_UI_WEIGHT; }
/* ---------- typography ---------- */
QLabel#PageTitle {
    color: $TEXT_STRONG;
    font-size: $SIZE_TITLE;
    font-weight: $FONT_TITLE_WEIGHT;
}
QLabel#PageLead { color: $TEXT_MUTED; font-size: 12px; }
QLabel#SectionTitle { color: $TEXT_STRONG; font-size: $SIZE_SECTION; font-weight: $FONT_SECTION_WEIGHT; }
QLabel#HeroStatusTitle { color: $TEXT_STRONG; font-size: 19px; font-weight: $FONT_TITLE_WEIGHT; }
QLabel#FieldLabel { color: $TEXT; font-size: 12px; font-weight: $FONT_SECTION_WEIGHT; }
QLabel#SettingTitle { color: $TEXT; font-size: 13px; font-weight: $FONT_SECTION_WEIGHT; }
QLabel#Hint { color: $TEXT_MUTED; font-size: 12px; }
QLabel#Caption { color: $TEXT_FAINT; font-size: $SIZE_CAPTION; }
QLabel#Error { color: $ERR; font-size: 12px; font-weight: $FONT_EMPHASIS_WEIGHT; }
QLabel#Mono { font-family: $FONT_MONO; font-weight: $FONT_MONO_WEIGHT; font-style: $FONT_MONO_STYLE; font-size: $SIZE_MONO; color: $TEXT_STRONG; }
QLabel#ServiceName { color: $TEXT; font-weight: $FONT_EMPHASIS_WEIGHT; font-size: 13px; }
QLabel#ServiceDetail { color: $TEXT_MUTED; font-size: 12px; font-family: $FONT_MONO; font-weight: $FONT_MONO_WEIGHT; font-style: $FONT_MONO_STYLE; }
QLabel#ServiceState { color: $TEXT; font-size: 12px; font-weight: $FONT_EMPHASIS_WEIGHT; }

/* ---------- badges & pills ---------- */
QLabel#Badge {
    background: $ERR_SOFT_BG;
    color: $ERR;
    border: 1px solid $ERR_SOFT_BORDER;
    border-radius: $RADIUS_SM;
    padding: 1px 6px;
    font-size: 11px;
    font-weight: 600;
}
QLabel#Pill {
    background: $CONTROL;
    color: $TEXT_MUTED;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_SM;
    padding: 2px 7px;
    font-size: 11px;
    font-weight: 500;
}
QLabel#Pill[variant="accent"] {
    background: $ACCENT_SOFT_BG;
    color: $ACCENT;
    border-color: $ACCENT_SOFT_BORDER;
}
QLabel#Pill[variant="ok"] {
    background: $OK_SOFT_BG;
    color: $OK;
    border-color: $OK_SOFT_BORDER;
}
QLabel#Pill[variant="warn"] {
    background: $WARN_SOFT_BG;
    color: $WARN;
    border-color: $WARN_SOFT_BORDER;
}
QLabel#Pill[variant="err"] {
    background: $ERR_SOFT_BG;
    color: $ERR;
    border-color: $ERR_SOFT_BORDER;
}

/* Status labels are paired with a small marker, not a row of filled badges. */
QLabel#Pill[connectionStatus="true"], QLabel#Pill[securityStatus="true"] {
    background: transparent;
    border: none;
    border-radius: 0;
    padding: 1px 5px;
    color: $TEXT_STRONG;
    font-weight: $FONT_SECTION_WEIGHT;
}
QLabel#Pill[securityStatus="true"][variant="warn"] { border-left: 2px solid $WARN; }
QLabel#Pill[securityStatus="true"][variant="err"] { border-left: 2px solid $ERR; }
QToolButton#SecuritySummary {
    background: transparent;
    color: $TEXT;
    border: 1px solid transparent;
    border-radius: $RADIUS_SM;
    padding: 4px 6px;
    min-height: 18px;
}
QToolButton#SecuritySummary:hover { background: $CONTROL_HOVER; }
QToolButton#SecuritySummary:pressed { background: $CONTROL_PRESSED; }
QToolButton#SecuritySummary:focus { border: 2px solid $FOCUS_RING; padding: 3px 5px; }

/* ---------- surfaces, cards, copy field & banners ---------- */
QFrame#LogToolbar {
    background: $SURFACE;
    border: 1px solid $HAIRLINE;
    border-radius: $RADIUS_MD;
}
QFrame#ProviderRow { background: transparent; border: 1px solid transparent; border-bottom: 1px solid $HAIRLINE; border-radius: $RADIUS_CONTROL; }
QFrame#ProviderRow:hover { background: $CONTROL; }
QFrame#ProviderRow[selected="true"] { background: $ACTIVE; border: 1px solid $BORDER; }
QFrame#ProviderRow:focus { border: 2px solid $FOCUS_RING; }
QFrame#ProviderRow[selected="true"] QLabel#ProviderName,
QFrame#ProviderRow[selected="true"] QLabel#Hint { color: $SELECTION_TEXT; }
QLabel#ProviderName { color: $TEXT_STRONG; font-size: 13px; font-weight: 600; }
QLabel#ReferenceCallout { background: $WORKSPACE_INSET; border: 1px solid $HAIRLINE; border-left: 2px solid $BORDER_STRONG; border-radius: $RADIUS_CONTROL; padding: 8px 11px; color: $TEXT_MUTED; font-size: 11.5px; }
QLabel#ProviderStatus { background: transparent; border: none; color: $OK; font-size: 11px; padding: 0; }
QLabel#LogCount { background: transparent; border: none; color: $TEXT_MUTED; font-size: 12px; padding: 0; }
QLabel#LogCount[variant="err"] { color: $ERR; }
QLineEdit#OwnerTokenInput, QLineEdit#LogFilterInput, QComboBox#LogFilterCombo {
    background: $SURFACE;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_CONTROL;
    color: $TEXT;
    font-size: 12px;
    padding: 4px 7px;
}
QLineEdit#LogFilterInput { font-family: $FONT_UI; }
QLineEdit#OwnerTokenInput:focus, QLineEdit#LogFilterInput:focus, QComboBox#LogFilterCombo:focus {
    border: 2px solid $FOCUS_RING;
}
QPushButton#OwnerTokenIcon, QPushButton#LogAction, QPushButton#LogClearAction {
    background: transparent;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_SM;
    color: $TEXT;
    font-size: 12px;
    padding: 2px 5px;
    min-height: 0;
    min-width: 0;
}
QPushButton#LogClearAction { color: $ERR; }
QPushButton#OwnerTokenIcon:hover, QPushButton#LogAction:hover, QPushButton#LogClearAction:hover {
    background: $CONTROL_HOVER;
    border-color: $BORDER_STRONG;
}
QPushButton#OwnerTokenIcon:focus, QPushButton#LogAction:focus, QPushButton#LogClearAction:focus,
QPushButton#ProviderMenu:focus, QPushButton#ProviderSelect:focus { border: 2px solid $FOCUS_RING; }
QPushButton#ManagementAction, QPushButton#ManagementPrimary {
    background: $CONTROL;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_CONTROL;
    color: $TEXT;
    font-size: 13px;
    padding: 4px 11px;
    min-height: 0;
    min-width: 0;
}
QPushButton#ManagementPrimary { color: $CONTROL_TEXT; border-color: $BORDER; background: $CONTROL; font-weight: 600; }
QPushButton#ManagementAction:hover, QPushButton#ManagementPrimary:hover { background: $CONTROL_HOVER; border-color: $BORDER_STRONG; }
QPushButton#ManagementAction:focus, QPushButton#ManagementPrimary:focus { border: 2px solid $FOCUS_RING; }
QPushButton#ManagementAction:disabled, QPushButton#ManagementPrimary:disabled { color: $DISABLED_TEXT; border-color: $HAIRLINE; background: transparent; }
QPushButton#ProviderSelect { background: transparent; border: 1px solid $TEXT_MUTED; border-radius: 7px; padding: 0; min-width: 0; min-height: 0; }
QPushButton#ProviderSelect:checked { background: $TEXT_STRONG; border: 4px solid $CONTROL; }
QPushButton#ProviderSelect:focus { border: 2px solid $FOCUS_RING; }
QPushButton#ProviderMenu {
    background: transparent;
    border: 1px solid transparent;
    border-radius: $RADIUS_SM;
    min-height: 0px;
    min-width: 0px;
    padding: 0px;
    font-size: 17px;
}
QPushButton#ProviderMenu:hover { background: $CONTROL; border-color: $BORDER; }
QPushButton#ProviderMenu::menu-indicator { image: none; width: 0px; }
QFrame#Card {
    background: $WORKSPACE_PANEL;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_CARD;
}
QFrame#Card[statusSurface="true"] {
    background: $HERO_FILL;
    border-radius: $RADIUS_LG;
    border-color: $ACCENT_SOFT_BORDER;
}
QFrame#Card[flatPanel="true"] {
    background: transparent;
    border: none;
    border-radius: 0;
}
QFrame#HomeKpiRow, QFrame#HomeExtWidgetStrip {
    background: $WORKSPACE_PANEL;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_CARD;
}
QWidget#HomeMetricTile {
    background: transparent;
    border: none;
}
QLabel#HomeMetricLabel {
    color: $TEXT_MUTED;
    font-size: 12px;
    font-weight: $FONT_SECTION_WEIGHT;
}
QFrame#Elevated {
    background: $ELEVATED;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_CARD;
}
QFrame#CopyField {
    background: $INPUT;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_CONTROL;
}
QLineEdit#CopyFieldInput {
    background: transparent;
    border: none;
    color: $TEXT_STRONG;
    font-family: $FONT_MONO;
    font-weight: $FONT_MONO_WEIGHT;
    font-style: $FONT_MONO_STYLE;
    font-size: 13px;
    padding: 0 4px;
    selection-background-color: $ACCENT_STRONG;
    selection-color: $ACCENT_TEXT;
}
QLineEdit#CopyFieldInput:focus { border-bottom: 2px solid $FOCUS_RING; }
QPushButton#CopyFieldBtn {
    background: $CONTROL;
    color: $TEXT_STRONG;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_SM;
    padding: 4px 12px;
    min-height: 20px;
    font-size: 12px;
    font-weight: 500;
}
QPushButton#CopyFieldBtn:hover {
    background: $CONTROL_HOVER;
    border-color: $BORDER_STRONG;
}
QPushButton#CopyFieldBtn:pressed {
    background: $CONTROL_PRESSED;
}
QPushButton#CopyFieldBtn:focus {
    border: 2px solid $FOCUS_RING;
}
QPushButton#CopyFieldBtn:disabled {
    color: $DISABLED_TEXT;
    background: $SURFACE;
    border-color: $HAIRLINE;
}
QFrame#EmptyState { background: transparent; border: none; }
QLabel#EmptyStateIcon {
    background: $HERO_FILL;
    border: 1px solid $ACCENT_SOFT_BORDER;
    border-radius: 20px;
}
QFrame#ErrorBanner {
    background: $ERR_SOFT_BG;
    border: 1px solid $ERR_SOFT_BORDER;
    border-radius: $RADIUS_MD;
}
QFrame#Toast {
    background: $ELEVATED;
    border: 1px solid $BORDER_STRONG;
    border-radius: $RADIUS_CARD;
}
QLabel#ToastTitle {
    color: $TEXT_STRONG;
    font-size: 12.5px;
    font-weight: $FONT_SECTION_WEIGHT;
}
QLabel#ToastDesc {
    color: $TEXT_MUTED;
    font-size: 11.5px;
}
QPushButton#ToastActionBtn {
    background: $CONTROL;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_SM;
    color: $LINK;
    font-size: 11px;
    font-weight: $FONT_EMPHASIS_WEIGHT;
    padding: 2px 8px;
    min-height: 20px;
}
QPushButton#ToastActionBtn:hover {
    background: $CONTROL_HOVER;
    border-color: $BORDER_STRONG;
    color: $TEXT_STRONG;
}
QPushButton#ToastCloseBtn {
    background: transparent;
    border: 1px solid transparent;
    border-radius: $RADIUS_SM;
    padding: 0;
    min-width: 20px;
    max-width: 20px;
    min-height: 20px;
    max-height: 20px;
}
QPushButton#ToastCloseBtn:hover {
    background: $CONTROL;
    border-color: $HAIRLINE;
}
QFrame#PaletteCard {
    background: $WORKSPACE_PANEL;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_CARD;
}
QFrame#Divider {
    background: $HAIRLINE;
    border: none;
    max-height: 1px;
    min-height: 1px;
}

/* ---------- buttons ---------- */
QPushButton {
    background: $CONTROL;
    color: $CONTROL_TEXT;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_CONTROL;
    padding: 5px 12px;
    min-height: 20px;
    font-weight: 500;
    font-size: 12px;
}
QPushButton:hover {
    background: $CONTROL_HOVER;
    border-color: $BORDER_STRONG;
}
QPushButton:pressed { background: $CONTROL_PRESSED; }
QPushButton:focus { border: 2px solid $FOCUS_RING; }
QPushButton:disabled {
    color: $DISABLED_TEXT;
    background: $SURFACE;
    border-color: $HAIRLINE;
}

/* Primary button: reserved exclusively for main server Start/Stop action */
QPushButton#Primary {
    background: $TEXT_STRONG;
    color: $BG;
    border: 1px solid $TEXT_STRONG;
    border-radius: $RADIUS_CARD;
    padding: 6px 16px;
    min-height: 20px;
    font-size: 13px;
    font-weight: 600;
}
QPushButton#Primary:hover { background: $TEXT; border-color: $TEXT; }
QPushButton#Primary:pressed { background: $TEXT_MUTED; border-color: $TEXT_MUTED; }
QPushButton#Primary:focus {
    border: 2px solid $FOCUS_RING;
}
QPushButton#Primary:disabled {
    background: $CONTROL;
    border-color: $HAIRLINE;
    color: $DISABLED_TEXT;
}

/* A running server has an ordinary Stop action; the emergency action stays distinct. */
QPushButton#Primary[running="true"]:enabled {
    background: $CONTROL;
    color: $CONTROL_TEXT;
    border-color: $BORDER_STRONG;
}
QPushButton#Primary[running="true"]:enabled:hover { background: $CONTROL_HOVER; }
QPushButton#Primary[running="true"]:enabled:pressed { background: $CONTROL_PRESSED; }
QPushButton#Primary[running="true"]:enabled:focus { border-color: $FOCUS_RING; }

/* Accent button: crisp neutral high-emphasis for Save/Add/Confirm actions */
QPushButton#Accent {
    background: $BTN_EMPHASIS;
    color: $BTN_EMPHASIS_TEXT;
    border: 1px solid $BTN_EMPHASIS_BORDER;
    border-radius: $RADIUS_CONTROL;
    padding: 5px 13px;
    font-weight: 600;
}
QPushButton#Accent:hover {
    background: $BTN_EMPHASIS_HOVER;
    border-color: $BORDER_STRONG;
}
QPushButton#Accent:pressed {
    background: $BTN_EMPHASIS_PRESSED;
}
QPushButton#Accent:focus {
    border: 2px solid $FOCUS_RING;
}
QPushButton#Accent:disabled {
    background: $SURFACE;
    border-color: $HAIRLINE;
    color: $DISABLED_TEXT;
}

QPushButton#Danger {
    background: $CONTROL;
    color: $ERR;
    border: 1px solid $BORDER_STRONG;
    border-radius: $RADIUS_CONTROL;
    padding: 5px 12px;
    font-weight: 500;
}
QPushButton#Danger:hover { background: $CONTROL_HOVER; }
QPushButton#Danger:pressed { background: $WORKSPACE_INSET; }
QPushButton#Danger:focus { border: 2px solid $FOCUS_RING; }
QPushButton#Danger:disabled {
    background: $SURFACE;
    border-color: $HAIRLINE;
    color: $DISABLED_TEXT;
}

/* Persistent stop controls use their own action icon. Emergency/destructive actions keep red text. */
QPushButton#Danger[serviceStop="true"]:enabled, QPushButton#Danger[securityStop="true"]:enabled {
    color: $CONTROL_TEXT;
    background: $CONTROL;
    border: 1px solid $BORDER_STRONG;
    padding: 3px 9px;
    font-weight: $FONT_SECTION_WEIGHT;
}
QPushButton#Danger[serviceStop="true"]:enabled:hover,
QPushButton#Danger[securityStop="true"]:enabled:hover { background: $CONTROL_HOVER; }
QPushButton#Danger[serviceStop="true"]:enabled:pressed,
QPushButton#Danger[securityStop="true"]:enabled:pressed { background: $CONTROL_PRESSED; }
QPushButton#Danger[serviceStop="true"]:enabled:focus,
QPushButton#Danger[securityStop="true"]:enabled:focus { border: 2px solid $FOCUS_RING; }

QPushButton#Ghost {
    background: transparent;
    border: 1px solid transparent;
    border-radius: $RADIUS_CONTROL;
    color: $TEXT_MUTED;
    padding: 5px 9px;
}
QPushButton#Ghost:hover {
    color: $TEXT_STRONG;
    background: $CONTROL;
}
QPushButton#Ghost:pressed {
    background: $CONTROL_PRESSED;
}
QPushButton#Ghost:focus {
    border: 2px solid $FOCUS_RING;
}
QPushButton#Ghost:disabled {
    color: $DISABLED_TEXT;
    background: transparent;
}

QPushButton#SidebarCollapse { background: transparent; border: 1px solid transparent; border-radius: $RADIUS_SM; padding: 0; min-width: 33px; max-width: 33px; min-height: 26px; max-height: 26px; }
QPushButton#SidebarCollapse:hover { background: $CONTROL; border-color: $HAIRLINE; }
QPushButton#SidebarCollapse:pressed { background: $CONTROL_PRESSED; }
QPushButton#SidebarCollapse:focus { border: 2px solid $FOCUS_RING; }
QPushButton#IconBtn {
    background: transparent;
    border: 1px solid transparent;
    border-radius: $RADIUS_SM;
    padding: 3px;
    min-height: 20px;
}
QPushButton#IconBtn:hover {
    background: $CONTROL;
    border-color: $HAIRLINE;
}
QPushButton#IconBtn:pressed {
    background: $CONTROL_PRESSED;
}
QPushButton#IconBtn:focus {
    border: 2px solid $FOCUS_RING;
}

QPushButton#Link {
    background: transparent;
    border: none;
    color: $LINK;
    padding: 2px 0;
    min-height: 18px;
    font-weight: 500;
    text-align: left;
}
QPushButton#Link:hover {
    text-decoration: underline;
}
QPushButton#Link:focus {
    border-bottom: 2px solid $FOCUS_RING;
    color: $TEXT_STRONG;
    text-decoration: underline;
}

QPushButton#SubtleLink {
    background: transparent;
    border: 1px solid transparent;
    border-radius: $RADIUS_SM;
    color: $TEXT_MUTED;
    padding: 4px 6px;
    min-height: 20px;
    font-size: 12px;
    font-weight: 400;
    text-align: left;
}
QPushButton#SubtleLink:hover {
    color: $TEXT_STRONG;
    background: $CONTROL;
}
QPushButton#SubtleLink:pressed {
    background: $CONTROL_PRESSED;
}
QPushButton#SubtleLink:focus {
    border: 2px solid $FOCUS_RING;
}

QFrame#SegmentGroup {
    background: $INPUT;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_CONTROL;
}
QPushButton#Segment {
    background: transparent;
    border: 1px solid transparent;
    border-radius: $RADIUS_SM;
    padding: 4px 12px;
    min-height: 18px;
    color: $TEXT_MUTED;
    font-weight: 500;
}
QPushButton#Segment:hover { color: $TEXT_STRONG; }
QPushButton#Segment:checked {
    background: $ACTIVE;
    border-color: $BORDER;
    color: $SELECTION_TEXT;
    font-weight: 500;
}

QPushButton#FilterPill {
    background: transparent;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_CONTROL;
    padding: 4px 12px;
    min-height: 20px;
    color: $TEXT_MUTED;
    font-size: 12px;
    font-weight: 500;
}
QPushButton#FilterPill:hover {
    background: $CONTROL;
    color: $TEXT_STRONG;
}
QPushButton#FilterPill:checked {
    background: $ACTIVE;
    border-color: $BORDER_STRONG;
    color: $SELECTION_TEXT;
}

/* ---------- inputs, spinboxes & combos ---------- */
QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox, QDoubleSpinBox {
    background: $INPUT;
    color: $TEXT_STRONG;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_CONTROL;
    padding: 5px 10px;
    min-height: 20px;
    font-size: 12px;
    selection-background-color: $ACCENT_STRONG;
    selection-color: $ACCENT_TEXT;
}
QLineEdit { font-family: $FONT_UI; }
QLineEdit#OwnerTokenInput, QLineEdit[fontRole="mono"] {
    font-family: $FONT_MONO; font-weight: $FONT_MONO_WEIGHT; font-style: $FONT_MONO_STYLE;
}
QLineEdit#UiInput { font-family: $FONT_UI; font-size: 13px; }
QLineEdit:hover, QTextEdit:hover, QPlainTextEdit:hover, QSpinBox:hover, QDoubleSpinBox:hover {
    border-color: $BORDER_STRONG;
}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus {
    border: 2px solid $FOCUS_RING;
}
QLineEdit:read-only, QTextEdit[readOnly="true"], QPlainTextEdit[readOnly="true"] { color: $TEXT_MUTED; }
QLineEdit:read-only:hover, QTextEdit[readOnly="true"]:hover, QPlainTextEdit[readOnly="true"]:hover {
    border-color: $BORDER;
}
QTextEdit[readOnly="true"]:focus, QPlainTextEdit[readOnly="true"]:focus {
    border: 2px solid $FOCUS_RING;
}
QPlainTextEdit#Log:hover, QTextEdit#Log:hover {
    border-color: $HAIRLINE;
}
QPlainTextEdit#GatewayImportPreview { font-family: $FONT_MONO; font-weight: $FONT_MONO_WEIGHT; font-style: $FONT_MONO_STYLE; font-size: 12px; color: $TEXT_MUTED; min-height: 96px; }
QPlainTextEdit#ConsoleLog {
    font-family: $FONT_MONO;
    font-weight: $FONT_MONO_WEIGHT;
    font-style: $FONT_MONO_STYLE;
    font-size: 12px;
    color: $TEXT;
}
QLineEdit[invalid="true"], QLineEdit#OwnerTokenInput[invalid="true"] { border-color: $ERR; }
QLineEdit[invalid="true"]:focus, QLineEdit#OwnerTokenInput[invalid="true"]:focus {
    border: 2px solid $FOCUS_RING;
    border-bottom-color: $ERR;
}
QSpinBox::up-button, QSpinBox::down-button, QDoubleSpinBox::up-button, QDoubleSpinBox::down-button {
    width: 18px;
    border: none;
    background: transparent;
}

QComboBox {
    background: $INPUT;
    color: $TEXT_STRONG;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_CONTROL;
    padding: 5px 26px 5px 10px;
    min-height: 20px;
    font-size: 12px;
    font-weight: 500;
}
QComboBox:hover { border-color: $BORDER_STRONG; }
QComboBox:focus, QComboBox:on { border: 2px solid $FOCUS_RING; }
QComboBox:disabled { color: $DISABLED_TEXT; background: $SURFACE; border-color: $HAIRLINE; }
QComboBox::drop-down {
    subcontrol-origin: border;
    subcontrol-position: center right;
    width: 24px;
    border: none;
    background: transparent;
}
QComboBox#TableCombo {
    min-height: 0px;
    padding: 3px 26px 3px 9px;
    border-radius: $RADIUS_SM;
    font-size: 12px;
}
QComboBox#TableCombo::drop-down {
    width: 22px;
}
QPushButton#Ghost[overflow="true"], QPushButton#ManagementAction[overflow="true"] { padding: 0; }
QPushButton#RowMenuBtn {
    background: transparent;
    border: 1px solid transparent;
    border-radius: $RADIUS_SM;
    padding: 0;
    min-height: 22px;
    min-width: 24px;
}
QPushButton#RowMenuBtn:hover {
    background: $CONTROL;
    border-color: $BORDER;
}
QPushButton#RowMenuBtn:pressed {
    background: $CONTROL_PRESSED;
}
QComboBox::down-arrow {
    image: url("$CHEVRON_DOWN");
    width: 12px;
    height: 12px;
}
""" + _COMBO_POPUP_QSS + """

QComboBox#ThemeCombo {
    background: $WORKSPACE_INSET;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_CONTROL;
    padding: 3px 24px 3px 8px;
    min-height: 18px;
    font-size: 12px;
    font-weight: 500;
    color: $TEXT_MUTED;
}
QComboBox#ThemeCombo:hover {
    background: $CONTROL;
    border-color: $BORDER;
    color: $TEXT_STRONG;
}
QComboBox#ThemeCombo:focus {
    border: 2px solid $FOCUS_RING;
}
QComboBox#ThemeCombo::drop-down { width: 20px; }

/* ---------- tabs & splitters ---------- */
QTabWidget::pane {
    border: none;
    border-top: 1px solid $HAIRLINE;
    background: transparent;
    padding-top: 12px;
}
QTabBar::tab {
    background: transparent;
    color: $TEXT_MUTED;
    border: none;
    border-bottom: 2px solid transparent;
    padding: 6px 12px;
    margin-right: 4px;
    font-size: 13px;
    font-weight: 500;
}
QTabBar::tab:hover {
    color: $TEXT_STRONG;
}
QTabBar::tab:selected {
    color: $TEXT_STRONG;
    font-weight: 600;
    border-bottom: 2px solid $TAB_MARK;
}
QTabBar::tab:selected:focus {
    color: $TEXT_STRONG;
    border-bottom: 2px solid $FOCUS_RING;
}
QSplitter::handle {
    background: transparent;
}
QSplitter::handle:hover {
    background: $BORDER_STRONG;
}

/* ---------- tables & lists ---------- */
QTabWidget#ReferenceLogTabs::pane, QTabWidget#ReferenceHiddenCollectionTabs::pane { border: none; padding: 0; margin: 0; }
QTabWidget#ReferenceCollectionTabs QTabBar::tab { padding: 10px 3px; margin-right: 8px; font-size: 12px; font-weight: 400; min-width: 0; }
QTabWidget#ReferenceCollectionTabs QTabBar::tab:selected { font-weight: 600; }
QFrame#ReferenceLogPanel { background: $SURFACE; border: 1px solid $BORDER; border-radius: $RADIUS_MD; }
QFrame#ReferenceLogPanel QPlainTextEdit#Log { background: transparent; border: none; border-radius: 0; }
QWidget#ReferenceLogFooter { background: $INPUT; border-top: 1px solid $HAIRLINE; border-bottom-left-radius: $RADIUS_FOOT; border-bottom-right-radius: $RADIUS_FOOT; }
QPlainTextEdit#ReferenceLogDetail { background: transparent; border: none; padding: 0; font-family: $FONT_MONO; font-weight: $FONT_MONO_WEIGHT; font-style: $FONT_MONO_STYLE; font-size: 11.5px; }
QTableView#ReferenceLogTable {
    background: $SURFACE; border: 2px solid transparent; border-radius: $RADIUS_MD;
    color: $TEXT; selection-background-color: $ACTIVE; selection-color: $SELECTION_TEXT;
}
QTableView#ReferenceLogTable::item { padding: 6px 12px; border-bottom: 1px solid $HAIRLINE; }
QTableWidget {
    background: $WORKSPACE_PANEL;
    color: $TEXT;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_MD;
    padding: 1px;
    gridline-color: $HAIRLINE;
    selection-background-color: $ACTIVE;
    selection-color: $SELECTION_TEXT;
}
QTableWidget:focus, QTableView#ReferenceLogTable:focus {
    border: 2px solid $FOCUS_RING;
    padding: 0;
}
QTableWidget::item {
    padding: 5px 10px;
    border-bottom: 1px solid $HAIRLINE;
}
QTableWidget::item:selected {
    background: $ACTIVE;
    color: $SELECTION_TEXT;
}
/* A square child header must not cover the rounded frame's upper corners. */
QTableWidget QHeaderView { background: transparent; }
QTableWidget QHeaderView::section:first { border-top-left-radius: $RADIUS_CONTROL; }
QTableWidget QHeaderView::section:last { border-top-right-radius: $RADIUS_CONTROL; }
QTableWidget QHeaderView::section:only-one { border-top-left-radius: $RADIUS_CONTROL; border-top-right-radius: $RADIUS_CONTROL; }
QHeaderView::section {
    background: $WORKSPACE_INSET;
    color: $TEXT_MUTED;
    border: none;
    border-bottom: 1px solid $BORDER;
    padding: 6px 10px;
    font-size: 11px;
    font-weight: 600;
    text-align: left;
}
QListWidget, QTreeView {
    background: transparent;
    border: 2px solid transparent;
    border-radius: $RADIUS_MD;
    color: $TEXT;
}
QListWidget:focus, QTreeView:focus { border: 2px solid $FOCUS_RING; }
QListWidget::item {
    border-radius: $RADIUS_SM;
    padding: 7px 10px;
    margin: 1px 0;
}
QListWidget::item:hover { background: $CONTROL; }
QListWidget::item:selected {
    background: $ACTIVE;
    color: $SELECTION_TEXT;
}

/* ---------- toggles & checkboxes ---------- */
QCheckBox { spacing: 8px; padding: 3px 0; color: $TEXT; font-size: 13px; }
QCheckBox:disabled { color: $DISABLED_TEXT; }
QCheckBox::indicator { width: 32px; height: 18px; image: url("$TOGGLE_OFF"); }
QCheckBox::indicator:checked { image: url("$TOGGLE_ON"); }
QCheckBox::indicator:disabled { image: url("$TOGGLE_OFF_DISABLED"); }
QCheckBox::indicator:checked:disabled { image: url("$TOGGLE_ON_DISABLED"); }

/* ---------- extension permissions dialog ---------- */
QRadioButton#ExtModeRadio {
    spacing: 8px;
    padding: 2px 0;
    color: $TEXT_STRONG;
    font-size: 13px;
    font-weight: 500;
}
QRadioButton#ExtModeRadio:disabled { color: $DISABLED_TEXT; }
QRadioButton#ExtModeRadio::indicator {
    width: 16px;
    height: 16px;
    image: url("$EXT_RADIO_OFF");
}
QRadioButton#ExtModeRadio::indicator:checked { image: url("$EXT_RADIO_ON"); }
QRadioButton#ExtModeRadio::indicator:disabled { image: url("$EXT_RADIO_OFF_DISABLED"); }
QRadioButton#ExtModeRadio::indicator:checked:disabled { image: url("$EXT_RADIO_ON_DISABLED"); }
QRadioButton#ExtModeRadio:focus { color: $TEXT_STRONG; outline: none; }

QCheckBox#ExtCheckItem {
    spacing: 8px;
    padding: 3px 4px;
    border-radius: $RADIUS_SM;
    color: $TEXT_STRONG;
    font-size: 13px;
}
QCheckBox#ExtCheckItem:hover { background: $CONTROL; }
QCheckBox:focus, QRadioButton:focus { border: 2px solid $FOCUS_RING; border-radius: $RADIUS_SM; }
QCheckBox#ExtCheckItem:focus { border: 2px solid $FOCUS_RING; }
QCheckBox#ExtCheckItem:disabled { color: $DISABLED_TEXT; }
QCheckBox#ExtCheckItem::indicator {
    width: 16px;
    height: 16px;
    image: url("$EXT_CHECK_OFF");
}
QCheckBox#ExtCheckItem::indicator:checked { image: url("$EXT_CHECK_ON"); }
QCheckBox#ExtCheckItem::indicator:disabled { image: url("$EXT_CHECK_OFF_DISABLED"); }
QCheckBox#ExtCheckItem::indicator:checked:disabled { image: url("$EXT_CHECK_ON_DISABLED"); }

QFrame#ExtDivider {
    background: $HAIRLINE;
    border: none;
    max-height: 1px;
    min-height: 1px;
}
QLineEdit#ExtSearchInput {
    background: $INPUT;
    color: $TEXT_STRONG;
    border: 1px solid $BORDER;
    border-radius: 15px;
    padding: 5px 12px;
    min-height: 20px;
    font-size: 12px;
}
QLineEdit#ExtSearchInput:hover { border-color: $BORDER_STRONG; }
QLineEdit#ExtSearchInput:focus { border: 2px solid $FOCUS_RING; }

QPushButton#ExtPillBtn {
    background: $CONTROL;
    color: $TEXT;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_SM;
    padding: 4px 12px;
    min-height: 18px;
    font-size: 12px;
    font-weight: 500;
}
QPushButton#ExtPillBtn:hover {
    background: $CONTROL_HOVER;
    border-color: $BORDER_STRONG;
    color: $TEXT_STRONG;
}
QPushButton#ExtPillBtn:pressed { background: $CONTROL_PRESSED; }
QPushButton#ExtPillBtn:focus { border: 2px solid $FOCUS_RING; }
QPushButton#ExtPillBtn:disabled {
    color: $DISABLED_TEXT;
    background: $SURFACE;
    border-color: $HAIRLINE;
}

QScrollArea#ExtListBox {
    background: $WORKSPACE_PANEL;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_MD;
}
QWidget#ExtListViewport { background: transparent; }

QLabel#ExtSectionTitle {
    color: $TEXT_MUTED;
    font-size: 12px;
    font-weight: 600;
}
QLabel#ExtCounter {
    color: $TEXT_MUTED;
    font-size: 12px;
}
QLabel#ExtModeDesc {
    color: $TEXT_MUTED;
    font-size: 12px;
}
QLabel#ExtToolDesc {
    color: $TEXT_MUTED;
    font-size: 11px;
}
QLabel#ExtToolTag {
    background: $CONTROL;
    color: $TEXT_MUTED;
    border: 1px solid $BORDER;
    border-radius: 4px;
    padding: 1px 6px;
    font-size: 11px;
    font-weight: 500;
}
QLabel#ExtToolTagMutating {
    background: $WARN_SOFT_BG;
    color: $WARN;
    border: 1px solid $WARN_SOFT_BORDER;
    border-radius: 4px;
    padding: 1px 6px;
    font-size: 11px;
    font-weight: 600;
}
QLabel#ExtWarnBanner {
    background: $WARN_SOFT_BG;
    color: $WARN;
    border: 1px solid $WARN_SOFT_BORDER;
    border-radius: $RADIUS_CONTROL;
    padding: 7px 10px;
    font-size: 12px;
}
QLabel#ExtInfoBanner {
    background: $CONTROL;
    color: $TEXT_MUTED;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_CONTROL;
    padding: 7px 10px;
    font-size: 12px;
}
QLabel#ExtErrorBanner {
    background: $ERR_SOFT_BG;
    color: $ERR;
    border: 1px solid $ERR_SOFT_BORDER;
    border-radius: $RADIUS_CONTROL;
    padding: 7px 10px;
    font-size: 12px;
}

/* ---------- log viewer ---------- */
QPlainTextEdit#Log {
    background: $INPUT;
    color: $TEXT;
    border: 1px solid $HAIRLINE;
    border-radius: $RADIUS_MD;
    padding: 10px;
    font-family: $FONT_MONO;
    font-weight: $FONT_MONO_WEIGHT;
    font-style: $FONT_MONO_STYLE;
    font-size: 12px;
    selection-background-color: $ACCENT_STRONG;
    selection-color: $ACCENT_TEXT;
}

""" + _SHARED_SCROLL_QSS + """

/* ---------- progress & menus ---------- */
QProgressBar {
    background: $INPUT;
    border: 1px solid $BORDER;
    border-radius: 5px;
    min-height: 8px;
    max-height: 8px;
    text-align: center;
    color: transparent;
}
QProgressBar::chunk {
    background: $ACCENT_STRONG;
    border-radius: 4px;
}

/* ---------- menus & popups ---------- */
QToolTip {
    background: $ELEVATED;
    color: $TEXT_STRONG;
    border: 1px solid $BORDER_STRONG;
    border-radius: $RADIUS_SM;
    padding: 4px 8px;
    font-size: 12px;
}
QMenu {
    background: $WORKSPACE_PANEL;
    color: $TEXT_STRONG;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_MD;
    padding: 5px;
}
QMenu::item { padding: 7px 16px 7px 12px; border-radius: $RADIUS_SM; font-size: 12px; }
QMenu::icon, QMenu::indicator { position: relative; left: 7px; }
QMenu::item:selected { background: $ACTIVE; color: $SELECTION_TEXT; }
QMenu::item:disabled { color: $DISABLED_TEXT; }
QMenu::separator { height: 1px; background: $WORKSPACE_OUTLINE; margin: 5px 8px; }
QMessageBox { background: $SURFACE; }
QMessageBox QLabel { color: $TEXT; }

/* ---------- Extension SDK 1.4 declarative native UI ---------- */
QFrame#ExtUiSection {
    background: $WORKSPACE_PANEL;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_CARD;
}
QFrame#ExtUiSection[flat="true"] {
    background: transparent;
    border: none;
    border-radius: 0;
}
QFrame#ExtUiPlainRow {
    background: transparent;
    border: 1px solid transparent;
    border-radius: $RADIUS_CONTROL;
}
QFrame#ExtUiPlainRow[interactive="true"]:hover {
    background: $CONTROL;
    border-color: $HAIRLINE;
}
QFrame#ExtUiCardRow {
    background: $WORKSPACE_PANEL;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_MD;
}
QFrame#ExtUiCardRow[interactive="true"]:hover {
    border-color: $BORDER_STRONG;
    background: $CONTROL_HOVER;
}
QFrame#ExtUiCardRow[selected="true"] {
    background: $ACTIVE;
    border-color: $BORDER_STRONG;
}
/* Only transparent text roles inherit the selection foreground; don't recolour status badges. */
QFrame#ExtUiCardRow[selected="true"] QLabel#SettingTitle,
QFrame#ExtUiCardRow[selected="true"] QLabel#Hint,
QFrame#ExtUiCardRow[selected="true"] QLabel#Caption { color: $SELECTION_TEXT; }
QFrame#ExtUiPlainRow[interactive="true"]:focus, QFrame#ExtUiCardRow[interactive="true"]:focus {
    border: 2px solid $FOCUS_RING;
}
QFrame#ExtUiTurnItem {
    background: $WORKSPACE_INSET;
    border: 1px solid $HAIRLINE;
    border-radius: $RADIUS_CONTROL;
}
QPushButton#ExtUiIconBtn {
    background: transparent;
    border: 1px solid transparent;
    border-radius: $RADIUS_SM;
    padding: 0;
    min-width: 28px;
    max-width: 28px;
    min-height: 28px;
    max-height: 28px;
}
QPushButton#ExtUiIconBtn:hover {
    background: $CONTROL_HOVER;
    border-color: $BORDER;
}
QPushButton#ExtUiIconBtn:pressed {
    background: $CONTROL_PRESSED;
}
QLabel#ExtUiStatusText {
    font-size: 12px;
    font-weight: 600;
}
QFrame#ExtUiMetricTile {
    background: $WORKSPACE_INSET;
    border: 1px solid $HAIRLINE;
    border-radius: $RADIUS_CONTROL;
}
QLabel#ExtUiMetricValue {
    color: $TEXT_STRONG;
    font-size: 20px;
    font-weight: $FONT_TITLE_WEIGHT;
}
QFrame#ExtUiStatusRow {
    background: transparent;
    border: none;
    border-bottom: 1px solid $HAIRLINE;
}
QFrame#ExtUiNotice {
    background: $WORKSPACE_INSET;
    border: 1px solid $HAIRLINE;
    border-left: 3px solid $BORDER_STRONG;
    border-radius: $RADIUS_CONTROL;
}
QFrame#ExtUiNotice[tone="ok"] { background: $OK_SOFT_BG; border-color: $OK_SOFT_BORDER; border-left-color: $OK; }
QFrame#ExtUiNotice[tone="warn"] { background: $WARN_SOFT_BG; border-color: $WARN_SOFT_BORDER; border-left-color: $WARN; }
QFrame#ExtUiNotice[tone="err"] { background: $ERR_SOFT_BG; border-color: $ERR_SOFT_BORDER; border-left-color: $ERR; }
QFrame#ExtUiNotice[tone="accent"] { background: $ACCENT_SOFT_BG; border-color: $ACCENT_SOFT_BORDER; border-left-color: $ACCENT; }
QFrame#ExtUiEmpty, QFrame#ExtUiError, QFrame#ExtUiLoading {
    background: $WORKSPACE_PANEL;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_MD;
}
QPlainTextEdit#ExtUiCode {
    background: $INPUT;
    color: $TEXT;
    border: 1px solid $HAIRLINE;
    border-radius: $RADIUS_CONTROL;
    padding: 8px;
    font-family: $FONT_MONO;
    font-weight: $FONT_MONO_WEIGHT;
    font-style: $FONT_MONO_STYLE;
    font-size: 11.5px;
}
QFrame#ReferenceLogPanel QPlainTextEdit#Log:focus, QPlainTextEdit#Log:focus,
QPlainTextEdit#ReferenceLogDetail:focus, QPlainTextEdit#ExtUiCode:focus {
    border: 2px solid $FOCUS_RING;
    border-radius: $RADIUS_CONTROL;
}
QFrame#RangeGroup {
    background: $WORKSPACE_INSET;
    border: 1px solid $HAIRLINE;
    border-radius: $RADIUS_CONTROL;
}
QPushButton#RangeChip {
    background: transparent;
    border: 1px solid transparent;
    border-radius: $RADIUS_SM;
    padding: 2px 9px;
    min-height: 20px;
    font-size: 11.5px;
    font-weight: 500;
    color: $TEXT_MUTED;
}
QPushButton#RangeChip:hover {
    color: $TEXT_STRONG;
    background: $CONTROL;
}
QPushButton#RangeChip:checked {
    background: $ACTIVE;
    border-color: $BORDER_STRONG;
    color: $SELECTION_TEXT;
    font-weight: 600;
}
QPushButton#RowMenuBtn:focus, QPushButton#RangeChip:focus, QPushButton#FilterPill:focus,
QPushButton#ExtUiIconBtn:focus, QPushButton#Segment:focus {
    border: 2px solid $FOCUS_RING;
}
QFrame#InspectorGroupCard {
    background: $WORKSPACE_PANEL;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_MD;
}
QLabel#InspectorSectionHeading {
    color: $TEXT_STRONG;
    font-size: 12.5px;
    font-weight: $FONT_SECTION_WEIGHT;
}
QFrame#ExtStatusCallout {
    background: $WORKSPACE_INSET;
    border: 1px solid $BORDER;
    border-left: 3px solid $WARN;
    border-radius: $RADIUS_CONTROL;
    padding: 8px 10px;
}
QFrame#ExtStatusCallout[tone="err"] {
    background: $ERR_SOFT_BG;
    border-color: $ERR_SOFT_BORDER;
    border-left-color: $ERR;
}
QFrame#ExtStatusCallout[tone="warn"] {
    background: $WARN_SOFT_BG;
    border-color: $WARN_SOFT_BORDER;
    border-left-color: $WARN;
}
QFrame#ExtStatusCallout[tone="ok"] {
    background: $OK_SOFT_BG;
    border-color: $OK_SOFT_BORDER;
    border-left-color: $OK;
}
QFrame#ExtStatusDepRow {
    background: transparent;
    border: none;
    border-bottom: 1px solid $HAIRLINE;
}
""")


def _build_shell_qss() -> Template:
    return Template(_SHARED_SCROLL_QSS + """
* { outline: none; }
QWidget { color: $TEXT; font-family: $FONT_UI; font-weight: $FONT_UI_WEIGHT; font-style: $FONT_UI_STYLE; font-size: $SIZE_BODY; }
QMainWindow, QWidget#ShellRoot { background: $BG; }
QScrollArea#NavScroll, QScrollArea#NavScroll > QWidget, QScrollArea#NavScroll > QWidget > QWidget {
    background: transparent; border: none;
}
QFrame#Sidebar {
    background: transparent;
    border: none;
    border-right: 1px solid $HAIRLINE;
}
QFrame#TopBar { background: transparent; border: none; }
QFrame#ReferenceFooter { background: transparent; border-top: 1px solid $HAIRLINE; }
QFrame#ReferenceFooter QLabel { color: $TEXT_MUTED; font-size: 10px; }
QLabel#TopBarBrand { color: $TEXT_STRONG; font-size: 12px; }
QPushButton#DesktopIndicator { background: $WORKSPACE_INSET; border: 1px solid $WORKSPACE_OUTLINE; border-radius: $RADIUS_MD; padding: 3px 7px; min-height: 0; color: $TEXT_MUTED; font-size: 11px; }
QPushButton#DesktopIndicator[desktopState="active"], QPushButton#DesktopIndicator[desktopState="blocked"] { color: $ERR; border-color: $ERR; }
QPushButton#DesktopIndicator[desktopState="control"] { color: $WARN; }
QPushButton#DesktopIndicator[desktopState="view"] { color: $OK; }
QPushButton#DesktopIndicator:hover { background: $CONTROL; border-color: $BORDER; }
QPushButton#DesktopIndicator:focus { border: 2px solid $FOCUS_RING; padding: 2px 6px; }
""" + _NAV_QSS + """
QPushButton#ExtNavChild {
    background: transparent;
    border: none;
    border-radius: $RADIUS_SM;
    padding: 4px 8px 4px 26px;
    min-height: 28px;
    text-align: left;
    color: $TEXT_MUTED;
    font-weight: 400;
    font-size: 12px;
}
QPushButton#ExtNavChild:hover { background: $CONTROL; color: $TEXT_STRONG; }
QPushButton#ExtNavChild:pressed { background: $CONTROL_PRESSED; }
QPushButton#ExtNavChild:focus { border: 2px solid $FOCUS_RING; }
QPushButton#ExtNavChild:checked { background: $ACTIVE; color: $SELECTION_TEXT; font-weight: $FONT_SECTION_WEIGHT; }
QPushButton#ExtNavExpand {
    background: transparent;
    border: none;
    border-radius: $RADIUS_SM;
    padding: 0;
    min-width: 22px;
    max-width: 22px;
    min-height: 22px;
    max-height: 22px;
}
QPushButton#ExtNavExpand:hover { background: $CONTROL; }
QPushButton#ExtNavExpand:focus { border: 2px solid $FOCUS_RING; }
QFrame#SidebarFooter { background: transparent; border: none; }
QLabel#NavGroup { color: $TEXT_FAINT; font-size: 10px; font-weight: $FONT_EMPHASIS_WEIGHT; }
QLabel#SidebarStatus { color: $TEXT_MUTED; font-size: 12px; font-weight: 400; }
QLabel#Badge {
    background: $ERR_SOFT_BG;
    color: $ERR;
    border: 1px solid $ERR_SOFT_BORDER;
    border-radius: $RADIUS_SM;
    padding: 1px 6px;
    font-size: 11px;
    font-weight: 600;
}
QLabel#Pill {
    background: $CONTROL;
    color: $TEXT_MUTED;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_SM;
    padding: 2px 7px;
    font-size: 11px;
    font-weight: 500;
}
QPushButton#SidebarCollapse { background: transparent; border: 1px solid transparent; border-radius: $RADIUS_SM; padding: 0; min-width: 33px; max-width: 33px; min-height: 26px; max-height: 26px; }
QPushButton#SidebarCollapse:hover { background: $CONTROL; border-color: $HAIRLINE; }
QPushButton#SidebarCollapse:pressed { background: $CONTROL_PRESSED; }
QPushButton#SidebarCollapse:focus { border: 2px solid $FOCUS_RING; }
QPushButton#IconBtn {
    background: transparent;
    border: 1px solid transparent;
    border-radius: $RADIUS_SM;
    padding: 3px;
    min-height: 20px;
}
QPushButton#IconBtn:hover { background: $CONTROL; border-color: $HAIRLINE; }
QPushButton#IconBtn:pressed { background: $CONTROL_PRESSED; }
QPushButton#IconBtn:focus { border: 2px solid $FOCUS_RING; }
QComboBox#ThemeCombo {
    background: $WORKSPACE_INSET;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_CONTROL;
    padding: 3px 24px 3px 8px;
    min-height: 18px;
    font-size: 12px;
    font-weight: 500;
    color: $TEXT_MUTED;
}
QComboBox#ThemeCombo:hover { background: $CONTROL; border-color: $BORDER; color: $TEXT_STRONG; }
QComboBox#ThemeCombo:focus { border: 2px solid $FOCUS_RING; }
QComboBox#ThemeCombo::drop-down { subcontrol-origin: border; subcontrol-position: center right; width: 20px; border: none; background: transparent; }
QComboBox#ThemeCombo::down-arrow { image: url("$CHEVRON_DOWN"); width: 12px; height: 12px; }
""" + _COMBO_POPUP_QSS + """
QFrame#Toast {
    background: $ELEVATED;
    border: 1px solid $BORDER_STRONG;
    border-radius: $RADIUS_CARD;
}
QLabel#ToastTitle {
    color: $TEXT_STRONG;
    font-size: 12.5px;
    font-weight: $FONT_SECTION_WEIGHT;
}
QLabel#ToastDesc {
    color: $TEXT_MUTED;
    font-size: 11.5px;
}
QPushButton#ToastActionBtn {
    background: $CONTROL;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_SM;
    color: $LINK;
    font-size: 11px;
    font-weight: $FONT_EMPHASIS_WEIGHT;
    padding: 2px 8px;
    min-height: 20px;
}
QPushButton#ToastActionBtn:hover {
    background: $CONTROL_HOVER;
    border-color: $BORDER_STRONG;
    color: $TEXT_STRONG;
}
QPushButton#ToastCloseBtn {
    background: transparent;
    border: 1px solid transparent;
    border-radius: $RADIUS_SM;
    padding: 0;
    min-width: 20px;
    max-width: 20px;
    min-height: 20px;
    max-height: 20px;
}
QPushButton#ToastCloseBtn:hover {
    background: $CONTROL;
    border-color: $HAIRLINE;
}
QToolTip {
    background: $ELEVATED;
    color: $TEXT_STRONG;
    border: 1px solid $BORDER_STRONG;
    border-radius: $RADIUS_SM;
    padding: 4px 8px;
    font-size: 12px;
}
""")


def _build_modal_qss() -> Template:
    return Template("""
QDialog#ReferenceConfirmation, QDialog#ReferenceModal {
    background: $SURFACE;
}
QDialog#ReferenceModal QPlainTextEdit#ConsoleLog, QDialog#ReferenceConfirmation QPlainTextEdit#ConsoleLog,
QDialog#ReferenceModal QTextBrowser, QDialog#ReferenceConfirmation QTextBrowser {
    background: $WORKSPACE_PANEL;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_MD;
}
QDialog#ReferenceModal QPlainTextEdit#ConsoleLog:focus, QDialog#ReferenceConfirmation QPlainTextEdit#ConsoleLog:focus,
QDialog#ReferenceModal QTextBrowser:focus, QDialog#ReferenceConfirmation QTextBrowser:focus {
    border: 2px solid $FOCUS_RING;
}
QLabel#ModalWindowTitle {
    color: $TEXT_STRONG;
    font-size: 20px;
    font-weight: $FONT_TITLE_WEIGHT;
}
QFrame#ModalNotice, QFrame#DiagnosticPanel {
    background: $WORKSPACE_PANEL;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_CARD;
}
QFrame#ModalNoticeWarn {
    background: $WARN_SOFT_BG;
    border: 1px solid $WARN_SOFT_BORDER;
    border-radius: $RADIUS_CARD;
}
QFrame#ModalNoticeOk {
    background: $OK_SOFT_BG;
    border: 1px solid $OK_SOFT_BORDER;
    border-radius: $RADIUS_CARD;
}
QLabel#ModalNoticeTitle, QLabel#ModalNoticeCount, QLabel#DiagnosticCheck {
    color: $TEXT_STRONG;
    font-size: 14px;
    font-weight: $FONT_SECTION_WEIGHT;
}
QLabel#DiagnosticCheck { font-weight: 500; }
QFrame#ModalNoticeWarn QLabel#ModalNoticeCount { color: $WARN; }
QFrame#ModalNoticeOk QLabel#ModalNoticeCount { color: $OK; }
QLabel#ModalNoticeDetail, QLabel#DiagnosticValue {
    color: $TEXT_MUTED;
    font-size: 13px;
}
QLabel#DiagnosticError { color: $ERR; font-size: 13px; }
QFrame#DiagnosticDivider { background: $WORKSPACE_OUTLINE; border: none; }
QLineEdit#DiagnosticAddress, QPlainTextEdit#ModalLongValue {
    color: $TEXT_MUTED;
    background: transparent;
    border: 1px solid transparent;
    padding: 0;
    font-size: 13px;
}
QPlainTextEdit#ModalLongValue { color: $TEXT; font-family: $FONT_MONO; }
QLineEdit#DiagnosticAddress:focus, QPlainTextEdit#ModalLongValue:focus {
    border: 1px solid $FOCUS_RING;
}
QLabel#ModalFieldLabel {
    color: $TEXT_MUTED;
    font-size: 12px;
    font-weight: 500;
}
QLabel#ModalTitle {
    color: $TEXT_STRONG;
    font-size: 16px;
    font-weight: $FONT_SECTION_WEIGHT;
}
QLabel#ModalItemTitle {
    color: $TEXT_STRONG;
    font-size: 13px;
    font-weight: $FONT_SECTION_WEIGHT;
}
QLabel#ModalMutedNote {
    color: $TEXT_MUTED;
    font-size: 12px;
}
QLabel#ModalMonoCode {
    font-family: $FONT_MONO;
    font-weight: $FONT_MONO_WEIGHT;
    font-style: $FONT_MONO_STYLE;
    font-size: 12px;
    color: $TEXT_STRONG;
}
QLineEdit#ModalInput, QComboBox#ModalCombo, QSpinBox#ModalSpin, QDoubleSpinBox#ModalSpin {
    background: $INPUT;
    color: $TEXT_STRONG;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_CONTROL;
    padding: 5px 10px;
    min-height: 22px;
    font-family: $FONT_UI;
    font-size: 13px;
}
QComboBox#ModalCombo {
    padding: 5px 26px 5px 10px;
}
QLineEdit#ModalInput:hover, QComboBox#ModalCombo:hover, QSpinBox#ModalSpin:hover, QDoubleSpinBox#ModalSpin:hover {
    border-color: $BORDER_STRONG;
}
QLineEdit#ModalInput:focus, QComboBox#ModalCombo:focus, QSpinBox#ModalSpin:focus, QDoubleSpinBox#ModalSpin:focus {
    border: 2px solid $FOCUS_RING;
}
QLineEdit#ModalInput:read-only {
    color: $TEXT_MUTED;
}
QPushButton#ModalSegmentBtn {
    background: transparent;
    color: $TEXT_MUTED;
    border: 1px solid transparent;
    border-radius: $RADIUS_CONTROL;
    padding: 5px 14px;
    min-height: 20px;
    font-size: 12px;
    font-weight: 500;
}
QPushButton#ModalSegmentBtn:hover {
    background: $CONTROL;
    color: $TEXT_STRONG;
}
QPushButton#ModalSegmentBtn:checked {
    background: $ACTIVE;
    border-color: $BORDER;
    color: $SELECTION_TEXT;
}
QPushButton#ModalSegmentBtn:focus {
    border: 2px solid $FOCUS_RING;
}
QPushButton#ModalCollapsibleBtn {
    background: transparent;
    color: $TEXT;
    border: 1px solid transparent;
    border-radius: $RADIUS_CONTROL;
    padding: 4px 6px 4px 2px;
    min-height: 20px;
    font-size: 13px;
    font-weight: 500;
    text-align: left;
}
QPushButton#ModalCollapsibleBtn:hover {
    color: $TEXT_STRONG;
    background: $CONTROL;
}
QPushButton#ModalCollapsibleBtn:focus {
    border: 2px solid $FOCUS_RING;
}
QPushButton#ModalPrimary {
    background: $TEXT_STRONG;
    color: $BG;
    border: 1px solid $TEXT_STRONG;
    border-radius: $RADIUS_CONTROL;
    padding: 6px 16px;
    min-height: 22px;
    font-size: 13px;
    font-weight: 600;
}
QPushButton#ModalPrimary:hover {
    background: $TEXT;
    border-color: $TEXT;
}
QPushButton#ModalPrimary:pressed {
    background: $TEXT_MUTED;
    border-color: $TEXT_MUTED;
}
QPushButton#ModalPrimary:focus {
    border: 2px solid $FOCUS_RING;
}
QPushButton#ModalPrimary:disabled {
    background: $CONTROL;
    border-color: $HAIRLINE;
    color: $DISABLED_TEXT;
}
QPushButton#ModalSecondary {
    background: $CONTROL;
    color: $CONTROL_TEXT;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_CONTROL;
    padding: 6px 14px;
    min-height: 22px;
    font-size: 13px;
    font-weight: 500;
}
QPushButton#ModalSecondary:hover {
    background: $CONTROL_HOVER;
    border-color: $BORDER_STRONG;
}
QPushButton#ModalSecondary:pressed {
    background: $CONTROL_PRESSED;
}
QPushButton#ModalSecondary:focus {
    border: 2px solid $FOCUS_RING;
}
QPushButton#ModalSecondary:disabled {
    background: $SURFACE;
    border-color: $HAIRLINE;
    color: $DISABLED_TEXT;
}
QPushButton#ModalGhostBtn {
    background: transparent;
    color: $TEXT_MUTED;
    border: 1px solid transparent;
    border-radius: $RADIUS_CONTROL;
    padding: 4px 8px;
    min-height: 20px;
    font-size: 12px;
    font-weight: 500;
}
QPushButton#ModalGhostBtn:hover {
    background: $CONTROL;
    border-color: $BORDER;
    color: $TEXT_STRONG;
}
QPushButton#ModalGhostBtn:focus {
    border: 2px solid $FOCUS_RING;
}
QFrame#ModalDropZone {
    background: $INPUT;
    border: 1px dashed $BORDER_STRONG;
    border-radius: $RADIUS_MD;
}
QFrame#ModalDropZone[dragActive="true"] {
    background: $ACTIVE;
    border: 1px dashed $TEXT_STRONG;
}
QLabel#ModalDropTitle {
    color: $TEXT_STRONG;
    font-size: 13px;
    font-weight: 600;
}
QFrame#ModalInfoCard {
    background: $WORKSPACE_PANEL;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_MD;
}
QFrame#ModalCodeCard {
    background: $WORKSPACE_PANEL;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_MD;
}
QFrame#ModalCodeHeader {
    background: transparent;
    border-bottom: 1px solid $HAIRLINE;
}
QPlainTextEdit#ModalCodeEditor {
    background: transparent;
    color: $TEXT_STRONG;
    border: none;
    padding: 8px 10px;
    font-family: $FONT_MONO;
    font-size: 12px;
}
QPlainTextEdit#ModalCodeEditor:focus {
    border: 2px solid $FOCUS_RING;
    border-radius: $RADIUS_CONTROL;
    padding: 6px 8px;
}
QScrollArea#ModalListBox {
    background: $INPUT;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_MD;
}
QWidget#ModalListViewport {
    background: transparent;
}
QFrame#ModalListRow {
    background: transparent;
    border-bottom: 1px solid $HAIRLINE;
}
QLabel#ModalIconTile {
    background: $CONTROL;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_CONTROL;
}
QLabel#ModalStatusOk {
    color: $OK;
    font-size: 12px;
    font-weight: 500;
}
QLabel#ModalStatusWarn {
    color: $WARN;
    font-size: 12px;
    font-weight: 500;
}
QLabel#ModalStatusErr {
    color: $ERR;
    font-size: 12px;
    font-weight: 500;
}
QLabel#ModalBannerWarn {
    background: $WARN_SOFT_BG;
    color: $WARN;
    border: 1px solid $WARN_SOFT_BORDER;
    border-radius: $RADIUS_CONTROL;
    padding: 7px 10px;
    font-size: 12px;
}
QLabel#ModalBannerErr {
    background: $ERR_SOFT_BG;
    color: $ERR;
    border: 1px solid $ERR_SOFT_BORDER;
    border-radius: $RADIUS_CONTROL;
    padding: 7px 10px;
    font-size: 12px;
}
QCheckBox#ModalCheck {
    spacing: 8px;
    padding: 3px 2px;
    color: $TEXT_STRONG;
    font-size: 13px;
}
QCheckBox#ModalCheck:disabled { color: $DISABLED_TEXT; }
QCheckBox#ModalCheck::indicator {
    width: 16px;
    height: 16px;
    image: url("$EXT_CHECK_OFF");
}
QCheckBox#ModalCheck::indicator:checked { image: url("$EXT_CHECK_ON"); }
QCheckBox#ModalCheck::indicator:disabled { image: url("$EXT_CHECK_OFF_DISABLED"); }
QCheckBox#ModalCheck::indicator:checked:disabled { image: url("$EXT_CHECK_ON_DISABLED"); }
QFrame#ScenarioCard {
    background: $INPUT;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_MD;
}
QFrame#ScenarioCard:hover {
    border-color: $BORDER_STRONG;
    background: $CONTROL;
}
QFrame#ScenarioCard[selected="true"] {
    background: $ACTIVE;
    border: 1px solid $BORDER_STRONG;
}
QFrame#ScenarioCard[selected="true"] QRadioButton#ScenarioRadio { color: $SELECTION_TEXT; }
QRadioButton#ScenarioRadio {
    spacing: 8px;
    color: $TEXT_STRONG;
    font-size: 13px;
    font-weight: 600;
}
QRadioButton#ScenarioRadio::indicator {
    width: 16px;
    height: 16px;
    image: url("$EXT_RADIO_OFF");
}
QRadioButton#ScenarioRadio::indicator:checked {
    image: url("$EXT_RADIO_ON");
}
QFrame#ModalSectionCard {
    background: $WORKSPACE_PANEL;
    border: 1px solid $WORKSPACE_OUTLINE;
    border-radius: $RADIUS_CARD;
}
QFrame#ToolCheckRow {
    background: transparent;
    border: none;
    border-bottom: 1px solid $HAIRLINE;
}
QFrame#ToolCheckRow:hover {
    background: $CONTROL;
}
QLabel#ToolCategoryPill {
    background: $CONTROL;
    color: $TEXT_MUTED;
    border: 1px solid $HAIRLINE;
    border-radius: $RADIUS_SM;
    padding: 1px 6px;
    font-size: 11px;
    font-weight: 500;
}
QPushButton#ModalFilterPill {
    background: transparent;
    color: $TEXT_MUTED;
    border: 1px solid $BORDER;
    border-radius: $RADIUS_SM;
    padding: 3px 12px;
    min-height: 22px;
    min-width: 0;
    font-size: 11.5px;
    font-weight: 500;
}
QPushButton#ModalFilterPill:focus { border: 2px solid $FOCUS_RING; }
QPushButton#ModalFilterPill:hover {
    background: $CONTROL;
    color: $TEXT_STRONG;
}
QPushButton#ModalFilterPill:checked {
    background: $ACTIVE;
    border-color: $BORDER_STRONG;
    color: $SELECTION_TEXT;
}
""")


_QSS_TMPL = _build_qss()
_SHELL_QSS_TMPL = _build_shell_qss()
_MODAL_QSS_TMPL = _build_modal_qss()
_QSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_QSS_WS_RE = re.compile(r"\s+")


def _minify_qss(qss: str) -> str:
    return _QSS_WS_RE.sub(" ", _QSS_COMMENT_RE.sub("", qss)).strip()


def _draw_toggle(on: bool, scale: int, disabled: bool, active: tok.ThemeTokens) -> QImage:
    width, height = 32 * scale, 18 * scale
    image = QImage(width, height, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    p = QPainter(image)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setOpacity(0.45 if disabled else 1.0)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(active.accent_strong if on else active.border_strong))
    radius = height / 2
    p.drawRoundedRect(QRectF(0, 0, width, height), radius, radius)
    knob = height - 4 * scale
    x = width - knob - 2 * scale if on else 2 * scale
    p.setBrush(QColor(active.accent_text if on else active.surface))
    p.drawEllipse(QRectF(x, 2 * scale, knob, knob))
    p.end()
    return image


def _draw_chevron(scale: int, color: str) -> QImage:
    size = 12 * scale
    image = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    p = QPainter(image)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(color), 1.5 * scale)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.drawLine(QPointF(size * 0.24, size * 0.38), QPointF(size * 0.50, size * 0.64))
    p.drawLine(QPointF(size * 0.50, size * 0.64), QPointF(size * 0.76, size * 0.38))
    p.end()
    return image


def _draw_ext_radio(checked: bool, scale: int, disabled: bool, active: tok.ThemeTokens) -> QImage:
    size = 16 * scale
    image = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    p = QPainter(image)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setOpacity(0.45 if disabled else 1.0)
    margin = 1.5 * scale
    rect = QRectF(margin, margin, size - 2 * margin, size - 2 * margin)
    if checked:
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(active.text_strong))
        p.drawEllipse(rect)
        dot_r = 2.6 * scale
        cx = size / 2.0
        p.setBrush(QColor(active.surface if active.name == "light" else active.bg))
        p.drawEllipse(QRectF(cx - dot_r, cx - dot_r, 2 * dot_r, 2 * dot_r))
    else:
        pen = QPen(QColor(active.border_strong), 1.4 * scale)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(rect)
    p.end()
    return image


def _draw_ext_check(checked: bool, scale: int, disabled: bool, active: tok.ThemeTokens) -> QImage:
    size = 16 * scale
    image = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    p = QPainter(image)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setOpacity(0.45 if disabled else 1.0)
    margin = 1.5 * scale
    rect = QRectF(margin, margin, size - 2 * margin, size - 2 * margin)
    if checked:
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(active.text_strong))
        p.drawEllipse(rect)
        pen = QPen(QColor(active.surface if active.name == "light" else active.bg), 1.7 * scale)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        p.setPen(pen)
        p.drawLine(QPointF(size * 0.29, size * 0.52), QPointF(size * 0.44, size * 0.67))
        p.drawLine(QPointF(size * 0.44, size * 0.67), QPointF(size * 0.72, size * 0.35))
    else:
        pen = QPen(QColor(active.border_strong), 1.4 * scale)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(rect)
    p.end()
    return image


_TOGGLE_CACHE: dict[tuple[str, str], dict[str, str]] = {}
_QSS_CACHE: dict[tuple[str, str, str, str, str, str, str, int], str] = {}
_PALETTE_CACHE: dict[tok.ThemeTokens, QPalette] = {}
_FONT_SIZE_RE = re.compile(r"font-size:\s*(\d+(?:\.\d+)?)px")

_STYLE_WEIGHT_HINTS: tuple[tuple[str, int], ...] = (
    ("extralight", 200),
    ("ultralight", 200),
    ("extrabold", 800),
    ("ultrabold", 800),
    ("semilight", 350),
    ("semibold", 600),
    ("demibold", 600),
    ("thin", 100),
    ("light", 300),
    ("regular", 400),
    ("normal", 400),
    ("book", 400),
    ("medium", 500),
    ("bold", 700),
    ("black", 900),
    ("heavy", 900),
)


def _infer_style_weight_italic(style_name: str) -> tuple[int, bool]:
    low = style_name.strip().lower()
    is_italic = "italic" in low or "oblique" in low
    compact = low.replace("italic", "").replace("oblique", "").replace("-", "").replace("_", "").replace(" ", "")
    for token, weight in _STYLE_WEIGHT_HINTS:
        if token in compact:
            return weight, is_italic
    return 400, is_italic


def _qfontdb_families() -> list[str]:
    if QGuiApplication.instance() is None:
        return []
    return list(QFontDatabase.families())


def _qfontdb_styles(family: str) -> list[str]:
    if QGuiApplication.instance() is None or not family:
        return []
    return list(QFontDatabase.styles(family))


def resolve_effective_font_family(family: str = "", *, mono: bool = False) -> str:
    """Resolve explicit font family or first installed fallback family from QFontDatabase."""
    installed = set(_qfontdb_families())
    clean = sanitize_font_family(family)
    if clean and (not installed or clean in installed):
        return clean
    defaults = tok.MONO_FAMILIES if mono else tok.SANS_FAMILIES
    for candidate in defaults:
        if candidate in installed:
            return candidate
    if not mono:
        app = QApplication.instance()
        if isinstance(app, QApplication):
            app_fam = sanitize_font_family(app.font().family())
            if app_fam and (not installed or app_fam in installed):
                return app_fam
    return defaults[0]


def available_font_styles(family: str = "", *, mono: bool = False) -> list[tuple[str, int, bool]]:
    """Return sorted supported styles `(style_name, css_weight, is_italic)` from QFontDatabase."""
    eff_family = resolve_effective_font_family(family, mono=mono)
    raw_styles = _qfontdb_styles(eff_family)
    if not raw_styles:
        return [("Regular", 400, False)]
    seen: dict[str, tuple[str, int, bool]] = {}
    for raw in raw_styles:
        clean = sanitize_font_style(raw)
        if not clean:
            continue
        raw_w = int(QFontDatabase.weight(eff_family, raw))
        weight = raw_w if 100 <= raw_w <= 900 else _infer_style_weight_italic(clean)[0]
        is_italic = bool(QFontDatabase.italic(eff_family, raw))
        key = clean.casefold()
        if key not in seen:
            seen[key] = (clean, weight, is_italic)
    if not seen:
        return [("Regular", 400, False)]
    return sorted(seen.values(), key=lambda item: (item[1], item[2], item[0].casefold()))


def resolve_font_style(
    family: str = "",
    style: str = "",
    *,
    mono: bool = False,
) -> tuple[str, int, bool]:
    """Resolve `style` against the family's real styles, falling back safely if unsupported."""
    eff_family = resolve_effective_font_family(family, mono=mono)
    clean_req = sanitize_font_style(style)
    raw_styles = _qfontdb_styles(eff_family)
    styles = available_font_styles(eff_family, mono=mono)
    if raw_styles:
        if clean_req:
            for s_name, w, it in styles:
                if s_name.casefold() == clean_req.casefold():
                    return (s_name, w, it)
        for s_name, w, it in styles:
            if not it and s_name.casefold() in ("regular", "normal", "book"):
                return (s_name, w, it)
        non_italic = [item for item in styles if not item[2]]
        if non_italic:
            return min(non_italic, key=lambda item: abs(item[1] - 400))
        return styles[0]
    if clean_req:
        w, it = _infer_style_weight_italic(clean_req)
        return (clean_req, w, it)
    return ("Regular", 400, False)


def apply_font_style_to_qfont(
    font: QFont,
    family: str = "",
    style: str = "",
    *,
    mono: bool = False,
) -> None:
    """Apply supported weight, italic flag, and Qt styleName onto `font`."""
    style_name, weight, is_italic = resolve_font_style(family, style, mono=mono)
    clamped = max(100, min(900, int(weight)))
    font.setWeight(QFont.Weight(clamped))
    font.setItalic(is_italic)
    if sanitize_font_style(style):
        font.setStyleName(style_name)


def mono_font_css_rule(size_delta: int = -2, *, min_px: int = 9) -> str:
    """Return full inline CSS font rule for monospace log/code viewers."""
    mgr = manager()
    _name, weight, is_italic = resolve_font_style(mgr.mono_font_family, mgr.mono_font_style, mono=True)
    px = max(min_px, mgr.ui_font_size + size_delta)
    it = "italic" if is_italic else "normal"
    return f"font-family: {FONT_MONO}; font-weight: {weight}; font-style: {it}; font-size: {px}px;"


def build_ui_font_css(family: str) -> str:
    clean = sanitize_font_family(family)
    return f'"{clean}", {tok.FONT_UI}' if clean else tok.FONT_UI


def build_mono_font_css(family: str) -> str:
    clean = sanitize_font_family(family)
    return f'"{clean}", {tok.FONT_MONO}' if clean else tok.FONT_MONO


def build_ui_families(family: str) -> list[str]:
    clean = sanitize_font_family(family)
    if not clean:
        return list(tok.SANS_FAMILIES)
    out = [clean]
    for fallback in tok.SANS_FAMILIES:
        if fallback != clean:
            out.append(fallback)
    return out


def available_ui_font_families() -> list[str]:
    """Return sorted QFontDatabase UI font families merged with built-in sans fallbacks."""
    seen: list[str] = []
    for raw in (*QFontDatabase.families(), *tok.SANS_FAMILIES):
        if raw.startswith("@"):
            continue
        clean = sanitize_font_family(raw)
        if clean and clean == raw and clean not in seen:
            seen.append(clean)
    return sorted(seen, key=str.casefold)


def available_mono_font_families() -> list[str]:
    """Return sorted fixed-pitch QFontDatabase font families merged with mono fallbacks."""
    seen: list[str] = []
    for raw in QFontDatabase.families():
        if raw.startswith("@"):
            continue
        clean = sanitize_font_family(raw)
        if clean and clean == raw and QFontDatabase.isFixedPitch(clean) and clean not in seen:
            seen.append(clean)
    for raw in tok.MONO_FAMILIES:
        clean = sanitize_font_family(raw)
        if clean and clean not in seen:
            seen.append(clean)
    return sorted(seen, key=str.casefold)


def _normalize_font_size(size: object) -> int:
    if isinstance(size, bool) or not isinstance(size, int):
        return DEFAULT_UI_FONT_SIZE
    return max(MIN_UI_FONT_SIZE, min(MAX_UI_FONT_SIZE, size))


def _scale_qss_fonts(qss: str, delta: int) -> str:
    if delta == 0:
        return qss

    def _repl(match: re.Match[str]) -> str:
        scaled = max(9.0, min(32.0, float(match.group(1)) + delta))
        if abs(scaled - round(scaled)) < 1e-6:
            return f"font-size: {int(round(scaled))}px"
        return f"font-size: {scaled:.1f}px"

    return _FONT_SIZE_RE.sub(_repl, qss)


def _toggle_images(active: tok.ThemeTokens) -> dict[str, str]:
    from app.paths import user_data_dir

    folder = user_data_dir() / "ui"
    # Existing profiles can already have PNGs from a different palette named "dark".
    # Fingerprint both regular and OS contrast palettes; never overwrite earlier assets.
    suffix = active.name + "-" + hashlib.sha256(repr(active).encode("ascii")).hexdigest()[:16]
    cache_key = (str(folder), f"v4_{suffix}")
    cached = _TOGGLE_CACHE.get(cache_key)
    if cached is not None and all(Path(p).exists() for p in cached.values()):
        return cached

    folder.mkdir(parents=True, exist_ok=True)
    paths: dict[str, str] = {}
    for key, on, disabled in (
        ("TOGGLE_OFF", False, False),
        ("TOGGLE_ON", True, False),
        ("TOGGLE_OFF_DISABLED", False, True),
        ("TOGGLE_ON_DISABLED", True, True),
    ):
        base = folder / f"v3_{key.lower()}_{suffix}.png"
        base_2x = base.with_name(base.stem + "@2x.png")
        if not base.exists():
            _draw_toggle(on, 1, disabled, active).save(str(base))
        if not base_2x.exists():
            _draw_toggle(on, 2, disabled, active).save(str(base_2x))
        paths[key] = Path(base).as_posix()

    for prefix, draw_fn in (("EXT_RADIO", _draw_ext_radio), ("EXT_CHECK", _draw_ext_check)):
        for state, checked, disabled in (
            ("OFF", False, False),
            ("ON", True, False),
            ("OFF_DISABLED", False, True),
            ("ON_DISABLED", True, True),
        ):
            key = f"{prefix}_{state}"
            base = folder / f"v3_{key.lower()}_{suffix}.png"
            base_2x = base.with_name(base.stem + "@2x.png")
            if not base.exists():
                draw_fn(checked, 1, disabled, active).save(str(base))
            if not base_2x.exists():
                draw_fn(checked, 2, disabled, active).save(str(base_2x))
            paths[key] = Path(base).as_posix()

    chevron = folder / f"v2_chevron_down_{suffix}.png"
    chevron_2x = chevron.with_name(chevron.stem + "@2x.png")
    if not chevron.exists():
        _draw_chevron(1, active.text_muted).save(str(chevron))
    if not chevron_2x.exists():
        _draw_chevron(2, active.text_muted).save(str(chevron_2x))
    paths["CHEVRON_DOWN"] = Path(chevron).as_posix()
    _TOGGLE_CACHE[cache_key] = paths
    return paths


def _template_values(current: tok.ThemeTokens, toggle_paths: dict[str, str]) -> dict[str, str]:
    mgr = manager()
    _ui_name, ui_weight, ui_italic = resolve_font_style(
        mgr.ui_font_family, mgr.ui_font_style, mono=False
    )
    _mono_name, mono_weight, mono_italic = resolve_font_style(
        mgr.mono_font_family, mgr.mono_font_style, mono=True
    )
    ui_w = max(100, min(900, int(ui_weight)))
    mono_w = max(100, min(900, int(mono_weight)))
    emphasis_w = max(500, min(900, ui_w + 100))
    section_w = max(600, min(900, ui_w + 150))
    title_w = max(700, min(900, ui_w + 200))
    values = {
        "BG": current.bg,
        "WORKSPACE_PANEL": current.workspace_panel,
        "WORKSPACE_INSET": current.workspace_inset,
        "WORKSPACE_OUTLINE": current.workspace_outline,
        "RADIUS_SM": f"{tok.RADIUS_SM}px",
        "RADIUS_CONTROL": f"{tok.RADIUS_CONTROL}px",
        "RADIUS_MD": f"{tok.RADIUS_MD}px",
        "RADIUS_CARD": f"{tok.RADIUS_CARD}px",
        "RADIUS_LG": f"{tok.RADIUS_LG}px",
        "RADIUS_FOOT": f"{tok.RADIUS_MD - 1}px",
        "HERO_FILL": current.workspace_panel if current.forced_colors else (
            f"qlineargradient(x1:0, y1:0, x2:1, y2:0.42, stop:0 {current.workspace_halo}, "
            f"stop:0.78 {current.workspace_panel}, stop:1 {current.workspace_panel})"
        ),
        "TAB_MARK": current.text_strong if current.forced_colors else (
            f"qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {current.island_edge[0]}, "
            f"stop:0.52 {current.island_edge[1]}, stop:1 {current.island_edge[2]})"
        ),
        "FOCUS_RING": current.focus_ring,
        "SELECTION_TEXT": current.selection_text,
        "DISABLED_TEXT": current.disabled_text,
        "CONTROL_TEXT": current.control_text,
        **_scrollbar_values(current),
        **{f"SIZE_{role.upper()}": f"{DEFAULT_UI_FONT_SIZE + offset}px"
           for role, offset in tok.FONT_ROLE_OFFSETS.items()},
        "SIDEBAR": current.sidebar,
        "SURFACE": current.surface,
        "ELEVATED": current.elevated,
        "CONTROL": current.control,
        "CONTROL_HOVER": current.control_hover,
        "CONTROL_PRESSED": current.control_pressed,
        "ACTIVE": current.active,
        "INPUT": current.input,
        "HAIRLINE": current.hairline,
        "BORDER": current.border,
        "BORDER_STRONG": current.border_strong,
        "TEXT_STRONG": current.text_strong,
        "TEXT": current.text,
        "TEXT_MUTED": current.text_muted,
        "TEXT_FAINT": current.text_faint,
        "ACCENT": current.accent,
        "ACCENT_HOVER": current.accent_hover,
        "ACCENT_STRONG": current.accent_strong,
        "ACCENT_PRESSED": current.accent_pressed,
        "ACCENT_TEXT": current.accent_text,
        "ACCENT_SOFT_BG": current.accent_soft_bg,
        "ACCENT_SOFT_BORDER": current.accent_soft_border,
        "BTN_EMPHASIS": current.btn_emphasis,
        "BTN_EMPHASIS_HOVER": current.btn_emphasis_hover,
        "BTN_EMPHASIS_PRESSED": current.btn_emphasis_pressed,
        "BTN_EMPHASIS_BORDER": current.btn_emphasis_border,
        "BTN_EMPHASIS_TEXT": current.btn_emphasis_text,
        "LINK": current.link,
        "OK": current.ok,
        "OK_SOFT_BG": current.ok_soft_bg,
        "OK_SOFT_BORDER": current.ok_soft_border,
        "WARN": current.warn,
        "WARN_SOFT_BG": current.warn_soft_bg,
        "WARN_SOFT_BORDER": current.warn_soft_border,
        "ERR": current.err,
        "ERR_SOFT_BG": current.err_soft_bg,
        "ERR_SOFT_BORDER": current.err_soft_border,
        "IDLE": current.idle,
        "FONT_UI": FONT_UI,
        "FONT_MONO": FONT_MONO,
        "FONT_UI_WEIGHT": str(ui_w),
        "FONT_UI_STYLE": "italic" if ui_italic else "normal",
        "FONT_EMPHASIS_WEIGHT": str(emphasis_w),
        "FONT_SECTION_WEIGHT": str(section_w),
        "FONT_TITLE_WEIGHT": str(title_w),
        "FONT_MONO_WEIGHT": str(mono_w),
        "FONT_MONO_STYLE": "italic" if mono_italic else "normal",
    }
    values.update(toggle_paths)
    return values


def shell_stylesheet(active: tok.ThemeTokens | None = None) -> str:
    """Compact cached QSS covering shell chrome (Sidebar, TopBar, Footer, Toasts)."""
    current = active or manager().tokens
    mgr = manager()
    toggle_paths = _toggle_images(current)
    cache_key = (
        toggle_paths["TOGGLE_OFF"],
        current.name,
        "shell",
        mgr.ui_font_family,
        mgr.ui_font_style,
        mgr.mono_font_family,
        mgr.mono_font_style,
        mgr.ui_font_size,
    )
    cached_qss = _QSS_CACHE.get(cache_key)
    if cached_qss is not None:
        return cached_qss
    rendered = _scale_qss_fonts(
        _minify_qss(_SHELL_QSS_TMPL.substitute(_template_values(current, toggle_paths))),
        mgr.font_size_delta,
    )
    _QSS_CACHE[cache_key] = rendered
    return rendered


def page_stylesheet(active: tok.ThemeTokens | None = None) -> str:
    """Cached QSS for main stacked pages (excludes modal-specific rules)."""
    current = active or manager().tokens
    mgr = manager()
    toggle_paths = _toggle_images(current)
    cache_key = (
        toggle_paths["TOGGLE_OFF"],
        current.name,
        "page",
        mgr.ui_font_family,
        mgr.ui_font_style,
        mgr.mono_font_family,
        mgr.mono_font_style,
        mgr.ui_font_size,
    )
    cached_qss = _QSS_CACHE.get(cache_key)
    if cached_qss is not None:
        return cached_qss
    rendered = _scale_qss_fonts(
        _minify_qss(_QSS_TMPL.substitute(_template_values(current, toggle_paths))),
        mgr.font_size_delta,
    )
    _QSS_CACHE[cache_key] = rendered
    return rendered


def stylesheet(active: tok.ThemeTokens | None = None) -> str:
    current = active or manager().tokens
    mgr = manager()
    toggle_paths = _toggle_images(current)
    cache_key = (
        toggle_paths["TOGGLE_OFF"],
        current.name,
        "full",
        mgr.ui_font_family,
        mgr.ui_font_style,
        mgr.mono_font_family,
        mgr.mono_font_style,
        mgr.ui_font_size,
    )
    cached_qss = _QSS_CACHE.get(cache_key)
    if cached_qss is not None:
        return cached_qss
    values = _template_values(current, toggle_paths)
    rendered = _scale_qss_fonts(
        _minify_qss(
            _QSS_TMPL.substitute(values) + "\n" + _MODAL_QSS_TMPL.substitute(values)
        ),
        mgr.font_size_delta,
    )
    _QSS_CACHE[cache_key] = rendered
    return rendered


def _palette(active: tok.ThemeTokens) -> QPalette:
    cached = _PALETTE_CACHE.get(active)
    if cached is not None:
        return cached
    pal = QPalette()
    roles = {
        QPalette.ColorRole.Window: active.bg,
        QPalette.ColorRole.WindowText: active.text,
        QPalette.ColorRole.Base: active.input,
        QPalette.ColorRole.AlternateBase: active.surface,
        QPalette.ColorRole.Text: active.text,
        QPalette.ColorRole.Button: active.control,
        QPalette.ColorRole.ButtonText: active.control_text,
        QPalette.ColorRole.Highlight: active.accent_strong,
        QPalette.ColorRole.HighlightedText: active.accent_text,
        QPalette.ColorRole.ToolTipBase: active.elevated,
        QPalette.ColorRole.ToolTipText: active.text_strong,
        QPalette.ColorRole.PlaceholderText: active.text_faint,
        QPalette.ColorRole.Link: active.link,
        QPalette.ColorRole.Light: active.border_strong,
        QPalette.ColorRole.Mid: active.border,
        QPalette.ColorRole.Dark: active.bg,
    }
    for role, color in roles.items():
        pal.setColor(role, QColor(color))
    disabled = QPalette.ColorGroup.Disabled
    for role in (QPalette.ColorRole.WindowText, QPalette.ColorRole.Text, QPalette.ColorRole.ButtonText):
        pal.setColor(disabled, role, QColor(active.disabled_text))
    _PALETTE_CACHE[active] = pal
    return pal


@lru_cache(maxsize=32)
def _painter_font_style(family: str, style: str, mono: bool) -> tuple[str, int, bool]:
    # QFontDatabase font/style enumeration must not run on every cell paint.
    return resolve_font_style(family, style, mono=mono)


def role_font(role: str, base: QFont | None = None) -> QFont:
    """Return an independent QFont for native painting, matching the live QSS role."""
    offset = tok.FONT_ROLE_OFFSETS[role]
    mgr = manager()
    mono = role == "mono"
    family = mgr.mono_font_family if mono else mgr.ui_font_family
    style = mgr.mono_font_style if mono else mgr.ui_font_style
    families = tuple(dict.fromkeys(x for x in (family, *tok.MONO_FAMILIES) if x)) if mono else build_ui_families(family)
    font = QFont(base) if base is not None else QFont()
    font.setFamilies(list(families))
    font.setPixelSize(max(9, mgr.ui_font_size + offset))
    _, weight, italic = _painter_font_style(family, style, mono)
    if role == "section":
        weight = min(900, max(600, weight + 150))
    elif role == "title":
        weight = min(900, max(700, weight + 200))
    font.setStyleName("")  # A styleName would override the semantic weight in Qt.
    font.setWeight(QFont.Weight(weight))
    font.setItalic(italic)
    return font


def serif_font(pixel_size: int) -> QFont:
    font = QFont()
    font.setFamilies(list(SANS_FAMILIES))
    font.setPixelSize(max(9, pixel_size + manager().font_size_delta))
    font.setWeight(QFont.Weight.DemiBold)
    return font


def apply_window_titlebar(widget: QWidget, resolved: str | None = None) -> None:
    """Match the native caption to the start of the canvas, without replacing the OS frame."""
    if sys.platform != "win32" or os.environ.get("QT_QPA_PLATFORM") in ("offscreen", "minimal"):
        return
    try:
        import ctypes

        active = manager().tokens
        if resolved is not None and not active.forced_colors:
            active = tok.LIGHT_TOKENS if resolved == THEME_LIGHT else tok.DARK_TOKENS
        hwnd = ctypes.c_void_p(int(widget.winId()))
        set_attribute = ctypes.windll.dwmapi.DwmSetWindowAttribute
        dark = ctypes.c_int(not active.forced_colors and active.name == THEME_DARK)
        for attribute in (20, 19):  # Immersive dark mode, including older Windows 10.
            if set_attribute(hwnd, attribute, ctypes.byref(dark), ctypes.sizeof(dark)) == 0:
                break
        if sys.getwindowsversion().build < 22000:
            return

        # DWMWA_{BORDER,CAPTION,TEXT}_COLOR. Reset existing overrides when
        # switching into High Contrast; leaving stale custom colours is not enough.
        for attribute, color in ((34, active.workspace_outline), (35, active.workspace_stops[0]), (36, active.text_strong)):
            colorref = 0xFFFFFFFF if active.forced_colors else int.from_bytes(bytes.fromhex(color[1:]), "little")
            value = ctypes.c_uint32(colorref)
            set_attribute(hwnd, attribute, ctypes.byref(value), ctypes.sizeof(value))
    except (AttributeError, OSError, RuntimeError):
        pass


def fit_popup_to_screen(popup: QWidget) -> None:
    """Keep Qt's chosen popup placement, but don't cover a taskbar or dock."""
    screen = QGuiApplication.screenAt(popup.geometry().center()) or popup.screen()
    if screen is None:
        return
    area = screen.availableGeometry()
    if not area.contains(popup.geometry()):
        popup.move(
            max(area.left(), min(popup.x(), area.right() + 1 - popup.width())),
            max(area.top(), min(popup.y(), area.bottom() + 1 - popup.height())),
        )


class _PopupThemeFilter(QObject):
    """Applies the cached QSS lazily to newly opened dialogs and context menus."""

    def __init__(self, theme_mgr: ThemeManager, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._mgr = theme_mgr

    def eventFilter(self, obj: QObject, event: QEvent | None) -> bool:  # noqa: N802
        if event is None:
            return False
        kind = event.type()
        if kind == QEvent.Type.Polish:
            # Choose an alpha-capable native surface before Qt creates the HWND.
            # Only tooltip labels, not Qt's transient effects or other tool windows.
            if isinstance(obj, QMenu) or (isinstance(obj, QLabel) and obj.windowType() == Qt.WindowType.ToolTip):
                obj.setWindowFlag(Qt.WindowType.FramelessWindowHint)
                obj.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
                if isinstance(obj, QMenu):
                    # The first sizeHint must include our font and row padding.
                    self._mgr.apply_to_widget(obj)
        elif kind == QEvent.Type.Show and isinstance(obj, (QDialog, QMenu)) and obj.isWindow():
            if obj.objectName() != "MainWindow":
                self._mgr.apply_to_widget(obj)
                if isinstance(obj, QDialog):
                    apply_window_titlebar(obj)
                else:
                    fit_popup_to_screen(obj)
        return False


class ThemeManager(QObject):
    theme_changed = pyqtSignal(str, object)

    def __init__(self) -> None:
        super().__init__()
        self._mode = THEME_DARK
        self._resolved = THEME_DARK
        self._tokens = tok.DARK_TOKENS
        self._version = 1
        self._system_hooked = False
        self._style_initialized = False
        self._font_initialized = False
        self._ui_font_family = ""
        self._ui_font_style = ""
        self._mono_font_family = ""
        self._mono_font_style = ""
        self._ui_font_size = DEFAULT_UI_FONT_SIZE
        self._applied_mode: str | None = None
        self._applied_resolved: str | None = None
        self._popup_filter: _PopupThemeFilter | None = None

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def resolved(self) -> str:
        return self._resolved

    @property
    def tokens(self) -> tok.ThemeTokens:
        return self._tokens

    @property
    def version(self) -> int:
        return self._version

    @property
    def ui_font_family(self) -> str:
        return self._ui_font_family

    @property
    def ui_font_style(self) -> str:
        return self._ui_font_style

    @property
    def mono_font_family(self) -> str:
        return self._mono_font_family

    @property
    def mono_font_style(self) -> str:
        return self._mono_font_style

    @property
    def ui_font_size(self) -> int:
        return self._ui_font_size

    @property
    def font_size_delta(self) -> int:
        return self._ui_font_size - DEFAULT_UI_FONT_SIZE

    def typography_spec(self) -> tuple[str, str, str, str, int]:
        """Return `(ui_family, ui_style, mono_family, mono_style, ui_size)`."""
        return (
            self._ui_font_family,
            self._ui_font_style,
            self._mono_font_family,
            self._mono_font_style,
            self._ui_font_size,
        )

    def _sync_typography(self) -> None:
        global FONT_UI, FONT_SERIF, FONT_MONO, SANS_FAMILIES, SERIF_FAMILIES
        SANS_FAMILIES = build_ui_families(self._ui_font_family)
        SERIF_FAMILIES = list(SANS_FAMILIES)
        FONT_UI = build_ui_font_css(self._ui_font_family)
        FONT_SERIF = FONT_UI
        FONT_MONO = build_mono_font_css(self._mono_font_family)

    def _apply_app_font(self, app: QApplication) -> None:
        font = QFont()
        font.setFamilies(build_ui_families(self._ui_font_family))
        font.setPixelSize(self._ui_font_size)
        apply_font_style_to_qfont(font, self._ui_font_family, self._ui_font_style, mono=False)
        app.setFont(font)

    def set_typography(
        self,
        ui_font_family: str = "",
        mono_font_family: str = "",
        ui_font_size: int = DEFAULT_UI_FONT_SIZE,
        app: QApplication | None = None,
        *,
        ui_font_style: str = "",
        mono_font_style: str = "",
    ) -> tuple[str, str, int]:
        clean_ui = sanitize_font_family(ui_font_family)
        clean_mono = sanitize_font_family(mono_font_family)
        clean_size = _normalize_font_size(ui_font_size)
        clean_ui_style = sanitize_font_style(ui_font_style)
        clean_mono_style = sanitize_font_style(mono_font_style)
        if clean_ui_style and _qfontdb_styles(resolve_effective_font_family(clean_ui, mono=False)):
            clean_ui_style = resolve_font_style(clean_ui, clean_ui_style, mono=False)[0]
        if clean_mono_style and _qfontdb_styles(resolve_effective_font_family(clean_mono, mono=True)):
            clean_mono_style = resolve_font_style(clean_mono, clean_mono_style, mono=True)[0]
        if (
            clean_ui == self._ui_font_family
            and clean_mono == self._mono_font_family
            and clean_size == self._ui_font_size
            and clean_ui_style == self._ui_font_style
            and clean_mono_style == self._mono_font_style
        ):
            return (self._ui_font_family, self._mono_font_family, self._ui_font_size)
        self._ui_font_family = clean_ui
        self._ui_font_style = clean_ui_style
        self._mono_font_family = clean_mono
        self._mono_font_style = clean_mono_style
        self._ui_font_size = clean_size
        self._sync_typography()
        self._version += 1
        target_app = app or QApplication.instance()
        if isinstance(target_app, QApplication):
            self._apply_app_font(target_app)
            self._font_initialized = True
            for top in target_app.topLevelWidgets():
                if (
                    top.isVisible()
                    and isinstance(top, (QDialog, QMenu))
                    and top.objectName() != "MainWindow"
                ):
                    self.apply_to_widget(top, self._tokens)
        self.theme_changed.emit(self._resolved, self._tokens)
        return (self._ui_font_family, self._mono_font_family, self._ui_font_size)

    @property
    def current_stylesheet(self) -> str:
        return stylesheet(self._tokens)

    def apply_to_widget(self, widget: QWidget, active: tok.ThemeTokens | None = None) -> bool:
        """Apply active QSS to a widget subtree only when theme version changed."""
        target_version = self._version if active is None else None
        if target_version is not None and widget.property("_mcp_theme_version") == target_version:
            return False
        toks = active or self._tokens
        obj_name = widget.objectName()
        if obj_name in ("Sidebar", "TopBar", "ReferenceFooter", "ToastContainer"):
            qss = shell_stylesheet(toks)
        elif isinstance(widget, (QDialog, QMenu)) or widget.isWindow():
            qss = stylesheet(toks)
        else:
            qss = page_stylesheet(toks)
        widget.setStyleSheet(qss)
        if target_version is not None:
            widget.setProperty("_mcp_theme_version", target_version)
        return True

    def _hook_system_changes(self, app: QApplication) -> None:
        if self._popup_filter is None:
            self._popup_filter = _PopupThemeFilter(self, app)
            app.installEventFilter(self._popup_filter)
        if self._system_hooked:
            return
        self._system_hooked = True
        try:
            hints = app.styleHints()
            hints.colorSchemeChanged.connect(lambda *_: self._on_system_changed())
            # Optional on older supported Qt releases; never change the OS setting.
            accessibility = getattr(hints, "accessibility", lambda: None)()
            if accessibility is not None:
                accessibility.contrastPreferenceChanged.connect(lambda *_: self._on_contrast_changed())
        except AttributeError:
            pass

    def _on_contrast_changed(self) -> None:
        app: QApplication | None = QApplication.instance()
        if isinstance(app, QApplication):
            self.apply(app, self._mode)

    def _on_system_changed(self) -> None:
        if self._mode == THEME_SYSTEM:
            app = QApplication.instance()
            if isinstance(app, QApplication):
                self.apply(app, THEME_SYSTEM)

    def set_mode(self, mode: str, app: QApplication | None = None) -> str:
        normalized = mode if mode in THEME_MODES else THEME_DARK
        target_app = app or QApplication.instance()
        if isinstance(target_app, QApplication):
            self.apply(target_app, normalized)
        else:
            resolved, active = resolve_tokens(normalized)
            if self._applied_mode == normalized and self._tokens == active:
                return self._mode
            self._mode = normalized
            self._resolved = resolved
            self._tokens = active
            self._applied_mode = normalized
            self._applied_resolved = resolved
            self._version += 1
            _sync_globals(active)
            self.theme_changed.emit(resolved, active)
        return self._mode

    def refresh_translations(self) -> None:
        _sync_globals(self._tokens)

    def apply(self, app: QApplication, mode: str | None = None) -> None:
        if mode is not None:
            self._mode = mode if mode in THEME_MODES else THEME_DARK
        self._hook_system_changes(app)
        resolved, active = resolve_tokens(self._mode)
        if (
            self._style_initialized
            and self._applied_mode == self._mode
            and self._tokens == active
        ):
            return
        self._resolved = resolved
        self._tokens = active
        self._applied_mode = self._mode
        self._applied_resolved = resolved
        self._version += 1
        _sync_globals(active)

        if not self._style_initialized:
            cur_style = app.style()
            if cur_style is None or cur_style.objectName().lower() != "fusion":
                fusion = QStyleFactory.create("Fusion")
                if fusion is not None:
                    app.setStyle(fusion)
            self._style_initialized = True
        if not self._font_initialized:
            self._apply_app_font(app)
            self._font_initialized = True

        app.setPalette(_palette(active))
        if app.styleSheet():
            app.setStyleSheet("")
        for top in app.topLevelWidgets():
            if top.isVisible() and isinstance(top, (QDialog, QMenu)) and top.objectName() != "MainWindow":
                self.apply_to_widget(top, active)
                if isinstance(top, QDialog):
                    apply_window_titlebar(top)
        self.theme_changed.emit(resolved, active)


_MANAGER = ThemeManager()


def manager() -> ThemeManager:
    """Return global ThemeManager singleton."""
    return _MANAGER


def apply(app: QApplication, mode: str | None = None) -> None:
    """Apply active theme (or `mode`) to `QApplication`."""
    _MANAGER.apply(app, mode=mode)


def apply_to_widget(widget: QWidget, active: tok.ThemeTokens | None = None) -> bool:
    """Apply active QSS to a widget subtree only when theme version changed."""
    return _MANAGER.apply_to_widget(widget, active=active)
