"""Design tokens (Minimalist Graphite + Muted Emerald Desktop UI) for Dark and Light themes."""
from __future__ import annotations

from dataclasses import dataclass, replace

FONT_UI = '"Segoe UI Variable Text", "Segoe UI", "Inter", sans-serif'
FONT_MONO = '"Cascadia Mono", "JetBrains Mono", "Consolas", monospace'
SANS_FAMILIES = ("Segoe UI Variable Text", "Segoe UI", "Inter")
MONO_FAMILIES = ("Cascadia Mono", "JetBrains Mono", "Consolas")

# Unified spacing & geometry scale (logical Qt pixels)
SPACE_XS = 4
SPACE_SM = 6
SPACE_MD = 8
SPACE_LG = 12
SPACE_XL = 16
SPACE_2XL = 20
SPACE_3XL = 24

RADIUS_SM = 5
RADIUS_CONTROL = 6
RADIUS_MD = 8
RADIUS_CARD = 8
RADIUS_LG = 8

WINDOW_DEFAULT_W = 960
WINDOW_DEFAULT_H = 640
WINDOW_MIN_W = 800
WINDOW_MIN_H = 540

SIDEBAR_WIDTH = 184
SIDEBAR_COLLAPSED_WIDTH = 52
NAV_ITEM_HEIGHT = 34
CONTROL_HEIGHT = 32
SETTING_ROW_HEIGHT = 38
TABLE_ROW_HEIGHT = 34
ICON_SIZE = 16
SCROLLBAR_EXTENT = 14
SCROLLBAR_THUMB_MIN = 30

# Logical px relative to the chosen body size, shared by QSS and native painters.
FONT_ROLE_OFFSETS = {"body": 0, "caption": -1, "section": 2, "title": 10, "mono": -1}


@dataclass(frozen=True)
class ThemeTokens:
    name: str
    bg: str
    sidebar: str
    surface: str
    elevated: str
    control: str
    control_hover: str
    control_pressed: str
    active: str
    input: str
    hairline: str
    border: str
    border_strong: str
    text_strong: str
    text: str
    text_muted: str
    text_faint: str
    accent: str
    accent_hover: str
    accent_strong: str
    accent_pressed: str
    accent_text: str
    accent_soft_bg: str
    accent_soft_border: str
    btn_emphasis: str
    btn_emphasis_hover: str
    btn_emphasis_pressed: str
    btn_emphasis_border: str
    btn_emphasis_text: str
    link: str
    ok: str
    ok_soft_bg: str
    ok_soft_border: str
    warn: str
    warn_soft_bg: str
    warn_soft_border: str
    err: str
    err_soft_bg: str
    err_soft_border: str
    idle: str
    focus_ring: str
    scroll_thumb: str
    scroll_thumb_hover: str
    selection_text: str
    disabled_text: str
    workspace_stops: tuple[str, str, str]
    workspace_panel: str
    workspace_inset: str
    workspace_outline: str
    forced_colors: bool = False

    @property
    def control_text(self) -> str:
        return self.btn_emphasis_text if self.forced_colors else self.text_strong


DARK_TOKENS = ThemeTokens(
    name="dark",
    bg="#151617",
    sidebar="#1B1C1E",
    surface="#202124",
    elevated="#252629",
    control="#2C2E31",
    control_hover="#303944",
    control_pressed="#3D4044",
    active="#334555",
    input="#1D1F21",
    hairline="#2B2D30",
    border="#35373B",
    border_strong="#484B50",
    text_strong="#F0F0F2",
    text="#EDEEF0",
    text_muted="#AAB4BE",
    text_faint="#99A3AE",
    accent="#69B78B",
    accent_hover="#286B43",
    accent_strong="#2F7A4D",
    accent_pressed="#225C39",
    accent_text="#FFFFFF",
    accent_soft_bg="#1B2B22",
    accent_soft_border="#2D4D3B",
    btn_emphasis="#35383D",
    btn_emphasis_hover="#3F4349",
    btn_emphasis_pressed="#2C2E33",
    btn_emphasis_border="#4C5058",
    btn_emphasis_text="#F0F0F2",
    link="#69B78B",
    ok="#7FC5A1",
    ok_soft_bg="#1B2B22",
    ok_soft_border="#2D4D3B",
    warn="#D9A65C",
    warn_soft_bg="#2B2418",
    warn_soft_border="#4F3F24",
    err="#F28C8C",
    err_soft_bg="#2C1C1D",
    err_soft_border="#542F31",
    idle="#8D9199",
    focus_ring="#8BBEA9",
    scroll_thumb="#8C98A4",
    scroll_thumb_hover="#97A0A8",
    selection_text="#F0F0F2",
    disabled_text="#8D9199",
    workspace_stops=("#1E2830", "#1A1F27", "#231F28"),
    workspace_panel="#232B34",
    workspace_inset="#1E262F",
    workspace_outline="#34404A",
)

LIGHT_TOKENS = ThemeTokens(
    name="light",
    bg="#F7F8F9",
    sidebar="#EFEFF2",
    surface="#FFFFFF",
    elevated="#FFFFFF",
    control="#ECEEF0",
    control_hover="#E3EBF2",
    control_pressed="#D6DAE0",
    active="#D3E1EC",
    input="#FFFFFF",
    hairline="#E2E4E8",
    border="#D1D5DC",
    border_strong="#B4BAC4",
    text_strong="#141517",
    text="#232529",
    text_muted="#555961",
    text_faint="#5B626D",
    accent="#1F6E43",
    accent_hover="#1E5E3B",
    accent_strong="#267349",
    accent_pressed="#184D30",
    accent_text="#FFFFFF",
    accent_soft_bg="#E9F4EE",
    accent_soft_border="#B8DEC8",
    btn_emphasis="#232529",
    btn_emphasis_hover="#33363C",
    btn_emphasis_pressed="#18191C",
    btn_emphasis_border="#232529",
    btn_emphasis_text="#FFFFFF",
    link="#1F6E43",
    ok="#1F6E43",
    ok_soft_bg="#EAF5EE",
    ok_soft_border="#B9DFC9",
    warn="#87570F",
    warn_soft_bg="#FDF6EA",
    warn_soft_border="#ECD3A4",
    err="#AF3535",
    err_soft_bg="#FDF1F1",
    err_soft_border="#F2C2C2",
    idle="#636871",
    focus_ring="#286548",
    scroll_thumb="#697583",
    scroll_thumb_hover="#616B74",
    selection_text="#141517",
    disabled_text="#636871",
    workspace_stops=("#D8EAF5", "#F0F2F7", "#F6E5E8"),
    workspace_panel="#FBFCFD",
    workspace_inset="#EAF0F5",
    workspace_outline="#CFD9E2",
)


def _linearize(channel_hex: str) -> float:
    c = int(channel_hex, 16) / 255.0
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def relative_luminance(hex_color: str) -> float:
    """Compute WCAG 2.1 relative luminance for a `#RRGGBB` color."""
    cleaned = hex_color.lstrip("#")
    if len(cleaned) != 6:
        raise ValueError(f"Expected #RRGGBB hex color, got {hex_color!r}")
    r = _linearize(cleaned[0:2])
    g = _linearize(cleaned[2:4])
    b = _linearize(cleaned[4:6])
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    """Compute WCAG 2.1 contrast ratio between two `#RRGGBB` colors."""
    l1 = relative_luminance(fg_hex)
    l2 = relative_luminance(bg_hex)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def system_contrast_tokens(colors: dict[str, str]) -> ThemeTokens:
    """Map Windows Contrast Theme pairs without changing the saved application mode."""
    window, text = colors["window"], colors["text"]
    face, button = colors["control"], colors["control_text"]
    select, selected = colors["highlight"], colors["highlight_text"]
    base = LIGHT_TOKENS if relative_luminance(window) >= relative_luminance(text) else DARK_TOKENS
    # Keep meaningful text at the OS foreground, even when its disabled colour is faint.
    ring = max((text, select), key=lambda c: min(contrast_ratio(c, bg) for bg in (window, face)))
    return replace(
        base, forced_colors=True, bg=window, sidebar=window, surface=window, elevated=window,
        workspace_stops=(window, window, window), workspace_panel=window, workspace_inset=window, workspace_outline=button,
        input=window, control=face, control_hover=face, control_pressed=face, active=select,
        hairline=button, border=button, border_strong=button, text_strong=text, text=text,
        text_muted=text, text_faint=text, focus_ring=ring, scroll_thumb=text, scroll_thumb_hover=ring,
        selection_text=selected, disabled_text=colors["disabled"], accent=colors["link"], accent_hover=select, accent_strong=select,
        accent_pressed=select, accent_text=selected, accent_soft_bg=window, accent_soft_border=button,
        btn_emphasis=face, btn_emphasis_hover=face, btn_emphasis_pressed=face, btn_emphasis_border=button,
        btn_emphasis_text=button, link=colors["link"], ok=text, warn=text, err=text, idle=text,
        ok_soft_bg=window, warn_soft_bg=window, err_soft_bg=window,
        ok_soft_border=button, warn_soft_border=button, err_soft_border=button,
    )
