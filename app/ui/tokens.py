"""Design tokens (Island graphite and porcelain) for Dark and Light themes."""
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

RADIUS_SM = 8
RADIUS_CONTROL = 10
RADIUS_MD = 12
RADIUS_CARD = 14
RADIUS_LG = 18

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
    workspace_halo: str
    island_edge: tuple[str, str, str]
    forced_colors: bool = False

    @property
    def control_text(self) -> str:
        return self.btn_emphasis_text if self.forced_colors else self.text_strong


DARK_TOKENS = ThemeTokens(
    name="dark",
    bg="#151617",
    sidebar="#10161F",
    surface="#11141A",
    elevated="#22262F",
    control="#2B303A",
    control_hover="#343D4C",
    control_pressed="#202633",
    active="#26364F",
    input="#101319",
    hairline="#282D37",
    border="#3D4552",
    border_strong="#586577",
    text_strong="#F7F9FE",
    text="#E3E8F0",
    text_muted="#B1BCCF",
    text_faint="#A3AEC2",
    accent="#A9CAFC",
    accent_hover="#485F8D",
    accent_strong="#506997",
    accent_pressed="#384C72",
    accent_text="#FFFFFF",
    accent_soft_bg="#1F2A3D",
    accent_soft_border="#344967",
    btn_emphasis="#364665",
    btn_emphasis_hover="#42577D",
    btn_emphasis_pressed="#273652",
    btn_emphasis_border="#526A91",
    btn_emphasis_text="#F7F9FE",
    link="#AACDFF",
    ok="#8BC6A7",
    ok_soft_bg="#192B26",
    ok_soft_border="#304C43",
    warn="#FFC46B",
    warn_soft_bg="#2E261D",
    warn_soft_border="#4E4030",
    err="#F79CA5",
    err_soft_bg="#322127",
    err_soft_border="#533641",
    idle="#9EA8BB",
    focus_ring="#ABC0E4",
    scroll_thumb="#8595AE",
    scroll_thumb_hover="#AABBD2",
    selection_text="#F6F8FF",
    disabled_text="#939DAE",
    workspace_stops=("#101C28", "#0C0E13", "#1C1727"),
    workspace_panel="#191B21",
    workspace_inset="#151922",
    workspace_outline="#30343F",
    workspace_halo="#20354A",
    island_edge=("#68BAFF", "#8099FF", "#AC87FF"),
)

LIGHT_TOKENS = ThemeTokens(
    name="light",
    bg="#F7F8F9",
    sidebar="#ECF1F9",
    surface="#F0F3F9",
    elevated="#FFFFFF",
    control="#EDF1F7",
    control_hover="#E2EAF5",
    control_pressed="#D4DFEE",
    active="#D9E5F8",
    input="#FFFFFF",
    hairline="#D8DFEA",
    border="#CED6E4",
    border_strong="#9EAFC4",
    text_strong="#14161A",
    text="#232B38",
    text_muted="#4C586B",
    text_faint="#515F73",
    accent="#27588D",
    accent_hover="#355781",
    accent_strong="#415E89",
    accent_pressed="#2F466A",
    accent_text="#FFFFFF",
    accent_soft_bg="#E7EFFC",
    accent_soft_border="#C5D6EE",
    btn_emphasis="#263A59",
    btn_emphasis_hover="#354F77",
    btn_emphasis_pressed="#192A47",
    btn_emphasis_border="#263A59",
    btn_emphasis_text="#FFFFFF",
    link="#24558C",
    ok="#106341",
    ok_soft_bg="#E7F3EE",
    ok_soft_border="#C9E2D5",
    warn="#824D00",
    warn_soft_bg="#F8F2E8",
    warn_soft_border="#E8D8BF",
    err="#A52B34",
    err_soft_bg="#FCEDF0",
    err_soft_border="#EAD1D7",
    idle="#5B6270",
    focus_ring="#586983",
    scroll_thumb="#657389",
    scroll_thumb_hover="#485A75",
    selection_text="#152943",
    disabled_text="#606B7D",
    workspace_stops=("#D8EDF9", "#F2F4F9", "#F7EBF6"),
    workspace_panel="#FBFCFE",
    workspace_inset="#EFF3F9",
    workspace_outline="#D3DAE6",
    workspace_halo="#E2EDFC",
    island_edge=("#145B96", "#394DA0", "#6B419E"),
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
        workspace_halo=window, island_edge=(ring, ring, ring),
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
