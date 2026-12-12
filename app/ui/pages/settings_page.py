"""Settings page with independent categories and existing settings controllers."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from PyQt6.QtCore import QRectF, QSize, QSignalBlocker, Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QColor, QDesktopServices, QFont, QGuiApplication, QPainter, QResizeEvent
from PyQt6.QtWidgets import (
    QButtonGroup,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QVBoxLayout,
    QPushButton,
    QSizePolicy,
    QWidget,
)

from app import __version__
from app.config import (
    DEFAULT_FONT_STYLE,
    DEFAULT_UI_FONT_SIZE,
    ISLAND_DENSITIES,
    ISLAND_DISPLAY_MODES,
    ISLAND_EVENT_CATEGORIES,
    ISLAND_EXPAND_TRIGGERS,
    ISLAND_IDLE_MODES,
    ISLAND_NEON_LEVELS,
    ISLAND_POSITIONS,
    ISLAND_SOUND_MODES,
    ISLAND_STYLES,
    LOG_LEVEL_NAMES,
    MAX_UI_FONT_SIZE,
    MIN_UI_FONT_SIZE,
    Settings,
)
from app.core import autostart
from app.core.logging_manager import get_logging_manager
from app.core.redaction import SecretRedactor
from app.paths import automation_dir_path, user_data_dir
from app.ui import icons, theme
from app.ui.components.cards import Divider, FlowLayout, Section, SettingRow
from app.ui.components.extension_ui_renderer import (
    ExtensionDeclarativeDialog,
    ExtensionUiRenderer,
    copy_text_to_clipboard,
)
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.safe_spin import SafeSpinBox
from app.ui.components.silent_dialog import SilentMessageBox
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.i18n import LANG_EN, LANG_RU, LANG_SYSTEM, i18n, tr
from app.ui.pages.base import PageScaffold
from app.ui.update_controller import UpdateUiController
from app.ui.dynamic_island import ISLAND_PALETTE, MINIMAL_IDLE_SIZE, paint_island_chrome, paint_mcp_glyph
from app.ui.global_hotkey import ALLOWED_GLOBAL_HOTKEY_PRESETS
from app.updater.manager import UpdateCheckSnapshot, UpdateManager
from app.updater.models import OFFICIAL_REPO, UpdateBlockReason, UpdateError, UpdateState, parse_semver
from backend.agent_adapters import describe_agent_integrations
from backend.backup import BackupManager


class IslandLivePreviewWidget(QFrame):
    """Compact live style preview for Notch / Capsule and neon intensity (no fake connections)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self._style_mode = "notch"
        self._neon_level = "soft"
        self._preview_state = "active"

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(8)

        txt_col = QVBoxLayout()
        txt_col.setContentsMargins(0, 0, 0, 0)
        txt_col.setSpacing(2)
        self.title_lbl = QLabel(self)
        self.title_lbl.setObjectName("FieldLabel")
        self.title_lbl.setWordWrap(True)
        self.hint_lbl = QLabel(self)
        self.hint_lbl.setObjectName("ServiceDetail")
        self.hint_lbl.setWordWrap(True)
        txt_col.addWidget(self.title_lbl)
        txt_col.addWidget(self.hint_lbl)
        root.addLayout(txt_col)

        seg_row = QHBoxLayout()
        seg_row.setContentsMargins(0, 0, 0, 0)
        seg_row.setSpacing(0)
        seg = QFrame(self)
        seg.setObjectName("SegmentGroup")
        s_lay = QHBoxLayout(seg)
        s_lay.setContentsMargins(2, 2, 2, 2)
        s_lay.setSpacing(2)
        self._state_group = QButtonGroup(self)
        self._state_group.setExclusive(True)
        self.state_buttons: dict[str, QPushButton] = {}
        for st_key in ("idle", "connecting", "active"):
            btn = QPushButton(seg)
            btn.setObjectName("Segment")
            btn.setCheckable(True)
            btn.setFixedHeight(24)
            btn.setStyleSheet("padding: 2px 8px; min-width: 0px;")
            btn.clicked.connect(lambda _c=False, k=st_key: self.set_preview_state(k))
            self._state_group.addButton(btn)
            self.state_buttons[st_key] = btn
            s_lay.addWidget(btn)
        self.state_buttons["active"].setChecked(True)
        seg_row.addWidget(seg)
        seg_row.addStretch(1)
        root.addLayout(seg_row)

        self.canvas = _IslandPreviewCanvas(self)
        root.addWidget(self.canvas)

    def set_preview_config(self, *, style_mode: str, neon_level: str) -> None:
        self._style_mode = style_mode if style_mode in ISLAND_STYLES else "notch"
        self._neon_level = neon_level if neon_level in ISLAND_NEON_LEVELS else "soft"
        self.canvas.configure(style_mode=self._style_mode, neon_level=self._neon_level, preview_state=self._preview_state)

    def set_preview_state(self, state_key: str) -> None:
        if state_key in self.state_buttons:
            self._preview_state = state_key
            self.state_buttons[state_key].setChecked(True)
            self.canvas.configure(style_mode=self._style_mode, neon_level=self._neon_level, preview_state=self._preview_state)

    def retranslate(self) -> None:
        self.title_lbl.setText(tr("settings.island.preview_title"))
        self.hint_lbl.setText(tr("settings.island.preview_hint"))
        for st_key, btn in self.state_buttons.items():
            btn.setText(tr(f"settings.island.preview_state.{st_key}"))
        self.canvas.update()


class _IslandPreviewCanvas(QWidget):
    """Paints a realistic desktop top bar + live Notch/Capsule chrome sample."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedHeight(74)
        self._style_mode = "notch"
        self._neon_level = "soft"
        self._preview_state = "active"

    def configure(self, *, style_mode: str, neon_level: str, preview_state: str) -> None:
        self._style_mode = style_mode
        self._neon_level = neon_level
        self._preview_state = preview_state
        self.update()

    def paintEvent(self, _event: Any) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        r = QRectF(self.rect())

        # Simulated desktop backdrop + top bar work-area boundary
        bg_c = QColor("#121622" if theme.manager().resolved == "dark" else "#DCE2EE")
        bar_c = QColor("#0B0D14" if theme.manager().resolved == "dark" else "#202534")
        path_bg = QRectF(0.5, 0.5, r.width() - 1.0, r.height() - 1.0)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(bg_c)
        painter.drawRoundedRect(path_bg, 8.0, 8.0)

        top_bar_h = 16.0
        painter.setBrush(bar_c)
        painter.drawRoundedRect(QRectF(0.5, 0.5, r.width() - 1.0, top_bar_h + 4.0), 8.0, 8.0)
        painter.fillRect(QRectF(0.5, 8.0, r.width() - 1.0, top_bar_h - 7.5), bar_c)

        is_notch = self._style_mode == "notch"
        u_state = {
            "idle": "idle",
            "connecting": "connecting",
            "active": "agent_working",
        }.get(self._preview_state, "agent_working")

        if self._preview_state == "idle":
            bw, bh = map(float, MINIMAL_IDLE_SIZE)
        else:
            bw, bh = (196.0, 32.0) if self._preview_state == "connecting" else (248.0, 38.0)
        bw = min(bw, max(110.0, r.width() - 56.0))
        bx = (r.width() - bw) * 0.5
        by = top_bar_h if is_notch else top_bar_h + 7.0
        body = QRectF(bx, by, bw, bh)

        paint_island_chrome(
            painter,
            body_rect=body,
            style=self._style_mode,
            neon_level=self._neon_level,
            underlying_state=u_state,
            expanded=False,
            docked_top=is_notch,
            minimal_idle=self._preview_state == "idle",
        )

        if self._preview_state != "idle":
            color = QColor(ISLAND_PALETTE.cyan)
            paint_mcp_glyph(painter, QRectF(body.left() + 12.0, body.center().y() - 7.5, 15.0, 15.0), color)
            painter.setBrush(color)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawEllipse(QRectF(body.right() - 18.0, body.center().y() - 3.5, 7.0, 7.0))

            font = QFont(self.font())
            font.setPixelSize(11)
            font.setWeight(QFont.Weight.DemiBold)
            painter.setFont(font)
            painter.setPen(QColor(ISLAND_PALETTE.text_primary))
            sample_txt = (
                tr("island.conn.connecting")
                if self._preview_state == "connecting"
                else "MCP · workspace_read"
            )
            txt_rect = QRectF(body.left() + 33.0, body.top(), body.width() - 58.0, body.height())
            painter.drawText(txt_rect, int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft), sample_txt)

        # Explicit DEMO badge so preview is never mistaken for live state (LH-09)
        badge_rect = QRectF(r.width() - 52.0, top_bar_h + 6.0, 44.0, 16.0)
        painter.setPen(QColor("#2D3859"))
        painter.setBrush(QColor(11, 13, 20, 215))
        painter.drawRoundedRect(badge_rect, 5.0, 5.0)
        b_font = QFont(self.font())
        b_font.setPixelSize(9)
        b_font.setWeight(QFont.Weight.Bold)
        painter.setFont(b_font)
        painter.setPen(QColor(ISLAND_PALETTE.cyan))
        painter.drawText(badge_rect, int(Qt.AlignmentFlag.AlignCenter), tr("settings.island.preview_demo_badge"))
        painter.end()


class SettingsPage(PageScaffold):
    theme_mode_selected = pyqtSignal(str)
    language_selected = pyqtSignal(str)
    font_settings_changed = pyqtSignal(dict)
    autostart_toggled = pyqtSignal(bool)
    start_on_launch_toggled = pyqtSignal(bool)
    minimize_toggled = pyqtSignal(bool)
    auto_restart_toggled = pyqtSignal(bool)
    logging_settings_changed = pyqtSignal(dict)
    island_settings_changed = pyqtSignal(dict)
    hooks_setup_requested = pyqtSignal()
    diagnostics_provider_selected = pyqtSignal(str)
    status_message = pyqtSignal(str, str)
    rich_toast_requested = pyqtSignal(dict)
    open_extension_page_requested = pyqtSignal(str)
    open_extension_manager_requested = pyqtSignal(str)
    backup_restored = pyqtSignal()
    restart_for_update_requested = pyqtSignal()

    def __init__(
        self,
        settings: Settings,
        cloudflared_path: str | None,
        tray_available: bool,
        *,
        config_root: Path | None = None,
        automation_dir: Path | None = None,
        redactor: SecretRedactor | None = None,
        update_controller: UpdateUiController | None = None,
        quit_for_update_callback: Callable[[], None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(scroll=True, parent=parent)
        self.settings = settings
        self._tray_available = tray_available
        self._config_root = Path(config_root) if config_root else user_data_dir()
        self._automation_dir = Path(automation_dir) if automation_dir else automation_dir_path(self._config_root)
        self._redactor = redactor or SecretRedactor()
        self._shutting_down = False
        self._active_download_toast = False
        self._owns_update_controller = update_controller is None
        self._update_controller = update_controller or UpdateUiController(
            settings=settings,
            config_root=self._config_root,
            quit_for_update_callback=quit_for_update_callback or self.restart_for_update_requested.emit,
            parent=self,
        )

        # Build each existing form once. Changing category has no side effects.
        self.categories = {
            "general": ("settings.category.general", self._build_startup_section(tray_available)),
            "appearance": ("settings.category.appearance", self._build_appearance_section()),
            "dynamic_island": ("settings.category.dynamic_island", self._build_dynamic_island_section()),
            "components": ("settings.category.components", self._build_components_section(cloudflared_path)),
            "logging": ("settings.category.logging", self._build_logging_section()),
            "backups": ("settings.category.backups", self._build_backups_section()),
            "updates": ("settings.category.updates", self._build_updates_section()),
            "about": ("settings.category.about", self._build_about_section()),
        }
        self.category_buttons: dict[str, QPushButton] = {}
        self._category_group = QButtonGroup(self)
        self._category_group.setExclusive(True)
        self.category_nav = QWidget()
        self.category_nav.setObjectName("ReferenceCategories")
        self.category_nav.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        nav = QVBoxLayout(self.category_nav)
        nav.setContentsMargins(0, 0, 12, 0)
        nav.setSpacing(3)
        self.category_nav.setFixedWidth(205)
        self.category_combo = SafeComboBox()
        self.category_combo.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.category_combo.hide()
        self.header_actions.addWidget(self.category_combo)
        forms = QVBoxLayout()
        forms.setContentsMargins(0, 0, 0, 0)
        forms.setSpacing(8)
        for key, (_, section) in self.categories.items():
            button = QPushButton()
            button.setObjectName("SettingsCategory")
            button.setCheckable(True)
            button.clicked.connect(lambda _checked=False, k=key: self.show_category(k))
            self._category_group.addButton(button)
            button.setFixedHeight(37)
            button.setIconSize(QSize(17, 17))
            self.category_buttons[key] = button
            self.category_combo.addItem("", key)
            nav.addWidget(button)
            forms.addWidget(section)
        nav.addStretch(1)
        forms.addStretch(1)
        self._nav_layout = nav
        self._forms_layout = forms
        self._ext_categories: dict[str, tuple[Any, Section, QPushButton]] = {}
        self._dirty_ext_categories: set[str] = set()
        self._ext_manager: Any = None
        host = QHBoxLayout()
        host.setSpacing(24)
        host.addWidget(self.category_nav)
        settings_surface = QWidget()
        settings_surface.setMaximumWidth(760)
        settings_surface.setLayout(forms)
        host.addWidget(settings_surface, 1)
        host.addStretch()
        self._category_layout = host
        self.content.addLayout(host, 1)
        self.current_category = "general"
        self.show_category("general")
        self.category_combo.currentIndexChanged.connect(self._category_combo_changed)
        self._connect_update_controller()
        self.sync_selections(settings.theme_mode, settings.language, settings.sidebar_collapsed)
        self.sync_font_settings(settings)
        self.sync_logging_settings(settings)
        self.sync_island_settings(settings)
        self._apply_updater_snapshot(self._update_controller.snapshot())
        self.retranslate()
        self.apply_theme()

    @property
    def update_manager(self) -> UpdateManager:
        return self._update_controller.update_manager

    @property
    def update_controller(self) -> UpdateUiController:
        return self._update_controller

    def show_category(self, key: str) -> None:
        if key not in self.categories:
            return
        if key != self.current_category and self._reference_scroll is not None:
            self._reference_scroll.verticalScrollBar().setValue(0)
        self.current_category = key
        for name, (_, section) in self.categories.items():
            section.setVisible(name == key)
        self.category_buttons[key].setChecked(True)
        with QSignalBlocker(self.category_combo):
            self.category_combo.setCurrentIndex(self.category_combo.findData(key))
        if key in self._dirty_ext_categories:
            self._dirty_ext_categories.discard(key)
            self._refresh_ext_category_section(key)

    def _category_combo_changed(self, _index: int) -> None:
        self.show_category(str(self.category_combo.currentData()))

    def resizeEvent(self, event: QResizeEvent | None) -> None:  # noqa: N802
        super().resizeEvent(event)
        if hasattr(self, "_category_layout"):
            self._sync_category_navigation()

    def _sync_category_navigation(self) -> None:
        # Use the current font, locale and extension labels; reserve the 12px
        # nav gutter and room for the semibold selection and keyboard focus.
        compact = self.window().width() <= 1000
        preferred = max(button.sizeHint().width() for button in self.category_buttons.values()) + 18
        width = max(164 if compact else 205, preferred)
        # Reserve more of the row for both labels and closed selectors at larger type sizes.
        form_width = 540 + 18 * max(0, theme.manager().font_size_delta)
        narrow = self.width() < 650 or width > min(248, self.width() - form_width)
        self.category_nav.setFixedWidth(min(width, 248))
        self.category_combo.setFixedWidth(min(300, width + 32))
        self._category_layout.setSpacing(16 if compact else 24)
        self.category_nav.setVisible(not narrow)
        self.category_combo.setVisible(narrow)

    def _build_about_section(self) -> Section:
        section = Section(spacing=8)
        self.about_title = section.header.title_label
        version = QLabel(f"MCP App {__version__}")
        version.setObjectName("SectionTitle")
        section.body.addWidget(version)
        repo = QLabel("github.com/SolasFor/MCP-app")
        repo.setObjectName("ServiceDetail")
        repo.setWordWrap(True)
        repo.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        section.body.addWidget(repo)
        return section

    # ------------------------------------------------------------------ sections
    def _build_appearance_section(self) -> Section:
        app_sec = Section(spacing=4)
        self.appearance_title = app_sec.header.title_label

        theme_seg = QFrame()
        theme_seg.setObjectName("SegmentGroup")
        t_box = QHBoxLayout(theme_seg)
        t_box.setContentsMargins(3, 3, 3, 3)
        t_box.setSpacing(2)
        self._theme_group = QButtonGroup(self)
        self._theme_group.setExclusive(True)
        self.theme_buttons: dict[str, QPushButton] = {}
        for mode in (theme.THEME_SYSTEM, theme.THEME_DARK, theme.THEME_LIGHT):
            btn = QPushButton()
            btn.setObjectName("Segment")
            btn.setCheckable(True)
            btn.clicked.connect(lambda _c=False, m=mode: self.theme_mode_selected.emit(m))
            self._theme_group.addButton(btn)
            self.theme_buttons[mode] = btn
            t_box.addWidget(btn)
        self._theme_row = SettingRow("", theme_seg)
        self.theme_label = self._theme_row.title_label
        app_sec.body.addWidget(self._theme_row)
        app_sec.body.addWidget(Divider())

        lang_seg = QFrame()
        lang_seg.setObjectName("SegmentGroup")
        l_box = QHBoxLayout(lang_seg)
        l_box.setContentsMargins(3, 3, 3, 3)
        l_box.setSpacing(2)
        self._lang_group = QButtonGroup(self)
        self._lang_group.setExclusive(True)
        self.lang_buttons: dict[str, QPushButton] = {}
        for lang in (LANG_SYSTEM, LANG_RU, LANG_EN):
            btn = QPushButton()
            btn.setObjectName("Segment")
            btn.setCheckable(True)
            btn.clicked.connect(lambda _c=False, code=lang: self.language_selected.emit(code))
            self._lang_group.addButton(btn)
            self.lang_buttons[lang] = btn
            l_box.addWidget(btn)
        self._lang_row = SettingRow("", lang_seg)
        self.lang_label = self._lang_row.title_label
        app_sec.body.addWidget(self._lang_row)
        app_sec.body.addWidget(Divider())

        self.ui_font_combo = SafeComboBox()
        self.ui_font_combo.setObjectName("UiFontCombo")
        self.ui_font_combo.setMinimumWidth(220)
        self.ui_font_combo.addItem("", "")
        for fam in theme.available_ui_font_families():
            self.ui_font_combo.addItem(fam, fam)
        self.ui_font_combo.currentIndexChanged.connect(self._on_ui_font_family_changed)
        self._ui_font_row = SettingRow("", self.ui_font_combo)
        self._ui_font_row.setMinimumHeight(52)
        app_sec.body.addWidget(self._ui_font_row)
        app_sec.body.addWidget(Divider())

        self.ui_font_style_combo = SafeComboBox()
        self.ui_font_style_combo.setObjectName("UiFontStyleCombo")
        self.ui_font_style_combo.setMinimumWidth(220)
        self.ui_font_style_combo.currentIndexChanged.connect(lambda _idx: self._emit_font_settings())
        self._ui_font_style_row = SettingRow("", self.ui_font_style_combo)
        self._ui_font_style_row.setMinimumHeight(52)
        app_sec.body.addWidget(self._ui_font_style_row)
        app_sec.body.addWidget(Divider())

        self.mono_font_combo = SafeComboBox()
        self.mono_font_combo.setObjectName("MonoFontCombo")
        self.mono_font_combo.setMinimumWidth(220)
        self.mono_font_combo.addItem("", "")
        for fam in theme.available_mono_font_families():
            self.mono_font_combo.addItem(fam, fam)
        self.mono_font_combo.currentIndexChanged.connect(self._on_mono_font_family_changed)
        self._mono_font_row = SettingRow("", self.mono_font_combo)
        self._mono_font_row.setMinimumHeight(52)
        app_sec.body.addWidget(self._mono_font_row)
        app_sec.body.addWidget(Divider())

        self.mono_font_style_combo = SafeComboBox()
        self.mono_font_style_combo.setObjectName("MonoFontStyleCombo")
        self.mono_font_style_combo.setMinimumWidth(220)
        self.mono_font_style_combo.currentIndexChanged.connect(lambda _idx: self._emit_font_settings())
        self._mono_font_style_row = SettingRow("", self.mono_font_style_combo)
        self._mono_font_style_row.setMinimumHeight(52)
        app_sec.body.addWidget(self._mono_font_style_row)
        app_sec.body.addWidget(Divider())

        size_controls = QWidget()
        s_box = QHBoxLayout(size_controls)
        s_box.setContentsMargins(0, 0, 0, 0)
        s_box.setSpacing(8)
        self.ui_font_size_spin = SafeSpinBox()
        self.ui_font_size_spin.setObjectName("UiFontSizeSpin")
        self.ui_font_size_spin.setRange(MIN_UI_FONT_SIZE, MAX_UI_FONT_SIZE)
        self.ui_font_size_spin.setSuffix(" px")
        self.ui_font_size_spin.valueChanged.connect(lambda _val: self._emit_font_settings())
        self.font_reset_btn = QPushButton()
        self.font_reset_btn.setObjectName("Secondary")
        self.font_reset_btn.clicked.connect(self._reset_font_settings)
        s_box.addWidget(self.ui_font_size_spin)
        s_box.addWidget(self.font_reset_btn)
        self._font_size_row = SettingRow("", size_controls)
        self._font_size_row.setMinimumHeight(52)
        app_sec.body.addWidget(self._font_size_row)
        app_sec.body.addWidget(Divider())

        self._font_preview_box = QFrame()
        self._font_preview_box.setObjectName("Card")
        pv_layout = QVBoxLayout(self._font_preview_box)
        pv_layout.setContentsMargins(12, 10, 12, 10)
        pv_layout.setSpacing(6)
        self._font_preview_hdr = QLabel()
        self._font_preview_hdr.setObjectName("Muted")
        self._font_preview_ui = QLabel()
        self._font_preview_ui.setWordWrap(True)
        self._font_preview_mono = QLabel()
        self._font_preview_mono.setWordWrap(True)
        pv_layout.addWidget(self._font_preview_hdr)
        pv_layout.addWidget(self._font_preview_ui)
        pv_layout.addWidget(self._font_preview_mono)
        app_sec.body.addWidget(self._font_preview_box)

        return app_sec

    def _build_startup_section(self, tray_available: bool) -> Section:
        start_sec = Section(spacing=4)
        self.startup_title = start_sec.header.title_label
        self.startup_subtitle = start_sec.header.subtitle_label
        start_sec.body.addWidget(Divider())

        self.autostart = ToggleSwitch()
        self.autostart.setEnabled(autostart.is_supported())
        self.autostart.setChecked(autostart.is_enabled())
        self.autostart.toggled.connect(self.autostart_toggled.emit)

        self.start_on_launch = ToggleSwitch()
        self.start_on_launch.setChecked(self.settings.start_services_on_launch)
        self.start_on_launch.toggled.connect(self.start_on_launch_toggled.emit)

        self.minimize = ToggleSwitch()
        self.minimize.setEnabled(tray_available)
        self.minimize.setChecked(tray_available and self.settings.minimize_to_tray_on_close)
        self.minimize.toggled.connect(self.minimize_toggled.emit)

        self.auto_restart = ToggleSwitch()
        self.auto_restart.setChecked(self.settings.auto_restart)
        self.auto_restart.toggled.connect(self.auto_restart_toggled.emit)

        self._autostart_row = SettingRow("", self.autostart)
        self._start_launch_row = SettingRow("", self.start_on_launch)
        self._minimize_row = SettingRow("", self.minimize)
        self._auto_restart_row = SettingRow("", self.auto_restart)
        for idx, r in enumerate((
            self._autostart_row,
            self._start_launch_row,
            self._minimize_row,
            self._auto_restart_row,
        )):
            if idx > 0:
                start_sec.body.addWidget(Divider())
            r.setMinimumHeight(54)
            start_sec.body.addWidget(r)
        return start_sec

    def _build_updates_section(self) -> Section:
        u_sec = Section(spacing=8)
        self._updater_hdr = u_sec.header
        self.updates_title = u_sec.header.title_label

        self.updater_version_lbl = QLabel()
        self.updater_version_lbl.setObjectName("ServiceDetail")
        self.updater_version_lbl.setWordWrap(True)
        u_sec.body.addWidget(self.updater_version_lbl)

        u_actions = FlowLayout(spacing=6)
        self.updater_check_btn = QPushButton()
        self.updater_check_btn.setObjectName("Accent")
        self.updater_check_btn.clicked.connect(self._on_update_action)
        u_actions.addWidget(self.updater_check_btn)

        self.updater_cancel_btn = QPushButton()
        self.updater_cancel_btn.setObjectName("Ghost")
        self.updater_cancel_btn.setEnabled(False)
        self.updater_cancel_btn.hide()
        self.updater_cancel_btn.clicked.connect(self.cancel_update_download)
        u_actions.addWidget(self.updater_cancel_btn)
        u_sec.body.addLayout(u_actions)

        self.updater_progress = QProgressBar()
        self.updater_progress.setRange(0, 100)
        self.updater_progress.setValue(0)
        self.updater_progress.setVisible(False)
        u_sec.body.addWidget(self.updater_progress)

        self.updater_status = QLabel()
        self.updater_status.setObjectName("Hint")
        self.updater_status.setWordWrap(True)
        u_sec.body.addWidget(self.updater_status)

        self.updater_block_lbl = QLabel()
        self.updater_block_lbl.setObjectName("Hint")
        self.updater_block_lbl.setWordWrap(True)
        u_sec.body.addWidget(self.updater_block_lbl)

        self.update_check_on_startup = ToggleSwitch()
        self.update_check_on_startup.setChecked(self.settings.update_check_on_startup is True)
        self.update_check_on_startup.clicked.connect(self._save_startup_check)
        self._startup_check_row = SettingRow("", self.update_check_on_startup)
        u_sec.body.addWidget(Divider())
        u_sec.body.addWidget(self._startup_check_row)
        return u_sec

    def _build_backups_section(self) -> Section:
        b_sec = Section(spacing=8)
        self._backup_hdr = b_sec.header
        self.backups_title = b_sec.header.title_label

        b_row = FlowLayout(spacing=6)
        self.backup_create_btn = QPushButton()
        self.backup_create_btn.setObjectName("Accent")
        self.backup_create_btn.clicked.connect(self._on_create_backup_clicked)
        self.backup_restore_btn = QPushButton()
        self.backup_restore_btn.setObjectName("Ghost")
        self.backup_restore_btn.clicked.connect(self._on_restore_backup_clicked)
        b_row.addWidget(self.backup_create_btn)
        b_row.addWidget(self.backup_restore_btn)
        b_sec.body.addLayout(b_row)

        self.backup_status = QLabel("")
        self.backup_status.setObjectName("Hint")
        self.backup_status.setWordWrap(True)
        b_sec.body.addWidget(self.backup_status)
        return b_sec

    def _build_logging_section(self) -> Section:
        log_sec = Section(spacing=6)
        self.logging_title = log_sec.header.title_label

        self.logging_enabled = ToggleSwitch()
        self.logging_auto_rotate = ToggleSwitch()
        self.logging_archive_enabled = ToggleSwitch()
        for sw in (self.logging_enabled, self.logging_auto_rotate, self.logging_archive_enabled):
            sw.toggled.connect(lambda _v: self._emit_logging_settings())

        self._log_enabled_row = SettingRow("", self.logging_enabled)
        self._log_rotate_row = SettingRow("", self.logging_auto_rotate)
        self._log_archive_row = SettingRow("", self.logging_archive_enabled)
        log_sec.body.addWidget(self._log_enabled_row)
        log_sec.body.addWidget(Divider())
        log_sec.body.addWidget(self._log_rotate_row)
        log_sec.body.addWidget(Divider())
        log_sec.body.addWidget(self._log_archive_row)
        log_sec.body.addSpacing(4)

        log_form = QFormLayout()
        log_form.setSpacing(8)
        log_form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        self.logging_level_combo = SafeComboBox()
        for lvl in LOG_LEVEL_NAMES:
            self.logging_level_combo.addItem(lvl, lvl)
        self.logging_level_combo.currentIndexChanged.connect(lambda _i: self._emit_logging_settings())

        self.logging_max_file_spin = SafeSpinBox()
        self.logging_max_file_spin.setRange(1, 512)
        self.logging_max_file_spin.setObjectName("UiInput")
        self.logging_max_file_spin.valueChanged.connect(lambda _v: self._emit_logging_settings())

        self.logging_retention_spin = SafeSpinBox()
        self.logging_retention_spin.setRange(1, 3650)
        self.logging_retention_spin.setObjectName("UiInput")
        self.logging_retention_spin.valueChanged.connect(lambda _v: self._emit_logging_settings())

        self.logging_max_total_spin = SafeSpinBox()
        self.logging_max_total_spin.setRange(10, 10240)
        self.logging_max_total_spin.setObjectName("UiInput")
        self.logging_max_total_spin.valueChanged.connect(lambda _v: self._emit_logging_settings())

        log_form.addRow(QLabel(), self.logging_level_combo)
        log_form.addRow(QLabel(), self.logging_max_file_spin)
        log_form.addRow(QLabel(), self.logging_retention_spin)
        log_form.addRow(QLabel(), self.logging_max_total_spin)
        self._logging_level_lbl = log_form.labelForField(self.logging_level_combo)
        self._logging_max_file_lbl = log_form.labelForField(self.logging_max_file_spin)
        self._logging_retention_lbl = log_form.labelForField(self.logging_retention_spin)
        self._logging_max_total_lbl = log_form.labelForField(self.logging_max_total_spin)
        for lbl in (
            self._logging_level_lbl,
            self._logging_max_file_lbl,
            self._logging_retention_lbl,
            self._logging_max_total_lbl,
        ):
            if isinstance(lbl, QLabel):
                lbl.setObjectName("FieldLabel")
                lbl.setWordWrap(True)
        log_sec.body.addLayout(log_form)

        log_dir = str(get_logging_manager().base_dir)
        log_path_row = QHBoxLayout()
        log_path_row.setSpacing(8)
        log_path_lbl = QLabel(log_dir)
        log_path_lbl.setObjectName("ServiceDetail")
        log_path_lbl.setTextFormat(Qt.TextFormat.PlainText)
        log_path_lbl.setWordWrap(True)
        log_path_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        log_path_lbl.setToolTip(log_dir)
        log_path_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        log_path_row.addWidget(log_path_lbl, 1)
        self.open_logs_folder_btn = QPushButton()
        self.open_logs_folder_btn.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(get_logging_manager().base_dir)))
        )
        log_path_row.addWidget(self.open_logs_folder_btn)
        log_sec.body.addLayout(log_path_row)
        return log_sec

    def _build_components_section(self, cloudflared_path: str | None) -> Section:
        comp_sec = Section(spacing=6)
        self.components_title = comp_sec.header.title_label

        cf_row = QHBoxLayout()
        cf_row.setSpacing(10)
        cf_lbl = QLabel("cloudflared")
        cf_lbl.setObjectName("FieldLabel")
        self._cf_found_path = cloudflared_path or ""
        cf_val = QLabel(self._cf_found_path or tr("settings.components.not_found"))
        cf_val.setObjectName("ServiceDetail")
        cf_val.setTextFormat(Qt.TextFormat.PlainText)
        cf_val.setWordWrap(True)
        cf_val.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        cf_val.setToolTip(self._cf_found_path or tr("settings.components.not_found"))
        cf_val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._cf_val = cf_val
        cf_row.addWidget(cf_lbl, 0)
        cf_row.addWidget(cf_val, 1)
        comp_sec.body.addLayout(cf_row)

        data_dir = str(self._config_root)
        data_row = QHBoxLayout()
        data_row.setSpacing(8)
        data_label = QLabel(data_dir)
        data_label.setObjectName("ServiceDetail")
        data_label.setTextFormat(Qt.TextFormat.PlainText)
        data_label.setWordWrap(True)
        data_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        data_label.setToolTip(data_dir)
        data_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        data_row.addWidget(data_label, 1)
        self.open_folder_btn = QPushButton()
        self.open_folder_btn.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(data_dir))
        )
        data_row.addWidget(self.open_folder_btn)
        comp_sec.body.addLayout(data_row)

        comp_sec.body.addWidget(Divider())
        self.diag_provider_combo = SafeComboBox()
        self.diag_provider_combo.setObjectName("DiagProviderCombo")
        self.diag_provider_combo.setMinimumWidth(240)
        self.diag_provider_combo.addItem("", "")
        self.diag_provider_combo.currentIndexChanged.connect(
            lambda _idx: self.diagnostics_provider_selected.emit(
                str(self.diag_provider_combo.currentData() or "")
            )
        )
        self._diag_provider_row = SettingRow("", self.diag_provider_combo)
        self._diag_provider_row.setMinimumHeight(52)
        comp_sec.body.addWidget(self._diag_provider_row)

        return comp_sec

    def _build_dynamic_island_section(self) -> Section:
        sec = Section(spacing=6)
        self.island_title = sec.header.title_label
        self.island_subtitle = QLabel()
        self.island_subtitle.setObjectName("ServiceDetail")
        self.island_subtitle.setWordWrap(True)
        sec.body.addWidget(self.island_subtitle)

        self.island_enabled_toggle = ToggleSwitch()
        self.island_enabled_toggle.toggled.connect(self._emit_island_settings)
        self._island_enabled_row = SettingRow("", self.island_enabled_toggle)
        sec.body.addWidget(self._island_enabled_row)

        self.island_preview = IslandLivePreviewWidget(sec)
        sec.body.addWidget(self.island_preview)

        def _configure_island_combo(cb: SafeComboBox, min_w: int = 148) -> SafeComboBox:
            cb.setMinimumWidth(min_w)
            cb.setMaximumWidth(352)
            cb.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
            return cb

        self.island_style_combo = _configure_island_combo(SafeComboBox(), 148)
        for st_mode in ISLAND_STYLES:
            self.island_style_combo.addItem("", st_mode)
        self.island_style_combo.currentIndexChanged.connect(lambda _i: self._emit_island_settings())
        self._island_style_row = SettingRow("", self.island_style_combo)
        sec.body.addWidget(self._island_style_row)

        self.island_neon_combo = _configure_island_combo(SafeComboBox(), 148)
        for n_lvl in ISLAND_NEON_LEVELS:
            self.island_neon_combo.addItem("", n_lvl)
        self.island_neon_combo.currentIndexChanged.connect(lambda _i: self._emit_island_settings())
        self._island_neon_row = SettingRow("", self.island_neon_combo)
        sec.body.addWidget(self._island_neon_row)

        self.island_density_combo = _configure_island_combo(SafeComboBox(), 148)
        for d_mode in ISLAND_DENSITIES:
            self.island_density_combo.addItem("", d_mode)
        self.island_density_combo.currentIndexChanged.connect(lambda _i: self._emit_island_settings())
        self._island_density_row = SettingRow("", self.island_density_combo)
        sec.body.addWidget(self._island_density_row)

        self.island_idle_mode_combo = _configure_island_combo(SafeComboBox(), 156)
        for im in ISLAND_IDLE_MODES:
            self.island_idle_mode_combo.addItem("", im)
        self.island_idle_mode_combo.currentIndexChanged.connect(lambda _i: self._emit_island_settings())
        self._island_idle_mode_row = SettingRow("", self.island_idle_mode_combo)
        sec.body.addWidget(self._island_idle_mode_row)

        self.island_idle_pin_toggle = ToggleSwitch()
        self.island_idle_pin_toggle.toggled.connect(self._emit_island_settings)
        self._island_idle_pin_row = SettingRow("", self.island_idle_pin_toggle)
        sec.body.addWidget(self._island_idle_pin_row)

        self.island_idle_widget_combo = _configure_island_combo(SafeComboBox(), 156)
        self.island_idle_widget_combo.addItem("", "")
        self.island_idle_widget_combo.currentIndexChanged.connect(lambda _i: self._emit_island_settings())
        self._island_idle_widget_row = SettingRow("", self.island_idle_widget_combo)
        sec.body.addWidget(self._island_idle_widget_row)

        self.island_display_combo = _configure_island_combo(SafeComboBox(), 156)
        for mode in ISLAND_DISPLAY_MODES:
            self.island_display_combo.addItem("", mode)
        self.island_display_combo.currentIndexChanged.connect(lambda _i: self._emit_island_settings())
        self._island_display_row = SettingRow("", self.island_display_combo)
        sec.body.addWidget(self._island_display_row)

        self.island_monitor_combo = _configure_island_combo(SafeComboBox(), 156)
        self._populate_island_monitors(self.settings.island_monitor)
        self.island_monitor_combo.currentIndexChanged.connect(lambda _i: self._emit_island_settings())
        self._island_monitor_row = SettingRow("", self.island_monitor_combo)
        sec.body.addWidget(self._island_monitor_row)

        self.island_position_combo = _configure_island_combo(SafeComboBox(), 156)
        for pos in ISLAND_POSITIONS:
            self.island_position_combo.addItem("", pos)
        self.island_position_combo.currentIndexChanged.connect(lambda _i: self._emit_island_settings())
        self._island_position_row = SettingRow("", self.island_position_combo)
        sec.body.addWidget(self._island_position_row)

        self.island_margin_top_spin = SafeSpinBox()
        self.island_margin_top_spin.setRange(0, 120)
        self.island_margin_top_spin.setMinimumWidth(96)
        self.island_margin_top_spin.valueChanged.connect(lambda _v: self._emit_island_settings())
        self._island_margin_top_row = SettingRow("", self.island_margin_top_spin)
        sec.body.addWidget(self._island_margin_top_row)

        self.island_margin_x_spin = SafeSpinBox()
        self.island_margin_x_spin.setRange(0, 240)
        self.island_margin_x_spin.setMinimumWidth(96)
        self.island_margin_x_spin.valueChanged.connect(lambda _v: self._emit_island_settings())
        self._island_margin_x_row = SettingRow("", self.island_margin_x_spin)
        sec.body.addWidget(self._island_margin_x_row)

        self.island_expand_combo = _configure_island_combo(SafeComboBox(), 156)
        for trig in ISLAND_EXPAND_TRIGGERS:
            self.island_expand_combo.addItem("", trig)
        self.island_expand_combo.currentIndexChanged.connect(lambda _i: self._emit_island_settings())
        self._island_expand_row = SettingRow("", self.island_expand_combo)
        sec.body.addWidget(self._island_expand_row)

        self.island_animations_toggle = ToggleSwitch()
        self.island_animations_toggle.toggled.connect(self._emit_island_settings)
        self._island_animations_row = SettingRow("", self.island_animations_toggle)
        sec.body.addWidget(self._island_animations_row)

        self.island_fullscreen_toggle = ToggleSwitch()
        self.island_fullscreen_toggle.toggled.connect(self._emit_island_settings)
        self._island_fullscreen_row = SettingRow("", self.island_fullscreen_toggle)
        sec.body.addWidget(self._island_fullscreen_row)

        self.island_sound_combo = _configure_island_combo(SafeComboBox(), 156)
        for snd in ISLAND_SOUND_MODES:
            self.island_sound_combo.addItem("", snd)
        self.island_sound_combo.currentIndexChanged.connect(lambda _i: self._emit_island_settings())
        self._island_sound_row = SettingRow("", self.island_sound_combo)
        sec.body.addWidget(self._island_sound_row)

        self.notifications_quiet_toggle = ToggleSwitch()
        self.notifications_quiet_toggle.toggled.connect(self._emit_island_settings)
        self._island_quiet_row = SettingRow("", self.notifications_quiet_toggle)
        sec.body.addWidget(self._island_quiet_row)

        self.global_palette_hotkey_toggle = ToggleSwitch()
        self.global_palette_hotkey_toggle.toggled.connect(self._emit_island_settings)
        self._island_hotkey_enabled_row = SettingRow("", self.global_palette_hotkey_toggle)
        sec.body.addWidget(self._island_hotkey_enabled_row)

        self.global_palette_hotkey_combo = _configure_island_combo(SafeComboBox(), 156)
        for hk in ALLOWED_GLOBAL_HOTKEY_PRESETS:
            self.global_palette_hotkey_combo.addItem(hk, hk)
        self.global_palette_hotkey_combo.currentIndexChanged.connect(lambda _i: self._emit_island_settings())
        self._island_hotkey_combo_row = SettingRow("", self.global_palette_hotkey_combo)
        sec.body.addWidget(self._island_hotkey_combo_row)

        self.global_palette_hotkey_status = QLabel()
        self.global_palette_hotkey_status.setObjectName("ServiceDetail")
        self.global_palette_hotkey_status.setWordWrap(True)
        sec.body.addWidget(self.global_palette_hotkey_status)

        sec.body.addWidget(Divider())
        self.island_categories_hdr = QLabel()
        self.island_categories_hdr.setObjectName("SectionTitle")
        self.island_categories_hdr.setWordWrap(True)
        sec.body.addWidget(self.island_categories_hdr)

        self.island_category_toggles: dict[str, ToggleSwitch] = {}
        self.island_category_rows: dict[str, SettingRow] = {}
        for cat in ISLAND_EVENT_CATEGORIES:
            sw = ToggleSwitch()
            sw.toggled.connect(self._emit_island_settings)
            row = SettingRow("", sw)
            self.island_category_toggles[cat] = sw
            self.island_category_rows[cat] = row
            sec.body.addWidget(row)

        sec.body.addWidget(Divider())
        self.island_agents_hdr = QLabel()
        self.island_agents_hdr.setObjectName("SectionTitle")
        self.island_agents_hdr.setWordWrap(True)
        sec.body.addWidget(self.island_agents_hdr)
        self.island_agents_hint = QLabel()
        self.island_agents_hint.setObjectName("ServiceDetail")
        self.island_agents_hint.setWordWrap(True)
        sec.body.addWidget(self.island_agents_hint)
        self.island_agents_summary = QLabel()
        self.island_agents_summary.setObjectName("ServiceDetail")
        self.island_agents_summary.setWordWrap(True)
        self.island_agents_summary.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        sec.body.addWidget(self.island_agents_summary)

        hooks_row = QHBoxLayout()
        hooks_row.setContentsMargins(0, 4, 0, 0)
        hooks_row.setSpacing(8)
        self.hooks_setup_btn = QPushButton()
        self.hooks_setup_btn.setObjectName("Ghost")
        self.hooks_setup_btn.clicked.connect(self.hooks_setup_requested.emit)
        hooks_row.addWidget(self.hooks_setup_btn)
        hooks_row.addStretch(1)
        sec.body.addLayout(hooks_row)
        return sec

    def _populate_island_monitors(self, selected: str) -> None:
        with QSignalBlocker(self.island_monitor_combo):
            self.island_monitor_combo.clear()
            self.island_monitor_combo.addItem(tr("settings.island.monitor.primary"), "primary")
            self.island_monitor_combo.addItem(tr("settings.island.monitor.active"), "active")
            for scr in QGuiApplication.screens():
                name = scr.name()
                geo = scr.geometry()
                dpr = int(round(float(scr.devicePixelRatio() or 1.0) * 100))
                self.island_monitor_combo.addItem(
                    f"{name} ({geo.width()}×{geo.height()} · {dpr}%)",
                    name,
                )
            if selected and self.island_monitor_combo.findData(selected) < 0:
                self.island_monitor_combo.addItem(selected, selected)
            idx = self.island_monitor_combo.findData(selected)
            self.island_monitor_combo.setCurrentIndex(idx if idx >= 0 else 0)

    def populate_island_widgets_combo(self, options: list[tuple[str, str]], selected_id: str) -> None:
        with QSignalBlocker(self.island_idle_widget_combo):
            self.island_idle_widget_combo.clear()
            self.island_idle_widget_combo.addItem(tr("settings.island.idle_widget_none"), "")
            for wid, label in options:
                self.island_idle_widget_combo.addItem(label, wid)
            if selected_id and self.island_idle_widget_combo.findData(selected_id) < 0:
                self.island_idle_widget_combo.addItem(selected_id, selected_id)
            idx = self.island_idle_widget_combo.findData(selected_id)
            self.island_idle_widget_combo.setCurrentIndex(idx if idx >= 0 else 0)

    def set_hotkey_status(self, status: str, hotkey: str) -> None:
        self._last_hotkey_status = (status, hotkey)
        if status == "registered":
            self.global_palette_hotkey_status.setText(tr("settings.island.hotkey_status_ok", hotkey=hotkey))
        elif status == "conflict":
            self.global_palette_hotkey_status.setText(tr("settings.island.hotkey_status_conflict", hotkey=hotkey))
        else:
            self.global_palette_hotkey_status.setText(tr("settings.island.hotkey_status_off"))

    def sync_island_settings(self, settings: Settings) -> None:
        controls: tuple[Any, ...] = (
            self.island_enabled_toggle,
            self.island_style_combo,
            self.island_neon_combo,
            self.island_density_combo,
            self.island_idle_mode_combo,
            self.island_idle_pin_toggle,
            self.island_idle_widget_combo,
            self.island_display_combo,
            self.island_monitor_combo,
            self.island_position_combo,
            self.island_margin_top_spin,
            self.island_margin_x_spin,
            self.island_expand_combo,
            self.island_animations_toggle,
            self.island_fullscreen_toggle,
            self.island_sound_combo,
            self.notifications_quiet_toggle,
            self.global_palette_hotkey_toggle,
            self.global_palette_hotkey_combo,
            *self.island_category_toggles.values(),
        )
        for w in controls:
            w.blockSignals(True)
        try:
            self.island_enabled_toggle.setChecked(bool(settings.island_enabled))
            self._populate_island_monitors(settings.island_monitor)
            hk_val = getattr(settings, "global_palette_hotkey", "Ctrl+Alt+Space")
            if hk_val and self.global_palette_hotkey_combo.findData(hk_val) < 0:
                self.global_palette_hotkey_combo.addItem(hk_val, hk_val)
            w_val = getattr(settings, "island_idle_widget_id", "")
            if w_val and self.island_idle_widget_combo.findData(w_val) < 0:
                self.island_idle_widget_combo.addItem(w_val, w_val)
            for combo, val in (
                (self.island_style_combo, getattr(settings, "island_style", "notch")),
                (self.island_neon_combo, getattr(settings, "island_neon_level", "soft")),
                (self.island_density_combo, getattr(settings, "island_density", "compact")),
                (self.island_idle_mode_combo, getattr(settings, "island_idle_mode", "minimal")),
                (self.island_idle_widget_combo, w_val),
                (self.island_display_combo, settings.island_display_mode),
                (self.island_position_combo, settings.island_position),
                (self.island_expand_combo, settings.island_expand_trigger),
                (self.island_sound_combo, settings.island_sound_mode),
                (self.global_palette_hotkey_combo, hk_val),
            ):
                idx = combo.findData(val)
                combo.setCurrentIndex(idx if idx >= 0 else 0)
            self.island_idle_pin_toggle.setChecked(bool(getattr(settings, "island_idle_pinned", False)))
            self.island_margin_top_spin.setValue(int(settings.island_margin_top))
            self.island_margin_x_spin.setValue(int(settings.island_margin_x))
            self.island_animations_toggle.setChecked(bool(settings.island_animations_enabled))
            self.island_fullscreen_toggle.setChecked(bool(settings.island_hide_fullscreen))
            self.notifications_quiet_toggle.setChecked(bool(getattr(settings, "notifications_quiet_mode", False)))
            self.global_palette_hotkey_toggle.setChecked(bool(getattr(settings, "global_palette_hotkey_enabled", False)))
            enabled_cats = set(settings.island_categories)
            for cat, sw in self.island_category_toggles.items():
                sw.setChecked(cat in enabled_cats)
            self.island_preview.set_preview_config(
                style_mode=str(self.island_style_combo.currentData() or "notch"),
                neon_level=str(self.island_neon_combo.currentData() or "soft"),
            )
        finally:
            for w in controls:
                w.blockSignals(False)

    def _emit_island_settings(self, *_args: Any) -> None:
        style_val = str(self.island_style_combo.currentData() or "notch")
        neon_val = str(self.island_neon_combo.currentData() or "soft")
        self.island_preview.set_preview_config(style_mode=style_val, neon_level=neon_val)
        selected_cats = [
            cat for cat in ISLAND_EVENT_CATEGORIES if self.island_category_toggles[cat].isChecked()
        ]
        self.island_settings_changed.emit(
            {
                "island_enabled": self.island_enabled_toggle.isChecked(),
                "island_style": style_val,
                "island_neon_level": neon_val,
                "island_density": str(self.island_density_combo.currentData() or "compact"),
                "island_idle_mode": str(self.island_idle_mode_combo.currentData() or "minimal"),
                "island_idle_pinned": self.island_idle_pin_toggle.isChecked(),
                "island_idle_widget_id": str(self.island_idle_widget_combo.currentData() or ""),
                "island_display_mode": str(self.island_display_combo.currentData() or "always"),
                "island_monitor": str(self.island_monitor_combo.currentData() or "primary"),
                "island_position": str(self.island_position_combo.currentData() or "top_center"),
                "island_margin_top": int(self.island_margin_top_spin.value()),
                "island_margin_x": int(self.island_margin_x_spin.value()),
                "island_expand_trigger": str(self.island_expand_combo.currentData() or "click"),
                "island_animations_enabled": self.island_animations_toggle.isChecked(),
                "island_hide_fullscreen": self.island_fullscreen_toggle.isChecked(),
                "island_sound_mode": str(self.island_sound_combo.currentData() or "off"),
                "notifications_quiet_mode": self.notifications_quiet_toggle.isChecked(),
                "global_palette_hotkey_enabled": self.global_palette_hotkey_toggle.isChecked(),
                "global_palette_hotkey": str(self.global_palette_hotkey_combo.currentData() or "Ctrl+Alt+Space"),
                "island_categories": selected_cats,
            }
        )

    def _refresh_agent_adapters_summary(self) -> None:
        cfg_agents: set[str] = set()
        ext_mgr = getattr(self, "_ext_manager", None)
        if ext_mgr is not None:
            try:
                for item in ext_mgr.list_extensions():
                    if bool(item.get("enabled")) and str(item.get("category") or "") == "agents":
                        cfg_agents.update({"codex", "antigravity"})
                        break
            except Exception:  # noqa: BLE001
                pass
        info = describe_agent_integrations(configured_agents=cfg_agents)
        lines: list[str] = []
        for key in ("codex", "claude_code", "antigravity"):
            entry = info.get(key) or {}
            name = str(entry.get("display_name") or key)
            r_state = str(entry.get("readiness_state") or "unavailable")
            r_label = tr(f"island.agent_state.{r_state}")
            cli_txt = tr("settings.island.agent_cli_yes" if entry.get("cli_detected") else "settings.island.agent_cli_no")
            caps = entry.get("capabilities") or {}
            avail = [k for k, v in caps.items() if v == "available"]
            not_ver = [k for k, v in caps.items() if v == "NOT_VERIFIED"]
            unsup = list(entry.get("unsupported_features") or [k for k, v in caps.items() if v not in ("available", "NOT_VERIFIED")])
            extra = f" | NOT_VERIFIED: {', '.join(not_ver)}" if not_ver else ""
            lines.append(
                f"• {name} [{r_label} · {cli_txt}] — OK: {', '.join(avail)}{extra} | {tr('island.agent_state.unsupported')}: {', '.join(unsup)}"
            )
        self.island_agents_summary.setText("\n".join(lines))

    # ------------------------------------------------------------------ updater wiring
    def _connect_update_controller(self) -> None:
        uc = self._update_controller
        uc.snapshot_changed.connect(self._apply_updater_snapshot)
        uc.progress_changed.connect(self._on_updater_progress)
        uc.checking_started.connect(self._on_checking_started)
        uc.download_started.connect(self._on_download_started)
        uc.status_message.connect(self._on_controller_status_message)

    def _on_controller_status_message(self, msg: str, level: str) -> None:
        if not self._shutting_down:
            self.status_message.emit(msg, level)

    def _on_checking_started(self) -> None:
        if self._shutting_down:
            return
        self.updater_check_btn.setEnabled(False)
        self._updater_busy = True
        self.updater_status.setText(tr("automation.updater.checking"))

    def _on_download_started(self) -> None:
        if self._shutting_down:
            return
        self.updater_check_btn.setEnabled(False)
        self._updater_busy = True
        self._active_download_toast = True
        self.updater_cancel_btn.show()
        self.updater_cancel_btn.setEnabled(True)
        self.updater_progress.setVisible(True)
        self.updater_progress.setValue(0)
        self.rich_toast_requested.emit({
            "toast_id": "app_update",
            "variant": "progress",
            "title": tr("toast.title.progress"),
            "description": tr("automation.updater.downloading", done=0, total=0),
            "progress": 0,
            "timeout_ms": 0,
        })

    def _save_startup_check(self, enabled: bool) -> None:
        if not self._update_controller.set_startup_check(enabled):
            self.update_check_on_startup.setChecked(self.settings.update_check_on_startup is True)
            self.status_message.emit(tr("settings.updates.save_failed"), "error")

    def maybe_run_startup_auto_check(self) -> None:
        self._update_controller.maybe_run_startup_auto_check()

    def check_for_updates(self) -> None:
        self._update_controller.check_for_updates(force=True)

    def download_staged_update(self) -> None:
        self._update_controller.download_staged_update(install_after=True)

    def cancel_update_download(self) -> None:
        self._update_controller.cancel_download()
        self.updater_cancel_btn.setEnabled(False)

    def restart_and_install_update(self) -> None:
        self._update_controller.request_restart_and_install()

    def _on_update_action(self) -> None:
        if getattr(self, "_updater_busy", False):
            return
        snap = getattr(self, "_updater_display_snapshot", self._update_controller.snapshot())
        if snap.state == UpdateState.MANUAL_AVAILABLE:
            QDesktopServices.openUrl(QUrl(f"https://github.com/{OFFICIAL_REPO}/releases/latest"))
        elif (snap.manifest is not None and snap.state == UpdateState.READY_TO_INSTALL
              and self._update_controller.evaluate_block_reason() == UpdateBlockReason.OK):
            self.restart_and_install_update()
        elif self.update_manager.can_prepare_update(snap):
            self.download_staged_update()
        elif snap.state == UpdateState.AVAILABLE:
            QDesktopServices.openUrl(QUrl(f"https://github.com/{OFFICIAL_REPO}/releases/latest"))
        else:
            self.check_for_updates()

    def _on_updater_progress(self, done: int, total: int) -> None:
        if self._shutting_down or total <= 0:
            return
        pct = max(0, min(100, int((done * 100) / total)))
        self.updater_progress.setValue(pct)
        self.updater_status.setText(tr("automation.updater.downloading", done=done, total=total))
        if self._active_download_toast:
            self.rich_toast_requested.emit({
                "toast_id": "app_update",
                "variant": "progress",
                "title": tr("toast.title.progress"),
                "description": tr("automation.updater.toast_progress", percent=pct, done=done, total=total),
                "progress": pct,
                "timeout_ms": 0,
            })

    @staticmethod
    def _format_updater_status(snap: UpdateCheckSnapshot) -> str:
        if snap.state == UpdateState.AVAILABLE:
            return tr("automation.updater.available", version=snap.latest_version)
        if snap.state in (UpdateState.READY_TO_INSTALL, UpdateState.STAGED):
            return tr("automation.updater.staged", version=snap.latest_version)
        if snap.state == UpdateState.MANUAL_AVAILABLE:
            return tr("automation.updater.manual_available", version=snap.reported_version)
        if snap.state == UpdateState.BLOCKED:
            return tr("automation.updater.blocked_status")
        if snap.state == UpdateState.FAILED:
            return tr("automation.updater.failed", detail=tr(f"automation.updater.reason.{snap.block_reason}"))
        if snap.state == UpdateState.CHECKING:
            return tr("automation.updater.checking")
        if snap.state == UpdateState.IDLE and (snap.reported_version or snap.latest_version):
            try:
                if parse_semver(snap.current_version) > parse_semver(snap.reported_version or snap.latest_version):
                    return tr("automation.updater.ahead", version=snap.current_version)
            except UpdateError:
                return tr("automation.updater.idle", mode=snap.install_type)
            return tr("automation.updater.up_to_date", version=snap.current_version)
        return tr("automation.updater.ready_to_check")

    def _apply_updater_snapshot(self, snap: object) -> None:
        if self._shutting_down or not isinstance(snap, UpdateCheckSnapshot):
            return
        self._updater_busy = False
        self._updater_display_snapshot = snap
        self.updater_check_btn.setEnabled(True)
        self.updater_cancel_btn.setEnabled(False)
        self.updater_cancel_btn.hide()
        self.updater_progress.setVisible(False)
        policy_reason = self._update_controller.evaluate_block_reason()
        can_prepare = self.update_manager.can_prepare_update(snap)
        can_update = (
            snap.state in (UpdateState.MANUAL_AVAILABLE, UpdateState.AVAILABLE)
            or can_prepare
            or (snap.manifest is not None and snap.state == UpdateState.READY_TO_INSTALL
                and policy_reason == UpdateBlockReason.OK)
        )
        self.updater_check_btn.setText(tr(
            "automation.updater.action_update" if can_update else "automation.updater.check"
        ))

        avail = snap.reported_version or snap.latest_version or "—"
        self.updater_version_lbl.setText(
            tr("settings.updates.version_line", current=snap.current_version, available=avail)
        )
        self.updater_status.setText(self._format_updater_status(snap))
        if self._active_download_toast:
            self._active_download_toast = False
            if snap.state in (UpdateState.READY_TO_INSTALL, UpdateState.STAGED):
                self.rich_toast_requested.emit({
                    "toast_id": "app_update",
                    "variant": "success",
                    "title": tr("toast.title.success"),
                    "description": tr("automation.updater.toast_ready", version=snap.latest_version or avail),
                    "timeout_ms": 5500,
                })
            elif snap.block_reason == UpdateBlockReason.CANCELLED:
                self.rich_toast_requested.emit({
                    "toast_id": "app_update",
                    "dismiss": True,
                })
            elif snap.state in (UpdateState.FAILED, UpdateState.BLOCKED):
                detail = tr(f"automation.updater.reason.{snap.block_reason}")
                self.rich_toast_requested.emit({
                    "toast_id": "app_update",
                    "variant": "error" if snap.state == UpdateState.FAILED else "warning",
                    "title": tr("toast.title.error" if snap.state == UpdateState.FAILED else "toast.title.warning"),
                    "description": tr("automation.updater.toast_failed", detail=detail),
                    "timeout_ms": 6000,
                })
            else:
                self.rich_toast_requested.emit({"toast_id": "app_update", "dismiss": True})

        snap_priority_reasons = {
            UpdateBlockReason.KEY_REVOKED,
            UpdateBlockReason.KEY_EXPIRED,
            UpdateBlockReason.DOWNGRADE_BLOCKED,
            UpdateBlockReason.SIGNATURE_INVALID,
            UpdateBlockReason.MANIFEST_EXPIRED,
            UpdateBlockReason.MISSING_TRUST_ROOTS,
            UpdateBlockReason.HASH_MISMATCH,
            UpdateBlockReason.AUTHENTICODE_FAILED,
            UpdateBlockReason.ZIP_SECURITY,
            UpdateBlockReason.NETWORK_POLICY,
            UpdateBlockReason.CANCELLED,
        }
        if snap.state in (UpdateState.MANUAL_AVAILABLE, UpdateState.BLOCKED, UpdateState.FAILED) and snap.block_reason in snap_priority_reasons:
            auto_block_reason = snap.block_reason
        elif snap.state == UpdateState.IDLE and snap.block_reason in snap_priority_reasons:
            auto_block_reason = snap.block_reason
        else:
            auto_block_reason = policy_reason if policy_reason != UpdateBlockReason.OK else snap.block_reason
        show_duplicate_failed = snap.state == UpdateState.FAILED and auto_block_reason == snap.block_reason
        has_block = auto_block_reason != UpdateBlockReason.OK and not show_duplicate_failed
        self.updater_block_lbl.setVisible(has_block)
        if has_block:
            if (
                snap.state == UpdateState.AVAILABLE
                and auto_block_reason == UpdateBlockReason.NO_ROLLBACK_CONTRACT
                and can_prepare
            ):
                self.updater_block_lbl.setText(tr("automation.updater.rollback_prepare"))
            else:
                reason_text = tr(f"automation.updater.reason.{auto_block_reason}")
                self.updater_block_lbl.setText(tr("automation.updater.blocked", reason=reason_text))

    # ------------------------------------------------------------------ backups
    def create_backup_to(self, dest_zip: Path) -> dict[str, Any]:
        res = BackupManager.create_backup(self._config_root, dest_zip)
        msg = tr("automation.backup.created_msg", count=res["file_count"], path=res["path"])
        self.backup_status.setText(msg)
        self.status_message.emit(msg, "ok")
        return res

    def restore_backup_from(self, src_zip: Path) -> dict[str, Any]:
        res = BackupManager.restore_backup(src_zip, self._config_root)
        msg = tr("automation.backup.restored_msg", count=len(res["restored_files"]))
        self.backup_status.setText(msg)
        self.status_message.emit(msg, "ok")
        self.backup_restored.emit()
        return res

    def _on_create_backup_clicked(self) -> None:
        dest, _ = QFileDialog.getSaveFileName(
            self,
            tr("automation.backup.create"),
            str(self._automation_dir / "mcpapp-backup.zip"),
            "ZIP (*.zip)",
        )
        if dest:
            try:
                self.create_backup_to(Path(dest))
            except Exception as exc:  # noqa: BLE001
                err = self._redactor.redact_text(str(exc)) or type(exc).__name__
                self.backup_status.setText(err)
                self.status_message.emit(err, "error")

    def _on_restore_backup_clicked(self) -> None:
        src, _ = QFileDialog.getOpenFileName(
            self,
            tr("automation.backup.restore"),
            str(self._automation_dir),
            "ZIP (*.zip)",
        )
        if not src:
            return
        if not SilentMessageBox.confirm(
            self,
            tr("settings.backups.title"),
            tr("settings.backup.restore_confirm_title"),
            tr("settings.backup.restore_confirm_body"),
            accept_label=tr("common.continue"),
            cancel_label=tr("common.cancel"),
        ):
            return
        try:
            self.restore_backup_from(Path(src))
        except Exception as exc:  # noqa: BLE001
            err = self._redactor.redact_text(str(exc)) or type(exc).__name__
            self.backup_status.setText(err)
            self.status_message.emit(err, "error")

    # ------------------------------------------------------------------ logging & sync
    def _emit_logging_settings(self) -> None:
        self.logging_settings_changed.emit({
            "logging_enabled": self.logging_enabled.isChecked(),
            "logging_level": str(self.logging_level_combo.currentData() or "INFO"),
            "logging_max_file_mb": int(self.logging_max_file_spin.value()),
            "logging_retention_days": int(self.logging_retention_spin.value()),
            "logging_max_total_mb": int(self.logging_max_total_spin.value()),
            "logging_auto_rotate": self.logging_auto_rotate.isChecked(),
            "logging_archive_enabled": self.logging_archive_enabled.isChecked(),
        })

    def sync_logging_settings(self, settings: Settings) -> None:
        widgets = (
            self.logging_enabled,
            self.logging_auto_rotate,
            self.logging_archive_enabled,
            self.logging_level_combo,
            self.logging_max_file_spin,
            self.logging_retention_spin,
            self.logging_max_total_spin,
        )
        for w in widgets:
            w.blockSignals(True)
        try:
            self.logging_enabled.setChecked(bool(getattr(settings, "logging_enabled", True)))
            self.logging_auto_rotate.setChecked(bool(getattr(settings, "logging_auto_rotate", True)))
            self.logging_archive_enabled.setChecked(bool(getattr(settings, "logging_archive_enabled", True)))
            idx = self.logging_level_combo.findData(str(getattr(settings, "logging_level", "INFO")).upper())
            if idx >= 0:
                self.logging_level_combo.setCurrentIndex(idx)
            self.logging_max_file_spin.setValue(int(getattr(settings, "logging_max_file_mb", 10)))
            self.logging_retention_spin.setValue(int(getattr(settings, "logging_retention_days", 30)))
            self.logging_max_total_spin.setValue(int(getattr(settings, "logging_max_total_mb", 200)))
        finally:
            for w in widgets:
                w.blockSignals(False)

    @staticmethod
    def _populate_style_combo(
        combo: SafeComboBox,
        family: str,
        *,
        mono: bool,
        desired_style: str = "",
    ) -> None:
        styles = theme.available_font_styles(family, mono=mono)
        default_name = styles[0][0] if styles else "Regular"
        for s_name, _w, it in styles:
            if not it and s_name.casefold() in ("regular", "normal", "book"):
                default_name = s_name
                break
        with QSignalBlocker(combo):
            combo.clear()
            combo.addItem(tr("settings.font.style_default", style=default_name), "")
            for style_name, _weight, _is_italic in styles:
                combo.addItem(style_name, style_name)
            idx = 0
            clean = desired_style.strip()
            if clean:
                for i in range(1, combo.count()):
                    if str(combo.itemData(i) or "").casefold() == clean.casefold():
                        idx = i
                        break
            combo.setCurrentIndex(idx)

    def _on_ui_font_family_changed(self, _index: int) -> None:
        ui_fam = str(self.ui_font_combo.currentData() or "")
        cur_style = str(self.ui_font_style_combo.currentData() or "")
        self._populate_style_combo(self.ui_font_style_combo, ui_fam, mono=False, desired_style=cur_style)
        self._emit_font_settings()

    def _on_mono_font_family_changed(self, _index: int) -> None:
        mono_fam = str(self.mono_font_combo.currentData() or "")
        cur_style = str(self.mono_font_style_combo.currentData() or "")
        self._populate_style_combo(self.mono_font_style_combo, mono_fam, mono=True, desired_style=cur_style)
        self._emit_font_settings()

    def _refresh_font_preview(self) -> None:
        ui_fam = str(self.ui_font_combo.currentData() or "")
        ui_style = str(self.ui_font_style_combo.currentData() or "")
        mono_fam = str(self.mono_font_combo.currentData() or "")
        mono_style = str(self.mono_font_style_combo.currentData() or "")
        size_px = int(self.ui_font_size_spin.value())
        mono_px = max(9, size_px - 1)
        ui_css = theme.build_ui_font_css(ui_fam)
        mono_css = theme.build_mono_font_css(mono_fam)
        _, ui_w, ui_it = theme.resolve_font_style(ui_fam, ui_style, mono=False)
        _, mono_w, mono_it = theme.resolve_font_style(mono_fam, mono_style, mono=True)
        hdr_w = max(600, min(900, int(ui_w) + 150))
        ui_it_css = "italic" if ui_it else "normal"
        mono_it_css = "italic" if mono_it else "normal"
        self._font_preview_hdr.setStyleSheet(
            f"font-family: {ui_css}; font-size: {max(11, size_px - 1)}px; font-weight: {hdr_w}; color: {theme.TEXT_MUTED};"
        )
        self._font_preview_ui.setStyleSheet(
            f"font-family: {ui_css}; font-size: {size_px}px; font-weight: {ui_w}; font-style: {ui_it_css}; color: {theme.TEXT_STRONG};"
        )
        self._font_preview_mono.setStyleSheet(
            f"font-family: {mono_css}; font-size: {mono_px}px; font-weight: {mono_w}; font-style: {mono_it_css}; color: {theme.TEXT_MUTED};"
        )

    def _emit_font_settings(self, *, reset: bool = False) -> None:
        self._refresh_font_preview()
        if hasattr(self, "island_preview"):
            self.island_preview.canvas.update()
        self.font_settings_changed.emit({
            "ui_font_family": str(self.ui_font_combo.currentData() or ""),
            "ui_font_style": str(self.ui_font_style_combo.currentData() or ""),
            "mono_font_family": str(self.mono_font_combo.currentData() or ""),
            "mono_font_style": str(self.mono_font_style_combo.currentData() or ""),
            "ui_font_size": int(self.ui_font_size_spin.value()),
            "reset": reset,
        })

    def _reset_font_settings(self) -> None:
        widgets = (
            self.ui_font_combo,
            self.ui_font_style_combo,
            self.mono_font_combo,
            self.mono_font_style_combo,
            self.ui_font_size_spin,
        )
        for w in widgets:
            w.blockSignals(True)
        try:
            self.ui_font_combo.setCurrentIndex(0)
            self._populate_style_combo(self.ui_font_style_combo, "", mono=False, desired_style=DEFAULT_FONT_STYLE)
            self.mono_font_combo.setCurrentIndex(0)
            self._populate_style_combo(self.mono_font_style_combo, "", mono=True, desired_style=DEFAULT_FONT_STYLE)
            self.ui_font_size_spin.setValue(DEFAULT_UI_FONT_SIZE)
        finally:
            for w in widgets:
                w.blockSignals(False)
        self._emit_font_settings(reset=True)

    @staticmethod
    def _select_combo_family(combo: SafeComboBox, family: str) -> None:
        idx = combo.findData(family)
        if idx < 0 and family:
            combo.addItem(family, family)
            idx = combo.findData(family)
        combo.setCurrentIndex(max(0, idx))

    def sync_font_settings(self, settings: Settings) -> None:
        widgets = (
            self.ui_font_combo,
            self.ui_font_style_combo,
            self.mono_font_combo,
            self.mono_font_style_combo,
            self.ui_font_size_spin,
        )
        for w in widgets:
            w.blockSignals(True)
        try:
            ui_fam = str(getattr(settings, "ui_font_family", "") or "")
            ui_style = str(getattr(settings, "ui_font_style", "") or "")
            mono_fam = str(getattr(settings, "mono_font_family", "") or "")
            mono_style = str(getattr(settings, "mono_font_style", "") or "")
            self._select_combo_family(self.ui_font_combo, ui_fam)
            self._populate_style_combo(self.ui_font_style_combo, ui_fam, mono=False, desired_style=ui_style)
            self._select_combo_family(self.mono_font_combo, mono_fam)
            self._populate_style_combo(self.mono_font_style_combo, mono_fam, mono=True, desired_style=mono_style)
            raw_size = getattr(settings, "ui_font_size", DEFAULT_UI_FONT_SIZE)
            size_val = (
                raw_size
                if isinstance(raw_size, int)
                and not isinstance(raw_size, bool)
                and MIN_UI_FONT_SIZE <= raw_size <= MAX_UI_FONT_SIZE
                else DEFAULT_UI_FONT_SIZE
            )
            self.ui_font_size_spin.setValue(size_val)
        finally:
            for w in widgets:
                w.blockSignals(False)
        self._refresh_font_preview()
        if hasattr(self, "island_preview"):
            self.island_preview.canvas.update()

    def sync_selections(self, theme_mode: str, language: str, sidebar_collapsed: bool) -> None:
        if theme_mode in self.theme_buttons:
            self.theme_buttons[theme_mode].setChecked(True)
        if language in self.lang_buttons:
            self.lang_buttons[language].setChecked(True)

    def shutdown(self) -> None:
        """Detach UI callbacks and shut down owned update controller safely on exit."""
        self._shutting_down = True
        uc = self._update_controller
        for sig, slot in (
            (uc.snapshot_changed, self._apply_updater_snapshot),
            (uc.progress_changed, self._on_updater_progress),
            (uc.checking_started, self._on_checking_started),
            (uc.download_started, self._on_download_started),
            (uc.status_message, self._on_controller_status_message),
        ):
            try:
                sig.disconnect(slot)
            except (TypeError, RuntimeError):
                pass
        if self._owns_update_controller:
            uc.shutdown()

    def retranslate(self) -> None:
        self.set_header(tr("settings.title"), tr("settings.lead"))
        self.about_title.setText(tr("settings.category.about"))
        for key, (label_key, _) in self.categories.items():
            if key in self._ext_categories:
                spec, section, _btn = self._ext_categories[key]
                label = (
                    spec.title_en
                    if i18n.language == LANG_EN and spec.title_en
                    else (spec.title_ru or spec.title or spec.extension_name)
                )
                section.header.set_texts(label)
            else:
                label = tr(label_key)
            self.category_buttons[key].setText(label)
            self.category_buttons[key].setAccessibleName(label)
            self.category_combo.setItemText(self.category_combo.findData(key), label)
        self.category_combo.setAccessibleName(tr("settings.title"))
        self._sync_category_navigation()
        self.appearance_title.setText(tr("settings.appearance.title"))
        self.theme_label.setText(tr("settings.theme.label"))
        for mode in (theme.THEME_SYSTEM, theme.THEME_DARK, theme.THEME_LIGHT):
            self.theme_buttons[mode].setText(tr(f"settings.theme.{mode}"))
        self.lang_label.setText(tr("settings.lang.label"))
        self.lang_buttons[LANG_SYSTEM].setText(tr("settings.lang.system"))
        self.lang_buttons[LANG_RU].setText(tr("settings.lang.ru"))
        self.lang_buttons[LANG_EN].setText(tr("settings.lang.en"))
        self._ui_font_row.set_texts(tr("settings.font.ui_label"), tr("settings.font.ui_hint"))
        self._ui_font_style_row.set_texts(tr("settings.font.ui_style_label"), tr("settings.font.ui_style_hint"))
        self._mono_font_row.set_texts(tr("settings.font.mono_label"), tr("settings.font.mono_hint"))
        self._mono_font_style_row.set_texts(tr("settings.font.mono_style_label"), tr("settings.font.mono_style_hint"))
        self._font_size_row.set_texts(tr("settings.font.size_label"), tr("settings.font.size_hint"))
        self.ui_font_combo.setItemText(0, tr("settings.font.default_system"))
        self.mono_font_combo.setItemText(0, tr("settings.font.default_mono"))
        self._populate_style_combo(
            self.ui_font_style_combo,
            str(self.ui_font_combo.currentData() or ""),
            mono=False,
            desired_style=str(self.ui_font_style_combo.currentData() or ""),
        )
        self._populate_style_combo(
            self.mono_font_style_combo,
            str(self.mono_font_combo.currentData() or ""),
            mono=True,
            desired_style=str(self.mono_font_style_combo.currentData() or ""),
        )
        self.ui_font_combo.setAccessibleName(tr("settings.font.ui_label"))
        self.ui_font_style_combo.setAccessibleName(tr("settings.font.ui_style_label"))
        self.mono_font_combo.setAccessibleName(tr("settings.font.mono_label"))
        self.mono_font_style_combo.setAccessibleName(tr("settings.font.mono_style_label"))
        self.ui_font_size_spin.setAccessibleName(tr("settings.font.size_label"))
        self.font_reset_btn.setText(tr("settings.font.reset"))
        self._font_preview_hdr.setText(tr("settings.font.preview_label"))
        self._font_preview_ui.setText(tr("settings.font.preview_ui"))
        self._font_preview_mono.setText(tr("settings.font.preview_mono"))
        self._refresh_font_preview()
        if hasattr(self, "island_preview"):
            self.island_preview.canvas.update()

        self.startup_title.setText(tr("settings.category.general"))
        self.startup_subtitle.setText(tr("settings.startup.title"))
        self.startup_subtitle.hide()
        self._autostart_row.set_texts(tr("settings.autostart"), tr("settings.reference.autostart"))
        self._start_launch_row.set_texts(tr("settings.start_on_launch"), tr("settings.reference.start"))
        self._minimize_row.set_texts(tr("settings.minimize"), tr("settings.reference.minimize"))
        self._auto_restart_row.set_texts(tr("settings.auto_restart"), tr("settings.reference.restart"))

        self._updater_hdr.set_texts(
            tr("settings.updates.title"),
            "",
        )
        check_title = tr("settings.updates.auto_check")
        check_hint = tr("settings.updates.auto_check_hint")
        self._startup_check_row.set_texts(check_title, check_hint)
        self.update_check_on_startup.setAccessibleName(check_title)
        self.update_check_on_startup.setAccessibleDescription(check_hint)
        self.updater_cancel_btn.setText(tr("automation.updater.cancel"))
        if not getattr(self, "_updater_busy", False):
            self._apply_updater_snapshot(getattr(
                self, "_updater_display_snapshot", self._update_controller.snapshot()
            ))

        self._backup_hdr.set_texts(
            tr("settings.backups.title"),
            tr("automation.backup.dpapi_notice"),
        )
        self.backup_create_btn.setText(tr("automation.backup.create"))
        self.backup_restore_btn.setText(tr("automation.backup.restore"))

        self.logging_title.setText(tr("settings.logging.title"))
        self._log_enabled_row.set_texts(tr("settings.logging.enabled"))
        self._log_rotate_row.set_texts(tr("settings.logging.auto_rotate"))
        self._log_archive_row.set_texts(tr("settings.logging.archive_enabled"))
        if isinstance(self._logging_level_lbl, QLabel):
            self._logging_level_lbl.setText(tr("settings.logging.level"))
        if isinstance(self._logging_max_file_lbl, QLabel):
            self._logging_max_file_lbl.setText(tr("settings.logging.max_file_mb"))
        if isinstance(self._logging_retention_lbl, QLabel):
            self._logging_retention_lbl.setText(tr("settings.logging.retention_days"))
        if isinstance(self._logging_max_total_lbl, QLabel):
            self._logging_max_total_lbl.setText(tr("settings.logging.max_total_mb"))
        self.open_logs_folder_btn.setText(tr("logs.open_folder"))

        self.components_title.setText(tr("settings.components.title"))
        cf_display = self._cf_found_path or tr("settings.components.not_found")
        self._cf_val.setText(cf_display)
        self._cf_val.setToolTip(cf_display)
        self.open_folder_btn.setText(tr("settings.open_folder"))
        self._diag_provider_row.set_texts(
            tr("settings.components.diag_provider_label"),
            tr("settings.components.diag_provider_hint"),
        )
        if self.diag_provider_combo.count() > 0:
            self.diag_provider_combo.setItemText(0, tr("settings.components.diag_provider_core"))
        if getattr(self, "_ext_manager", None) is not None:
            self._sync_diag_provider_combo(self._ext_manager)

        self.island_title.setText(tr("settings.island.title"))
        self.island_subtitle.setText(tr("settings.island.subtitle"))
        self._island_enabled_row.set_texts(
            tr("settings.island.enabled_label"),
            tr("settings.island.enabled_hint"),
        )
        self.island_preview.retranslate()
        self._island_style_row.set_texts(
            tr("settings.island.style_label"),
            tr("settings.island.style_hint"),
        )
        for idx, st_mode in enumerate(ISLAND_STYLES):
            self.island_style_combo.setItemText(idx, tr(f"settings.island.style.{st_mode}"))
        self._island_neon_row.set_texts(
            tr("settings.island.neon_label"),
            tr("settings.island.neon_hint"),
        )
        for idx, n_lvl in enumerate(ISLAND_NEON_LEVELS):
            self.island_neon_combo.setItemText(idx, tr(f"settings.island.neon.{n_lvl}"))
        self._island_density_row.set_texts(
            tr("settings.island.density_label"),
            tr("settings.island.density_hint"),
        )
        for idx, d_mode in enumerate(ISLAND_DENSITIES):
            self.island_density_combo.setItemText(idx, tr(f"settings.island.density.{d_mode}"))
        self._island_idle_mode_row.set_texts(
            tr("settings.island.idle_mode_label"),
            tr("settings.island.idle_mode_hint"),
        )
        for idx, im in enumerate(ISLAND_IDLE_MODES):
            self.island_idle_mode_combo.setItemText(idx, tr(f"settings.island.idle_mode.{im}"))
        self._island_idle_pin_row.set_texts(
            tr("settings.island.idle_pin_label"),
            tr("settings.island.idle_pin_hint"),
        )
        self._island_idle_widget_row.set_texts(
            tr("settings.island.idle_widget_label"),
            tr("settings.island.idle_widget_hint"),
        )
        if self.island_idle_widget_combo.count() > 0 and self.island_idle_widget_combo.itemData(0) == "":
            self.island_idle_widget_combo.setItemText(0, tr("settings.island.idle_widget_none"))
        self._island_display_row.set_texts(
            tr("settings.island.display_mode_label"),
            tr("settings.island.display_mode_hint"),
        )
        for idx, mode in enumerate(ISLAND_DISPLAY_MODES):
            self.island_display_combo.setItemText(idx, tr(f"settings.island.display_mode.{mode}"))
        self._island_monitor_row.set_texts(
            tr("settings.island.monitor_label"),
            tr("settings.island.monitor_hint"),
        )
        self._populate_island_monitors(str(self.island_monitor_combo.currentData() or self.settings.island_monitor))
        self._island_position_row.set_texts(
            tr("settings.island.position_label"),
            tr("settings.island.position_hint"),
        )
        for idx, pos in enumerate(ISLAND_POSITIONS):
            self.island_position_combo.setItemText(idx, tr(f"settings.island.position.{pos}"))
        self._island_margin_top_row.set_texts(
            tr("settings.island.margin_top_label"),
            tr("settings.island.margin_top_hint"),
        )
        self._island_margin_x_row.set_texts(
            tr("settings.island.margin_x_label"),
            tr("settings.island.margin_x_hint"),
        )
        self._island_expand_row.set_texts(
            tr("settings.island.expand_trigger_label"),
            tr("settings.island.expand_trigger_hint"),
        )
        for idx, trig in enumerate(ISLAND_EXPAND_TRIGGERS):
            self.island_expand_combo.setItemText(idx, tr(f"settings.island.expand_trigger.{trig}"))
        self._island_animations_row.set_texts(
            tr("settings.island.animations_label"),
            tr("settings.island.animations_hint"),
        )
        self._island_fullscreen_row.set_texts(
            tr("settings.island.fullscreen_label"),
            tr("settings.island.fullscreen_hint"),
        )
        self._island_sound_row.set_texts(
            tr("settings.island.sound_label"),
            tr("settings.island.sound_hint"),
        )
        for idx, snd in enumerate(ISLAND_SOUND_MODES):
            self.island_sound_combo.setItemText(idx, tr(f"settings.island.sound.{snd}"))
        self._island_quiet_row.set_texts(
            tr("settings.island.quiet_mode_label"),
            tr("settings.island.quiet_mode_hint"),
        )
        self._island_hotkey_enabled_row.set_texts(
            tr("settings.island.hotkey_enabled_label"),
            tr("settings.island.hotkey_enabled_hint"),
        )
        self._island_hotkey_combo_row.set_texts(
            tr("settings.island.hotkey_combo_label"),
            tr("settings.island.hotkey_combo_hint"),
        )
        hk_st, hk_spec = getattr(
            self,
            "_last_hotkey_status",
            ("off", getattr(self.settings, "global_palette_hotkey", "Ctrl+Alt+Space")),
        )
        self.set_hotkey_status(hk_st, hk_spec)
        self.island_categories_hdr.setText(tr("settings.island.categories_title"))
        for cat, row in self.island_category_rows.items():
            row.set_texts(tr(f"settings.island.cat.{cat}"))
        self.island_agents_hdr.setText(tr("settings.island.agents_title"))
        self.island_agents_hint.setText(tr("settings.island.agents_hint"))
        self.hooks_setup_btn.setText(tr("settings.island.hooks_btn"))
        self._refresh_agent_adapters_summary()

    def apply_theme(self) -> None:
        for key, glyph in (("general", "settings"), ("appearance", "sun"), ("dynamic_island", "island"),
                           ("components", "gateway"), ("logging", "logs"), ("backups", "archive"),
                           ("updates", "download"), ("about", "info")):
            self.category_buttons[key].setIcon(icons.vector_icon(glyph, theme.TEXT_MUTED, 17))
        for _key, (spec, _section, btn) in self._ext_categories.items():
            btn.setIcon(icons.vector_icon(spec.icon or "extensions", theme.TEXT_MUTED, 17))
        self._sync_category_navigation()
        for sw in (
            self.autostart,
            self.start_on_launch,
            self.minimize,
            self.auto_restart,
            self.logging_enabled,
            self.logging_auto_rotate,
            self.logging_archive_enabled,
            self.island_enabled_toggle,
            self.island_idle_pin_toggle,
            self.island_animations_toggle,
            self.island_fullscreen_toggle,
            self.notifications_quiet_toggle,
            self.global_palette_hotkey_toggle,
            *self.island_category_toggles.values(),
        ):
            sw.apply_theme()
        self._refresh_font_preview()
        if hasattr(self, "island_preview"):
            self.island_preview.canvas.update()

    def _sync_diag_provider_combo(self, ext_manager: Any) -> None:
        try:
            candidates = list(ext_manager.providers.candidates("diagnostics_provider"))
            active_id = str(ext_manager.providers.active_provider_id("diagnostics_provider") or "")
        except Exception:  # noqa: BLE001
            candidates = []
            active_id = ""
        with QSignalBlocker(self.diag_provider_combo):
            self.diag_provider_combo.clear()
            self.diag_provider_combo.addItem(tr("settings.components.diag_provider_core"), "")
            for spec in candidates:
                label = (
                    spec.title_en
                    if i18n.language == LANG_EN and spec.title_en
                    else (spec.title_ru or spec.title or spec.extension_name or spec.extension_id)
                )
                self.diag_provider_combo.addItem(f"{spec.extension_name} ({label})", spec.extension_id)
            idx = self.diag_provider_combo.findData(active_id)
            self.diag_provider_combo.setCurrentIndex(idx if idx >= 0 else 0)

    def sync_extension_integrations(self, ext_manager: Any) -> None:
        self._ext_manager = ext_manager
        self._sync_diag_provider_combo(ext_manager)
        try:
            specs = ext_manager.contributions.for_slot("settings_group", "settings.categories")
        except Exception:  # noqa: BLE001
            specs = []
        desired = {f"ext:{s.extension_id}:{s.id}": s for s in specs}

        for key in list(self._ext_categories):
            if key not in desired:
                was_current = self.current_category == key
                self._dirty_ext_categories.discard(key)
                _spec, section, btn = self._ext_categories.pop(key)
                self.categories.pop(key, None)
                self.category_buttons.pop(key, None)
                self._category_group.removeButton(btn)
                self._nav_layout.removeWidget(btn)
                self._forms_layout.removeWidget(section)
                idx = self.category_combo.findData(key)
                if idx >= 0:
                    with QSignalBlocker(self.category_combo):
                        self.category_combo.removeItem(idx)
                btn.hide()
                section.hide()
                btn.deleteLater()
                section.deleteLater()
                if was_current:
                    self.show_category("general")

        for key, spec in desired.items():
            title = (
                spec.title_en
                if i18n.language == LANG_EN and spec.title_en
                else (spec.title_ru or spec.title or spec.extension_name)
            )
            if key in self._ext_categories:
                self._ext_categories[key] = (spec, self._ext_categories[key][1], self._ext_categories[key][2])
                if self.isVisible() and self.current_category == key:
                    self._dirty_ext_categories.discard(key)
                    self._refresh_ext_category_section(key)
                else:
                    self._dirty_ext_categories.add(key)
                continue

            section = Section(spacing=10)
            section.header.set_texts(title)
            meta = dict(getattr(spec, "meta", None) or {})
            inline_render = bool(meta.get("inline_render") and spec.page_id)

            renderer: ExtensionUiRenderer | None = None
            if inline_render:
                renderer = ExtensionUiRenderer(extension_name=spec.extension_name, parent=section)
                renderer.action_triggered.connect(
                    lambda aid, payload, conf, k=key: self._on_ext_settings_action(k, aid, payload, conf)
                )
                renderer.copy_feedback.connect(lambda m, lvl: self.status_message.emit(m, lvl))
                section.body.addWidget(renderer)
            else:
                section._ext_summary = QLabel("")  # type: ignore[attr-defined]
                section._ext_summary.setObjectName("ServiceDetail")  # type: ignore[attr-defined]
                section._ext_summary.setWordWrap(True)  # type: ignore[attr-defined]
                section.body.addWidget(section._ext_summary)  # type: ignore[attr-defined]

            btn_row = QHBoxLayout()
            btn_row.setContentsMargins(0, 4, 0, 0)
            btn_row.setSpacing(8)
            hub_page_ref = str(meta.get("hub_page_id") or spec.page_id or spec.id).strip()
            hub_btn = QPushButton(tr("settings.ext.open_hub"))
            hub_btn.setObjectName("Accent" if not inline_render else "Ghost")
            if hub_page_ref:
                hub_btn.clicked.connect(
                    lambda _c=False, nid=f"ext:{spec.extension_id}:{hub_page_ref}": self.open_extension_page_requested.emit(nid)
                )
            else:
                hub_btn.setVisible(False)
            mgr_btn = QPushButton(tr("settings.ext.open_owner_cfg"))
            mgr_btn.setObjectName("Ghost")
            mgr_btn.clicked.connect(
                lambda _c=False, eid=spec.extension_id: self.open_extension_manager_requested.emit(eid)
            )
            btn_row.addWidget(hub_btn)
            btn_row.addWidget(mgr_btn)
            btn_row.addStretch(1)
            section._ext_renderer = renderer  # type: ignore[attr-defined]
            section._ext_hub_btn = hub_btn  # type: ignore[attr-defined]
            section._ext_mgr_btn = mgr_btn  # type: ignore[attr-defined]
            section.body.addLayout(btn_row)
            section.setVisible(False)

            btn = QPushButton(title)
            btn.setObjectName("SettingsCategory")
            btn.setCheckable(True)
            btn.setFixedHeight(37)
            btn.setIconSize(QSize(17, 17))
            btn.setIcon(icons.vector_icon(spec.icon or "extensions", theme.TEXT_MUTED, 17))
            btn.clicked.connect(lambda _c=False, k=key: self.show_category(k))
            self._category_group.addButton(btn)

            self.categories[key] = (key, section)
            self.category_buttons[key] = btn
            self.category_combo.addItem(title, key)
            self._nav_layout.insertWidget(max(0, self._nav_layout.count() - 1), btn)
            self._forms_layout.insertWidget(max(0, self._forms_layout.count() - 1), section)
            self._ext_categories[key] = (spec, section, btn)
            if self.isVisible() and self.current_category == key:
                self._dirty_ext_categories.discard(key)
                self._refresh_ext_category_section(key)
            else:
                self._dirty_ext_categories.add(key)
        self._sync_category_navigation()
        self._refresh_agent_adapters_summary()

    def _on_ext_settings_action(
        self, key: str, action_id: str, payload: dict[str, Any], confirmed: bool
    ) -> None:
        entry = self._ext_categories.get(key)
        if not entry or self._ext_manager is None:
            return
        spec, _section, _btn = entry
        page_ref = str(spec.page_id or spec.id)
        try:
            res = self._ext_manager.invoke_ui_action(
                spec.extension_id,
                page_ref,
                action_id,
                payload,
                locale=i18n.language,
                theme_mode=theme.manager().resolved,
                confirmed=confirmed,
                timeout_seconds=15.0,
            )
            copy_text = str(res.get("copy_text") or "")
            if copy_text:
                copy_text_to_clipboard(copy_text)
            msg = str(res.get("message") or "").strip()
            if msg:
                self.status_message.emit(msg, "ok" if res.get("ok", True) else "err")
            nav_page = str(res.get("navigate_page") or "").strip()
            if nav_page:
                self.open_extension_page_requested.emit(nav_page)
                return
            dialog_spec = res.get("dialog")
            if isinstance(dialog_spec, dict):
                dlg = ExtensionDeclarativeDialog(
                    dialog_spec,
                    action_invoker=lambda aid, pl, cf=True: self._ext_manager.invoke_ui_action(  # type: ignore[union-attr]
                        spec.extension_id,
                        page_ref,
                        aid,
                        pl,
                        locale=i18n.language,
                        theme_mode=theme.manager().resolved,
                        confirmed=cf,
                        timeout_seconds=15.0,
                    ),
                    parent=self.window() or self,
                )
                dlg.navigate_requested.connect(self.open_extension_page_requested.emit)
                dlg.copy_feedback.connect(self.status_message.emit)
                dlg.exec()
            self._refresh_ext_category_section(key)
        except Exception as exc:  # noqa: BLE001
            self.status_message.emit(str(exc), "err")

    def _refresh_ext_category_section(self, key: str) -> None:
        entry = self._ext_categories.get(key)
        if not entry or self._ext_manager is None:
            return
        spec, section, _btn = entry
        renderer = getattr(section, "_ext_renderer", None)
        if isinstance(renderer, ExtensionUiRenderer) and spec.page_id:
            try:
                tree = self._ext_manager.render_ui_page(
                    spec.extension_id,
                    spec.page_id,
                    locale=i18n.language,
                    theme_mode=theme.manager().resolved,
                    timeout_seconds=6.0,
                )
                renderer.render_tree(tree, extension_name=spec.extension_name)
            except Exception:  # noqa: BLE001
                pass
        else:
            try:
                st = self._ext_manager.describe_extension_status(
                    spec.extension_id,
                    locale=i18n.language,
                    theme_mode=theme.manager().resolved,
                )
                mode_txt = str(st.get("mode") or "")
                summary = str(st.get("summary") or spec.description or "")
                line = f"{summary} ({mode_txt})" if mode_txt else summary
            except Exception as exc:  # noqa: BLE001
                line = str(exc)
            lbl = getattr(section, "_ext_summary", None)
            if isinstance(lbl, QLabel):
                lbl.setText(line)
        hub_btn = getattr(section, "_ext_hub_btn", None)
        if isinstance(hub_btn, QPushButton):
            hub_btn.setText(tr("settings.ext.open_hub"))
        mgr_btn = getattr(section, "_ext_mgr_btn", None)
        if isinstance(mgr_btn, QPushButton):
            mgr_btn.setText(tr("settings.ext.open_owner_cfg"))
