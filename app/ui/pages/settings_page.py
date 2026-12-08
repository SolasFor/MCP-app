"""Settings page with independent categories and existing settings controllers."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from PyQt6.QtCore import QSize, QSignalBlocker, Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QDesktopServices, QResizeEvent
from PyQt6.QtWidgets import (
    QButtonGroup,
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
from app.updater.manager import UpdateCheckSnapshot, UpdateManager
from app.updater.models import OFFICIAL_REPO, UpdateBlockReason, UpdateError, UpdateState, parse_semver
from backend.backup import BackupManager


class SettingsPage(PageScaffold):
    theme_mode_selected = pyqtSignal(str)
    language_selected = pyqtSignal(str)
    font_settings_changed = pyqtSignal(dict)
    autostart_toggled = pyqtSignal(bool)
    start_on_launch_toggled = pyqtSignal(bool)
    minimize_toggled = pyqtSignal(bool)
    auto_restart_toggled = pyqtSignal(bool)
    logging_settings_changed = pyqtSignal(dict)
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
        self.category_combo.hide()
        self.content.addWidget(self.category_combo)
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
        self._ext_manager: Any = None
        host = QHBoxLayout()
        host.setSpacing(24)
        host.addWidget(self.category_nav)
        settings_surface = QWidget()
        settings_surface.setMaximumWidth(760)
        settings_surface.setLayout(forms)
        host.addWidget(settings_surface, 1)
        host.addStretch(1)
        self._category_layout = host
        self.content.addLayout(host, 1)
        self.current_category = "general"
        self.show_category("general")
        self.category_combo.currentIndexChanged.connect(self._category_combo_changed)
        self._connect_update_controller()
        self.sync_selections(settings.theme_mode, settings.language, settings.sidebar_collapsed)
        self.sync_font_settings(settings)
        self.sync_logging_settings(settings)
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
        self.current_category = key
        for name, (_, section) in self.categories.items():
            section.setVisible(name == key)
        self.category_buttons[key].setChecked(True)
        with QSignalBlocker(self.category_combo):
            self.category_combo.setCurrentIndex(self.category_combo.findData(key))

    def _category_combo_changed(self, _index: int) -> None:
        self.show_category(str(self.category_combo.currentData()))

    def resizeEvent(self, event: QResizeEvent | None) -> None:  # noqa: N802
        super().resizeEvent(event)
        if hasattr(self, "category_nav"):
            compact = self.window().width() <= 1000
            self.category_nav.setFixedWidth(164 if compact else 205)
            self._category_layout.setSpacing(16 if compact else 24)
            narrow = self.width() < 650
            self.category_nav.setVisible(not narrow)
            self.category_combo.setVisible(narrow)
            self._category_layout.setStretch(2, 1 if narrow else 0)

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

    def apply_theme(self) -> None:
        for key, glyph in (("general", "settings"), ("appearance", "sun"), ("components", "gateway"),
                           ("logging", "logs"), ("backups", "archive"), ("updates", "download"), ("about", "info")):
            self.category_buttons[key].setIcon(icons.vector_icon(glyph, theme.TEXT_MUTED, 17))
        for _key, (spec, _section, btn) in self._ext_categories.items():
            btn.setIcon(icons.vector_icon(spec.icon or "extensions", theme.TEXT_MUTED, 17))
        for sw in (
            self.autostart,
            self.start_on_launch,
            self.minimize,
            self.auto_restart,
            self.logging_enabled,
            self.logging_auto_rotate,
            self.logging_archive_enabled,
        ):
            sw.apply_theme()
        self._refresh_font_preview()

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
                self._refresh_ext_category_section(key)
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
            self._refresh_ext_category_section(key)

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
