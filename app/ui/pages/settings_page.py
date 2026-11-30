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
    QPlainTextEdit,
    QProgressBar,
    QVBoxLayout,
    QPushButton,
    QSizePolicy,
    QWidget,
)

from app import __version__
from app.config import LOG_LEVEL_NAMES, Settings
from app.core import autostart
from app.core.logging_manager import get_logging_manager
from app.core.redaction import SecretRedactor
from app.paths import automation_dir_path, user_data_dir
from app.ui import icons, theme, tokens
from app.ui.components.cards import Divider, FlowLayout, Section, SettingRow
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.safe_spin import SafeSpinBox
from app.ui.components.silent_dialog import SilentMessageBox
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.i18n import LANG_EN, LANG_RU, tr
from app.ui.pages.base import PageScaffold
from app.ui.update_controller import UpdateUiController
from app.updater.manager import UpdateCheckSnapshot, UpdateManager
from app.updater.models import OFFICIAL_REPO, UpdateBlockReason, UpdateError, UpdateState, parse_semver
from backend.automation.backup_updater import BackupManager


class SettingsPage(PageScaffold):
    theme_mode_selected = pyqtSignal(str)
    language_selected = pyqtSignal(str)
    autostart_toggled = pyqtSignal(bool)
    start_on_launch_toggled = pyqtSignal(bool)
    minimize_toggled = pyqtSignal(bool)
    auto_restart_toggled = pyqtSignal(bool)
    logging_settings_changed = pyqtSignal(dict)
    status_message = pyqtSignal(str, str)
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
        for lang in (LANG_RU, LANG_EN):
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
            r.setMinimumHeight(68)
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
        self.updater_check_btn.setObjectName("Ghost")
        self.updater_check_btn.clicked.connect(self.check_for_updates)
        u_actions.addWidget(self.updater_check_btn)

        self.updater_releases_btn = QPushButton()
        self.updater_releases_btn.setObjectName("ManagementAction")
        self.updater_releases_btn.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl(f"https://github.com/{OFFICIAL_REPO}/releases/latest"))
        )
        u_actions.addWidget(self.updater_releases_btn)

        self.updater_download_btn = QPushButton()
        self.updater_download_btn.setObjectName("Accent")
        self.updater_download_btn.setEnabled(False)
        self.updater_download_btn.clicked.connect(self.download_staged_update)
        u_actions.addWidget(self.updater_download_btn)

        self.updater_install_btn = QPushButton()
        self.updater_install_btn.setObjectName("Accent")
        self.updater_install_btn.setEnabled(False)
        self.updater_install_btn.clicked.connect(self.restart_and_install_update)
        u_actions.addWidget(self.updater_install_btn)

        self.updater_cancel_btn = QPushButton()
        self.updater_cancel_btn.setObjectName("Ghost")
        self.updater_cancel_btn.setEnabled(False)
        self.updater_cancel_btn.clicked.connect(self.cancel_update_download)
        u_actions.addWidget(self.updater_cancel_btn)
        u_sec.body.addLayout(u_actions)

        self.updater_auto_check_toggle = ToggleSwitch()
        self.updater_auto_check_toggle.setChecked(self.settings.update_auto_check)
        self.updater_auto_check_toggle.toggled.connect(self._on_updater_toggles_changed)
        self._updater_row_check = SettingRow("", self.updater_auto_check_toggle, subtitle=" ")
        u_sec.body.addWidget(self._updater_row_check)
        u_sec.body.addWidget(Divider())

        self.updater_auto_download_toggle = ToggleSwitch()
        self.updater_auto_download_toggle.setChecked(self.settings.update_auto_download)
        self.updater_auto_download_toggle.toggled.connect(self._on_updater_toggles_changed)
        self._updater_row_download = SettingRow("", self.updater_auto_download_toggle, subtitle=" ")
        u_sec.body.addWidget(self._updater_row_download)
        u_sec.body.addWidget(Divider())

        self.updater_auto_install_toggle = ToggleSwitch()
        self.updater_auto_install_toggle.setChecked(self.settings.update_auto_install)
        self.updater_auto_install_toggle.toggled.connect(self._on_updater_toggles_changed)
        self._updater_row_install = SettingRow("", self.updater_auto_install_toggle, subtitle=" ")
        u_sec.body.addWidget(self._updater_row_install)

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

        self.updater_changelog = QPlainTextEdit()
        self.updater_changelog.setReadOnly(True)
        self.updater_changelog.setFixedHeight(88)
        u_sec.body.addWidget(self.updater_changelog)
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
        cf_val = QLabel(cloudflared_path or "not found")
        cf_val.setObjectName("ServiceDetail")
        cf_val.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        cf_val.setToolTip(cloudflared_path or "not found")
        cf_val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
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
        self.updater_status.setText(tr("automation.updater.checking"))

    def _on_download_started(self) -> None:
        if self._shutting_down:
            return
        self.updater_download_btn.setEnabled(False)
        self.updater_cancel_btn.setEnabled(True)
        self.updater_progress.setVisible(True)
        self.updater_progress.setValue(0)

    def maybe_run_startup_auto_check(self) -> None:
        self._update_controller.maybe_run_startup_auto_check()

    def check_for_updates(self) -> None:
        self._update_controller.check_for_updates(force=True)

    def download_staged_update(self) -> None:
        self._update_controller.download_staged_update()

    def cancel_update_download(self) -> None:
        self._update_controller.cancel_download()
        self.updater_cancel_btn.setEnabled(False)

    def restart_and_install_update(self) -> None:
        self._update_controller.request_restart_and_install()

    def _on_updater_toggles_changed(self, _checked: bool) -> None:
        ok = self._update_controller.set_auto_flags(
            auto_check=self.updater_auto_check_toggle.isChecked(),
            auto_download=self.updater_auto_download_toggle.isChecked(),
            want_auto_install=self.updater_auto_install_toggle.isChecked(),
        )
        if not ok:
            self.updater_auto_install_toggle.blockSignals(True)
            self.updater_auto_install_toggle.setChecked(False)
            self.updater_auto_install_toggle.blockSignals(False)

    def _on_updater_progress(self, done: int, total: int) -> None:
        if self._shutting_down or total <= 0:
            return
        self.updater_progress.setValue(int((done * 100) / total))
        self.updater_status.setText(tr("automation.updater.downloading", done=done, total=total))

    @staticmethod
    def _format_updater_status(snap: UpdateCheckSnapshot) -> str:
        if snap.state == UpdateState.AVAILABLE:
            return tr("automation.updater.available", version=snap.latest_version)
        if snap.state == UpdateState.READY_TO_INSTALL:
            return tr("automation.updater.staged", version=snap.latest_version)
        if snap.state == UpdateState.MANUAL_AVAILABLE:
            return tr("automation.updater.manual_available", version=snap.reported_version)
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
        self.updater_check_btn.setEnabled(True)
        self.updater_cancel_btn.setEnabled(False)
        self.updater_progress.setVisible(False)
        can_dl = snap.manifest is not None and snap.state == UpdateState.AVAILABLE and snap.block_reason in {
            UpdateBlockReason.OK,
            UpdateBlockReason.NO_AUTHENTICODE_POLICY,
        }
        self.updater_download_btn.setEnabled(can_dl)
        self.updater_install_btn.setEnabled(snap.state == UpdateState.READY_TO_INSTALL and snap.manifest is not None)
        policy_reason = self._update_controller.evaluate_block_reason()
        trust_unavailable = policy_reason in {
            UpdateBlockReason.MISSING_TRUST_ROOTS,
            UpdateBlockReason.NO_AUTHENTICODE_POLICY,
        }
        self.updater_auto_install_toggle.setEnabled(not trust_unavailable)
        with QSignalBlocker(self.updater_auto_install_toggle):
            # Temporary environmental blocks must not misrepresent the persisted opt-in.
            self.updater_auto_install_toggle.setChecked(self.settings.update_auto_install and not trust_unavailable)

        avail = snap.reported_version or snap.latest_version or "—"
        self.updater_version_lbl.setText(
            tr("settings.updates.version_line", current=snap.current_version, available=avail)
        )
        self.updater_changelog.setPlainText(snap.changelog)
        self.updater_status.setText(self._format_updater_status(snap))

        auto_block_reason = policy_reason if policy_reason != UpdateBlockReason.OK else snap.block_reason
        has_block = auto_block_reason != UpdateBlockReason.OK
        self.updater_block_lbl.setVisible(has_block)
        if has_block:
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
        self.lang_buttons[LANG_RU].setText(tr("settings.lang.ru"))
        self.lang_buttons[LANG_EN].setText(tr("settings.lang.en"))

        self.startup_title.setText(tr("settings.category.general"))
        self.startup_subtitle.setText(tr("settings.startup.title"))
        self.startup_subtitle.show()
        self._autostart_row.set_texts(tr("settings.autostart"), tr("settings.reference.autostart"))
        self._start_launch_row.set_texts(tr("settings.start_on_launch"), tr("settings.reference.start"))
        self._minimize_row.set_texts(tr("settings.minimize"), tr("settings.reference.minimize"))
        self._auto_restart_row.set_texts(tr("settings.auto_restart"), tr("settings.reference.restart"))

        self._updater_hdr.set_texts(
            tr("settings.updates.title"),
            tr("automation.updater.notice", version=__version__),
        )
        self.updater_check_btn.setText(tr("automation.updater.check"))
        self.updater_releases_btn.setText(tr("automation.updater.releases"))
        self.updater_download_btn.setText(tr("automation.updater.download"))
        self.updater_install_btn.setText(tr("automation.updater.install"))
        self.updater_cancel_btn.setText(tr("automation.updater.cancel"))
        self._updater_row_check.set_texts(
            tr("automation.updater.auto_check"), tr("automation.updater.auto_check_hint")
        )
        self._updater_row_download.set_texts(
            tr("automation.updater.auto_download"), tr("automation.updater.auto_download_hint")
        )
        self._updater_row_install.set_texts(
            tr("automation.updater.auto_install"), tr("automation.updater.auto_install_hint")
        )
        self.updater_changelog.setPlaceholderText(tr("automation.updater.changelog_empty"))
        self._apply_updater_snapshot(self._update_controller.snapshot())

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
        self.open_folder_btn.setText(tr("settings.open_folder"))

    def apply_theme(self) -> None:
        for key, glyph in (("general", "settings"), ("appearance", "sun"), ("components", "gateway"),
                           ("logging", "logs"), ("backups", "archive"), ("updates", "download"), ("about", "info")):
            self.category_buttons[key].setIcon(icons.vector_icon(glyph, theme.TEXT_MUTED, 17))
        for sw in (
            self.autostart,
            self.start_on_launch,
            self.minimize,
            self.auto_restart,
            self.updater_auto_check_toggle,
            self.updater_auto_download_toggle,
            self.updater_auto_install_toggle,
            self.logging_enabled,
            self.logging_auto_rotate,
            self.logging_archive_enabled,
        ):
            sw.apply_theme()
        self.updater_changelog.setStyleSheet(f"font-family: {tokens.FONT_MONO}; font-size: 11px;")
