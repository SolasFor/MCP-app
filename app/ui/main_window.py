"""Modular MainWindow in Linear + Docker Desktop style with Dark/Light/System themes and RU/EN i18n."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from PyQt6.QtCore import QEvent, QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QCloseEvent, QGuiApplication, QHideEvent, QKeySequence, QResizeEvent, QShortcut, QShowEvent
from PyQt6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app import APP_NAME
from app.config import (
    ACCESS_PROFILES,
    DEFAULT_ACCESS_PROFILE,
    PROVIDER_CF_NAMED,
    PROVIDER_CF_QUICK,
    PROVIDER_LOCAL,
    PROVIDER_NGROK,
    PROVIDER_NONE,
    PROVIDER_TAILSCALE,
    TUNNEL_NAMED,
    Settings,
)
from app.core import autostart, token_store
from app.core.logging_manager import LogConfig, get_logging_manager
from app.core.process import ProcState
from app.core.service_manager import APP, Overall, ServiceManager
from app.paths import user_data_dir
from app.ui import icons, theme, tokens
from app.ui.components.command_palette import CommandPaletteDialog, PaletteAction
from app.ui.components.extension_ui_renderer import HomeExtensionWidgetCard
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.sidebar import NavItemSpec, Sidebar
from app.ui.components.silent_dialog import SilentMessageBox
from app.ui.components.toast import TOAST_ERROR, ToastManager, normalize_toast_variant
from app.ui.components.wheel_guard import install_tab_wheel_guard
from app.ui.connection_diagnostics_dialog import ConnectionDiagnosticsDialog
from app.ui.domain_guide import DomainGuideDialog
from app.ui.domain_wizard import DomainWizard
from app.ui.home_telemetry import HomeTelemetryController, read_offline_counts
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from app.ui.oauth_execution_dialogs import ExecutionPolicyDialog
from app.ui.provider_wizards import ProviderConfigDialog
from app.ui.pages import (
    ClientsPage,
    ConnectionsPage,
    DevicesPage,
    ExtensionsPage,
    GatewayPage,
    HomePage,
    LogsPage,
    PlannedPage,
    SecurityPage,
    SettingsPage,
    TasksPage,
    WorkspacesPage,
)
from app.ui.pages.extension_host_page import ExtensionHostPage, _AsyncExtCallWorker
from app.ui.update_controller import UpdateUiController
from app.ui.widgets import StatusRow, repolish
from app.updater.manager import UpdateManager
from backend.monitoring import MetricsRegistry
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_store import OAuthStore, canonical_oauth_urls, default_store_path

_ORIGINAL_DEFAULT_STORE_PATH = default_store_path
FLASH_MS = 1500
_QUERY_TOKEN_RE = re.compile(r"(token=)[A-Za-z0-9\-._~+/=]{8,}")

NAV_SPECS: tuple[NavItemSpec, ...] = (
    NavItemSpec("home", "nav.home", "home", "primary", shortcut="Ctrl+1"),
    NavItemSpec("connections", "nav.connections", "connections", "primary", shortcut="Ctrl+2"),
    NavItemSpec("clients", "nav.clients", "clients", "primary", shortcut="Ctrl+3"),
    NavItemSpec("gateway", "nav.gateway", "gateway", "primary", shortcut="Ctrl+4"),
    NavItemSpec("tasks", "nav.tasks", "tasks", "primary", shortcut="Ctrl+5"),
    NavItemSpec("workspaces", "nav.workspaces", "workspaces", "primary", shortcut="Ctrl+6"),
    NavItemSpec("extensions", "nav.extensions", "extensions", "primary", shortcut="Ctrl+7"),
    NavItemSpec("devices", "nav.devices", "devices", "primary", shortcut=""),
    NavItemSpec("security", "nav.security", "security", "primary", shortcut="Ctrl+8"),
    NavItemSpec("logs", "nav.logs", "logs", "primary", shortcut="Ctrl+9"),
    NavItemSpec("settings", "nav.settings", "settings", "primary", shortcut=""),
)

_LEGACY_PAGE_REDIRECTS: dict[str, str] = {
    "servers": "workspaces",
    "server_manager": "workspaces",
    "managed_servers": "workspaces",
    "automation": "settings",
}

PAGE_IDS: tuple[str, ...] = tuple(spec.page_id for spec in NAV_SPECS)
ACTIVE_PAGE_IDS: tuple[str, ...] = tuple(spec.page_id for spec in NAV_SPECS if spec.section == "primary")
PLANNED_PAGE_IDS: tuple[str, ...] = tuple(spec.page_id for spec in NAV_SPECS if spec.section == "upcoming")
NAV_TITLES: tuple[str, ...] = tuple(tr(spec.i18n_key) for spec in NAV_SPECS if spec.section == "primary")

PAGE_OVERVIEW = 0
PAGE_CONNECTION = PAGE_OVERVIEW
PAGE_CONNECTIONS = PAGE_IDS.index("connections")
PAGE_CLIENTS = PAGE_IDS.index("clients")
PAGE_GATEWAY = PAGE_IDS.index("gateway")
PAGE_TASKS = PAGE_IDS.index("tasks")
PAGE_WORKSPACES = PAGE_IDS.index("workspaces")
PAGE_SERVERS = PAGE_WORKSPACES
PAGE_EXTENSIONS = PAGE_IDS.index("extensions")
PAGE_DEVICES = PAGE_IDS.index("devices")
PAGE_SECURITY = PAGE_IDS.index("security")
PAGE_LOGS = PAGE_IDS.index("logs")
PAGE_SETTINGS = PAGE_IDS.index("settings")

_PAGE_NAV_KEY = {spec.page_id: spec.i18n_key for spec in NAV_SPECS}


class MainWindow(QMainWindow):
    quit_requested = pyqtSignal()
    task_notification = pyqtSignal(str, str, str)

    def __init__(
        self,
        manager: ServiceManager,
        settings: Settings,
        tray_available: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        QApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.manager = manager
        self.settings = settings
        self._tray_available = tray_available
        self._allow_close = False
        self._unseen_errors = 0
        self._domain_guide: DomainGuideDialog | None = None
        self._domain_wizard: DomainWizard | None = None
        self._current_page_id = "home"
        self._subsystems_shut_down = False
        install_tab_wheel_guard(self)
        data_root = user_data_dir()
        self.metrics_registry = MetricsRegistry()
        self.update_controller = UpdateUiController(
            settings=settings,
            config_root=data_root,
            quit_for_update_callback=self.request_restart_for_update,
            parent=self,
        )

        self.setObjectName("MainWindow")
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(icons.app_icon())
        self.setMinimumSize(tokens.WINDOW_MIN_W, tokens.WINDOW_MIN_H)
        self._restore_geometry()

        root = QWidget()
        root.setObjectName("Canvas")
        window_layout = QVBoxLayout(root)
        window_layout.setContentsMargins(0, 0, 0, 0)
        window_layout.setSpacing(0)
        body = QWidget()
        shell = QHBoxLayout(body)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)

        self.sidebar = Sidebar(NAV_SPECS)
        self._sidebar_toggle_btn = self.sidebar.collapse_button
        self.sidebar.page_selected.connect(self.show_page)
        self.sidebar.palette_requested.connect(self.open_command_palette)
        self.sidebar.collapse_toggled.connect(self._on_sidebar_collapsed)
        self.sidebar.collapsed_state_changed.connect(self._sync_topbar_alignment)
        shell.addWidget(self.sidebar)

        right_col = QWidget()
        right_col.setObjectName("Canvas")
        right_box = QVBoxLayout(right_col)
        right_box.setContentsMargins(0, 0, 0, 0)
        right_box.setSpacing(0)

        self._topbar = self._build_topbar()
        window_layout.addWidget(self._topbar)
        window_layout.addWidget(body, 1)
        self._reference_footer = QFrame()
        self._reference_footer.setObjectName("ReferenceFooter")
        self._reference_footer.setFixedHeight(26)
        footer_row = QHBoxLayout(self._reference_footer)
        footer_row.setContentsMargins(12, 0, 12, 0)
        footer_row.addWidget(QLabel("MCP App"))
        footer_row.addStretch(1)
        self._footer_configuration = QLabel()
        self._footer_configuration.setObjectName("FooterConfiguration")
        footer_row.addWidget(self._footer_configuration)
        window_layout.addWidget(self._reference_footer)

        self._stack = QStackedWidget()
        self.home_page = HomePage()
        self.connections_page = ConnectionsPage()
        self.clients_page = ClientsPage(
            store_path_fn=self._oauth_store_path,
            default_profile_fn=self._configured_default_profile,
            desktop_policy_path=manager.desktop_policy_path(),
            admin_client_provider=manager.admin_client,
            security_audit_path=manager.security_audit_path(),
        )
        self.gateway_page = GatewayPage(
            config_path=manager.gateway_config_path(),
            config_root=data_root,
            redactor=manager._redactor,
            metrics_registry=self.metrics_registry,
            oauth_store_path_fn=self._oauth_store_path,
            oauth_url_provider=self._effective_oauth_url,
        )
        self.tasks_page = TasksPage(
            db_path=manager.tasks_db_path(),
            spool_dir=manager.tasks_spool_dir(),
            artifacts_dir=manager.tasks_artifacts_dir(),
            automation_dir=manager.automation_dir(),
            redactor=manager._redactor,
            admin_client_provider=manager.admin_client,
            backend_running_checker=manager.is_backend_running,
        )
        self.workspaces_page = WorkspacesPage(
            config_path=manager.workspaces_config_path(),
            history_dir=manager.workspaces_history_dir(),
            servers_config_path=manager.managed_servers_path(),
            tasks_db_path=manager.tasks_db_path(),
            tasks_spool_dir=manager.tasks_spool_dir(),
            tasks_artifacts_dir=manager.tasks_artifacts_dir(),
            automation_dir=manager.automation_dir(),
            redactor=manager._redactor,
            admin_client_provider=manager.admin_client,
            backend_running_checker=manager.is_backend_running,
        )
        self.extensions_page = ExtensionsPage(
            extensions_dir=manager.extensions_dir(),
            redactor=manager._redactor,
            oauth_store_path_fn=self._oauth_store_path,
            oauth_url_provider=self._effective_oauth_url,
        )
        self.devices_page = DevicesPage(
            config_path=manager.devices_config_path(),
            redactor=manager._redactor,
        )
        self.security_page = SecurityPage(
            desktop_policy_path=manager.desktop_policy_path(),
            oauth_store_path=self._oauth_store_path(),
            oauth_url_provider=self._effective_oauth_url,
            default_profile_provider=self._configured_default_profile,
            workspaces_path=manager.workspaces_config_path(),
            servers_path=manager.managed_servers_path(),
            devices_path=manager.devices_config_path(),
            extensions_dir=manager.extensions_dir(),
            gateway_path=manager.gateway_config_path(),
            security_audit_path=manager.security_audit_path(),
            execution_audit_path=manager.security_audit_path().parent / "mcp_execution_audit.jsonl",
            admin_client_provider=manager.admin_client,
            active_provider_fn=lambda: manager.active_provider,
        )
        self.logs_page = LogsPage(
            config_root=data_root,
            logs_dir=manager.security_audit_path().parent,
            automation_dir=manager.automation_dir(),
            redactor=manager._redactor,
            admin_client_provider=manager.admin_client,
            backend_running_checker=manager.is_backend_running,
            metrics_registry=self.metrics_registry,
        )
        self.settings_page = SettingsPage(
            settings,
            manager.cloudflared_path(),
            tray_available,
            config_root=data_root,
            automation_dir=manager.automation_dir(),
            redactor=manager._redactor,
            update_controller=self.update_controller,
            quit_for_update_callback=self.request_restart_for_update,
        )
        self._pending_update_handoff = False

        self._pages_by_id: dict[str, QWidget] = {
            "home": self.home_page,
            "connections": self.connections_page,
            "clients": self.clients_page,
            "gateway": self.gateway_page,
            "tasks": self.tasks_page,
            "workspaces": self.workspaces_page,
            "extensions": self.extensions_page,
            "devices": self.devices_page,
            "security": self.security_page,
            "logs": self.logs_page,
            "settings": self.settings_page,
        }
        self._planned_pages: dict[str, PlannedPage] = {}
        for spec in NAV_SPECS:
            if spec.section == "upcoming":
                planned = PlannedPage(spec.page_id, f"v{spec.tag}", spec.icon)
                planned.back_home_requested.connect(lambda: self.show_page("home"))
                self._pages_by_id[spec.page_id] = planned
                self._planned_pages[spec.page_id] = planned

        for pid in PAGE_IDS:
            self._stack.addWidget(self._pages_by_id[pid])

        right_box.addWidget(self._stack, 1)
        shell.addWidget(right_col, 1)
        self.setCentralWidget(root)

        self.toasts = ToastManager(self, redactor=self.manager._redactor)

        # Backwards-compatible aliases expected by existing tests and callers
        self._toggle = self.home_page.toggle_btn
        self._emergency_btn = self.home_page.emergency_btn
        self._mode_buttons: dict[str, QPushButton] = {}
        self._url_copy = self.home_page.url_copy
        self._access_profile = self.security_page.access_profile
        self._log_view = self.logs_page.viewer.log_view
        self._proxy_page = self.connections_page.proxy_page

        self._connect_page_signals()
        self._connect_manager_signals()
        self._install_shortcuts()

        self._desktop_poll = QTimer(self)
        self._desktop_poll.setInterval(1000)
        self._desktop_poll.timeout.connect(self._refresh_desktop_indicator)

        self.home_telemetry = HomeTelemetryController(
            admin_client_provider=manager.admin_client,
            offline_counts_provider=self._read_home_offline_counts,
            parent=self,
        )
        self.home_telemetry.telemetry_updated.connect(self.home_page.apply_telemetry_state)
        self.home_page.set_chart_range(settings.activity_chart_range, emit=False)
        self.home_telemetry.set_range(settings.activity_chart_range, trigger_now=False)
        self.home_page.chart_range_changed.connect(self._on_home_chart_range_changed)

        self.sidebar.set_collapsed(settings.sidebar_collapsed, emit=False)
        self._sync_topbar_alignment(self.sidebar.is_collapsed)
        self._refresh_mode()
        self._refresh_desktop_indicator()
        self._load_token_into_field()
        self._on_overall(manager.overall)
        self._sync_home_telemetry(trigger_now=True)
        # Prepare both styles and their DPI-aware toggle images at startup, rather
        # than generating PNGs and QSS during the first user-triggered theme change.
        theme.shell_stylesheet(tokens.LIGHT_TOKENS)
        theme.shell_stylesheet(tokens.DARK_TOKENS)
        theme.page_stylesheet(tokens.LIGHT_TOKENS)
        theme.page_stylesheet(tokens.DARK_TOKENS)
        theme.stylesheet(tokens.LIGHT_TOKENS)
        theme.stylesheet(tokens.DARK_TOKENS)
        self._page_theme_hooks: dict[str, tuple[list[Any], list[Any]]] = {}
        self._ext_host_pages: dict[str, ExtensionHostPage] = {}
        self._ext_page_meta: dict[str, dict[str, Any]] = {}
        self._home_widget_workers: list[_AsyncExtCallWorker] = []
        self._home_widget_gen: int = 0
        self.sync_extension_pages()
        self.show_page("home")
        self._apply_theme()
        self.sidebar.button("home").setFocus()

        theme.manager().theme_changed.connect(self._on_theme_changed)
        i18n.language_changed.connect(self._on_language_changed)
        self._desktop_poll.start()

    # ================================================================== layout & shell
    def _build_topbar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("TopBar")
        bar.setFixedHeight(37)
        row = QHBoxLayout(bar)
        self._topbar_layout = row
        row.setContentsMargins(9, 0, 12, 0)
        row.setSpacing(8)

        # Kept hidden so page headers never duplicate in the top chrome
        self._topbar_title = QLabel()
        self._topbar_title.setObjectName("TopBarTitle")
        self._topbar_title.hide()
        self._desktop_indicator_btn = QPushButton("")
        self._desktop_indicator_btn.setObjectName("DesktopIndicator")
        self._desktop_indicator_btn.setFixedHeight(26)
        self._desktop_indicator_btn.clicked.connect(lambda: self.show_page("security"))
        self._desktop_indicator_btn.hide()
        row.addWidget(self._sidebar_toggle_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        row.addStretch(1)
        row.addWidget(self._desktop_indicator_btn)

        self._palette_top_btn = QPushButton("")
        self._palette_top_btn.setObjectName("IconBtn")
        self._palette_top_btn.setFixedSize(28, 28)
        self._palette_top_btn.setIconSize(QSize(14, 14))
        self._palette_top_btn.setToolTip(tr("topbar.palette"))
        self._palette_top_btn.setAccessibleName(tr("topbar.palette"))
        self._palette_top_btn.clicked.connect(self.open_command_palette)
        row.addWidget(self._palette_top_btn)

        self._theme_combo = SafeComboBox()
        self._theme_combo.setObjectName("ThemeCombo")
        self._theme_combo.setMinimumWidth(116)
        self._theme_combo.setIconSize(QSize(13, 13))
        self._theme_combo.addItem("", theme.THEME_LIGHT)
        self._theme_combo.addItem("", theme.THEME_DARK)
        self._theme_combo.addItem("", theme.THEME_SYSTEM)
        self._theme_combo.currentIndexChanged.connect(self._on_theme_combo_changed)
        row.addWidget(self._theme_combo)
        return bar

    def _connect_page_signals(self) -> None:
        h = self.home_page
        h.toggle_requested.connect(self.manager.toggle)
        h.emergency_stop_requested.connect(self._on_emergency_stop)
        h.open_page_requested.connect(self.show_page)
        h.domain_wizard_requested.connect(self.show_domain_wizard)
        h.connection_diagnostics_requested.connect(self._open_connection_diagnostics)
        h.copy_requested.connect(self._handle_copy_request)

        self.clients_page.connect_requested.connect(lambda: self.show_page("connections"))

        c = self.connections_page
        c.diagnostics_requested.connect(self._open_connection_diagnostics)
        c.provider_selected.connect(self._on_provider_selected)
        c.provider_configure_requested.connect(self._open_provider_config)
        c.provider_diagnose_requested.connect(self._open_provider_diagnose)
        c.provider_guide_requested.connect(self.show_provider_guide)
        c.token_edited.connect(self._on_token_edited)
        c.token_save_requested.connect(self._save_token)
        c.token_generate_requested.connect(self._generate_token)
        c.copy_requested.connect(self._handle_copy_request)
        c.purge_openai_secret_requested.connect(self._on_purge_legacy_openai_secret)
        c.proxy_page.saved.connect(self._on_proxy_saved)
        c.retry_requested.connect(self.manager.retry_connection)
        c.stop_requested.connect(self.manager.stop_all)

        cl = self.clients_page
        cl.status_message.connect(self._show_page_toast)

        gw = self.gateway_page
        gw.config_changed.connect(self.manager.refresh_gateway_secrets)
        gw.config_changed.connect(self._on_home_dependency_changed)
        gw.status_message.connect(self._show_page_toast)

        tsk = self.tasks_page
        tsk.status_message.connect(self._show_page_toast)
        tsk.task_finished.connect(self.task_notification.emit)

        ws = self.workspaces_page
        ws.config_changed.connect(self.manager.refresh_workspace_secrets)
        ws.config_changed.connect(self.manager.refresh_server_secrets)
        ws.status_message.connect(self._show_page_toast)

        s = self.security_page
        s.access_profile_changed.connect(self._on_access_profile_changed)
        s.allowlist_requested.connect(self._open_allowlist)
        s.clients_requested.connect(lambda: self.show_page("clients"))
        s.desktop_policy_changed.connect(self._on_desktop_policy_changed)
        s.emergency_action_requested.connect(self._on_security_emergency_action)
        s.security_mutated.connect(self._on_security_center_mutated)
        s.security_mutated.connect(self._on_home_dependency_changed)
        self.clients_page.clients_mutated.connect(lambda: self.security_page.refresh_snapshot_async())
        self.clients_page.clients_mutated.connect(self._on_home_dependency_changed)
        self.extensions_page.secrets_changed.connect(self.manager.refresh_extension_secrets)
        self.extensions_page.toast_requested.connect(lambda msg: self._show_page_toast(msg, "success"))
        if hasattr(self.extensions_page, "status_message"):
            self.extensions_page.status_message.connect(self._show_page_toast)
        if hasattr(self.extensions_page, "extensions_changed"):
            self.extensions_page.extensions_changed.connect(self.sync_extension_pages)
        if hasattr(self.extensions_page, "open_extension_page_requested"):
            self.extensions_page.open_extension_page_requested.connect(self.show_page)
        self.workspaces_page.open_extension_page_requested.connect(self.show_page)
        self.tasks_page.open_extension_page_requested.connect(self.show_page)
        self.settings_page.open_extension_page_requested.connect(self.show_page)
        self.settings_page.open_extension_manager_requested.connect(self._open_extension_in_manager)
        self.devices_page.toast_requested.connect(lambda msg: self._show_page_toast(msg, "success"))

        self.logs_page.viewer.copy_requested.connect(self._copy)
        self.logs_page.status_message.connect(self._show_page_toast)

        st = self.settings_page
        st.theme_mode_selected.connect(self.set_theme_mode)
        st.language_selected.connect(self.set_language)
        st.font_settings_changed.connect(self._on_font_settings_changed)
        st.autostart_toggled.connect(self._on_autostart)
        st.start_on_launch_toggled.connect(self._on_start_on_launch)
        st.minimize_toggled.connect(self._on_minimize_toggled)
        st.auto_restart_toggled.connect(self._on_auto_restart)
        st.logging_settings_changed.connect(self._on_logging_settings_changed)
        st.diagnostics_provider_selected.connect(self._on_diagnostics_provider_selected)
        st.status_message.connect(self._show_page_toast)
        st.rich_toast_requested.connect(self._on_rich_toast_requested)
        st.backup_restored.connect(self._on_backup_restored)
        st.restart_for_update_requested.connect(self.request_restart_for_update)

    def _connect_manager_signals(self) -> None:
        m = self.manager
        m.overall_state_changed.connect(self._on_overall)
        m.service_state_changed.connect(self._on_manager_service_changed)
        m.log_line.connect(self._log_view.append_line)
        m.public_url_changed.connect(self._on_public_url)
        m.token_changed.connect(self._on_token_changed)
        m.settings_changed.connect(self._refresh_mode)
        m.recovery_changed.connect(self._refresh_connections_panel)
        self._log_view.set_redactor(self._redact)
        self._log_view.error_logged.connect(self._on_error_logged)

    def _install_shortcuts(self) -> None:
        QShortcut(QKeySequence("Ctrl+Q"), self, activated=self.quit_requested.emit)
        QShortcut(QKeySequence("Ctrl+K"), self, activated=self.open_command_palette)
        QShortcut(
            QKeySequence("Ctrl+B"),
            self,
            activated=lambda: self.sidebar.set_collapsed(not self.sidebar.is_collapsed, emit=True),
        )
        for spec in NAV_SPECS:
            if spec.section == "primary" and spec.shortcut:
                QShortcut(
                    QKeySequence(spec.shortcut),
                    self,
                    activated=lambda p=spec.page_id: self.show_page(p),
                )

    # ================================================================== navigation & palette
    def current_page_id(self) -> str:
        return self._current_page_id

    def _page_display_title(self, page_id: str) -> str:
        if page_id in _PAGE_NAV_KEY:
            return tr(_PAGE_NAV_KEY[page_id])
        meta = self._ext_page_meta.get(page_id)
        if meta:
            key = "title_en" if i18n.language == LANG_EN else "title_ru"
            return str(meta.get(key) or meta.get("title") or meta.get("extension_name") or page_id)
        return tr("nav.extensions")

    def _open_extension_in_manager(self, ext_id: str) -> None:
        self.show_page("extensions")
        if hasattr(self.extensions_page, "select_extension"):
            self.extensions_page.select_extension(ext_id)

    def sync_extension_pages(self) -> None:
        """Synchronize dynamic SDK 1.4 ExtensionHostPages, Sidebar nested nav, and opt-in Home widgets."""
        try:
            active_pages = self.extensions_page.manager.list_navigable_ui_pages()
        except Exception:  # noqa: BLE001
            active_pages = []
        active_by_id = {str(p["nav_page_id"]): dict(p) for p in active_pages if p.get("nav_page_id")}

        removed = [pid for pid in list(self._ext_host_pages) if pid not in active_by_id]
        was_on_removed = self._current_page_id in removed
        for pid in removed:
            host_page = self._ext_host_pages.pop(pid)
            self._ext_page_meta.pop(pid, None)
            self._pages_by_id.pop(pid, None)
            self._page_theme_hooks.pop(pid, None)
            host_page.shutdown()
            self._stack.removeWidget(host_page)
            host_page.deleteLater()

        for nav_id, meta in active_by_id.items():
            self._ext_page_meta[nav_id] = dict(meta)
            page_spec = {
                "id": meta["page_id"],
                "title": meta.get("title") or "",
                "title_ru": meta.get("title_ru") or "",
                "title_en": meta.get("title_en") or "",
                "icon": meta.get("icon") or "extensions",
                "description": meta.get("description") or "",
                "description_ru": meta.get("description_ru") or "",
                "description_en": meta.get("description_en") or "",
                "api_version": meta.get("api_version") or "1.4",
                "refresh_interval_ms": int(meta.get("refresh_interval_ms") or 0),
            }
            existing = self._ext_host_pages.get(nav_id)
            if existing is not None:
                existing.ext_name = str(meta.get("extension_name") or existing.ext_name)
                existing.page_spec = page_spec
                existing.retranslate()
            else:
                host_page = ExtensionHostPage(
                    ext_id=str(meta["extension_id"]),
                    ext_name=str(meta.get("extension_name") or meta["extension_id"]),
                    page_spec=page_spec,
                    manager=self.extensions_page.manager,
                    parent=self,
                )
                host_page.toast_requested.connect(lambda msg: self._show_page_toast(msg, "success"))
                host_page.status_message.connect(self._show_page_toast)
                host_page.open_manager_requested.connect(self._open_extension_in_manager)
                host_page.navigate_page_requested.connect(self.show_page)
                self._ext_host_pages[nav_id] = host_page
                self._pages_by_id[nav_id] = host_page
                self._stack.addWidget(host_page)

        if was_on_removed:
            self.show_page("extensions")
            self._show_page_toast(tr("ext.host.fallback_notice"), "warn")
        elif self._current_page_id.startswith("ext:"):
            self._topbar_title.setText(self._page_display_title(self._current_page_id))
            self.sidebar.set_current(self._current_page_id)
        self._sync_extension_integrations()
        self._refresh_home_extension_widgets()

    def _sync_extension_integrations(self) -> None:
        ext_mgr = self.extensions_page.manager
        try:
            ext_mgr.sync_integrations()
        except Exception:  # noqa: BLE001
            return
        for page in (
            getattr(self, "workspaces_page", None),
            getattr(self, "tasks_page", None),
            getattr(self, "devices_page", None),
            getattr(self, "logs_page", None),
            getattr(self, "settings_page", None),
        ):
            sync_fn = getattr(page, "sync_extension_integrations", None)
            if callable(sync_fn):
                try:
                    sync_fn(ext_mgr)
                except Exception:  # noqa: BLE001
                    pass

    def _refresh_home_extension_widgets(self) -> None:
        self._home_widget_gen += 1
        gen = self._home_widget_gen
        try:
            widgets = self.extensions_page.manager.list_enabled_dashboard_widgets()
        except Exception:  # noqa: BLE001
            widgets = []
        if not widgets:
            self.home_page.set_extension_widget_cards([])
            return
        cards: list[tuple[HomeExtensionWidgetCard, dict[str, Any]]] = []
        locale = i18n.language
        title_key = "title_en" if locale == LANG_EN else "title_ru"
        for spec in widgets:
            local_spec = dict(spec)
            local_spec["title"] = str(spec.get(title_key) or spec.get("title") or spec.get("extension_name") or "")
            card = HomeExtensionWidgetCard(local_spec, parent=self.home_page.extension_widgets_host)
            card.open_requested.connect(self.show_page)
            cards.append((card, local_spec))
        self.home_page.set_extension_widget_cards([c for c, _ in cards])

        mgr = self.extensions_page.manager
        theme_mode = theme.manager().resolved
        for card, spec in cards:
            ext_id = str(spec["extension_id"])
            wid = str(spec["widget_id"])
            worker = _AsyncExtCallWorker(
                gen,
                lambda eid=ext_id, w=wid, loc=locale, tm=theme_mode: mgr.render_dashboard_widget(
                    eid, w, locale=loc, theme_mode=tm, timeout_seconds=5.0
                ),
                self,
            )
            self._home_widget_workers.append(worker)

            def _on_ok(g: int, payload: dict[str, Any], target_card: HomeExtensionWidgetCard = card) -> None:
                if g != self._home_widget_gen or self._subsystems_shut_down:
                    return
                try:
                    target_card.apply_payload(payload)
                except RuntimeError:
                    pass

            def _on_err(g: int, err: str, target_card: HomeExtensionWidgetCard = card) -> None:
                if g != self._home_widget_gen or self._subsystems_shut_down:
                    return
                try:
                    target_card.apply_error(err)
                except RuntimeError:
                    pass

            def _cleanup(w_ref: _AsyncExtCallWorker = worker) -> None:
                if w_ref in self._home_widget_workers:
                    self._home_widget_workers.remove(w_ref)
                w_ref.deleteLater()

            worker.finished_ok.connect(_on_ok)
            worker.finished_err.connect(_on_err)
            worker.finished.connect(_cleanup)
            worker.start()

    def show_page(self, target: int | str) -> None:
        fallback_notice = False
        if isinstance(target, int):
            page_id = PAGE_IDS[target] if 0 <= target < len(PAGE_IDS) else "home"
        else:
            mapped = _LEGACY_PAGE_REDIRECTS.get(target, target)
            if mapped.startswith("ext:") and mapped not in self._pages_by_id:
                page_id = "extensions"
                fallback_notice = True
            else:
                page_id = mapped if mapped in self._pages_by_id else "home"
        widget = self._pages_by_id[page_id]
        self._current_page_id = page_id
        self._ensure_page_themed(page_id)
        self._stack.setCurrentWidget(widget)
        self.sidebar.set_current(page_id)
        self._topbar_title.setText(self._page_display_title(page_id))
        self._on_page_entered(page_id)
        if fallback_notice:
            self._show_page_toast(tr("ext.host.fallback_notice"), "warn")

    def _on_page_entered(self, page_id: str) -> None:
        self._sync_home_telemetry(trigger_now=(page_id == "home"))
        if page_id == "logs":
            self._unseen_errors = 0
            self.sidebar.set_badge("logs", 0)
            if self.logs_page.tabs.currentIndex() == 1:
                self.logs_page.refresh_audit()
            return
        actions = {
            "connections": self._refresh_services,
            "clients": lambda: self.clients_page.set_public_url(self._effective_oauth_url()),
            "gateway": self.gateway_page.reload,
            "tasks": self.tasks_page.reload,
            "workspaces": self.workspaces_page.reload,
            "extensions": self.extensions_page.refresh_all,
            "devices": self.devices_page.refresh_all,
            "security": self.security_page.refresh_snapshot_async,
        }
        handler = actions.get(page_id)
        if handler is not None:
            handler()

    def _ensure_page_themed(self, page_id: str) -> None:
        page = self._pages_by_id.get(page_id)
        if page is None:
            return
        if theme.manager().apply_to_widget(page):
            if hasattr(page, "apply_theme"):
                page.apply_theme()  # type: ignore[attr-defined]
            hooks = self._page_theme_hooks.get(page_id)
            if hooks is None:
                from app.ui.components.management_layout import ReferenceToolbar, SelectionSummary
                hooks = (page.findChildren(ReferenceToolbar), page.findChildren(SelectionSummary))
                self._page_theme_hooks[page_id] = hooks
            toolbars, summaries = hooks
            for toolbar in toolbars:
                toolbar.apply_theme()
            for summary in summaries:
                summary.refresh()

    def build_palette_actions(self) -> list[PaletteAction]:
        actions: list[PaletteAction] = []
        nav_cat = tr("nav.section.primary")
        keywords_map = {
            "workspaces": "workspaces servers server_manager managed_servers серверы менеджер серверов проекты",
            "gateway": "gateway tools инструменты",
            "tasks": "tasks queue jobs задачи",
            "logs": "logs audit аудит журналы",
            "settings": "settings backup restore updates updater font typography шрифт размер резервные копии бэкап обновления",
        }
        for spec in NAV_SPECS:
            keywords = keywords_map.get(spec.page_id, spec.page_id)
            actions.append(
                PaletteAction(
                    action_id=f"nav.{spec.page_id}",
                    title=tr(spec.i18n_key),
                    category=nav_cat,
                    shortcut=spec.shortcut,
                    keywords=keywords,
                    callback=lambda pid=spec.page_id: self.show_page(pid),
                )
            )
        for nav_id, meta in self._ext_page_meta.items():
            title = self._page_display_title(nav_id)
            ext_name = str(meta.get("extension_name") or meta.get("extension_id") or "")
            actions.append(
                PaletteAction(
                    action_id=f"nav.{nav_id}",
                    title=f"{ext_name} — {title}" if ext_name and ext_name != title else title,
                    category=tr("nav.extensions"),
                    keywords=f"{ext_name} {title} {meta.get('extension_id', '')} {meta.get('page_id', '')}",
                    callback=lambda pid=nav_id: self.show_page(pid),
                )
            )
        actions.extend(
            [
                PaletteAction(
                    "engine.toggle",
                    tr("home.btn.stop" if self.manager.is_active else "home.btn.start"),
                    "Engine",
                    self.manager.toggle,
                    keywords="start stop engine server",
                ),
                PaletteAction(
                    "engine.copy_url",
                    tr("home.url.copy"),
                    "Engine",
                    lambda: self._copy(self.manager.public_url, self.home_page.ov_copy),
                    keywords="url endpoint copy",
                ),
                PaletteAction(
                    "theme.cycle",
                    tr("settings.theme.label"),
                    tr("nav.settings"),
                    self._cycle_theme_mode,
                    keywords="dark light system theme тема",
                ),
                PaletteAction(
                    "lang.toggle",
                    "Switch RU / EN",
                    tr("nav.settings"),
                    lambda: self.set_language(LANG_EN if i18n.language == LANG_RU else LANG_RU),
                    keywords="language russian english язык",
                ),
                PaletteAction(
                    "sidebar.toggle",
                    tr("sidebar.expand" if self.sidebar.is_collapsed else "sidebar.collapse"),
                    "UI",
                    lambda: self.sidebar.set_collapsed(not self.sidebar.is_collapsed, emit=True),
                    shortcut="Ctrl+B",
                    keywords="sidebar collapse",
                ),
            ]
        )
        return actions

    def open_command_palette(self) -> None:
        dlg = CommandPaletteDialog(self.build_palette_actions(), self)
        try:
            dlg.exec()
        finally:
            dlg.deleteLater()

    # ================================================================== theme & i18n
    def set_theme_mode(self, mode: str) -> None:
        normalized = mode if mode in theme.THEME_MODES else theme.THEME_DARK
        self.settings.theme_mode = normalized
        tm = theme.manager()
        previous_version = tm.version
        chosen = tm.set_mode(
            normalized,
            QApplication.instance() if isinstance(QApplication.instance(), QApplication) else None,
        )
        self.settings.theme_mode = chosen
        self._save_settings()
        # theme_changed synchronously refreshes the controls on an actual change.
        if tm.version == previous_version:
            self._sync_theme_controls()

    def _on_theme_combo_changed(self, _index: int) -> None:
        mode = str(self._theme_combo.currentData() or theme.THEME_DARK)
        if mode != self.settings.theme_mode:
            self.set_theme_mode(mode)

    def _cycle_theme_mode(self) -> None:
        order = (theme.THEME_LIGHT, theme.THEME_DARK, theme.THEME_SYSTEM)
        nxt = order[(order.index(self.settings.theme_mode) + 1) % len(order)] if self.settings.theme_mode in order else theme.THEME_DARK
        self.set_theme_mode(nxt)

    def _sync_theme_controls(self) -> None:
        mode = self.settings.theme_mode if self.settings.theme_mode in theme.THEME_MODES else theme.THEME_DARK
        self.settings_page.sync_selections(
            mode, self.settings.language, self.sidebar.is_collapsed
        )
        self._theme_combo.blockSignals(True)
        for idx, opt_mode in enumerate((theme.THEME_LIGHT, theme.THEME_DARK, theme.THEME_SYSTEM)):
            icon_name = {
                theme.THEME_LIGHT: "sun",
                theme.THEME_DARK: "moon",
                theme.THEME_SYSTEM: "monitor",
            }[opt_mode]
            self._theme_combo.setItemText(idx, tr(f"settings.theme.{opt_mode}"))
            self._theme_combo.setItemIcon(idx, icons.vector_icon(icon_name, theme.TEXT_MUTED, 14))
        target_idx = self._theme_combo.findData(mode)
        if target_idx >= 0:
            self._theme_combo.setCurrentIndex(target_idx)
        self._theme_combo.setToolTip(tr("topbar.theme.tooltip"))
        self._theme_combo.blockSignals(False)
        language = i18n.language.upper()
        if i18n.mode == "system":
            language = f"{tr('settings.lang.system')} ({i18n.language.upper()})"
        selected = tr(f"settings.theme.{mode}")
        if mode == theme.THEME_SYSTEM:
            selected += " (" + tr(f"settings.theme.{theme.manager().resolved}") + ")"
        self._footer_configuration.setText(f"{language} · {selected}")
        self._footer_configuration.setToolTip(tr("footer.configuration"))

    def _show_page_toast(self, message: str, variant: str = "info", *, toast_id: str = "") -> None:
        norm = normalize_toast_variant(variant)
        action_label = tr("toast.action.details") if norm == TOAST_ERROR else ""
        on_action = (lambda: self.show_page("logs")) if norm == TOAST_ERROR else None
        self.toasts.show_toast(
            message,
            norm,
            toast_id=toast_id,
            action_label=action_label,
            on_action=on_action,
        )

    def _on_rich_toast_requested(self, payload: dict[str, Any]) -> None:
        if payload.get("dismiss"):
            tid = str(payload.get("toast_id") or "")
            if tid:
                self.toasts.dismiss_toast(tid)
            return
        self.toasts.show_toast(
            str(payload.get("message") or ""),
            str(payload.get("variant") or "info"),
            title=str(payload.get("title") or ""),
            description=str(payload.get("description") or ""),
            toast_id=str(payload.get("toast_id") or ""),
            timeout_ms=payload.get("timeout_ms"),
            progress=payload.get("progress"),
            action_label=str(payload.get("action_label") or ""),
            on_action=payload.get("on_action"),
        )

    def set_language(self, lang: str) -> None:
        i18n.set_language(lang)
        theme.manager().refresh_translations()
        self.settings.language = i18n.mode
        self._save_settings()
        self._sync_theme_controls()
        self.toasts.show_toast(tr("toast.lang_changed"), "info", toast_id="lang_settings")

    def _on_font_settings_changed(self, cfg_dict: dict[str, Any]) -> None:
        s = self.settings
        s.ui_font_family = str(cfg_dict.get("ui_font_family") or "")
        s.ui_font_style = str(cfg_dict.get("ui_font_style") or "")
        s.mono_font_family = str(cfg_dict.get("mono_font_family") or "")
        s.mono_font_style = str(cfg_dict.get("mono_font_style") or "")
        raw_size = cfg_dict.get("ui_font_size", s.ui_font_size)
        if isinstance(raw_size, int) and not isinstance(raw_size, bool):
            s.ui_font_size = raw_size
        s.sanitize()
        app_inst = QApplication.instance()
        theme.manager().set_typography(
            s.ui_font_family,
            s.mono_font_family,
            s.ui_font_size,
            app_inst if isinstance(app_inst, QApplication) else None,
            ui_font_style=s.ui_font_style,
            mono_font_style=s.mono_font_style,
        )
        self._save_settings()
        self.settings_page.sync_font_settings(s)
        toast_key = "toast.font_reset" if cfg_dict.get("reset") else "toast.font_changed"
        self.toasts.show_toast(tr(toast_key), "info", toast_id="font_settings")

    def _on_theme_changed(self, *_args: object) -> None:
        self._apply_theme()

    def _on_language_changed(self, *_args: object) -> None:
        self._retranslate_all()

    def _apply_theme(self) -> None:
        theme.apply_window_titlebar(self)
        tm = theme.manager()
        tm.apply_to_widget(self.sidebar)
        tm.apply_to_widget(self._topbar)
        tm.apply_to_widget(self._reference_footer)
        if self.toasts._container.isVisible():
            self.toasts.apply_theme()
        self.sidebar.apply_theme()
        self._ensure_page_themed(self._current_page_id)
        self._palette_top_btn.setIcon(icons.vector_icon("search", theme.TEXT_MUTED, 13))
        self._sync_theme_controls()
        self._refresh_status_colors()
        if self._domain_guide is not None and self._domain_guide.isVisible():
            tm.apply_to_widget(self._domain_guide)
            self._domain_guide.apply_theme()

    def _refresh_status_colors(self) -> None:
        self._on_overall_visual_sync()

    def _retranslate_all(self) -> None:
        self.sidebar.retranslate()
        self._topbar_title.setText(self._page_display_title(self._current_page_id))
        self._palette_top_btn.setToolTip(tr("topbar.palette"))
        self._palette_top_btn.setAccessibleName(tr("topbar.palette"))
        self._sync_theme_controls()
        for page in self._pages_by_id.values():
            if hasattr(page, "retranslate"):
                page.retranslate()  # type: ignore[attr-defined]
            from app.ui.components.management_layout import ReferenceToolbar
            for toolbar in page.findChildren(ReferenceToolbar):
                toolbar.retranslate()
        self._refresh_home_extension_widgets()
        self._refresh_mode()
        self._refresh_desktop_indicator()
        self._on_overall(self.manager.overall)
        self.toasts.reposition()

    def _sync_topbar_alignment(self, collapsed: bool) -> None:
        if hasattr(self, "_topbar_layout"):
            # Align 35x28 TopBar toggle icon center (x+17) with Sidebar nav icon center (26px expanded / 25px collapsed).
            self._topbar_layout.setContentsMargins(8 if collapsed else 9, 0, 12, 0)

    def _on_sidebar_collapsed(self, collapsed: bool) -> None:
        self.settings.sidebar_collapsed = collapsed
        self._save_settings()
        self.settings_page.sync_selections(self.settings.theme_mode, self.settings.language, collapsed)

    # ================================================================== status & services
    def _on_overall_visual_sync(self) -> None:
        state = self.manager.overall
        phase = str(getattr(self.manager, "recovery_phase", "") or "")
        phase_color = {
            "healthy": theme.OK,
            "stopped": theme.IDLE,
            "starting": theme.WARN,
            "unknown": theme.WARN,
            "degraded": theme.WARN,
            "offline": theme.WARN,
            "backoff": theme.WARN,
            "recovering": theme.WARN,
            "stopping": theme.WARN,
            "exhausted": theme.ERR,
            "blocked": theme.ERR,
        }
        phase_pending = {"starting", "unknown", "backoff", "recovering", "stopping"}
        if phase in phase_color:
            sidebar_label = tr(f"sidebar.phase.{phase}")
            color = phase_color[phase]
            pending = phase in phase_pending
        else:
            sidebar_label = tr(f"sidebar.server.{state.value}")
            _overall_text, color = theme.overall_label_color(state.value)
            pending = state.value in theme.PENDING
        host = urlsplit(self.manager.public_url).hostname if self.manager.public_url else ""
        if self.manager.active_provider == PROVIDER_LOCAL:
            detail = self.manager.connection_identity.local_url
        else:
            quick = self.settings.is_quick_tunnel
            detail = host or tr("common.quick_short" if quick else "common.named_short")
        self.sidebar.set_engine_status(sidebar_label, detail, color, pending)
        self._refresh_services(refresh_connections=False)

    def _on_overall(self, state: Overall) -> None:
        self._on_overall_visual_sync()
        self._refresh_connections_panel()
        self.home_page.error_banner.setVisible(state == Overall.ERROR)
        self.home_page.err_domain_btn.setVisible(not self.manager.has_domain())

        active = self.manager.is_active
        self._toggle.setText(tr("home.btn.stop" if active else "home.btn.start"))
        self._toggle.setProperty("running", active)
        repolish(self._toggle)
        self._toggle.setEnabled(active or state != Overall.STOPPING)
        self._emergency_btn.setVisible(active)
        self._sync_home_telemetry()
        if hasattr(self, "extensions_page"):
            sig = (self.manager.active_provider, state.value, str(getattr(self.manager, "last_error", "") or ""))
            if sig != getattr(self, "_last_hook_conn_sig", None):
                self._last_hook_conn_sig = sig
                try:
                    self.extensions_page.manager.dispatch_hook(
                        "connection.state_changed",
                        {"provider": sig[0], "state": sig[1], "reason": sig[2]},
                    )
                except Exception:  # noqa: BLE001
                    pass

    def _on_manager_service_changed(self, *_args: object) -> None:
        self._refresh_services()
        self._sync_home_telemetry()

    def _on_home_dependency_changed(self, *_args: object) -> None:
        self._sync_home_telemetry(trigger_now=True)

    def _read_home_offline_counts(self) -> dict[str, Any]:
        return read_offline_counts(
            oauth_store_path=self._oauth_store_path(),
            oauth_url=self._effective_oauth_url(),
            tasks_db_path=self.manager.tasks_db_path(),
            gateway_config_path=self.manager.gateway_config_path(),
        )

    def _on_home_chart_range_changed(self, range_key: str) -> None:
        clean = str(range_key or "3m").strip().lower()
        if clean not in ("3m", "15m", "1h", "6h"):
            clean = "3m"
        self.settings.activity_chart_range = clean
        try:
            self.settings.save()
        except OSError:
            pass
        self.home_telemetry.set_range(clean, trigger_now=True)

    def _sync_home_telemetry(self, *, trigger_now: bool = False) -> None:
        if not hasattr(self, "home_telemetry"):
            return
        win_visible = self.isVisible() and not self.isMinimized()
        self.home_telemetry.set_context(
            window_visible=win_visible,
            page_active=(self._current_page_id == "home"),
            backend_running=self.manager.is_backend_running(),
            trigger_now=trigger_now,
        )

    def _refresh_services(self, *, refresh_connections: bool = True) -> None:
        m, s = self.manager, self.settings
        pid = m.active_provider
        quick = m.is_quick

        # 1. MCP Server row
        self._apply_row(
            self.home_page.server_row,
            m.server.state,
            waiting=m.is_active and quick and m.server.state == ProcState.STOPPED,
            waiting_text=tr("status.waiting_url"),
        )

        # 2. Tunnel / active transport row
        tunnel_titles = {
            PROVIDER_CF_QUICK: "Cloudflare Tunnel",
            PROVIDER_CF_NAMED: "Cloudflare Tunnel",
            PROVIDER_NGROK: "ngrok Agent",
            PROVIDER_TAILSCALE: "Tailscale Funnel",
            PROVIDER_LOCAL: "Local Loopback",
            PROVIDER_NONE: tr("conn.provider.none"),
        }
        self.home_page.tunnel_row.set_title(tunnel_titles.get(pid, "Tunnel"))
        if pid in (PROVIDER_LOCAL, PROVIDER_NONE):
            srv_running = m.server.state == ProcState.RUNNING
            tunnel_state_text = tr("status.service.running" if srv_running else "status.service.stopped")
            tunnel_color = theme.OK if srv_running else theme.IDLE
            tunnel_line = tr("home.tunnel.none")
            self.home_page.tunnel_row.set_state(tunnel_state_text, tunnel_color)
        elif pid == PROVIDER_TAILSCALE:
            ts_on = m._tailscale_active
            tunnel_state_text = tr("status.tunnel.connected" if ts_on else "status.service.stopped")
            tunnel_color = theme.OK if ts_on else theme.IDLE
            tunnel_line = tr("home.tunnel.running" if ts_on else "home.tunnel.stopped")
            self.home_page.tunnel_row.set_state(tunnel_state_text, tunnel_color)
        else:
            waiting_srv = m.is_active and not quick and m.tunnel.state == ProcState.STOPPED
            if waiting_srv:
                self.home_page.tunnel_row.set_state(tr("status.waiting_server"), theme.WARN, pending=True)
                tunnel_line = tr("home.tunnel.starting")
            else:
                t_state = m.tunnel.state
                if t_state == ProcState.RUNNING:
                    self.home_page.tunnel_row.set_state(tr("status.tunnel.connected"), theme.OK)
                    tunnel_line = tr("home.tunnel.running")
                elif t_state == ProcState.STARTING:
                    self.home_page.tunnel_row.set_state(tr("status.service.starting"), theme.WARN, pending=True)
                    tunnel_line = tr("home.tunnel.starting")
                elif t_state == ProcState.STOPPING:
                    self.home_page.tunnel_row.set_state(tr("status.service.stopping"), theme.WARN, pending=True)
                    tunnel_line = tr("home.tunnel.stopping")
                elif t_state == ProcState.FAILED:
                    self.home_page.tunnel_row.set_state(tr("status.service.failed"), theme.ERR)
                    tunnel_line = tr("home.tunnel.failed")
                else:
                    self.home_page.tunnel_row.set_state(tr("status.service.stopped"), theme.IDLE)
                    tunnel_line = tr("home.tunnel.stopped")

        # 3. OAuth readiness row (honest state derived from running MCP server + effective OAuth URL)
        oauth_ready = m.server.state == ProcState.RUNNING and bool(self._effective_oauth_url())
        if oauth_ready:
            self.home_page.oauth_row.set_state(tr("home.oauth.ready"), theme.OK)
        elif m.is_active and m.overall in (Overall.STARTING, Overall.DEGRADED):
            self.home_page.oauth_row.set_state(tr("home.oauth.waiting"), theme.WARN, pending=True)
        else:
            self.home_page.oauth_row.set_state(tr("home.oauth.stopped"), theme.IDLE)

        ident = m.connection_identity
        if ident.public_url:
            display_endpoint = ident.public_url
        elif pid == PROVIDER_LOCAL:
            display_endpoint = ident.local_url
        elif pid == PROVIDER_NONE:
            display_endpoint = tr("conn.provider.none")
        else:
            display_endpoint = tr("home.url.placeholder_quick" if quick else "home.url.placeholder_named") if pid in (PROVIDER_CF_QUICK, PROVIDER_CF_NAMED) else tr("conn.reference.waiting_endpoint")
        self.home_page.server_row.set_detail(ident.local_url)
        host = urlsplit(m.public_url).hostname if m.public_url else ""
        if pid in (PROVIDER_LOCAL, PROVIDER_NONE):
            detail = (
                f"http://{s.local_host()}:{s.server_port}{s.mcp_path} (no tunnel)"
                if pid == PROVIDER_LOCAL
                else tr("conn.provider.none")
            )
        else:
            detail = host or ("*.trycloudflare.com" if quick else "—")
            parts = [detail]
            if pid in (PROVIDER_CF_QUICK, PROVIDER_CF_NAMED) and m.tunnel_protocol:
                parts.append(m.tunnel_protocol)
            if pid in (PROVIDER_CF_QUICK, PROVIDER_CF_NAMED) and m.proxy_enabled:
                parts.append(tr("common.via_proxy"))
            detail = "  ·  ".join(parts)
        self.home_page.tunnel_row.set_detail(detail)

        overall_state = m.overall
        phase = str(getattr(m, "recovery_phase", "") or "")
        hero_key_by_phase = {
            "healthy": "home.hero.running",
            "stopped": "home.hero.stopped",
            "starting": "home.hero.starting",
            "unknown": "home.hero.checking",
            "degraded": "home.hero.degraded_public",
            "offline": "home.hero.offline",
            "backoff": "home.hero.reconnecting",
            "recovering": "home.hero.reconnecting",
            "stopping": "home.hero.stopping",
            "exhausted": "home.hero.error",
            "blocked": "home.hero.error",
        }
        hero_title = tr(hero_key_by_phase.get(phase, f"home.hero.{overall_state.value}"))
        _lbl, dot_color = theme.overall_label_color(overall_state.value)
        pending_hero = (
            phase in ("starting", "unknown", "backoff", "recovering", "stopping")
            if phase in hero_key_by_phase
            else overall_state.value in theme.PENDING
        )
        self.home_page.set_hero_status(
            title=hero_title,
            dot_color=dot_color,
            pending=pending_hero,
            local_addr=display_endpoint,
            tunnel_line=tunnel_line,
            running=m.is_active,
        )

        if refresh_connections:
            self._refresh_connections_panel()

    def _refresh_connections_panel(self) -> None:
        m, s = self.manager, self.settings
        pid = m.active_provider
        self._on_overall_visual_sync()
        self.connections_page.refresh_providers(active_provider=pid)
        snapshot = dict(m.recovery_snapshot)
        snapshot["local_url"] = m.connection_identity.local_url
        self.connections_page.refresh_recovery(snapshot)
        self.home_page.set_recovery_snapshot(snapshot)
        self.settings_page.auto_restart.blockSignals(True)
        self.settings_page.auto_restart.setChecked(s.auto_restart)
        self.settings_page.auto_restart.blockSignals(False)
        migrated_from = str(getattr(m, "migrated_from_provider", "") or getattr(self.settings, "migrated_from_provider", ""))
        self.connections_page.set_legacy_openai_migration(
            migrated=bool(getattr(m, "migrated_from_openai_tunnel", False)) or migrated_from in ("openai_tunnel", "local_only"),
            has_secret=bool(m.has_legacy_openai_secret()) if hasattr(m, "has_legacy_openai_secret") else False,
            migrated_from=migrated_from,
        )

    @staticmethod
    def _apply_row(row: StatusRow, state: ProcState, waiting: bool, waiting_text: str) -> None:
        if waiting:
            row.set_state(waiting_text, theme.WARN, pending=True)
            return
        text, color = theme.service_label_color(state.value)
        row.set_state(text, color, pending=state in (ProcState.STARTING, ProcState.STOPPING))

    # ================================================================== endpoint & modes
    def show_domain_guide(self) -> None:
        self.show_provider_guide(PROVIDER_CF_NAMED)

    def show_provider_guide(self, provider_id: str) -> None:
        if self._domain_guide is None:
            self._domain_guide = DomainGuideDialog(self.settings, self.manager.cloudflared_path(), self)
        self._domain_guide.set_provider(provider_id)
        self._domain_guide.show()
        self._domain_guide.raise_()
        self._domain_guide.activateWindow()

    def show_domain_wizard(self) -> None:
        if self._domain_wizard is None:
            self._domain_wizard = DomainWizard(self.settings.server_port, self)
            self._domain_wizard.guide_requested.connect(self.show_domain_guide)
            self._domain_wizard.configured.connect(self._on_domain_configured)
            self._domain_wizard.finished.connect(self._on_domain_wizard_closed)
        self._domain_wizard.show()
        self._domain_wizard.raise_()
        self._domain_wizard.activateWindow()

    def _on_domain_wizard_closed(self, _result: int) -> None:
        if self._domain_wizard is not None:
            self._domain_wizard.deleteLater()
            self._domain_wizard = None

    def _on_domain_configured(self, state: object) -> None:
        error = self.manager.apply_domain(state)
        if error:
            self.manager.log_line.emit(APP, f"✖ {error}")
        self._refresh_mode()
        self.show_page("home")

    def _on_mode_clicked(self, mode: str) -> None:
        target_provider = PROVIDER_CF_NAMED if mode == TUNNEL_NAMED else PROVIDER_CF_QUICK
        if target_provider == self.manager.active_provider:
            return
        self._on_provider_selected(target_provider)

    def _on_provider_selected(self, provider_id: str) -> None:
        if provider_id == self.manager.active_provider:
            return
        if provider_id == PROVIDER_CF_NAMED and not self.manager.has_domain():
            self._refresh_mode()
            self.manager.log_line.emit(APP, "Свой домен ещё не настроен — открыл мастер настройки.")
            self.show_domain_wizard()
            return
        warning = self.manager.check_issuer_transition(provider_id)
        if warning.issuer_changed:
            msg = tr(
                "conn.issuer_change.body",
                prev=warning.previous_issuer or "—",
                next=warning.next_issuer or "—",
                note=warning.message,
            )
            if not self._confirm(tr("conn.issuer_change.title"), msg):
                self._refresh_mode()
                return
        elif self.manager.is_active and not self._confirm(
            "Сменить транспорт?",
            "Сервисы перезапустятся, а клиентам понадобится новый адрес.",
        ):
            self._refresh_mode()
            return
        self.manager.set_active_provider(provider_id)

    def _open_provider_config(self, provider_id: str) -> None:
        if provider_id == PROVIDER_CF_NAMED:
            self.show_domain_wizard()
            return
        if provider_id == PROVIDER_CF_QUICK:
            self.show_provider_guide(provider_id)
            return
        dlg = ProviderConfigDialog(
            self.manager.connections,
            provider_id,
            local_host=self.settings.local_host(),
            local_port=self.settings.server_port,
            mcp_path=self.settings.mcp_path,
            parent=self,
        )
        if dlg.exec():
            for secret in self.manager.connections.collect_secret_values():
                self.manager._redactor.register(secret)
            self._refresh_mode()

    def _open_provider_diagnose(self, provider_id: str) -> None:
        checks = self.manager.connections.diagnose_provider(
            provider_id,
            local_host=self.settings.local_host(),
            local_port=self.settings.server_port,
            mcp_path=self.settings.mcp_path,
        )
        lines = [f"{'✓' if c.ok else '✕'} {c.label}: {c.detail}" for c in checks]
        SilentMessageBox.information(self, f"{APP_NAME} — {provider_id}", "\n".join(lines))

    def _on_purge_legacy_openai_secret(self) -> None:
        if not self.manager.has_legacy_openai_secret():
            self.connections_page.set_legacy_openai_migration(
                migrated=self.manager.migrated_from_openai_tunnel,
                has_secret=False,
            )
            return
        if not self._confirm(
            tr("conn.openai_removed.purge_confirm_title"),
            tr("conn.openai_removed.purge_confirm_body"),
        ):
            return
        removed = self.manager.purge_legacy_openai_secret()
        self.connections_page.set_legacy_openai_migration(
            migrated=self.manager.migrated_from_openai_tunnel,
            has_secret=self.manager.has_legacy_openai_secret(),
        )
        self.toasts.show_toast(
            tr("conn.openai_removed.purge_done" if removed else "conn.openai_removed.purge_missing"),
            "success" if removed else "info",
            toast_id="legacy_openai_purge",
        )

    def _on_diagnostics_provider_selected(self, ext_id: str) -> None:
        ext_mgr = self.extensions_page.manager
        target = (ext_id or "").strip()
        try:
            if target:
                ext_mgr.set_service_provider_approved(target, "diagnostics_provider", True)
            else:
                active = ext_mgr.providers.active_provider_id("diagnostics_provider")
                if active:
                    ext_mgr.set_service_provider_approved(active, "diagnostics_provider", False)
        except Exception as exc:  # noqa: BLE001
            self._show_page_toast(str(exc) or type(exc).__name__, "error")
        self._sync_extension_integrations()

    def _run_diagnostics_provider_supplement(self) -> dict[str, Any]:
        loc = i18n.language if i18n.language in (LANG_RU, LANG_EN) else "ru"
        return self.extensions_page.manager.call_service_provider(
            "diagnostics_provider",
            "connection_supplement",
            {"locale": loc},
            locale=loc,
            theme_mode=theme.manager().resolved,
        )

    def _open_connection_diagnostics(self) -> None:
        url = (
            self.manager.public_url
            or f"http://{self.settings.local_host()}:{self.settings.server_port}{self.settings.mcp_path}"
        )
        recent = tuple(
            line for line in self._log_view.plain_text().splitlines()[-40:] if line.strip()
        )
        dlg = ConnectionDiagnosticsDialog(
            url,
            self.settings.server_port,
            self.settings.server_health_path,
            getattr(self.manager, "bearer_transport_token", self.manager.token),
            self,
            tunnel_mode=self.manager.active_provider,
            tunnel_protocol=self.manager.tunnel_protocol,
            recent_logs=recent,
            provider_probe_fn=self._run_diagnostics_provider_supplement,
        )
        dlg.exec()

    def _refresh_mode(self) -> None:
        self._refresh_address()
        self._refresh_access_profile()
        self._refresh_services()

    def _on_public_url(self, _url: str) -> None:
        self._refresh_address()
        self._refresh_access_profile()
        self._refresh_services()
        self._on_overall(self.manager.overall)

    def _refresh_address(self) -> None:
        ident = self.manager.connection_identity
        url = self.manager.public_url
        h = self.home_page
        if url:
            h.set_endpoint(url, muted=False)
        elif ident.provider_id == PROVIDER_LOCAL:
            h.set_endpoint(
                ident.local_url,
                display_text=tr("home.url.local_only_value", local_url=ident.local_url),
                muted=False,
            )
        elif ident.provider_id == PROVIDER_NONE:
            h.set_endpoint("", display_text=tr("conn.provider.none"), muted=True)
        else:
            h.set_endpoint(
                "",
                display_text=tr(
                    "home.url.placeholder_quick" if self.settings.is_quick_tunnel else "home.url.placeholder_named"
                ),
                muted=True,
            )

    # ================================================================== OAuth & security
    def _oauth_store_path(self):  # noqa: ANN202
        if default_store_path is not _ORIGINAL_DEFAULT_STORE_PATH:
            return default_store_path()
        path = getattr(self.manager, "oauth_store_path", None)
        if path is not None:
            return path
        return default_store_path()

    def _effective_oauth_url(self) -> str:
        active_url = getattr(self.manager, "active_server_oauth_url", "")
        if isinstance(active_url, str) and active_url:
            return active_url
        if self.manager.public_url:
            return self.manager.public_url
        if self.manager.is_active and self.manager.active_provider == PROVIDER_LOCAL:
            return self.manager.oauth_resource_url
        return OAuthStore.latest_persistent_resource_url(self._oauth_store_path())

    def _execution_store(self, *, read_only: bool = False) -> ExecutionApprovals | None:
        url = self._effective_oauth_url()
        if not url:
            return None
        parts = urlsplit(url)
        if parts.scheme not in ("https", "http") or not parts.netloc:
            return None
        issuer, resource_url = canonical_oauth_urls(url)
        default_prof = (
            self.settings.default_access_profile
            if self.settings.default_access_profile in ACCESS_PROFILES
            else "safe"
        )
        return ExecutionApprovals(
            OAuthStore(self._oauth_store_path(), issuer, resource_url, read_only=read_only),
            default_profile=default_prof,
            read_only=read_only,
        )

    def _configured_default_profile(self) -> str:
        prof = getattr(self.settings, "default_access_profile", DEFAULT_ACCESS_PROFILE)
        return prof if prof in ACCESS_PROFILES else "safe"

    def _refresh_access_profile(self) -> None:
        try:
            execution = self._execution_store(read_only=True)
            mode = execution.profile() if execution else self._configured_default_profile()
            self._access_profile.setEnabled(True)
            index = self._access_profile.findData(mode)
            self._access_profile.blockSignals(True)
            self._access_profile.setCurrentIndex(max(index, 0))
            self._access_profile.blockSignals(False)
            self.security_page.set_access_mode(mode)
            oauth_url = self._effective_oauth_url()
            self.clients_page.set_public_url(oauth_url if execution else "")
        except Exception as exc:
            self._access_profile.setEnabled(True)
            self._access_profile.blockSignals(True)
            self._access_profile.setCurrentIndex(max(self._access_profile.findData("safe"), 0))
            self._access_profile.blockSignals(False)
            self.security_page.access_profile_hint.setText(f"{type(exc).__name__}")

    def _on_access_profile_changed(self, _index: int) -> None:
        mode = str(self._access_profile.currentData() or "safe")
        try:
            execution = self._execution_store()
            current_mode = execution.profile() if execution is not None else self._configured_default_profile()
            if mode == current_mode:
                return
            if mode == "full":
                answer = SilentMessageBox.warning(
                    self,
                    "Полный доступ без подтверждений",
                    "OAuth-клиенты без индивидуального режима смогут сразу выполнять "
                    "произвольные Windows-команды на этом компьютере и SSH-команды "
                    "на доверенных хостах без подтверждения каждого действия. "
                    "Команды работают с правами текущего пользователя. "
                    "Это высокий риск при доступе через интернет.\n\n"
                    "Включить полный доступ?",
                    SilentMessageBox.StandardButton.Yes | SilentMessageBox.StandardButton.No,
                    SilentMessageBox.StandardButton.No,
                )
                if answer != SilentMessageBox.StandardButton.Yes:
                    self._refresh_access_profile()
                    return
            self.settings.default_access_profile = mode if mode in ACCESS_PROFILES else "safe"
            self._save_settings()
            ExecutionApprovals.sync_default_profile(self._oauth_store_path(), profile=mode)
            if execution is not None:
                execution.set_profile(mode)
            get_logging_manager().info(
                "oauth",
                f"Default OAuth access profile updated: {current_mode} -> {mode}",
                event_code="oauth_default_profile_changed",
            )
            self._record_global_security_audit(
                "policy",
                "global_profile_changed",
                "ok",
                f"Global profile {current_mode} -> {mode}",
                {"previous_profile": current_mode, "profile": mode},
            )
            self._refresh_access_profile()
            self.security_page.refresh_snapshot_async()
        except (ValueError, OSError, RuntimeError) as exc:
            SilentMessageBox.warning(
                self, "Режим доступа", f"Не удалось сохранить режим: {type(exc).__name__}"
            )
            self._refresh_access_profile()

    def _open_allowlist(self) -> None:
        try:
            execution = self._execution_store()
            if execution is None:
                execution = ExecutionApprovals.default_template(
                    self._oauth_store_path(),
                    default_profile=self._configured_default_profile(),
                )
            if ExecutionPolicyDialog(execution, self).exec():
                if execution.store.issuer != "__default__":
                    pol = execution.policy()
                    ExecutionApprovals.sync_default_allowlist(
                        self._oauth_store_path(),
                        windows="\n".join(pol["windows"]),
                        hosts="\n".join(pol["hosts"]),
                        ssh_commands="\n".join(pol["ssh_commands"]),
                    )
                self._record_global_security_audit(
                    "policy",
                    "global_allowlist_updated",
                    "ok",
                    "Global Windows/SSH allowlist updated",
                )
                self.security_page.refresh_snapshot_async()
        except (ValueError, OSError, RuntimeError) as exc:
            SilentMessageBox.warning(self, "Белый список", f"Не удалось открыть: {type(exc).__name__}")

    def _record_global_security_audit(
        self,
        category: str,
        event: str,
        outcome: str,
        reason: str,
        details: dict[str, object] | None = None,
    ) -> None:
        try:
            from backend.security_audit import SecurityAuditStore

            SecurityAuditStore(self.manager.security_audit_path(), redactor=self.manager._redactor).record_event(
                category=category,
                event=event,
                outcome=outcome,
                actor="owner",
                reason=reason,
                details=details,
            )
        except Exception:  # noqa: BLE001
            pass

    def _on_security_emergency_action(self, active: bool, reason: str) -> None:
        if active:
            self._on_emergency_stop()
            self.security_page.refresh_snapshot_sync()
        else:
            self.manager.clear_emergency_stop()
            self.security_page.reload_desktop_policy()
            self._refresh_desktop_indicator()
            self.security_page.refresh_snapshot_sync()

    def _on_security_center_mutated(self) -> None:
        self.clients_page.set_public_url(self._effective_oauth_url())
        self._refresh_desktop_indicator()

    def _on_emergency_stop(self) -> None:
        report = self.manager.emergency_stop()
        self.security_page.reload_desktop_policy()
        self._refresh_desktop_indicator()
        SilentMessageBox.warning(
            self,
            tr("home.btn.emergency"),
            f"{report['warning']}",
        )

    def _on_desktop_policy_changed(self) -> None:
        self._refresh_desktop_indicator()

    def _refresh_desktop_indicator(self) -> None:
        state = "off"
        try:
            pol = self.security_page._desktop_store.load()
            act = self.security_page._desktop_store.read_activity()
            if pol.emergency_stop:
                state = "blocked"
            elif act.get("active"):
                state = "active"
            elif pol.enabled and pol.allow_input_control:
                state = "control"
            elif pol.enabled and pol.allow_screen_capture:
                state = "view"
        except Exception:
            state = "unknown"
        button = self._desktop_indicator_btn
        color = theme.ERR if state in ("active", "blocked") else theme.WARN if state == "control" else theme.OK if state == "view" else theme.TEXT_MUTED
        button.setText(tr(f"topbar.desktop_{state}"))
        button.setToolTip(tr(f"topbar.desktop_{state}_hint"))
        button.setIcon(icons.vector_icon("shield", color, 15))
        if button.property("desktopState") != state:
            button.setProperty("desktopState", state)
            repolish(button)
        button.show()

    def _on_proxy_saved(self, settings: object) -> None:
        self.manager.apply_proxy_settings(settings)
        self._refresh_services()

    # ================================================================== token
    def _update_token_warning(self, token: str) -> None:
        c = self.connections_page
        warn = token_store.weakness_warning(token, lang=self.settings.language)
        if warn and not c.token_error.isVisible():
            c.token_warning.setText(warn)
            c.token_warning.show()
        else:
            c.token_warning.clear()
            c.token_warning.hide()

    def _load_token_into_field(self) -> None:
        c = self.connections_page
        c.token_edit.setText(self.manager.token)
        c.token_save.hide()
        storage_err = getattr(self.manager, "token_storage_error", "") or None
        self._set_field_error(c.token_edit, c.token_error, storage_err)
        self._update_token_warning(self.manager.token if not storage_err else "")

    def _on_token_edited(self, text: str) -> None:
        c = self.connections_page
        token = text
        changed = token != self.manager.token
        c.token_save.setVisible(changed)
        problem = None
        if changed:
            problem = token_store.problem(token) if token != "" else "Токен не может быть пустым."
        self._set_field_error(c.token_edit, c.token_error, problem)
        self._update_token_warning(token if problem is None else "")
        c.token_save.setEnabled(problem is None)

    def _save_token(self) -> None:
        c = self.connections_page
        token = c.token_edit.text()
        if token == self.manager.token:
            c.token_save.hide()
            return
        problem = token_store.problem(token) if token != "" else "Токен не может быть пустым."
        if problem:
            self._set_field_error(c.token_edit, c.token_error, problem)
            return
        if not self._confirm("Сменить токен?", self._token_warning()):
            return
        error = self.manager.set_token(token)
        if error:
            self._set_field_error(c.token_edit, c.token_error, error)

    def _generate_token(self) -> None:
        if not self._confirm("Сгенерировать новый токен?", self._token_warning()):
            return
        error = self.manager.generate_token()
        if error:
            self._set_field_error(self.connections_page.token_edit, self.connections_page.token_error, error)
            return
        self.connections_page.set_token_visible(True)

    def _token_warning(self) -> str:
        text = (
            "Старый токен перестанет работать: обновите его в клиентах. "
            "Ранее выданные OAuth-токены будут отозваны, а при переподключении клиенты "
            "должны пройти OAuth-авторизацию заново с новым токеном владельца."
        )
        if self.manager.is_active:
            text += "\n\nПерезапустится только локальный MCP-сервер (активный туннель сохранится)."
        return text

    def _on_token_changed(self) -> None:
        self._load_token_into_field()
        self._refresh_address()

    def _redact(self, line: str) -> str:
        cleaned = self.manager.redact_text(line)
        return _QUERY_TOKEN_RE.sub(r"\1•••", cleaned) if "token=" in cleaned else cleaned

    # ================================================================== settings & logs
    def _on_autostart(self, enabled: bool) -> None:
        try:
            autostart.set_enabled(enabled)
        except OSError as exc:
            self.manager.log_line.emit(APP, f"✖ Не удалось изменить автозапуск: {exc}")
            self.settings_page.autostart.blockSignals(True)
            self.settings_page.autostart.setChecked(not enabled)
            self.settings_page.autostart.blockSignals(False)
            return

    def _on_start_on_launch(self, enabled: bool) -> None:
        self.settings.start_services_on_launch = enabled
        self._save_settings()

    def _on_minimize_toggled(self, enabled: bool) -> None:
        self.settings.minimize_to_tray_on_close = enabled
        self._save_settings()

    def _on_auto_restart(self, enabled: bool) -> None:
        self.manager.set_recovery_enabled(enabled)

    def _on_logging_settings_changed(self, cfg_dict: dict) -> None:
        s = self.settings
        s.logging_enabled = bool(cfg_dict.get("logging_enabled", True))
        s.logging_level = str(cfg_dict.get("logging_level", "INFO")).upper()
        s.logging_max_file_mb = int(cfg_dict.get("logging_max_file_mb", 10))
        s.logging_retention_days = int(cfg_dict.get("logging_retention_days", 30))
        s.logging_max_total_mb = int(cfg_dict.get("logging_max_total_mb", 200))
        s.logging_auto_rotate = bool(cfg_dict.get("logging_auto_rotate", True))
        s.logging_archive_enabled = bool(cfg_dict.get("logging_archive_enabled", True))
        self._save_settings()
        get_logging_manager().update_config(
            LogConfig(
                enabled=s.logging_enabled,
                level=s.logging_level,
                max_file_mb=s.logging_max_file_mb,
                retention_days=s.logging_retention_days,
                max_total_mb=s.logging_max_total_mb,
                auto_rotate=s.logging_auto_rotate,
                archive_enabled=s.logging_archive_enabled,
            )
        )

    def _on_error_logged(self) -> None:
        if self._current_page_id != "logs" or not self.isVisible():
            self._unseen_errors += 1
            self.sidebar.set_badge("logs", self._unseen_errors)

    # ================================================================== utilities & window geometry
    def _handle_copy_request(self, kind: str, button: object) -> None:
        if kind == "url":
            ident = self.manager.connection_identity
            text = ident.public_url or (ident.local_url if ident.provider_id == PROVIDER_LOCAL else "")
        else:
            text = self.manager.token
        if isinstance(button, QPushButton):
            self._copy(text, button)

    def _copy(self, text: str, button: QPushButton) -> None:
        if not text:
            return
        QGuiApplication.clipboard().setText(text)
        if not button.property("iconOnly"):
            self._flash(button, tr("home.url.copied"))
        self.toasts.show_toast(tr("toast.copied"), "success", toast_id="clipboard_copy")

    @staticmethod
    def _flash(button: QPushButton, text: str) -> None:
        original = button.property("flash_original")
        if original is None:
            original = button.text()
            button.setProperty("flash_original", original)
        button.setText(text)
        generation = (button.property("flash_generation") or 0) + 1
        button.setProperty("flash_generation", generation)

        def restore() -> None:
            if button.property("flash_generation") == generation:
                button.setText(original)
                button.setProperty("flash_original", None)

        QTimer.singleShot(FLASH_MS, restore)

    @staticmethod
    def _set_field_error(edit: QLineEdit, label: QLabel, message: str | None) -> None:
        label.setText(message or "")
        label.setVisible(bool(message))
        if bool(edit.property("invalid")) != bool(message):
            edit.setProperty("invalid", bool(message))
            repolish(edit)

    def _confirm(self, title: str, text: str) -> bool:
        return SilentMessageBox.confirm(
            self,
            APP_NAME,
            title,
            text,
            accept_label=tr("common.continue"),
            cancel_label=tr("common.cancel"),
        )

    def _save_settings(self) -> None:
        try:
            self.settings.save()
        except OSError as exc:
            self.manager.log_line.emit(APP, f"✖ Не удалось сохранить настройки: {exc}")

    def _restore_geometry(self) -> None:
        raw_w = self.settings.window_width
        raw_h = self.settings.window_height
        if self.settings.window_x is None and self.settings.window_y is None and (raw_w, raw_h) == (1120, 760):
            raw_w, raw_h = tokens.WINDOW_DEFAULT_W, tokens.WINDOW_DEFAULT_H
        w = max(tokens.WINDOW_MIN_W, raw_w)
        h = max(tokens.WINDOW_MIN_H, raw_h)
        self.resize(w, h)
        if self.settings.window_x is not None and self.settings.window_y is not None:
            screen = QGuiApplication.primaryScreen()
            if screen is not None:
                avail = screen.availableGeometry()
                x = max(avail.left(), min(self.settings.window_x, avail.right() - 200))
                y = max(avail.top(), min(self.settings.window_y, avail.bottom() - 200))
                self.move(x, y)
        if self.settings.window_maximized:
            self.setWindowState(self.windowState() | Qt.WindowState.WindowMaximized)

    def _persist_geometry(self) -> None:
        maximized = bool(self.windowState() & Qt.WindowState.WindowMaximized)
        self.settings.window_maximized = maximized
        if not maximized:
            geo = self.geometry()
            self.settings.window_width = max(tokens.WINDOW_MIN_W, geo.width())
            self.settings.window_height = max(tokens.WINDOW_MIN_H, geo.height())
            self.settings.window_x = geo.x()
            self.settings.window_y = geo.y()
        self._save_settings()

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802
        super().resizeEvent(event)
        if hasattr(self, "sidebar"):
            # Automatic compact layout never writes the saved user preference.
            collapsed = self.settings.sidebar_collapsed or event.size().width() <= 1000
            if self.sidebar.is_collapsed != collapsed:
                self.sidebar.set_collapsed(collapsed, emit=False)
        self.toasts.reposition()

    def show_and_raise(self) -> None:
        if self.isMinimized():
            self.showNormal()
        self.show()
        self.raise_()
        self.activateWindow()
        self._on_overall(self.manager.overall)

    @property
    def update_manager(self) -> UpdateManager:
        return self.update_controller.update_manager

    def schedule_startup_auto_check(self, delay_ms: int = 4000) -> None:
        self.update_controller.schedule_startup_auto_check(delay_ms)

    def maybe_run_startup_auto_check(self) -> None:
        self.update_controller.maybe_run_startup_auto_check()

    def _on_backup_restored(self) -> None:
        self.gateway_page.reload()
        self.tasks_page.reload()
        self.workspaces_page.reload()
        self.extensions_page.refresh_all()
        self.sync_extension_pages()
        self.devices_page.refresh_all()
        self.security_page.reload_desktop_policy()
        self.logs_page.refresh_audit()

    def shutdown_subsystems(self) -> None:
        """Idempotently stop polling timers, updater workers, and page background threads."""
        if self._subsystems_shut_down:
            return
        self._subsystems_shut_down = True
        self._home_widget_gen += 1
        self._desktop_poll.stop()
        self.toasts.shutdown()
        self.home_telemetry.shutdown()
        self.update_controller.shutdown()
        self.settings_page.shutdown()
        self.tasks_page.shutdown()
        self.workspaces_page.shutdown()
        self.extensions_page.shutdown()
        for host_page in list(self._ext_host_pages.values()):
            host_page.shutdown()
        for worker in list(self._home_widget_workers):
            if worker.isRunning():
                worker.wait(1500)
        self._home_widget_workers.clear()
        self.devices_page.shutdown()
        self.security_page.shutdown()

    def allow_close(self) -> None:
        self._allow_close = True

    def request_restart_for_update(self) -> None:
        self._pending_update_handoff = True
        self.quit_requested.emit()

    def consume_pending_update_handoff(self) -> bool:
        pending = self._pending_update_handoff
        self._pending_update_handoff = False
        return pending

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        self._persist_geometry()
        if self._allow_close:
            for sig, slot in (
                (theme.manager().theme_changed, self._on_theme_changed),
                (i18n.language_changed, self._on_language_changed),
            ):
                try:
                    sig.disconnect(slot)
                except (TypeError, RuntimeError):
                    pass
            self.shutdown_subsystems()
            self.deleteLater()
            event.accept()
            return
        event.ignore()
        if self._tray_available and self.settings.minimize_to_tray_on_close:
            self.hide()
        else:
            self.quit_requested.emit()

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802
        super().showEvent(event)
        self._sync_home_telemetry(trigger_now=(self._current_page_id == "home"))

    def hideEvent(self, event: QHideEvent) -> None:  # noqa: N802
        super().hideEvent(event)
        self._sync_home_telemetry()

    def changeEvent(self, event: QEvent) -> None:  # noqa: N802
        super().changeEvent(event)
        if event.type() == QEvent.Type.WindowStateChange:
            self._sync_home_telemetry(trigger_now=(self._current_page_id == "home" and self.isVisible() and not self.isMinimized()))
            if self.isVisible():
                self.toasts.reposition()
