"""Modular MainWindow in Linear + Docker Desktop style with Dark/Light/System themes and RU/EN i18n."""
from __future__ import annotations

import atexit
import re
import time
from typing import Any
from urllib.parse import urlsplit
import weakref

from PyQt6.QtCore import QEvent, QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import (
    QCloseEvent,
    QGuiApplication,
    QHideEvent,
    QKeySequence,
    QMouseEvent,
    QResizeEvent,
    QShortcut,
    QShowEvent,
)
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
from app.ui.agent_session_snapshot import AgentSessionSnapshot, external_session_rows
from app.ui.island_session_journal import ACTION_FLAGS, IslandSessionJournal, configured_agents, reply_state
from app.ui.activity_center_dialog import ActivityCenterDialog, AgentHookSetupDialog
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
from app.ui.dynamic_island import DynamicIslandController, format_factual_duration
from app.ui.global_hotkey import GlobalHotkeyManager
from app.ui.home_telemetry import HomeTelemetryController, read_offline_counts
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from app.ui.live_hub_model import LiveHubStore
from app.ui.oauth_execution_dialogs import ExecutionPolicyDialog
from app.ui.provider_wizards import ProviderConfigDialog
from app.ui.quick_ai_capture import CapturedScreenRegion, QuickAiPromptDialog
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
from app.ui.pages.base import WorkspaceCanvas
from app.ui.pages.extension_host_page import ExtensionHostPage, _AsyncExtCallWorker
from app.ui.update_controller import UpdateUiController
from app.ui.widgets import StatusRow, repolish
from app.updater.manager import UpdateManager
from backend.monitoring import MetricsRegistry
from backend.agent_compatibility import requires_task_bound_cancel
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_store import OAuthStore, canonical_oauth_urls, default_store_path
from backend.provider_telemetry import ProviderTelemetryService
from backend.remote.store import DeviceStore
from backend.workspaces.store import WorkspaceStore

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
    "overview": "home",
    "connect": "connections",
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


# RPCs have a bounded transport timeout but can outlive a closing GUI window.
# Detached workers retain no actionable Island handle after shutdown.
_RETIRING_HUB_WORKERS: set[_AsyncExtCallWorker] = set()


@atexit.register
def _drain_hub_workers() -> None:
    for worker in tuple(_RETIRING_HUB_WORKERS):
        try:
            worker.wait()  # interpreter exit only; never block a running GUI waiting for a provider
        except RuntimeError:
            pass  # native Qt may already have deleted the finished thread


class MainWindow(QMainWindow):
    quit_requested = pyqtSignal()
    task_notification = pyqtSignal(str, str, str)
    _ext_island_signal = pyqtSignal(dict)
    _ext_page_activity_signal = pyqtSignal(dict)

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

        root = WorkspaceCanvas()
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
        self.sidebar.pin_toggle_requested.connect(self.set_extension_page_pinned)
        self.sidebar.pin_move_requested.connect(self.move_pinned_extension_page)
        self.sidebar.manage_extension_requested.connect(self._open_extension_in_manager)
        shell.addWidget(self.sidebar)

        right_col = QWidget()
        right_col.setObjectName("WorkspaceBody")
        right_box = QVBoxLayout(right_col)
        right_box.setContentsMargins(0, 0, 0, 0)
        right_box.setSpacing(0)

        self._topbar = self._build_topbar()
        window_layout.addWidget(self._topbar)
        window_layout.addWidget(body, 1)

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
            review_queue_enabled=self._island_agents_enabled,
            review_approvals=lambda: self._execution_store(read_only=True),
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
        self.home_telemetry.telemetry_updated.connect(self._on_home_telemetry_for_live_hub)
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
        self._live_hub_workers: list[_AsyncExtCallWorker] = []
        self._live_hub_widget_gen: int = 0
        self._live_hub_agent_gen: int = 0
        self._agent_snapshot = AgentSessionSnapshot()
        self._agent_query_inflight = False
        self._agent_available = self._agent_supports_resume = False
        self._island_journal = IslandSessionJournal()
        self._agent_grant_generation = 0
        self._next_agent_poll = 0.0
        self._cached_island_widgets: dict[str, dict[str, Any]] = {}
        self._cached_active_tasks_count: int = 0
        self._cached_authorized_clients_count: int = 0
        self._cached_mcp_calls_total: int = 0
        self._cached_mcp_errors_total: int = 0
        self._cached_uptime_s: int = 0
        self._deferred_ext_sync_gen: int = 0

        # Unified read-model & provider telemetry decoupled from Dynamic Island timers/workers (LH-05, LH-07, LH-09)
        self.live_hub_store = LiveHubStore(
            config_root=data_root,
            redactor=manager._redactor,
            enabled_categories=settings.notification_categories,
            quiet_mode=settings.notifications_quiet_mode,
            parent=self,
        )
        self.provider_telemetry = ProviderTelemetryService(redactor=manager._redactor)
        self.global_hotkey = GlobalHotkeyManager(self)
        self.global_hotkey.activated.connect(self._on_global_hotkey_activated)
        self.global_hotkey.status_changed.connect(self._sync_hotkey_status_ui)

        self.dynamic_island = DynamicIslandController(
            settings=settings,
            admin_client_provider=manager.admin_client,
            backend_running_checker=manager.is_backend_running,
            extension_action_invoker=self._invoke_extension_island_action,
            redactor=manager._redactor,
            parent_window=self,
        )
        self._island_review_cache: object = object()
        self.dynamic_island.approval_open_requested.connect(self._on_island_approval_open)
        self.workspaces_page.deferred_reviews_changed.connect(self._publish_island_reviews)
        self.workspaces_page.codex_reviews.changed.connect(
            lambda owner: self.dynamic_island.window.set_codex_receipt(
                owner if not self._subsystems_shut_down and self._island_agents_enabled() else None
            )
        )
        self.dynamic_island.navigate_requested.connect(self.open_from_island)
        self.dynamic_island.status_toast_requested.connect(self._show_page_toast)
        self.dynamic_island.event_ingested.connect(self._on_island_event_ingested)
        self.dynamic_island.widget_updated.connect(self._on_island_widget_updated)
        self.dynamic_island.extension_cleared.connect(self._on_island_extension_cleared)
        self._wire_dynamic_island_live_hub_signals()
        self.live_hub_store.unread_changed.connect(self._on_live_hub_unread_changed)
        self.live_hub_store.feed_changed.connect(self._on_live_hub_feed_changed)
        self._ext_island_signal.connect(self.dynamic_island.ingest_extension_notification)
        self._ext_page_activity_signal.connect(self._on_extension_page_activity)
        self._ext_island_listener = lambda payload: self._ext_island_signal.emit(dict(payload))
        self._ext_activity_listener = lambda payload: self._ext_page_activity_signal.emit(dict(payload))
        self.extensions_page.manager.add_island_listener(self._ext_island_listener)
        self.extensions_page.manager.add_page_activity_listener(self._ext_activity_listener)
        self.sync_extension_pages()
        self._sync_island_backend_state()
        self.global_hotkey.apply_settings(
            enabled=bool(settings.global_palette_hotkey_enabled),
            spec=str(settings.global_palette_hotkey or "Ctrl+Alt+Space"),
        )
        self._sync_hotkey_status_ui(self.global_hotkey.status)
        self._refresh_live_hub_idle_metrics()
        self.show_page("home")
        self._apply_theme()
        self.sidebar.button("home").setFocus()

        theme.manager().theme_changed.connect(self._on_theme_changed)
        i18n.language_changed.connect(self._on_language_changed)
        self._desktop_poll.timeout.connect(self._poll_agent_sessions)
        self._desktop_poll.timeout.connect(self._publish_island_reviews)
        self._publish_island_reviews()
        self._desktop_poll.start()
        QTimer.singleShot(
            0,
            lambda: None if self._subsystems_shut_down else self._ensure_page_themed("extensions"),
        )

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

        self._activity_center_top_btn = QPushButton("")
        self._activity_center_top_btn.setObjectName("IconBtn")
        self._activity_center_top_btn.setFixedSize(28, 28)
        self._activity_center_top_btn.setIconSize(QSize(14, 14))
        self._activity_center_top_btn.setToolTip(tr("topbar.activity_center"))
        self._activity_center_top_btn.setAccessibleName(tr("topbar.activity_center"))
        self._activity_center_top_btn.clicked.connect(lambda _c=False: self.open_activity_center())
        row.addWidget(self._activity_center_top_btn)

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
            self.extensions_page.extensions_changed.connect(
                lambda: self.sync_extension_pages(defer_integrations=True)
            )
        if hasattr(self.extensions_page, "open_extension_page_requested"):
            self.extensions_page.open_extension_page_requested.connect(self.show_page)
        if hasattr(self.extensions_page, "pin_page_requested"):
            self.extensions_page.pin_page_requested.connect(self.set_extension_page_pinned)
        if hasattr(self.extensions_page, "extension_uninstalled"):
            self.extensions_page.extension_uninstalled.connect(self._on_extension_uninstalled)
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
        st.island_settings_changed.connect(self._on_island_settings_changed)
        st.hooks_setup_requested.connect(self.open_agent_hooks_dialog)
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
        QShortcut(QKeySequence("Ctrl+Shift+A"), self, activated=self.open_activity_center)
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

    def sync_extension_pages(self, *, defer_integrations: bool = False) -> None:
        """Synchronize dynamic SDK 1.4 ExtensionHostPages, Sidebar nested nav, and opt-in Home widgets."""
        try:
            active_pages = self.extensions_page.manager.list_navigable_ui_pages()
        except Exception:  # noqa: BLE001
            active_pages = []
        active_by_id = {str(p["nav_page_id"]): dict(p) for p in active_pages if p.get("nav_page_id")}

        removed = [pid for pid in list(self._ext_host_pages) if pid not in active_by_id]
        was_on_removed = self._current_page_id in removed
        removed_exts: set[str] = set()
        for pid in removed:
            if pid.startswith("ext:") and pid.count(":") >= 2:
                removed_exts.add(pid.split(":")[1])
            host_page = self._ext_host_pages.pop(pid)
            self._ext_page_meta.pop(pid, None)
            self._pages_by_id.pop(pid, None)
            self._page_theme_hooks.pop(pid, None)
            host_page.shutdown()
            self._stack.removeWidget(host_page)
            host_page.deleteLater()
        if hasattr(self, "dynamic_island"):
            active_ext_ids = {str(m.get("extension_id") or "") for m in active_by_id.values()}
            for r_ext in removed_exts:
                if r_ext and r_ext not in active_ext_ids:
                    self.dynamic_island.clear_extension_events(r_ext)
                    self._purge_cached_widgets_for_ext(r_ext)
                    if hasattr(self, "live_hub_store"):
                        self.live_hub_store.clear_extension_records(r_ext)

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
                "pinnable": bool(meta.get("pinnable", True)),
            }
            existing = self._ext_host_pages.get(nav_id)
            if existing is not None:
                new_ext_name = str(meta.get("extension_name") or existing.ext_name)
                if existing.ext_name != new_ext_name or existing.page_spec != page_spec:
                    existing.ext_name = new_ext_name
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
                host_page.pin_toggled.connect(self.set_extension_page_pinned)
                self._ext_host_pages[nav_id] = host_page
                self._pages_by_id[nav_id] = host_page
                self._stack.addWidget(host_page)

        self._sync_pinned_sidebar_pages()
        if was_on_removed:
            self.show_page("extensions")
            self._show_page_toast(tr("ext.host.fallback_notice"), "warn")
        elif self._current_page_id.startswith("ext:"):
            self._topbar_title.setText(self._page_display_title(self._current_page_id))
            self.sidebar.set_current(self._current_page_id)
        if defer_integrations:
            self._schedule_deferred_extension_integrations()
        else:
            self._deferred_ext_sync_gen += 1
            self._sync_extension_integrations()
            self._refresh_home_extension_widgets()
        self._sync_available_island_widget_options()
        if hasattr(self, "dynamic_island"):
            self._refresh_live_hub_agents_async()
        if hasattr(self, "dynamic_island") and self.settings.island_enabled:
            if self.dynamic_island.window.is_expanded or self.settings.island_idle_mode == "extension_widget":
                self._refresh_live_hub_widgets_async()

    def _schedule_deferred_extension_integrations(self) -> None:
        if self._subsystems_shut_down:
            return
        self._deferred_ext_sync_gen += 1
        gen = self._deferred_ext_sync_gen
        ext_mgr = self.extensions_page.manager
        try:
            ext_mgr.sync_integrations()
        except Exception:  # noqa: BLE001
            return
        targets = [
            getattr(self, "workspaces_page", None),
            getattr(self, "tasks_page", None),
            getattr(self, "devices_page", None),
            getattr(self, "logs_page", None),
            getattr(self, "settings_page", None),
        ]

        def _run_step(idx: int) -> None:
            if self._subsystems_shut_down or gen != self._deferred_ext_sync_gen:
                return
            if idx < len(targets):
                page = targets[idx]
                sync_fn = getattr(page, "sync_extension_integrations", None)
                if callable(sync_fn):
                    try:
                        sync_fn(ext_mgr)
                    except Exception:  # noqa: BLE001
                        pass
                QTimer.singleShot(0, lambda nxt=idx + 1: _run_step(nxt))
            else:
                self._refresh_home_extension_widgets()

        QTimer.singleShot(0, lambda: _run_step(0))

    def _sync_pinned_sidebar_pages(self) -> None:
        saved_order = list(self.settings.pinned_extension_pages)
        pinned_set = set(saved_order)
        visible_items: list[dict[str, Any]] = []
        for nav_id in saved_order:
            meta = self._ext_page_meta.get(nav_id)
            if meta is not None and bool(meta.get("pinnable", True)):
                visible_items.append(dict(meta))
        for nav_id, host_page in self._ext_host_pages.items():
            host_page.set_pinned(nav_id in pinned_set and bool(host_page.page_spec.get("pinnable", True)))
        if hasattr(self.extensions_page, "set_pinned_pages"):
            self.extensions_page.set_pinned_pages(pinned_set)
        self.sidebar.sync_pinned_extensions(visible_items)

    def pin_extension_page(self, nav_id: str, *, notify: bool = True) -> bool:
        return self.set_extension_page_pinned(nav_id, True, notify=notify)

    def unpin_extension_page(self, nav_id: str, *, notify: bool = True) -> bool:
        return self.set_extension_page_pinned(nav_id, False, notify=notify)

    def set_extension_page_pinned(self, nav_id: str, pinned: bool, *, notify: bool = True) -> bool:
        clean_id = str(nav_id or "").strip()
        if not clean_id.startswith("ext:"):
            return False
        meta = self._ext_page_meta.get(clean_id)
        if pinned and meta is not None and not bool(meta.get("pinnable", True)):
            return False
        cur = list(self.settings.pinned_extension_pages)
        changed = False
        if pinned:
            if clean_id not in cur:
                cur.append(clean_id)
                changed = True
        else:
            if clean_id in cur:
                cur = [x for x in cur if x != clean_id]
                changed = True
        if not changed:
            return False
        self.settings.pinned_extension_pages = cur
        self.settings.sanitize()
        self._save_settings()
        self._sync_pinned_sidebar_pages()
        if notify:
            title = self._page_display_title(clean_id)
            key = "ext.nav.pinned_toast" if pinned else "ext.nav.unpinned_toast"
            self._show_page_toast(tr(key, title=title), "info", toast_id="ext_pin_toggle")
        return True

    def move_pinned_extension_page(self, nav_id: str, delta: int) -> bool:
        clean_id = str(nav_id or "").strip()
        cur = list(self.settings.pinned_extension_pages)
        if clean_id not in cur or delta == 0:
            return False
        # Move relative to currently visible pinned tabs so hidden disabled pins don't swallow single-step moves.
        visible_ids = [
            pid for pid in cur if pid in self._ext_page_meta and bool(self._ext_page_meta[pid].get("pinnable", True))
        ]
        if clean_id in visible_ids:
            v_idx = visible_ids.index(clean_id)
            target_v_idx = v_idx + (-1 if delta < 0 else 1)
            if target_v_idx < 0 or target_v_idx >= len(visible_ids):
                return False
            swap_id = visible_ids[target_v_idx]
            i1, i2 = cur.index(clean_id), cur.index(swap_id)
            cur[i1], cur[i2] = cur[i2], cur[i1]
        else:
            idx = cur.index(clean_id)
            target_idx = idx + (-1 if delta < 0 else 1)
            if target_idx < 0 or target_idx >= len(cur):
                return False
            cur[idx], cur[target_idx] = cur[target_idx], cur[idx]
        self.settings.pinned_extension_pages = cur
        self._save_settings()
        self._sync_pinned_sidebar_pages()
        return True

    def _on_extension_uninstalled(self, ext_id: str) -> None:
        prefix = f"ext:{str(ext_id or '').strip()}:"
        before = list(self.settings.pinned_extension_pages)
        after = [pid for pid in before if not pid.startswith(prefix)]
        if after != before:
            self.settings.pinned_extension_pages = after
            self._save_settings()
        if hasattr(self, "dynamic_island"):
            clean_removed = str(ext_id or "").strip()
            self.dynamic_island.clear_extension_events(clean_removed)
            self._purge_cached_widgets_for_ext(clean_removed)
            if hasattr(self, "live_hub_store"):
                self.live_hub_store.clear_extension_records(clean_removed)
        self._sync_pinned_sidebar_pages()
        self._sync_available_island_widget_options()

    def _on_extension_page_activity(self, payload: dict[str, Any]) -> None:
        nav_id = str(payload.get("nav_page_id") or "").strip()
        if not nav_id:
            return
        state = str(payload.get("state") or "none")
        count = int(payload.get("count") or 0)
        tooltip = str(payload.get("tooltip") or "")
        if nav_id in self._ext_page_meta:
            self._ext_page_meta[nav_id]["activity"] = {
                "state": state,
                "count": count,
                "tooltip": tooltip,
            }
        self.sidebar.set_extension_activity(nav_id, state, count, tooltip)

    def _invoke_extension_island_action(
        self, ext_id: str, action_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return self.extensions_page.manager.invoke_supported_action(
            ext_id,
            action_id,
            payload,
            locale=i18n.language,
            theme_mode=theme.manager().resolved,
            confirmed=True,
        )

    def open_from_island(self, page_id: str, params: dict[str, Any] | None = None) -> None:
        if not self.isVisible() or self.isMinimized():
            self.show_and_raise()
        else:
            self.raise_()
            self.activateWindow()
        mapped = _LEGACY_PAGE_REDIRECTS.get(page_id, page_id)
        if params and mapped in self._ext_host_pages:
            self._ext_host_pages[mapped].set_open_params(params)
        self.show_page(mapped)
        if mapped == "settings" and params and isinstance(params.get("section"), str):
            self.settings_page.show_category(params["section"])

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
        try:
            widgets = self.extensions_page.manager.list_enabled_dashboard_widgets()
        except Exception:  # noqa: BLE001
            widgets = []
        locale = i18n.language
        theme_mode = theme.manager().resolved
        sig = (
            locale,
            theme_mode,
            tuple(
                (
                    str(w.get("extension_id") or ""),
                    str(w.get("widget_id") or ""),
                    str(w.get("title") or ""),
                    str(w.get("title_ru") or ""),
                    str(w.get("title_en") or ""),
                )
                for w in widgets
            ),
        )
        if sig == getattr(self, "_last_home_widgets_sig", None):
            return
        self._last_home_widgets_sig = sig
        self._home_widget_gen += 1
        gen = self._home_widget_gen
        if not widgets:
            self.home_page.set_extension_widget_cards([])
            return
        cards: list[tuple[HomeExtensionWidgetCard, dict[str, Any]]] = []
        title_key = "title_en" if locale == LANG_EN else "title_ru"
        for spec in widgets:
            local_spec = dict(spec)
            local_spec["title"] = str(spec.get(title_key) or spec.get("title") or spec.get("extension_name") or "")
            card = HomeExtensionWidgetCard(local_spec, parent=self.home_page.extension_widgets_host)
            card.open_requested.connect(self.show_page)
            cards.append((card, local_spec))
        self.home_page.set_extension_widget_cards([c for c, _ in cards])

        mgr = self.extensions_page.manager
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

            worker.finished_ok.connect(_on_ok)
            worker.finished_err.connect(_on_err)
            worker.finished.connect(_cleanup)
            worker.finished.connect(worker.deleteLater)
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
            "extensions": self.extensions_page.on_page_activated,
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
        hub_cat = tr("palette.cat.live_hub")
        ai_cat = tr("palette.cat.agents")
        keywords_map = {
            "workspaces": "workspaces servers server_manager managed_servers серверы менеджер серверов проекты",
            "gateway": "gateway tools инструменты",
            "tasks": "tasks queue jobs задачи",
            "logs": "logs audit аудит журналы",
            "settings": "settings backup restore updates updater font typography шрифт размер резервные копии бэкап обновления",
        }
        island_on = bool(self.settings.island_enabled)
        srv_active = bool(self.manager.is_active)
        has_pub_url = bool(self.manager.public_url)
        agent_prov_ready = self._has_approved_agent_provider()

        # Curated Quick Actions & Live Hub commands (LH-06)
        actions.extend(
            [
                PaletteAction(
                    action_id="hub.toggle_panel",
                    title=tr("palette.action.open_live_hub"),
                    category=hub_cat,
                    callback=lambda: self.dynamic_island.window.set_expanded(
                        not self.dynamic_island.window.is_expanded
                    ),
                    keywords="live hub dynamic island notch панель остров чёлка",
                    available=island_on,
                    unavailable_reason="" if island_on else tr("palette.reason.island_disabled"),
                    is_quick_action=True,
                ),
                PaletteAction(
                    action_id="hub.review_queue",
                    title=tr("island.approvals.title"),
                    category=hub_cat,
                    callback=self._focus_island_reviews,
                    keywords="workspace manifest approval review later",
                    available=self._island_agents_enabled(),
                    unavailable_reason="" if self._island_agents_enabled() else tr("island.approvals.unavailable"),
                ),
                PaletteAction(
                    action_id="hub.activity_center",
                    title=tr("palette.action.open_activity_center"),
                    category=hub_cat,
                    callback=lambda: self.open_activity_center("activity"),
                    shortcut="Ctrl+Shift+A",
                    keywords="activity notifications center feed центр активности уведомления история",
                    is_quick_action=True,
                ),
                PaletteAction(
                    action_id="hub.mark_all_read",
                    title=tr("palette.action.mark_all_read"),
                    category=hub_cat,
                    callback=self.live_hub_store.mark_all_read,
                    keywords="notifications unread read уведомления прочитано",
                    is_quick_action=True,
                ),
                PaletteAction(
                    action_id="ai.quick_prompt",
                    title=tr("palette.action.quick_ai_prompt"),
                    category=ai_cat,
                    callback=lambda: self.open_quick_ai_prompt(),
                    keywords="ai agent prompt session запрос агент задание",
                    available=agent_prov_ready,
                    unavailable_reason="" if agent_prov_ready else tr("palette.reason.no_agent_provider"),
                    is_quick_action=True,
                ),
                PaletteAction(
                    action_id="ai.capture_region",
                    title=tr("palette.action.capture_screen_ai"),
                    category=ai_cat,
                    callback=lambda: self.open_quick_ai_prompt(start_with_capture=True),
                    keywords="capture screen region screenshot снимок область экрана",
                    is_quick_action=True,
                ),
                PaletteAction(
                    action_id="ai.hooks_snippets",
                    title=tr("settings.island.hooks_btn"),
                    category=ai_cat,
                    callback=self.open_agent_hooks_dialog,
                    keywords="hooks lifecycle claude codex antigravity сниппеты",
                ),
            ]
        )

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
                    tr("home.btn.stop" if srv_active else "home.btn.start"),
                    "Engine",
                    lambda: self._on_island_server_action("stop" if srv_active else "start"),
                    keywords="start stop engine server запуск остановка сервер",
                    is_quick_action=True,
                    is_destructive=srv_active,
                ),
                PaletteAction(
                    "engine.restart",
                    tr("palette.action.restart_server"),
                    "Engine",
                    lambda: self._on_island_server_action("restart"),
                    keywords="restart engine server перезапуск сервер",
                    available=srv_active,
                    unavailable_reason="" if srv_active else tr("palette.reason.server_stopped"),
                    is_destructive=True,
                ),
                PaletteAction(
                    "engine.copy_url",
                    tr("home.url.copy"),
                    "Engine",
                    lambda: self._copy(self.manager.public_url, self.home_page.ov_copy),
                    keywords="url endpoint copy адрес копировать",
                    available=has_pub_url,
                    unavailable_reason="" if has_pub_url else tr("palette.reason.no_public_url"),
                ),
                PaletteAction(
                    "theme.cycle",
                    tr("settings.theme.label"),
                    tr("nav.settings"),
                    self._cycle_theme_mode,
                    keywords="dark light system theme тема",
                    is_quick_action=True,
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
                    keywords="sidebar collapse боковая панель",
                ),
            ]
        )
        return actions

    def _on_palette_favorites_changed(self, fav_ids: list[str]) -> None:
        self.settings.favorite_quick_actions = [str(x) for x in fav_ids if str(x).strip()]
        self.settings.sanitize()
        self._save_settings()

    def open_command_palette(self) -> None:
        if not self.isVisible() or self.isMinimized():
            self.show_and_raise()
        dlg = CommandPaletteDialog(
            self.build_palette_actions(),
            self,
            favorite_ids=self.settings.favorite_quick_actions,
        )
        dlg.favorites_changed.connect(self._on_palette_favorites_changed)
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
        self._theme_combo.blockSignals(False)
        language = i18n.language.upper()
        if i18n.mode == "system":
            language = f"{tr('settings.lang.system')} ({i18n.language.upper()})"
        selected = tr(f"settings.theme.{mode}")
        if mode == theme.THEME_SYSTEM:
            selected += " (" + tr(f"settings.theme.{theme.manager().resolved}") + ")"
        context = tr("topbar.theme_context", language=language, theme=selected)
        self._theme_combo.setToolTip(f"{tr('topbar.theme.tooltip')}\n{context}")
        self._theme_combo.setAccessibleName(tr("topbar.theme.tooltip"))
        self._theme_combo.setAccessibleDescription(context)

    def _show_page_toast(self, message: str, variant: str = "info", *, toast_id: str = "") -> None:
        norm = normalize_toast_variant(variant)
        sev = "error" if norm == TOAST_ERROR else ("warn" if norm == "warn" else "info")
        suppress = hasattr(self, "live_hub_store") and self.live_hub_store.should_suppress_popup(
            severity=sev,
            category="notifications",
        )
        if not suppress:
            action_label = tr("toast.action.details") if norm == TOAST_ERROR else ""
            on_action = (lambda: self.show_page("logs")) if norm == TOAST_ERROR else None
            self.toasts.show_toast(
                message,
                norm,
                toast_id=toast_id,
                action_label=action_label,
                on_action=on_action,
            )
        if hasattr(self, "dynamic_island") and norm in (TOAST_ERROR, "warn") and message:
            self.dynamic_island.ingest_event_dict(
                {
                    "event_id": f"toast:{toast_id or 'alert'}",
                    "category": "notifications",
                    "state": "error" if norm == TOAST_ERROR else "completed",
                    "source": "mcp_app",
                    "title": message,
                    "icon": "alert" if norm == TOAST_ERROR else "bell",
                    "nav_page_id": "logs" if norm == TOAST_ERROR else self._current_page_id,
                }
            )
        elif hasattr(self, "live_hub_store") and norm in (TOAST_ERROR, "warn") and message:
            self.live_hub_store.record_notification(
                event_id=f"toast:{toast_id or 'alert'}",
                title=message,
                category="notifications",
                severity=sev,
                source="mcp_app",
                nav_page_id="logs" if norm == TOAST_ERROR else self._current_page_id,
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
        self.centralWidget().update()  # repaint the one backdrop, without repolishing every route
        tm.apply_to_widget(self.sidebar)
        tm.apply_to_widget(self._topbar)
        if self.toasts._container.isVisible():
            self.toasts.apply_theme()
        self.sidebar.apply_theme()
        self._ensure_page_themed(self._current_page_id)
        self._palette_top_btn.setIcon(icons.vector_icon("search", theme.TEXT_MUTED, 13))
        self._sync_activity_center_top_icon()
        self._sync_theme_controls()
        self._refresh_status_colors()
        if self._domain_guide is not None and self._domain_guide.isVisible():
            tm.apply_to_widget(self._domain_guide)
            self._domain_guide.apply_theme()
        if hasattr(self, "dynamic_island"):
            self.dynamic_island.apply_theme()

    def _refresh_status_colors(self) -> None:
        self._on_overall_visual_sync()

    def _retranslate_all(self) -> None:
        self.sidebar.retranslate()
        self._topbar_title.setText(self._page_display_title(self._current_page_id))
        self._palette_top_btn.setToolTip(tr("topbar.palette"))
        self._palette_top_btn.setAccessibleName(tr("topbar.palette"))
        self._sync_activity_center_top_icon()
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
        if hasattr(self, "dynamic_island"):
            self.dynamic_island.retranslate()
            self._publish_island_reviews()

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
        if hasattr(self, "dynamic_island") and state not in (Overall.STARTING, Overall.STOPPING):
            self.dynamic_island.window.set_server_action_pending(False)
        self._sync_home_telemetry()
        self._sync_island_backend_state()
        self._refresh_live_hub_idle_metrics()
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
        self._sync_island_backend_state()

    def _sync_island_backend_state(self) -> None:
        if not hasattr(self, "dynamic_island"):
            return
        m = self.manager
        state = m.overall
        phase = str(getattr(m, "recovery_phase", "") or "")
        running = m.is_backend_running()
        snap = getattr(m, "recovery_snapshot", {}) or {}
        obs = snap.get("observations") if isinstance(snap.get("observations"), dict) else {}
        srv_proc = getattr(getattr(m, "server", None), "state", None)
        tun_proc = getattr(getattr(m, "tunnel", None), "state", None)
        srv_proc_val = str(getattr(srv_proc, "value", srv_proc) or "")
        tun_proc_val = str(getattr(tun_proc, "value", tun_proc) or "")
        if getattr(m, "active_provider", "") == PROVIDER_TAILSCALE and getattr(m, "_tailscale_active", False):
            tun_proc_val = "running"
        blocked_reason = str(getattr(m, "_blocked_reason", "") or "")
        reason = str(getattr(m, "last_error", "") or snap.get("reason") or "")
        self.dynamic_island.update_connection_snapshot(
            want_running=bool(getattr(m, "is_active", False)),
            overall=str(getattr(state, "value", state) or "stopped"),
            recovery_phase=phase,
            provider=str(getattr(m, "active_provider", PROVIDER_LOCAL) or PROVIDER_LOCAL),
            backend_running=running,
            server_proc_state=srv_proc_val,
            tunnel_proc_state=tun_proc_val,
            public_observation=str(obs.get("public") or ""),
            auth_observation=str(obs.get("auth") or ""),
            blocked_reason=blocked_reason,
            last_error=reason,
            auto_restart=bool(getattr(self.settings, "auto_restart", True)),
            provider_switching=bool(getattr(m, "_restart_all_pending", False)),
            server_restarting=bool(getattr(m, "_server_restart_pending", False)),
        )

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
        self._sync_island_backend_state()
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
                    tr("security.profile.confirm_full_title"),
                    tr("security.profile.confirm_full_body"),
                    SilentMessageBox.StandardButton.Yes | SilentMessageBox.StandardButton.No,
                    SilentMessageBox.StandardButton.No,
                    full_access=True,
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
        label = tr(f"topbar.desktop_{state}")
        detail = f"{tr(f'topbar.desktop_{state}_hint')}\n{tr('topbar.desktop_open_security')}"
        if button.text() != label:
            button.setText(label)
            button.setAccessibleName(label)
        if button.toolTip() != detail:
            button.setToolTip(detail)
            button.setAccessibleDescription(detail)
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

    def _on_island_settings_changed(self, cfg_dict: dict[str, Any]) -> None:
        s = self.settings
        s.island_enabled = bool(cfg_dict.get("island_enabled", s.island_enabled))
        s.island_style = str(cfg_dict.get("island_style", s.island_style))
        s.island_neon_level = str(cfg_dict.get("island_neon_level", s.island_neon_level))
        s.island_density = str(cfg_dict.get("island_density", s.island_density))
        s.island_idle_mode = str(cfg_dict.get("island_idle_mode", s.island_idle_mode))
        s.island_idle_pinned = bool(cfg_dict.get("island_idle_pinned", s.island_idle_pinned))
        s.island_idle_widget_id = str(cfg_dict.get("island_idle_widget_id", s.island_idle_widget_id))
        s.island_display_mode = str(cfg_dict.get("island_display_mode", s.island_display_mode))
        s.island_monitor = str(cfg_dict.get("island_monitor", s.island_monitor))
        s.island_position = str(cfg_dict.get("island_position", s.island_position))
        s.island_margin_top = int(cfg_dict.get("island_margin_top", s.island_margin_top))
        s.island_margin_x = int(cfg_dict.get("island_margin_x", s.island_margin_x))
        s.island_expand_trigger = str(cfg_dict.get("island_expand_trigger", s.island_expand_trigger))
        s.island_animations_enabled = bool(cfg_dict.get("island_animations_enabled", s.island_animations_enabled))
        s.island_hide_fullscreen = bool(cfg_dict.get("island_hide_fullscreen", s.island_hide_fullscreen))
        s.island_sound_mode = str(cfg_dict.get("island_sound_mode", s.island_sound_mode))
        s.notifications_quiet_mode = bool(cfg_dict.get("notifications_quiet_mode", s.notifications_quiet_mode))
        s.global_palette_hotkey_enabled = bool(
            cfg_dict.get("global_palette_hotkey_enabled", s.global_palette_hotkey_enabled)
        )
        s.global_palette_hotkey = str(cfg_dict.get("global_palette_hotkey", s.global_palette_hotkey))
        if isinstance(cfg_dict.get("island_categories"), list):
            s.island_categories = [str(c) for c in cfg_dict["island_categories"]]
            s.notification_categories = list(s.island_categories)
        s.sanitize()
        self._save_settings()
        self.live_hub_store.configure_preferences(
            enabled_categories=s.notification_categories,
            quiet_mode=s.notifications_quiet_mode,
        )
        hk_status = self.global_hotkey.apply_settings(
            enabled=s.global_palette_hotkey_enabled,
            spec=s.global_palette_hotkey,
        )
        self._sync_hotkey_status_ui(hk_status)
        self.dynamic_island.apply_settings(s)
        self._publish_island_reviews()
        self._refresh_live_hub_idle_metrics()
        self._refresh_live_hub_agents_async()
        if s.island_enabled and s.island_idle_mode == "extension_widget":
            self._refresh_live_hub_widgets_async()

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

    # ================================================================== MCP Live Hub (LH-01..LH-09)
    def _wire_dynamic_island_live_hub_signals(self) -> None:
        iw = self.dynamic_island.window
        weak_win = weakref.ref(self)
        iw.open_main_requested.connect(
            lambda ww=weak_win: (w := ww()) is not None and w.show_and_raise()
        )
        iw.expand_toggled.connect(
            lambda expanded, ww=weak_win: (w := ww()) is not None and w._on_island_expand_toggled(bool(expanded))
        )
        iw.hub_section_changed.connect(
            lambda sec, ww=weak_win: (w := ww()) is not None and w._on_island_hub_section_changed(str(sec))
        )
        iw.server_action_requested.connect(
            lambda act, ww=weak_win: (w := ww()) is not None and w._on_island_server_action(str(act))
        )
        iw.activity_center_requested.connect(
            lambda ww=weak_win: (w := ww()) is not None and w.open_activity_center("activity")
        )
        iw.quick_ai_requested.connect(
            lambda ww=weak_win: (w := ww()) is not None and w.open_quick_ai_prompt()
        )
        iw.screen_capture_requested.connect(
            lambda ww=weak_win: (w := ww()) is not None and w.open_quick_ai_prompt(start_with_capture=True)
        )
        iw.command_palette_requested.connect(
            lambda ww=weak_win: (w := ww()) is not None and w.open_command_palette()
        )
        iw.hooks_setup_requested.connect(
            lambda ww=weak_win: (w := ww()) is not None and w.open_agent_hooks_dialog()
        )
        iw.idle_mode_selected.connect(
            lambda mode, ww=weak_win: (w := ww()) is not None and w._on_island_ctx_idle_mode(str(mode))
        )
        iw.idle_pin_toggled.connect(
            lambda pinned, ww=weak_win: (w := ww()) is not None and w._on_island_ctx_idle_pin(bool(pinned))
        )
        iw.style_mode_selected.connect(
            lambda st, ww=weak_win: (w := ww()) is not None and w._on_island_ctx_style_mode(str(st))
        )
        iw.widget_action_requested.connect(
            lambda ext_id, act_id, params, ww=weak_win: (w := ww()) is not None and w._on_island_widget_action(str(ext_id), str(act_id), dict(params or {}))
        )
        iw.agent_session_cancel_requested.connect(
            lambda sid, ww=weak_win: (w := ww()) is not None and w._on_island_agent_session_cancel(str(sid))
        )
        iw.agent_session_resume_requested.connect(
            lambda sid, ww=weak_win: (w := ww()) is not None and w._on_island_agent_session_resume(str(sid))
        )
        iw.inline_prompt_submitted.connect(
            lambda key, text, ww=weak_win: (w := ww()) is not None and w._on_island_inline_prompt(str(key), str(text))
        )

    def mousePressEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if hasattr(self, "dynamic_island") and self.dynamic_island.window.is_expanded:
            self.dynamic_island.window.set_expanded(False)
        super().mousePressEvent(event)

    def _on_global_hotkey_activated(self) -> None:
        if self._subsystems_shut_down:
            return
        self.open_command_palette()

    def _sync_hotkey_status_ui(self, status: str) -> None:
        if hasattr(self, "settings_page"):
            self.settings_page.set_hotkey_status(
                status,
                str(self.settings.global_palette_hotkey or "Ctrl+Alt+Space"),
            )

    def _sync_activity_center_top_icon(self) -> None:
        if not hasattr(self, "_activity_center_top_btn"):
            return
        unread = self.live_hub_store.unread_count() if hasattr(self, "live_hub_store") else 0
        color = theme.ACCENT if unread > 0 else theme.TEXT_MUTED
        self._activity_center_top_btn.setIcon(icons.vector_icon("bell", color, 14))
        tip = tr("topbar.activity_center")
        if unread > 0:
            tip = f"{tip} [{unread}]"
        self._activity_center_top_btn.setToolTip(tip)
        self._activity_center_top_btn.setAccessibleName(tip)

    def _on_live_hub_unread_changed(self, _unread: int) -> None:
        self._sync_activity_center_top_icon()
        self._refresh_live_hub_idle_metrics()

    def _on_live_hub_feed_changed(self) -> None:
        self._refresh_live_hub_idle_metrics()

    def _on_island_event_ingested(self, ev: Any) -> None:
        if hasattr(self, "live_hub_store") and ev is not None:
            self.live_hub_store.ingest_activity_event(ev)
            if ev.category == "agents" and self._island_agents_enabled():
                self._publish_agent_sessions()

    def _on_home_telemetry_for_live_hub(self, state: dict[str, Any]) -> None:
        if not isinstance(state, dict):
            return
        snap = state.get("snapshot") if isinstance(state.get("snapshot"), dict) else {}
        counts = state.get("counts") if isinstance(state.get("counts"), dict) else {}
        kpi = snap.get("kpi") if isinstance(snap.get("kpi"), dict) else {}
        if "clients" in counts:
            self._cached_authorized_clients_count = max(0, int(counts.get("clients") or 0))
        if "tasks_active" in counts:
            self._cached_active_tasks_count = max(0, int(counts.get("tasks_active") or 0))
        if "total_calls" in kpi:
            self._cached_mcp_calls_total = max(0, int(kpi.get("total_calls") or 0))
        if "error_calls" in kpi:
            self._cached_mcp_errors_total = max(0, int(kpi.get("error_calls") or 0))
        if "uptime_seconds" in snap:
            self._cached_uptime_s = max(0, int(float(snap.get("uptime_seconds") or 0)))
        self._refresh_live_hub_idle_metrics()

    def _build_core_remote_devices_card(self) -> dict[str, Any]:
        try:
            devs = DeviceStore(self.manager.devices_config_path()).load_all()
            total = len(devs)
        except Exception:  # noqa: BLE001
            total = 0
        return {
            "extension_id": "core",
            "widget_id": "remote_devices",
            "full_widget_id": "core:remote_devices",
            "nav_page_id": "devices",
            "title": tr("island.widgets.remote_devices_title"),
            "availability": "ready",
            "status": "ok" if total > 0 else "idle",
            "compact_value": tr("island.widgets.remote_devices_fmt", count=total),
            "metrics": [],
            "items": [],
            "actions": [],
        }

    def _sync_available_island_widget_options(self) -> None:
        if not hasattr(self, "extensions_page") or not hasattr(self, "settings_page"):
            return
        try:
            specs = self.extensions_page.manager.list_island_widgets()
        except Exception:  # noqa: BLE001
            specs = []
        title_key = "title_en" if i18n.language == LANG_EN else "title_ru"
        opts: list[tuple[str, str]] = [("core:remote_devices", tr("island.widgets.remote_devices_title"))]
        for s in specs:
            fwid = str(s.get("full_widget_id") or "")
            lbl = str(s.get(title_key) or s.get("title") or fwid)
            ext_name = str(s.get("extension_name") or "")
            if fwid:
                opts.append((fwid, f"{ext_name} — {lbl}" if ext_name and ext_name != lbl else lbl))
        self.settings_page.populate_island_widgets_combo(opts, self.settings.island_idle_widget_id)

    def _purge_cached_widgets_for_ext(self, ext_id: str) -> None:
        prefix = f"ext:{ext_id}:"
        for k in [key for key in self._cached_island_widgets if key.startswith(prefix)]:
            self._cached_island_widgets.pop(k, None)
        self._push_cached_widgets_to_island()

    def _on_island_extension_cleared(self, ext_id: str) -> None:
        self._purge_cached_widgets_for_ext(ext_id)
        if hasattr(self, "live_hub_store"):
            self.live_hub_store.clear_extension_records(ext_id)

    def _on_island_widget_updated(self, ext_id: str, widget_id: str) -> None:
        if not self.settings.island_enabled or self._subsystems_shut_down:
            return
        fwid = f"ext:{ext_id}:{widget_id}"
        if (
            self.dynamic_island.window.is_expanded
            or (self.settings.island_idle_mode == "extension_widget" and self.settings.island_idle_widget_id == fwid)
        ):
            self._refresh_live_hub_widgets_async(only_full_id=fwid)

    def _push_cached_widgets_to_island(self) -> None:
        if not hasattr(self, "dynamic_island"):
            return
        try:
            specs = self.extensions_page.manager.list_island_widgets()
        except Exception:  # noqa: BLE001
            specs = []
        spec_by_id = {str(s["full_widget_id"]): s for s in specs if s.get("full_widget_id")}
        pinned = [w for w in self.settings.pinned_island_widgets if w == "core:remote_devices" or w in spec_by_id]
        ordered_ids = pinned if pinned else [str(s["full_widget_id"]) for s in specs[:3]]
        cards: list[dict[str, Any]] = []
        for fwid in ordered_ids[:3]:
            if fwid == "core:remote_devices":
                cards.append(self._build_core_remote_devices_card())
            elif fwid in self._cached_island_widgets:
                card = dict(self._cached_island_widgets[fwid])
                card.setdefault("nav_page_id", str(spec_by_id[fwid].get("nav_page_id") or "extensions"))
                cards.append(card)
        self.dynamic_island.update_live_hub_panels(widget_cards=cards)
        self._refresh_live_hub_idle_metrics()

    def _refresh_live_hub_widgets_async(self, *, only_full_id: str = "") -> None:
        if not self.settings.island_enabled or self._subsystems_shut_down:
            return
        try:
            specs = self.extensions_page.manager.list_island_widgets()
        except Exception:  # noqa: BLE001
            specs = []
        if not specs:
            self._push_cached_widgets_to_island()
            return
        self._live_hub_widget_gen += 1
        gen = self._live_hub_widget_gen
        mgr = self.extensions_page.manager
        loc = i18n.language
        tm = theme.manager().resolved
        for spec in specs:
            fwid = str(spec.get("full_widget_id") or "")
            if only_full_id and fwid != only_full_id:
                continue
            ext_id = str(spec.get("extension_id") or "")
            wid = str(spec.get("widget_id") or "")
            nav_id = str(spec.get("nav_page_id") or "extensions")
            if not ext_id or not wid:
                continue
            worker = _AsyncExtCallWorker(
                gen,
                lambda eid=ext_id, w=wid, lc=loc, t=tm: mgr.render_island_widget(
                    eid, w, locale=lc, theme_mode=t, timeout_seconds=3.5
                ),
                self,
            )
            self._live_hub_workers.append(worker)

            def _on_ok(g: int, payload: dict[str, Any], full_id: str = fwid, nav: str = nav_id) -> None:
                if g != self._live_hub_widget_gen or self._subsystems_shut_down:
                    return
                enriched = dict(payload)
                enriched["nav_page_id"] = nav
                self._cached_island_widgets[full_id] = enriched
                self._push_cached_widgets_to_island()

            def _on_err(g: int, err: str, full_id: str = fwid, s_ref: dict[str, Any] = spec) -> None:
                if g != self._live_hub_widget_gen or self._subsystems_shut_down:
                    return
                self._cached_island_widgets[full_id] = {
                    "extension_id": str(s_ref.get("extension_id") or ""),
                    "widget_id": str(s_ref.get("widget_id") or ""),
                    "full_widget_id": full_id,
                    "nav_page_id": str(s_ref.get("nav_page_id") or "extensions"),
                    "title": str(s_ref.get("title") or full_id),
                    "availability": "unavailable",
                    "availability_reason": self.manager.redact_text(err)[:80],
                }
                self._push_cached_widgets_to_island()

            def _cleanup(w_ref: _AsyncExtCallWorker = worker) -> None:
                if w_ref in self._live_hub_workers:
                    self._live_hub_workers.remove(w_ref)

            worker.finished_ok.connect(_on_ok)
            worker.finished_err.connect(_on_err)
            worker.finished.connect(_cleanup)
            worker.finished.connect(worker.deleteLater)
            worker.start()

    def _refresh_live_hub_idle_metrics(self) -> None:
        if not hasattr(self, "dynamic_island"):
            return
        if self._cached_authorized_clients_count == 0:
            try:
                offline = self._read_home_offline_counts()
                self._cached_authorized_clients_count = max(0, int(offline.get("clients") or 0))
                self._cached_active_tasks_count = max(0, int(offline.get("tasks_active") or 0))
            except Exception:  # noqa: BLE001
                pass

        last_txt = ""
        if hasattr(self, "live_hub_store"):
            last_it = self.live_hub_store.last_completed_item()
            if last_it is not None:
                mark = "✕" if last_it.severity == "error" else "✓"
                ts = time.strftime("%H:%M", time.localtime(last_it.timestamp or time.time()))
                last_txt = f"{mark} {last_it.localized_title(i18n.language)} · {ts}"

        wid_txt = ""
        sel_wid = self.settings.island_idle_widget_id
        if sel_wid == "core:remote_devices":
            c = self._build_core_remote_devices_card()
            wid_txt = f"{c['title']}: {c['compact_value']}"
        elif sel_wid and sel_wid in self._cached_island_widgets:
            c = self._cached_island_widgets[sel_wid]
            if c.get("availability") in ("ready", "available", "degraded"):
                val = str(c.get("compact_value") or c.get("status") or "").strip()
                wid_txt = f"{c.get('title', sel_wid)}: {val}" if val else str(c.get("title") or "")

        running = self.manager.is_backend_running()
        uptime_txt = format_factual_duration(duration_ms=self._cached_uptime_s * 1000) if (running and self._cached_uptime_s > 0) else ("0s" if running else "—")
        telem_entries = self.provider_telemetry.collect_snapshot(
            mcp_requests_total=self._cached_mcp_calls_total if running else None,
            mcp_errors_total=self._cached_mcp_errors_total if running else None,
            mcp_updated_at=time.time() if running else 0.0,
            lang=i18n.language,
        )
        mcp_t = telem_entries[0] if telem_entries else {}
        telem_line = (
            f"{tr('island.hub.telemetry_usage')}: {mcp_t.get('usage_summary', '—')} · "
            f"{mcp_t.get('source', 'MCP')} ({mcp_t.get('freshness', '')})"
        )
        unread = self.live_hub_store.unread_count() if hasattr(self, "live_hub_store") else 0
        self.dynamic_island.update_idle_metrics(
            authorized_clients=self._cached_authorized_clients_count,
            active_tasks=self._cached_active_tasks_count,
            last_result=last_txt,
            widget_summary=wid_txt,
            unread_notifications=unread,
            uptime_text=uptime_txt,
            mcp_calls_text=str(self._cached_mcp_calls_total if running else 0),
            telemetry_text=telem_line,
        )

    def _on_island_expand_toggled(self, expanded: bool) -> None:
        if expanded and self.settings.island_enabled:
            self._refresh_live_hub_idle_metrics()
            self._refresh_live_hub_widgets_async()
            if self.dynamic_island.window.hub_section in {"now", "agents"}:
                self._refresh_live_hub_agents_async()

    def _on_island_hub_section_changed(self, section: str) -> None:
        if not self.settings.island_enabled:
            return
        if section == "activity":
            self._refresh_live_hub_widgets_async()
        elif section in {"now", "agents"}:
            self._refresh_live_hub_agents_async()
        elif section == "server":
            self._refresh_live_hub_idle_metrics()

    def _on_island_ctx_idle_mode(self, mode: str) -> None:
        self.settings.island_idle_mode = mode
        self.settings.sanitize()
        self._save_settings()
        self.settings_page.sync_island_settings(self.settings)
        self.dynamic_island.apply_settings(self.settings)
        self._refresh_live_hub_idle_metrics()
        if mode == "extension_widget":
            self._refresh_live_hub_widgets_async()

    def _on_island_ctx_idle_pin(self, pinned: bool) -> None:
        self.settings.island_idle_pinned = bool(pinned)
        self._save_settings()
        self.settings_page.sync_island_settings(self.settings)
        self.dynamic_island.apply_settings(self.settings)

    def _on_island_ctx_style_mode(self, style_mode: str) -> None:
        self.settings.island_style = style_mode
        self.settings.sanitize()
        self._save_settings()
        self.settings_page.sync_island_settings(self.settings)
        self.dynamic_island.apply_settings(self.settings)

    def _on_island_server_action(self, action: str) -> None:
        act = str(action or "").strip().lower()
        if act in ("stop", "restart") and self.manager.is_active:
            active_n = len(self.dynamic_island.active_items()) + int(self._cached_active_tasks_count)
            if active_n > 0:
                if not self.isVisible() or self.isMinimized():
                    self.show_and_raise()
                if not self._confirm(
                    tr("island.hub.server.stop_confirm_title"),
                    tr("island.hub.server.stop_confirm_body", count=active_n),
                ):
                    return
        self.dynamic_island.window.set_server_action_pending(True)
        if act == "start":
            if not self.manager.is_active:
                self.manager.start_all()
            else:
                self.dynamic_island.window.set_server_action_pending(False)
        elif act == "stop":
            if self.manager.is_active:
                self.manager.stop_all()
            else:
                self.dynamic_island.window.set_server_action_pending(False)
        elif act == "restart":
            if self.manager.is_active:
                self.manager.retry_connection()
            else:
                self.manager.start_all()
        QTimer.singleShot(
            1800,
            lambda: None
            if self._subsystems_shut_down or self.manager.overall in (Overall.STARTING, Overall.STOPPING)
            else self.dynamic_island.window.set_server_action_pending(False),
        )

    def _on_island_widget_action(self, ext_id: str, action_id: str, params: dict[str, Any]) -> None:
        clean_params = {k: v for k, v in dict(params or {}).items() if k != "__dangerous__"}
        is_dangerous = bool((params or {}).get("__dangerous__", False))
        if is_dangerous:
            if not self.isVisible() or self.isMinimized():
                self.show_and_raise()
            if not self._confirm(ext_id, f"{action_id}?"):
                return
        mgr = self.extensions_page.manager
        loc = i18n.language
        tm = theme.manager().resolved
        self._live_hub_widget_gen += 1
        gen = self._live_hub_widget_gen
        worker = _AsyncExtCallWorker(
            gen,
            lambda: mgr.invoke_supported_action(
                ext_id,
                action_id,
                clean_params,
                locale=loc,
                theme_mode=tm,
                confirmed=True,
                timeout_seconds=12.0,
            ),
            self,
        )
        self._live_hub_workers.append(worker)

        def _done_ok(_g: int, res: dict[str, Any]) -> None:
            if self._subsystems_shut_down:
                return
            nav = str(res.get("navigate_page") or "").strip()
            if nav:
                self.open_from_island(nav, {})
                return
            msg = str(res.get("message") or "").strip()
            if msg and not res.get("ok", True):
                self._show_page_toast(msg, "error")
            self._refresh_live_hub_widgets_async()

        def _done_err(_g: int, err: str) -> None:
            if not self._subsystems_shut_down:
                self._show_page_toast(self.manager.redact_text(err), "error")

        def _cleanup(w_ref: _AsyncExtCallWorker = worker) -> None:
            if w_ref in self._live_hub_workers:
                self._live_hub_workers.remove(w_ref)

        worker.finished_ok.connect(_done_ok)
        worker.finished_err.connect(_done_err)
        worker.finished.connect(_cleanup)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _has_approved_agent_provider(self) -> bool:
        try:
            return bool(self.extensions_page.manager.providers.active_provider_id("workspace_agent_provider"))
        except Exception:  # noqa: BLE001
            return False

    def _unapproved_agent_provider_candidate(self) -> tuple[str, str] | None:
        try:
            mgr = self.extensions_page.manager
            if mgr.providers.active_provider_id("workspace_agent_provider"):
                return None
            cands = list(mgr.providers.candidates("workspace_agent_provider"))
            if cands:
                sp = cands[0]
                return (sp.extension_id, sp.extension_name or sp.extension_id)
        except Exception:  # noqa: BLE001
            pass
        return None

    def _enrich_agent_capabilities(self, caps: dict[str, Any]) -> dict[str, Any]:
        out = dict(caps or {})
        if not out.get("workspaces"):
            try:
                ws_map = WorkspaceStore(self.manager.workspaces_config_path()).load_workspaces()
                out["workspaces"] = [
                    {
                        "id": w.workspace_id,
                        "path": w.root_path,
                        "mode_ceiling": "controlled_workspace" if w.permissions.write else "plan_only",
                    }
                    for w in ws_map.values()
                    if w.enabled
                ]
            except Exception:  # noqa: BLE001
                out["workspaces"] = []
        return out

    def _call_workspace_agent_provider(
        self, operation: str, params: dict[str, Any] | None = None, *, expected_provider_id: str | None = None,
        expected_provider_generation: int | None = None,
    ) -> dict[str, Any]:
        res = self.extensions_page.manager.call_service_provider(
            "workspace_agent_provider",
            operation,
            dict(params or {}),
            locale=i18n.language,
            theme_mode=theme.manager().resolved,
            timeout_seconds=30.0 if operation == "send_prompt" else 6.0,
            expected_provider_id=expected_provider_id, expected_provider_generation=expected_provider_generation,
        )
        if operation == "describe_capabilities" and expected_provider_id is None:
            return self._enrich_agent_capabilities(res)
        if operation == "send_prompt" and expected_provider_id is None and isinstance(res.get("usage"), dict):
            u = res["usage"]
            self.provider_telemetry.record_acp_turn_usage(
                str(res.get("agent") or (params or {}).get("agent") or "opencode"),
                input_tokens=u.get("input_tokens"),
                output_tokens=u.get("output_tokens"),
                total_tokens=u.get("total_tokens"),
                cost_usd=u.get("cost_usd"),
            )
        return res

    def _island_provider_id(self) -> str:
        return str(self.extensions_page.manager.providers.active_provider_id("workspace_agent_provider") or "")

    def _island_grant_generation(self) -> int:
        return self.extensions_page.manager.providers.approval_generation("workspace_agent_provider")

    def _island_agents_enabled(self) -> bool:
        return self.settings.island_enabled and "agents" in self.settings.island_categories

    def _publish_island_reviews(self) -> None:
        # This only reads the bounded in-memory owner queue; idle polling cannot discover or create work.
        rows = None if self._subsystems_shut_down else self.workspaces_page.deferred_review_rows()
        if rows != self._island_review_cache:
            self._island_review_cache = rows
            self.dynamic_island.update_live_hub_panels(approval_requests=rows)

    def _focus_island_reviews(self) -> None:
        if not self._subsystems_shut_down and self._island_agents_enabled():
            self._publish_island_reviews()
            self.dynamic_island.window.focus_approval_queue()

    def _on_island_approval_open(self, request_id: str) -> None:
        if self._subsystems_shut_down or not self._island_agents_enabled():
            return

        def show_workspace_page() -> None:
            self.dynamic_island.window.set_expanded(False)
            self.open_from_island("workspaces")

        # The page checks a current one-use local handle before navigation or opening a dialog.
        self.workspaces_page.open_deferred_review(request_id, before_show=show_workspace_page)
        self._publish_island_reviews()

    def _publish_agent_sessions(self) -> None:
        enabled = self._island_agents_enabled() and not self._subsystems_shut_down
        if not enabled:
            self._island_journal.clear()
            if getattr(self.dynamic_island.window, "codex_card", None) is not None:
                self.dynamic_island.window.set_codex_receipt(None)
        provider = self._island_provider_id() if enabled else ""
        grant = self._island_grant_generation() if enabled else 0
        authorized = bool(provider) and (provider, grant) == (self._agent_snapshot.provider, self._agent_grant_generation)
        external = external_session_rows(self.live_hub_store.query_activity(category="agents"), i18n.language) if enabled else []
        # This projection consumes only pre-filtered native events, never a CLI/environment probe.
        self.extensions_page.manager.observe_agent_hooks(external)
        label = "observation only" if i18n.language == LANG_EN else "только наблюдение"
        ext_summary = " · ".join(f"{name}: {label}" for name in sorted({row["agent_name"] for row in external}))
        self.dynamic_island.update_live_hub_panels(
            agent_sessions=self._island_journal.project(provider, grant, self._agent_snapshot.rows if authorized else [], external),
            history_items=self._island_journal.history(), action_feedback=dict(self._island_journal.feedback),
            agent_supports_resume=self._agent_supports_resume and authorized,
            agent_provider_available=self._agent_available and authorized,
            external_agents_summary=ext_summary,
        )

    def _poll_agent_sessions(self) -> None:
        # A periodic tick is not a new observation and must not invalidate a slow read.
        if (not self._subsystems_shut_down and not self._agent_query_inflight and self._island_agents_enabled()
                and time.monotonic() >= self._next_agent_poll):
            self._refresh_live_hub_agents_async()

    def _refresh_live_hub_agents_async(self) -> None:
        if self._subsystems_shut_down:
            return
        self._next_agent_poll = time.monotonic() + 5
        enabled = self._island_agents_enabled()
        provider = self._island_provider_id() if enabled else ""
        grant = self._island_grant_generation() if enabled else 0
        if (self._agent_snapshot.provider, self._agent_grant_generation) != (provider, grant) or not enabled:
            self._agent_grant_generation = grant
            self._live_hub_agent_gen += 1
            self._agent_snapshot.replace(provider, [], "", str)
            self._agent_available = self._agent_supports_resume = False
            self._publish_agent_sessions()
        # One query at a time even if settings or providers change while the worker is running.
        if not enabled:
            return
        if self._agent_query_inflight:
            # A command or source change may postdate the in-flight snapshot. Its
            # completion must discard stale data and replay one read, not lose the change.
            self._live_hub_agent_gen += 1
            return
        if not provider:
            # Hook-only sessions have no live transport; do not leave old events showing as running.
            self._publish_agent_sessions()
            return
        self._live_hub_agent_gen += 1
        gen = self._live_hub_agent_gen
        self._agent_query_inflight = True

        def _query() -> dict[str, Any]:
            try:
                caps = self._call_workspace_agent_provider(
                    "describe_capabilities", {}, expected_provider_id=provider, expected_provider_generation=grant
                ) if provider else {}
                sessions = self._call_workspace_agent_provider(
                    "list_sessions", {}, expected_provider_id=provider, expected_provider_generation=grant
                ) if caps.get("available") is True else {}
            except (TimeoutError, ConnectionError):
                return {"transport_unavailable": True}
            return {
                "caps": caps, "sessions": sessions,
                "snapshot_superseded": any(
                    r.get("source") == "core" and r.get("snapshot_superseded") is True for r in (caps, sessions)
                ),
                "snapshot_unavailable": any(
                    r.get("source") == "core" and r.get("snapshot_unavailable") is True for r in (caps, sessions)
                ),
                "transport_unavailable": any(
                    r.get("source") == "core" and r.get("transport_unavailable") is True
                    for r in (caps, sessions)
                ),
            }

        worker = _AsyncExtCallWorker(gen, _query, self)
        self._live_hub_workers.append(worker)

        def _on_ok(g: int, data: dict[str, Any]) -> None:
            if g != self._live_hub_agent_gen or self._subsystems_shut_down:
                return
            if not self._island_agents_enabled() or (provider, grant) != (self._island_provider_id(), self._island_grant_generation()):
                self._refresh_live_hub_agents_async()  # immediately clear the former provider
                return
            if data.get("snapshot_superseded") is True:
                return
            caps, sessions = data.get("caps", {}), data.get("sessions", {})
            self._agent_available = (
                bool(provider) and caps.get("available") is True and sessions.get("available") is True
                and isinstance(sessions.get("sessions"), list)
            )
            self._agent_supports_resume = self._agent_available and caps.get("supports_resume") is True
            if data.get("snapshot_unavailable") is True:
                # Keep the last rows and journal, but never act on inconclusive observations.
                for row in self._agent_snapshot.on_failure(provider):
                    row["status"] = "unknown"
            elif data.get("transport_unavailable") is True:
                self._agent_snapshot.on_failure(provider)
            else:
                if not self._agent_available:
                    self._island_journal.clear_provider()  # policy denial is not retained as readable history
                nav = sessions.get("nav_page_id") or caps.get("nav_page_id") or ""
                routes = {pid for pid, meta in self._ext_page_meta.items() if meta.get("extension_id") == provider}
                self._agent_snapshot.replace(
                    provider, sessions["sessions"] if self._agent_available else [], nav if nav in routes else "",
                    self.manager.redact_text, allowed_nav=routes,
                    supports_resume=self._agent_supports_resume, supports_cancel=caps.get("supports_cancel") is True,
                    ready_agents=configured_agents(caps),
                )
            self._publish_agent_sessions()

        def _cleanup() -> None:
            self._agent_query_inflight = False
            if worker in self._live_hub_workers:
                self._live_hub_workers.remove(worker)
            if gen != self._live_hub_agent_gen and not self._subsystems_shut_down and self._island_agents_enabled():
                self._refresh_live_hub_agents_async()

        worker.finished_ok.connect(_on_ok)
        worker.finished_err.connect(lambda g, _err: _on_ok(g, {}))  # unknown or policy error: fail closed
        worker.finished.connect(_cleanup)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _run_island_session_action(self, key: str, action: str, prompt: str = "") -> None:
        if self._subsystems_shut_down or not self._island_agents_enabled():
            return
        provider, grant = self._island_provider_id(), self._island_grant_generation()
        handle = self._island_journal.begin(key, action, provider, grant)
        if handle is None:
            self._publish_agent_sessions()  # discard a stale UI intent, never switch to another target
            return
        params = {"session_id": handle.sid}
        bound_cancel = action == "cancel_session" and requires_task_bound_cancel(provider)
        if bound_cancel:
            # begin() matched the exact opaque action key issued before confirmation.
            # Snapshot it now; the next provider refresh must never supply a new target.
            params["task_id"] = handle.cancel_task_id
        if action == "send_prompt":
            params["prompt"] = prompt
        self._publish_agent_sessions()

        def call(operation: str, data: dict[str, Any]) -> dict[str, Any]:
            return self._call_workspace_agent_provider(operation, data, expected_provider_id=provider,
                                                       expected_provider_generation=grant)

        def _invoke() -> dict[str, Any]:
            # Never treat a painted row as permission. Re-read the same live owner-granted route;
            # only the current provider can atomically validate its session when receiving the call.
            try:
                if handle.retired.is_set():
                    return {"state": "unavailable"}
                caps = call("describe_capabilities", {})
                if caps.get("available") is not True:
                    return {"state": "unavailable"}
                data = call("list_sessions", {})
                if data.get("available") is not True or not isinstance(data.get("sessions"), list):
                    return {"state": "unavailable"}
                fresh = AgentSessionSnapshot()
                fresh.replace(provider, data["sessions"], "", self.manager.redact_text,
                              supports_cancel=caps.get("supports_cancel") is True,
                              supports_resume=caps.get("supports_resume") is True, ready_agents=configured_agents(caps))
                row = fresh.action_row(provider, handle.sid, ACTION_FLAGS[action])
                if (row is None or (row["agent_name"], row["project"]) != handle.identity or handle.retired.is_set()
                        or provider != self._island_provider_id() or grant != self._island_grant_generation()):
                    return {"state": "unavailable"}
                if bound_cancel and (handle.cancel_key != key or not params["task_id"]
                                     or row.get("cancel_task_id") != params["task_id"]):
                    return {"state": "unavailable"}
                return {"state": reply_state(action, handle.sid, call(action, params), bound_cancel=bound_cancel)}
            finally:
                params.pop("prompt", None)  # no draft captured in history, logs, or long-lived worker callbacks

        worker = _AsyncExtCallWorker(0, _invoke, self)
        self._live_hub_workers.append(worker)

        def _result(state: str) -> None:
            if self._subsystems_shut_down:
                return
            if not self._island_agents_enabled() or (provider, grant) != (self._island_provider_id(), self._island_grant_generation()):
                self._refresh_live_hub_agents_async()
                return
            self._island_journal.finish(handle, action, state)
            self._publish_agent_sessions()

        def _done() -> None:
            if worker in self._live_hub_workers:
                self._live_hub_workers.remove(worker)
            if not self._subsystems_shut_down:
                self._refresh_live_hub_agents_async()

        worker.finished_ok.connect(lambda _g, data: _result(data["state"]))
        worker.finished_err.connect(lambda _g, _err: _result("unknown"))  # failure after dispatch may have an effect
        worker.finished.connect(_done)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _on_island_agent_session_cancel(self, key: str) -> None:
        self._run_island_session_action(key, "cancel_session")

    def _on_island_agent_session_resume(self, key: str) -> None:
        self._run_island_session_action(key, "resume_session")

    def _on_island_inline_prompt(self, key: str, text: str) -> None:
        if isinstance(text, str) and len(text) <= 16000 and text.strip():
            self._run_island_session_action(key, "send_prompt", text.strip())

    def open_activity_center(self, initial_tab: str = "activity") -> None:
        if not self.isVisible() or self.isMinimized():
            self.show_and_raise()
        dlg = ActivityCenterDialog(
            self.live_hub_store,
            tasks_db_path=self.manager.tasks_db_path(),
            redactor=self.manager._redactor,
            initial_tab=initial_tab,
            parent=self,
        )
        dlg.navigate_requested.connect(self.open_from_island)
        try:
            dlg.exec()
        finally:
            dlg.deleteLater()

    def open_agent_hooks_dialog(self) -> None:
        if not self.isVisible() or self.isMinimized():
            self.show_and_raise()
        hook_tok = str(getattr(self.manager, "_activity_hook_token", "") or "")
        dlg = AgentHookSetupDialog(
            server_port=int(self.settings.server_port),
            hook_token=hook_tok,
            parent=self,
        )
        try:
            dlg.exec()
        finally:
            dlg.deleteLater()

    def open_quick_ai_prompt(
        self,
        *,
        initial_capture: CapturedScreenRegion | None = None,
        start_with_capture: bool = False,
        initial_prompt: str = "",
        resume_session_id: str = "",
    ) -> None:
        if self.dynamic_island.window.is_expanded:
            self.dynamic_island.window.set_expanded(False, animate=False)
        if not start_with_capture and (not self.isVisible() or self.isMinimized()):
            self.show_and_raise()
        try:
            caps = self._call_workspace_agent_provider("describe_capabilities", {})
            sess_res = self._call_workspace_agent_provider("list_sessions", {}) if caps.get("available") else {}
            sessions = list(sess_res.get("sessions") or []) if isinstance(sess_res, dict) else []
        except Exception:  # noqa: BLE001
            caps = self._enrich_agent_capabilities({"available": False, "agents": []})
            sessions = []

        def _approve(ext_id: str) -> dict[str, Any]:
            self.extensions_page.manager.set_service_provider_approved(
                ext_id, "workspace_agent_provider", True
            )
            self.extensions_page.manager.sync_integrations()
            return self._call_workspace_agent_provider("describe_capabilities", {})

        dlg = QuickAiPromptDialog(
            capabilities=caps,
            sessions=sessions,
            provider_caller=self._call_workspace_agent_provider,
            unapproved_candidate=self._unapproved_agent_provider_candidate(),
            candidate_approver=_approve,
            initial_capture=initial_capture,
            start_with_capture=start_with_capture,
            parent=self,
        )
        if initial_prompt:
            dlg.prompt_edit.setPlainText(initial_prompt)
        if resume_session_id:
            for idx in range(dlg.agent_combo.count()):
                d = dlg.agent_combo.itemData(idx)
                if isinstance(d, dict) and d.get("kind") == "session":
                    if str((d.get("session") or {}).get("session_id") or "") == resume_session_id:
                        dlg.agent_combo.setCurrentIndex(idx)
                        break
        dlg.prompt_submitted.connect(
            lambda res: (
                self._show_page_toast(
                    tr("quick_ai.sent_ok", agent=str(res.get("agent") or "AI")),
                    "success",
                    toast_id="quick_ai_sent",
                ),
                self._refresh_live_hub_agents_async(),
            )
        )
        try:
            dlg.exec()
        finally:
            dlg.deleteLater()

    def shutdown_subsystems(self) -> None:
        """Idempotently stop polling timers, updater workers, and page background threads."""
        if self._subsystems_shut_down:
            return
        self._subsystems_shut_down = True
        self._island_journal.clear()
        self._publish_island_reviews()
        self._home_widget_gen += 1
        self._live_hub_widget_gen += 1
        self._live_hub_agent_gen += 1
        self._desktop_poll.stop()
        if hasattr(self, "global_hotkey"):
            self.global_hotkey.shutdown()
        if hasattr(self, "extensions_page"):
            try:
                self.extensions_page.manager.remove_island_listener(self._ext_island_listener)
                self.extensions_page.manager.remove_page_activity_listener(self._ext_activity_listener)
            except Exception:  # noqa: BLE001
                pass
        if hasattr(self, "dynamic_island"):
            self.dynamic_island.shutdown()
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
        for worker in list(self._live_hub_workers):
            if worker.isRunning() and not worker.wait(1500):
                worker.setParent(None)  # destroying the window must not destroy a running native QThread
                _RETIRING_HUB_WORKERS.add(worker)
                worker.finished.connect(lambda w=worker: _RETIRING_HUB_WORKERS.discard(w), Qt.ConnectionType.QueuedConnection)
                if worker.isFinished():  # finished between wait timeout and registering the cleanup
                    _RETIRING_HUB_WORKERS.discard(worker)
        self._live_hub_workers.clear()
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

    def _disconnect_global_signals(self) -> None:
        for sig, slot in (
            (theme.manager().theme_changed, self._on_theme_changed),
            (i18n.language_changed, self._on_language_changed),
        ):
            try:
                sig.disconnect(slot)
            except (TypeError, RuntimeError):
                pass

    def event(self, ev: QEvent | None) -> bool:
        if ev is not None and ev.type() == QEvent.Type.DeferredDelete:
            self._disconnect_global_signals()
            self.shutdown_subsystems()
        return super().event(ev)

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        self._persist_geometry()
        if self._allow_close:
            self._disconnect_global_signals()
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
