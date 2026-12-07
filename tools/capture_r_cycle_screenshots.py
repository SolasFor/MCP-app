"""Capture all 13 R01-R08 native PyQt6 desktop screenshots into docs/screenshots/r_cycle/."""
# ruff: noqa: E402
from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Ensure real native Windows rendering, never offscreen
if os.environ.get("QT_QPA_PLATFORM") == "offscreen":
    os.environ.pop("QT_QPA_PLATFORM", None)

from PyQt6.QtCore import QPoint, QTimer
from PyQt6.QtGui import QPainter, QPixmap
from PyQt6.QtWidgets import QApplication

from app.config import Settings
from app.core.logging_manager import LogConfig, configure_logging
from app.core.service_manager import ServiceManager
from app.ui import theme
from app.ui.components.context_menu import AppContextMenu
from app.ui.i18n import LANG_RU, i18n
from app.ui.main_window import MainWindow
from app.ui.oauth_execution_dialogs import ClientPermissionsDialog
from backend.monitoring import SystemMetricsSampler
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_store import OAuthClientInformationFull, OAuthStore
from backend.workspaces.models import WorkspaceProfile

OUT_DIR = ROOT / "docs" / "screenshots" / "r_cycle"
ACP_ZIP = Path(r"D:\Coding\ACP Connector\dist\acp_connector-0.3.0-dev.zip")


def _pump(app: QApplication, ms: int = 80) -> None:
    deadline = time.monotonic() + (ms / 1000.0)
    while time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.015)


def _save_widget(widget, out_path: Path) -> None:  # noqa: ANN001
    out_path.parent.mkdir(parents=True, exist_ok=True)
    pix: QPixmap = widget.grab()
    pix.save(str(out_path), "PNG")


def _seed_clients(oauth_db: Path, approvals: ExecutionApprovals) -> list[dict]:
    store = OAuthStore(oauth_db, "https://mcp.souron.space", "https://mcp.souron.space/mcp")
    clients = [
        ("cid-chatgpt-771e9fc7", "ChatGPT", "https://chatgpt.com/connector/oauth/UOvb9cKhOoYp", True),
        ("cid-claude-a8321b04", "Claude Desktop", "http://127.0.0.1:41902/callback", True),
        ("cid-cursor-44e92d10", "Cursor IDE", "http://127.0.0.1:49105/callback", False),
    ]
    for cid, name, redir, approved in clients:
        store.save_client(
            OAuthClientInformationFull(
                client_id=cid,
                client_name=name,
                redirect_uris=[redir],
                token_endpoint_auth_method="none",
            )
        )
        if approved:
            store.mark_approved(cid)
    approvals.set_client_profile("cid-chatgpt-771e9fc7", "allowlist")
    approvals.set_client_allowlist(
        "cid-chatgpt-771e9fc7",
        windows="ls\npwd\ndir\necho\nwhoami",
        hosts="server.local\nlab.souron.space",
        ssh_commands="uptime\nhostname",
    )
    approvals.set_client_tool_policy(
        "cid-chatgpt-771e9fc7",
        denied_tools=["git_commit", "docker_control_exec"],
    )
    return store.list_clients()


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    app = QApplication(sys.argv)
    tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    root = Path(tmp.name)
    settings_path = root / "settings.json"
    oauth_path = root / "oauth" / "connections.sqlite3"
    logs_dir = root / "logs"

    lm = configure_logging(base_dir=logs_dir, config=LogConfig(enabled=True, level="INFO"), data_root=root)
    patches = [
        patch("app.core.service_manager.user_data_dir", return_value=root),
        patch("app.paths.user_data_dir", return_value=root),
        patch("app.core.token_store.user_data_dir", return_value=root),
        patch("app.core.domain_state.user_data_dir", return_value=root),
        patch("app.ui.main_window.default_store_path", return_value=oauth_path),
        patch("app.ui.pages.extensions_page.user_data_dir", return_value=root),
        patch("app.ui.oauth_execution_dialogs.user_data_dir", return_value=root),
        patch("backend.oauth_store.default_store_path", return_value=oauth_path),
        patch.object(Settings, "path", return_value=settings_path),
        patch.object(MainWindow, "_oauth_store_path", return_value=oauth_path),
    ]
    for p in patches:
        p.start()

    try:
        i18n.set_language(LANG_RU)
        settings = Settings(default_access_profile="allowlist", activity_chart_range="15m")
        theme.apply(app, theme.THEME_DARK)

        mgr = ServiceManager(settings)
        win = MainWindow(mgr, settings, tray_available=False)
        win.resize(1240, 780)
        win.show()
        _pump(app, 120)

        # Seed OAuth clients & execution rules
        store = OAuthStore(oauth_path, "https://mcp.souron.space", "https://mcp.souron.space/mcp")
        approvals = ExecutionApprovals(store, default_profile="allowlist")
        _seed_clients(oauth_path, approvals)

        # Seed workspaces (including real repo paths on disk)
        ws_store = win.workspaces_page.store
        ws_store.upsert_workspace(
            WorkspaceProfile(
                workspace_id="ws-mcp-app",
                name="MCP App",
                root_path=str(ROOT),
                language="python",
                git_root=str(ROOT),
                commands={"test": "python -m unittest", "lint": "ruff check"},
            )
        )
        acp_root = Path(r"D:\Coding\ACP Connector")
        if acp_root.is_dir():
            ws_store.upsert_workspace(
                WorkspaceProfile(
                    workspace_id="ws-acp-conn",
                    name="ACP Connector",
                    root_path=str(acp_root),
                    language="python",
                    git_root=str(acp_root),
                    commands={"verify": "python verify_package.py"},
                )
            )

        # Install official extensions & real ACP Connector ZIP
        ext_mgr = win.extensions_page.manager
        ext_mgr.install_official("system_monitor", enable_after_install=True)
        ext_mgr.install_official("docker_manager", enable_after_install=True)
        ext_mgr.install_official("browser_automation", enable_after_install=True)
        if ACP_ZIP.is_file():
            prev = ext_mgr.inspect_zip(ACP_ZIP)
            ext_mgr.install_zip(
                ACP_ZIP,
                expected_sha256=prev.package_sha256,
                owner_confirmed=True,
                enable_after_install=True,
            )

        win.extensions_page.refresh_all()
        win.sync_extension_pages()
        win.clients_page.set_public_url("https://mcp.souron.space")
        win.workspaces_page.reload()
        _pump(app, 200)

        # 01. Client Permissions Dialog
        perm_dlg = ClientPermissionsDialog(approvals, "cid-chatgpt-771e9fc7", "ChatGPT", parent=win)
        perm_dlg.resize(650, 740)
        perm_dlg.tool_search_edit.setText("git")
        perm_dlg.show()
        _pump(app, 140)
        _save_widget(perm_dlg, OUT_DIR / "01_client_permissions_dialog.png")
        perm_dlg.close()

        # 02. Client Details Dialog (real flow via _show_selected_details + QTimer)
        win.show_page("clients")
        win.clients_page.table.selectRow(0)
        _pump(app, 120)

        def _snap_modal() -> None:
            m = QApplication.activeModalWidget()
            if m is not None:
                _pump(app, 60)
                _save_widget(m, OUT_DIR / "02_client_details_dialog.png")
                m.accept()

        QTimer.singleShot(140, _snap_modal)
        win.clients_page._show_selected_details()
        _pump(app, 100)

        # 03. Clients Unified Inspector
        win.clients_page.table.selectRow(0)
        _pump(app, 120)
        _save_widget(win, OUT_DIR / "03_clients_inspector.png")

        # 04. Connections Recovery & History
        win.show_page("connections")
        win.connections_page.refresh_recovery(
            {
                "enabled": True,
                "state": "degraded",
                "provider": "cloudflare_quick",
                "url": "https://mcp.souron.space/mcp",
                "attempt": 2,
                "max_attempts": 5,
                "next_delay": 30,
                "reason": "http_error",
                "wanted": True,
                "history": [
                    {
                        "ts": time.time() - 95,
                        "provider": "cloudflare_quick",
                        "event": "backoff",
                        "result": "warn",
                        "reason": "timeout",
                    },
                    {
                        "ts": time.time() - 30,
                        "provider": "cloudflare_quick",
                        "event": "degraded",
                        "result": "failed",
                        "reason": "http_error",
                    },
                ],
            }
        )
        win.connections_page.history_collapsible.toggle_btn.setChecked(True)
        _pump(app, 120)
        _save_widget(win, OUT_DIR / "04_connections_recovery_history.png")

        # 05 & 06. Home Chart Periods + Flat Sidebar without Nested Extensions
        for i in range(28):
            win.metrics_registry.record_request(
                "server_info" if i % 4 else "workspace_list_tree",
                22.0 + (i % 7) * 18.0,
                error=(i in (9, 21)),
                client_id="cid-chatgpt-771e9fc7",
            )
        win.show_page("home")
        win.home_page.set_chart_range("15m", emit=False)
        mcp_snap = win.metrics_registry.snapshot(range_key="15m")
        win.home_page.set_hero_status(
            title="Сервер активен",
            dot_color=theme.OK,
            pending=False,
            local_addr="http://127.0.0.1:8000",
            tunnel_line="Cloudflare Quick · Подключено",
            running=True,
        )
        win.home_page.set_endpoint("https://mcp.souron.space/mcp")
        win.home_page.apply_telemetry_state(
            {
                "state": "live",
                "fetched_at": time.time(),
                "snapshot": {
                    "collected_at": time.time(),
                    "system": SystemMetricsSampler().sample(),
                    "mcp": mcp_snap,
                    "clients": {"approved": 2, "active": 1},
                    "tasks": {"running": 0, "queued": 0},
                    "gateway": {"enabled": 0, "connected": 0},
                },
            }
        )
        win._refresh_home_extension_widgets()
        _pump(app, 550)
        _save_widget(win, OUT_DIR / "05_home_chart_periods.png")
        win.sidebar.set_collapsed(False)
        _pump(app, 120)
        _save_widget(win, OUT_DIR / "06_sidebar_without_nested_extensions.png")
        win.sidebar.set_collapsed(True)
        _pump(app, 60)

        # 07. Extension Status Panel (ACP Connector)
        win.show_page("extensions")
        win.extensions_page.collection_tabs.setCurrentIndex(0)
        win.extensions_page.refresh_all()
        if ACP_ZIP.is_file():
            win.extensions_page.select_extension("acp_connector")
        else:
            win.extensions_page.select_extension("docker_manager")
        win.extensions_page.detail_tabs.setCurrentIndex(3)
        _pump(app, 220)
        _save_widget(win, OUT_DIR / "07_extension_status_panel.png")

        # 08. Extensions Catalog
        win.extensions_page.collection_tabs.setCurrentIndex(1)
        if win.extensions_page.catalog_table.rowCount() > 0:
            win.extensions_page.catalog_table.selectRow(0)
        _pump(app, 150)
        _save_widget(win, OUT_DIR / "08_extensions_catalog.png")

        # 09. Docker Manager Permission Tiers
        win.extensions_page.collection_tabs.setCurrentIndex(0)
        win.extensions_page.select_extension("docker_manager")
        win.extensions_page.detail_tabs.setCurrentIndex(2)
        _pump(app, 150)
        _save_widget(win, OUT_DIR / "09_docker_permissions_tiers.png")

        # 10. Browser Automation ExtensionHostPage
        win.extensions_page.select_extension("browser_automation")
        win.extensions_page._open_selected_extension_page()
        _pump(app, 260)
        _save_widget(win, OUT_DIR / "10_browser_automation_ui.png")

        # 11. Workspaces Row Context Menu with ACP Connector item
        win.show_page("workspaces")
        if win.workspaces_page.table.rowCount() > 0:
            win.workspaces_page.table.selectRow(0)
        _pump(app, 150)
        specs = win.workspaces_page._build_row_menu(0)
        menu = AppContextMenu.from_specs(specs, win.workspaces_page)
        menu.ensurePolished()
        menu.adjustSize()
        base_pix = win.grab()
        menu_pix = menu.grab()
        painter = QPainter(base_pix)
        # Render context menu neatly next to row 0 actions column
        table_pos = win.workspaces_page.table.mapTo(win, QPoint(280, 48))
        painter.drawPixmap(table_pos, menu_pix)
        painter.end()
        base_pix.save(str(OUT_DIR / "11_workspaces_acp_context_menu.png"), "PNG")
        menu.close()

        # 12. Workspaces ACP Connector Tab
        if win.workspaces_page.detail_tabs.count() >= 7:
            win.workspaces_page.detail_tabs.setCurrentIndex(6)
        _pump(app, 220)
        _save_widget(win, OUT_DIR / "12_workspaces_acp_tab.png")

        # 13. Tasks ACP Integration View
        win.show_page("tasks")
        if win.tasks_page.collection_tabs.count() >= 2:
            win.tasks_page.collection_tabs.setCurrentIndex(1)
        _pump(app, 220)
        _save_widget(win, OUT_DIR / "13_tasks_or_settings_acp_integration.png")

        win.allow_close()
        win.close()
        win.shutdown_subsystems()
        _pump(app, 80)
        return 0
    finally:
        try:
            lm.shutdown(timeout=2.0)
        except Exception:  # noqa: BLE001
            pass
        for p in reversed(patches):
            p.stop()
        tmp.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
