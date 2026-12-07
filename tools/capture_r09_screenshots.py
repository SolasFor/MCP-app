"""Capture native Windows PyQt6 screenshots for Stage R09 (ACP Interaction & Execution)."""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

if os.environ.get("QT_QPA_PLATFORM", "").lower() == "offscreen":
    os.environ.pop("QT_QPA_PLATFORM", None)

from PyQt6.QtCore import QEventLoop  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from app.config import Settings  # noqa: E402
from app.core.logging_manager import LogConfig, configure_logging  # noqa: E402
from app.core.service_manager import ServiceManager  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.components.extension_ui_renderer import ExtensionDeclarativeDialog  # noqa: E402
from app.ui.i18n import LANG_EN, LANG_RU, i18n  # noqa: E402
from app.ui.main_window import MainWindow  # noqa: E402
from backend.oauth_execution import ExecutionApprovals  # noqa: E402
from backend.oauth_store import OAuthClientInformationFull, OAuthStore  # noqa: E402
from backend.workspaces.models import WorkspaceProfile  # noqa: E402

OUT_DIR = ROOT / "docs" / "screenshots" / "r09"
ACP_ZIP = Path(r"D:\Coding\ACP Connector\dist\acp_connector-0.3.0-dev.zip")


def _pump(app: QApplication, ms: int = 120) -> None:
    deadline = time.monotonic() + (ms / 1000.0)
    while time.monotonic() < deadline:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 20)
        time.sleep(0.015)


def _save_widget(widget, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pix = widget.grab()
    pix.save(str(path), "PNG")


def _dismiss_toasts(win: MainWindow, app: QApplication) -> None:
    tm = getattr(win, "toast_manager", None) or getattr(win, "toasts", None)
    clear_fn = getattr(tm, "clear_all", None) if tm is not None else None
    if callable(clear_fn):
        clear_fn()
    else:
        for attr in ("_active", "_popups", "_toasts"):
            items = getattr(tm, attr, None) if tm is not None else None
            if isinstance(items, (list, dict)):
                seq = items.values() if isinstance(items, dict) else items
                for p in list(seq):
                    if hasattr(p, "close"):
                        p.close()
    _pump(app, 60)


def _seed_clients(oauth_path: Path, approvals: ExecutionApprovals) -> None:
    store = OAuthStore(oauth_path, "https://mcp.souron.space", "https://mcp.souron.space/mcp")
    store.save_client(
        OAuthClientInformationFull(
            client_id="cid-chatgpt-r09",
            client_name="ChatGPT",
            redirect_uris=["https://chatgpt.com/aip/callback"],
        )
    )
    store.save_client(
        OAuthClientInformationFull(
            client_id="cid-cursor-r09",
            client_name="Cursor",
            redirect_uris=["http://127.0.0.1:43120/callback"],
        )
    )
    store.mark_approved("cid-chatgpt-r09")
    store.mark_approved("cid-cursor-r09")
    approvals.set_client_profile("cid-chatgpt-r09", "allowlist")
    approvals.set_client_profile("cid-cursor-r09", "safe")


def _refresh_acp_hub(win: MainWindow, app: QApplication) -> None:
    host = win._ext_host_pages.get("ext:acp_connector:acp_hub")
    if host is not None:
        host.refresh_now()
    _pump(app, 220)


def _capture_modal(
    win: MainWindow,
    app: QApplication,
    mgr,
    action_id: str,
    payload: dict,
    out_path: Path,
    *,
    locale: str = "ru",
    theme_mode: str = "dark",
) -> None:
    res = mgr.invoke_ui_action(
        "acp_connector",
        "acp_hub",
        action_id,
        payload,
        locale=locale,
        theme_mode=theme_mode,
    )
    spec = res.get("dialog")
    if not isinstance(spec, dict):
        raise RuntimeError(f"Action {action_id!r} did not return a dialog spec: {res!r}")

    def _invoker(child_action: str, child_payload: dict, confirmed: bool) -> dict:
        return mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            child_action,
            child_payload,
            locale=locale,
            theme_mode=theme_mode,
            confirmed=confirmed,
        )

    dlg = ExtensionDeclarativeDialog(spec, action_invoker=_invoker, parent=win)
    dlg.resize(620, max(560, min(680, dlg.sizeHint().height() + 24)))
    dlg.show()
    _pump(app, 220)
    _save_widget(dlg, out_path)
    dlg.close()
    _pump(app, 60)


def main() -> int:
    if not ACP_ZIP.is_file():
        raise SystemExit(f"Built ACP Connector ZIP not found: {ACP_ZIP}")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    app = QApplication.instance() or QApplication(sys.argv)

    tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    root = Path(tmp.name)
    settings_path = root / "settings.json"
    oauth_path = root / "oauth" / "connections.sqlite3"
    logs_dir = root / "logs"

    lm = configure_logging(
        base_dir=logs_dir,
        config=LogConfig(enabled=True, level="INFO"),
        data_root=root,
    )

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

    win: MainWindow | None = None
    try:
        i18n.set_language(LANG_RU)
        settings = Settings(default_access_profile="allowlist", activity_chart_range="15m")
        theme.apply(app, theme.THEME_DARK)

        mgr_svc = ServiceManager(settings)
        win = MainWindow(mgr_svc, settings, tray_available=False)
        win.resize(1240, 780)
        win.show()
        _pump(app, 140)

        store = OAuthStore(oauth_path, "https://mcp.souron.space", "https://mcp.souron.space/mcp")
        approvals = ExecutionApprovals(store, default_profile="allowlist")
        _seed_clients(oauth_path, approvals)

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

        ext_mgr = win.extensions_page.manager
        ext_mgr.install_official("system_monitor", enable_after_install=True)
        prev = ext_mgr.inspect_zip(ACP_ZIP)
        ext_mgr.install_zip(
            ACP_ZIP,
            expected_sha256=prev.package_sha256,
            owner_confirmed=True,
            enable_after_install=True,
        )
        ext_mgr.set_client_access("acp_connector", ["cid-chatgpt-r09"])
        ext_mgr.set_service_provider_approved("acp_connector", "workspace_agent_provider", True)

        # Explicitly approve ONLY ws-mcp-app in ACP while leaving ws-acp-conn unapproved
        # (proves Workspace registration does NOT grant ACP directory execution approval).
        ext_mgr.invoke_ui_action(
            "acp_connector",
            "acp_workspace_tab",
            "approve_workspace_project",
            {"workspace_id": "ws-mcp-app", "name": "MCP App", "root_path": str(ROOT)},
            locale="ru",
            theme_mode="dark",
            confirmed=True,
        )

        win.extensions_page.refresh_all()
        win.sync_extension_pages()
        win.workspaces_page.reload()
        _pump(app, 240)

        # Open ACP Hub standalone page
        win.sidebar.set_collapsed(False)
        win.show_page("ext:acp_connector:acp_hub")
        _refresh_acp_hub(win, app)

        # 01. ACP Hub RU Dark
        _save_widget(win, OUT_DIR / "01_acp_hub_ru_dark.png")

        # 02. ACP Hub RU Light
        win.set_theme_mode(theme.THEME_LIGHT)
        _refresh_acp_hub(win, app)
        _save_widget(win, OUT_DIR / "02_acp_hub_ru_light.png")

        # 03. ACP Hub EN Dark
        win.set_theme_mode(theme.THEME_DARK)
        win.set_language(LANG_EN)
        _dismiss_toasts(win, app)
        _refresh_acp_hub(win, app)
        _save_widget(win, OUT_DIR / "03_acp_hub_en_dark.png")

        # 04. Compact 800x540 RU Dark
        win.set_language(LANG_RU)
        win.sidebar.set_collapsed(True)
        win.resize(800, 540)
        _dismiss_toasts(win, app)
        _refresh_acp_hub(win, app)
        _save_widget(win, OUT_DIR / "04_acp_hub_compact_800x540.png")

        # Restore 1240x780 for session turns + remote observation
        win.resize(1240, 780)
        win.sidebar.set_collapsed(False)
        _pump(app, 100)

        # Dispatch two owner turns (Plan / mock fixture) to keep one clean local session
        ext_mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            "dispatch_owner_task",
            {
                "agent": "mock",
                "project_id": "",
                "execution_mode": "plan_only",
                "prompt": "Проверь структуру шлюза R09 и перечисли доступные режимы.",
            },
            locale="ru",
            theme_mode="dark",
        )
        _pump(app, 300)
        ext_mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            "dispatch_owner_task",
            {
                "agent": "mock",
                "project_id": "",
                "execution_mode": "plan_only",
                "prompt": "Сформируй краткий чек-лист независимой приёмки.",
            },
            locale="ru",
            theme_mode="dark",
        )
        _pump(app, 300)

        # Remote OAuth client creates a separate scoped session -> appears only as redacted obs_*
        s_remote = ext_mgr.call_tool(
            "acp_connector",
            "acp_create_session",
            {"agent": "mock", "execution_mode": "plan_only", "title": "ChatGPT Architecture"},
            client_id="cid-chatgpt-r09",
            client_profile="allowlist",
        )["result"]
        rsid = s_remote["session_id"]
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            rinfo = ext_mgr.call_tool(
                "acp_connector",
                "acp_session_info",
                {"session_id": rsid},
                client_id="cid-chatgpt-r09",
                client_profile="allowlist",
            )["result"]
            if rinfo.get("state") == "ready":
                break
            time.sleep(0.05)
        rtask = ext_mgr.call_tool(
            "acp_connector",
            "acp_submit_task",
            {"session_id": rsid, "prompt": "HIDDEN_CHATGPT_PROMPT_DO_NOT_LEAK"},
            client_id="cid-chatgpt-r09",
            client_profile="allowlist",
        )["result"]
        _pump(app, 320)
        ext_mgr.call_tool(
            "acp_connector",
            "acp_task_result",
            {"session_id": rsid, "task_id": rtask["task_id"]},
            client_id="cid-chatgpt-r09",
            client_profile="allowlist",
        )

        # 05. Active owner turns + redacted remote obs_* session
        _dismiss_toasts(win, app)
        _refresh_acp_hub(win, app)
        _save_widget(win, OUT_DIR / "05_acp_session_turns_and_remote_obs.png")

        # 06. OpenCode provider modal
        _capture_modal(
            win,
            app,
            ext_mgr,
            "open_provider_modal",
            {"provider": "opencode"},
            OUT_DIR / "06_acp_provider_opencode_modal.png",
        )

        # 07. ACP Settings modal
        _capture_modal(
            win,
            app,
            ext_mgr,
            "open_settings_modal",
            {},
            OUT_DIR / "07_acp_settings_modal.png",
        )

        # 08. Capabilities & Audit modal
        _capture_modal(
            win,
            app,
            ext_mgr,
            "open_capabilities_audit_modal",
            {},
            OUT_DIR / "08_acp_capabilities_audit_modal.png",
        )

        # 09. Settings -> ACP Connector inline render
        win.show_page("settings")
        win.settings_page.show_category("ext:acp_connector:acp_settings")
        _dismiss_toasts(win, app)
        _pump(app, 240)
        _save_widget(win, OUT_DIR / "09_settings_page_acp_inline.png")

        # 10. Workspaces -> Агенты (ACP) tab on unapproved ws-acp-conn (explicit separation)
        win.show_page("workspaces")
        ws_tbl = win.workspaces_page.table
        if ws_tbl.rowCount() > 0:
            target_row = 0
            for r in range(ws_tbl.rowCount()):
                item = ws_tbl.item(r, 0)
                if item is not None and "ACP Connector" in item.text():
                    target_row = r
                    break
            ws_tbl.selectRow(target_row)
        _pump(app, 180)
        tabs = win.workspaces_page.detail_tabs
        for idx in range(tabs.count()):
            if "ACP" in tabs.tabText(idx) or "Агент" in tabs.tabText(idx):
                tabs.setCurrentIndex(idx)
                break
        _pump(app, 240)
        _save_widget(win, OUT_DIR / "10_workspaces_acp_separation.png")

        return 0
    finally:
        if win is not None:
            try:
                win.extensions_page.manager.shutdown_all()
            except Exception:  # noqa: BLE001
                pass
            win.allow_close()
            win.close()
            win.shutdown_subsystems()
            _pump(app, 80)
        try:
            lm.shutdown(timeout=2.0)
        except Exception:  # noqa: BLE001
            pass
        for p in reversed(patches):
            p.stop()
        tmp.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
