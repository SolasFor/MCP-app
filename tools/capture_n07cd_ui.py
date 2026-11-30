"""Capture native Qt redesign evidence using only disposable local fixtures."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if sys.platform == "win32":
    os.environ.setdefault("QT_QPA_FONTDIR", str(Path(os.environ["WINDIR"]) / "Fonts"))

from PyQt6.QtGui import QFont, QFontDatabase, QFontMetrics  # noqa: E402
from app.core.logging_manager import configure_logging  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.i18n import LANG_EN, LANG_RU  # noqa: E402
from app.ui.main_window import PAGE_IDS  # noqa: E402
from backend.tasks.models import STATUS_SUCCEEDED, STATUS_FAILED, STATUS_CANCELLED, TaskSpec  # noqa: E402
from backend.tasks.store import TaskStore  # noqa: E402
from backend.gateway.models import UpstreamServerProfile, GatewayServerStatus, UpstreamToolEntry  # noqa: E402
from backend.remote.models import DeviceProfile  # noqa: E402
from backend.workspaces.models import WorkspaceProfile  # noqa: E402
from backend.extensions.models import ExtensionManifest, InstalledExtension  # noqa: E402
from backend.oauth_store import OAuthStore  # noqa: E402
from backend.oauth_execution import ExecutionApprovals  # noqa: E402
from mcp.shared.auth import OAuthClientInformationFull  # noqa: E402
from tests.integration.test_n06b_navigation_simplification import (  # noqa: E402
    N06BNavigationSimplificationTests,
)


def seed_demo(fixture: N06BNavigationSimplificationTests) -> None:
    """Populate real stores under the temporary fixture root, never start services."""
    w, root = fixture.window, fixture.root.resolve()
    for path in (w.gateway_page.store.path, w.devices_page.store.path,
                 w.workspaces_page.store.path, w.extensions_page._store.base_dir,
                 Path(w._oauth_store_path()), fixture.manager.tasks_db_path()):
        assert path.resolve().is_relative_to(root), path
    store = TaskStore(fixture.manager.tasks_db_path())
    for i, (title, status, client) in enumerate((
        ("Project build", STATUS_SUCCEEDED, "Claude"),
        ("File analysis", STATUS_SUCCEEDED, "ChatGPT"),
        ("Run tests", STATUS_SUCCEEDED, "Claude"),
        ("Disk check", STATUS_FAILED, "ChatGPT"),
        ("Export report", STATUS_CANCELLED, "Codex"),
    )):
        task = store.create_running_task(owner_client_id=client, profile="allowlist", title=title,
                                         spec=TaskSpec(kind="windows", command="echo demo", timeout=10),
                                         task_id=f"demo_task_{i}")
        store.mark_finished(task.task_id, status=status, exit_code=0 if status == STATUS_SUCCEEDED else 1)
    url = "https://mcp.example.com/mcp"
    oauth = OAuthStore(w._oauth_store_path(), "https://mcp.example.com", url)
    oauth.bind_owner("capture-fixture-token")
    execution = ExecutionApprovals(oauth)
    for i, name in enumerate(("ChatGPT", "Claude", "Codex", "Test client")):
        cid = f"demo_client_{i}"
        oauth.save_client(OAuthClientInformationFull(client_id=cid, client_name=name,
            client_secret="capture-only-secret-000000", redirect_uris=["https://example.com/cb"],
            grant_types=["authorization_code", "refresh_token"], response_types=["code"]))
        if i < 3:
            oauth.mark_approved(cid)
            execution.set_client_profile(cid, "allowlist" if i == 0 else "safe")
    w.clients_page.set_public_url(url)
    for i, name in enumerate(("GitHub", "Context7", "SolidWorks", "Mathcad", "KOMPAS-3D")):
        sid = f"demo_srv_{i}"
        errors = w.gateway_page.store.upsert(UpstreamServerProfile(server_id=sid, name=name,
            command=sys.executable, enabled=True, autostart=False, approved_by_owner=True))
        assert not errors, errors
    for i, name in enumerate(("Workstation", "Home server", "Engineering PC")):
        w.devices_page.store.upsert(DeviceProfile(device_id=f"demo_device_{i}", name=name,
            host=f"192.0.2.{10+i*10}", username="demo", enabled=False))
    for i, name in enumerate(("MCP App", "Engineering", "Web Project")):
        path = root / f"workspace_{i}"
        path.mkdir()
        (path / "README.md").write_text("Screenshot demo only", encoding="utf-8")
        w.workspaces_page.store.upsert_workspace(WorkspaceProfile(workspace_id=f"demo_ws_{i}",
            name=name, root_path=str(path), language="Python" if i == 0 else ""))
    for i, name in enumerate(("Browser Tools", "CAD Tools", "Engineering Tools")):
        ext_path = root / "extensions" / "installed" / f"demo_ext_{i}"
        ext_path.mkdir(parents=True, exist_ok=True)
        manifest = ExtensionManifest(id=f"demo_ext_{i}", name=name, version="1.0.0",
            api_version="1.0", entrypoint="main.py")
        w.extensions_page._store.upsert(InstalledExtension(manifest=manifest,
            enabled=False, install_dir=str(ext_path), source="zip"))


def populate_view(fixture: N06BNavigationSimplificationTests, page_id: str) -> None:
    w = fixture.window
    if page_id == "clients":
        w.clients_page.set_public_url("https://mcp.example.com/mcp")
        w.clients_page.table.selectRow(0)
    elif page_id == "gateway":
        page = w.gateway_page
        tools = ("search_repositories", "get_file_contents", "list_issues", "create_issue", "create_pull_request")
        page._statuses["demo_srv_0"] = GatewayServerStatus("demo_srv_0", "GitHub", "stdio", "healthy", len(tools))
        page._catalog_by_server["demo_srv_0"] = [UpstreamToolEntry("demo_srv_0__"+t, "demo_srv_0", t, "Demo tool schema", {"type":"object"}) for t in tools]
        page.reload()
        for i in range(page.server_table.rowCount()):
            if "GitHub" in page.server_table.item(i, 0).text():
                page.server_table.selectRow(i)
    elif page_id == "tasks":
        w.tasks_page.reload()
        w.tasks_page.table.selectRow(0)
    elif page_id == "devices":
        w.devices_page.refresh_all()
        w.devices_page.table.selectRow(0)
    elif page_id == "workspaces":
        w.workspaces_page.reload()
        w.workspaces_page.select_workspace("demo_ws_0")
    elif page_id == "extensions":
        w.extensions_page.refresh_all()
        w.extensions_page.installed_table.selectRow(0)
    elif page_id == "security":
        w.security_page.refresh_snapshot_sync()
        w.security_page.clients_table.selectRow(0)
    elif page_id == "logs":
        view = w.logs_page.viewer.log_view
        view.clear_log()
        for i, (source, level, message) in enumerate((
            ("backend", "INFO", "MCP server started"), ("tunnel", "INFO", "Tunnel connected"),
            ("oauth", "INFO", "Client authenticated"), ("backend", "WARNING", "Request timeout"),
            ("tunnel", "INFO", "Recovery successful"), ("security", "ERROR", "Permission denied"),
            ("backend", "INFO", "Health probe completed"),
        )):
            view.append_line(source, message, level=level, stamp=f"12:43:{i:02d}")
        view.flush_now()
        viewer = w.logs_page.viewer
        viewer.text_mode.setChecked(True)
        cursor = view.textCursor()
        cursor.setPosition(view.document().findBlockByNumber(3).position())
        view.setTextCursor(cursor)
        viewer.event_table.selectRow(3)
    elif page_id == "settings":
        w.settings_page.show_category("general")


def main() -> None:
    output = ROOT / "docs" / "screenshots" / "n07cd-parity"
    output.mkdir(parents=True, exist_ok=True)
    tempfile.tempdir = str(ROOT)
    with tempfile.TemporaryDirectory(prefix="n07-demo-logging-") as tmp:
        logger = configure_logging(base_dir=Path(tmp) / "logs", data_root=Path(tmp))
        fixture = N06BNavigationSimplificationTests()
        fixture.setUpClass()
        if sys.platform == "win32":
            for name in ("segoeui.ttf", "segoeuib.ttf", "seguisb.ttf", "consola.ttf"):
                QFontDatabase.addApplicationFont(str(Path(os.environ["WINDIR"]) / "Fonts" / name))
            metrics = QFontMetrics(QFont("Segoe UI"))
            assert metrics.inFont("A") and metrics.inFont(chr(1040)), "capture font missing"
        fixture.setUp()
        try:
            window = fixture.window
            seed_demo(fixture)
            window.show()
            count = 0
            for width, height, size in ((1366, 768, "desktop"), (800, 540, "compact")):
                window.resize(width, height)
                for mode, lang in ((theme.THEME_DARK, LANG_RU), (theme.THEME_LIGHT, LANG_EN)):
                    window.set_theme_mode(mode)
                    window.set_language(lang)
                    for index, page_id in enumerate(PAGE_IDS, 1):
                        window.show_page(page_id)
                        populate_view(fixture, page_id)
                        fixture.app.processEvents()
                        window.toasts.clear_all()
                        fixture.app.processEvents()
                        image = window.grab()
                        assert image.width() >= width and image.height() >= height
                        target = output / f"{index:02d}-{page_id}-{mode}-{size}.png"
                        assert image.save(str(target)), target
                        count += 1
                        if page_id == "logs":
                            viewer = window.logs_page.viewer
                            viewer.text_mode.setChecked(False)
                            viewer.event_table.selectRow(3)
                            fixture.app.processEvents()
                            target = output / f"{index:02d}-logs-table-{mode}-{size}.png"
                            assert window.grab().save(str(target)), target
                            viewer.text_mode.setChecked(True)
            assert count == 44
            print(f"CAPTURE PASS: {count} native Qt screenshots")
        finally:
            fixture.tearDown()
            logger.shutdown()


if __name__ == "__main__":
    main()
