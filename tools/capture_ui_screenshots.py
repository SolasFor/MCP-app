"""Render real Windows screenshots (Dark & Light) and verify DPI/viewport geometry."""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtGui import QGuiApplication  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from app.config import Settings  # noqa: E402
from app.core.service_manager import ServiceManager  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.i18n import LANG_EN, LANG_RU, i18n  # noqa: E402
from app.ui.components.extension_ui_renderer import HomeExtensionWidgetCard  # noqa: E402
from app.ui.main_window import PAGE_IDS, MainWindow  # noqa: E402


def verify_layout_geometry(scale: str = "1.0") -> dict[str, str]:
    """Instantiate MainWindow under the active Qt scale factor and validate widget rects."""
    os.environ["QT_SCALE_FACTOR"] = scale
    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    app = QApplication.instance() or QApplication([])
    with tempfile.TemporaryDirectory() as tmp:
        data_dir = Path(tmp)
        with patch("app.paths.user_data_dir", return_value=data_dir), patch(
            "app.core.service_manager.user_data_dir", return_value=data_dir
        ), patch("app.core.domain_state.user_data_dir", return_value=data_dir), patch(
            "app.config.user_data_dir", return_value=data_dir
        ), patch("app.ui.theme.user_data_dir", return_value=data_dir, create=True), patch(
            "app.ui.main_window.default_store_path", return_value=data_dir / "oauth" / "state.sqlite3"
        ):
            i18n.set_language(LANG_RU)
            settings = Settings()
            theme.apply(app, theme.THEME_DARK)
            mgr = ServiceManager(settings)
            win = MainWindow(mgr, settings, tray_available=False)
            for width, height in ((800, 540), (960, 640), (1440, 900)):
                win.resize(width, height)
                win.show()
                app.processEvents()
                for pid in PAGE_IDS:
                    win.show_page(pid)
                    app.processEvents()
                    assert win.sidebar.width() > 0, f"sidebar width invalid on {pid}"
                    assert win._stack.width() > 300, f"stack clipped on {pid} at {width}x{height} scale={scale}"
                    assert win.home_page.toggle_btn.sizeHint().width() > 0
            win.allow_close()
            win.close()
    return {"scale": scale, "status": "OK"}


def capture_screenshots(out_dir: Path) -> list[Path]:
    """Capture Dark & Light screenshots in docs/screenshots using an isolated temp dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    app = QApplication.instance() or QApplication([])
    saved: list[Path] = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        data_dir = Path(tmp)
        with patch("app.paths.user_data_dir", return_value=data_dir), patch(
            "app.core.service_manager.user_data_dir", return_value=data_dir
        ), patch("app.core.domain_state.user_data_dir", return_value=data_dir), patch(
            "app.config.user_data_dir", return_value=data_dir
        ), patch("app.ui.main_window.default_store_path", return_value=data_dir / "oauth" / "state.sqlite3"), patch(
            "backend.oauth_store.default_store_path", return_value=data_dir / "oauth" / "state.sqlite3"
        ), patch(
            "app.ui.pages.clients_page.default_store_path", return_value=data_dir / "oauth" / "state.sqlite3"
        ):
            i18n.set_language(LANG_RU)
            settings = Settings()
            theme.apply(app, theme.THEME_DARK)
            mgr = ServiceManager(settings)
            mgr._quick_url = "https://mcp-preview.trycloudflare.com/mcp"
            win = MainWindow(mgr, settings, tray_available=False)
            win.resize(960, 640)
            win.show()
            app.processEvents()

            # Sample redacted logs for logs screenshot
            win.logs_page.viewer.log_view.append_line("app", "✔ MCP-app v1.0.2 UI initialized")
            win.logs_page.viewer.log_view.append_line("server", "Uvicorn running on http://127.0.0.1:8000")
            win.logs_page.viewer.log_view.append_line("tunnel", f"Connected token={mgr.token}")
            win.logs_page.viewer.log_view.append_line("tunnel", "WRN edge reconnect in 2s")
            win.logs_page.viewer.log_view.flush_now()

            # Seed a sample OAuth client in isolated temp dir for ClientsPage screenshot
            try:
                from mcp.shared.auth import OAuthClientInformationFull

                win.clients_page.set_public_url(mgr.public_url or "https://mcp-preview.trycloudflare.com/mcp")
                if win.clients_page._store is not None and win.clients_page._execution is not None:
                    win.clients_page._store.save_client(
                        OAuthClientInformationFull(
                            client_id="demo-claude-client",
                            client_secret="s" * 24,
                            client_name="Claude Code",
                            redirect_uris=["http://127.0.0.1/cb"],
                            grant_types=["authorization_code", "refresh_token"],
                            response_types=["code"],
                        )
                    )
                    win.clients_page._store.mark_approved("demo-claude-client")
                    win.clients_page._execution.set_client_profile("demo-claude-client", "allowlist")
                    win.clients_page._store.save_client(
                        OAuthClientInformationFull(
                            client_id="demo-chatgpt-client",
                            client_secret="s" * 24,
                            client_name="ChatGPT",
                            redirect_uris=["https://chatgpt.com/aip/callback"],
                            grant_types=["authorization_code", "refresh_token"],
                            response_types=["code"],
                        )
                    )
                    win.clients_page._store.mark_approved("demo-chatgpt-client")
                    win.clients_page._execution.set_client_profile("demo-chatgpt-client", "safe")
            except Exception:
                pass

            # 1. Home Dark (RU)
            win.set_theme_mode(theme.THEME_DARK)
            win.set_language(LANG_RU)
            win.show_page("home")
            win.toasts.clear_all()
            app.processEvents()
            p1 = out_dir / "home-dark.png"
            win.grab().save(str(p1))
            saved.append(p1)

            # 2. Home Light (RU)
            win.set_theme_mode(theme.THEME_LIGHT)
            win.show_page("home")
            win.toasts.clear_all()
            app.processEvents()
            p2 = out_dir / "home-light.png"
            win.grab().save(str(p2))
            saved.append(p2)

            # 3. Connections Dark (EN)
            win.set_theme_mode(theme.THEME_DARK)
            win.set_language(LANG_EN)
            win.show_page("connections")
            win.toasts.clear_all()
            app.processEvents()
            p3 = out_dir / "connections-dark.png"
            win.grab().save(str(p3))
            saved.append(p3)

            # 4. Logs Light (RU) + Audit Dark (RU)
            win.set_theme_mode(theme.THEME_LIGHT)
            win.set_language(LANG_RU)
            win.show_page("logs")
            win.logs_page.tabs.setCurrentIndex(0)
            win.toasts.clear_all()
            app.processEvents()
            p4 = out_dir / "logs-light.png"
            win.grab().save(str(p4))
            saved.append(p4)

            win.set_theme_mode(theme.THEME_DARK)
            win.show_page("logs")
            win.logs_page.tabs.setCurrentIndex(1)
            win.logs_page.refresh_audit()
            win.toasts.clear_all()
            app.processEvents()
            p4_audit = out_dir / "logs-audit-dark.png"
            win.grab().save(str(p4_audit))
            saved.append(p4_audit)
            win.logs_page.tabs.setCurrentIndex(0)

            # 5. Security Dark (RU) - Default access profile & Computer Use ToggleSwitches
            win.set_theme_mode(theme.THEME_DARK)
            win.set_language(LANG_RU)
            win.show_page("security")
            win.toasts.clear_all()
            app.processEvents()
            p5 = out_dir / "security-dark.png"
            win.grab().save(str(p5))
            saved.append(p5)

            # 6. Security Light (RU) - Light theme verification of disabled toggles
            win.set_theme_mode(theme.THEME_LIGHT)
            win.show_page("security")
            win.toasts.clear_all()
            app.processEvents()
            p5_light = out_dir / "security-light.png"
            win.grab().save(str(p5_light))
            saved.append(p5_light)

            # 7. Settings Dark & Light (RU) - Appearance, Updates, Backups, Persistent Logging
            win.set_theme_mode(theme.THEME_DARK)
            win.show_page("settings")
            win.toasts.clear_all()
            app.processEvents()
            p6 = out_dir / "settings-dark.png"
            win.grab().save(str(p6))
            saved.append(p6)

            win.set_theme_mode(theme.THEME_LIGHT)
            win.show_page("settings")
            win.toasts.clear_all()
            app.processEvents()
            p6_light = out_dir / "settings-light.png"
            win.grab().save(str(p6_light))
            saved.append(p6_light)

            win.set_theme_mode(theme.THEME_DARK)
            win.show_page("settings")
            from PyQt6.QtWidgets import QScrollArea

            area = win.settings_page.findChild(QScrollArea)
            if area is not None:
                area.ensureWidgetVisible(win.settings_page.backup_create_btn, 0, 140)
            win.toasts.clear_all()
            app.processEvents()
            p6_upd = out_dir / "settings-updates-dark.png"
            win.grab().save(str(p6_upd))
            saved.append(p6_upd)

            # 8. AI Clients Dark & Light (RU) - inline scenario combo & context menu button
            win.set_theme_mode(theme.THEME_DARK)
            win.set_language(LANG_RU)
            win.show_page("clients")
            win.clients_page.reload()
            win.toasts.clear_all()
            app.processEvents()
            p7 = out_dir / "clients-dark.png"
            win.grab().save(str(p7))
            saved.append(p7)

            win.set_theme_mode(theme.THEME_LIGHT)
            win.show_page("clients")
            win.clients_page.reload()
            win.toasts.clear_all()
            app.processEvents()
            p8 = out_dir / "clients-light.png"
            win.grab().save(str(p8))
            saved.append(p8)

            # 9. Tasks Dark (RU)
            win.set_theme_mode(theme.THEME_DARK)
            win.show_page("tasks")
            win.tasks_page.collection_tabs.setCurrentIndex(0)
            win.toasts.clear_all()
            app.processEvents()
            p9 = out_dir / "tasks-dark.png"
            win.grab().save(str(p9))
            saved.append(p9)

            # 10. Gateway Add Wizard Dark (RU)
            from app.ui.gateway_add_wizard import AddMcpServerWizard

            wiz = AddMcpServerWizard(win.gateway_page.store, parent=win)
            wiz.resize(760, 560)
            wiz.show()
            app.processEvents()
            p10 = out_dir / "gateway-wizard-dark.png"
            wiz.grab().save(str(p10))
            saved.append(p10)
            wiz.close()

            # 11. Workspaces (with integrated linked & unlinked servers) Dark & Light at 1366x768
            try:
                from backend.servers.models import ReadinessConfig, ServerProfile
                from backend.workspaces.models import WorkspacePermissions, WorkspaceProfile

                sample_dir = data_dir / "sample_repo"
                (sample_dir / "src").mkdir(parents=True, exist_ok=True)
                (sample_dir / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
                win.workspaces_page.server_store.upsert_profile(
                    ServerProfile(
                        name="sample_api",
                        display_name="Sample API",
                        template="python_fastapi",
                        argv=(sys.executable, "-m", "http.server", "8081"),
                        cwd=str(sample_dir),
                        host="127.0.0.1",
                        port=8081,
                        readiness=ReadinessConfig(kind="http", host="127.0.0.1", port=8081),
                    )
                )
                win.workspaces_page.server_store.upsert_profile(
                    ServerProfile(
                        name="standalone_redis",
                        display_name="Standalone Worker",
                        argv=(sys.executable, "-m", "http.server", "8082"),
                        cwd=str(data_dir),
                        host="127.0.0.1",
                        port=8082,
                    )
                )
                win.workspaces_page.store.upsert_workspace(
                    WorkspaceProfile(
                        workspace_id="mcp_demo",
                        name="MCP Demo Project",
                        root_path=str(sample_dir),
                        language="python",
                        commands={"test": f'"{sys.executable}" -m unittest'},
                        linked_servers=("sample_api",),
                        permissions=WorkspacePermissions(read=True, write=True, delete=False, execute=True, git=True),
                    )
                )
            except Exception:
                pass
            win.resize(1366, 768)
            win.set_theme_mode(theme.THEME_DARK)
            win.set_language(LANG_RU)
            win.show_page("workspaces")
            win.workspaces_page.detail_tabs.setCurrentIndex(2)
            win.toasts.clear_all()
            app.processEvents()
            p11 = out_dir / "workspaces-dark.png"
            win.grab().save(str(p11))
            saved.append(p11)

            win.set_theme_mode(theme.THEME_LIGHT)
            win.show_page("workspaces")
            win.toasts.clear_all()
            app.processEvents()
            p12 = out_dir / "workspaces-light.png"
            win.grab().save(str(p12))
            saved.append(p12)

            # 12. Devices (SSH / SFTP) Dark & Light at 1366x768 + SSH Onboarding Wizard Dark & Light
            try:
                import base64
                import hashlib

                from app.ui.ssh_device_wizard import SSHDeviceWizardDialog
                from backend.remote.host_keys import ApprovedHostKey, compute_host_key_sha256
                from backend.remote.models import DevicePermissions, DeviceProfile

                dummy_ed_pub = (
                    b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 "
                    + hashlib.sha256(b"mcp-app-demo-host-key").digest()
                )
                dummy_b64 = base64.b64encode(dummy_ed_pub).decode("ascii")
                dummy_sha = "SHA256:" + base64.b64encode(hashlib.sha256(dummy_ed_pub).digest()).decode("ascii").rstrip("=")
                win.devices_page.store.upsert(
                    DeviceProfile(
                        device_id="prod_linux_01",
                        name="Linux Build Node",
                        host="192.0.2.10",
                        port=22,
                        username="deploy",
                        group="linux-pool",
                        auth_method="key",
                        key_path="~/.ssh/id_ed25519_mcp",
                        pinned_host_key_algorithm="ssh-ed25519",
                        pinned_host_key_sha256=dummy_sha,
                        pinned_host_key_base64=dummy_b64,
                        detected_os="linux",
                        detected_capabilities=("ssh_exec", "sftp"),
                        permissions=DevicePermissions(execute=True, sftp_read=True, metrics=True),
                        allow_oauth_clients=True,
                        min_profile="allowlist",
                    )
                )
                win.devices_page.store.upsert(
                    DeviceProfile(
                        device_id="win_office_ws",
                        name="Windows Workstation",
                        host="192.0.2.25",
                        port=2222,
                        username="opsadmin",
                        group="windows-lan",
                        auth_method="agent",
                        pinned_host_key_algorithm="ssh-ed25519",
                        pinned_host_key_sha256=dummy_sha,
                        pinned_host_key_base64=dummy_b64,
                        detected_os="windows",
                        detected_capabilities=("ssh_exec", "sftp"),
                        permissions=DevicePermissions(),
                        allow_oauth_clients=False,
                    )
                )
                win.set_theme_mode(theme.THEME_DARK)
                win.set_language(LANG_RU)
                win.show_page("devices")
                win.devices_page.refresh_all()
                win.devices_page.table.selectRow(0)
                win.devices_page.output_view.setPlainText(
                    "Device: prod_linux_01 (192.0.2.10:22)\n"
                    f"Host Key (RejectPolicy pin): ssh-ed25519 {dummy_sha}\n"
                    "OS: linux | Capabilities: ssh_exec, sftp"
                )
                win.toasts.clear_all()
                app.processEvents()
                p_dev_d = out_dir / "devices-dark.png"
                win.grab().save(str(p_dev_d))
                saved.append(p_dev_d)

                win.set_theme_mode(theme.THEME_LIGHT)
                win.devices_page.refresh_all()
                win.toasts.clear_all()
                app.processEvents()
                p_dev_l = out_dir / "devices-light.png"
                win.grab().save(str(p_dev_l))
                saved.append(p_dev_l)

                ssh_wiz = SSHDeviceWizardDialog(win.devices_page.store, parent=win)
                ssh_wiz.id_edit.setText("edge_node_02")
                ssh_wiz.name_edit.setText("Edge Node 02")
                ssh_wiz.host_edit.setText("192.0.2.42")
                ssh_wiz.port_spin.setValue(22)
                ssh_wiz.user_edit.setText("opsuser")
                ssh_wiz._approved_host_key = ApprovedHostKey(
                    host="192.0.2.42",
                    port=22,
                    key_algorithm="ssh-ed25519",
                    fingerprint_sha256=dummy_sha,
                    public_key_base64=dummy_b64,
                    verified_at=1.0,
                )
                ssh_wiz._auth_ok = True
                ssh_wiz._set_step(4)
                ssh_wiz.resize(760, 560)
                win.set_theme_mode(theme.THEME_DARK)
                ssh_wiz.show()
                app.processEvents()
                p_sw_d = out_dir / "ssh-wizard-dark.png"
                ssh_wiz.grab().save(str(p_sw_d))
                saved.append(p_sw_d)

                win.set_theme_mode(theme.THEME_LIGHT)
                ssh_wiz.retranslate()
                app.processEvents()
                p_sw_l = out_dir / "ssh-wizard-light.png"
                ssh_wiz.grab().save(str(p_sw_l))
                saved.append(p_sw_l)
                ssh_wiz.close()
                _ = compute_host_key_sha256
            except Exception:
                pass

            # 12. Workspace Addition Wizard Dark & Light (RU) with static discovery preview
            try:
                from app.ui.workspace_wizard import WorkspaceWizardDialog
                from backend.workspaces.discovery import analyze_workspace_directory

                wiz_sample = data_dir / "sample_next_repo"
                wiz_sample.mkdir(parents=True, exist_ok=True)
                (wiz_sample / "tsconfig.json").write_text("{}", encoding="utf-8")
                (wiz_sample / "package.json").write_text(
                    '{"name": "demo-next", "dependencies": {"next": "15.0.0"}, '
                    '"scripts": {"dev": "next dev -p 3000", "build": "next build"}}',
                    encoding="utf-8",
                )
                ws_wiz = WorkspaceWizardDialog(
                    win.workspaces_page.store,
                    win.workspaces_page.server_store,
                    win.workspaces_page.coordinator,
                    parent=win,
                )
                ws_wiz.path_edit.setText(str(wiz_sample))
                ws_wiz._apply_discovery_result(analyze_workspace_directory(wiz_sample))
                ws_wiz._set_step(3)
                ws_wiz.resize(760, 560)
                win.set_theme_mode(theme.THEME_DARK)
                ws_wiz.show()
                app.processEvents()
                p13 = out_dir / "workspace-wizard-dark.png"
                ws_wiz.grab().save(str(p13))
                saved.append(p13)

                win.set_theme_mode(theme.THEME_LIGHT)
                ws_wiz.retranslate()
                app.processEvents()
                p14 = out_dir / "workspace-wizard-light.png"
                ws_wiz.grab().save(str(p14))
                saved.append(p14)
                ws_wiz.close()
            except Exception:
                pass

            win.allow_close()
            win.close()

    # 11. OAuth Consent browser pages (Dark RU + Light EN) rendered via Playwright if available
    try:
        import time

        from mcp.server.auth.provider import AuthorizationParams
        from mcp.shared.auth import OAuthClientInformationFull
        from playwright.sync_api import sync_playwright

        from backend.oauth_provider import LocalConsentOAuthProvider, PendingConsent

        prov_ru = LocalConsentOAuthProvider(
            "https://mcp.example.com",
            "https://mcp.example.com/mcp",
            "preview-secret",
            default_profile="allowlist",
        )
        pending_ru = PendingConsent(
            client=OAuthClientInformationFull(
                client_id="cid-1",
                client_name="ChatGPT",
                redirect_uris=["https://chatgpt.com/aip/callback"],
            ),
            params=AuthorizationParams(
                state="st-1",
                scopes=["mcp:read", "mcp:exec"],
                code_challenge="cc",
                redirect_uri="https://chatgpt.com/aip/callback",
                redirect_uri_provided_explicitly=True,
            ),
            expires_at=time.time() + 300,
        )
        html_ru = prov_ru._consent_form_html(pending_ru, "preview-req-1", lang="ru")

        prov_en = LocalConsentOAuthProvider(
            "https://mcp.example.com",
            "https://mcp.example.com/mcp",
            "preview-secret",
            default_profile="full",
        )
        pending_en = PendingConsent(
            client=OAuthClientInformationFull(
                client_id="cid-2",
                client_name="Claude Code",
                redirect_uris=["http://127.0.0.1:4567/callback"],
            ),
            params=AuthorizationParams(
                state="st-2",
                scopes=["mcp:read", "mcp:exec"],
                code_challenge="cc",
                redirect_uri="http://127.0.0.1:4567/callback",
                redirect_uri_provided_explicitly=True,
            ),
            expires_at=time.time() + 300,
        )
        html_en = prov_en._consent_form_html(pending_en, "preview-req-2", lang="en")

        with sync_playwright() as pw:
            br = pw.chromium.launch(headless=True)
            try:
                for scheme, html_doc, fname in (
                    ("dark", html_ru, "oauth-consent-dark-ru.png"),
                    ("light", html_en, "oauth-consent-light-en.png"),
                ):
                    ctx = br.new_context(viewport={"width": 640, "height": 820}, color_scheme=scheme)
                    pg = ctx.new_page()
                    pg.set_content(html_doc, wait_until="load")
                    out_p = out_dir / fname
                    pg.screenshot(path=str(out_p), full_page=True)
                    saved.append(out_p)
                    ctx.close()
            finally:
                br.close()
    except Exception as exc:
        print(f"Skipping OAuth Playwright screenshots: {exc}")

    return saved


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dpi-worker", default="", help="Internal worker scale factor")
    parser.add_argument("--e-cycle", action="store_true", help="Capture E01-E08 screenshots in docs/screenshots/e_cycle")
    parser.add_argument("--out", default=str(ROOT / "docs" / "screenshots"))
    args = parser.parse_args()

    if args.dpi_worker:
        res = verify_layout_geometry(args.dpi_worker)
        print(f"DPI check scale={res['scale']}: {res['status']}")
        return 0

    for scale in ("1.0", "1.25", "1.5", "1.75", "2.0"):
        env = dict(os.environ)
        env["QT_SCALE_FACTOR"] = scale
        subprocess.run(
            [sys.executable, str(__file__), "--dpi-worker", scale],
            check=True,
            env=env,
        )

    files: list[Path]
    if args.e_cycle:
        files = capture_e_cycle_screenshots(Path(args.out) if args.out != str(ROOT / "docs" / "screenshots") else ROOT / "docs" / "screenshots" / "e_cycle")
    else:
        files = capture_screenshots(Path(args.out))
    for path in files:
        print(f"Saved {path} ({path.stat().st_size} bytes)")
    return 0


def _spin_until(app: QApplication, predicate, *, timeout: float = 12.0) -> None:
    import time

    from PyQt6.QtCore import QEventLoop

    end = time.monotonic() + timeout
    while time.monotonic() < end:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 25)
        if predicate():
            return
        time.sleep(0.03)


def capture_e_cycle_screenshots(out_dir: Path) -> list[Path]:
    """Capture E01–E06 native Qt screenshots (RU/EN, Dark/Light, compact, Sidebar popup & SDK 1.4 pages)."""
    import time
    from PyQt6.QtCore import QEventLoop

    out_dir.mkdir(parents=True, exist_ok=True)
    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    app = QApplication.instance() or QApplication([])
    saved: list[Path] = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        data_dir = Path(tmp)
        with patch("app.paths.user_data_dir", return_value=data_dir), patch(
            "app.core.service_manager.user_data_dir", return_value=data_dir
        ), patch("app.core.domain_state.user_data_dir", return_value=data_dir), patch(
            "app.config.user_data_dir", return_value=data_dir
        ), patch("app.ui.main_window.default_store_path", return_value=data_dir / "oauth" / "state.sqlite3"), patch(
            "backend.oauth_store.default_store_path", return_value=data_dir / "oauth" / "state.sqlite3"
        ), patch(
            "app.ui.pages.clients_page.default_store_path", return_value=data_dir / "oauth" / "state.sqlite3"
        ), patch(
            "app.ui.pages.extensions_page.user_data_dir", return_value=data_dir
        ):
            i18n.set_language(LANG_RU)
            settings = Settings()
            theme.apply(app, theme.THEME_DARK)
            mgr = ServiceManager(settings)
            mgr._quick_url = "https://mcp-preview.trycloudflare.com/mcp"
            win = MainWindow(mgr, settings, tray_available=False)
            ext_mgr = win.extensions_page.manager

            # Install official SDK 1.4 extensions + ACP Connector 0.3.0-dev package if present
            ext_mgr.install_official("system_monitor", enable_after_install=True)
            ext_mgr.install_official("browser_automation", enable_after_install=True)
            ext_mgr.install_official("docker_manager", enable_after_install=True)
            acp_root = ROOT.parent / "ACP Connector" / "dist"
            acp_zips = sorted(acp_root.glob("acp_connector-*.zip"))
            if acp_zips:
                from backend.extensions.packaging import file_sha256

                acp_zip = acp_zips[-1]
                ext_mgr.install_zip(
                    acp_zip,
                    expected_sha256=file_sha256(acp_zip),
                    owner_confirmed=True,
                    enable_after_install=True,
                )
            win.extensions_page.refresh_all()
            win.sync_extension_pages()

            win.resize(960, 640)
            win.show()
            app.processEvents()

            # Sample telemetry on HomePage so N08 is clearly shown
            buckets = [1.0 + (i % 5) * 0.4 for i in range(36)]
            error_buckets = [0.0] * 34 + [1.0, 0.0]
            win.home_page.apply_telemetry_state({
                "state": "ready",
                "metrics": {
                    "cpu_percent": 18.4,
                    "ram_percent": 52.1,
                    "uptime_seconds": 3725,
                    "requests_total": 148,
                    "errors_total": 2,
                    "latency_p95_ms": 14.2,
                },
                "buckets": buckets,
                "error_buckets": error_buckets,
                "subsystems": {
                    "mcp_server": {"state": "running", "detail": "Loopback :8000"},
                    "tunnel": {"state": "running", "detail": "Cloudflare Quick"},
                    "gateway": {"state": "running", "detail": "3 servers · 12 tools"},
                    "clients": {"state": "running", "detail": "2 approved · 1 active"},
                    "oauth": {"state": "ok", "detail": "RS256 · active"},
                    "tasks": {"state": "running", "detail": "14 done · 0 failed"},
                },
            })

            def snap(page_id: str, fname: str, *, w: int = 960, h: int = 640, wait_host: bool = False) -> None:
                win.resize(w, h)
                win.show_page(page_id)
                if wait_host and page_id in win._ext_host_pages:
                    hp = win._ext_host_pages[page_id]
                    _spin_until(app, lambda: hp._loaded_once and not hp._busy, timeout=12.0)
                app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
                out_p = out_dir / fname
                win.grab().save(str(out_p))
                saved.append(out_p)

            # Dark RU core pages + compact + extensions
            snap("home", "home-dark-ru.png")
            snap("home", "home-compact-800x540-dark-ru.png", w=800, h=540)
            snap("connections", "connections-dark-ru.png")
            snap("clients", "clients-dark-ru.png")
            snap("gateway", "gateway-dark-ru.png")
            snap("security", "security-dark-ru.png")
            snap("settings", "settings-dark-ru.png")
            win.extensions_page.collection_tabs.setCurrentIndex(0)
            snap("extensions", "extensions-installed-dark-ru.png")
            win.extensions_page.collection_tabs.setCurrentIndex(1)
            snap("extensions", "extensions-catalog-dark-ru.png")

            # SDK 1.4 Native Extension Pages
            for ext_nav, fn in (
                ("ext:system_monitor:monitor", "ext-system-monitor-dark-ru.png"),
                ("ext:browser_automation:browser", "ext-browser-automation-dark-ru.png"),
                ("ext:docker_manager:docker", "ext-docker-manager-dark-ru.png"),
                ("ext:acp_connector:acp_hub", "ext-acp-connector-dark-ru.png"),
            ):
                if ext_nav in win._ext_host_pages:
                    snap(ext_nav, fn, wait_host=True)

            # Opt-in Home dashboard widget card
            ext_mgr.set_dashboard_widget_enabled("system_monitor", True)
            win.sync_extension_pages()
            _spin_until(
                app,
                lambda: any("CPU" in c._status_badge.text() for c in win.home_page.findChildren(HomeExtensionWidgetCard)),
                timeout=10.0,
            )
            snap("home", "home-with-optin-widget-dark-ru.png")

            # Collapsed 52px Sidebar
            win.sidebar.set_collapsed(True, emit=False)
            snap("extensions", "sidebar-collapsed-52px-dark-ru.png")
            win.sidebar.set_collapsed(False, emit=False)

            # Light EN captures
            win.set_language(LANG_EN)
            win.set_theme_mode(theme.THEME_LIGHT)
            app.processEvents()
            snap("home", "home-light-en.png")
            snap("security", "security-light-en.png")
            if "ext:acp_connector:acp_hub" in win._ext_host_pages:
                snap("ext:acp_connector:acp_hub", "ext-acp-connector-light-en.png", wait_host=True)

            try:
                ext_mgr.shutdown_all()
            except Exception:  # noqa: BLE001
                pass
            win.allow_close()
            win.close()
            win.shutdown_subsystems()
            app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 50)
            time.sleep(0.1)
    return saved


if __name__ == "__main__":
    raise SystemExit(main())
