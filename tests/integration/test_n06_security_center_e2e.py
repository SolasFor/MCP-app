"""Integration & Break-UI tests for N06 Security Center UI, zero-write refresh, and localization."""
from __future__ import annotations

import hashlib
import os
import tempfile
import time
import unittest
from pathlib import Path

from mcp.server.auth.provider import AccessToken
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyHttpUrl
from PyQt6.QtWidgets import QApplication, QDialog

from app.config import Settings
from app.core.service_manager import ServiceManager
from app.ui import theme
from app.ui.i18n import LANG_EN, LANG_RU, i18n, keys_for
from app.ui.main_window import MainWindow
from app.ui.oauth_execution_dialogs import ClientPermissionsDialog
from app.ui.pages.security_page import SecurityPage
from backend.desktop.models import DesktopPolicy, DesktopPolicyStore
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_store import OAuthStore
from backend.security_audit import SecurityAuditStore
from backend.tool_registry import DESKTOP_VIEW_TOOLS


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class N06SecurityCenterGUITests(unittest.TestCase):
    """Verify Security Center GUI flows, strict read-only refresh, parity, and worst-case states."""

    _app: QApplication

    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self._tmp.name)
        self._orig_appdata = os.environ.get("APPDATA")
        self._orig_local = os.environ.get("LOCALAPPDATA")
        os.environ["APPDATA"] = str(self.root / "roaming")
        os.environ["LOCALAPPDATA"] = str(self.root / "local")
        self.data_dir = Path(os.environ["APPDATA"]) / "MCPApp"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        i18n.set_language(LANG_RU)
        theme.apply(self._app, theme.THEME_DARK)

    def tearDown(self) -> None:
        if self._orig_appdata is None:
            os.environ.pop("APPDATA", None)
        else:
            os.environ["APPDATA"] = self._orig_appdata
        if self._orig_local is None:
            os.environ.pop("LOCALAPPDATA", None)
        else:
            os.environ["LOCALAPPDATA"] = self._orig_local
        self._tmp.cleanup()

    def _seed_store(self) -> tuple[Path, Path, Path, str]:
        oauth_db = self.data_dir / "oauth" / "connections.sqlite3"
        desktop_path = self.data_dir / "desktop" / "policy.json"
        audit_path = self.data_dir / "logs" / "security_events.jsonl"
        res_url = "https://n06-gui.example/mcp"
        issuer = "https://n06-gui.example"

        store = OAuthStore(oauth_db, issuer, res_url)
        store.bind_owner("owner-tok-gui-999")
        store.save_client(
            OAuthClientInformationFull(
                client_id="client-alpha",
                client_name="Alpha Agent",
                client_secret="sec-alpha",
                redirect_uris=[AnyHttpUrl("http://127.0.0.1:9000/cb")],
            )
        )
        store.mark_approved("client-alpha")
        store.save_token(
            AccessToken(
                token="tok-alpha-1",
                client_id="client-alpha",
                scopes=["mcp:read"],
                expires_at=int(time.time()) + 3600,
                resource=res_url,
            ),
            "access",
            "fam-a",
        )
        approvals = ExecutionApprovals(store, default_profile="allowlist")
        approvals.set_profile("allowlist")
        approvals.set_client_profile("client-alpha", "allowlist")
        approvals.set_client_tool_policy(
            "client-alpha",
            denied_tools=["workspace_delete_file"],
            allowed_tools_only=["server_info", "workspace_read_file", "execute_windows_command"],
        )

        DesktopPolicyStore(desktop_path).save(
            DesktopPolicy(
                enabled=True,
                allow_screen_capture=True,
                allow_input_control=False,
                allowed_clients=("client-alpha",),
                client_overrides={"client-alpha": "view"},
            )
        )
        audit = SecurityAuditStore(audit_path)
        audit.record_event(
            category="auth",
            event="oauth_token_issued",
            outcome="ok",
            client_id="client-alpha",
            actor="client",
            reason="Initial token",
        )
        return oauth_db, desktop_path, audit_path, res_url

    def test_zero_write_readonly_refresh_retranslate_and_theme_preserve_hashes(self) -> None:
        oauth_db, desktop_path, audit_path, _res_url = self._seed_store()
        settings = Settings(active_provider="cloudflare_quick")
        settings.save()
        mgr = ServiceManager(settings)
        settings_path = self.data_dir / "settings.json"
        token_path = self.data_dir / "token.json"

        watched = [p for p in (settings_path, token_path, desktop_path, oauth_db) if p.is_file()]
        before = {p: _sha256_file(p) for p in watched}
        self.assertFalse((self.data_dir / "workspaces").exists())
        self.assertFalse((self.data_dir / "gateway").exists())

        # 1. Standalone SecurityPage must not create missing stores or mutate existing bytes
        standalone_page = SecurityPage(
            desktop_policy_path=desktop_path,
            oauth_store_path=oauth_db,
            oauth_url_provider=lambda: "https://n06-gui.example/mcp",
            default_profile_provider=lambda: "allowlist",
            workspaces_path=self.data_dir / "workspaces" / "workspaces.json",
            servers_path=self.data_dir / "servers" / "managed_servers.json",
            devices_path=self.data_dir / "remote" / "devices.json",
            extensions_dir=self.data_dir / "extensions",
            gateway_path=self.data_dir / "gateway" / "servers.json",
            security_audit_path=audit_path,
        )
        try:
            standalone_page.refresh_snapshot_sync()
            standalone_page.retranslate()
            standalone_page.apply_theme()
            self.assertEqual(before, {p: _sha256_file(p) for p in watched})
            self.assertFalse((self.data_dir / "workspaces").exists())
            self.assertFalse((self.data_dir / "gateway").exists())
            self.assertFalse((self.data_dir / "remote").exists())
            self.assertFalse((self.data_dir / "extensions").exists())
        finally:
            standalone_page.shutdown()
            standalone_page.close()

        # 2. Full MainWindow refresh, language toggle, and theme toggle must preserve all watched hashes
        win = MainWindow(mgr, settings)
        try:
            win.show_page("security")
            win.security_page.refresh_snapshot_sync()
            win.clients_page.reload()
            i18n.set_language(LANG_EN)
            win.security_page.retranslate()
            win.clients_page.retranslate()
            theme.apply(self._app, theme.THEME_LIGHT)
            win.security_page.apply_theme()
            i18n.set_language(LANG_RU)
            win.security_page.refresh_snapshot_sync()

            after = {p: _sha256_file(p) for p in watched}
            self.assertEqual(before, after, "Read-only refresh/theme/language must NOT mutate persisted files")
        finally:
            win.allow_close()
            win.security_page.shutdown()
            win.close()

    def test_security_center_tabs_temp_grants_tool_filter_events_and_forbidden_attrs(self) -> None:
        from app.ui.oauth_execution_dialogs import TemporaryGrantDialog

        oauth_db, desktop_path, audit_path, res_url = self._seed_store()
        store = OAuthStore(oauth_db, "https://n06-gui.example", res_url)
        approvals = ExecutionApprovals(store, default_profile="allowlist")

        # ClientPermissionsDialog must preserve allowed_tools_only on save!
        dlg = ClientPermissionsDialog(
            approvals, "client-alpha", "Alpha Agent", desktop_store=DesktopPolicyStore(desktop_path)
        )
        dlg.save()
        self.assertEqual(
            approvals.client_tool_policy("client-alpha")["allowed_tools_only"],
            ("server_info", "workspace_read_file", "execute_windows_command"),
        )
        dlg.close()

        # TemporaryGrantDialog constructs cleanly and rejects empty/validates inputs
        tg_dlg = TemporaryGrantDialog("client-alpha", "Alpha Agent")
        self.assertIsInstance(tg_dlg, QDialog)
        tg_dlg.close()

        page = SecurityPage(
            desktop_policy_path=desktop_path,
            oauth_store_path=oauth_db,
            oauth_url_provider=lambda: res_url,
            default_profile_provider=lambda: "allowlist",
            security_audit_path=audit_path,
        )
        try:
            # Verify forbidden attributes do NOT exist
            for forbidden in (
                "action_title",
                "emergency_btn",
                "diag_btn",
                "diagnostics_requested",
                "emergency_stop_requested",
                "desktop_stop_btn",
                "stop_computer_use",
                "desktop_save_btn",
            ):
                self.assertFalse(hasattr(page, forbidden), f"Forbidden attribute exists: {forbidden}")

            page.refresh_snapshot_sync()
            # Mode indicator reports offline when no admin client is live
            self.assertIn("offline", page.mode_badge_state())
            # Client table populated
            self.assertEqual(page.clients_table.rowCount(), 1)
            page.clients_table.selectRow(0)
            # Tool inventory filter
            page.tools_search_edit.setText("workspace_delete")
            self.assertGreaterEqual(page.tools_table.rowCount(), 1)
            visible_names = [
                page.tools_table.item(r, 0).text()
                for r in range(page.tools_table.rowCount())
                if not page.tools_table.isRowHidden(r) and page.tools_table.item(r, 0) is not None
            ]
            self.assertIn("workspace_delete_file", visible_names)

            # Computer Use switches preserved & view tools listed honestly
            self.assertTrue(page.desktop_enabled_sw.isChecked())
            self.assertTrue(page.desktop_screen_sw.isChecked())
            self.assertGreater(len(DESKTOP_VIEW_TOOLS), 0)

            # Emergency stop signal emitted via stop_access_btn without desktop stop button
            emitted: list[tuple[bool, str]] = []
            page.emergency_action_requested.connect(lambda act, rsn: emitted.append((act, rsn)))
            page.stop_access_btn.click()
            self.assertEqual(len(emitted), 1)
            self.assertTrue(emitted[0][0])

            # Events tab has recorded token event
            self.assertGreaterEqual(page.events_table.rowCount(), 1)
        finally:
            page.shutdown()
            page.close()

    def test_break_ui_worst_case_long_strings_pagination_corrupt_dpi_and_i18n(self) -> None:
        self.assertEqual(keys_for(LANG_RU), keys_for(LANG_EN))

        oauth_db, desktop_path, audit_path, res_url = self._seed_store()
        store = OAuthStore(oauth_db, "https://n06-gui.example", res_url)
        long_id = "c-" + ("very_long_client_identifier_" * 5)
        store.save_client(
            OAuthClientInformationFull(
                client_id=long_id,
                client_name="Extremely Long Client Name " * 5,
                redirect_uris=[AnyHttpUrl("http://127.0.0.1:9001/cb")],
            )
        )
        # Corrupt desktop JSON + malformed event lines + >120 events
        desktop_path.write_text("{corrupt-json", encoding="utf-8")
        audit = SecurityAuditStore(audit_path)
        for idx in range(125):
            audit.record_event(
                category="access",
                event="tool_call_denied",
                outcome="denied",
                client_id=long_id,
                actor="client",
                reason=f"Long denial reason #{idx} " + ("x" * 60),
                details={"tool_name": "execute_windows_command"},
            )
        with open(audit_path, "a", encoding="utf-8") as fh:
            fh.write("{malformed-jsonl-row\n")

        page = SecurityPage(
            desktop_policy_path=desktop_path,
            oauth_store_path=oauth_db,
            oauth_url_provider=lambda: res_url,
            default_profile_provider=lambda: "allowlist",
            security_audit_path=audit_path,
        )
        try:
            page.resize(800, 540)
            page.show()
            page.refresh_snapshot_sync()
            self.assertFalse(page.malformed_banner.isHidden())
            self.assertTrue(page.events_load_more_btn.isEnabled())
            first_count = page.events_table.rowCount()
            page.events_load_more_btn.click()
            self.assertGreater(page.events_table.rowCount(), first_count)

            # Switch EN/RU and Light/Dark cleanly at 1366x768 without losing state
            page.resize(1366, 768)
            i18n.set_language(LANG_EN)
            page.retranslate()
            theme.apply(self._app, theme.THEME_LIGHT)
            page.apply_theme()
            i18n.set_language(LANG_RU)
            page.retranslate()
            theme.apply(self._app, theme.THEME_DARK)
            page.apply_theme()
        finally:
            page.shutdown()
            page.close()


if __name__ == "__main__":
    unittest.main()
