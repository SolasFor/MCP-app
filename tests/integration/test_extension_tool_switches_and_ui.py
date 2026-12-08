"""Integration tests for Extension global tool switches, atomic bulk controls, font styles, SecurityPage descriptions, and toasts."""
from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PyQt6.QtWidgets import QApplication
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyHttpUrl

from app.config import Settings
from app.core.logging_manager import LogConfig, configure_logging
from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from app.core.service_manager import ServiceManager
from app.ui import theme
from app.ui.components.silent_dialog import SilentMessageBox
from app.ui.components.toast import TOAST_ERROR, TOAST_PROGRESS, TOAST_SUCCESS
from app.ui.i18n import LANG_EN, LANG_RU, LANG_SYSTEM, i18n
from app.ui.main_window import MainWindow
from app.ui.pages.extensions_page import ExtensionsPage
from backend.extensions.manager import ExtensionManager
from backend.extensions.models import EXTENSION_POLICY_EXPLICIT, EXTENSION_POLICY_UNIFIED
from backend.extensions.packaging import create_extension_zip, generate_signing_keypair
from backend.extensions.store import ExtensionStore
from backend.oauth_store import OAuthStore, canonical_oauth_urls
from backend.tool_registry import DEFAULT_REGISTRY


def _write_contextual_ext_zip(
    src_dir: Path,
    zip_path: Path,
    *,
    ext_id: str = "ext_switches",
    name: str = "Switch Test Extension",
    version: str = "1.0.0",
    priv_b64: str,
    key_id: str,
    add_delta_tool: bool = False,
) -> None:
    src_dir.mkdir(parents=True, exist_ok=True)
    tools = [
        {"name": "alpha_read", "description": "Read status safely", "permission": "read_metrics", "read_only": True},
        {"name": "beta_write", "description": "Mutate state safely", "permission": "git_write", "read_only": False},
        {"name": "gamma_sync", "description": "Synchronize target", "permission": "read_metrics", "read_only": True},
    ]
    if add_delta_tool:
        tools.append(
            {"name": "delta_new", "description": "New updated tool", "permission": "read_metrics", "read_only": True}
        )
    manifest = {
        "id": ext_id,
        "name": name,
        "version": version,
        "api_version": "1.3",
        "entrypoint": "main.py",
        "description": "Contextual switch regression extension",
        "min_profile": "allowlist",
        "permissions": ["read_metrics", "git_write"],
        "secret_keys": [],
        "tools": tools,
        "ui_components": [],
    }
    (src_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (src_dir / "main.py").write_text(
        f"""
from backend.extensions.sdk import ExtensionApp

app = ExtensionApp({ext_id!r}, {version!r}, api_version="1.3")

@app.tool("alpha_read")
def alpha_read() -> dict:
    ctx = app.caller_context
    return {{"tool": "alpha_read", "v": {version!r}, "client_id": ctx.client_id if ctx else None}}

@app.tool("beta_write")
def beta_write() -> dict:
    ctx = app.caller_context
    return {{"tool": "beta_write", "v": {version!r}, "client_id": ctx.client_id if ctx else None}}

@app.tool("gamma_sync")
def gamma_sync() -> dict:
    return {{"tool": "gamma_sync", "v": {version!r}}}

@app.tool("delta_new")
def delta_new() -> dict:
    return {{"tool": "delta_new", "v": {version!r}}}

if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
""",
        encoding="utf-8",
    )
    create_extension_zip(src_dir, zip_path, private_key_b64=priv_b64, key_id=key_id)


class ExtensionToolSwitchesTests(unittest.TestCase):
    _app: QApplication

    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        i18n.set_language(LANG_RU)
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self._tmp.name)
        self._orig_appdata = os.environ.get("APPDATA")
        self._orig_localappdata = os.environ.get("LOCALAPPDATA")
        self._orig_mcp_dir = os.environ.get("MCP_APPDATA_DIR")
        os.environ["APPDATA"] = str(self.root)
        os.environ["LOCALAPPDATA"] = str(self.root)
        os.environ["MCP_APPDATA_DIR"] = str(self.root)
        self._patch = patch("app.paths.user_data_dir", return_value=self.root)
        self._patch.start()

        self.priv_b64, self.pub_b64 = generate_signing_keypair()
        self.key_id = "test-ext-switch-key"
        self.redactor = SecretRedactor(["SECRET_SHOULD_STAY_HIDDEN"])
        self.store = ExtensionStore(self.root / "extensions", secret_store=SecretStore(self.root / "secrets"))
        self.store.add_trusted_key(self.key_id, self.pub_b64)
        self.mgr = ExtensionManager(self.store, redactor=self.redactor)

        self.zip_v1 = self.root / "ext_v1.zip"
        self.zip_v2 = self.root / "ext_v2.zip"
        _write_contextual_ext_zip(
            self.root / "src_v1",
            self.zip_v1,
            ext_id="ext_one",
            name="Ext One",
            version="1.0.0",
            priv_b64=self.priv_b64,
            key_id=self.key_id,
        )
        _write_contextual_ext_zip(
            self.root / "src_v2",
            self.zip_v2,
            ext_id="ext_one",
            name="Ext One",
            version="1.1.0",
            priv_b64=self.priv_b64,
            key_id=self.key_id,
            add_delta_tool=True,
        )
        self.mgr.install_zip(
            self.zip_v1,
            owner_confirmed=True,
            grant_permissions=("read_metrics", "git_write"),
            enable_after_install=True,
        )

        self.oauth_url = "https://mcp-ext.example.com/mcp"
        self.issuer, self.resource_url = canonical_oauth_urls(self.oauth_url)
        self.oauth_store = OAuthStore(self.root / "oauth" / "connections.sqlite3", self.issuer, self.resource_url)
        self.oauth_store.bind_owner("owner-secret-token")
        self.cid = "cid-oauth-client-1"
        self.oauth_store.save_client(
            OAuthClientInformationFull(
                client_id=self.cid,
                client_name="Remote Client",
                client_secret="secret-cid-1",
                redirect_uris=[AnyHttpUrl("http://127.0.0.1:9001/cb")],
            )
        )
        self.oauth_store.mark_approved(self.cid)

    def tearDown(self) -> None:
        self.mgr.shutdown_all()
        self._patch.stop()
        for var, orig in (
            ("APPDATA", self._orig_appdata),
            ("LOCALAPPDATA", self._orig_localappdata),
            ("MCP_APPDATA_DIR", self._orig_mcp_dir),
        ):
            if orig is None:
                os.environ.pop(var, None)
            else:
                os.environ[var] = orig
        i18n.set_language(LANG_RU)
        theme.apply(self._app, theme.THEME_DARK)
        self._tmp.cleanup()

    def _select_ext_in_page(self, page: ExtensionsPage, ext_id: str) -> None:
        for row in range(page.installed_table.rowCount()):
            item = page._installed_at(row)
            if item and item.get("id") == ext_id:
                page.installed_table.selectRow(row)
                page._refresh_details()
                return
        self.fail(f"Extension {ext_id!r} not found in ExtensionsPage table")

    def test_interactive_switches_atomic_bulk_and_persistence_across_update_rollback(self) -> None:
        page = ExtensionsPage(
            extensions_dir=self.root / "extensions",
            secret_store=SecretStore(self.root / "secrets"),
            redactor=self.redactor,
        )
        self.addCleanup(page.shutdown)
        page.refresh_all()
        self._select_ext_in_page(page, "ext_one")

        # Track notifications: single/bulk toggles MUST NOT emit success toasts.
        page_toasts: list[tuple[str, str]] = []
        page.status_message.connect(lambda msg, lvl: page_toasts.append((msg, lvl)))

        # Default state: all declared tools globally enabled under unified v3.
        rec = self.store.get("ext_one")
        assert rec is not None
        self.assertEqual(rec.policy_version, EXTENSION_POLICY_UNIFIED)
        self.assertEqual(rec.disabled_tools, ())
        self.assertEqual(set(page._tool_switches), {"alpha_read", "beta_write", "gamma_sync"})
        self.assertTrue(all(sw.isChecked() for sw in page._tool_switches.values()))
        self.assertIn("3/3", page.ext_tool_count.text())
        self.assertIsNone(getattr(page, "tool_policy_note", None))
        self.assertTrue(bool(page.ext_tool_policy_info.toolTip().strip()))

        # Toggle single tool off and back on -> zero success/info toasts emitted.
        page._tool_switches["beta_write"].setChecked(False)
        self._app.processEvents()
        rec = self.store.get("ext_one")
        assert rec is not None
        self.assertEqual(rec.disabled_tools, ("beta_write",))
        self.assertIn("2/3", page.ext_tool_count.text())
        self.assertEqual(page_toasts, [])

        page._tool_switches["beta_write"].setChecked(True)
        self._app.processEvents()
        rec = self.store.get("ext_one")
        assert rec is not None
        self.assertEqual(rec.disabled_tools, ())
        self.assertIn("3/3", page.ext_tool_count.text())
        self.assertEqual(page_toasts, [])

        # Start contextual worker on page.manager so bulk action stop-count is measured cleanly.
        page.manager.call_tool("ext_one", "alpha_read", {})
        self.assertIn("ext_one", page.manager._hosts)

        # Search filter hides beta_write and gamma_sync, yet bulk Disable All disables ALL tools atomically.
        page.ext_tool_search.setText("alpha")
        self._app.processEvents()
        self.assertEqual(set(page._tool_switches), {"alpha_read"})

        upsert_calls = 0
        stop_calls = 0
        orig_upsert = page.manager.store.upsert
        orig_stop = page.manager._stop_host_locked

        def counted_upsert(item):
            nonlocal upsert_calls
            upsert_calls += 1
            return orig_upsert(item)

        def counted_stop(eid: str):
            nonlocal stop_calls
            stop_calls += 1
            return orig_stop(eid)

        with (
            patch.object(page.manager.store, "upsert", side_effect=counted_upsert),
            patch.object(page.manager, "_stop_host_locked", side_effect=counted_stop),
        ):
            page.ext_disable_all_tools_btn.click()
            self._app.processEvents()
            self.assertEqual(upsert_calls, 1)
            self.assertLessEqual(stop_calls, 1)

        rec = self.store.get("ext_one")
        assert rec is not None
        self.assertEqual(rec.disabled_tools, ("alpha_read", "beta_write", "gamma_sync"))
        self.assertIn("0/3", page.ext_tool_count.text())
        self.assertFalse(page._tool_switches["alpha_read"].isChecked())
        self.assertEqual(page_toasts, [])

        # Clear search -> verify all 3 switches are unchecked; then bulk Enable All atomically (still silent).
        page.ext_tool_search.setText("")
        self._app.processEvents()
        self.assertTrue(all(not sw.isChecked() for sw in page._tool_switches.values()))

        upsert_calls = 0
        with patch.object(page.manager.store, "upsert", side_effect=counted_upsert):
            page.ext_enable_all_tools_btn.click()
            self._app.processEvents()
            self.assertEqual(upsert_calls, 1)

        rec = self.store.get("ext_one")
        assert rec is not None
        self.assertEqual(rec.disabled_tools, ())
        self.assertEqual(rec.allowed_clients, ())
        self.assertIn("3/3", page.ext_tool_count.text())
        self.assertEqual(page_toasts, [])

        # Persist gamma_sync disabled across manager/UI restart, update_zip, and rollback.
        page._tool_switches["gamma_sync"].setChecked(False)
        self._app.processEvents()
        self.assertEqual(page_toasts, [])

        mgr2 = ExtensionManager(
            ExtensionStore(self.root / "extensions", secret_store=SecretStore(self.root / "secrets")),
            redactor=self.redactor,
        )
        self.addCleanup(mgr2.shutdown_all)
        page2 = ExtensionsPage(
            extensions_dir=self.root / "extensions",
            secret_store=SecretStore(self.root / "secrets"),
            redactor=self.redactor,
        )
        self.addCleanup(page2.shutdown)
        page2.refresh_all()
        self._select_ext_in_page(page2, "ext_one")
        self.assertFalse(page2._tool_switches["gamma_sync"].isChecked())
        self.assertTrue(page2._tool_switches["alpha_read"].isChecked())

        # Grant remote client access -> updating with delta_new keeps newly introduced tool disabled.
        mgr2.set_client_access("ext_one", (self.cid,))
        mgr2.update_zip("ext_one", self.zip_v2, owner_confirmed=True)
        updated = mgr2.store.get("ext_one")
        assert updated is not None
        self.assertEqual(updated.disabled_tools, ("gamma_sync", "delta_new"))
        with self.assertRaises(PermissionError):
            mgr2.call_tool(
                "ext_one",
                "delta_new",
                {},
                client_id=self.cid,
                client_profile="full",
                caller_namespace=(self.issuer, self.resource_url),
            )

        mgr2.rollback("ext_one")
        rolled = mgr2.store.get("ext_one")
        assert rolled is not None
        self.assertEqual(rolled.disabled_tools, ("gamma_sync", "delta_new"))

    def test_disabled_tools_enforced_in_allowlist_full_access_remote_and_cross_process(self) -> None:
        # Install a second extension with colliding tool names to ensure strict ext isolation.
        zip_two = self.root / "ext_two.zip"
        _write_contextual_ext_zip(
            self.root / "src_two",
            zip_two,
            ext_id="ext_two",
            name="Ext Two",
            version="1.0.0",
            priv_b64=self.priv_b64,
            key_id=self.key_id,
        )
        self.mgr.install_zip(
            zip_two,
            owner_confirmed=True,
            grant_permissions=("read_metrics", "git_write"),
            enable_after_install=True,
        )

        # Grant client access on ext_one while disabling beta_write globally.
        self.mgr.set_client_access("ext_one", (self.cid,))
        self.mgr.set_tool_enabled("ext_one", "beta_write", False)

        # Disabled tool fails closed for owner AND Full Access remote OAuth client.
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("ext_one", "beta_write", {})
        with self.assertRaises(PermissionError):
            self.mgr.call_tool(
                "ext_one",
                "beta_write",
                {},
                client_id=self.cid,
                client_profile="full",
                caller_namespace=(self.issuer, self.resource_url),
            )
        # Other extension's beta_write stays unaffected.
        res_two = self.mgr.call_tool("ext_two", "beta_write", {})
        self.assertEqual(res_two["result"]["tool"], "beta_write")

        # Also blocked in Allowlist profile.
        with self.assertRaises(PermissionError):
            self.mgr.call_tool(
                "ext_one",
                "beta_write",
                {},
                client_id=self.cid,
                client_profile="allowlist",
                caller_namespace=(self.issuer, self.resource_url),
            )

        # Remote listing hides disabled tools and does NOT leak disabled_tools key; owner gets both.
        remote_items = {item["id"]: item for item in self.mgr.list_extensions(client_id=self.cid, client_profile="full")}
        self.assertNotIn("disabled_tools", remote_items["ext_one"])
        self.assertNotIn("beta_write", [t["name"] for t in remote_items["ext_one"]["tools"]])
        self.assertNotIn("beta_write", remote_items["ext_one"]["approved_tools"])

        owner_items = {item["id"]: item for item in self.mgr.list_extensions()}
        self.assertEqual(owner_items["ext_one"]["disabled_tools"], ["beta_write"])
        self.assertIn("beta_write", [t["name"] for t in owner_items["ext_one"]["tools"]])

        # Post-startup pre-dispatch race check: disable right inside _ensure_host_started_locked.
        orig_start = self.mgr._ensure_host_started_locked
        race_fired = False

        def racing_start(ext):
            nonlocal race_fired
            host = orig_start(ext)
            if not race_fired:
                race_fired = True
                fresh = self.mgr.store.get("ext_one")
                assert fresh is not None
                fresh.disabled_tools = ("alpha_read", "beta_write")
                self.mgr.store.upsert(fresh)
            return host

        with patch.object(self.mgr, "_ensure_host_started_locked", side_effect=racing_start):
            with self.assertRaises(PermissionError):
                self.mgr.call_tool(
                    "ext_one",
                    "alpha_read",
                    {},
                    client_id=self.cid,
                    client_profile="full",
                    caller_namespace=(self.issuer, self.resource_url),
                )

        # Migrating legacy v2 allowlist (approved_tools=()) keeps mutating/unapproved tools disabled;
        # explicitly re-enabling all tools in v3 makes them available to authorized clients.
        self.mgr.set_permissions(
            "ext_one",
            ("read_metrics",),
            access_mode="allowlist",
            allowed_clients=(self.cid,),
            approved_tools=(),
            policy_version=EXTENSION_POLICY_EXPLICIT,
        )
        with self.assertRaises(PermissionError):
            self.mgr.call_tool(
                "ext_one",
                "alpha_read",
                {},
                client_id=self.cid,
                client_profile="full",
                caller_namespace=(self.issuer, self.resource_url),
            )
        self.mgr.set_all_tools_enabled("ext_one", True)
        ok_res = self.mgr.call_tool(
            "ext_one",
            "alpha_read",
            {},
            client_id=self.cid,
            client_profile="full",
            caller_namespace=(self.issuer, self.resource_url),
        )
        self.assertEqual(ok_res["result"]["client_id"], self.cid)
        self.assertTrue(self.mgr._hosts["ext_one"].is_alive())

        gui_mgr = ExtensionManager(
            ExtensionStore(self.root / "extensions", secret_store=SecretStore(self.root / "secrets")),
            redactor=self.redactor,
        )
        self.addCleanup(gui_mgr.shutdown_all)
        gui_mgr.set_tool_enabled("ext_one", "alpha_read", False)

        stopped = self.mgr.reconcile_contextual_workers()
        self.assertEqual(stopped, 1)
        self.assertNotIn("ext_one", self.mgr._hosts)
        with self.assertRaises(PermissionError):
            self.mgr.call_tool(
                "ext_one",
                "alpha_read",
                {},
                client_id=self.cid,
                client_profile="full",
                caller_namespace=(self.issuer, self.resource_url),
            )

    def test_capabilities_tab_switches_and_error_rollback(self) -> None:
        page = ExtensionsPage(
            extensions_dir=self.root / "extensions",
            secret_store=SecretStore(self.root / "secrets"),
            redactor=self.redactor,
        )
        self.addCleanup(page.shutdown)
        page.refresh_all()
        self._select_ext_in_page(page, "ext_one")

        cap_toasts: list[tuple[str, str]] = []
        page.status_message.connect(lambda msg, lvl: cap_toasts.append((msg, lvl)))

        self.assertEqual(set(page._capability_switches), {"read_metrics", "git_write"})
        self.assertTrue(page._capability_switches["git_write"].isChecked())
        self.assertIn("2/2", page.ext_cap_count.text())

        # Turning off git_write works silently and blocks beta_write execution.
        page._capability_switches["git_write"].setChecked(False)
        self._app.processEvents()
        self.assertEqual(cap_toasts, [])
        self.assertIn("1/2", page.ext_cap_count.text())
        rec = self.store.get("ext_one")
        assert rec is not None
        self.assertEqual(rec.granted_permissions, ("read_metrics",))
        with self.assertRaises(PermissionError):
            page.manager.call_tool("ext_one", "beta_write", {})

        # Turning git_write back on works silently and restores beta_write execution.
        page._capability_switches["git_write"].setChecked(True)
        self._app.processEvents()
        self.assertEqual(cap_toasts, [])
        self.assertIn("2/2", page.ext_cap_count.text())
        self.assertEqual(page.manager.call_tool("ext_one", "beta_write", {})["result"]["tool"], "beta_write")

        # Save error reverts capability switch and emits error toast without modal.
        with (
            patch.object(page.manager.store, "upsert", side_effect=OSError("cap disk error")),
            patch.object(SilentMessageBox, "warning") as modal_warn,
        ):
            page._capability_switches["git_write"].setChecked(False)
            self._app.processEvents()
            modal_warn.assert_not_called()
        self.assertTrue(page._capability_switches["git_write"].isChecked())
        self.assertEqual(len(cap_toasts), 1)
        self.assertEqual(cap_toasts[0][1], "error")

    def test_extensions_page_live_tool_localization_ru_en_system_and_fallback(self) -> None:
        self.mgr.install_official("system_monitor", enable_after_install=True)
        loc_dir = self.root / "localization"
        loc_dir.mkdir(parents=True, exist_ok=True)
        (loc_dir / "tool_descriptions.json").write_text(
            json.dumps({
                "extensions": {
                    "ext_one": {
                        "alpha_read": {"ru": "Локальное RU описание alpha_read", "en": "Local EN alpha_read desc"}
                    }
                }
            }),
            encoding="utf-8",
        )
        # Write a third-party extension with empty description to confirm no fabricated fallback text.
        empty_zip = self.root / "empty_desc.zip"
        src_empty = self.root / "src_empty"
        src_empty.mkdir(parents=True, exist_ok=True)
        (src_empty / "manifest.json").write_text(
            json.dumps({
                "id": "empty_desc_ext",
                "name": "Empty Desc Ext",
                "version": "1.0.0",
                "api_version": "1.3",
                "entrypoint": "main.py",
                "description": "",
                "min_profile": "allowlist",
                "permissions": [],
                "secret_keys": [],
                "tools": [{"name": "opaque_tool", "description": "", "read_only": True}],
                "ui_components": [],
            }),
            encoding="utf-8",
        )
        (src_empty / "main.py").write_text(
            "from backend.extensions.sdk import ExtensionApp\n"
            "app = ExtensionApp('empty_desc_ext', '1.0.0', api_version='1.3')\n"
            "@app.tool('opaque_tool')\n"
            "def opaque_tool(): return {'ok': True}\n"
            "if __name__ == '__main__': raise SystemExit(app.run_stdio())\n",
            encoding="utf-8",
        )
        create_extension_zip(src_empty, empty_zip, private_key_b64=self.priv_b64, key_id=self.key_id)
        self.mgr.install_zip(empty_zip, owner_confirmed=True, enable_after_install=True)

        page = ExtensionsPage(
            extensions_dir=self.root / "extensions",
            secret_store=SecretStore(self.root / "secrets"),
            redactor=self.redactor,
        )
        self.addCleanup(page.shutdown)
        page.refresh_all()

        def _row_desc(tool_name: str) -> str:
            sw = page._tool_switches[tool_name]
            row = sw.parentWidget()
            assert row is not None
            from PyQt6.QtWidgets import QLabel as _QLabel
            for lbl in row.findChildren(_QLabel):
                if lbl.objectName() == "ExtToolDesc":
                    return lbl.text()
            return ""

        def _perms_action_label() -> str:
            row = page.installed_table.currentRow()
            return next(a.label for a in page._build_installed_row_menu(row) if a.key == "perms")

        self._select_ext_in_page(page, "system_monitor")
        i18n.set_language(LANG_RU)
        self._app.processEvents()
        self.assertIn("CPU, ядер, RAM", _row_desc("system_metrics"))
        self.assertIn("Доступ клиентов", _perms_action_label())

        i18n.set_language(LANG_EN)
        self._app.processEvents()
        self.assertIn("Read current CPU, per-core load, RAM", _row_desc("system_metrics"))
        self.assertIn("Client Access", _perms_action_label())

        with patch("app.ui.i18n.detect_os_language", return_value=LANG_RU):
            i18n.set_language(LANG_SYSTEM)
            self._app.processEvents()
            self.assertIn("CPU, ядер, RAM", _row_desc("system_metrics"))
        with patch("app.ui.i18n.detect_os_language", return_value=LANG_EN):
            i18n.set_language(LANG_SYSTEM)
            self._app.processEvents()
            self.assertIn("Read current CPU, per-core load, RAM", _row_desc("system_metrics"))

        self._select_ext_in_page(page, "ext_one")
        i18n.set_language(LANG_RU)
        self._app.processEvents()
        self.assertEqual(_row_desc("alpha_read"), "Локальное RU описание alpha_read")
        # Fallback for third-party tool without RU translation stays original description.
        self.assertEqual(_row_desc("beta_write"), "Mutate state safely")

        self._select_ext_in_page(page, "empty_desc_ext")
        self._app.processEvents()
        self.assertEqual(_row_desc("opaque_tool"), "")

    def test_save_error_reverts_switch_and_emits_error_toast_without_modal(self) -> None:
        page = ExtensionsPage(
            extensions_dir=self.root / "extensions",
            secret_store=SecretStore(self.root / "secrets"),
            redactor=self.redactor,
        )
        self.addCleanup(page.shutdown)
        page.refresh_all()
        self._select_ext_in_page(page, "ext_one")

        emitted: list[tuple[str, str]] = []
        page.status_message.connect(lambda msg, level: emitted.append((msg, level)))

        sw = page._tool_switches["alpha_read"]
        self.assertTrue(sw.isChecked())

        with (
            patch.object(page.manager.store, "upsert", side_effect=OSError("disk full")),
            patch.object(SilentMessageBox, "warning") as modal_warn,
            patch.object(SilentMessageBox, "critical") as modal_crit,
        ):
            sw.setChecked(False)
            self._app.processEvents()
            modal_warn.assert_not_called()
            modal_crit.assert_not_called()

        self.assertTrue(page._tool_switches["alpha_read"].isChecked())
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0][1], "error")
        self.assertIn("disk full", emitted[0][0])

    def test_disabled_tool_preserved_across_version_without_tool_rollback_readd_and_gui_sync(self) -> None:
        # 1. Install v1 (1.0.0) with tools A (alpha_read) and B (beta_write).
        zip_v1 = self.root / "cv_v1.zip"
        zip_v2 = self.root / "cv_v2.zip"
        zip_v3 = self.root / "cv_v3.zip"

        def _build_pkg(subdir: str, zip_out: Path, version: str, tool_names: tuple[str, ...]) -> None:
            src_dir = self.root / subdir
            src_dir.mkdir(parents=True, exist_ok=True)
            manifest = {
                "id": "cv_ext",
                "name": "Cross Version Ext",
                "version": version,
                "api_version": "1.3",
                "entrypoint": "main.py",
                "description": "Cross-version disabled tool preservation",
                "min_profile": "allowlist",
                "permissions": ["read_metrics", "git_write"],
                "secret_keys": [],
                "tools": [
                    {
                        "name": tname,
                        "description": f"Tool {tname}",
                        "permission": "git_write" if tname == "tool_b" else "read_metrics",
                        "read_only": tname != "tool_b",
                    }
                    for tname in tool_names
                ],
                "ui_components": [],
            }
            (src_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            defs = "\n".join(
                f"@app.tool({tname!r})\n"
                f"def fn_{tname}():\n"
                f"    return {{'tool': {tname!r}, 'v': {version!r}}}\n"
                for tname in tool_names
            )
            (src_dir / "main.py").write_text(
                "from backend.extensions.sdk import ExtensionApp\n"
                f"app = ExtensionApp('cv_ext', {version!r}, api_version='1.3')\n"
                f"{defs}\n"
                "if __name__ == '__main__':\n"
                "    raise SystemExit(app.run_stdio())\n",
                encoding="utf-8",
            )
            create_extension_zip(src_dir, zip_out, private_key_b64=self.priv_b64, key_id=self.key_id)

        _build_pkg("cv_src_1", zip_v1, "1.0.0", ("tool_a", "tool_b"))
        _build_pkg("cv_src_2", zip_v2, "2.0.0", ("tool_a",))
        _build_pkg("cv_src_3", zip_v3, "3.0.0", ("tool_a", "tool_b", "tool_d"))

        self.mgr.install_zip(
            zip_v1,
            owner_confirmed=True,
            grant_permissions=("read_metrics", "git_write"),
            enable_after_install=True,
        )
        self.mgr.set_client_access("cv_ext", (self.cid,))

        page = ExtensionsPage(
            extensions_dir=self.root / "extensions",
            secret_store=SecretStore(self.root / "secrets"),
            redactor=self.redactor,
        )
        self.addCleanup(page.shutdown)
        page.refresh_all()
        self._select_ext_in_page(page, "cv_ext")

        # 2. Disable tool_b in v1 via GUI switch and verify execution is denied.
        page._tool_switches["tool_b"].setChecked(False)
        self._app.processEvents()
        self.assertEqual(self.store.get("cv_ext").disabled_tools, ("tool_b",))  # type: ignore[union-attr]
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("cv_ext", "tool_b", {})
        with self.assertRaises(PermissionError):
            self.mgr.call_tool(
                "cv_ext",
                "tool_b",
                {},
                client_id=self.cid,
                client_profile="full",
                caller_namespace=(self.issuer, self.resource_url),
            )

        # 3. Update to v2 (tool_b absent) -> tool_b disablement survives single/bulk/client edits & store reload!
        self.mgr.update_zip("cv_ext", zip_v2, owner_confirmed=True)
        self.assertEqual(self.store.get("cv_ext").disabled_tools, ("tool_b",))  # type: ignore[union-attr]
        page.refresh_all()
        self._select_ext_in_page(page, "cv_ext")
        self.assertEqual(set(page._tool_switches), {"tool_a"})
        self.assertIn("1/1", page.ext_tool_count.text())

        # Toggle tool_a off/on, bulk Disable All / Enable All on v2, and switch clients on GUI/backend.
        page._tool_switches["tool_a"].setChecked(False)
        self._app.processEvents()
        self.assertIn("tool_b", self.store.get("cv_ext").disabled_tools)  # type: ignore[union-attr]
        page._tool_switches["tool_a"].setChecked(True)
        self._app.processEvents()
        self.assertEqual(self.store.get("cv_ext").disabled_tools, ("tool_b",))  # type: ignore[union-attr]

        page.ext_disable_all_tools_btn.click()
        self._app.processEvents()
        self.assertEqual(set(self.store.get("cv_ext").disabled_tools), {"tool_a", "tool_b"})  # type: ignore[union-attr]
        page.ext_enable_all_tools_btn.click()
        self._app.processEvents()
        self.assertEqual(self.store.get("cv_ext").disabled_tools, ("tool_b",))  # type: ignore[union-attr]

        page.manager.set_client_access("cv_ext", ())
        page.manager.set_client_access("cv_ext", (self.cid,))
        reopened = ExtensionManager(
            ExtensionStore(self.root / "extensions", secret_store=SecretStore(self.root / "secrets")),
            redactor=self.redactor,
        )
        self.addCleanup(reopened.shutdown_all)
        self.assertEqual(reopened.info("cv_ext")["disabled_tools"], ["tool_b"])

        # 4 & 5. Rollback to v1 -> tool_b remains disabled in backend & GUI and direct calls remain blocked!
        self.mgr.rollback("cv_ext")
        rolled = self.store.get("cv_ext")
        assert rolled is not None
        self.assertEqual(rolled.manifest.version, "1.0.0")
        self.assertEqual(rolled.disabled_tools, ("tool_b",))
        page.refresh_all()
        self._select_ext_in_page(page, "cv_ext")
        self.assertTrue(page._tool_switches["tool_a"].isChecked())
        self.assertFalse(page._tool_switches["tool_b"].isChecked())
        self.assertIn("1/2", page.ext_tool_count.text())
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("cv_ext", "tool_b", {})
        with self.assertRaises(PermissionError):
            self.mgr.call_tool(
                "cv_ext",
                "tool_b",
                {},
                client_id=self.cid,
                client_profile="allowlist",
                caller_namespace=(self.issuer, self.resource_url),
            )

        # 6 & 7. Update to v2 (tool_b absent) -> clear client access so add-tool auto-block isn't masking the test ->
        # update to v3 (tool_b re-added + tool_d new): tool_b STILL remains disabled and blocked!
        self.mgr.update_zip("cv_ext", zip_v2, owner_confirmed=True)
        self.mgr.set_client_access("cv_ext", ())
        self.mgr.update_zip("cv_ext", zip_v3, owner_confirmed=True)
        v3_rec = self.store.get("cv_ext")
        assert v3_rec is not None
        self.assertEqual(v3_rec.disabled_tools, ("tool_b",))
        page.refresh_all()
        self._select_ext_in_page(page, "cv_ext")
        self.assertTrue(page._tool_switches["tool_a"].isChecked())
        self.assertFalse(page._tool_switches["tool_b"].isChecked())
        self.assertTrue(page._tool_switches["tool_d"].isChecked())
        self.assertIn("2/3", page.ext_tool_count.text())
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("cv_ext", "tool_b", {})
        self.assertEqual(self.mgr.call_tool("cv_ext", "tool_d", {})["result"]["tool"], "tool_d")


class MainWindowFontSecurityToastUiTests(unittest.TestCase):
    _app: QApplication

    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self.tmp.name)
        self.settings_path = self.root / "settings.json"
        self.oauth_path = self.root / "oauth" / "connections.sqlite3"
        self.logs_dir = self.root / "logs"

        self.lm = configure_logging(
            base_dir=self.logs_dir,
            config=LogConfig(enabled=True, level="INFO"),
            data_root=self.root,
        )
        self.patches = [
            patch("app.core.service_manager.user_data_dir", return_value=self.root),
            patch("app.paths.user_data_dir", return_value=self.root),
            patch("app.core.token_store.user_data_dir", return_value=self.root),
            patch("app.core.domain_state.user_data_dir", return_value=self.root),
            patch("app.ui.main_window.default_store_path", return_value=self.oauth_path),
            patch.object(Settings, "path", return_value=self.settings_path),
            patch.object(MainWindow, "_oauth_store_path", return_value=self.oauth_path),
        ]
        for p in self.patches:
            p.start()

        i18n.set_language(LANG_RU)
        theme.manager().set_typography()
        theme.apply(self._app, theme.THEME_DARK)
        self.settings = Settings(default_access_profile="allowlist")
        self.manager = ServiceManager(self.settings)
        self.window = MainWindow(self.manager, self.settings, tray_available=True)

    def tearDown(self) -> None:
        self.window.allow_close()
        self.window.close()
        self.lm.shutdown(timeout=2.0)
        for p in reversed(self.patches):
            p.stop()
        i18n.set_language(LANG_RU)
        theme.manager().set_typography()
        theme.apply(self._app, theme.THEME_DARK)
        self.tmp.cleanup()

    def test_font_styles_toast_wiring_security_descriptions_and_responsive_layouts(self) -> None:
        w = self.window
        st = w.settings_page

        # Font style combos exist, refresh on family change, persist, reset, and keep hierarchy.
        self.assertGreaterEqual(st.ui_font_style_combo.count(), 1)
        self.assertGreaterEqual(st.mono_font_style_combo.count(), 1)
        st.ui_font_combo.addItem("TestCustomUI", "TestCustomUI")
        st.mono_font_combo.addItem("TestCustomMono", "TestCustomMono")
        with patch("app.ui.theme.available_font_styles", return_value=[("Regular", 400, False), ("Medium", 500, False), ("Bold Italic", 700, True)]):
            st.ui_font_combo.setCurrentIndex(st.ui_font_combo.findData("TestCustomUI"))
            st.mono_font_combo.setCurrentIndex(st.mono_font_combo.findData("TestCustomMono"))
            self._app.processEvents()
            ui_styles = [st.ui_font_style_combo.itemData(i) for i in range(st.ui_font_style_combo.count())]
            self.assertIn("Medium", ui_styles)
            st.ui_font_style_combo.setCurrentIndex(st.ui_font_style_combo.findData("Medium"))
            st.mono_font_style_combo.setCurrentIndex(st.mono_font_style_combo.findData("Bold Italic"))
            st.ui_font_size_spin.setValue(15)
            self._app.processEvents()

        # Rapid font changes coalesce into a single toast_id="font_settings" popup.
        self.assertEqual(w.settings.ui_font_family, "TestCustomUI")
        self.assertEqual(w.settings.ui_font_style, "Medium")
        self.assertEqual(w.settings.mono_font_style, "Bold Italic")
        self.assertEqual(len(w.toasts.active_toasts()), 1)
        self.assertEqual(w.toasts.active_toasts()[0].toast_id, "font_settings")

        reloaded = Settings.load()
        self.assertEqual(reloaded.ui_font_style, "Medium")
        self.assertEqual(reloaded.mono_font_style, "Bold Italic")

        qss = theme.page_stylesheet()
        self.assertIn("font-weight: 500;", qss)
        self.assertIn("font-weight: 700;", qss)  # Heading hierarchy stays bold >= 700.

        st.font_reset_btn.click()
        self._app.processEvents()
        self.assertEqual(w.settings.ui_font_style, "")
        self.assertEqual(w.settings.mono_font_style, "")

        # DevicesPage toast_requested reaches MainWindow.toasts.
        w.devices_page.toast_requested.emit("Ping completed")
        self._app.processEvents()
        self.assertTrue(any(item.title_text == "Ping completed" for item in w.toasts.active_toasts()))

        # App update download progress -> success transition via rich_toast_requested.
        st._on_download_started()
        st._on_updater_progress(45, 100)
        self._app.processEvents()
        upd_toasts = [item for item in w.toasts.active_toasts() if item.toast_id == "app_update"]
        self.assertEqual(len(upd_toasts), 1)
        self.assertEqual(upd_toasts[0].variant, TOAST_PROGRESS)
        self.assertEqual(upd_toasts[0].progress, 45)

        w._on_rich_toast_requested({
            "toast_id": "app_update",
            "variant": TOAST_SUCCESS,
            "title": "Готово",
            "description": "Пакет проверен",
            "timeout_ms": 2000,
        })
        self._app.processEvents()
        upd_toasts = [item for item in w.toasts.active_toasts() if item.toast_id == "app_update"]
        self.assertEqual(len(upd_toasts), 1)
        self.assertEqual(upd_toasts[0].variant, TOAST_SUCCESS)

        # Error toast carries a Details action.
        w._show_page_toast("Write error on gateway", TOAST_ERROR, toast_id="err_sample")
        self._app.processEvents()
        err_item = next(item for item in w.toasts.active_toasts() if item.toast_id == "err_sample")
        self.assertIsNotNone(err_item._action_btn)

        # Seed an OAuth client so SecurityPage populates tools_table, then check RU/EN descriptions.
        issuer, resource_url = canonical_oauth_urls(w._effective_oauth_url())
        oauth_store = OAuthStore(self.oauth_path, issuer, resource_url)
        oauth_store.bind_owner("owner-secret-token-ui")
        oauth_store.save_client(
            OAuthClientInformationFull(
                client_id="cid-ui-security",
                client_name="Security UI Client",
                client_secret="sec-ui-client",
                redirect_uris=[AnyHttpUrl("http://127.0.0.1:9002/cb")],
            )
        )
        oauth_store.mark_approved("cid-ui-security")

        sec = w.security_page
        sec.refresh_snapshot_sync()
        for lang in (LANG_RU, LANG_EN):
            w.set_language(lang)
            sec.refresh_snapshot_sync()
            self._app.processEvents()
            self.assertGreater(sec.tools_table.rowCount(), 0)
            row_names = {sec.tools_table.item(r, 0).text() for r in range(sec.tools_table.rowCount())}
            self.assertTrue(set(DEFAULT_REGISTRY.registered_names()).issubset(row_names))
            for r in range(min(15, sec.tools_table.rowCount())):
                desc_text = sec.tools_table.item(r, 2).text().strip()
                self.assertTrue(desc_text, f"Empty description at row {r} for {lang}")
                self.assertNotIn("tool.desc.", desc_text)

        # GatewayPage and ExtensionsPage keep compact info icon headers without bulky callout.
        self.assertIsNone(getattr(w.gateway_page, "tool_policy_note", None))
        self.assertTrue(bool(w.gateway_page.tool_policy_info.toolTip().strip()))
        self.assertIsNone(getattr(w.extensions_page, "tool_policy_note", None))
        self.assertTrue(bool(w.extensions_page.ext_tool_policy_info.toolTip().strip()))

        # Responsive geometry and theme switching without layout failures.
        for mode in (theme.THEME_LIGHT, theme.THEME_SYSTEM, theme.THEME_DARK):
            w.set_theme_mode(mode)
            for width, height in ((800, 540), (1366, 768)):
                w.resize(width, height)
                self._app.processEvents()
                self.assertGreaterEqual(w.width(), 800)


if __name__ == "__main__":
    unittest.main()
