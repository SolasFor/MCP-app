"""Integration tests for Stage A2 Block E: extension permissions UI, OAuth client loading, and versioned policy enforcement."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyHttpUrl

from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from app.ui import theme
from app.ui.i18n import LANG_EN, LANG_RU, i18n
from app.ui.pages.extensions_page import (
    ExtensionPermissionsDialog,
    ExtensionsPage,
    load_oauth_clients_for_extension_dialog,
)
from backend.extensions.manager import ExtensionManager
from backend.extensions.models import EXTENSION_POLICY_EXPLICIT, EXTENSION_POLICY_UNIFIED
from backend.extensions.packaging import create_extension_zip, generate_signing_keypair
from backend.extensions.store import ExtensionStore
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_store import OAuthStore, canonical_oauth_urls
from backend.security_center import SecurityCenterService


def _write_two_tool_ext(root: Path, *, version: str = "1.0.0", extra_tool: bool = False) -> None:
    root.mkdir(parents=True, exist_ok=True)
    tools = [
        {"name": "read_stats", "description": "Read workspace stats", "permission": "read_metrics", "read_only": True},
        {"name": "mutate_data", "description": "Modify workspace state", "permission": "git_write", "read_only": False},
    ]
    if extra_tool:
        tools.append({"name": "new_added_tool", "description": "New capability tool", "permission": "read_metrics", "read_only": True})
    manifest = {
        "id": "policy_ext",
        "name": "Policy Test Extension",
        "version": version,
        "api_version": "1.0",
        "entrypoint": "main.py",
        "description": "Stage A2 extension policy test",
        "min_profile": "allowlist",
        "permissions": ["read_metrics", "git_write"],
        "secret_keys": [],
        "tools": tools,
        "ui_components": [],
    }
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (root / "main.py").write_text(
        f"""
from backend.extensions.sdk import ExtensionApp

app = ExtensionApp("policy_ext", "{version}")

@app.tool("read_stats")
def read_stats() -> dict:
    return {{"tool": "read_stats", "v": "{version}"}}

@app.tool("mutate_data")
def mutate_data() -> dict:
    return {{"tool": "mutate_data", "v": "{version}"}}

@app.tool("new_added_tool")
def new_added_tool() -> dict:
    return {{"tool": "new_added_tool", "v": "{version}"}}

if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
""",
        encoding="utf-8",
    )


class StageA2ExtensionsPermissionsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._appdata_patch = patch("app.paths.user_data_dir", return_value=self.root)
        self._appdata_patch.start()
        self.oauth_url = "https://mcp-a2.example.com/mcp"
        self.issuer, self.resource_url = canonical_oauth_urls(self.oauth_url)
        self.oauth_db = self.root / "oauth" / "connections.sqlite3"
        self.oauth_store = OAuthStore(self.oauth_db, self.issuer, self.resource_url)
        self.oauth_store.bind_owner("owner-secret-token-a2")

        # Register 3 clients: 2 approved (including duplicate display name) + 1 unapproved + 1 other issuer.
        for cid, cname, approved in (
            ("cid-chatgpt-11111111", "ChatGPT", True),
            ("cid-chatgpt-22222222", "ChatGPT", True),
            ("cid-codex-33333333", "Codex", True),
            ("cid-pending-44444444", "PendingBot", False),
        ):
            self.oauth_store.save_client(
                OAuthClientInformationFull(
                    client_id=cid,
                    client_name=cname,
                    client_secret=f"secret-{cid}",
                    redirect_uris=[AnyHttpUrl("http://127.0.0.1:9000/cb")],
                )
            )
            if approved:
                self.oauth_store.mark_approved(cid)

        other_store = OAuthStore(self.oauth_db, "https://other.example.com", "https://other.example.com/mcp")
        other_store.save_client(
            OAuthClientInformationFull(
                client_id="cid-foreign-99999999",
                client_name="ForeignClient",
                client_secret="secret-foreign",
                redirect_uris=[AnyHttpUrl("http://127.0.0.1:9001/cb")],
            )
        )
        other_store.mark_approved("cid-foreign-99999999")

        self.priv, self.pub = generate_signing_keypair()
        self.ext_store = ExtensionStore(
            self.root / "extensions",
            secret_store=SecretStore(self.root / "secrets"),
        )
        self.ext_store.add_trusted_key("dev-key", self.pub)
        self.mgr = ExtensionManager(self.ext_store, redactor=SecretRedactor())
        src_v1 = self.root / "src_v1"
        _write_two_tool_ext(src_v1, version="1.0.0")
        zip_v1 = self.root / "ext_v1.zip"
        create_extension_zip(src_v1, zip_v1, private_key_b64=self.priv, key_id="dev-key")
        self.mgr.install_zip(
            zip_v1,
            grant_permissions=("read_metrics", "git_write"),
            enable_after_install=True,
        )

    def tearDown(self) -> None:
        self.mgr.shutdown_all()
        self._appdata_patch.stop()
        self._tmp.cleanup()

    def test_oauth_client_loader_filters_approved_disambiguates_and_isolates_issuer(self) -> None:
        clients, err = load_oauth_clients_for_extension_dialog(self.oauth_db, self.oauth_url)
        self.assertEqual(err, "")
        cids = [c["client_id"] for c in clients]
        self.assertEqual(
            set(cids),
            {"cid-chatgpt-11111111", "cid-chatgpt-22222222", "cid-codex-33333333"},
        )
        self.assertNotIn("cid-pending-44444444", cids)
        self.assertNotIn("cid-foreign-99999999", cids)
        # Duplicate display names receive short client_id suffix; secrets never exposed.
        chatgpt_labels = [c["display_name"] for c in clients if c["client_name"] == "ChatGPT"]
        self.assertEqual(len(chatgpt_labels), 2)
        self.assertNotEqual(chatgpt_labels[0], chatgpt_labels[1])
        self.assertNotIn("secret-", json.dumps(clients))

    def test_oauth_db_error_disables_save_and_protects_saved_rights(self) -> None:
        corrupt_db = self.root / "corrupt.sqlite3"
        corrupt_db.write_bytes(b"not a valid sqlite database")
        clients, err = load_oauth_clients_for_extension_dialog(corrupt_db, self.oauth_url)
        self.assertEqual(clients, [])
        self.assertTrue(bool(err))

        info = self.mgr.info("policy_ext")
        dlg = ExtensionPermissionsDialog(info, oauth_clients=clients, clients_error=err)
        try:
            self.assertFalse(dlg.save_btn.isEnabled())
            self.assertFalse(dlg.select_all_btn.isEnabled())
        finally:
            dlg.close()
            dlg.deleteLater()

    def test_dialog_search_select_clear_mode_toggle_and_themes_ru_en(self) -> None:
        clients, err = load_oauth_clients_for_extension_dialog(self.oauth_db, self.oauth_url)
        self.assertEqual(err, "")
        info = self.mgr.info("policy_ext")
        info["policy_version"] = EXTENSION_POLICY_UNIFIED
        info["allowed_clients"] = ["cid-chatgpt-11111111"]

        for lang in (LANG_RU, LANG_EN):
            i18n.set_language(lang)
            for mode in (theme.THEME_DARK, theme.THEME_LIGHT):
                theme.apply(self.app, mode)
                dlg = ExtensionPermissionsDialog(info, oauth_clients=clients)
                try:
                    dlg.show()
                    self.app.processEvents()
                    expected_title = "Доступ клиентов" if lang == LANG_RU else "Client Access"
                    self.assertIn(expected_title, dlg.windowTitle())
                    # Simplified client-access dialog omits mode radios, duplicate tool checklist, and capabilities grid.
                    self.assertFalse(hasattr(dlg, "radio_allowlist"))
                    self.assertFalse(hasattr(dlg, "radio_full"))
                    self.assertFalse(hasattr(dlg, "tools_section"))
                    self.assertFalse(hasattr(dlg, "approved_tools"))
                    self.assertEqual(dlg.allowed_clients(), ("cid-chatgpt-11111111",))

                    # Filtering does NOT drop previously checked clients, and Select All enables multi-client selection.
                    dlg.client_search.setText("Codex")
                    self.app.processEvents()
                    self.assertIn("cid-chatgpt-11111111", dlg.allowed_clients())
                    dlg.select_all_btn.click()
                    self.app.processEvents()
                    self.assertEqual(
                        set(dlg.allowed_clients()),
                        {"cid-chatgpt-11111111", "cid-codex-33333333"},
                    )
                    dlg.client_search.clear()
                    self.app.processEvents()
                    dlg.select_all_btn.click()
                    self.app.processEvents()
                    self.assertEqual(
                        set(dlg.allowed_clients()),
                        {"cid-chatgpt-11111111", "cid-chatgpt-22222222", "cid-codex-33333333"},
                    )

                    # Clear selection clears selected clients.
                    dlg.clear_selection_btn.click()
                    self.app.processEvents()
                    self.assertEqual(dlg.allowed_clients(), ())
                finally:
                    dlg.close()
                    dlg.deleteLater()
                    self.app.processEvents()

    def test_v2_policy_enforcement_legacy_compat_update_non_widening_and_live_reload(self) -> None:
        # 1. Fresh ZIP install defaults to unified v3: tools enabled globally, zero clients allowed by default.
        info_new = self.mgr.info("policy_ext")
        self.assertEqual(info_new["policy_version"], EXTENSION_POLICY_UNIFIED)
        self.assertEqual(info_new["allowed_clients"], [])
        self.assertEqual(info_new["disabled_tools"], [])
        self.assertEqual(info_new["approved_tools"], ["read_stats", "mutate_data"])
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("policy_ext", "read_stats", client_id="cid-chatgpt-11111111", client_profile="full")
        self.assertEqual(self.mgr.list_extensions(client_id="cid-chatgpt-11111111", client_profile="full"), [])
        self.assertEqual(
            self.mgr.call_tool("policy_ext", "read_stats", client_id="owner", client_profile="full")["result"]["tool"],
            "read_stats",
        )

        # 2. Fresh official install also uses identical unified v3 defaults (no auto client access).
        official_info = self.mgr.install_official("system_monitor", enable_after_install=True)
        self.assertEqual(official_info["policy_version"], EXTENSION_POLICY_UNIFIED)
        self.assertEqual(official_info["allowed_clients"], [])
        self.assertEqual(official_info["disabled_tools"], [])
        self.assertGreater(self.mgr.call_tool("system_monitor", "system_metrics")["result"]["ram_total_mb"], 0)
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("system_monitor", "system_metrics", client_id="cid-chatgpt-11111111", client_profile="full")

        # 3. Grant client access to cid-chatgpt-11111111 + disable mutate_data switch -> read_stats works, mutate_data blocked everywhere.
        self.mgr.set_client_access("policy_ext", ("cid-chatgpt-11111111",))
        self.mgr.set_tool_enabled("policy_ext", "mutate_data", False)
        self.assertEqual(
            self.mgr.call_tool("policy_ext", "read_stats", client_id="cid-chatgpt-11111111", client_profile="allowlist")["result"]["tool"],
            "read_stats",
        )
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("policy_ext", "read_stats", client_id="cid-chatgpt-11111111", client_profile="safe")
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("policy_ext", "mutate_data", client_id="cid-chatgpt-11111111", client_profile="full")
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("policy_ext", "mutate_data", client_id="owner", client_profile="full")
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("policy_ext", "read_stats", client_id="cid-codex-33333333", client_profile="full")

        # Client-scoped list_extensions never leaks disabled tools or unrelated client IDs.
        scoped = self.mgr.list_extensions(client_id="cid-chatgpt-11111111", client_profile="allowlist")
        self.assertEqual(len(scoped), 1)
        self.assertEqual([t["name"] for t in scoped[0]["tools"]], ["read_stats"])
        self.assertEqual(self.mgr.list_extensions(client_id="cid-codex-33333333", client_profile="full"), [])

        # Persists cleanly as v3 across restart without legacy access_mode / approved_tools in registry.json.
        self.mgr.shutdown_all()
        reopened_store = ExtensionStore(
            self.root / "extensions",
            secret_store=SecretStore(self.root / "secrets"),
        )
        reopened_mgr = ExtensionManager(reopened_store, redactor=SecretRedactor())
        try:
            persisted = reopened_mgr.info("policy_ext")
            self.assertEqual(persisted["policy_version"], EXTENSION_POLICY_UNIFIED)
            self.assertEqual(persisted["allowed_clients"], ["cid-chatgpt-11111111"])
            self.assertEqual(persisted["disabled_tools"], ["mutate_data"])
            raw_saved = json.loads(reopened_store.registry_path.read_text(encoding="utf-8"))
            self.assertEqual(raw_saved["extensions"]["policy_ext"]["policy_version"], EXTENSION_POLICY_UNIFIED)
            self.assertNotIn("access_mode", raw_saved["extensions"]["policy_ext"])
            self.assertNotIn("approved_tools", raw_saved["extensions"]["policy_ext"])
        finally:
            reopened_mgr.shutdown_all()

        # 4. Updating extension while clients already have access keeps new_added_tool disabled by default.
        src_v2 = self.root / "src_v2"
        _write_two_tool_ext(src_v2, version="2.0.0", extra_tool=True)
        zip_v2 = self.root / "ext_v2.zip"
        create_extension_zip(src_v2, zip_v2, private_key_b64=self.priv, key_id="dev-key")
        upd = self.mgr.update_zip("policy_ext", zip_v2)
        self.assertEqual(upd["policy_version"], EXTENSION_POLICY_UNIFIED)
        self.assertIn("new_added_tool", upd["disabled_tools"])
        self.assertIn("mutate_data", upd["disabled_tools"])
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("policy_ext", "new_added_tool", client_id="cid-chatgpt-11111111", client_profile="full")

        # 5. Non-widening migration Case A: legacy v2 allowlist (approved_tools=["read_stats"]) -> disables mutate_data & new_added_tool.
        raw_reg = json.loads(self.ext_store.registry_path.read_text(encoding="utf-8"))
        ext_entry = dict(raw_reg["extensions"]["policy_ext"])
        ext_entry["policy_version"] = EXTENSION_POLICY_EXPLICIT
        ext_entry["access_mode"] = "allowlist"
        ext_entry["allowed_clients"] = ["cid-chatgpt-11111111"]
        ext_entry["approved_tools"] = ["read_stats"]
        ext_entry["disabled_tools"] = []
        raw_reg["extensions"]["policy_ext"] = ext_entry
        self.ext_store.registry_path.write_text(json.dumps(raw_reg, indent=2), encoding="utf-8")

        migrated_v2_mgr = ExtensionManager(
            ExtensionStore(self.root / "extensions", secret_store=SecretStore(self.root / "secrets")),
            redactor=SecretRedactor(),
        )
        try:
            v2_info = migrated_v2_mgr.info("policy_ext")
            self.assertEqual(v2_info["policy_version"], EXTENSION_POLICY_UNIFIED)
            self.assertEqual(v2_info["allowed_clients"], ["cid-chatgpt-11111111"])
            self.assertEqual(set(v2_info["disabled_tools"]), {"mutate_data", "new_added_tool"})
            self.assertEqual(
                migrated_v2_mgr.call_tool("policy_ext", "read_stats", client_id="cid-chatgpt-11111111", client_profile="allowlist")["result"]["tool"],
                "read_stats",
            )
            with self.assertRaises(PermissionError):
                migrated_v2_mgr.call_tool("policy_ext", "mutate_data", client_id="cid-chatgpt-11111111", client_profile="full")
            with self.assertRaises(PermissionError):
                migrated_v2_mgr.call_tool("policy_ext", "mutate_data", client_id="owner", client_profile="full")
            persisted_reg = json.loads(self.ext_store.registry_path.read_text(encoding="utf-8"))
            self.assertEqual(persisted_reg["extensions"]["policy_ext"]["policy_version"], EXTENSION_POLICY_UNIFIED)
            self.assertNotIn("access_mode", persisted_reg["extensions"]["policy_ext"])
        finally:
            migrated_v2_mgr.shutdown_all()

        # 6. Non-widening migration Case B: legacy v2 full preserves client grants and previously disabled tools.
        raw_reg = json.loads(self.ext_store.registry_path.read_text(encoding="utf-8"))
        ext_entry = dict(raw_reg["extensions"]["policy_ext"])
        ext_entry["policy_version"] = EXTENSION_POLICY_EXPLICIT
        ext_entry["access_mode"] = "full"
        ext_entry["allowed_clients"] = ["cid-chatgpt-11111111", "cid-chatgpt-22222222"]
        ext_entry["approved_tools"] = []
        ext_entry["disabled_tools"] = ["mutate_data"]
        raw_reg["extensions"]["policy_ext"] = ext_entry
        self.ext_store.registry_path.write_text(json.dumps(raw_reg, indent=2), encoding="utf-8")

        migrated_full_mgr = ExtensionManager(
            ExtensionStore(self.root / "extensions", secret_store=SecretStore(self.root / "secrets")),
            redactor=SecretRedactor(),
        )
        try:
            full_info = migrated_full_mgr.info("policy_ext")
            self.assertEqual(full_info["policy_version"], EXTENSION_POLICY_UNIFIED)
            self.assertEqual(full_info["allowed_clients"], ["cid-chatgpt-11111111", "cid-chatgpt-22222222"])
            self.assertEqual(full_info["disabled_tools"], ["mutate_data"])
            with self.assertRaises(PermissionError):
                migrated_full_mgr.call_tool("policy_ext", "mutate_data", client_id="cid-chatgpt-22222222", client_profile="full")
            self.assertEqual(
                migrated_full_mgr.call_tool("policy_ext", "new_added_tool", client_id="cid-chatgpt-22222222", client_profile="allowlist")["result"]["tool"],
                "new_added_tool",
            )
        finally:
            migrated_full_mgr.shutdown_all()

        # 7. Non-widening migration Case C: legacy v1 (missing/v1 even with access_mode="full") keeps unapproved mutating tools disabled,
        # and unknown/future policy_version fails closed conservatively.
        for bad_ver, bad_mode, exp_clients, exp_disabled in (
            (None, "full", ["cid-codex-33333333"], ["mutate_data"]),
            (1, "full", ["cid-codex-33333333"], ["mutate_data"]),
            ("unknown", "full", ["cid-codex-33333333"], ["read_stats", "mutate_data", "new_added_tool"]),
            (99, "full", [], ["read_stats", "mutate_data", "new_added_tool"]),
        ):
            raw_reg = json.loads(self.ext_store.registry_path.read_text(encoding="utf-8"))
            ext_entry = dict(raw_reg["extensions"]["policy_ext"])
            if bad_ver is None:
                ext_entry.pop("policy_version", None)
            else:
                ext_entry["policy_version"] = bad_ver
            ext_entry["access_mode"] = bad_mode
            ext_entry["allowed_clients"] = ["cid-codex-33333333"]
            ext_entry["approved_tools"] = []
            ext_entry["disabled_tools"] = []
            raw_reg["extensions"]["policy_ext"] = ext_entry
            self.ext_store.registry_path.write_text(json.dumps(raw_reg, indent=2), encoding="utf-8")

            legacy_mgr = ExtensionManager(
                ExtensionStore(self.root / "extensions", secret_store=SecretStore(self.root / "secrets")),
                redactor=SecretRedactor(),
            )
            try:
                legacy_info = legacy_mgr.info("policy_ext")
                self.assertEqual(legacy_info["policy_version"], EXTENSION_POLICY_UNIFIED)
                self.assertEqual(legacy_info["allowed_clients"], exp_clients)
                self.assertEqual(legacy_info["disabled_tools"], exp_disabled)
                if "read_stats" not in exp_disabled:
                    self.assertEqual(
                        legacy_mgr.call_tool("policy_ext", "read_stats", client_id="cid-codex-33333333", client_profile="allowlist")["result"]["tool"],
                        "read_stats",
                    )
                else:
                    with self.assertRaises(PermissionError):
                        legacy_mgr.call_tool("policy_ext", "read_stats", client_id="cid-codex-33333333", client_profile="allowlist")
                with self.assertRaises(PermissionError):
                    legacy_mgr.call_tool("policy_ext", "mutate_data", client_id="cid-codex-33333333", client_profile="allowlist")
            finally:
                legacy_mgr.shutdown_all()

        # 8. SecurityCenter parity (incl. all-tools-disabled -> inaccessible) and min_profile="full".
        self.mgr.set_capabilities("policy_ext", ("read_metrics", "git_write"))
        self.mgr.set_client_access("policy_ext", ("cid-chatgpt-11111111",))
        self.mgr.set_all_tools_enabled("policy_ext", True)
        self.mgr.set_tool_enabled("policy_ext", "mutate_data", False)
        ev = SecurityCenterService(
            desktop_policy_path=self.root / "desktop.json",
            oauth_store_path=self.oauth_db,
            oauth_url=self.oauth_url,
            default_profile="allowlist",
            extensions_dir=self.root / "extensions",
        )
        snap = ev.build_snapshot(online=True)
        by_id = {c["client_id"]: c for c in snap["clients"]}
        self.assertEqual(by_id["cid-chatgpt-11111111"]["resource_access"]["extensions"]["accessible_ids"], ["policy_ext"])
        self.assertEqual(by_id["cid-codex-33333333"]["resource_access"]["extensions"]["accessible"], 0)
        self.mgr.set_all_tools_enabled("policy_ext", False)
        snap_disabled = ev.build_snapshot(online=True)
        by_id_disabled = {c["client_id"]: c for c in snap_disabled["clients"]}
        self.assertEqual(by_id_disabled["cid-chatgpt-11111111"]["resource_access"]["extensions"]["accessible"], 0)
        self.mgr.set_all_tools_enabled("policy_ext", True)
        ExecutionApprovals(self.oauth_store).set_client_profile("cid-chatgpt-11111111", "safe")
        snap_safe = ev.build_snapshot(online=True)
        by_id_safe = {c["client_id"]: c for c in snap_safe["clients"]}
        self.assertEqual(by_id_safe["cid-chatgpt-11111111"]["resource_access"]["extensions"]["accessible"], 0)

        src_full = self.root / "src_minfull"
        _write_two_tool_ext(src_full, version="1.0.0")
        mjson = json.loads((src_full / "manifest.json").read_text(encoding="utf-8"))
        mjson["id"] = "full_only_ext"
        mjson["min_profile"] = "full"
        (src_full / "manifest.json").write_text(json.dumps(mjson), encoding="utf-8")
        zip_full = self.root / "full_only.zip"
        create_extension_zip(src_full, zip_full, private_key_b64=self.priv, key_id="dev-key")
        self.mgr.install_zip(
            zip_full,
            grant_permissions=("read_metrics",),
            enable_after_install=True,
            allowed_clients=("cid-codex-33333333",),
        )
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("full_only_ext", "read_stats", client_id="cid-codex-33333333", client_profile="allowlist")
        self.assertEqual(
            self.mgr.call_tool("full_only_ext", "read_stats", client_id="cid-codex-33333333", client_profile="full")["result"]["tool"],
            "read_stats",
        )

    def test_extensions_page_passes_real_clients_and_cancel_leaves_policy_unchanged(self) -> None:
        page = ExtensionsPage(
            extensions_dir=self.root / "extensions",
            secret_store=SecretStore(self.root / "secrets"),
            redactor=SecretRedactor(),
            oauth_store_path_fn=lambda: self.oauth_db,
            oauth_url_provider=lambda: self.oauth_url,
        )
        try:
            before = page.manager.info("policy_ext")
            with patch("app.ui.pages.extensions_page.ExtensionPermissionsDialog.exec", return_value=0):
                page._edit_permissions_extension(before)
            after = page.manager.info("policy_ext")
            self.assertEqual(after["policy_version"], before["policy_version"])
            self.assertEqual(after["allowed_clients"], before["allowed_clients"])
            self.assertEqual(after["disabled_tools"], before["disabled_tools"])

            # Accepting dialog updates only allowed_clients via set_client_access without touching disabled_tools or capabilities.
            with (
                patch("app.ui.pages.extensions_page.ExtensionPermissionsDialog.exec", return_value=1),
                patch(
                    "app.ui.pages.extensions_page.ExtensionPermissionsDialog.allowed_clients",
                    return_value=("cid-chatgpt-11111111", "cid-codex-33333333"),
                ),
            ):
                page._edit_permissions_extension(after)
            accepted = page.manager.info("policy_ext")
            self.assertEqual(accepted["allowed_clients"], ["cid-chatgpt-11111111", "cid-codex-33333333"])
            self.assertEqual(accepted["granted_permissions"], before["granted_permissions"])
            self.assertEqual(accepted["disabled_tools"], before["disabled_tools"])
        finally:
            page.shutdown()
            page.deleteLater()
            self.app.processEvents()


if __name__ == "__main__":
    unittest.main()
