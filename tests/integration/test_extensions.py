"""Integration tests for Stage 9 Extensions: out-of-process IPC, update/rollback, crash recovery, official catalog & GUI."""
from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import asyncio
import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from PyQt6.QtWidgets import QApplication
from mcp.server.auth.provider import AccessToken
from mcp.shared.auth import OAuthClientInformationFull

from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from app.ui import theme
from app.ui.i18n import LANG_EN, LANG_RU, i18n
from app.ui.pages.extensions_page import ExtensionOwnerSettingsDialog, ExtensionSecretsDialog, ExtensionsPage
from backend.extensions.manager import ExtensionManager
from backend.extensions.packaging import create_extension_zip, generate_signing_keypair
from backend.extensions.store import ExtensionStore
from tests.fixtures.n07a_environment import assert_server_isolated, isolated_server


def _make_signed_ext(
    root: Path,
    *,
    version: str,
    priv_b64: str,
    key_id: str,
    zip_path: Path,
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    manifest = {
        "id": "note_counter",
        "name": "Note Counter",
        "version": version,
        "api_version": "1.0",
        "entrypoint": "main.py",
        "description": "Test stateful extension",
        "permissions": ["read_metrics"],
        "secret_keys": ["EXT_TOKEN"],
        "tools": [
            {"name": "write_and_read", "description": "Persist note and read version", "permission": "read_metrics", "read_only": True},
            {"name": "crash_worker", "description": "Simulate worker crash", "permission": "read_metrics", "read_only": True},
        ],
        "ui_components": [
            {"id": "c1", "type": "status_card", "title": "Note Counter"},
        ],
    }
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (root / "main.py").write_text(
        f"""
import os
from pathlib import Path
from backend.extensions.sdk import ExtensionApp

app = ExtensionApp("note_counter", "{version}")

@app.tool("write_and_read")
def write_and_read(append_line: str = "") -> dict:
    note_file = app.data_dir / "state.txt"
    if append_line:
        prev = note_file.read_text(encoding="utf-8") if note_file.is_file() else ""
        note_file.write_text(prev + append_line + "\\n", encoding="utf-8")
    content = note_file.read_text(encoding="utf-8") if note_file.is_file() else ""
    return {{
        "version": "{version}",
        "pid": os.getpid(),
        "has_core_token": "MCP_SECRET_TOKEN" in os.environ,
        "ext_secret_present": bool(app.secret("EXT_TOKEN")),
        "ext_secret_echo": app.secret("EXT_TOKEN"),
        "content": content,
    }}

@app.tool("crash_worker")
def crash_worker() -> dict:
    os._exit(1)

@app.ui_provider()
def ui() -> dict:
    return {{"version": "{version}"}}

if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
""",
        encoding="utf-8",
    )
    create_extension_zip(root, zip_path, private_key_b64=priv_b64, key_id=key_id)


class ExtensionsIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        i18n.set_language(LANG_RU)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.redactor = SecretRedactor(["CORE_SUPER_SECRET_TOKEN"])
        self.store = ExtensionStore(
            self.root / "extensions",
            secret_store=SecretStore(self.root / "secrets"),
        )
        self.mgr = ExtensionManager(self.store, redactor=self.redactor)

    def tearDown(self) -> None:
        self.mgr.shutdown_all()
        i18n.set_language(LANG_RU)
        theme.apply(self.app, theme.THEME_DARK)
        self.tmp.cleanup()

    def test_install_ipc_secret_update_rollback_and_crash_recovery(self) -> None:
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("ci-sign", pub)
        zip_v1 = self.root / "ext-1.0.0.zip"
        zip_v2 = self.root / "ext-1.1.0.zip"
        _make_signed_ext(self.root / "src1", version="1.0.0", priv_b64=priv, key_id="ci-sign", zip_path=zip_v1)
        _make_signed_ext(self.root / "src2", version="1.1.0", priv_b64=priv, key_id="ci-sign", zip_path=zip_v2)

        os.environ["MCP_SECRET_TOKEN"] = "CORE_SUPER_SECRET_TOKEN"
        try:
            self.mgr.install_zip(zip_v1, grant_permissions=("read_metrics",), enable_after_install=True)
            self.mgr.set_secret("note_counter", "EXT_TOKEN", "ext-secret-value-999")
            r1 = self.mgr.call_tool("note_counter", "write_and_read", {"append_line": "first"})["result"]
            self.assertEqual(r1["version"], "1.0.0")
            self.assertNotEqual(r1["pid"], os.getpid())
            self.assertFalse(r1["has_core_token"])
            self.assertTrue(r1["ext_secret_present"])
            # Output secret must be redacted before reaching caller/logs
            self.assertNotIn("ext-secret-value-999", r1["ext_secret_echo"])
            self.assertIn("first", r1["content"])

            # Disable -> blocks tool calls
            self.mgr.disable("note_counter")
            with self.assertRaises(PermissionError):
                self.mgr.call_tool("note_counter", "write_and_read", {})

            # Update v1.1.0 -> preserves data & settings
            self.mgr.enable("note_counter")
            self.mgr.update_zip("note_counter", zip_v2)
            r2 = self.mgr.call_tool("note_counter", "write_and_read", {"append_line": "second"})["result"]
            self.assertEqual(r2["version"], "1.1.0")
            self.assertIn("first", r2["content"])
            self.assertIn("second", r2["content"])

            # Simulate worker crash -> core survives and next call restarts cleanly
            with self.assertRaises(RuntimeError):
                self.mgr.call_tool("note_counter", "crash_worker", {})
            self.assertEqual(self.mgr.status("note_counter").state, "crashed")
            r_after = self.mgr.call_tool("note_counter", "write_and_read", {})["result"]
            self.assertEqual(r_after["version"], "1.1.0")
            self.assertNotEqual(r_after["pid"], r2["pid"])

            # Rollback to v1.0.0 -> restores v1.0.0 while preserving data dir
            self.mgr.rollback("note_counter")
            r_rb = self.mgr.call_tool("note_counter", "write_and_read", {})["result"]
            self.assertEqual(r_rb["version"], "1.0.0")
            self.assertIn("second", r_rb["content"])
        finally:
            os.environ.pop("MCP_SECRET_TOKEN", None)

    def test_official_extensions_and_oauth_tools_roundtrip(self) -> None:
        cat = {c["id"] for c in self.mgr.list_catalog()}
        self.assertTrue({"system_monitor", "docker_manager", "browser_automation"} <= cat)
        self.assertNotIn("git_manager", cat)
        legacy_cat = {c["id"] for c in self.mgr.list_catalog(include_legacy=True)}
        self.assertIn("git_manager", legacy_cat)

        official_info = self.mgr.install_official("system_monitor", enable_after_install=True)
        self.assertEqual(official_info["policy_version"], 3)
        self.assertEqual(official_info["allowed_clients"], [])
        self.assertEqual(official_info["disabled_tools"], [])
        self.assertEqual(official_info["approved_tools"], ["system_metrics", "top_processes"])
        metrics = self.mgr.call_tool("system_monitor", "system_metrics")["result"]
        self.assertGreater(metrics["ram_total_mb"], 0)

        # Git manager on a fresh temporary git repository
        repo = self.root / "repo"
        repo.mkdir()
        subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True)
        (repo / "README.txt").write_text("hi\n", encoding="utf-8")
        subprocess.run(["git", "add", "README.txt"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
        self.mgr.install_official("git_manager", enable_after_install=True)
        gst = self.mgr.call_tool("git_manager", "git_repo_status", {"repo_path": str(repo)})["result"]
        self.assertEqual(gst["changed_count"], 0)

        # Verify backend.server extension_* OAuth tools enforce profiles & return live extension output
        outer_appdata = self.root / "outer_sentinel_appdata"
        outer_local = self.root / "outer_sentinel_localappdata"
        outer_home = self.root / "outer_sentinel_home"
        canary_client = "canary-ext-client-isolation-test"
        srv_root = self.root / "srv_iso"
        with patch.dict(
            os.environ,
            {
                "APPDATA": str(outer_appdata),
                "LOCALAPPDATA": str(outer_local),
                "USERPROFILE": str(outer_home),
                "HOME": str(outer_home),
            },
            clear=False,
        ):
            with isolated_server(srv_root, MCP_SECRET_TOKEN="canary-ext-owner-token-isolation") as server:
                assert_server_isolated(server, srv_root)
                from backend.oauth_execution import ExecutionApprovals
                from backend.oauth_store import OAuthStore

                store = OAuthStore(
                    self.root / "srv_oauth.sqlite3",
                    issuer=server.BASE_URL,
                    resource_url=server.RESOURCE_URL,
                )
                exec_app = ExecutionApprovals(store, default_profile="safe")
                store.save_client(
                    OAuthClientInformationFull(
                        client_id=canary_client,
                        client_name="Ext Client",
                        redirect_uris=["http://127.0.0.1:19995/cb"],
                        token_endpoint_auth_method="none",
                    )
                )
                store.mark_approved(canary_client)
                exec_app.set_client_profile(canary_client, "allowlist")
                tok = AccessToken(token="t", client_id=canary_client, scopes=["mcp:read"], resource=server.RESOURCE_URL)
                fake_prov = type("_P", (), {"store": store})()
                with patch("backend.tool_permissions.get_access_token", return_value=tok), patch.object(
                    server, "EXTENSION_STORE", self.store
                ), patch.object(server, "EXTENSION_MANAGER", self.mgr), patch.object(
                    server, "oauth_provider", fake_prov
                ), patch.object(
                    server, "oauth_execution", exec_app
                ):
                    # Fresh official installs default to v2 deny-by-default for OAuth clients until owner grants access.
                    listed_before = asyncio.run(server.extension_list())
                    self.assertFalse(any(x["id"] == "system_monitor" for x in listed_before["installed"]))
                    denied_call = asyncio.run(server.extension_call_tool("system_monitor", "system_metrics", {}))
                    self.assertEqual(denied_call.get("category"), "permission")
                    self.assertIn("Extension denied", str(denied_call.get("error") or ""))

                    # Explicit owner grant enables scoped discovery and tool call while keeping profile limits.
                    self.mgr.set_permissions(
                        "system_monitor",
                        tuple(official_info["granted_permissions"]),
                        allowed_clients=(canary_client,),
                        approved_tools=("system_metrics",),
                        access_mode="allowlist",
                    )
                    listed = asyncio.run(server.extension_list())
                    self.assertTrue(any(x["id"] == "system_monitor" for x in listed["installed"]))
                    called = asyncio.run(server.extension_call_tool("system_monitor", "system_metrics", {}))
                    self.assertGreater(called["result"]["cpu_count"], 0)
                    # extension_enable requires full profile
                    with self.assertRaises(PermissionError):
                        asyncio.run(server.extension_enable("system_monitor"))

        self.assertFalse((outer_appdata / "MCPApp").exists())
        self.assertFalse(outer_appdata.exists())
        self.assertFalse(outer_local.exists())
        self.assertFalse(outer_home.exists())

    def test_contextual_sdk_oauth_revocation_and_grant_expiry(self) -> None:
        from backend.oauth_execution import ExecutionApprovals
        from backend.oauth_store import OAuthStore

        cid = "context-fixture-client"
        src = self.root / "context-src"
        src.mkdir()
        manifest = {
            "id": "context_fixture",
            "name": "Context fixture",
            "version": "1.0.0",
            "api_version": "1.3",
            "entrypoint": "main.py",
            "tools": [{"name": "identify", "read_only": True}],
        }
        (src / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        (src / "main.py").write_text(
            "import uuid\n"
            "from backend.extensions.sdk import ExtensionApp\n"
            "app = ExtensionApp('context_fixture', '1.0.0', api_version='1.3')\n"
            "epoch = uuid.uuid4().hex\n"
            "@app.tool('identify')\n"
            "def identify(client_id='forged'):\n"
            "    ctx = app.caller_context\n"
            "    return {'epoch': epoch, 'client': ctx.client_id, 'scope': ctx.scope, 'profile': ctx.profile}\n"
            "if __name__ == '__main__':\n"
            "    raise SystemExit(app.run_stdio())\n",
            encoding="utf-8",
        )
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("context-ci", pub)
        pkg = self.root / "context.zip"
        create_extension_zip(src, pkg, private_key_b64=priv, key_id="context-ci")
        self.mgr.install_zip(pkg, enable_after_install=True, allowed_clients=(cid,))
        self.mgr.set_permissions("context_fixture", (), allowed_clients=(cid,),
                                 approved_tools=("identify",), access_mode="allowlist")
        with isolated_server(self.root / "context-server") as server:
            assert_server_isolated(server, self.root / "context-server")
            store = OAuthStore(self.root / "context-oauth.sqlite3", server.BASE_URL, server.RESOURCE_URL)
            execution = ExecutionApprovals(store, default_profile="safe")
            store.save_client(OAuthClientInformationFull(
                client_id=cid, client_name="Context fixture",
                redirect_uris=["http://127.0.0.1:19995/cb"], token_endpoint_auth_method="none",
            ))
            store.mark_approved(cid)
            execution.set_client_profile(cid, "allowlist")
            principal = AccessToken(token="fixture", client_id=cid, scopes=["mcp:read"], resource=server.RESOURCE_URL)
            fake_provider = type("_P", (), {"store": store})()
            with patch("backend.tool_permissions.get_access_token", return_value=principal), patch.object(
                server, "EXTENSION_MANAGER", self.mgr
            ), patch.object(server, "oauth_provider", fake_provider), patch.object(
                server, "oauth_execution", execution
            ):
                def call():
                    return asyncio.run(server.extension_call_tool("context_fixture", "identify", {"client_id": "forged"}))["result"]

                def reconcile():
                    return self.mgr.reconcile_contextual_workers(
                        server._contextual_extension_client_valid, server._contextual_extension_emergency
                    )

                first = call()
                self.assertEqual(first["client"], cid)
                self.assertEqual(first["profile"], "allowlist")
                self.assertEqual(reconcile(), 0)
                execution.set_client_tool_policy(cid, denied_tools=("extension_call_tool",))
                self.assertEqual(reconcile(), 1)
                execution.clear_client_tool_policy(cid)
                second = call()
                self.assertEqual(first["scope"], second["scope"])
                self.assertNotEqual(first["epoch"], second["epoch"])
                execution.grant_temporary_access(cid, profile="full", ttl_seconds=60)
                self.assertEqual(reconcile(), 1)
                elevated = call()
                self.assertEqual(elevated["profile"], "full")
                with patch("backend.oauth_execution.time.time", return_value=time.time() + 120):
                    self.assertEqual(reconcile(), 1)
                # Test an external persistent emergency-stop change.
                call()
                store.set_emergency_stop(True)
                self.assertEqual(reconcile(), 1)
                store.set_emergency_stop(False)
                call()
                store.revoke_client(cid)
                self.assertEqual(reconcile(), 1)
                with self.assertRaises(PermissionError):
                    asyncio.run(server.extension_call_tool("context_fixture", "identify", {}))

    def test_headless_extensions_gui_catalog_toggle_and_i18n(self) -> None:
        page = ExtensionsPage(
            extensions_dir=self.root / "gui_ext",
            secret_store=SecretStore(self.root / "gui_secrets"),
            redactor=self.redactor,
        )
        try:
            self.assertGreaterEqual(page.catalog_table.rowCount(), 3)
            cat_ids = {page.catalog_table.item(r, 0).text() for r in range(page.catalog_table.rowCount())}
            self.assertNotIn("git_manager", cat_ids)
            page.catalog_table.selectRow(0)
            self.assertFalse(hasattr(page, "install_official_btn"))
            install_action = next(
                action for action in page._build_catalog_row_menu(0) if action.key == "install"
            )
            self.assertTrue(install_action.enabled)
            install_action.callback()
            self.assertEqual(page.installed_table.rowCount(), 1)
            page.installed_table.selectRow(0)
            page.toggle_selected()
            self.assertIn(
                page.installed_table.item(0, 3).text(),
                ("Включение…", "Запуск…", "Работает"),
            )
            self.assertTrue(page.wait_for_pending_async(10.0))
            self.assertIn("Работает", page.installed_table.item(0, 3).text())

            i18n.set_language(LANG_EN)
            page.retranslate()
            self.assertEqual(page.install_zip_btn.text(), "Install ZIP…")
            self.assertIn("Running", page.installed_table.item(0, 3).text())
        finally:
            page.shutdown()

    def test_headless_extensions_secrets_dialog_set_and_clear(self) -> None:
        src = self.root / "sec_ext_src"
        src.mkdir()
        (src / "manifest.json").write_text(
            json.dumps({
                "id": "secret_ext",
                "name": "Secret Extension",
                "version": "1.0.0",
                "api_version": "1.3",
                "entrypoint": "main.py",
                "secret_keys": ["agentrouter_api_key"],
                "tools": [{"name": "status", "read_only": True}],
            }),
            encoding="utf-8",
        )
        (src / "main.py").write_text(
            "from backend.extensions.sdk import ExtensionApp\n"
            "app = ExtensionApp('secret_ext', '1.0.0', api_version='1.3')\n"
            "@app.tool('status')\n"
            "def status():\n"
            "    return {'configured': bool(app.secret('agentrouter_api_key'))}\n"
            "if __name__ == '__main__':\n"
            "    raise SystemExit(app.run_stdio())\n",
            encoding="utf-8",
        )
        priv, pub = generate_signing_keypair()
        pkg = self.root / "secret_ext.zip"
        create_extension_zip(src, pkg, private_key_b64=priv, key_id="sec-ui")

        page = ExtensionsPage(
            extensions_dir=self.root / "gui_sec_ext",
            secret_store=SecretStore(self.root / "gui_sec_secrets"),
            redactor=self.redactor,
        )
        try:
            page._store.add_trusted_key("sec-ui", pub)
            page.manager.install_zip(pkg, enable_after_install=True, allowed_clients=("owner",))
            page.refresh_all()
            actions = page._build_installed_row_menu(0)
            self.assertTrue(any(a.key == "secrets" for a in actions))

            # Set a secret via ExtensionSecretsDialog without reading/exposing it back in UI.
            info = page.manager.info("secret_ext")
            dlg = ExtensionSecretsDialog(info, parent=page)
            dlg._inputs["agentrouter_api_key"].setText("sk-ui-secret-987654321")
            with patch.object(ExtensionSecretsDialog, "exec", return_value=ExtensionSecretsDialog.DialogCode.Accepted):
                with patch("app.ui.pages.extensions_page.ExtensionSecretsDialog", return_value=dlg):
                    page._edit_secrets_extension(info)
            self.assertEqual(page.manager.configured_secret_keys("secret_ext"), ("agentrouter_api_key",))
            self.assertTrue(page.manager.call_tool("secret_ext", "status")["result"]["configured"])

            # Existing secret is never pre-populated into the dialog input; clearing removes it.
            info2 = page.manager.info("secret_ext")
            dlg2 = ExtensionSecretsDialog(info2, parent=page)
            self.assertEqual(dlg2._inputs["agentrouter_api_key"].text(), "")
            dlg2._clears["agentrouter_api_key"].setChecked(True)
            with patch.object(ExtensionSecretsDialog, "exec", return_value=ExtensionSecretsDialog.DialogCode.Accepted):
                with patch("app.ui.pages.extensions_page.ExtensionSecretsDialog", return_value=dlg2):
                    page._edit_secrets_extension(info2)
            self.assertEqual(page.manager.configured_secret_keys("secret_ext"), ())
            self.assertFalse(page.manager.call_tool("secret_ext", "status")["result"]["configured"])
        finally:
            page.shutdown()

    def test_headless_extensions_owner_settings_dialog_switches_profile_mode(self) -> None:
        src = self.root / "oset_ui_src"
        src.mkdir()
        (src / "manifest.json").write_text(
            json.dumps({
                "id": "oset_ui_ext",
                "name": "Owner Settings UI",
                "version": "1.0.0",
                "api_version": "1.3",
                "entrypoint": "main.py",
                "owner_settings": [
                    {
                        "key": "opencode_profile_mode",
                        "config_file": "owner-config.json",
                        "json_path": "opencode.profile_mode",
                        "type": "choice",
                        "choices": ["isolated", "existing"],
                        "default": "isolated",
                        "title": "OpenCode Profile Mode",
                    }
                ],
                "tools": [{"name": "ping", "read_only": True}],
            }),
            encoding="utf-8",
        )
        (src / "main.py").write_text(
            "from backend.extensions.sdk import ExtensionApp\n"
            "app = ExtensionApp('oset_ui_ext', '1.0.0', api_version='1.3')\n"
            "@app.tool('ping')\n"
            "def ping(): return {'ok': True}\n"
            "if __name__ == '__main__': raise SystemExit(app.run_stdio())\n",
            encoding="utf-8",
        )
        priv, pub = generate_signing_keypair()
        pkg = self.root / "oset_ui_ext.zip"
        create_extension_zip(src, pkg, private_key_b64=priv, key_id="oset-ui")

        page = ExtensionsPage(
            extensions_dir=self.root / "gui_oset_ext",
            secret_store=SecretStore(self.root / "gui_oset_secrets"),
            redactor=self.redactor,
        )
        try:
            page._store.add_trusted_key("oset-ui", pub)
            page.manager.install_zip(pkg, enable_after_install=True, allowed_clients=("owner",))
            page.refresh_all()
            actions = page._build_installed_row_menu(0)
            self.assertTrue(any(a.key == "owner_settings" for a in actions))

            for lang in (LANG_RU, LANG_EN):
                i18n.set_language(lang)
                for mode in (theme.THEME_DARK, theme.THEME_LIGHT):
                    theme.apply(self.app, mode)
                    info = page.manager.info("oset_ui_ext")
                    dlg = ExtensionOwnerSettingsDialog(info, parent=page)
                    combo = dlg._combos["opencode_profile_mode"]
                    combo.setCurrentIndex(combo.findData("existing"))
                    with patch.object(
                        ExtensionOwnerSettingsDialog,
                        "exec",
                        return_value=ExtensionOwnerSettingsDialog.DialogCode.Accepted,
                    ), patch("app.ui.pages.extensions_page.ExtensionOwnerSettingsDialog", return_value=dlg):
                        page._edit_owner_settings_extension(info)
                    dlg.close()

            self.assertEqual(
                page.manager.get_owner_settings("oset_ui_ext")[0]["current_value"],
                "existing",
            )
            cfg_path = page._store.data_dir("oset_ui_ext") / "owner-config.json"
            self.assertEqual(
                json.loads(cfg_path.read_text(encoding="utf-8"))["opencode"]["profile_mode"],
                "existing",
            )

            # Seed independent isolated and existing settings; UI toggle preserves both profiles across switches
            distinct_profiles = {
                "isolated": {
                    "provider": "agentrouter",
                    "allowed_providers": ["agentrouter"],
                    "allowed_models": ["agentrouter/gpt-6.2-astra"],
                    "default_model": "agentrouter/gpt-6.2-astra",
                    "auth_mode": "profile_db",
                },
                "existing": {
                    "provider": "numes",
                    "allowed_providers": ["numes", "opencode"],
                    "allowed_models": [
                        "numes/deepseek/deepseek-v4.1-flash:free",
                        "opencode/big-pickle",
                    ],
                    "default_model": "opencode/big-pickle",
                    "auth_mode": "existing_profile",
                },
            }
            cfg_path.write_text(
                json.dumps({
                    "live_enabled": True,
                    "opencode": {"enabled": True, "profile_mode": "existing", "profiles": distinct_profiles},
                }),
                encoding="utf-8",
            )
            for next_mode in ("isolated", "existing"):
                info = page.manager.info("oset_ui_ext")
                dlg = ExtensionOwnerSettingsDialog(info, parent=page)
                combo = dlg._combos["opencode_profile_mode"]
                combo.setCurrentIndex(combo.findData(next_mode))
                with patch.object(
                    ExtensionOwnerSettingsDialog,
                    "exec",
                    return_value=ExtensionOwnerSettingsDialog.DialogCode.Accepted,
                ), patch("app.ui.pages.extensions_page.ExtensionOwnerSettingsDialog", return_value=dlg):
                    page._edit_owner_settings_extension(info)
                dlg.close()
                saved_oc = json.loads(cfg_path.read_text(encoding="utf-8"))["opencode"]
                self.assertEqual(saved_oc["profile_mode"], next_mode)
                self.assertEqual(saved_oc["profiles"], distinct_profiles)
        finally:
            page.shutdown()

    def test_n11_extensions_ui_provenance_official_warning_conflict_and_process_isolation(self) -> None:
        from app.ui.pages.extensions_page import ExtensionPermissionsDialog, InstallZipDialog, SilentMessageBox

        page = ExtensionsPage(extensions_dir=self.root / "ext_n11_ui")
        try:
            priv, pub = generate_signing_keypair()
            page.manager.store.add_trusted_key("ui-n11", pub)
            src = self.root / "src_n11_ui"
            _make_signed_ext(src, version="1.0.0", priv_b64=priv, key_id="ui-n11", zip_path=self.root / "tmp_n11.zip")
            mpath = src / "manifest.json"
            mdata = json.loads(mpath.read_text(encoding="utf-8"))
            mdata["official"] = True
            mdata["category"] = "utilities"
            mdata["publisher"] = "ThirdParty UI"
            mpath.write_text(json.dumps(mdata), encoding="utf-8")
            zip_path = self.root / "ui_n11_forged.zip"
            create_extension_zip(src, zip_path, private_key_b64=priv, key_id="ui-n11")

            i18n.set_language(LANG_EN)
            page.retranslate()
            dlg = InstallZipDialog(manager=page.manager, parent=page)
            dlg.load_zip_file(zip_path)
            self.assertIn("official=true", dlg.ext_desc_lbl.text())
            self.assertIn("utilities", dlg.ext_meta_lbl.text())
            self.assertIn("ThirdParty UI", dlg.ext_meta_lbl.text())
            dlg.close()

            page.manager.install_zip(zip_path, grant_permissions=("read_metrics",), enable_after_install=False)
            page.refresh_all()
            fields = dict(page._reference_extension_fields(0))
            self.assertEqual(fields["Category"], "utilities")
            self.assertIn("unverified", fields["Publisher"].lower())
            self.assertEqual(fields["Source"], "Signed ZIP package")
            self.assertIn("not an OS sandbox", fields["Execution"])

            # Stale permissions dialog refuses to overwrite concurrent client grant change
            stale_item = page._installed_at(0)
            assert stale_item is not None
            page.manager.set_client_access("note_counter", ("concurrent-client",))

            class _FakePermsDlg:
                def exec(self) -> int:
                    return ExtensionPermissionsDialog.DialogCode.Accepted

                def allowed_clients(self) -> tuple[str, ...]:
                    return ("stale-client",)

            with patch(
                "app.ui.pages.extensions_page.load_oauth_clients_for_extension_dialog",
                return_value=([("stale-client", "Stale"), ("concurrent-client", "Concurrent")], ""),
            ), patch(
                "app.ui.pages.extensions_page.ExtensionPermissionsDialog",
                return_value=_FakePermsDlg(),
            ), patch.object(SilentMessageBox, "warning") as warn_mock:
                page._edit_permissions_extension(stale_item)
            warn_mock.assert_called_once()
            self.assertEqual(page.manager.info("note_counter")["allowed_clients"], ["concurrent-client"])

            # External second manager instance mutating registry causes stale toggle/rollback/uninstall UI actions to fail closed.
            ext_store2 = ExtensionStore(self.root / "ext_n11_ui", secret_store=page.manager.store._secrets)
            ext_mgr2 = ExtensionManager(ext_store2)
            self.addCleanup(ext_mgr2.shutdown_all)

            page.refresh_all()
            stale_row = page._installed_at(0)
            assert stale_row is not None
            ext_mgr2.set_client_access("note_counter", ())  # external instance revokes all clients
            toggle_errs: list[tuple[str, str]] = []
            page.status_message.connect(lambda msg, lvl: toggle_errs.append((msg, lvl)))
            page._toggle_extension(stale_row)
            self.assertTrue(page.wait_for_pending_async(10.0))
            self.assertEqual(len(toggle_errs), 1)
            self.assertEqual(toggle_errs[0][1], "error")
            self.assertEqual(ext_mgr2.info("note_counter")["allowed_clients"], [])
            self.assertFalse(ext_mgr2.info("note_counter")["enabled"])

            stale_row2 = dict(stale_row)
            with patch.object(SilentMessageBox, "warning") as warn3:
                page._uninstall_extension(stale_row2)
            warn3.assert_called_once()
            self.assertEqual(ext_mgr2.info("note_counter")["id"], "note_counter")
        finally:
            page.shutdown()


if __name__ == "__main__":
    unittest.main()
