"""Integration tests for Stage A2.3 UI & Runtime Polish (Extensions, Workspace Server, Gateway)."""
from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from PyQt6.QtCore import QMimeData, QPoint, QPointF, Qt, QUrl
from PyQt6.QtGui import QDragEnterEvent, QDropEvent
from PyQt6.QtWidgets import QApplication, QCheckBox, QComboBox, QDialog, QLabel, QPushButton, QWidget

from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from app.ui import theme
from app.ui.components.safe_spin import SafeDoubleSpinBox, SafeSpinBox
from app.ui.gateway_add_wizard import AUTH_UI_OAUTH, AddMcpServerWizard
from app.ui.i18n import LANG_EN, LANG_RU, i18n
from app.ui.pages.extensions_page import ExtensionsPage, InstallZipDialog
from app.ui.pages.gateway_page import GatewayPage, GatewayServerDialog
from app.ui.pages.servers_page import ServerProfileDialog
from app.ui.pages.workspaces_page import WorkspacesPage
from backend.extensions.manager import ExtensionManager
from backend.extensions.models import EXTENSION_POLICY_EXPLICIT
from backend.extensions.packaging import create_extension_zip, file_sha256, generate_signing_keypair
from backend.extensions.store import ExtensionStore
from backend.gateway.models import (
    AUTH_BEARER,
    AUTH_HEADERS,
    TRANSPORT_SSE,
    TRANSPORT_STDIO,
    TRANSPORT_STREAMABLE_HTTP,
)
from backend.servers.store import ServerConfigStore
from backend.workspaces.models import WorkspaceProfile


def _make_extension_dir(root: Path, ext_id: str = "demo_ext", name: str = "Demo Ext") -> Path:
    ext_dir = root / ext_id
    ext_dir.mkdir(parents=True, exist_ok=True)
    (ext_dir / "main.py").write_text("print('hi')\n", encoding="utf-8")
    manifest = {
        "id": ext_id,
        "name": name,
        "version": "1.2.0",
        "api_version": "1.0",
        "entrypoint": "main.py",
        "description": "Demo test extension",
        "permissions": ["workspace_read", "network_local"],
        "tools": [
            {"name": "demo_read", "description": "Read something", "read_only": True},
            {"name": "demo_write", "description": "Write something", "read_only": False, "permission": "workspace_read"},
        ],
    }
    (ext_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return ext_dir


class StageA23UiPolishTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        i18n.set_language(LANG_RU)
        theme.apply(self.app, theme.THEME_DARK)

    def tearDown(self) -> None:
        i18n.set_language(LANG_RU)
        theme.apply(self.app, theme.THEME_DARK)

    # ------------------------------------------------------------------ Task A: Extensions
    def test_extension_install_dialog_preview_security_dnd_and_v2_flow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = ExtensionStore(root / "extensions", secret_store=SecretStore(root / "secrets"))
            priv, pub = generate_signing_keypair()
            store.add_trusted_key("test-key", pub)
            mgr = ExtensionManager(store, redactor=SecretRedactor())

            # Pre-existing extension must survive untouched
            pre_dir = _make_extension_dir(root / "src_pre", "existing_ext", "Existing Ext")
            pre_zip = root / "existing.zip"
            pre_sha = create_extension_zip(pre_dir, pre_zip)
            mgr.install_zip(pre_zip, expected_sha256=pre_sha, owner_confirmed=True)

            # Build unsigned, signed, invalid-sig, and path-traversal ZIPs
            unsigned_dir = _make_extension_dir(root / "src_uns", "unsigned_ext", "Unsigned Ext")
            unsigned_zip = root / "unsigned.zip"
            unsigned_sha = create_extension_zip(unsigned_dir, unsigned_zip)

            signed_dir = _make_extension_dir(root / "src_sig", "signed_ext", "Signed Ext")
            signed_zip = root / "signed.zip"
            create_extension_zip(signed_dir, signed_zip, private_key_b64=priv, key_id="test-key")

            bad_sig_dir = _make_extension_dir(root / "src_badsig", "badsig_ext", "Bad Sig Ext")
            bad_sig_zip = root / "badsig.zip"
            wrong_priv, _wrong_pub = generate_signing_keypair()
            create_extension_zip(bad_sig_dir, bad_sig_zip, private_key_b64=wrong_priv, key_id="test-key")

            traversal_zip = root / "traversal.zip"
            with zipfile.ZipFile(traversal_zip, "w") as zf:
                zf.writestr("../escape.txt", "bad")

            # 1. Empty dialog shows zero fake metadata & install disabled
            dlg = InstallZipDialog(manager=mgr)
            try:
                self.assertTrue(dlg.preview_panel.isHidden())
                self.assertFalse(dlg.install_btn.isEnabled())
                self.assertEqual(dlg.ext_name_lbl.text(), "")

                # 2. Browse picker loads valid unsigned ZIP
                with patch("app.ui.components.modal_shell.QFileDialog.getOpenFileName", return_value=(str(unsigned_zip), "")):
                    dlg.drop_zone.choose_btn.click()
                self.assertFalse(dlg.preview_panel.isHidden())
                self.assertEqual(dlg.ext_name_lbl.text(), "Unsigned Ext")
                self.assertEqual(dlg.computed_sha_label.toolTip(), unsigned_sha)

                # Copy computed SHA-256 button
                dlg.copy_sha_btn.click()
                self.assertEqual(QApplication.clipboard().text(), unsigned_sha)

                # Independent pin required: empty or mismatched pin keeps install disabled even when confirmed
                dlg.confirm_chk.setChecked(True)
                self.assertFalse(dlg.install_btn.isEnabled())
                dlg.sha_edit.setText("0" * 64)
                self.assertFalse(dlg.install_btn.isEnabled())
                dlg.sha_edit.setText(unsigned_sha)
                self.assertTrue(dlg.install_btn.isEnabled())

                # 3. Drag-and-drop loads signed ZIP cleanly
                mime = QMimeData()
                mime.setUrls([QUrl.fromLocalFile(str(signed_zip))])
                drag_ev = QDragEnterEvent(QPoint(10, 10), Qt.DropAction.CopyAction, mime, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
                dlg.drop_zone.dragEnterEvent(drag_ev)
                self.assertTrue(drag_ev.isAccepted())
                drop_ev = QDropEvent(QPointF(10, 10), Qt.DropAction.CopyAction, mime, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
                dlg.drop_zone.dropEvent(drop_ev)
                self.assertEqual(dlg.ext_name_lbl.text(), "Signed Ext")
                self.assertEqual(dlg.sha_edit.text(), "")
                dlg.confirm_chk.setChecked(True)
                self.assertTrue(dlg.install_btn.isEnabled())

                # 4. Invalid signature never downgrades to unsigned/SHA-256
                dlg.load_zip_file(bad_sig_zip)
                dlg.sha_edit.setText(file_sha256(bad_sig_zip))
                dlg.confirm_chk.setChecked(True)
                self.assertFalse(dlg.install_btn.isEnabled())

                # 5. Path traversal ZIP rejected
                dlg.load_zip_file(traversal_zip)
                self.assertFalse(dlg.install_btn.isEnabled())
                self.assertEqual(dlg.struct_text_lbl.objectName(), "ModalStatusErr")

                # 6. ZIP swap between preview and install is blocked
                swapped_zip = root / "swapped.zip"
                swapped_zip.write_bytes(signed_zip.read_bytes())
                dlg.load_zip_file(swapped_zip)
                dlg.confirm_chk.setChecked(True)
                self.assertTrue(dlg.install_btn.isEnabled())
                swapped_zip.write_bytes(unsigned_zip.read_bytes())
                with patch("app.ui.pages.extensions_page.SilentMessageBox.warning") as warn_mock:
                    dlg._on_accept()
                    warn_mock.assert_called_once()
                self.assertEqual(dlg.result(), QDialog.DialogCode.Rejected)
                self.assertEqual(dlg.ext_name_lbl.text(), "Unsigned Ext")
            finally:
                dlg.close()

            # 7. Cancel on ExtensionsPage leaves state unchanged; Accept -> Permissions cancel keeps v2 deny-by-default
            page = ExtensionsPage(
                extensions_dir=root / "extensions",
                secret_store=SecretStore(root / "secrets"),
                oauth_store_path_fn=lambda: root / "oauth" / "connections.sqlite3",
            )
            try:
                with patch("app.ui.pages.extensions_page.InstallZipDialog") as dlg_cls:
                    dlg_cls.return_value.exec.return_value = QDialog.DialogCode.Rejected
                    page.install_zip_interactive()
                self.assertIsNone(page.manager.store.get("signed_ext"))

                with (
                    patch.object(InstallZipDialog, "exec", return_value=QDialog.DialogCode.Accepted),
                    patch.object(InstallZipDialog, "effective_expected_sha256", return_value=file_sha256(signed_zip)),
                    patch("app.ui.pages.extensions_page.ExtensionPermissionsDialog") as perm_cls,
                ):
                    perm_cls.return_value.exec.return_value = QDialog.DialogCode.Rejected
                    orig_init = InstallZipDialog.__init__

                    def _preloaded_init(self_dlg, *args, **kwargs):
                        orig_init(self_dlg, *args, **kwargs)
                        self_dlg.load_zip_file(signed_zip)
                        self_dlg.confirm_chk.setChecked(True)

                    with patch.object(InstallZipDialog, "__init__", _preloaded_init):
                        page.install_zip_interactive()
                    perm_cls.assert_called_once()

                installed = page.manager.store.get("signed_ext")
                assert installed is not None
                self.assertEqual(installed.policy_version, EXTENSION_POLICY_EXPLICIT)
                self.assertEqual(installed.access_mode, "allowlist")
                self.assertEqual(installed.allowed_clients, ())
                self.assertEqual(installed.approved_tools, ())
                self.assertFalse(installed.enabled)
                self.assertIsNotNone(page.manager.store.get("existing_ext"))
            finally:
                page.shutdown()
                page.close()

    # ------------------------------------------------------------------ Task B: Workspace Server
    def test_workspace_server_dialog_multi_ws_prefill_edit_and_cancel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws1_dir = root / "proj_alpha"
            ws2_dir = root / "proj_beta"
            ws1_dir.mkdir()
            ws2_dir.mkdir()

            srv_store = ServerConfigStore(root / "servers.json", secret_store=SecretStore(root / "secrets"))
            workspaces = {
                "ws_alpha": WorkspaceProfile(workspace_id="ws_alpha", name="Alpha", root_path=str(ws1_dir)),
                "ws_beta": WorkspaceProfile(workspace_id="ws_beta", name="Beta", root_path=str(ws2_dir)),
            }

            # 1. Opened from selected Workspace -> pre-fills cwd and checks current workspace
            dlg = ServerProfileDialog(
                srv_store,
                is_new=True,
                default_cwd=str(ws1_dir),
                workspaces=workspaces,
                selected_workspaces=("ws_alpha",),
            )
            try:
                self.assertEqual(dlg.cwd_edit.text(), str(ws1_dir))
                self.assertTrue(dlg.workspace_checks["ws_alpha"].isChecked())
                self.assertFalse(dlg.workspace_checks["ws_beta"].isChecked())
                self.assertFalse(dlg.advanced_section.is_expanded())
                self.assertEqual(dlg.save_btn.text(), "Добавить")

                # Multi-workspace selection & save
                dlg.name_edit.setText("api_srv")
                dlg.workspace_checks["ws_beta"].setChecked(True)
                dlg.advanced_section.set_expanded(True)
                dlg.secret_env_edit.setPlainText("API_KEY=super-secret-value")
                dlg._on_accept()
                self.assertEqual(dlg.result(), QDialog.DialogCode.Accepted)
                assert dlg.saved_profile is not None
                self.assertEqual(dlg.selected_workspaces, ("ws_alpha", "ws_beta"))
                srv_store.upsert_profile(dlg.saved_profile)
            finally:
                dlg.close()

            # 2. Edit preserves name read-only, lifecycle, and existing secret_refs when secret field left blank
            existing = srv_store.get_profile("api_srv")
            assert existing is not None
            edit_dlg = ServerProfileDialog(
                srv_store,
                existing=existing,
                is_new=False,
                workspaces=workspaces,
                selected_workspaces=("ws_alpha",),
            )
            try:
                self.assertTrue(edit_dlg.name_edit.isReadOnly())
                self.assertEqual(edit_dlg.save_btn.text(), "Сохранить")
                edit_dlg.cwd_edit.setText(str(ws2_dir))
                edit_dlg._on_accept()
                assert edit_dlg.saved_profile is not None
                self.assertEqual(edit_dlg.saved_profile.env_secret_refs, existing.env_secret_refs)
                self.assertEqual(edit_dlg.saved_profile.lifecycle, existing.lifecycle)
            finally:
                edit_dlg.close()

            # 3. Cancel makes zero changes to store or secrets
            cancel_dlg = ServerProfileDialog(
                srv_store,
                is_new=True,
                workspaces=workspaces,
                selected_workspaces=("ws_alpha",),
            )
            try:
                cancel_dlg.name_edit.setText("should_not_exist")
                cancel_dlg.secret_env_edit.setPlainText("LEAK=nope")
                cancel_dlg.reject()
                self.assertIsNone(srv_store.get_profile("should_not_exist"))
            finally:
                cancel_dlg.close()

            # 4. WorkspacesPage both flows work cleanly
            wpage = WorkspacesPage(
                config_path=root / "workspaces.json",
                history_dir=root / "history",
                servers_config_path=root / "servers.json",
                tasks_db_path=root / "tasks.sqlite3",
                tasks_spool_dir=root / "spool",
                tasks_artifacts_dir=root / "artifacts",
                secrets_dir=root / "secrets",
            )
            try:
                wpage.store.upsert_workspace(workspaces["ws_alpha"])
                wpage.reload()
                self.assertTrue(wpage.select_workspace("ws_alpha"))
                with patch("app.ui.pages.workspaces_page.ServerProfileDialog") as mock_dlg:
                    mock_dlg.return_value.exec.return_value = 0
                    wpage.add_server()
                    self.assertEqual(mock_dlg.call_args.kwargs["selected_workspaces"], ())
                    wpage.add_server_for_selected_workspace()
                    self.assertEqual(mock_dlg.call_args.kwargs["default_cwd"], str(ws1_dir))
                    self.assertEqual(mock_dlg.call_args.kwargs["selected_workspaces"], ("ws_alpha",))
            finally:
                wpage.shutdown()
                wpage.close()

    # ------------------------------------------------------------------ Tasks C, D, E: Gateway
    def test_gateway_page_cleanup_and_unified_add_import_modal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gpage = GatewayPage(config_path=root / "gateway" / "servers.json")
            try:
                # Task C: three-dots menu removed, empty-state CTA removed, single top-right Add button remains
                self.assertFalse(hasattr(gpage, "list_menu_btn"))
                self.assertFalse(hasattr(gpage, "_build_list_menu_specs"))
                self.assertTrue(gpage.empty_state.cta_button.isHidden())
                self.assertFalse(gpage.add_btn.isHidden())
                self.assertEqual(gpage.collection_toolbar._actions, (gpage.refresh_btn,))

                # Clicking Add opens unified modal directly on Manual mode
                wiz = AddMcpServerWizard(gpage.store, parent=gpage)
                try:
                    self.assertEqual(wiz._current_mode, AddMcpServerWizard.MODE_MANUAL)
                    self.assertEqual(wiz.windowTitle(), "Добавить MCP-сервер")
                    mf = wiz.manual_form

                    # Transport switching hides irrelevant fields & preserves unsaved values
                    self.assertEqual(mf.current_transport(), TRANSPORT_STREAMABLE_HTTP)
                    wiz.show()
                    self.app.processEvents()
                    mf.name_edit.setText("Remote Alpha")
                    mf.url_edit.setText("https://example.com/mcp")
                    mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_BEARER))
                    mf.bearer_edit.setText("tok-unsaved")
                    self.assertFalse(mf.stdio_container.isVisibleTo(wiz))
                    self.assertTrue(mf.remote_container.isVisibleTo(wiz))
                    self.assertTrue(mf.bearer_panel.isVisibleTo(wiz))
                    self.assertFalse(mf.headers_panel.isVisibleTo(wiz))

                    mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_HEADERS))
                    self.assertFalse(mf.bearer_panel.isVisibleTo(wiz))
                    self.assertTrue(mf.headers_panel.isVisibleTo(wiz))

                    mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_UI_OAUTH))
                    self.assertTrue(mf.oauth_panel.isVisibleTo(wiz))

                    mf.transport_bar.set_current(TRANSPORT_STDIO)
                    self.assertTrue(mf.stdio_container.isVisibleTo(wiz))
                    self.assertFalse(mf.remote_container.isVisibleTo(wiz))
                    mf.cmd_edit.setText("python")
                    mf.args_edit.setText('-m "my_server" "C:\\My Folder"')

                    # Switch back to SSE -> unsaved URL preserved, Stdio hidden
                    mf.transport_bar.set_current(TRANSPORT_SSE)
                    self.assertEqual(mf.url_edit.text(), "https://example.com/mcp")
                    self.assertFalse(mf.stdio_container.isVisibleTo(wiz))

                    # Switch back to Stdio -> save without executing command
                    mf.transport_bar.set_current(TRANSPORT_STDIO)
                    self.assertFalse(mf.advanced_section.is_expanded())
                    mf.advanced_section.set_expanded(True)
                    mf.env_editor.add_row(key="PLAIN_K", value="plain_v", is_secret=False)
                    mf.env_editor.add_row(key="API_SECRET", value="sec-val-123", is_secret=True)
                    mf.approve_chk.setChecked(True)
                    with patch("app.ui.gateway_add_wizard.probe_stdio_mcp_server") as probe_mock:
                        wiz._on_primary_clicked()
                        probe_mock.assert_not_called()
                    self.assertEqual(wiz.saved_server_ids, ["remote_alpha"])
                finally:
                    wiz.close()

                saved_stdio = gpage.store.get("remote_alpha")
                assert saved_stdio is not None
                self.assertEqual(saved_stdio.transport, TRANSPORT_STDIO)
                self.assertEqual(saved_stdio.url, "")  # irrelevant HTTP URL ignored
                self.assertEqual(saved_stdio.args, ("-m", "my_server", "C:\\My Folder"))
                self.assertEqual(saved_stdio.env, {"PLAIN_K": "plain_v"})
                self.assertIn("API_SECRET", saved_stdio.env_secret_refs)
                self.assertFalse(saved_stdio.enabled)
                self.assertFalse(saved_stdio.autostart)

                # Row context actions preserved after adding server
                gpage.reload()
                self.assertEqual(gpage.server_table.rowCount(), 1)
                row_keys = {spec.key for spec in gpage._build_row_menu(0)}
                self.assertEqual(row_keys, {"discover", "toggle", "edit", "copy_id", "delete"})

                # Inline tool toggle stays synchronized with GatewayServerDialog without auto-enabling server
                from backend.gateway.models import UpstreamToolEntry

                gpage._catalog_by_server["remote_alpha"] = [
                    UpstreamToolEntry("remote_alpha__alpha", "remote_alpha", "alpha", "", {}),
                    UpstreamToolEntry("remote_alpha__beta", "remote_alpha", "beta", "", {}),
                ]
                gpage.reload()
                gpage.server_table.selectRow(0)
                self.app.processEvents()
                alpha_sw = gpage._tool_switches["alpha"]
                self.assertTrue(alpha_sw.isEnabled())
                self.assertTrue(alpha_sw.isChecked())
                alpha_sw.setChecked(False)
                self.app.processEvents()
                updated_prof = gpage.store.get("remote_alpha")
                assert updated_prof is not None
                self.assertFalse(updated_prof.enabled)
                self.assertIn("alpha", updated_prof.denied_tools)
                saved_stdio = updated_prof

                # Edit dialog preserves existing secrets when left blank and does not leak them
                edit_dlg = GatewayServerDialog(gpage.store, existing=saved_stdio, is_new=False, parent=gpage)
                try:
                    self.assertTrue(edit_dlg.id_edit.isReadOnly())
                    self.assertNotIn("sec-val-123", json.dumps(edit_dlg.form.env_editor.collect(saved_stdio.env_secret_refs)[0]))
                    edit_dlg._on_accept()
                    assert edit_dlg.saved_profile is not None
                    self.assertEqual(edit_dlg.saved_profile.env_secret_refs, saved_stdio.env_secret_refs)
                finally:
                    edit_dlg.close()

                # Import JSON (clipboard + file + duplicate conflict handling + Review step)
                wiz_imp = AddMcpServerWizard(gpage.store, parent=gpage)
                try:
                    wiz_imp.set_mode(AddMcpServerWizard.MODE_JSON)
                    self.assertEqual(wiz_imp.windowTitle(), "Импорт MCP-сервера")

                    # Invalid JSON shows explicit error
                    wiz_imp.json_edit.setPlainText("{broken")
                    self.assertFalse(wiz_imp.primary_btn.isEnabled())
                    self.assertEqual(wiz_imp.json_status_lbl.objectName(), "ModalStatusErr")

                    # Clipboard paste
                    sample_json = json.dumps({
                        "mcpServers": {
                            "remote_alpha": {"command": "npx", "args": ["-y", "dup-pkg"]},
                            "fs_new": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"], "env": {"API_TOKEN": "tok-xyz"}},
                            "http_new": {"url": "https://api.example.com/mcp"},
                        }
                    })
                    QApplication.clipboard().setText(sample_json)
                    wiz_imp.paste_json_btn.click()
                    self.assertEqual(len(wiz_imp._json_checks), 3)
                    # Duplicate remote_alpha is unchecked by default
                    self.assertFalse(wiz_imp._json_checks[0][1].isChecked())
                    self.assertTrue(wiz_imp._json_checks[1][1].isChecked())
                    self.assertTrue(wiz_imp._json_checks[2][1].isChecked())

                    # Continue -> Review & Edit step
                    wiz_imp._on_primary_clicked()
                    self.assertTrue(wiz_imp._in_review)
                    self.assertNotIn("tok-xyz", wiz_imp.rev_import_secrets_chk.text())
                    self.assertIn("API_TOKEN", wiz_imp.rev_import_secrets_chk.text())
                    self.assertFalse(wiz_imp.primary_btn.isEnabled())
                    wiz_imp.rev_import_secrets_chk.setChecked(True)
                    wiz_imp.rev_confirm_chk.setChecked(True)
                    self.assertTrue(wiz_imp.primary_btn.isEnabled())

                    # File open button loads JSON file
                    json_file = root / "sample_import.json"
                    json_file.write_text(json.dumps({"mcpServers": {"file_srv": {"url": "https://file.example.com/mcp"}}}), encoding="utf-8")
                    wiz_imp._exit_review()
                    with patch("app.ui.gateway_add_wizard.QFileDialog.getOpenFileName", return_value=(str(json_file), "")):
                        wiz_imp.open_json_btn.click()
                    self.assertEqual(len(wiz_imp._json_checks), 1)
                    wiz_imp._on_primary_clicked()
                    wiz_imp.rev_confirm_chk.setChecked(True)
                    wiz_imp._on_primary_clicked()
                    self.assertEqual(wiz_imp.saved_server_ids, ["file_srv"])
                    file_prof = gpage.store.get("file_srv")
                    assert file_prof is not None
                    self.assertFalse(file_prof.enabled)
                    self.assertFalse(file_prof.autostart)
                finally:
                    wiz_imp.close()

                # AI Clients import: only existing sources shown; original config file untouched
                ai_cfg = root / "antigravity_mcp.json"
                orig_ai_text = json.dumps({"mcpServers": {"claude_fs": {"command": "uvx", "args": ["mcp-fs"], "env": {"TOKEN": "ai-secret"}}}})
                ai_cfg.write_text(orig_ai_text, encoding="utf-8")
                from backend.gateway.client_configs import DetectedClientSource
                fake_sources = [
                    DetectedClientSource("antigravity", "Antigravity", "Antigravity", ai_cfg, True, "json"),
                    DetectedClientSource("missing_cli", "Missing", "Missing", root / "none.json", False, "json"),
                ]
                with patch("app.ui.gateway_add_wizard.detect_ai_client_configs", return_value=fake_sources):
                    wiz_cli = AddMcpServerWizard(gpage.store, initial_mode=AddMcpServerWizard.MODE_CLIENT, parent=gpage)
                    try:
                        self.assertEqual(wiz_cli.client_combo.count(), 1)
                        self.assertEqual(len(wiz_cli._client_checks), 1)
                        wiz_cli._on_primary_clicked()
                        self.assertTrue(wiz_cli._in_review)
                        self.assertNotIn("ai-secret", wiz_cli.rev_import_secrets_chk.text())
                        wiz_cli.reject()
                    finally:
                        wiz_cli.close()
                self.assertEqual(ai_cfg.read_text(encoding="utf-8"), orig_ai_text)
                self.assertIsNone(gpage.store.get("claude_fs"))

                # RU/EN + Dark/Light + SafeSpinBox + no PointingHandCursor on standard widgets
                for lang in (LANG_EN, LANG_RU):
                    i18n.set_language(lang)
                    for mode in (theme.THEME_LIGHT, theme.THEME_DARK):
                        theme.apply(self.app, mode)
                        d = AddMcpServerWizard(gpage.store, parent=gpage)
                        for w in d.findChildren(QWidget):
                            if isinstance(w, (QPushButton, QComboBox, QCheckBox, QLabel, SafeSpinBox, SafeDoubleSpinBox)):
                                self.assertNotEqual(w.cursor().shape(), Qt.CursorShape.PointingHandCursor)
                        d.close()
            finally:
                gpage.close()


if __name__ == "__main__":
    unittest.main()
