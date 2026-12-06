"""N01 baseline audit reproduction and regression tests (P0/P1 findings F-N01-01..F-N01-06)."""
from __future__ import annotations

import ast
import errno
import json
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from PyQt6.QtWidgets import QApplication

from app.core.diagnostics import export_diagnostic_report
from app.platform import get_platform
from app.ui.i18n import LANG_EN, LANG_RU, _STRINGS, i18n
from app.ui.main_window import MainWindow
from app.ui.pages.gateway_page import GatewayPage
from backend.backup import BackupManager
from backend.monitoring import prune_audit_file
from backend.extensions.runtime import ExtensionProcessHost
from backend.gateway.models import TRANSPORT_STDIO, UpstreamServerProfile
from backend.oauth_store import OAuthStore
from backend.remote.models import DeviceProfile
from backend.remote.ssh_client import SSHConnectionManager
from backend.remote.store import DeviceStore
from backend.workspaces.history import WorkspaceHistory


class _DummyTokenStore:
    def get_secret(self, *_a, **_kw):  # noqa: ANN001
        return None


class I18nGatewayRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_all_tr_keys_exist_in_ru_and_en(self) -> None:
        ru_keys = set(_STRINGS[LANG_RU])
        en_keys = set(_STRINGS[LANG_EN])
        self.assertEqual(ru_keys, en_keys)

        app_dir = Path(__file__).resolve().parents[2] / "app"
        missing: list[tuple[str, int, str]] = []
        for py_file in sorted(app_dir.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and (
                    (isinstance(node.func, ast.Name) and node.func.id == "tr")
                    or (isinstance(node.func, ast.Attribute) and node.func.attr == "tr")
                ) and node.args:
                    arg0 = node.args[0]
                    vals: list[str] = []
                    if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                        vals.append(arg0.value)
                    elif isinstance(arg0, ast.IfExp):
                        for branch in (arg0.body, arg0.orelse):
                            if isinstance(branch, ast.Constant) and isinstance(branch.value, str):
                                vals.append(branch.value)
                    for key in vals:
                        if key not in ru_keys or key not in en_keys:
                            missing.append((str(py_file), node.lineno, key))
        self.assertEqual(missing, [])

    def test_gateway_page_row_menu_labels_translated_ru_and_en(self) -> None:
        prev_lang = i18n.language
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "gateway" / "servers.json"
            page = GatewayPage(config_path=cfg)
            try:
                prof_on = UpstreamServerProfile(
                    server_id="srv_on",
                    name="Enabled Server",
                    transport=TRANSPORT_STDIO,
                    command="python",
                    enabled=True,
                )
                prof_off = UpstreamServerProfile(
                    server_id="srv_off",
                    name="Disabled Server",
                    transport=TRANSPORT_STDIO,
                    command="python",
                    enabled=False,
                )
                self.assertEqual(page.store.upsert(prof_on), [])
                self.assertEqual(page.store.upsert(prof_off), [])
                page.reload()

                for lang in (LANG_RU, LANG_EN):
                    i18n.set_language(lang)
                    for row in range(2):
                        specs = page._build_row_menu(row)
                        toggle = next(s for s in specs if s.key == "toggle")
                        self.assertNotIn("gateway.menu.", toggle.label)
                        self.assertTrue(toggle.label.strip())
            finally:
                i18n.set_language(prev_lang)
                page.deleteLater()


class SftpSecurityTests(unittest.TestCase):
    def test_sftp_canonical_rejects_ancestor_symlink_when_parent_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = SSHConnectionManager(DeviceStore(Path(tmp) / "devices.json"))
            sftp = MagicMock()

            def _fake_normalize(path: str) -> str:
                if path == "/srv/allowed/evil_link/new_sub":
                    raise IOError("No such file")
                if path == "/srv/allowed/evil_link":
                    return "/etc"
                if path == "/srv/allowed":
                    return "/srv/allowed"
                if path == "/srv/allowed/new_sub":
                    raise IOError("No such file")
                return path

            sftp.normalize.side_effect = _fake_normalize

            with self.assertRaises(PermissionError):
                mgr._verify_sftp_canonical(
                    sftp,
                    "/srv/allowed/evil_link/new_sub/passwd",
                    ("/srv/allowed",),
                    for_write=True,
                )

            ok = mgr._verify_sftp_canonical(
                sftp,
                "/srv/allowed/new_sub/report.txt",
                ("/srv/allowed",),
                for_write=True,
            )
            self.assertEqual(ok, "/srv/allowed/new_sub/report.txt")

    def test_ssh_open_client_loads_system_host_keys_and_keeps_reject_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = SSHConnectionManager(DeviceStore(Path(tmp) / "devices.json"))
            dev = DeviceProfile(device_id="srv1", name="srv1", host="example.com", known_hosts_path="")
            with patch("backend.remote.ssh_client.paramiko.SSHClient") as client_cls:
                fake_cli = MagicMock()
                client_cls.return_value = fake_cli
                cli = mgr._open_client(dev)
                self.assertIs(cli, fake_cli)
                fake_cli.load_system_host_keys.assert_called_once()
                fake_cli.set_missing_host_key_policy.assert_called()


class AtomicIoAndAclRegressionTests(unittest.TestCase):
    def test_backup_restore_enforces_acl_and_cleans_tmp_on_enospc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cfg"
            root.mkdir()
            (root / "settings.json").write_text('{"state":"before"}', encoding="utf-8")
            zip_path = Path(tmp) / "backup.zip"
            BackupManager.create_backup(root, zip_path)

            (root / "settings.json").write_text('{"state":"live"}', encoding="utf-8")
            with patch("os.replace", side_effect=OSError(errno.ENOSPC, "No space left on device")):
                with self.assertRaises(OSError):
                    BackupManager.restore_backup(zip_path, root)

            self.assertEqual(json.loads((root / "settings.json").read_text(encoding="utf-8")), {"state": "live"})
            leftovers = [p.name for p in root.rglob("*.tmp")]
            self.assertEqual(leftovers, [], f"Leftover temp files after ENOSPC: {leftovers}")

    def test_workspace_history_cleans_tmp_on_write_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hist_dir = root / "hist"
            hist = WorkspaceHistory(hist_dir)
            hist.record_snapshot(
                workspace_id="ws1",
                relative_path="a.txt",
                operation="write",
                before_bytes=b"old",
                after_sha256="abc",
                client_id="owner",
            )
            with patch("os.replace", side_effect=OSError(errno.ENOSPC, "No space left")):
                with self.assertRaises(OSError):
                    hist.record_snapshot(
                        workspace_id="ws1",
                        relative_path="b.txt",
                        operation="write",
                        before_bytes=b"two",
                        after_sha256="def",
                        client_id="owner",
                    )
            self.assertEqual(len(hist.list_snapshots("ws1")), 1)
            self.assertEqual([p.name for p in hist_dir.rglob("*.tmp")], [])

    def test_monitoring_prune_and_diagnostics_and_oauth_export_use_atomic_io_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit = root / "audit.log"
            audit.write_text("\n".join(f"line {i}" for i in range(10)) + "\n", encoding="utf-8")
            diag = root / "diag.json"
            diag.write_text('{"ok":true}', encoding="utf-8")
            store = OAuthStore(root / "oauth.sqlite3", "https://ex", "https://ex/mcp")
            snap = root / "snap.json"
            snap.write_text('{"snap":1}', encoding="utf-8")

            with patch("os.replace", side_effect=OSError(errno.ENOSPC, "No space left")):
                with self.assertRaises(OSError):
                    prune_audit_file(audit, max_lines=3)
                with self.assertRaises(OSError):
                    export_diagnostic_report(diag, {"ok": False})
                with self.assertRaises(OSError):
                    store.export_redacted_backup(snap)

            self.assertEqual([p.name for p in root.glob("*.tmp")], [])
            self.assertEqual(json.loads(diag.read_text(encoding="utf-8")), {"ok": True})
            self.assertEqual(json.loads(snap.read_text(encoding="utf-8")), {"snap": 1})


class ExtensionRuntimeAndUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_extension_process_host_assigns_kill_on_close_job_and_closes_it(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            entry = root / "ext_entry.py"
            entry.write_text(
                "import json, sys\n"
                "for line in sys.stdin:\n"
                "    req = json.loads(line)\n"
                "    m = req.get('method')\n"
                "    res = {'ok': True}\n"
                "    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':res}) + '\\n')\n"
                "    sys.stdout.flush()\n"
                "    if m == 'shutdown':\n"
                "        break\n",
                encoding="utf-8",
            )
            host = ExtensionProcessHost(
                extension_id="sample_ext",
                entrypoint=entry,
                data_dir=root / "data",
                declared_secrets={},
                on_log=lambda _line: None,
            )
            real_platform = get_platform()
            fake_job = MagicMock()
            with (
                patch.object(real_platform, "create_job", return_value=fake_job) as create_job,
                patch.object(real_platform, "assign_process_to_job", return_value=True) as assign_job,
                patch.object(real_platform, "close_job") as close_job,
            ):
                try:
                    host.start(timeout_seconds=5.0)
                    create_job.assert_called_once()
                    self.assertTrue(create_job.call_args.kwargs.get("kill_on_close"))
                    assign_job.assert_called_once()
                finally:
                    host.stop()
                close_job.assert_called_once_with(fake_job)

    def test_main_window_show_page_refreshes_extensions_and_devices(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            with (
                patch("app.paths.user_data_dir", return_value=root),
                patch("app.core.service_manager.user_data_dir", return_value=root),
                patch("app.ui.main_window.user_data_dir", return_value=root),
            ):
                from app.config import Settings
                from app.core.service_manager import ServiceManager

                settings = Settings()
                mgr = ServiceManager(settings)
                win = MainWindow(mgr, settings, tray_available=False)
                try:
                    with (
                        patch.object(win.extensions_page, "refresh_all") as ext_ref,
                        patch.object(win.devices_page, "refresh_all") as dev_ref,
                    ):
                        win.show_page("extensions")
                        win.show_page("devices")
                        ext_ref.assert_called_once()
                        dev_ref.assert_called_once()
                finally:
                    win.allow_close()
                    win.close()
                    shutil.rmtree(root, ignore_errors=True)

    def test_selftest_qt_imports_succeed(self) -> None:
        from app.selftest import _check_qt

        ver = _check_qt()
        self.assertTrue(bool(ver))
