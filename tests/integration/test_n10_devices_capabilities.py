"""Integration tests for N10 capability-based Windows/Linux/Unknown remote device control and GUI."""
from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PyQt6.QtWidgets import QApplication

from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from app.ui import theme
from app.ui.i18n import LANG_EN, LANG_RU, i18n
from app.ui.pages.devices_page import DevicesPage
from backend.remote.manager import RemoteManager
from backend.remote.models import DevicePermissions, DeviceProfile
from backend.remote.store import DeviceStore
from tests.fixtures.local_ssh_server import LocalSSHServer


class N10DevicesCapabilitiesIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.sftp_root = self.root / "win_sandbox"
        self.sftp_root.mkdir()
        (self.sftp_root / "note.txt").write_text("win-payload-orig", encoding="utf-8")

        self.win_srv = LocalSSHServer(
            self.sftp_root,
            username="winops",
            password="win-secret-canary-42",
            os_flavor="windows",
        ).start()
        self.win_srv.state["services"]["Spooler"] = "stopped"
        self.win_kh = self.win_srv.write_known_hosts(self.root / "win_known_hosts")

        self.store = DeviceStore(
            self.root / "remote" / "devices.json",
            secret_store=SecretStore(self.root / "secrets"),
        )
        self.redactor = SecretRedactor()
        pwd_ref = self.store.set_secret("winbox", "password", "win-secret-canary-42")
        self.store.upsert(
            DeviceProfile(
                device_id="winbox",
                name="Windows Target",
                host=self.win_srv.host,
                port=self.win_srv.port,
                username="winops",
                auth_method="password_ref",
                password_ref=pwd_ref,
                known_hosts_path=str(self.win_kh),
                strict_host_key=True,
                allowed_sftp_roots=("C:\\Sandbox",),
                allowed_services=("Spooler",),
                allowed_clients=("client-a",),
                min_profile="allowlist",
                permissions=DevicePermissions(
                    execute=True,
                    sftp_read=True,
                    sftp_write=True,
                    service_control=True,
                    metrics=True,
                ),
            )
        )
        self.mgr = RemoteManager(self.store, redactor=self.redactor)

    def tearDown(self) -> None:
        self.mgr.close()
        self.win_srv.stop()
        i18n.set_language(LANG_RU)
        theme.apply(self.app, theme.THEME_DARK)
        self.tmp.cleanup()

    def test_windows_probe_health_metrics_services_and_sftp_end_to_end(self) -> None:
        probe = self.mgr.probe_capabilities("winbox")
        self.assertEqual(probe["detected_os"], "windows")
        self.assertIn("windows_sc", probe["capabilities"])
        self.assertIn("windows_metrics", probe["capabilities"])
        self.assertNotIn("linux_systemctl", probe["capabilities"])

        health = self.mgr.device_health("winbox")
        self.assertTrue(health["reachable"])
        self.assertIn("Microsoft Windows", health["system"])

        metrics = self.mgr.remote_metrics("winbox")
        self.assertEqual(metrics["os"], "windows")
        self.assertEqual(metrics["status"], "ok")
        self.assertEqual(metrics["metrics"]["uptime_seconds"], 3600)
        self.assertEqual(metrics["metrics"]["memtotal_kb"], 16777216)

        start_res = self.mgr.remote_service_action("winbox", "Spooler", "start")
        self.assertEqual(start_res["os"], "windows")
        self.assertEqual(start_res["exit_code"], 0)
        self.assertIn("RUNNING", start_res["output"])

        svc_list = self.mgr.remote_service_list("winbox")
        self.assertEqual(svc_list["os"], "windows")
        self.assertEqual(svc_list["status"], "ok")
        self.assertTrue(any(s["name"] == "Spooler" and s["state"] == "running" for s in svc_list["services"]))

        stop_res = self.mgr.remote_service_action("winbox", "Spooler", "stop")
        self.assertEqual(stop_res["exit_code"], 0)
        self.assertIn("STOPPED", stop_res["output"])

        # Windows drive case-insensitive SFTP & reparse point refusal
        listing = self.mgr.sftp_list("winbox", "c:\\sandbox")
        self.assertEqual(listing["path"], "/C:/sandbox")
        self.assertTrue(any(e["name"] == "note.txt" for e in listing["entries"]))
        dl = self.mgr.sftp_download("winbox", "/c:/SANDBOX/note.txt")
        self.assertEqual(dl["content"], "win-payload-orig")
        with self.assertRaises(PermissionError):
            self.mgr.sftp_download("winbox", "C:\\Sandbox\\reparse_escape.txt")
        with self.assertRaises(PermissionError):
            self.mgr.sftp_download("winbox", "C:\\Sandbox\\sym_secret.txt")
        with self.assertRaises(PermissionError):
            self.mgr.sftp_download("winbox", "C:\\Sandbox\\escape_link\\file.txt")
        # Never invoke sudo / runas / systemctl on Windows target
        req_cmds = [c for iface in [self.win_srv._interfaces[-1]] for c in iface.exec_requests] if hasattr(self.win_srv, "_interfaces") else []
        for cmd in req_cmds:
            self.assertNotIn("sudo", cmd.lower())
            self.assertNotIn("runas", cmd.lower())
            self.assertNotIn("systemctl", cmd.lower())

    def test_oauth_auto_probe_does_not_mutate_devices_json_and_unknown_os_fails_closed(self) -> None:
        raw_before = self.store.path.read_bytes()
        m_oauth = self.mgr.remote_metrics("winbox", client_id="client-a", client_profile="allowlist", from_oauth=True)
        self.assertEqual(m_oauth["os"], "windows")
        self.assertEqual(self.store.path.read_bytes(), raw_before)

        # Unknown OS target refuses OS-specific N10 tools even if probed
        with LocalSSHServer(self.sftp_root, username="bsd", password="bsd-secret", os_flavor="unknown") as unk_srv:
            unk_kh = unk_srv.write_known_hosts(self.root / "unk_kh")
            unk_pwd = self.store.set_secret("unkbox", "password", "bsd-secret")
            self.store.upsert(
                DeviceProfile(
                    device_id="unkbox",
                    name="Unknown BSD",
                    host=unk_srv.host,
                    port=unk_srv.port,
                    username="bsd",
                    auth_method="password_ref",
                    password_ref=unk_pwd,
                    known_hosts_path=str(unk_kh),
                    permissions=DevicePermissions(metrics=True, service_control=True),
                )
            )
            with self.assertRaises(PermissionError):
                self.mgr.remote_metrics("unkbox")
            stored_unk = self.store.get("unkbox")
            assert stored_unk is not None
            self.assertEqual(stored_unk.detected_os, "unknown")
            with self.assertRaises(PermissionError):
                self.mgr.remote_service_list("unkbox")

    def test_devices_page_nonblocking_actions_capability_menu_and_cancel_job(self) -> None:
        # Cancel job state
        with patch.object(self.mgr.ssh, "run_command", side_effect=lambda *a, **kw: {"exit_code": 0, "stdout": "done", "stderr": ""}):
            rec = self.mgr.ssh_task_start("winbox", "echo ok")
            # Cancel before checking terminal transition works cleanly even if already finished/running
            cancelled = self.mgr.cancel_job(rec["job_id"])
            self.assertIn(cancelled["state"], ("cancelled", "succeeded"))

        page = DevicesPage(
            config_path=self.store.path,
            secrets_dir=self.root / "secrets",
            redactor=self.redactor,
        )
        try:
            page.table.selectRow(0)
            page._probe_device_capabilities("winbox")
            self.assertTrue(page.wait_for_pending_actions(5000))
            self.assertIn("windows", page.capability_info.toPlainText().lower())
            self.assertIn("windows_sc", page.capability_info.toPlainText())

            menu_before = {spec.key: spec for spec in page._build_row_menu(0)}
            self.assertTrue(menu_before["metrics"].enabled)
            self.assertTrue(menu_before["services"].enabled)

            page._fetch_device_services("winbox")
            self.assertTrue(page.wait_for_pending_actions(5000))
            self.assertIn("Spooler", page.output_view.toPlainText())

            # Unknown OS disables metrics and services menu items in UI
            unk_prof = DeviceProfile(
                device_id="zz_unk",
                name="ZZ Unknown",
                host="127.0.0.1",
                port=2229,
                username="ops",
                detected_os="unknown",
                detected_capabilities=("ssh_exec",),
                permissions=DevicePermissions(metrics=True, service_control=True),
            )
            page.store.upsert(unk_prof)
            page.refresh_all()
            unk_row = next(idx for idx, d in enumerate(page._devices) if d["device_id"] == "zz_unk")
            menu_unk = {spec.key: spec for spec in page._build_row_menu(unk_row)}
            self.assertFalse(menu_unk["metrics"].enabled)
            self.assertFalse(menu_unk["services"].enabled)

            i18n.set_language(LANG_EN)
            page.retranslate()
            self.assertEqual(page.probe_btn.text(), "Probe Capabilities")
        finally:
            page.shutdown()


if __name__ == "__main__":
    unittest.main()
