"""Integration tests for N07A retired automation and preserved backup/updater behavior."""
from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

from PyQt6.QtWidgets import QApplication
from starlette.testclient import TestClient

from app.config import Settings
from app.core.redaction import SecretRedactor
from app.ui.i18n import LANG_EN, LANG_RU, i18n
from app.ui.pages.gateway_page import GatewayPage
from app.ui.pages.logs_page import LogsPage
from app.ui.pages.settings_page import SettingsPage
from app.ui.pages.tasks_page import TasksPage
from backend.backup import BackupManager
from backend.monitoring import MetricsRegistry
from tests.fixtures.n07a_environment import assert_server_isolated, isolated_env, isolated_server


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class AutomationMonitoringIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_server_legacy_automation_api_retired_and_backup_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            with isolated_server(
                tpath,
                MCP_SECRET_TOKEN="int-owner-secret-token-1234",
                MCP_ADMIN_TOKEN="int-admin-write-token-5678",
                MCP_PUBLIC_URL="https://stage11.example.com/mcp",
            ) as srv:
                assert_server_isolated(srv, tpath)
                self.assertFalse(hasattr(srv, "AUTOMATION_SCHEDULER"))
                self.assertFalse(hasattr(srv, "invoke_playground_tool"))

                # Local Admin REST API scoped access & secret redaction on retired automation routes
                admin_app = srv.build_local_admin_app(read_only_token="int-admin-ro-token")
                tc = TestClient(
                    admin_app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 52000)
                )
                self.assertEqual(tc.get("/api/v1/monitoring").status_code, 401)
                self.assertEqual(
                    tc.post(
                        "/api/v1/schedules/evt-check/run",
                        headers={"Authorization": "Bearer int-admin-ro-token"},
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    tc.get(
                        "/api/v1/monitoring",
                        headers={"Authorization": "Bearer int-admin-ro-token", "Cf-Ray": "abc"},
                    ).status_code,
                    403,
                )
                mon_resp = tc.get(
                    "/api/v1/monitoring",
                    headers={"Authorization": "Bearer int-admin-ro-token"},
                )
                self.assertEqual(mon_resp.status_code, 410)
                self.assertEqual(mon_resp.json()["code"], "automation_retired")
                diag_resp = tc.get(
                    "/api/v1/diagnostics/export",
                    headers={"Authorization": "Bearer int-admin-ro-token"},
                )
                self.assertEqual(diag_resp.status_code, 410)
                self.assertEqual(diag_resp.json()["code"], "automation_retired")
                # The legacy endpoints do not read providers or archives after retirement.
                self.assertNotIn("int-owner-secret-token-1234", diag_resp.text)
                self.assertNotIn("int-admin-write-token-5678", diag_resp.text)

    def test_backup_restore_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cfg"
            root.mkdir()
            (root / "settings.json").write_text('{"v":1}', encoding="utf-8")
            zip_path = Path(tmp) / "bkp.zip"
            BackupManager.create_backup(root, zip_path)
            (root / "settings.json").write_text('{"v":2}', encoding="utf-8")
            res = BackupManager.restore_backup(zip_path, root)
            self.assertEqual((root / "settings.json").read_text(encoding="utf-8"), '{"v":1}')
            self.assertTrue(Path(res["rollback_snapshot"]).is_file())

    def test_headless_backend_subprocess_serves_health(self) -> None:
        port = _free_port()
        repo_root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            env = isolated_env(
                tpath,
                MCP_HOST="127.0.0.1",
                MCP_PORT=str(port),
                MCP_SECRET_TOKEN="headless-smoke-token-987654",
                MCP_PUBLIC_URL=f"http://127.0.0.1:{port}/mcp",
                PYTHONPATH=str(repo_root),
            )
            proc = subprocess.Popen(
                [sys.executable, str(repo_root / "main.py"), "--headless"],
                cwd=str(tpath),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            try:
                ready = False
                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        break
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1.0) as resp:
                            if resp.status == 200 and "ok" in resp.read().decode("utf-8"):
                                ready = True
                                break
                    except Exception:
                        time.sleep(0.25)
                self.assertTrue(ready, "Headless server failed to answer /health=200")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()
                    proc.wait(timeout=5.0)

    def test_retired_ui_keeps_tasks_audit_gateway_and_settings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "cfg"
            cfg.mkdir()
            (cfg / "settings.json").write_text('{"ok":true}', encoding="utf-8")
            redactor = SecretRedactor(["secret-gui-val"])
            metrics = MetricsRegistry()
            tasks_page = TasksPage(
                db_path=cfg / "tasks.sqlite3",
                spool_dir=cfg / "spool",
                artifacts_dir=cfg / "artifacts",
                automation_dir=cfg / "automation",
                redactor=redactor,
            )
            gateway_page = GatewayPage(
                config_path=cfg / "gateway" / "servers.json",
                config_root=cfg,
                redactor=redactor,
                metrics_registry=metrics,
            )
            logs_page = LogsPage(
                config_root=cfg,
                automation_dir=cfg / "automation",
                redactor=redactor,
                metrics_registry=metrics,
            )
            settings_page = SettingsPage(
                Settings(),
                None,
                False,
                config_root=cfg,
                automation_dir=cfg / "automation",
                redactor=redactor,
            )
            try:
                self.assertEqual(tasks_page.collection_tabs.count(), 1)
                self.assertEqual(tasks_page.detail_tabs.count(), 3)
                self.assertFalse(hasattr(tasks_page, "schedules_table"))
                self.assertFalse(hasattr(tasks_page, "run_selected_schedule"))

                self.assertEqual(gateway_page.detail_tabs.count(), 3)
                self.assertFalse(hasattr(gateway_page, "playground_output"))
                self.assertFalse(hasattr(gateway_page, "run_playground"))

                audit_file = cfg / "mcp_audit.log"
                audit_file.write_text("[INFO] safe\n[ERROR] secret-gui-val\n", encoding="utf-8")
                logs_page.refresh_audit()
                self.assertIn("safe", logs_page.audit_view.toPlainText())
                self.assertNotIn("secret-gui-val", logs_page.audit_view.toPlainText())
                self.assertEqual(logs_page.tabs.count(), 2)

                # New canonical log directory takes priority; old logs stay intact.
                legacy_content = audit_file.read_bytes()
                current_audit = cfg / "logs" / "mcp_audit.log"
                current_audit.parent.mkdir(exist_ok=True)
                current_audit.write_text("[INFO] canonical-audit-line\n", encoding="utf-8")
                logs_page.refresh_audit()
                self.assertIn("canonical-audit-line", logs_page.audit_view.toPlainText())
                self.assertEqual(audit_file.read_bytes(), legacy_content)

                bkp = cfg / "ui_bkp.zip"
                res = settings_page.create_backup_to(bkp)
                self.assertGreaterEqual(res["file_count"], 1)
                self.assertTrue(bkp.is_file())

                i18n.set_language(LANG_EN)
                for pg in (tasks_page, gateway_page, logs_page, settings_page):
                    pg.retranslate()
                self.assertEqual(tasks_page.collection_tabs.tabText(0), "Task Queue")
                self.assertEqual(gateway_page.detail_tabs.tabText(0), "Overview")
                self.assertEqual(gateway_page.detail_tabs.tabText(1), "Tools")
                self.assertEqual(logs_page.tabs.tabText(1), "Audit")
                self.assertEqual(settings_page.backup_create_btn.text(), "Create Backup (ZIP)")
                i18n.set_language(LANG_RU)
                for pg in (tasks_page, gateway_page, logs_page, settings_page):
                    pg.retranslate()
                self.assertEqual(tasks_page.collection_tabs.tabText(0), "Очередь задач")
                self.assertEqual(logs_page.tabs.tabText(1), "Аудит")
                self.assertEqual(settings_page.backup_create_btn.text(), "Создать бэкап (ZIP)")
            finally:
                i18n.set_language(LANG_RU)
                tasks_page.shutdown()
                settings_page.shutdown()
                for pg in (tasks_page, gateway_page, logs_page, settings_page):
                    pg.close()


if __name__ == "__main__":
    unittest.main()
