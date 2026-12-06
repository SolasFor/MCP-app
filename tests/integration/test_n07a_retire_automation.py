"""N07A regressions: retire automation UI/API without touching stored data."""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication
from starlette.testclient import TestClient

from app.config import Settings
from app.core.redaction import SecretRedactor
from app.ui.i18n import LANG_EN, LANG_RU, i18n
from app.ui.pages.gateway_page import GatewayPage
from app.ui.pages.logs_page import LogsPage
from app.ui.pages.settings_page import SettingsPage
from app.ui.pages.tasks_page import TasksPage
from backend.tasks.models import STATUS_SUCCEEDED, TaskSpec
from backend.tasks.store import TaskStore
from tests.fixtures.n07a_environment import archive_bytes, archive_schedules, isolated_server


class N07ARetireAutomationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_production_legacy_api_returns_gone_and_preserves_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            before = archive_schedules(root, version=2)
            with isolated_server(root) as srv:
                client = TestClient(
                    srv.build_local_admin_app(),
                    base_url="http://127.0.0.1:8001",
                    client=("127.0.0.1", 53001),
                )
                auth = {"Authorization": f"Bearer {srv.ADMIN_TOKEN}"}
                self.assertEqual(client.get("/api/v1/monitoring").status_code, 401)

                for path in (
                    "/api/v1/monitoring",
                    "/api/v1/schedules",
                    "/api/v1/schedules/history",
                    "/api/v1/diagnostics/export",
                ):
                    response = client.get(path, headers=auth)
                    self.assertEqual(response.status_code, 410, path)
                    self.assertEqual(response.json()["code"], "automation_retired")

                for method, path, kwargs in (
                    ("post", "/api/v1/schedules", {"json": {"schedule_id": "new"}}),
                    ("delete", "/api/v1/schedules/archived-cron", {}),
                    ("post", "/api/v1/schedules/archived-cron/enabled", {"json": {"enabled": False}}),
                    ("post", "/api/v1/schedules/archived-cron/run", {}),
                    ("post", "/api/v1/events", {"json": {"event_name": "tunnel.ready"}}),
                ):
                    response = getattr(client, method)(path, headers=auth, **kwargs)
                    self.assertEqual(response.status_code, 410, f"{method.upper()} {path}")
                    self.assertEqual(response.json()["code"], "automation_retired")

            self.assertEqual(archive_bytes(root), before)

    def test_startup_does_not_migrate_legacy_archive_or_start_scheduler(self) -> None:
        self.assertIsNone(importlib.util.find_spec("backend.automation"))
        self.assertIsNone(importlib.util.find_spec("app.ui.automation_tools"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            before = archive_schedules(root, version=1)
            with isolated_server(root) as srv:
                with TestClient(srv.build_app()):
                    self.assertFalse(hasattr(srv, "AUTOMATION_SCHEDULER"))
                    self.assertFalse(hasattr(srv, "invoke_playground_tool"))
            self.assertEqual(archive_bytes(root), before)
            raw = json.loads((root / "automation" / "schedules.json").read_text(encoding="utf-8"))
            self.assertEqual(raw["version"], 1)

    def test_task_queue_updater_and_audit_survive_removed_surfaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            automation = root / "automation"
            before = archive_schedules(root)
            store = TaskStore(root / "tasks" / "tasks.sqlite3")
            rec, dedup = store.create_task(
                owner_client_id="n07a-client",
                profile="allowlist",
                title="retained-task",
                spec=TaskSpec(kind="windows", command="echo retained", timeout=10),
            )
            self.assertFalse(dedup)
            store.mark_finished(rec.task_id, status=STATUS_SUCCEEDED, exit_code=0)

            audit_file = root / "mcp_audit.log"
            audit_file.write_text("[INFO] retained\n[ERROR] owner-secret-canary\n", encoding="utf-8")
            redactor = SecretRedactor(["owner-secret-canary"])
            tasks = TasksPage(
                db_path=root / "tasks" / "tasks.sqlite3",
                spool_dir=root / "tasks" / "spool",
                artifacts_dir=root / "tasks" / "artifacts",
                automation_dir=automation,
                redactor=redactor,
            )
            logs = LogsPage(config_root=root, automation_dir=automation, redactor=redactor)
            settings = SettingsPage(
                Settings(),
                None,
                False,
                config_root=root,
                automation_dir=automation,
                redactor=redactor,
            )
            gateway = GatewayPage(config_path=root / "gateway" / "servers.json", redactor=redactor)
            try:
                tasks.reload()
                self.assertEqual(tasks.table.rowCount(), 1)
                self.assertEqual(tasks._record_at_row(0).task_id, rec.task_id)  # type: ignore[union-attr]
                deleted = tasks.delete_inactive_task(rec.task_id, confirm=False)
                self.assertEqual(deleted["deleted_count"], 1)  # type: ignore[index]
                self.assertIsNone(store.get_task(rec.task_id))

                logs.refresh_audit()
                self.assertIn("retained", logs.audit_view.toPlainText())
                self.assertNotIn("owner-secret-canary", logs.audit_view.toPlainText())
                self.assertEqual(logs.tabs.count(), 2)

                self.assertFalse(hasattr(settings, "updater_auto_check_toggle"))
                self.assertTrue(hasattr(settings, "updater_cancel_btn"))
                self.assertFalse(settings.settings.update_auto_install)
                self.assertEqual(tasks.collection_tabs.count(), 1)
                self.assertEqual(gateway.detail_tabs.count(), 3)
                self.assertFalse(hasattr(gateway, "run_playground"))

                i18n.set_language(LANG_EN)
                for page in (tasks, logs, settings, gateway):
                    page.retranslate()
                self.assertEqual(logs.tabs.tabText(1), "Audit")
                i18n.set_language(LANG_RU)
                for page in (tasks, logs, settings, gateway):
                    page.retranslate()
            finally:
                i18n.set_language(LANG_RU)
                tasks.shutdown()
                settings.shutdown()
                for page in (tasks, logs, settings, gateway):
                    page.close()

            self.assertEqual(archive_bytes(root), before)


if __name__ == "__main__":
    unittest.main()
