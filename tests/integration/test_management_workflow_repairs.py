"""Owner-facing task exports, search, client load failures and unprobed gateway states."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtTest import QSignalSpy
from PyQt6.QtWidgets import QApplication, QFileDialog

from app.core.redaction import SecretRedactor
from app.ui.i18n import tr
from app.ui.pages.clients_page import ClientsPage
from app.ui.pages.gateway_page import GatewayPage
from app.ui.pages.tasks_page import TasksPage
from backend.gateway.models import TRANSPORT_STREAMABLE_HTTP, GatewayServerStatus, UpstreamServerProfile
from backend.oauth_store import OAuthStore
from backend.output_stream import OutputSpoolManager
from backend.tasks.models import STATUS_SUCCEEDED, TaskSpec
from backend.tasks.store import TaskStore


class ManagementWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        env = patch.dict(os.environ, {"APPDATA": str(self.root / "app"), "LOCALAPPDATA": str(self.root / "local")})
        env.start()
        self.addCleanup(env.stop)

    def tasks(self) -> tuple[TasksPage, str, Path]:
        db = self.root / "tasks.sqlite3"
        store = TaskStore(db)
        rec, _ = store.create_task(owner_client_id="fixture", profile="safe", title="Test export",
                                   spec=TaskSpec(kind="windows", command="not executed"))
        artifact = self.root / "artifacts" / rec.task_id / "demo.txt"
        artifact.parent.mkdir(parents=True)
        self.secret = "sensitive-fixture-value"
        self.content = "Д" * 31995 + self.secret + "\n" + "x" * 9000 + "FINAL-MARKER"
        artifact.write_text(self.content, encoding="utf-8")
        store.mark_finished(rec.task_id, status=STATUS_SUCCEEDED, exit_code=0,
                            artifact_refs=[{"name": artifact.name, "size_bytes": artifact.stat().st_size}])
        spool = OutputSpoolManager(self.root / "spool")
        spool.create_spool(rec.task_id).write("stdout", b"fixture output\n")
        page = TasksPage(db_path=db, artifacts_dir=artifact.parent.parent, spool_dir=spool.spool_dir,
                         redactor=SecretRedactor([self.secret]))
        page.shutdown()
        self.addCleanup(page.close)
        page.resize(1040, 700)
        page.show()
        page.table.selectRow(0)
        self.app.processEvents()
        return page, rec.task_id, artifact

    def test_saved_file_is_complete_and_redacted_not_a_preview(self) -> None:
        page, tid, _ = self.tasks()
        dest = self.root / "export.txt"
        notices = QSignalSpy(page.status_message)
        with patch.object(QFileDialog, "getSaveFileName", return_value=(str(dest), "")), patch.object(QApplication, "clipboard"):
            page.export_task_artifact(tid)
            self.assertTrue(bool(notices) or notices.wait(5000), "the save must report its outcome")
        expected = self.content.replace(self.secret, "[REDACTED]")
        self.assertEqual(dest.read_text(encoding="utf-8"), expected, "export must include the redacted tail")
        self.assertEqual(notices[-1][1], "ok")

    def test_cancel_save_is_a_noop_even_for_clipboard_and_notices(self) -> None:
        page, tid, _ = self.tasks()
        notices = QSignalSpy(page.status_message)
        with patch.object(QFileDialog, "getSaveFileName", return_value=("", "")), patch.object(QApplication, "clipboard") as clipboard:
            page.export_task_artifact(tid)
            self.app.processEvents()
        self.assertFalse(clipboard.called, "dismissing the save dialog must not access the clipboard")
        self.assertEqual(len(notices), 0)

    def test_disappearing_artifact_never_exports_cached_preview_or_overwrites_target(self) -> None:
        page, tid, source = self.tasks()
        dest = self.root / "existing.txt"
        dest.write_text("original", encoding="utf-8")
        def choose(*_args):
            source.unlink()
            return str(dest), ""
        notices = QSignalSpy(page.status_message)
        with patch.object(QFileDialog, "getSaveFileName", side_effect=choose), patch.object(QApplication, "clipboard"):
            page.export_task_artifact(tid)
            self.assertTrue(bool(notices) or notices.wait(5000))
        self.assertEqual(dest.read_text(encoding="utf-8"), "original")
        self.assertNotEqual(notices[-1][1], "ok")

    def test_a_task_disappearing_from_the_list_does_not_export_a_different_selection(self) -> None:
        page, _tid, _ = self.tasks()
        with patch.object(QFileDialog, "getSaveFileName", return_value=("", "")) as dialog, patch.object(QApplication, "clipboard"):
            page.export_task_artifact("no-longer-in-this-list")
        self.assertFalse(dialog.called, "a stale row action is not permission to save another row's artifact")

    def test_non_utf8_artifact_is_not_silently_saved_with_data_replaced(self) -> None:
        page, tid, source = self.tasks()
        source.write_bytes(b"\xff\xfe\xff")
        dest = self.root / "existing.txt"
        dest.write_text("untouched", encoding="utf-8")
        notices = QSignalSpy(page.status_message)
        with patch.object(QFileDialog, "getSaveFileName", return_value=(str(dest), "")), patch.object(QApplication, "clipboard"):
            page.export_task_artifact(tid)
            self.assertTrue(bool(notices) or notices.wait(5000))
        self.assertEqual(dest.read_text(encoding="utf-8"), "untouched")
        self.assertNotEqual(notices[-1][1], "ok")

    def test_preview_redacts_before_display_cutoff_and_large_files_still_export(self) -> None:
        page, tid, source = self.tasks()
        self.assertNotIn(self.secret[:5], page.artifact_view.toPlainText())
        self.assertLess(len(page.artifact_view.toPlainText()), len(self.content))
        original = "0123456789\n" * 42000 + self.secret + "END"
        source.write_text(original, encoding="utf-8")
        page._refresh_artifact_preview()
        self.assertEqual(page.artifact_view.toPlainText(), tr("tasks.artifact.large_preview"))
        dest = self.root / "large.txt"
        notices = QSignalSpy(page.status_message)
        with patch.object(QFileDialog, "getSaveFileName", return_value=(str(dest), "")), patch.object(QApplication, "clipboard"):
            page.export_task_artifact(tid)
            self.assertTrue(bool(notices) or notices.wait(5000))
        self.assertEqual(dest.read_text(encoding="utf-8"), original.replace(self.secret, "[REDACTED]"))

    def test_view_log_activates_visible_output_with_the_correct_task_selected(self) -> None:
        page, tid, _ = self.tasks()
        page.detail_tabs.setCurrentIndex(0)
        action = next(s for s in page._build_row_menu(0) if s.key == "logs")
        action.callback()
        self.app.processEvents()
        self.assertTrue(page.logs_view.isVisibleTo(page), "the output tab must actually open")
        self.assertEqual(page._selected_task_id(), tid)
        self.assertIn("fixture output", page.logs_view.toPlainText())

    def test_search_and_scope_no_matches_offer_reset_without_losing_tasks(self) -> None:
        page, tid, _ = self.tasks()
        for use_scope in (False, True):
            with self.subTest(active_scope=use_scope):
                if use_scope:
                    page.scope_active_btn.click()
                else:
                    page.search_edit.setText("not present")
                self.app.processEvents()
                self.assertTrue(page.empty_state.isVisibleTo(page))
                self.assertTrue(page.empty_state.cta_button.isVisibleTo(page))
                self.assertNotEqual(page.empty_state.title_label.text(), tr("tasks.empty.title"))
                page.empty_state.cta_button.click()
                self.app.processEvents()
                self.assertTrue(page.table.isVisibleTo(page))
                self.assertFalse(page.table.isRowHidden(0))
                self.assertEqual(page._record_at_row(0).task_id, tid)

    def test_sqlite_read_failure_has_retry_and_recovers_to_an_authoritative_empty(self) -> None:
        path = self.root / "clients.sqlite3"
        url = "https://fixture.invalid/mcp"
        OAuthStore(path, "https://fixture.invalid", url)
        original = path.read_bytes()
        path.write_bytes(b"invalid synthetic database")
        # Compatibility: consumers not requesting strict reads keep their empty-list fallback.
        self.assertEqual(OAuthStore(path, "https://fixture.invalid", url, read_only=True).list_clients(), [])
        page = ClientsPage(store_path_fn=lambda: path)
        self.addCleanup(page.close)
        page.set_public_url(url)
        page.show()
        self.app.processEvents()
        self.assertNotEqual(page.empty_state.title_label.text(), tr("clients.empty.none_title"))
        self.assertTrue(page.empty_state.cta_button.isVisibleTo(page), "read error needs actionable retry")
        path.write_bytes(original)
        page.empty_state.cta_button.click()
        self.app.processEvents()
        self.assertEqual(page.empty_state.title_label.text(), tr("clients.empty.none_title"))
        self.assertFalse(page.empty_state.cta_button.isVisibleTo(page))

    def test_remote_gateway_distinguishes_never_checked_from_verified_stopped(self) -> None:
        page = GatewayPage(config_path=self.root / "gateway.json", config_root=self.root)
        self.addCleanup(page.close)
        prof = UpstreamServerProfile(server_id="example", name="Fixture", transport=TRANSPORT_STREAMABLE_HTTP,
                                     url="https://fixture.invalid/mcp", enabled=True, approved_by_owner=True)
        self.assertEqual(page.store.upsert(prof), [])
        page.reload()
        self.assertEqual(page.server_table.item(0, 2).text(), tr("gateway.reference.not_probed"))
        self.assertIn(tr("gateway.reference.not_probed"), dict(page._reference_gateway_fields(0)).values())
        page._statuses[prof.server_id] = GatewayServerStatus(prof.server_id, prof.name, prof.transport, "stopped", 0)
        page.reload()
        self.assertEqual(page.server_table.item(0, 2).text(), tr("gateway.status.stopped"))
