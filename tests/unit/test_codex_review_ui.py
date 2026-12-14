"""Visible receipts for an explicit local review without opening other pages."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from PyQt6.QtWidgets import QApplication

from app.ui.components.codex_review import OwnerReviews, ReviewDialog
from app.ui.dynamic_island import DynamicIslandWindow
from app.ui.i18n import tr
from backend.workspaces.history import WorkspaceHistory
from backend.workspaces.manager import WorkspaceManager
from backend.workspaces.models import WorkspaceProfile
from backend.workspaces.store import WorkspaceStore
from tests.unit.test_codex_review import Fixture, events, wire


class ReviewUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        path = Path(td.name)
        self.manager = WorkspaceManager(WorkspaceStore(path / "workspaces.json"), WorkspaceHistory(path / "history"))
        self.addCleanup(self.manager.close)
        project = path / "demo"
        project.mkdir()
        (project / "README.md").write_text("Fixture project.", encoding="utf8")
        self.profile = WorkspaceProfile("demo", "Demo", str(project))
        self.manager.store.upsert_workspace(self.profile)
        self.window = DynamicIslandWindow()
        self.addCleanup(self.window.deleteLater)
        self.addCleanup(self.window.hide)

    def controller(self, runner=None):
        owner = OwnerReviews(self.manager, runner=runner)
        self.addCleanup(owner.shutdown)
        owner.changed.connect(self.window.set_codex_receipt)
        dlg = ReviewDialog(owner, self.profile)
        self.addCleanup(dlg.deleteLater)
        self.addCleanup(dlg.hide)
        return owner, dlg

    def test_default_denial_shows_exact_reason_never_fakes_an_active_review(self):
        owner, dlg = self.controller()
        self.assertIsNone(self.window.codex_card)
        self.assertTrue(callable(dlg.result))  # Keep QDialog.result() available to its owner.
        self.assertFalse(dlg.enable.isChecked())
        self.assertFalse(dlg.start.isEnabled())
        self.assertIn(tr("codex.state.unsupported"), dlg.hint.text())
        dlg.preview.click()
        self.assertIn("Fixture project.", dlg.sample.toPlainText())
        self.assertIsNone(self.window.codex_card)
        owner.start(self.profile, "README.md", "setup")
        self.assertEqual(owner.receipt["state"], "unsupported")
        self.assertNotIn("review_id", owner.receipt)
        card = self.window.codex_card
        self.assertIn(tr("codex.state.unsupported"), card.status.text())
        self.assertTrue(card.details.isHidden())

    def test_explicit_one_shot_receipt_inline_plain_text_revocation(self):
        runner = Fixture()
        runner.out = wire(events("<b>Not HTML</b>"))
        owner, dlg = self.controller(runner)
        self.assertFalse(dlg.start.isEnabled())
        dlg.enable.click()
        self.assertTrue(dlg.start.isEnabled())
        dlg.start.click()
        self.assertTrue(owner.service.wait(3))
        owner.refresh()
        card = self.window.codex_card
        self.assertFalse(card.isHidden())
        self.assertIn("demo", card.status.text())
        self.assertIn(tr("codex.state.completed"), card.status.text())
        self.assertTrue(card.answer.isHidden())
        card.details.click()
        self.assertEqual(card.answer.toPlainText(), "<b>Not HTML</b>")
        self.assertFalse(card.answer.isHidden())
        self.window.set_expanded(True, animate=False)
        self.window.set_expanded(False, animate=False)
        self.assertTrue(card.answer.isHidden())
        self.assertEqual(card.answer.toPlainText(), "")
        self.manager.store.delete_workspace("demo")
        owner.refresh()
        self.assertTrue(card.isHidden())
        self.assertEqual(card.answer.toPlainText(), "")
        self.assertEqual(len(runner.inputs), 1)

    def test_changing_question_resets_consent_and_does_not_relabel_old_answer(self):
        owner, dlg = self.controller(Fixture())
        dlg.enable.click()
        dlg.brief.setCurrentIndex(1)
        self.assertFalse(dlg.enable.isChecked())
        self.assertFalse(dlg.start.isEnabled())
        dlg.enable.click()
        dlg.start.click()
        self.assertTrue(owner.service.wait(3))
        owner.refresh()
        dlg.result_button.click()
        self.assertTrue(dlg.sample.toPlainText())
        dlg.brief.setCurrentIndex(2)
        self.assertTrue(dlg.result_button.isHidden())
        self.assertEqual(dlg.sample.toPlainText(), "")
        self.assertFalse(dlg.start.isEnabled())
        self.assertIn(tr("codex.simulated"), self.window.codex_card.status.text())
        dlg.result_button.click()  # A queued activation for the previous question must be harmless.
        self.assertEqual(dlg.sample.toPlainText(), "")
        owner.clear()
        self.assertEqual(self.window.codex_card.status.accessibleName(), "")

    def test_workspaces_menu_to_island_no_answer_for_handshake_failure_or_cancel(self):
        from unittest.mock import patch

        from app.ui.pages.workspaces_page import WorkspacesPage
        from tests.unit.test_codex_review import SessionFixture

        base = self.manager.store.path.parent / "page"
        page = WorkspacesPage(
            config_path=base / "workspace.json", history_dir=base / "history",
            servers_config_path=base / "server.json", tasks_db_path=base / "tasks.sqlite3",
            automation_dir=base / "automation",
        )
        self.addCleanup(page.deleteLater)
        self.addCleanup(page.shutdown)
        self.assertEqual(page.codex_reviews.service.readiness(), "unsupported")
        page.store.upsert_workspace(self.profile)
        page.reload()
        menu = next(s for s in page._build_row_menu(0) if s.key == "codex_review")
        for expected in ("awaiting", "cancelled", "failed"):
            runner = SessionFixture(expected)
            owner = OwnerReviews(page.manager, runner=runner, parent=page)
            owner.changed.connect(self.window.set_codex_receipt)
            page.codex_reviews = owner

            def exercise(dialog, owner=owner, runner=runner, expected=expected):
                self.assertIn(tr("codex.simulated"), dialog.hint.text())
                dialog.enable.click()
                dialog.start.click()
                self.assertTrue(owner.service.wait(3))
                owner.refresh()
                self.assertEqual(owner.receipt["state"], expected)
                card = self.window.codex_card
                self.assertFalse(card.isHidden())
                self.assertIn(tr("codex.state." + expected), card.status.text())
                self.assertIn(tr("codex.state." + expected), dialog.hint.text())
                self.assertTrue(dialog.result_button.isHidden())
                self.assertTrue(card.details.isHidden())
                self.assertEqual(card.answer.toPlainText(), "")
                self.assertNotIn("Fixture project", card.status.text())
                self.assertNotIn("private test detail", card.status.text())
                self.assertEqual(owner.result(owner.receipt["review_id"]), "")
                self.assertEqual(len(runner.inputs), 1)
                self.assertEqual(runner.inputs[0]["document"], "README.md")
                self.assertIn("Fixture project.", runner.inputs[0]["content"])
                owner.clear()
                self.assertTrue(card.isHidden())

            with self.subTest(expected=expected), patch.object(ReviewDialog, "exec", exercise):
                menu.callback()
            owner.shutdown()

    def test_live_receipt_does_not_offer_actions_or_leak_into_another_project(self):
        runner = Fixture()
        runner.release.clear()
        self.addCleanup(runner.release.set)
        owner, dlg = self.controller(runner)
        dlg.enable.click()
        dlg.start.click()
        self.assertTrue(runner.entered.wait(2))
        owner.refresh()
        card = self.window.codex_card
        self.assertTrue(card.details.isHidden())
        self.assertFalse(dlg.start.isEnabled())
        owner.revoke()
        self.assertTrue(runner.stop.is_set())
        runner.release.set()
        self.assertTrue(owner.service.wait(3))
        owner.refresh()
        self.assertTrue(card.isHidden())
        self.assertNotIn("answer", owner.receipt)
