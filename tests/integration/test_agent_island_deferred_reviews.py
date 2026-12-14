"""An explicit native deferral cannot grant permission or restart the original operation."""
from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PyQt6.QtCore import QTimer
from PyQt6.QtWidgets import QApplication
from app.ui.manifest_reapproval_dialog import ManifestReapprovalDialog
from app.ui.pages.workspaces_page import WorkspacesPage
from backend.workspaces.models import WorkspacePermissions, WorkspaceProfile


class DeferredManifestReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = patch.dict(os.environ, {"APPDATA": str(self.root / "a"), "LOCALAPPDATA": str(self.root / "l")})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.enabled = True
        self.page = WorkspacesPage(review_queue_enabled=lambda: self.enabled)
        self.addCleanup(self.page.shutdown)
        folder = self.root / "private-folder"
        folder.mkdir()
        self.manifest = folder / "pyproject.toml"
        self.manifest.write_text('[project]\nname="demo"\nversion="1.0"\n', encoding="utf8")
        self.profile = WorkspaceProfile(
            workspace_id="demo", name="PRIVATE WORKSPACE NAME", root_path=str(folder), language="python",
            commands={"check": "echo PRIVATE_COMMAND"}, manifest_guarded=True,
            manifest_digests={"pyproject.toml": hashlib.sha256(self.manifest.read_bytes()).hexdigest()},
            permissions=WorkspacePermissions(read=True, execute=True),
        )
        self.page.save_profile(self.profile)
        self.manifest.write_text('[project]\nname="demo"\nversion="2.0"\n', encoding="utf8")

    def _modal(self, action):
        # Exercise the real Qt modal and signal wiring. Never execute assertions inside a Qt slot.
        real_exec = ManifestReapprovalDialog.exec
        def run(dialog):
            def click():
                btn = getattr(dialog, action)
                observed.append((not dialog.defer_btn.isHidden(), dialog.defer_btn.isEnabled()))
                if btn.isEnabled() and not btn.isHidden():
                    btn.click()
                else:
                    dialog.reject()
            QTimer.singleShot(0, click)
            return real_exec(dialog)
        observed = []
        return patch.object(ManifestReapprovalDialog, "exec", run), observed

    def _defer(self, page=None):
        page = self.page if page is None else page
        modal, observed = self._modal("defer_btn")
        with modal, patch.object(page, "_spawn_op") as runner:
            page.select_workspace("demo")
            page.cmd_combo.setCurrentIndex(page.cmd_combo.findData("check"))
            page.run_selected_task()
        self.assertEqual(observed, [(True, True)])
        runner.assert_not_called()
        rows = page.deferred_review_rows()
        self.assertEqual(len(rows), 1)
        return rows[0]["request_id"]

    def test_real_deferral_aborts_run_private_projection_then_only_opens_native_dialog(self):
        self.assertEqual(self.page.deferred_review_rows(), [])
        original = self.page.store.get_workspace("demo")
        token = self._defer()
        rows = self.page.deferred_review_rows()
        self.assertEqual(set(rows[0]), {"request_id", "workspace_label", "source_label", "action_label", "can_open"})
        self.assertEqual(rows[0]["workspace_label"], "demo")
        self.assertNotIn("PRIVATE", str(rows))
        self.assertNotIn(str(self.root), str(rows))
        self.assertEqual(original, self.page.store.get_workspace("demo"))
        modal, observed = self._modal("cancel_btn")
        with modal, patch.object(self.page, "_spawn_op") as runner:
            self.assertTrue(self.page.open_deferred_review(token))
            self.assertFalse(self.page.open_deferred_review(token))
        self.assertEqual(observed[0][0], False)
        runner.assert_not_called()
        self.assertEqual(self.page.deferred_review_rows(), [])
        self.assertEqual(original, self.page.store.get_workspace("demo"))

    def test_cancel_manual_review_and_disabled_source_never_create_requests(self):
        modal, observed = self._modal("cancel_btn")
        with modal:
            self.assertFalse(self.page._reapprove_workspace_manifests("demo"))
        self.assertFalse(observed[0][0])
        modal, _ = self._modal("cancel_btn")
        with modal:
            self.assertFalse(self.page._confirm_task_execution_prerequisites("demo", "check"))
        self.assertEqual(self.page.deferred_review_rows(), [])
        self.enabled = False
        modal, observed = self._modal("cancel_btn")
        with modal:
            self.assertFalse(self.page._confirm_task_execution_prerequisites("demo", "check"))
        self.assertFalse(observed[0][0])
        self.assertIsNone(self.page.deferred_review_rows())

    def test_changed_file_revoked_profile_expired_or_spoofed_ticket_cannot_open(self):
        token = self._defer()
        self.manifest.write_text('[project]\nname="demo"\nversion="3.0"\n', encoding="utf8")
        with patch.object(ManifestReapprovalDialog, "exec", side_effect=AssertionError("stale dialog opened")):
            self.assertFalse(self.page.open_deferred_review("agent:claude_code:demo"))
            self.assertFalse(self.page.open_deferred_review(token))
        token = self._defer()
        self.page.store.upsert_workspace(replace(self.profile, enabled=False))
        self.page.reload()
        self.assertEqual(self.page.deferred_review_rows(), [])
        self.assertFalse(self.page.open_deferred_review(token))
        self.page.store.upsert_workspace(self.profile)
        self.page.reload()
        token = self._defer()
        with patch("app.ui.deferred_manifest_reviews.time.monotonic", return_value=10**12):
            self.assertEqual(self.page.deferred_review_rows(), [])
            self.assertFalse(self.page.open_deferred_review(token))

    def test_no_manifest_scan_or_command_dispatch_on_idle_and_shutdown_expires_tickets(self):
        token = self._defer()
        with patch.object(self.page.coordinator, "prepare_manifest_reapproval", side_effect=AssertionError("idle scan")):
            for _ in range(3):
                self.assertEqual(self.page.deferred_review_rows()[0]["request_id"], token)
        self.page.shutdown()
        self.assertIsNone(self.page.deferred_review_rows())
        self.assertFalse(self.page.open_deferred_review(token))

    def test_native_island_accepts_only_user_review_never_replays_original_task(self):
        from app.config import Settings
        from app.core.logging_manager import LogConfig, configure_logging
        from app.core.service_manager import ServiceManager
        from app.ui.main_window import MainWindow

        settings = Settings(island_enabled=True, island_animations_enabled=False, global_palette_hotkey_enabled=False)
        configure_logging(base_dir=self.root / "log", config=LogConfig(enabled=False, level="WARNING"))
        manager = ServiceManager(settings)
        win = MainWindow(manager, settings, tray_available=True)
        try:
            page = win.workspaces_page
            queue = win.dynamic_island.window.approval_queue
            token = self._defer(page)
            self.assertEqual(queue.pending_count, 1)
            self.assertNotEqual(win._current_page_id, "workspaces")
            expected_digest = hashlib.sha256(self.manifest.read_bytes()).hexdigest()
            self.assertNotEqual(page.store.get_workspace("demo").manifest_digests["pyproject.toml"], expected_digest)
            action = next(a for a in win.build_palette_actions() if a.action_id == "hub.review_queue")
            action.callback()
            self.assertTrue(win.dynamic_island.window.is_expanded)
            modal, observed = self._modal("approve_btn")
            with modal, patch.object(page, "_spawn_op") as runner:
                queue.review_btn.click()  # local summary only, no decisions or navigation
                self.assertEqual(observed, [])
                self.assertNotEqual(win._current_page_id, "workspaces")
                self.assertEqual(queue.pending_count, 1)
                self.assertNotEqual(page.store.get_workspace("demo").manifest_digests["pyproject.toml"], expected_digest)
                win.dynamic_island.window.open_app_btn.click()  # explicit, contextual Workspaces escape
                win.dynamic_island.approval_open_requested.emit(token)  # already consumed
                runner.assert_not_called()
            self.assertEqual(observed, [(False, False)])
            self.assertEqual(win._current_page_id, "workspaces")
            self.assertEqual(queue.pending_count, 0)
            self.assertEqual(page.store.get_workspace("demo").manifest_digests["pyproject.toml"], expected_digest)
        finally:
            win.allow_close()
            win.close()
            win.shutdown_subsystems()
            manager.stop_all()

    def test_removal_revocation_and_new_deferral_invalidate_old_handles(self):
        stale = self._defer()
        current = self._defer()
        self.assertNotEqual(stale, current)
        self.assertFalse(self.page.open_deferred_review(stale))
        self.enabled = False
        self.assertIsNone(self.page.deferred_review_rows())
        self.enabled = True
        self.assertFalse(self.page.open_deferred_review(current))
        current = self._defer()
        self.page.store.delete_workspace("demo")
        with patch.object(self.page.coordinator, "prepare_manifest_reapproval") as scan:
            self.assertFalse(self.page.open_deferred_review(current))
        scan.assert_not_called()
        self.assertEqual(self.page.deferred_review_rows(), [])

    def test_queue_is_bounded_evicts_oldest_and_holds_only_ids_and_digests(self):
        from app.ui.deferred_manifest_reviews import DeferredManifestReviews, ReviewIdentity

        queue = DeferredManifestReviews()
        for i in range(queue.MAX_ITEMS + 1):
            queue.defer(ReviewIdentity(str(i), "a" * 64, "b" * 64))
        active = queue.active()
        self.assertEqual(len(active), queue.MAX_ITEMS)
        self.assertNotIn("0", [identity.workspace_id for identity in active.values()])
        self.assertEqual(len(set(active)), queue.MAX_ITEMS)
        self.assertTrue(all(len(key) == 24 for key in active))
        queue.reconcile("z" * 64)
        self.assertEqual(queue.active(), {})

    def test_real_guarded_server_start_and_restart_defer_without_dispatch(self):
        from backend.servers.models import ServerProfile

        name = "demo-server"
        self.page.save_server_profile(
            ServerProfile(name=name, argv=("python", "-V"), cwd=self.profile.root_path, workspace_scoped=True,
                          template_params={"manifest_guarded": True, "wizard_managed_workspace_id": "demo",
                                           "manifest_digests": dict(self.profile.manifest_digests)}),
            link_to_workspaces=("demo",),
        )
        self.assertTrue(self.page.select_workspace("demo"))
        with patch.object(self.page, "_spawn_op") as runner:
            for kind in ("start", "restart"):
                modal, observed = self._modal("defer_btn")
                with modal:
                    self.page._run_server_op(kind, name)
                self.assertEqual(observed, [(True, True)])
                rows = self.page.deferred_review_rows()
                self.assertEqual(len(rows), 1)
                review, _ = self._modal("cancel_btn")
                with review:
                    self.assertTrue(self.page.open_deferred_review(rows[0]["request_id"]))
                self.assertEqual(self.page.deferred_review_rows(), [])
            runner.assert_not_called()
