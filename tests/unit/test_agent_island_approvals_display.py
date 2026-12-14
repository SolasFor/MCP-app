"""Read-only deferred-review surface: Windows Qt display and navigation contracts."""
import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication

from app.config import Settings
from app.ui.dynamic_island import DynamicIslandController
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr


class IslandApprovalDisplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        before = i18n.language
        i18n.set_language(LANG_EN)
        self.addCleanup(i18n.set_language, before)
        self.settings = Settings(island_enabled=True, island_display_mode="active_only",
                                 island_animations_enabled=False, island_hide_fullscreen=False)
        self.ctrl = DynamicIslandController(settings=self.settings, admin_client_provider=lambda: None,
                                            backend_running_checker=lambda: False)
        self.addCleanup(self.ctrl.shutdown)
        self.win = self.ctrl.window
        self.assertTrue(hasattr(self.win, "approval_queue"), "Missing integrated read-only review surface")
        self.queue = self.win.approval_queue

    @staticmethod
    def review(key, *, name="Atlas", **extra):
        return {"request_id": key, "source_label": "Workspaces", "action_label": "Review manifest changes",
                "workspace_label": name, "can_open": True, **extra}

    def publish(self, source):
        self.ctrl.update_live_hub_panels(approval_requests=source)
        self.ctrl._refresh_ui_now()

    def test_unavailable_empty_and_pending_are_distinct_and_omission_preserves_snapshot(self):
        self.assertTrue(self.queue.isHidden())
        self.publish(None)
        self.assertEqual(self.queue.status.text(), tr("island.approvals.unavailable"))
        self.publish([])
        self.assertEqual(self.queue.status.text(), tr("island.approvals.empty"))
        self.publish([self.review("a"), self.review("a")])
        self.assertEqual(self.queue.items.count(), 1)
        self.assertEqual(self.win.compact_label.text(), tr("island.approvals.compact", count=1))
        self.ctrl.update_live_hub_panels(widget_cards=[])
        self.assertEqual(self.queue.items.count(), 1)
        self.ctrl.update_live_hub_panels(agent_sessions=[{"session_id":"s", "status":"awaiting_confirmation"}])
        self.publish([])
        self.assertFalse(self.queue.items.count(), "A waiting session is not a review request")

    def test_connection_and_security_events_keep_priority_and_no_decision_is_offered(self):
        self.publish([self.review("a"), self.review("b")])
        self.assertTrue(self.win.isVisible())
        self.win.update_presentation(underlying_state="blocked", backend_running=True, current_event=None,
                                     active_count=0, active_index=0, has_real_confirm=False)
        self.assertEqual(self.win.compact_label.text(), tr("island.conn.blocked"))
        self.assertTrue(self.win.compact_confirm_btn.isHidden() and self.win.compact_reject_btn.isHidden())
        self.assertFalse(self.win.compact_sub_label.text())
        self.assertEqual(self.queue.review_btn.text(), tr("island.workspace.review_details"))
        self.ctrl.register_local_cancellable_task(event_id="fixture-job", title="Build", on_cancel=lambda: None)
        self.ctrl._refresh_ui_now()
        self.assertEqual(self.win.compact_label.text(), "Build")
        self.assertIn("2", self.win.compact_sub_label.text())
        self.ctrl.request_local_confirmation(event_id="owner-review", title="Owner check",
                                             on_approve=lambda: None, on_reject=lambda: None)
        self.ctrl._refresh_ui_now()
        self.assertEqual(self.win.compact_label.text(), "Owner check")
        self.assertTrue(self.win.compact_sub_label.isHidden())
        self.assertFalse(self.win.compact_confirm_btn.isHidden())

    def test_expanded_queue_only_has_accurate_header_and_fits_list(self):
        self.publish([self.review("1"), self.review("2"), self.review("3")])
        self.win.set_expanded(True, animate=False)
        self.app.processEvents()
        self.assertEqual(self.win.exp_state_label.text(), tr("island.workspace.title"))
        self.assertEqual(self.queue.title.text(), tr("island.approvals.title"))
        self.assertGreaterEqual(self.queue.review_btn.height(), 22)
        self.assertLess(self.queue.items.geometry().bottom(), self.queue.height())

    def test_review_click_is_bound_to_same_current_request_and_closes_without_deciding(self):
        opened, decided = [], []
        self.ctrl.approval_open_requested.connect(opened.append)
        self.win.confirm_requested.connect(lambda: decided.append(True))
        self.win.reject_requested.connect(lambda: decided.append(False))
        self.publish([self.review("old")])
        self.win.set_expanded(True, animate=False)
        self.queue.review_btn.pressed.emit()
        self.publish([self.review("new")])
        self.queue.review_btn.clicked.emit()
        self.assertFalse(opened, "A held click must not be redirected to a replacement")
        self.queue.review_btn.click()
        self.assertTrue(self.win.is_expanded)
        self.assertEqual(self.win._detail_key, "new")
        self.assertFalse(opened)
        self.win.open_app_btn.click()
        self.assertEqual(opened, ["new"])
        self.assertFalse(decided)
        self.publish([self.review("f", can_open=False)])
        self.assertFalse(self.queue.review_btn.isEnabled())
        self.queue.review_btn.click()
        self.publish(None)
        self.queue.review_btn.click()
        self.assertEqual(opened, ["new"])

    def test_keyboard_can_select_and_open_without_bringing_up_prompt_or_auto_approving(self):
        self.publish([self.review("a", name="One"), self.review("b", name="Two")])
        self.win.focus_approval_queue()
        self.assertTrue(self.win.is_expanded and self.win.interactive_input_active)
        self.assertTrue(self.win.inline_prompt_row.isHidden())
        self.assertEqual(self.win.hub_section, "now")
        opened = []
        self.ctrl.approval_open_requested.connect(opened.append)
        self.assertEqual(self.queue.items.currentRow(), 0)
        QTest.keyClick(self.queue.items, Qt.Key.Key_Down)
        self.assertEqual(self.queue.items.currentRow(), 1)
        self.assertFalse(opened)
        QTest.keyClick(self.queue.items, Qt.Key.Key_Tab)
        self.assertIs(self.win.focusWidget(), self.queue.review_btn)
        QTest.keyClick(self.queue.review_btn, Qt.Key.Key_Space)
        self.assertTrue(self.win.is_expanded)
        self.assertFalse(opened)
        self.assertEqual(self.win._detail_key, "b")
        self.assertIs(self.win.focusWidget(), self.win.detail_back_btn)
        QTest.keyClick(self.win.open_app_btn, Qt.Key.Key_Space)
        self.assertEqual(opened, ["b"])
        self.assertFalse(self.win.interactive_input_active)

    def test_conflicting_ids_fail_closed_and_display_does_not_read_other_fields(self):
        extra={"raw_prompt":"private raw value", "raw_args":"private args", "workspace_label":"Atlas"}
        self.publish([self.review("opaque-123", **extra)])
        label = self.queue.items.item(0).text()
        self.assertIn("Atlas", label)
        self.assertIn("Workspaces", label)
        self.assertIn("Review manifest changes", label)
        self.assertNotIn("private", label)
        self.assertNotIn("opaque", label)
        self.publish([self.review("opaque-123"), self.review("opaque-123", name="other")])
        self.assertEqual(self.queue.status.text(), tr("island.approvals.unavailable"))
        self.assertFalse(self.queue.items.count())
        self.publish([{"request_id": "", "can_open": True}])
        self.assertEqual(self.queue.status.text(), tr("island.approvals.unavailable"))

    def test_filter_and_disable_invalidate_targets_and_locale_retranslates(self):
        self.publish([self.review("a")])
        i18n.set_language(LANG_RU)
        self.ctrl.retranslate()
        self.assertEqual(self.queue.review_btn.text(), "Подробнее")
        self.settings.island_categories.remove("agents")
        self.ctrl.apply_settings(self.settings)
        self.assertFalse(self.queue.items.count())
        self.publish([self.review("must-not-return")])
        self.assertFalse(self.queue.items.count())
        self.settings.island_categories.append("agents")
        self.ctrl.apply_settings(self.settings)
        self.publish([self.review("again")])
        self.settings.island_enabled = False
        self.ctrl.apply_settings(self.settings)
        self.assertFalse(self.queue.items.count())
        self.assertEqual(self.ctrl.active_timer_count(), 0)

    def test_real_review_observation_only_no_fabricated_resolution(self):
        self.publish([])
        self.assertFalse(self.ctrl._local_timeline)
        self.publish([self.review("some-opaque-id")])
        self.publish([self.review("some-opaque-id")])
        seen = list(self.ctrl._local_timeline)
        self.assertEqual([(r[1], r[2]) for r in seen], [("review", "observed")])
        self.win.set_expanded(True, animate=False)
        self.queue.review_btn.click()
        self.win.history_for_btn.click()
        self.assertEqual(self.win.timeline.combo.currentData(), "local:review")
        self.assertEqual(self.win.timeline.items.count(), 1)
        self.assertNotIn("some-opaque-id", self.win.timeline.items.item(0).text())
        self.publish([])
        self.assertEqual(list(self.ctrl._local_timeline), seen, "Disappearance is never a decision")
        self.assertTrue(self.win._back_inline())
        self.assertEqual(self.win._detail_kind, "review")
        self.assertFalse(self.win.confirm_btn.isVisibleTo(self.win))
