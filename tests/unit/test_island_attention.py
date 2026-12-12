"""Attention is a read-only projection; everything here runs without a provider, profile or network."""
from dataclasses import replace
from datetime import datetime
import os
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QEvent, Qt
from PyQt6.QtGui import QKeyEvent
from PyQt6.QtWidgets import QApplication

from app.config import Settings
from app.ui.dynamic_island import DynamicIslandController
from app.ui.i18n import LANG_EN, LANG_RU, i18n
from backend.activity_bus import ActivityEvent


class AttentionTests(unittest.TestCase):
    app: QApplication

    @classmethod
    def setUpClass(cls):
        app: object = QApplication.instance() or QApplication([])
        assert isinstance(app, QApplication)
        cls.app = app

    def setUp(self):
        self.addCleanup(i18n.set_language, i18n.language)
        i18n.set_language(LANG_EN)
        self.settings = Settings(island_enabled=True, island_display_mode="active_only",
                                 island_animations_enabled=False, island_hide_fullscreen=False)
        self.ctrl = DynamicIslandController(settings=self.settings, admin_client_provider=lambda: None,
                                            backend_running_checker=lambda: False)
        self.addCleanup(self.ctrl.shutdown)
        self.w = self.ctrl.window
        self.w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
        self.w.show()
        self.w.set_expanded(True, animate=False)
        self.now = int(time.time())
        self.ctrl._refresh_ui_now()
        self.panel = self.w.attention

    @staticmethod
    def press_enter(target):
        for kind in (QEvent.Type.KeyPress, QEvent.Type.KeyRelease):
            QApplication.sendEvent(target, QKeyEvent(kind, Qt.Key.Key_Return, Qt.KeyboardModifier.NoModifier))

    def task(self, seq, *, eid="PRIVATE-1", state="error", detail="PRIVATE failure", age=2):
        return ActivityEvent(seq, eid, "tasks", state, "task_manager", "PRIVATE title",
                             detail=detail, updated_at=self.now - age, duration_ms=2270,
                             result_preview="PRIVATE result", details={"ru": "PRIVATE"},
                             open_params={"task_id": "PRIVATE"}, cancel_target={"task_id": "PRIVATE"})

    def publish(self, *events):
        for event in events:
            self.ctrl.ingest_event(event)
        self.ctrl._refresh_ui_now()

    def lines(self):
        items = self.panel.items
        return [item.text() for i in range(items.count()) if (item := items.item(i)) is not None]

    def test_no_noise_or_inferred_results(self):
        self.assertTrue(self.panel.isHidden())
        self.publish(self.task(1, state="completed", detail="Task cancelled"),
                     self.task(2, eid="other", state="completed", detail="PRIVATE"),
                     replace(self.task(3), category="agents", source="codex"),
                     replace(self.task(4), category="notifications", source="ext:sample"),
                     replace(self.task(5), category="clients", source="oauth", detail="OAuth consent denied"))
        self.assertTrue(self.panel.isHidden())
        self.assertFalse(self.lines())
        self.assertTrue(self.w.timeline.items.count())

    def test_task_identity_and_inline_detail_no_dispatch(self):
        signals = []
        self.w.open_main_requested.connect(lambda: signals.append(True))
        self.w.confirm_requested.connect(lambda: signals.append(True))
        self.w.cancel_requested.connect(lambda: signals.append(True))
        self.publish(self.task(1, state="background_task"))
        self.assertIn("Task #1", self.w.exp_source_label.text())
        self.publish(self.task(2), self.task(3, eid="PRIVATE-2"))
        self.assertTrue(self.panel.isVisible())
        self.assertEqual(len(self.lines()), 2)
        text = " ".join(self.lines())
        for expected in ("Task #1", "Task #2", "Task failed", datetime.fromtimestamp(self.now-2).strftime("%H:%M:%S")):
            self.assertIn(expected, text)
        self.assertNotIn("PRIVATE", text)
        self.panel.items.setCurrentRow(0)
        self.press_enter(self.panel.items)
        self.assertTrue(self.panel.detail.isVisible())
        self.assertIn("2s", self.panel.detail.text())
        self.assertNotIn("PRIVATE", self.panel.detail.text())
        self.assertFalse(signals)
        self.assertTrue(self.w._back_inline())
        self.assertTrue(self.panel.detail.isHidden())
        self.assertTrue(self.w.is_expanded)
        self.assertEqual(self.w.hub_section, "now")

    def test_coalesces_only_distinct_matching_receipts_within_one_window(self):
        self.publish(*(self.task(n, age=30-n) for n in range(1, 11)))
        self.publish(self.task(10, age=20))  # exact replay
        self.assertEqual(len(self.lines()), 1)
        self.assertIn("×10", self.lines()[0])
        self.publish(self.task(11, eid="other", age=18))
        self.assertEqual(len(self.lines()), 2)
        self.assertEqual(sum("×10" in line for line in self.lines()), 1)
        self.publish(self.task(12, detail="different", age=16))
        self.assertNotIn("×", "".join(self.lines()))
        self.publish(self.task(13, eid="long", age=75), self.task(14, eid="long", age=1))
        self.assertNotIn("×", "".join(self.lines()))
        self.publish(self.task(15, state="completed", detail="Task completed", age=1))
        self.assertEqual(sum("Task failed" in line for line in self.lines()), 2)
        self.assertIn("Task completed", self.panel.completed.accessibleName())

    def test_aged_future_and_disabled_events_do_not_persist_in_attention(self):
        self.publish(self.task(1, age=3600), self.task(2, eid="clock", age=-300))
        self.assertTrue(self.panel.isHidden())
        self.publish(self.task(3, eid="fresh"))
        self.panel.items.setCurrentRow(0)
        self.press_enter(self.panel.items)
        self.assertTrue(self.panel.detail.isVisible())
        self.settings.island_categories = ["connections"]
        self.publish()
        self.assertTrue(self.panel.isHidden())
        self.assertFalse(self.lines())
        self.assertEqual(self.panel.detail.text(), "")

    def test_only_current_bound_requests_and_provider_receipts_no_permissions(self):
        decisions = []
        requested = replace(self.task(1), state="awaiting_confirmation", category="clients",
                            source="local:owner_auth", confirmation_supported=True)
        self.publish(requested)
        self.assertTrue(self.panel.isHidden())
        self.publish(replace(requested, state="clear"))
        self.ctrl.request_local_confirmation(event_id="current", title="PRIVATE title",
                                             on_approve=lambda: decisions.append(True),
                                             on_reject=lambda: decisions.append(False))
        self.publish()
        self.assertIn("Owner", self.lines()[0])
        self.assertNotIn("PRIVATE", self.lines()[0])
        self.panel.items.setCurrentRow(0)
        self.press_enter(self.panel.items)
        self.assertFalse(decisions)
        self.assertTrue(self.w.confirm_btn.isVisible() and self.w.reject_btn.isVisible())
        self.w.reject_btn.click()
        self.publish()
        self.assertEqual(decisions, [False])
        self.assertTrue(self.panel.isHidden())
        self.assertFalse(self.panel.detail.text())

    def test_current_session_only_not_hook_or_historical_status(self):
        item = dict(session_key="active", session_label="4", source_label="OpenCode",
                    occurred_at=self.now - 4, event_id="receipt", status="awaiting_confirmation")
        session = dict(session_key="active", session_label="4", session_id="PRIVATE-id", source_kind="provider",
                       status="awaiting_confirmation", agent_name="PRIVATE", title="PRIVATE", last_event="PRIVATE")
        self.w.update_live_hub_panels(history_items=[item], agent_sessions=[], agent_provider_available=True)
        self.assertTrue(self.panel.isHidden())
        self.w.update_live_hub_panels(agent_sessions=[dict(session, source_kind="hook")], agent_provider_available=True)
        self.assertTrue(self.panel.isHidden())
        self.w.update_live_hub_panels(agent_sessions=[session], agent_provider_available=True)
        self.assertIn("OpenCode", self.lines()[0])
        self.assertIn("Session 4", self.lines()[0])
        self.assertNotIn("PRIVATE", self.lines()[0])
        self.assertTrue(self.w.confirm_btn.isHidden())
        self.w.update_live_hub_panels(agent_sessions=[dict(session, status="running")], agent_provider_available=True)
        self.assertTrue(self.panel.isHidden())

    def test_only_completed_results_are_not_failures_and_do_not_live_forever(self):
        self.publish(self.task(1, state="completed", detail="Task completed"))
        self.assertIn("Task completed", self.panel.completed.accessibleName())
        self.assertNotIn("attention", self.panel.title.text().lower())
        self.assertTrue(self.panel.isVisible())
        i18n.set_language(LANG_RU)
        self.w.retranslate()
        self.assertIn("Задача завершена", self.panel.completed.accessibleName())
        with patch("app.ui.dynamic_island.time.time", return_value=self.now + 3600):
            self.w._refresh_timeline()
        self.assertTrue(self.panel.isHidden())
        self.assertTrue(self.w.timeline.items.count())

    def test_replay_and_full_history_keep_independent_selection(self):
        self.publish(self.task(1))
        self.panel.items.setCurrentRow(0)
        self.press_enter(self.panel.items)
        detail = self.panel.detail.text()
        self.publish(self.task(2, eid="other", age=1))
        self.assertEqual(self.panel.detail.text(), detail)
        self.w.set_hub_section("history")
        self.assertFalse(self.panel.isVisible())
        self.assertEqual(self.w.timeline.items.count(), 2)
        self.assertNotIn("PRIVATE", repr(self.w.timeline._rows))

    def test_only_matching_core_generated_task_prefix_in_detail(self):
        tid = "tsk_12abcdef77775555"
        source = replace(self.task(1), event_id="task:" + tid, open_params={"task_id": tid})
        self.publish(source)
        self.panel.items.setCurrentRow(0)
        self.press_enter(self.panel.items)
        self.assertIn("tsk_12abcdef", self.panel.detail.text())
        self.assertNotIn(tid, self.panel.detail.text())
        self.publish(replace(source, event_id="other", seq=2, updated_at=self.now-1))
        self.panel.items.setCurrentRow(0)
        self.press_enter(self.panel.items)
        self.assertNotIn("tsk_", self.panel.detail.text())

    def test_disabled_stops_attention_and_clears_display(self):
        self.publish(self.task(1))
        self.assertTrue(self.panel._expiry.isActive())
        self.settings.island_enabled = False
        self.ctrl.apply_settings(self.settings)
        self.assertFalse(self.panel._expiry.isActive())
        self.assertTrue(self.panel.isHidden())
        self.assertFalse(self.panel.detail.text())

    def test_success_separate_from_attention_and_accessible_by_enter(self):
        self.publish(self.task(1, state="completed", detail="Task completed"))
        self.assertTrue(self.panel.items.isHidden())
        self.assertTrue(self.panel.completed.isVisible())
        self.publish(self.task(2, eid="other", age=1))
        self.assertEqual(self.panel.items.count(), 1)
        self.assertIn("Task completed", self.panel.completed.accessibleName())
        self.assertNotIn("Task completed", self.lines()[0])
        self.press_enter(self.panel.completed)
        self.assertIn("Task #1", self.panel.detail.text())

    def test_replaced_completion_cannot_inherit_open_details_or_press(self):
        self.publish(self.task(1, state="completed", detail="Task completed", age=4))
        self.panel.completed.click()
        self.assertIn("Task #1", self.panel.detail.text())
        self.panel.completed.pressed.emit()
        self.publish(self.task(2, eid="other", state="completed", detail="Task completed", age=1))
        self.panel.completed.clicked.emit()
        self.assertIn("Task #2", self.panel.completed.accessibleName())
        self.assertFalse(self.panel.detail.text())

    def test_prior_and_replayed_sequence_do_not_multiply_incidents(self):
        self.publish(self.task(10, age=20), self.task(11, age=18))
        self.publish(self.task(10, age=20), self.task(11, age=16))
        self.assertIn("×2", self.lines()[0])
        self.publish(self.task(12, state="background_task", age=14))
        self.assertTrue(self.panel.isHidden())
        self.publish(self.task(13, age=12))
        self.assertNotIn("×", self.lines()[0])
        self.settings.island_categories = ["connections"]
        self.publish()
        self.assertFalse(self.panel._expiry.isActive())

    def test_language_switch_during_disable_does_not_restore_old_data_or_timer(self):
        original = self.task(1)
        self.publish(original)
        self.settings.island_enabled = False
        self.ctrl.apply_settings(self.settings)
        i18n.set_language(LANG_RU)
        self.w.retranslate()
        self.ctrl.retranslate()
        self.assertFalse(self.lines())
        self.assertFalse(self.panel._expiry.isActive())
        self.assertFalse(self.panel.detail.text())
        self.assertFalse(self.panel.completed.accessibleName())
        self.assertFalse(self.w.now_summary.text())
        self.settings.island_enabled = True
        self.ctrl.apply_settings(self.settings)
        self.publish(self.task(2, eid="replacement"))
        self.assertIn("Ошибка задачи", self.lines()[0])

    def test_two_simultaneous_owner_requests_are_distinct_but_not_dispatchable_from_list(self):
        actions = []
        for key in ("one", "two"):
            self.ctrl.request_local_confirmation(event_id=key, title="PRIVATE",
                                                 on_approve=lambda k=key: actions.append(k),
                                                 on_reject=lambda k=key: actions.append(k))
        self.publish()
        self.assertEqual(len(set(self.lines())), 2)
        self.assertIn("Owner request #1", self.w.exp_source_label.text())
        self.assertTrue(any("Owner request #2" in line for line in self.lines()))
        row = next(i for i, line in enumerate(self.lines()) if "Owner request #2" in line)
        self.panel.items.setCurrentRow(row)
        self.press_enter(self.panel.items)
        self.assertIn("Owner request #2", self.panel.detail.text())
        self.assertNotIn("above", self.panel.detail.text())
        self.assertIn("Owner request #1", self.w.exp_source_label.text())
        self.assertEqual(actions, [])
        self.ctrl.select_next_task()
        self.assertIn("Owner request #2", self.w.exp_source_label.text())
        self.assertEqual(actions, [])

    def test_future_timestamp_cannot_block_a_valid_result(self):
        self.publish(self.task(1, age=20), self.task(2, age=-240))
        self.publish(self.task(3, age=1, state="completed", detail="Task completed"))
        self.assertFalse(self.lines())
        self.assertIn("Task completed", self.panel.completed.accessibleName())
        self.assertNotIn("Task failed", self.w.now_summary.text())
        self.assertEqual([r.seq for r in self.ctrl._recent_history], [3])

    def test_old_replayed_failure_must_not_terminate_a_new_active_task(self):
        self.publish(self.task(1, age=10), self.task(2, state="background_task", age=4))
        self.publish(self.task(1, age=10))
        self.assertIn("Active tasks: 1", self.w.now_summary.text())
        self.assertTrue(self.panel.isHidden())

    def test_hidden_or_unchanged_theme_does_not_restyle_attention(self):
        with patch.object(self.panel, "fit_rows", wraps=self.panel.fit_rows) as fit:
            self.w.apply_theme()
            fit.assert_not_called()
            self.publish(self.task(1))
            self.assertTrue(self.panel.isVisible())
            self.assertGreater(self.panel.items.height(), self.panel.items.fontMetrics().height())
            fit.reset_mock()
            self.w.apply_theme()
            self.w.apply_theme()
            fit.assert_not_called()
            self.w.set_hub_section("history")
            self.w.apply_theme()
            fit.assert_not_called()

    def test_current_provider_request_survives_a_separate_turn_result(self):
        from app.ui.agent_session_snapshot import AgentSessionSnapshot
        from app.ui.island_session_journal import IslandSessionJournal
        for result in ("completed", "failed", "cancelled"):
            with self.subTest(result=result):
                journal = IslandSessionJournal()
                snapshot = AgentSessionSnapshot().replace(
                    "demo", [dict(session_id="PRIVATE", agent="OpenCode", status="awaiting_confirmation",
                                  task_state=result)], "", str)
                sessions = journal.project("demo", 1, snapshot, [])
                self.w.update_live_hub_panels(agent_sessions=sessions, history_items=journal.history(),
                                             agent_provider_available=True)
                self.assertEqual(len(self.lines()), 1)
                self.assertIn("OpenCode", self.lines()[0])

    def test_duplicate_interleaved_receipts_do_not_inflate_repeat_count(self):
        self.publish(*(self.task(n) for n in (11, 12, 11, 12, 11)))
        self.assertIn("×2", self.lines()[0])
