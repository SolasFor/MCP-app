"""Public interaction contract of the conversation-shaped Island; synthetic rows and signals only."""
import os
import unittest
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QPoint, Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication

from app.ui.dynamic_island import DynamicIslandWindow
from app.ui.i18n import i18n, tr


def session(n: int, **overrides):
    return {"session_id": f"id{n}", "session_key": f"opaque-{n}", "source_kind": "provider",
            "agent_name": "OpenCode", "title": f"Checks {n}", "project": "Workshop",
            "status": "ready", "can_send": True, **overrides}


class IslandConversationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.win = DynamicIslandWindow()
        self.win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
        self.win._animations_enabled = False
        self.win.show()
        self.win.update_presentation(underlying_state="idle", backend_running=False, current_event=None,
            active_count=0, active_index=0, has_real_confirm=False, connection_state="stopped")
        self.win.set_expanded(True, animate=False)
        self.addCleanup(self.win.close)

    def publish(self, *rows):
        self.win.update_live_hub_panels(agent_sessions=list(rows), agent_provider_available=True,
                                        agent_supports_resume=True)
        self.app.processEvents()

    def select(self, i=0):
        self.win._agent_rows[i].title_btn.click()

    def test_whole_row_and_keyboard_open_exact_target_without_app_navigation(self):
        w = self.win
        navigated = []
        w.open_main_requested.connect(lambda: navigated.append("app"))
        w.agent_session_open_requested.connect(lambda *_: navigated.append("extension"))
        self.publish(session(1), session(2))
        row = w._agent_rows[0]
        self.assertTrue(row.status_lbl.isVisible())
        QTest.mouseClick(row.status_lbl, Qt.MouseButton.LeftButton, pos=QPoint(2, 2))
        self.assertEqual(w._detail_key, "opaque-1")
        self.assertTrue(w.inline_prompt_input.isVisible())
        w.detail_back_btn.click()
        QTest.keyClick(w._agent_rows[1].title_btn, Qt.Key.Key_Return)
        self.assertEqual(w._detail_key, "opaque-2")
        self.assertEqual(navigated, [])

    def test_search_entire_authorized_snapshot_and_keep_count_and_binding(self):
        w = self.win
        self.publish(*(session(i, project="Архив β" if i == 8 else "Other",
                               status="running" if i == 1 else "ready") for i in range(1, 10)))
        self.assertTrue(hasattr(w, "session_search"), "No session search through all rows")
        w.session_search.setText("АРХИВ")
        self.assertEqual([r._row_key for r in w._agent_rows if r.isVisible()], ["opaque-8"])
        self.assertEqual(w._agent_counts, (1, 0))
        self.select()
        self.assertEqual(w._detail_key, "opaque-8")
        w.detail_back_btn.click()
        w.session_search.setText("nothing matches")
        self.assertFalse(any(r.isVisible() for r in w._agent_rows))
        self.assertTrue(w.agents_empty_label.isVisible())
        w.session_search.clear()
        self.assertEqual(w._agent_rows[0]._row_key, "opaque-1")

    def test_immediate_composer_truthful_preview_sends_once_only_to_selected(self):
        w = self.win
        sent = []
        w.inline_prompt_submitted.connect(lambda key, text: sent.append((key, text)))
        self.publish(session(1, result_preview="Synthetic final fragment"), session(2))
        self.select()
        self.assertTrue(w.inline_prompt_input.isVisible(), "Composer is hidden behind a second action")
        self.assertEqual(w.result_preview.text(), "Synthetic final fragment")
        w.inline_prompt_input.setPlainText("first\nsecond")
        QTest.keyClick(w.inline_prompt_input, Qt.Key.Key_Return)
        self.assertEqual(sent, [])
        QTest.keyClick(w.inline_prompt_input, Qt.Key.Key_Return, Qt.KeyboardModifier.ControlModifier)
        w.inline_prompt_send_btn.click()
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][0], "opaque-1")
        self.assertIn("first\nsecond", sent[0][1])
        self.assertEqual(w.timeline.items.count(), 0)

    def test_profile_reason_not_latest_hook_state_determines_read_only(self):
        w = self.win
        old = i18n.language
        self.addCleanup(i18n.set_language, old)
        for lang in ("en", "ru"):
            i18n.set_language(lang)
            w.retranslate()
            self.publish(session(3, source_kind="hook", status="running", agent_name="Codex",
                                 last_event="A synthetic event", can_send=False, cancellable=False))
            self.select()
            self.assertIn(tr("island.workspace.hook_only"), w.detail_text.text())
            self.assertFalse(w.inline_prompt_input.isVisible() or w.detail_stop_btn.isVisible())
            w.detail_back_btn.click()

    def test_drafts_are_separate_and_recovered_from_history_not_from_recycled_ids(self):
        w = self.win
        self.publish(session(1), session(2))
        self.select()
        self.assertTrue(w.inline_prompt_input.isVisible(), "Selected session must be editable")
        w.inline_prompt_input.setPlainText("private draft one")
        w.history_for_btn.click()
        self.assertFalse(w.inline_prompt_input.isVisible())
        self.assertTrue(w._back_inline())
        self.assertEqual(w.inline_prompt_input.toPlainText(), "private draft one")
        w.detail_back_btn.click()
        self.select(1)
        self.assertEqual(w.inline_prompt_input.toPlainText(), "")
        w.inline_prompt_input.setPlainText("draft two")
        w.set_hub_section("history")
        self.publish(session(1, can_send=False), session(2, session_key="new-generation"))
        w.set_hub_section("now")
        self.publish(session(1), session(2, session_key="new-generation"))
        self.select(0)
        self.assertEqual(w.inline_prompt_input.toPlainText(), "")
        w.detail_back_btn.click()
        self.select(1)
        self.assertEqual(w.inline_prompt_input.toPlainText(), "")
        self.assertNotIn("draft", repr(w._published_history))

    def test_press_rebind_release_does_not_send_to_another_session(self):
        w = self.win
        sent = []
        w.inline_prompt_submitted.connect(lambda *args: sent.append(args))
        self.publish(session(1), session(2))
        self.select()
        self.assertTrue(w.inline_prompt_input.isVisible())
        w.inline_prompt_input.setPlainText("message for first")
        w.inline_prompt_send_btn.pressed.emit()
        w.detail_back_btn.click()
        self.select(1)
        w.inline_prompt_input.setPlainText("second private draft")
        w.inline_prompt_send_btn.clicked.emit()
        self.assertFalse(sent)
        self.publish(session(1), session(2, can_send=False, status="disconnected"))
        w.inline_prompt_send_btn.click()
        self.assertFalse(sent)
        self.assertFalse(w.inline_prompt_input.isVisible())

    def test_global_history_esc_returns_to_sessions_before_collapsing(self):
        w = self.win
        self.publish(session(1))
        self.assertIn(w.journal_action, w.build_context_menu().actions())
        w.journal_action.trigger()
        self.assertTrue(w.timeline.isVisible() and w._agent_rows[0].isVisible())
        self.assertEqual(w._hub_section, "history")
        QTest.keyClick(w, Qt.Key.Key_Escape)
        self.assertTrue(w.is_expanded)
        self.assertEqual(w._hub_section, "now")

    def test_resume_press_is_not_retargeted_to_next_session(self):
        w = self.win
        resumed = []
        w.agent_session_resume_requested.connect(resumed.append)
        self.publish(*(session(i, status="suspended", can_send=False, resumable=True) for i in (1, 2)))
        self.select()
        w.detail_resume_btn.pressed.emit()
        w.detail_back_btn.click()
        self.select(1)
        w.detail_resume_btn.clicked.emit()
        self.assertEqual(resumed, [])
        w.detail_resume_btn.click()
        w.detail_resume_btn.click()
        self.assertEqual(resumed, ["opaque-2"])

    def test_shutdown_wipes_ram_drafts_and_widget_document(self):
        w = self.win
        self.publish(session(1))
        self.select()
        w.inline_prompt_input.setPlainText("temporary only")
        self.assertTrue(w._drafts)
        w.close()
        self.assertFalse(w._drafts or w.inline_prompt_input.toPlainText())

    def test_no_screen_or_other_window_is_needed_for_inline_keyboard(self):
        from unittest.mock import patch
        w = self.win
        self.publish(session(1))
        with patch.object(w, "activateWindow") as activate:
            QTest.mouseClick(w._agent_rows[0].status_lbl, Qt.MouseButton.LeftButton)
            self.assertFalse(activate.called, "Inspecting should not steal focus")
            w.history_for_btn.click()
            w._back_inline()
            self.assertFalse(activate.called)
        self.assertTrue(w.inline_prompt_input.isVisible())

    def test_no_start_control_with_unusable_provider_or_unbound_targets(self):
        w = self.win
        self.publish(session(1))
        self.assertTrue(not hasattr(w, "new_session_btn") or not w.new_session_btn.isVisible())

    def test_switch_cards_directly_without_modal_or_leaking_provider_draft_to_hook(self):
        w = self.win
        self.publish(session(1), session(2, source_kind="hook", agent_name="Codex",
                                         can_send=True, resumable=True, cancellable=True))
        sent, navigation = [], []
        w.inline_prompt_submitted.connect(lambda *a: sent.append(a))
        w.open_main_requested.connect(lambda: navigation.append(True))
        self.select()
        self.assertTrue(w._agent_rows[1].isVisible())
        w.inline_prompt_input.setPlainText("LOCAL TEST")
        self.select(1)
        self.assertFalse(w.inline_prompt_input.isVisible() or w.detail_resume_btn.isVisible() or w.detail_stop_btn.isVisible())
        self.assertFalse(w.inline_prompt_input.toPlainText())
        self.assertIn(tr("island.workspace.hook_only"), w.detail_text.text())
        self.select()
        self.assertEqual(w.inline_prompt_input.toPlainText(), "LOCAL TEST")
        w.inline_prompt_send_btn.click()
        self.assertEqual(sent, [("opaque-1", "LOCAL TEST")])
        self.assertFalse(navigation)
        self.select()
        self.assertFalse(w.detail_box.isVisible())

    def test_three_latest_session_receipts_are_scoped_safe_and_live(self):
        w = self.win
        self.publish(session(1), session(2))
        stamp = time.time()
        events = [dict(event_id=str(i), session_key="opaque-1", source_label="OpenCode",
                       status=status, occurred_at=stamp - i, raw_prompt="PRIVATE")
                  for i, status in enumerate(("ready", "turn_completed", "send_accepted", "queued"))]
        events += [dict(events[0], event_id="other", session_key="opaque-2", status="turn_failed"),
                   dict(events[0], event_id="future", status="disconnected", occurred_at=stamp + 7200)]
        w.update_live_hub_panels(history_items=list(reversed(events)))
        self.select()
        label = w.session_facts
        self.assertTrue(label.isVisible())
        self.assertIn(tr("island.workspace.turn_completed"), label.text())
        self.assertIn(tr("island.workspace.send_accepted"), label.text())
        self.assertNotIn(tr("tasks.status.queued"), label.text())
        self.assertNotIn(tr("island.workspace.turn_failed"), label.text())
        self.assertNotIn(tr("island.conn.disconnected"), label.text())
        self.assertNotIn("PRIVATE", label.text())
        self.assertNotIn("opaque-", label.text())
        self.select(1)
        self.assertIn(tr("island.workspace.turn_failed"), label.text())
        self.assertNotIn(tr("island.workspace.send_accepted"), label.text())
        self.publish(session(1))
        self.assertFalse(label.text())
        self.assertFalse(w.inline_prompt_input.isVisible())

    def test_recent_closed_sessions_stay_searchable_but_never_hide_an_actionable_row(self):
        w = self.win
        self.publish(session(1, status="completed", can_send=False), session(2, status="suspended",
                     resumable=True, can_send=False), session(3, status="failed", can_send=False))
        def visible():
            return {r._row_key for r in w._agent_rows if r.isVisible()}
        self.assertEqual(visible(), {"opaque-2", "opaque-3"})
        self.assertTrue(w.recent_btn.isVisible())
        w.recent_btn.click()
        self.assertIn("opaque-1", visible())
        w.recent_btn.click()
        w.session_search.setText("Checks 1")
        self.assertEqual(visible(), {"opaque-1"})
        self.assertFalse(w.recent_btn.isVisible())
        w.session_search.clear()
        self.assertEqual(visible(), {"opaque-2", "opaque-3"})
        self.publish(session(1, status="completed", can_send=False, resumable=True))
        self.assertEqual(visible(), {"opaque-1"})

    def test_recent_reveals_closed_sessions_even_after_a_full_page(self):
        w = self.win
        self.publish(session(1), session(2), session(3), session(4, status="completed", can_send=False))
        w.recent_btn.click()
        self.assertIn("opaque-4", {r._row_key for r in w._agent_rows if r.isVisible()})
        w.recent_btn.click()
        self.assertEqual({"opaque-1", "opaque-2", "opaque-3"}, {r._row_key for r in w._agent_rows if r.isVisible()})

    def test_short_selected_card_does_not_repeat_its_heading_and_status(self):
        w = self.win
        self.publish(session(1), session(2))
        self.select()
        self.assertTrue(w._agent_rows[0].status_lbl.isVisible())
        self.assertFalse(w.detail_title.isVisible() or w.detail_source.isVisible() or w.detail_status.isVisible())
        self.assertTrue(w.inline_prompt_input.isVisible())
        self.publish(session(2))
        self.assertFalse(w.inline_prompt_input.isVisible())

    def test_connection_is_a_labeled_indicator_and_folds_above_the_same_cards(self):
        w = self.win
        self.publish(session(1))
        for lang in ("en", "ru"):
            self.addCleanup(i18n.set_language, i18n.language)
            i18n.set_language(lang)
            w.retranslate()
            args = dict(underlying_state="idle", backend_running=True, current_event=None,
                        active_count=0, active_index=0, has_real_confirm=False)
            w.update_presentation(**args, connection_state="connected")
            self.assertFalse(w.server_status_btn.text())
            self.assertIn(tr("island.conn.connected"), w.server_status_btn.accessibleName())
            self.assertTrue(w.server_status_btn.toolTip())
            self.assertFalse(w.history_for_btn.isVisible())
            w.server_status_btn.click()
            self.assertTrue(w.sec_server_box.isVisible() and w._agent_rows[0].isVisible())
            self.assertTrue(w.srv_restart_btn.isVisible())
            w.server_status_btn.click()
            self.assertFalse(w.sec_server_box.isVisible())
            w.update_live_hub_panels(server_facets={"backend": "connected", "tunnel": "disconnected"})
            w.update_presentation(**args, connection_state="degraded")
            self.assertIn(tr("island.server.tunnel"), w.server_status_btn.accessibleName())
            self.assertIn(tr("island.conn.degraded"), w.server_status_btn.accessibleName())
