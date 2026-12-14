"""Interaction contracts for the self-contained agent island; synthetic fixtures only."""
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QEvent, QPointF, Qt
from PyQt6.QtGui import QMouseEvent
from PyQt6.QtWidgets import QApplication

from app.ui.dynamic_island import HUB_SECTIONS, DynamicIslandWindow


class IslandWorkspaceInteractionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.win = DynamicIslandWindow()
        self.win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
        self.win._animations_enabled = False
        self.win.show()
        self.addCleanup(self.win.close)

    def test_one_workspace_with_inline_journal_and_one_explicit_external_action(self):
        self.assertEqual(HUB_SECTIONS, ("now", "history"))
        self.win.set_expanded(True, animate=False)
        self.assertNotIn(self.win.history_for_btn, self.win.expanded_host.findChildren(type(self.win.history_for_btn),
                         options=Qt.FindChildOption.FindDirectChildrenOnly))
        self.assertIn(self.win.journal_action, self.win.build_context_menu().actions())
        self.assertFalse(self.win.timeline.isVisible() or self.win.history_for_btn.isVisible())
        opened = []
        self.win.open_main_requested.connect(lambda: opened.append(True))
        p = QPointF(30, 12)
        self.win.mouseDoubleClickEvent(QMouseEvent(
            QEvent.Type.MouseButtonDblClick, p, p, Qt.MouseButton.LeftButton,
            Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
        ))
        self.assertFalse(opened)
        self.assertTrue(self.win.is_expanded)
        self.assertIn(self.win.open_app_action, self.win.build_context_menu().actions())
        self.win.open_app_action.trigger()
        self.assertEqual(opened, [True])

    def test_still_pointer_survives_native_leave_and_true_exit_is_debounced(self):
        self.win._expand_trigger = "hover"
        self.win.set_expanded(True, animate=False)
        inside = self.win.geometry().center()
        with patch("app.ui.dynamic_island.QCursor.pos", return_value=inside):
            self.win.leaveEvent(QEvent(QEvent.Type.Leave))
            self.assertTrue(self.win.is_expanded)
            self.win._verify_hover_exit()
            self.assertTrue(self.win.is_expanded)
        outside = self.win.geometry().bottomRight()
        outside.setX(self.win.geometry().right() + 30)
        with patch("app.ui.dynamic_island.QCursor.pos", return_value=outside):
            self.win.leaveEvent(QEvent(QEvent.Type.Leave))
            self.assertTrue(self.win.is_expanded)
            self.assertTrue(self.win._hover_exit_timer.isActive())
            self.win._verify_hover_exit()
            self.assertFalse(self.win.is_expanded)

    def test_click_open_ignores_leave_and_reduced_motion_stops_geometry_animation(self):
        self.win._expand_trigger = "click"
        self.win.set_expanded(True)
        self.win.leaveEvent(QEvent(QEvent.Type.Leave))
        self.assertTrue(self.win.is_expanded)
        self.assertFalse(self.win._hover_exit_timer.isActive())
        self.assertFalse(self.win._anim.state().value)

    def fixture_row(self, sid, key, **kw):
        return dict(session_id=sid, session_key=key, agent_name="Test Agent", title="Fixture run", status="running", **kw)

    def test_detail_history_and_receipts_never_navigate_and_never_use_raw_id(self):
        nav, sent, cancelled = [], [], []
        self.win.open_main_requested.connect(lambda: nav.append("app"))
        self.win.agent_session_open_requested.connect(lambda *_a: nav.append("session"))
        self.win.inline_prompt_submitted.connect(lambda key, msg: sent.append((key, msg)))
        self.win.agent_session_cancel_requested.connect(cancelled.append)
        rows = [self.fixture_row("same", "k-a", cancellable=True, can_send=True),
                self.fixture_row("same", "k-b", can_send=False)]
        rows[0].update(status="ready", cancellable=False)
        self.win.update_live_hub_panels(agent_sessions=rows, agent_provider_available=True,
            history_items=[dict(event_id="1",session_key="k-a",source_label="OpenCode",session_label="1",
                status="turn_completed",occurred_at=1000,raw_prompt="DO-NOT-DISPLAY"),
                dict(event_id="2",session_key="k-b",source_label="OpenCode",session_label="2",
                status="observed",occurred_at=1001)])
        self.win.set_expanded(True, animate=False)
        self.win._agent_rows[0].title_btn.click()
        self.assertEqual(self.win._detail_key, "k-a")
        self.win.history_for_btn.click()
        self.assertEqual(self.win.timeline.combo.currentData(), "k-a")
        self.assertEqual(self.win.timeline.items.count(), 1)
        self.win.timeline.open_item(self.win.timeline.items.item(0))
        self.assertNotIn("DO-NOT-DISPLAY", self.win.timeline.detail.text())
        self.assertTrue(self.win._back_inline())
        self.assertTrue(self.win._back_inline())
        self.assertEqual(self.win._detail_key, "k-a")
        self.assertTrue(self.win.inline_prompt_input.isVisible())
        self.win.inline_prompt_input.setPlainText("Test only")
        self.win.inline_prompt_send_btn.click()
        self.assertEqual(sent, [("k-a", "Test only")])
        self.assertNotIn("Test only", self.win.timeline.detail.text())
        self.win.update_live_hub_panels(action_feedback={"session_key":"k-a","action":"send_prompt","state":"accepted"})
        self.assertEqual(self.win._action_pending, "")
        rows[0].update(status="running", can_send=False, cancellable=True)
        self.win.update_live_hub_panels(agent_sessions=rows, agent_provider_available=True)
        self.win.detail_stop_btn.click()
        self.assertFalse(cancelled)
        self.win.detail_keep_btn.click()
        self.assertFalse(cancelled)
        self.win.detail_stop_btn.click()
        self.win.detail_stop_btn.click()
        self.assertEqual(cancelled, ["k-a"])
        self.assertEqual(nav, [])

    def test_rebind_and_hook_metadata_cannot_send_or_cross_session(self):
        signals = []
        self.win.inline_prompt_submitted.connect(lambda *a: signals.append(a))
        self.win.agent_session_cancel_requested.connect(lambda *a: signals.append(a))
        self.win.update_live_hub_panels(agent_sessions=[self.fixture_row("id","a",can_send=True,cancellable=True)],agent_provider_available=True)
        self.win.set_expanded(True, animate=False)
        row = self.win._agent_rows[0]
        row.title_btn.pressed.emit()
        self.win.update_live_hub_panels(agent_sessions=[self.fixture_row("id","b",can_send=False,cancellable=False)],agent_provider_available=False)
        row.title_btn.clicked.emit()
        self.assertEqual(self.win._detail_key, "")
        row.title_btn.click()
        self.assertEqual(self.win._detail_key,"b")
        self.assertTrue(self.win.inline_prompt_row.isHidden() and self.win.detail_stop_btn.isHidden())
        self.win._submit_inline_prompt()
        self.win._stop_detail()
        self.assertFalse(signals)
        self.win.update_live_hub_panels(agent_sessions=[],agent_provider_available=False)
        self.assertFalse(self.win._lookup_session("b"))
        self.assertTrue(self.win.inline_prompt_row.isHidden())

    def test_external_review_requires_a_separate_explicit_click_and_current_id(self):
        events, decisions, apps = [], [], []
        self.win.approval_open_requested.connect(events.append)
        self.win.open_main_requested.connect(lambda: apps.append(True))
        self.win.confirm_requested.connect(lambda: decisions.append(True))
        self.win.set_expanded(True, animate=False)
        self.win.update_live_hub_panels(approval_requests=[dict(request_id="r",source_label="Workspaces",action_label="Review",can_open=True)])
        self.win.approval_queue.review_btn.click()
        self.assertTrue(self.win.is_expanded)
        self.assertEqual((events,decisions,apps), ([],[],[]))
        self.assertIn("Workspaces", self.win.open_app_btn.text())
        self.win.open_app_btn.pressed.emit()
        self.win.update_live_hub_panels(approval_requests=[])
        self.win.open_app_btn.clicked.emit()
        self.assertTrue(self.win.is_expanded)
        self.assertFalse(apps, "Revocation must not redirect a pressed review into the app")
        self.assertNotIn("Workspaces", self.win.open_app_btn.text())
        self.assertFalse(events)
        self.win.update_live_hub_panels(approval_requests=[dict(request_id="n",source_label="Workspaces",action_label="Review")])
        self.assertFalse(decisions)

    def test_optional_expressive_wave_is_not_idle_decoration(self):
        for level, visible in (("off", False), ("soft", False), ("expressive", True)):
            self.win._neon_level = level
            self.win.update_presentation(underlying_state="agent_working", backend_running=True,
                                         current_event=None, active_count=1, active_index=0, has_real_confirm=False)
            self.assertEqual(not self.win.compact_wave.isHidden(), visible)
        self.win.update_presentation(underlying_state="idle", backend_running=True, current_event=None,
                                     active_count=0, active_index=0, has_real_confirm=False)
        self.assertTrue(self.win.compact_wave.isHidden())
