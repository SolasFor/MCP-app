"""Synthetic, local-only Island observations; never read a user session or a log file."""
import os
import time
import unittest
from datetime import datetime
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication

from app.config import Settings
from app.ui.dynamic_island import DynamicIslandController
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from backend.activity_bus import ActivityEvent


class LocalHistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.addCleanup(i18n.set_language, i18n.language)
        i18n.set_language(LANG_EN)
        self.settings = Settings(island_enabled=True, island_display_mode="active_only",
                                 island_animations_enabled=False, island_hide_fullscreen=False)
        self.ctrl = DynamicIslandController(settings=self.settings, admin_client_provider=lambda: None,
                                            backend_running_checker=lambda: False)
        self.addCleanup(self.ctrl.shutdown)
        self.win = self.ctrl.window
        self.win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
        self.timeline = self.win.timeline
        self.at = int(time.time()) - 12
        self.ctrl._refresh_ui_now()
        self.win.show()
        self.win.set_expanded(True, animate=False)

    def event(self, seq, category, state, source, detail="PRIVATE", **extra):
        return ActivityEvent(seq, f"PRIVATE-{seq}", category, state, source, "PRIVATE title",
                             detail=detail, details={"ru": "PRIVATE"}, result_preview="PRIVATE result",
                             updated_at=self.at + seq, **extra)

    def lines(self):
        return [self.timeline.items.item(i).text() for i in range(self.timeline.items.count())]

    def test_now_only_positive_visible_task_and_tool_observations(self):
        self.assertFalse(self.win.agents_title.isVisible())
        self.assertFalse(self.win.agents_empty_label.isVisible())
        self.assertIn("server", self.win.now_summary.text().lower())
        self.assertNotIn("0", self.win.now_summary.text())
        for event in (self.event(1, "tasks", "background_task", "task_manager"),
                      self.event(2, "mcp_tools", "tool_running", "mcp_core"),
                      self.event(3, "agents", "agent_working", "codex"),
                      self.event(4, "tasks", "completed", "task_manager", "Task cancelled")):
            self.ctrl.ingest_event(event)
        self.ctrl._refresh_ui_now()
        panel = self.win.now_summary
        self.assertTrue(panel.isVisible())
        self.assertIn("Active tasks: 1", panel.text())
        self.assertIn("Active MCP calls: 1", panel.text())
        self.assertIn("Task cancelled", panel.text())
        self.assertIn(datetime.fromtimestamp(self.at + 4).strftime("%H:%M:%S"), panel.text())
        self.assertNotIn("PRIVATE", panel.text())
        self.settings.island_categories = ["mcp_tools"]
        self.ctrl._refresh_ui_now()
        self.assertEqual(panel.text(), "Active MCP calls: 1")
        self.assertFalse(self.lines())

    def test_order_source_duration_filter_keyboard_and_localization(self):
        self.ctrl._local_timeline.append((5, "server", "disconnected", self.at))
        for event in (self.event(4, "clients", "error", "oauth", "OAuth consent denied"),
                      self.event(1, "tasks", "completed", "task_manager", "Task cancelled"),
                      self.event(3, "mcp_tools", "error", "mcp_gateway", duration_ms=720),
                      self.event(2, "clients", "completed", "oauth", "MCP session active"),
                      self.event(6, "agents", "error", "codex")):
            self.ctrl.ingest_event(event)
        self.ctrl._refresh_ui_now()
        self.win.set_hub_section("history")
        lines = self.lines()
        self.assertEqual(len(lines), 5)
        for line, text in zip(lines, ("Client access denied", "MCP call failed", "Client connected",
                                      "Task cancelled", tr("island.conn.disconnected")), strict=True):
            self.assertIn(text, line)
        self.assertIn("MCP Gateway", lines[1])
        self.assertIn("720ms", lines[1])
        self.assertNotIn("PRIVATE", repr(self.timeline._rows))
        self.timeline.combo.setCurrentIndex(self.timeline.combo.findData("group:errors"))
        self.assertEqual(self.lines(), [lines[0], lines[1], lines[-1]])
        self.timeline.items.setCurrentRow(1)
        QTest.keyClick(self.timeline.items, Qt.Key.Key_Return)
        detail = self.timeline.detail
        self.assertTrue(detail.isVisible())
        self.assertIn(datetime.fromtimestamp(self.at + 3).strftime("%d.%m.%Y %H:%M:%S"), detail.text())
        self.assertIn("720ms", detail.text())
        self.assertNotIn("PRIVATE", detail.text())
        i18n.set_language(LANG_RU)
        self.win.retranslate()
        self.assertEqual(self.timeline.combo.currentData(), "group:errors")
        self.assertIn("Ошибка вызова MCP", detail.text())
        self.assertIn("Доступ клиента отклонён", self.lines()[0])
        self.settings.island_categories = ["connections"]
        self.ctrl._refresh_ui_now()
        self.assertEqual(len(self.lines()), 1)
        self.assertTrue(detail.isHidden())
        self.assertFalse(detail.text())

    def test_history_hides_live_previews_but_preserves_real_owner_confirmation(self):
        calls = []
        self.ctrl.ingest_event(self.event(1, "tasks", "background_task", "task_manager"))
        self.ctrl._refresh_ui_now()
        self.assertTrue(self.win.exp_activity_card.isVisible())
        self.win.set_hub_section("history")
        self.assertFalse(self.win.exp_activity_card.isVisible())
        self.ctrl.request_local_confirmation(event_id="owner", title="Owner check",
                                             on_approve=lambda: calls.append(True), on_reject=lambda: calls.append(False))
        self.ctrl._refresh_ui_now()
        self.assertTrue(self.win.confirm_btn.isVisible() and self.win.reject_btn.isVisible())
        self.assertFalse(calls)
        self.win.reject_btn.click()
        self.ctrl._refresh_ui_now()
        self.assertEqual(calls, [False])
        self.assertFalse(self.win.exp_activity_card.isVisible())

    @patch("app.ui.dynamic_island.theme.animations_enabled", return_value=True)
    def test_new_receipt_does_not_snap_open_history_animation(self, _motion):
        self.win.set_expanded(False, animate=False)
        self.win._animations_enabled = True
        self.win.set_hub_section("history")
        self.win.set_expanded(True)
        self.win._anim.setCurrentTime(48)
        self.assertTrue(self.win._morphing)
        before = self.win.geometry()
        self.win.update_live_hub_panels(history_items=[dict(event_id="one", session_key="opaque",
                                                           status="running", occurred_at=self.at)])
        self.assertTrue(self.win._morphing)
        self.assertEqual(before, self.win.geometry())
        self.win._anim.setCurrentTime(self.win._anim.duration())
        self.assertFalse(self.win._morphing)
        self.assertEqual(self.win.geometry(), self.win._target_rect)

    def test_local_cancel_does_not_become_completed(self):
        calls = []
        self.ctrl.register_local_cancellable_task(event_id="task", title="PRIVATE", on_cancel=lambda: calls.append(True))
        self.ctrl._refresh_ui_now()
        self.win.cancel_btn.click()
        self.ctrl._refresh_ui_now()
        self.assertEqual(calls, [True])
        self.assertIn("Task cancelled", self.win.now_summary.text())
        self.assertIn("Task cancelled", self.lines()[0])

    def test_missing_timestamp_never_looks_like_now_and_opaque_metadata_stays_private(self):
        self.win.update_presentation(
            underlying_state="idle", backend_running=False, current_event=None, active_count=0,
            active_index=0, has_real_confirm=False,
            recent_events=[ActivityEvent(5, "opaque", "mcp_tools", "completed", "ext:PRIVATE", "PRIVATE",
                                         duration_ms=-1, updated_at=0),
                           ActivityEvent(6, "opaque", "PRIVATE", "error", "PRIVATE", "PRIVATE")],
        )
        self.assertEqual(len(self.lines()), 1)
        self.assertIn("Extensions", self.lines()[0])
        self.assertNotIn("PRIVATE", repr(self.timeline._rows))
        self.assertNotIn("ms", self.lines()[0])
        self.assertNotIn("Latest", self.win.now_summary.text())

    def test_session_filters_cannot_expose_payloads_and_acceptance_is_not_completion(self):
        self.win.update_live_hub_panels(
            agent_sessions=[dict(session_id="PRIVATE", session_key="opaque", title="PRIVATE", status="running")],
            agent_provider_available=True,
            history_items=[dict(event_id="receipt", session_key="opaque", source_label="PRIVATE",
                                session_label="PRIVATE", status="cancel_accepted", occurred_at=self.at,
                                summary="PRIVATE")],
        )
        self.win._agent_rows[0].title_btn.click()
        self.win.history_for_btn.click()
        self.assertEqual(self.timeline.combo.currentData(), "opaque")
        self.timeline.open_item(self.timeline.items.item(0))
        self.assertIn(tr("island.workspace.feedback.accepted"), self.timeline.detail.text())
        self.assertNotIn("PRIVATE", " ".join([self.timeline.combo.currentText(), *self.lines(),
                                              self.timeline.detail.text()]))
        self.win.update_live_hub_panels(history_items=[])
        self.assertFalse(self.lines())
        self.assertFalse(self.timeline.detail.text())
