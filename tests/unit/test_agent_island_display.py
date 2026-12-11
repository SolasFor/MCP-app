# -*- coding: utf-8 -*-
"""Windows/offscreen contract for the existing Live Hub session presentation."""
import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication, QLabel

from app.config import Settings
from app.ui.dynamic_island import DynamicIslandController
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr


class AgentIslandDisplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        before = i18n.language
        i18n.set_language(LANG_EN)
        self.addCleanup(i18n.set_language, before)
        self.ctrl = DynamicIslandController(
            settings=Settings(island_enabled=True, island_display_mode="active_only",
                              island_animations_enabled=False, island_hide_fullscreen=False),
            admin_client_provider=lambda: None,
            backend_running_checker=lambda: False,
        )
        self.addCleanup(self.ctrl.shutdown)
        self.win = self.ctrl.window

    @staticmethod
    def session(sid, status="running", **extra):
        return dict(session_id=sid, agent_name="Codex", title=sid, status=status, **extra)

    def publish(self, rows, *, available=True):
        self.ctrl.update_live_hub_panels(agent_sessions=rows, agent_provider_available=available,
                                         agent_supports_resume=True)

    def test_compact_counts_cover_all_pages_and_do_not_replace_connection_alerts(self):
        self.publish([self.session(str(n)) for n in range(4)] + [self.session("lost", "disconnected")])
        self.ctrl._refresh_ui_now()
        self.assertEqual(self.win.compact_label.text(), "▶ 4   ⚠ 1")
        self.assertEqual(self.win.compact_label.accessibleName(), tr("island.agents.counts", running=4, attention=1))
        self.win.set_expanded(True, animate=False)
        self.assertEqual(self.win.hub_section, "agents")
        self.win.set_expanded(False, animate=False)
        self.assertTrue(self.win.isVisible())  # Active-only includes live or attention-needing sessions.
        self.win.update_presentation(underlying_state="blocked", backend_running=True,
                                     current_event=None, active_count=0, active_index=0, has_real_confirm=False)
        self.assertEqual(self.win.compact_label.text(), tr("island.conn.blocked"))
        self.publish([])
        self.ctrl._refresh_ui_now()
        self.assertTrue(self.win.isHidden())
        self.assertFalse(self.win.compact_label.text())

    def test_read_only_row_displays_factual_metadata_in_both_languages(self):
        self.publish([self.session("run-7", "observed", project="Atlas", last_event="Turn observed")],
                     available=False)
        row = self.win._agent_rows[0]
        def labels():
            return " ".join(w.text() for w in row.findChildren(QLabel) if not w.isHidden())
        self.assertIn("Codex", row.title_btn.text())
        self.assertIn("run-7", row.title_btn.text())
        self.assertIn("Atlas", labels())
        self.assertIn("Turn observed", labels())
        self.assertIn("Status unknown", labels())
        self.assertFalse(row.title_btn.isEnabled())
        self.assertTrue(row.cancel_btn.isHidden() and row.resume_btn.isHidden())
        i18n.set_language(LANG_RU)
        self.ctrl.retranslate()
        self.assertIn("Статус неизвестен", labels())

    def test_rebind_disconnected_row_removes_controls_and_old_navigation(self):
        self.publish([self.session("one", nav_page_id="ext:acp:dashboard", cancellable=True),
                      self.session("two", "suspended", nav_page_id="ext:acp:dashboard", resumable=True)])
        row, second = self.win._agent_rows[:2]
        self.assertFalse(row.cancel_btn.icon().isNull(), "Cancel needs a visible glyph at 22 px")
        self.assertFalse(second.resume_btn.icon().isNull(), "Resume needs a visible glyph at 22 px")
        cancelled, resumed, opened = [], [], []
        self.win.agent_session_cancel_requested.connect(cancelled.append)
        self.win.agent_session_resume_requested.connect(resumed.append)
        self.win.agent_session_open_requested.connect(lambda sid, page: opened.append((sid, page)))
        row.cancel_btn.click()
        second.resume_btn.click()
        row.title_btn.click()
        self.assertEqual((cancelled, resumed, opened), (["one"], ["two"], [("one", "ext:acp:dashboard")]))
        self.publish([self.session("one", "disconnected", cancellable=True, resumable=True,
                                   nav_page_id="ext:acp:dashboard")], available=False)
        self.assertFalse(row.title_btn.isEnabled())
        self.assertTrue(row.cancel_btn.isHidden() and row.resume_btn.isHidden())
        row.title_btn.click()
        row.resume_btn.click()
        row.cancel_btn.click()
        self.assertEqual((cancelled, resumed, len(opened)), (["one"], ["two"], 1))

    def test_unseen_session_is_reachable_and_page_clamps_after_refresh(self):
        self.publish([self.session(f"s{i}") for i in range(5)])
        self.assertTrue(hasattr(self.win, "agent_next_btn"), "Need a path to sessions after row 3")
        self.win.agent_next_btn.click()
        self.assertIn("s4", self.win._agent_rows[1].title_btn.text())
        self.publish([self.session("only", "ready")])
        self.assertIn("only", self.win._agent_rows[0].title_btn.text())
        self.assertTrue(self.win._agent_rows[1].isHidden())
