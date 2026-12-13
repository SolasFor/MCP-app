"""Synthetic receipts, service facets and ACP no-snapshot cases for the native Island."""
import os
import time
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QEvent, QPoint, QRect, Qt
from PyQt6.QtGui import QKeyEvent
from PyQt6.QtWidgets import QApplication

from app.ui import theme
from app.ui.dynamic_island import DynamicIslandWindow
from app.ui.i18n import i18n, tr
from backend.activity_bus import ActivityEvent
from backend.extensions.ui_schema import validate_island_widget_payload


class ActivityCardsTests(unittest.TestCase):
    app: QApplication

    @classmethod
    def setUpClass(cls):
        app: object = QApplication.instance() or QApplication([])
        assert isinstance(app, QApplication)
        cls.app = app

    def setUp(self):
        self.addCleanup(i18n.set_language, i18n.language)
        i18n.set_language("ru")
        self.w = w = DynamicIslandWindow()
        self.addCleanup(w.close)
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        self.screen = Mock()
        self.screen.availableGeometry.return_value = QRect(-1280, -120, 1280, 720)
        w.set_layout_preferences(screen=self.screen, position="top_center", margin_top=0, margin_x=12,
                                 expand_trigger="click", animations_enabled=False, style_mode="capsule")
        self.stamp = time.time() - 90
        self.present()
        w.show()
        w.set_expanded(True, animate=False)
        self.app.processEvents()

    def present(self, state="connected", reason="", events=None, running=True):
        self.w.update_presentation(underlying_state="idle", backend_running=running, current_event=None,
                                   active_count=0, active_index=0, has_real_confirm=False, connection_state=state,
                                   connection_detail=reason, recent_events=events or [])
        self.app.processEvents()

    @staticmethod
    def acp(**changes):
        payload = dict(title="Нет сведений о сеансе", availability="unavailable")
        payload.update(changes)
        return validate_island_widget_payload("acp_connector", "acp_sessions", payload,
                                              declared_pages=set(), declared_actions={}, granted_permissions=set())

    def test_no_agent_snapshot_is_not_an_error_or_a_fake_action(self):
        w = self.w
        actions = []
        w.widget_action_requested.connect(lambda *args: actions.append(args))
        w.server_action_requested.connect(actions.append)
        for lang, title, status in (("ru", "Нет сведений о сеансе", ""), ("en", "No agent snapshot", ""),
                                    ("en", "ACP Connector", "No snapshot"), ("ru", "ACP Connector", "Нет сведений о сеансе")):
            i18n.set_language(lang)
            w.retranslate()
            w.update_live_hub_panels(widget_cards=[self.acp(title=title, status=status)], approval_requests=[])
            self.app.processEvents()
            self.assertTrue(w.idle_face.isVisible())
            self.assertEqual(w.idle_heading.text(), "ACP")
            self.assertEqual(w.idle_caption.accessibleName(), tr("island.acp.no_snapshot"))
            self.assertFalse(w.exp_widgets_hdr.isVisible() or w.exp_widgets_box.isVisible())
            self.assertTrue(w.server_status_btn.isVisible() and w.idle_log.isVisible())
            self.assertFalse(actions)
        w.idle_log.click()
        self.assertTrue(w.timeline.empty.isVisible())
        w.detail_back_btn.click()
        self.assertTrue(w.idle_face.isVisible())
        w.update_live_hub_panels(widget_cards=[])
        self.assertNotEqual(w.idle_heading.text(), "ACP")

    def test_real_diagnostic_and_other_widgets_are_not_hidden_by_empty_acp(self):
        w = self.w
        other = dict(title="Service", extension_id="other", availability="unavailable",
                     availability_reason="Not authorized", actions=[dict(id="bad", label="Run")])
        w.update_live_hub_panels(widget_cards=[self.acp(), other])
        card = w._widget_cards[0]
        self.assertFalse(w.idle_face.isVisible())
        self.assertEqual(card.diagnostic.text(), "Not authorized")
        self.assertFalse(any(b.isVisible() for b in card.act_btns))
        w.update_live_hub_panels(widget_cards=[self.acp(availability_reason="Policy error")])
        self.assertTrue(card.isVisible())
        self.assertEqual(card.diagnostic.text(), "Policy error")
        w.update_live_hub_panels(widget_cards=[self.acp(title="Сессии ACP", availability="ready", status="Сессий: 0")])
        self.assertFalse(card.diagnostic.isVisible() or card.diagnostic.text())
        self.assertEqual(card.value_lbl.accessibleName(), "Сессий: 0")

    def test_journal_exposes_time_and_source_then_replaces_list_with_one_safe_receipt(self):
        w = self.w
        event = ActivityEvent(4, "private-id", "mcp_tools", "error", "mcp_gateway", "PRIVATE",
                              result_preview="PRIVATE", detail="PRIVATE", duration_ms=912, updated_at=self.stamp)
        self.present(events=[event])
        w.idle_log.click()
        self.app.processEvents()
        journal = w.timeline
        self.assertEqual(journal.items.count(), 1)
        receipt = journal.items.item(0)
        assert receipt is not None
        summary = receipt.data(Qt.ItemDataRole.AccessibleTextRole)
        self.assertIn("912ms", summary)
        self.assertIn(tr("nav.gateway"), summary)
        self.assertNotIn("PRIVATE", summary)
        self.assertIn(tr("island.hub.tab.history"), journal.caption.text())
        journal.items.setCurrentRow(0)
        self.app.sendEvent(journal.items, QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Return,
                                                    Qt.KeyboardModifier.NoModifier))
        self.app.processEvents()
        self.assertTrue(journal.detail.isVisible())
        self.assertFalse(journal.items.isVisible())
        self.assertIn(tr("island.workspace.history_call_failed"), journal.detail.text())
        self.assertNotIn("PRIVATE", journal.detail.text())
        self.assertTrue(w._back_inline())
        self.assertTrue(journal.items.isVisible())
        self.assertEqual(journal.items.currentRow(), 0)
        self.assertTrue(w._back_inline())
        self.assertFalse(journal.isVisible())

    def test_filtered_receipt_remains_readable_and_focus_recovers_when_it_expires(self):
        w = self.w
        entries = [dict(session_key="opaque", event_id=str(i), session_label="2", status=status,
                        source_label="OpenCode", occurred_at=self.stamp - i, summary="PRIVATE")
                   for i, status in enumerate(("cancel_accepted", "failed", "running"))]
        w.update_live_hub_panels(history_items=entries)
        w.set_hub_section("history")
        panel = w.timeline
        panel.combo.setCurrentIndex(panel.combo.findData("group:errors"))
        self.assertEqual(panel.items.count(), 1)
        item = panel.items.item(0)
        assert item is not None
        panel.open_item(item)
        self.assertFalse(panel.items.isVisible())
        w.update_live_hub_panels(history_items=entries[:1])
        self.assertEqual(panel.combo.currentData(), "group:errors")
        self.assertTrue(panel.empty.isVisible())
        self.assertFalse(panel.detail.isVisible() or panel.detail.text())
        panel.combo.setCurrentIndex(0)
        self.assertEqual(panel.items.count(), 1)
        self.assertTrue(panel.items.isVisible())

    def test_server_shows_exact_cause_without_secrets_and_real_service_states(self):
        w = self.w
        w.update_idle_summary_data(authorized_clients=3)
        w.update_live_hub_panels(server_facets=dict(backend="connected", sse="connecting", endpoint="offline",
                                                   tunnel="blocked", uptime="01:02:03", mcp_calls="42"))
        self.present("blocked", "Tunnel authorization failed; password=synthetic-secret")
        w.server_status_btn.click()
        self.app.processEvents()
        self.assertIn(tr("island.conn.blocked"), w.detail_title.text())
        self.assertIn("Tunnel authorization failed", w.srv_reason.text())
        self.assertNotIn("synthetic-secret", w.srv_reason.text())
        self.assertEqual(w.srv_states["endpoint"].text(), tr("island.server.offline"))
        self.assertEqual(w.srv_states["sse"].text(), tr("island.conn.connecting"))
        for value in ("01:02:03", "42", "3"):
            self.assertIn(value, w.srv_counters_label.text())
        self.assertLess(w.detail_title.mapToGlobal(QPoint()).y(), w.srv_facets_label.mapToGlobal(QPoint()).y())
        w.update_live_hub_panels(server_facets=dict(backend="connected", tunnel="none", endpoint="none",
                                                   sse="connected"))
        self.present()
        self.assertFalse(w.srv_reason.isVisible() or w.srv_reason.text())
        self.assertFalse(w.srv_states["endpoint"].isVisible())
        self.assertIn(tr("island.conn.connected"), w.detail_title.text())

    def test_server_transitions_compare_only_previously_observed_states(self):
        w = self.w
        w._local_history_items = [(2, "server", "degraded", self.stamp), (1, "server", "connected", self.stamp - 45)]
        self.present("degraded", "Current reason not recorded historically")
        w.server_status_btn.click()
        w.history_for_btn.click()
        latest = w.timeline.items.item(0)
        assert latest is not None
        w.timeline.open_item(latest)
        self.assertIn(tr("island.history.prior", state=tr("island.conn.connected")), w.timeline.detail.text())
        self.assertNotIn("Current reason", w.timeline.detail.text())

    def test_service_actions_and_a_second_result_stay_reachable_at_large_font(self):
        w = self.w
        self.screen.availableGeometry.return_value = QRect(-480, -120, 480, 600)
        original = self.app.font()
        self.addCleanup(self.app.setFont, original)
        with patch.object(theme.manager(), "_ui_font_size", 18), patch.object(theme.manager(), "_ui_font_family", "Verdana"):
            self.app.setFont(theme.role_font("body"))
            w.apply_theme()
            w.update_live_hub_panels(server_facets=dict(backend="connected", sse="reconnecting", endpoint="offline",
                                                       tunnel="blocked", uptime="01:02:03", mcp_calls="42"))
            self.present("blocked", "Туннель отклонил запрос авторизации.")
            w.server_status_btn.click()
            self.app.processEvents()
            viewport = w.body_scroll.viewport()
            assert viewport is not None
            button = w.srv_restart_btn
            loc = button.rect().translated(button.mapToGlobal(QPoint()) - viewport.mapToGlobal(QPoint()))
            self.assertTrue(viewport.rect().contains(loc), (viewport.rect(), loc))
            w.set_server_action_pending(True)
            self.app.processEvents()
            scroll = w.body_scroll.horizontalScrollBar()
            assert scroll is not None
            self.assertEqual(scroll.maximum(), 0)
            w.set_server_action_pending(False)
            w.detail_back_btn.click()
            now = time.time()
            active = ActivityEvent(1, "work", "tasks", "background_task", "task_manager", "Тест", cancellable=True,
                                   started_at=now - 60, updated_at=now - 60)
            recent = ActivityEvent(2, "other", "tasks", "completed", "task_manager", "Завершено",
                                   detail="Task completed", duration_ms=1500,
                                   updated_at=now - 1)
            w._attention_index.sync([active], [recent], {})
            w.update_presentation(underlying_state="background_task", backend_running=True, current_event=active,
                                  active_count=1, active_index=0, has_real_confirm=False, connection_state="connected",
                                  recent_events=[recent])
            self.app.processEvents()
            self.assertTrue(w.attention.completed.isVisible())
            self.assertEqual(scroll.maximum(), 0)

    def test_closed_filter_compacts_without_changing_the_source_or_keyboard_selection(self):
        w = self.w
        w.idle_log.click()
        combo = w.timeline.combo
        for lang in ("ru", "en"):
            i18n.set_language(lang)
            w.retranslate()
            combo.setCurrentIndex(0)
            combo.setFixedWidth(90)
            font = combo.font()
            font.setFamily("Verdana")
            font.setPixelSize(18)
            combo.setFont(font)
            self.app.processEvents()
            box, text = combo.closed_caption()
            self.assertEqual(text, tr("logs.source.all"))
            self.assertEqual(combo.itemText(0), tr("island.workspace.all"))
            self.assertIn(combo.currentText(), combo.toolTip())
            self.assertIn(combo.currentText(), combo.accessibleName())
            self.assertLessEqual(combo.fontMetrics().horizontalAdvance(text), box.width())
            combo.setFocus()
            self.app.sendEvent(combo, QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Down,
                                               Qt.KeyboardModifier.NoModifier))
            self.assertEqual(combo.currentData(), "group:errors")
            box, text = combo.closed_caption()
            self.assertTrue(text.endswith("…"))
            self.assertLessEqual(combo.fontMetrics().horizontalAdvance(text), box.width())
            self.assertIn(combo.currentText(), combo.toolTip())
            self.assertIn(combo.currentText(), combo.accessibleName())
            combo.setFixedWidth(390)
            self.assertEqual(combo.closed_caption()[1], tr("island.workspace.history_filter_errors"))

    def test_server_controls_are_explicit_and_pending_is_not_a_success(self):
        w = self.w
        emitted: list[str] = []
        w.server_action_requested.connect(emitted.append)
        self.present("stopped", running=False)
        w.server_status_btn.click()
        self.assertFalse(w.srv_stop_btn.isVisible() or w.srv_restart_btn.isVisible())
        self.assertFalse(w.srv_counters_label.isVisible())
        self.assertFalse(emitted)
        w.srv_start_btn.click()
        self.assertEqual(emitted, ["start"])
        w.set_server_action_pending(True)
        self.assertTrue(w.srv_pending_lbl.isVisible())
        w.srv_start_btn.click()
        self.present("connecting")
        w.srv_stop_btn.click()
        self.assertEqual(emitted, ["start"])
        w.set_server_action_pending(False)
        self.present()
        self.assertTrue(w.srv_restart_btn.isEnabled())
        w.srv_restart_btn.click()
        self.assertEqual(emitted, ["start", "restart"])
        w.history_for_btn.click()
        self.assertEqual(w.timeline.combo.currentData(), "local:server")
        self.assertFalse(w.sec_server_box.isVisible())
        self.assertTrue(w._back_inline())
        self.assertTrue(w.sec_server_box.isVisible())
