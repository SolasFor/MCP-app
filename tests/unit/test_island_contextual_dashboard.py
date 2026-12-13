"""Interaction tests for the contextual Island. All events, monitors and callbacks are synthetic."""
from dataclasses import replace
import os
import time
import unittest
from unittest.mock import Mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QEvent, QPoint, QPointF, QRect, Qt
from PyQt6.QtGui import QFont, QKeyEvent, QMouseEvent, QWheelEvent
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication

from app.config import Settings
from app.ui.dynamic_island import DynamicIslandController, DynamicIslandWindow
from app.ui.i18n import i18n, tr
from backend.activity_bus import ActivityEvent


class ContextualDashboardTests(unittest.TestCase):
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
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        self.addCleanup(w.close)
        self.screen = Mock()
        self.screen.availableGeometry.return_value = QRect(-1366, -100, 1366, 768)
        w.set_layout_preferences(screen=self.screen, position="top_center", margin_top=0, margin_x=12,
                                 expand_trigger="click", animations_enabled=False, style_mode="capsule")
        self.now = time.time()
        self.task = ActivityEvent(1, "job", "tasks", "background_task", "task_manager",
                                  "Проверка сборки", started_at=self.now - 8, updated_at=self.now - 8,
                                  cancellable=True)
        self.done = ActivityEvent(2, "job2", "tasks", "completed", "task_manager",
                                  "PRIVATE", detail="Task completed", result_preview="PRIVATE",
                                  updated_at=self.now - 1)
        self.rows = [dict(session_key=f"s{n}", session_id=str(n), source_kind="provider", title=f"Сборка {n}",
                          agent_name="Synthetic", status="ready", can_send=True) for n in range(4)]
        w.update_presentation(underlying_state="idle", backend_running=True, current_event=None,
                              active_count=0, active_index=0, has_real_confirm=False)
        w.show()
        w.set_expanded(True, animate=False)
        self.app.processEvents()

    def publish(self, receipt=False):
        w = self.w
        recent = [self.done] if receipt else []
        w._attention_index.sync([self.task], recent, {})
        w.update_presentation(underlying_state="parallel_tasks", backend_running=True, current_event=self.task,
                              active_count=2, active_index=0, has_real_confirm=False, recent_events=recent,
                              observed_counts=(2, 0), secondary_event=self.done if receipt else None)
        self.app.processEvents()

    def test_empty_dashboard_uses_available_server_facts_and_never_starts_it(self):
        w = self.w
        requests: list[str] = []
        w.server_action_requested.connect(requests.append)
        w.update_idle_summary_data(authorized_clients=3)
        w.update_live_hub_panels(server_facets={"uptime": "01:02:03", "mcp_calls": "42"}, approval_requests=[])
        self.assertTrue(w.idle_face.isVisible())
        self.assertIn("42", w.idle_caption.accessibleName())
        w.server_status_btn.click()
        self.assertTrue(w.srv_stop_btn.isVisible())
        self.assertFalse(w.agents_empty_label.isVisible())
        self.assertFalse(requests)

    def test_task_is_not_a_feed_and_opens_a_real_journal_inline(self):
        w = self.w
        self.publish(True)
        self.assertTrue(w.exp_activity_card.isVisible() and w.cancel_btn.isVisible())
        self.assertEqual(w.switch_label.text(), "1/2")
        self.assertTrue(w.idle_log.isVisible())
        self.assertNotIn("PRIVATE", w.side_result.accessibleName())
        self.assertFalse(w.attention.isVisible())  # Do not repeat the same short side receipt.
        w.idle_log.click()
        self.assertTrue(w.timeline.isVisible())
        self.assertEqual(w.timeline.items.count(), 1)
        self.assertFalse(w.exp_activity_card.isVisible() or w.side_result.isVisible() or w.cancel_btn.isVisible())
        self.assertTrue(w._back_inline())
        self.assertTrue(w.exp_activity_card.isVisible())

    def test_selected_editor_keeps_position_content_and_focus_when_another_task_finishes(self):
        w = self.w
        self.publish()
        w.update_live_hub_panels(agent_sessions=self.rows, agent_provider_available=True, approval_requests=[])
        w._agent_rows[1].title_btn.click()
        self.app.processEvents()
        self.assertTrue(w.inline_prompt_row.isVisible())
        self.assertFalse(w.exp_activity_card.isVisible() or w.cancel_btn.isVisible())
        self.assertEqual(len({r.mapToGlobal(QPoint()).y() for r in w._agent_rows}), 1)
        w.set_interactive_input_mode(True, target=w.inline_prompt_input)
        w.inline_prompt_input.setFocus()
        w.inline_prompt_input.setPlainText("draft")
        self.app.processEvents()
        at = w.inline_prompt_input.mapToGlobal(QPoint())
        focused = w.focusWidget()
        self.publish(True)
        self.assertEqual(w.inline_prompt_input.mapToGlobal(QPoint()), at)
        self.assertIs(w.focusWidget(), focused)
        self.assertEqual(w.inline_prompt_input.toPlainText(), "draft")
        self.assertTrue(w.side_result.isVisible())
        for bar in (w.body_scroll.verticalScrollBar(), w.body_scroll.horizontalScrollBar()):
            assert bar is not None
            self.assertEqual(bar.maximum(), 0)
        self.assertEqual(w._detail_key, "s1")
        self.publish()
        self.assertEqual(w.inline_prompt_input.mapToGlobal(QPoint()), at)
        w.detail_back_btn.click()
        self.assertTrue(w.exp_activity_card.isVisible())
        w._agent_rows[1].title_btn.click()
        self.assertEqual(w.inline_prompt_input.toPlainText(), "draft")

    def test_history_is_a_single_surface_and_esc_restores_the_same_draft(self):
        w = self.w
        w.update_live_hub_panels(agent_sessions=self.rows, agent_provider_available=True, history_items=[
            dict(session_key="s0", event_id="one", status="turn_completed", source_label="OpenCode",
                 occurred_at=self.now - 3)])
        w._agent_rows[0].title_btn.click()
        w.inline_prompt_input.setPlainText("draft")
        w.history_for_btn.click()
        self.assertEqual(w.timeline.combo.currentData(), "s0")
        self.assertTrue(w.timeline.isVisible())
        self.assertFalse(any(r.isVisible() for r in w._agent_rows))
        self.assertFalse(w.session_search.isVisible() or w.agent_pager.isVisible() or w.now_summary.isVisible())
        self.app.sendEvent(w, QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Escape, Qt.KeyboardModifier.NoModifier))
        self.assertTrue(w.inline_prompt_input.isVisible())
        self.assertEqual(w.inline_prompt_input.toPlainText(), "draft")
        self.assertEqual(w._detail_key, "s0")

    def test_disappearing_session_never_rebinds_its_draft_to_a_recycled_row(self):
        w = self.w
        sent = []
        w.inline_prompt_submitted.connect(lambda *a: sent.append(a))
        w.update_live_hub_panels(agent_sessions=self.rows, agent_provider_available=True)
        w._agent_rows[0].title_btn.click()
        w.inline_prompt_input.setPlainText("draft")
        w.inline_prompt_send_btn.pressed.emit()
        w.update_live_hub_panels(agent_sessions=self.rows[1:], agent_provider_available=True)
        w.inline_prompt_send_btn.clicked.emit()
        self.assertFalse(sent)
        self.assertFalse(w.inline_prompt_input.isVisible() or w.inline_prompt_input.toPlainText())
        self.assertEqual(w.detail_text.text(), tr("island.workspace.session_gone"))
        w._agent_rows[0].title_btn.click()
        self.assertEqual(w._detail_key, "s1")
        self.assertEqual(w.inline_prompt_input.toPlainText(), "")

    def test_partial_wheel_over_native_switcher_only_and_keyboard(self):
        w = self.w
        self.publish()
        steps = []
        w.next_requested.connect(lambda: steps.append(1))
        w.prev_requested.connect(lambda: steps.append(-1))
        label = w.switch_label
        pos = label.rect().center()

        def wheel(delta):
            event = QWheelEvent(QPointF(pos), QPointF(label.mapToGlobal(pos)), QPoint(), QPoint(0, delta),
                                Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier, Qt.ScrollPhase.NoScrollPhase, False)
            self.app.sendEvent(label, event)

        wheel(-30)
        wheel(-60)
        self.assertFalse(steps)
        wheel(-30)
        self.assertEqual(steps, [1])
        self.app.sendEvent(w.next_btn, QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Left, Qt.KeyboardModifier.NoModifier))
        self.assertEqual(steps, [1, -1])

    def test_press_and_release_may_not_target_a_replacement_even_before_coalesced_refresh(self):
        settings = Settings(island_enabled=True, island_display_mode="active_only", island_hide_fullscreen=False,
                            island_animations_enabled=False)
        ctrl = DynamicIslandController(settings=settings, admin_client_provider=lambda: None,
                                       backend_running_checker=lambda: False)
        self.addCleanup(ctrl.shutdown)
        w = ctrl.window
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        calls = []
        for refresh in (False, True):
            with self.subTest(refresh=refresh):
                ctrl.request_local_confirmation(event_id="owner", title="First",
                                                on_approve=lambda: calls.append("a"), on_reject=lambda: None)
                ctrl._refresh_ui_now()
                w.set_expanded(True, animate=False)
                w.confirm_btn.pressed.emit()
                ctrl.request_local_confirmation(event_id="owner", title="Second",
                                                on_approve=lambda: calls.append("b"), on_reject=lambda: None)
                if refresh:
                    ctrl._refresh_ui_now()
                w.confirm_btn.clicked.emit()
                self.assertFalse(calls)
                ctrl._refresh_ui_now()
                w.confirm_btn.click()
                self.assertEqual(calls, ["b"])
                calls.clear()

    def test_dragging_off_and_back_does_not_rearm_after_replacement(self):
        w = self.w
        self.publish()
        button = w.cancel_btn
        calls = []
        w.cancel_requested.connect(lambda: calls.append("cancel"))
        center = button.rect().center()

        def send(kind, pos):
            left = Qt.MouseButton.LeftButton
            none = Qt.MouseButton.NoButton
            self.app.sendEvent(button, QMouseEvent(
                kind, QPointF(pos), QPointF(button.mapToGlobal(pos)),
                none if kind == QEvent.Type.MouseMove else left,
                none if kind == QEvent.Type.MouseButtonRelease else left, Qt.KeyboardModifier.NoModifier,
            ))

        send(QEvent.Type.MouseButtonPress, center)
        send(QEvent.Type.MouseMove, QPoint(-8, -8))
        self.task = replace(self.task)  # Same labels, ID and timestamps; different activation.
        self.publish()
        send(QEvent.Type.MouseMove, center)
        send(QEvent.Type.MouseButtonRelease, center)
        self.assertFalse(calls)
        for aborted in ("outside", "ungrab"):
            send(QEvent.Type.MouseButtonPress, center)
            if aborted == "outside":
                send(QEvent.Type.MouseButtonRelease, QPoint(-8, -8))
            else:
                self.app.sendEvent(button, QEvent(QEvent.Type.UngrabMouse))
                send(QEvent.Type.MouseButtonRelease, center)
            button.clicked.emit()
            self.assertFalse(calls)
        send(QEvent.Type.MouseButtonPress, center)
        send(QEvent.Type.MouseMove, QPoint(-8, -8))
        self.publish()
        send(QEvent.Type.MouseMove, center)
        send(QEvent.Type.MouseButtonRelease, center)
        self.assertEqual(calls, ["cancel"])

    def test_small_screen_companion_does_not_move_the_prompt_or_push_the_submit_button_below_the_fold(self):
        w = self.w
        self.screen.availableGeometry.return_value = QRect(-480, -10, 480, 600)
        rows = [dict(r, title="Проверка интеграции со сборкой", project="Поддержка локального режима") for r in self.rows]
        w.update_live_hub_panels(agent_sessions=rows, agent_provider_available=True)
        self.publish()
        w._agent_rows[0].title_btn.click()
        self.app.processEvents()
        anchor = w.inline_prompt_input.mapToGlobal(QPoint())
        self.publish(True)
        self.assertTrue(w.side_result.isVisible())
        self.assertEqual(w.inline_prompt_input.mapToGlobal(QPoint()), anchor)
        viewport = w.body_scroll.viewport()
        assert viewport is not None
        row = w.inline_prompt_row
        offset = row.mapToGlobal(QPoint()) - viewport.mapToGlobal(QPoint())
        self.assertTrue(viewport.rect().contains(row.rect().translated(offset)))

    def test_session_dock_repages_by_font_and_width_not_by_activity(self):
        w = self.w
        rows = [dict(r, title=title, status=state, can_send=n == 0, resumable=n == 2)
                for n, (r, title, state) in enumerate(zip(
                    self.rows, ("Проверить журнал", "Проверка интерфейса", "Проверка полномочий", "Ещё одна сессия"),
                    ("ready", "running", "suspended", "awaiting_confirmation"), strict=True))]
        font = QFont("Verdana")
        font.setPixelSize(18)
        font.setWeight(QFont.Weight.DemiBold)
        w.compact_label.setFont(font)
        w.setFont(font)
        w._apply_panel_theme()

        def visible_rows():
            self.app.processEvents()
            return [row for row in w._agent_rows if row.isVisible()]

        for width, capacity in ((480, 1), (640, 2)):
            with self.subTest(width=width):
                self.screen.availableGeometry.return_value = QRect(-width, -10, width, 600)
                w.update_live_hub_panels(agent_sessions=rows, agent_provider_available=True, agent_supports_resume=True)
                self.assertEqual(len(visible_rows()), capacity)
                self.assertEqual(w._agent_pages, len(rows) // capacity)
                visited = []
                # The PyQt6 stubs declare the static QTest functions as instance methods.
                for page in range(w._agent_pages):
                    if page:
                        QTest.mouseClick(w.agent_next_btn, Qt.MouseButton.LeftButton)  # type: ignore[call-overload]
                    for row in visible_rows():
                        self.assertEqual(row.caption_lbl.text(), row.caption_lbl.accessibleName())
                        label = row.status_lbl
                        if label.wordWrap():
                            self.assertLessEqual(label.heightForWidth(label.width()), label.height())
                        else:
                            self.assertLessEqual(label.fontMetrics().horizontalAdvance(label.text()), label.width())
                        self.assertNotIn("…", row.status_lbl.text())
                        visited.append(row._row_key)
                self.assertEqual(visited, [r["session_key"] for r in rows])
                self.assertFalse(w.agent_next_btn.isEnabled())
                for _ in range(w._agent_pages - 1):
                    QTest.keyClick(w.agent_prev_btn, Qt.Key.Key_Space)  # type: ignore[call-overload]
                    self.app.processEvents()
                self.assertFalse(w.agent_prev_btn.isEnabled())
                QTest.keyClick(visible_rows()[0].title_btn, Qt.Key.Key_Return)  # type: ignore[call-overload]
                self.assertEqual(w._detail_key, "s0")
                w.inline_prompt_input.setPlainText("draft")
                self.app.processEvents()
                anchor = w.inline_prompt_input.mapToGlobal(QPoint())
                self.publish(True)
                self.assertEqual(w.inline_prompt_input.mapToGlobal(QPoint()), anchor)
                self.assertEqual(w.inline_prompt_input.toPlainText(), "draft")
                self.assertEqual(len(visible_rows()), capacity)
                self.assertLessEqual(w.session_search.fontMetrics().horizontalAdvance(w.session_search.placeholderText())
                                     + 20, w.session_search.width())
                hbar = w.body_scroll.horizontalScrollBar()
                assert hbar is not None
                self.assertEqual(hbar.maximum(), 0)
                w.detail_back_btn.click()
                self.publish()

    def test_widget_press_cannot_invoke_another_extension_or_payload_on_refresh(self):
        w = self.w
        calls = []
        w.widget_action_requested.connect(lambda *args: calls.append(args))

        def publish(source, item):
            w.update_live_hub_panels(widget_cards=[dict(
                extension_id=source, title="Demo", actions=[dict(id="check", label="Check", payload={"n": item})],
            )])

        publish("fixture_a", 1)
        button = w._widget_cards[0].act_btns[0]
        self.assertTrue(button.isVisible())
        for source, item in [("fixture_b", 1), ("fixture_b", 2)]:
            button.pressed.emit()
            publish(source, item)
            button.clicked.emit()
            self.assertFalse(calls)
        button.pressed.emit()
        publish("fixture_b", 2)
        button.clicked.emit()
        self.assertEqual(calls, [("fixture_b", "check", {"n": 2})])

    def test_widget_target_is_a_typed_immutable_snapshot_not_python_dict_equality(self):
        w = self.w
        calls = []
        w.widget_action_requested.connect(lambda *args: calls.append(args))

        def publish(payload, label="Check"):
            w.update_live_hub_panels(widget_cards=[dict(
                extension_id="fixture", title="Test", actions=[dict(id="check", label=label, payload=payload)],
            )])

        button = w._widget_cards[0].act_btns[0]
        for old, new in ((True, 1), (False, 0), (1, 1.0), (0.0, -0.0), (["a"], ["b"])):
            with self.subTest(old=old, new=new):
                publish({"value": old})
                button.pressed.emit()
                publish({"value": new})
                publish({"value": old})  # Switching back does not reinstate a discarded gesture.
                button.clicked.emit()
                self.assertFalse(calls)
                calls.clear()

        items = ["a"]
        publish({"items": items})
        button.pressed.emit()
        items.append("b")
        publish({"items": items})
        button.clicked.emit()
        self.assertFalse(calls)
        publish({"items": items, "ok": True})
        button.pressed.emit()
        publish({"ok": True, "items": items})
        items.clear()  # The rendered snapshot, not an unannounced mutation, is the target.
        button.clicked.emit()
        self.assertEqual(calls, [("fixture", "check", {"items": ["a", "b"], "ok": True})])
        calls.clear()
        button.pressed.emit()
        publish({"ok": True, "items": ["a", "b"]}, "Changed")
        button.clicked.emit()
        self.assertFalse(calls)
        publish({"value": float("nan")})
        button.click()
        self.assertFalse(calls)
