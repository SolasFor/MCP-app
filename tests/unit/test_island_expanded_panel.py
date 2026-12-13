"""Expanded native panel: geometry timing, palette and synthetic metadata only."""
import os
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QPoint, QRect, Qt, QVariantAnimation
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import QApplication

from app.ui import theme
from app.ui.dynamic_island import DynamicIslandWindow
from app.ui.i18n import LANG_RU, i18n, tr
from app.ui.tokens import DARK_TOKENS, LIGHT_TOKENS
from backend.activity_bus import ActivityEvent


class ExpandedPanelTests(unittest.TestCase):
    app: QApplication

    @classmethod
    def setUpClass(cls):
        app: object = QApplication.instance() or QApplication(["island-test"])
        assert isinstance(app, QApplication)
        cls.app = app

    def setUp(self):
        self.addCleanup(i18n.set_language, i18n.language)
        i18n.set_language(LANG_RU)
        self.win = DynamicIslandWindow()
        self.win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
        self.addCleanup(self.win.close)
        self.show_idle()
        self.win.show()
        self.app.processEvents()

    def show_idle(self):
        self.win.update_presentation(underlying_state="idle", backend_running=False, current_event=None,
                                     active_count=0, active_index=0, has_real_confirm=False)

    def publish(self):
        self.win.update_live_hub_panels(
            agent_provider_available=True, approval_requests=[],
            agent_sessions=[
                dict(session_id=str(n), session_key=f"row{n}", agent_name="OpenCode", project="Demo",
                     title="Проверка расширения " + "W" * 100, last_event="Проверка интерфейса",
                     status="awaiting_confirmation" if n else "ready", can_send=not n)
                for n in range(4)
            ],
        )

    @patch("app.ui.dynamic_island.theme.animations_enabled", return_value=True)
    def test_open_morph_survives_refresh_without_text_reflow_or_jump(self, _motion):
        w = self.win
        start = w.geometry()
        w.set_expanded(True)
        self.assertEqual(w._anim.state(), QVariantAnimation.State.Running)
        self.assertEqual(w.geometry(), start)
        w._anim.setCurrentTime(60)
        mid = w.geometry()
        self.assertLess(start.width(), mid.width())
        self.assertLess(mid.width(), w._target_rect.width())
        self.assertLessEqual(abs(mid.center().x() - start.center().x()), 1)
        self.assertEqual(mid.top(), start.top())
        self.assertGreaterEqual(w.expanded_host.width(), w._target_rect.width() - 100)
        self.show_idle()
        w.update_live_hub_panels(server_facets={"uptime": "1m"})
        self.assertEqual(mid, w.geometry())
        self.assertEqual(w._anim.currentTime(), 60)
        w._anim.setCurrentTime(w._anim.duration())
        self.assertEqual(w.geometry(), w._target_rect)
        self.assertTrue(w.expanded_host.isVisible())
        self.assertIsNone(w.expanded_host.graphicsEffect())
        self.assertEqual(w.active_timer_count(), 0)

    @patch("app.ui.dynamic_island.theme.animations_enabled", return_value=True)
    def test_midflight_reverse_retargets_from_actual_frame_and_restores_status_strip(self, _motion):
        w = self.win
        original = w.geometry()
        w.set_expanded(True)
        w._anim.setCurrentTime(75)
        mid = w.geometry()
        self.assertLess(mid.width(), w._target_rect.width())
        w.set_expanded(False)
        self.assertEqual(w.geometry(), mid)
        w._anim.setCurrentTime(w._anim.duration())
        self.assertEqual(w.geometry(), original)
        self.assertTrue(w.compact_host.isVisible())
        self.assertFalse(w._minimal_idle())
        self.assertTrue(w.compact_divider.isVisible())
        self.assertTrue(w.compact_prefix.isVisible())
        self.assertTrue(w.compact_label.isVisible())
        self.assertEqual(w.compact_prefix.text(), "MCP")
        self.assertEqual(w.compact_label.text(), tr("island.conn.stopped"))
        self.assertEqual(w.active_timer_count(), 0)

    def test_stopped_status_fits_a_wide_font_at_max_ui_size(self):
        w = self.win
        screen = Mock()
        area = QRect(-800, -280, 800, 540)
        screen.availableGeometry.return_value = area
        w.set_layout_preferences(screen=screen, position="top_center", margin_top=0, margin_x=12,
                                 expand_trigger="click", animations_enabled=False)
        # Emulate a wide family without relying on Verdana being installed on CI.
        font = w.compact_label.font()
        font.setPixelSize(18)
        font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 6)
        w.compact_label.setFont(font)
        w.compact_prefix.setFont(font)
        self.show_idle()
        self.app.processEvents()
        label = w.compact_label
        self.assertEqual(label.text(), tr("island.conn.stopped"))
        self.assertLessEqual(label.fontMetrics().horizontalAdvance(label.text()), label.width())
        self.assertTrue(area.contains(w.geometry()))
        self.assertLessEqual(abs(w.compact_divider.mapToGlobal(QPoint()).x() - w.geometry().center().x()), 1)
        self.assertEqual(w.active_timer_count(), 0)

        # On a narrow monitor, take spare space from the short left prefix.
        area.setWidth(w.width() - 32)
        self.show_idle()
        self.app.processEvents()
        self.assertTrue(area.contains(w.geometry()))
        for field in (w.compact_prefix, label):
            self.assertLessEqual(field.fontMetrics().horizontalAdvance(field.text()), field.width())

    def test_os_reduced_motion_never_hides_interactive_content(self):
        with patch("app.ui.dynamic_island.theme.animations_enabled", return_value=False):
            w = self.win
            w.set_expanded(True)
            self.assertTrue(w.expanded_host.isVisible())
            self.assertEqual(w.geometry(), w._target_rect)
            self.assertEqual(w._anim.state(), QVariantAnimation.State.Stopped)
            self.assertIsNone(w.expanded_host.graphicsEffect())

    def test_collapsed_theme_changes_coalesce_before_the_first_visible_panel(self):
        w = self.win
        self.publish()
        self.assertFalse(w.is_expanded)
        host = w.expanded_host
        original = host.setStyleSheet
        repaints = []

        def capture(css):
            repaints.append((host.isHidden(), css))
            original(css)

        with patch.object(host, "setStyleSheet", side_effect=capture):
            for tokens in (LIGHT_TOKENS, DARK_TOKENS, LIGHT_TOKENS):
                with patch.object(theme.manager(), "_tokens", tokens):
                    w.apply_theme()
                    self.show_idle()
                    self.app.processEvents()
                    self.assertTrue(w.compact_host.isVisible())
                    self.assertEqual(len(repaints), 0)
            with patch.object(theme.manager(), "_tokens", LIGHT_TOKENS):
                w.set_expanded(True, animate=False)
                self.assertTrue(host.isVisible())
                self.assertEqual(len(repaints), 1)
                self.assertTrue(repaints[0][0])
                self.assertIn(LIGHT_TOKENS.scroll_thumb, repaints[0][1])
                self.assertIn(LIGHT_TOKENS.text_strong, w._agent_rows[0].caption_lbl.styleSheet())
                w.set_expanded(False, animate=False)
                w.set_expanded(True, animate=False)
                self.assertEqual(len(repaints), 1)
            with patch.object(theme.manager(), "_tokens", DARK_TOKENS):
                w.apply_theme()
                self.assertEqual(len(repaints), 2)
                self.assertFalse(repaints[-1][0])
                self.assertIn(DARK_TOKENS.scroll_thumb, host.styleSheet())

    def test_collapsed_font_change_applies_to_chrome_now_and_title_on_open(self):
        w = self.win
        self.publish()
        with patch.object(theme.manager(), "_ui_font_size", 13):
            w.apply_theme()
            w.set_expanded(True, animate=False)
            previous_header = w.detail_title.font().pixelSize()
            w.set_expanded(False, animate=False)
        with patch.object(theme.manager(), "_ui_font_size", 18):
            w.apply_theme()
            self.assertEqual(w.compact_label.font().pixelSize(), 18)
            self.assertEqual(w.detail_title.font().pixelSize(), previous_header)
            w.set_expanded(True, animate=False)
            self.assertGreater(w.detail_title.font().pixelSize(), previous_header)
            self.assertEqual(w.body_scroll.horizontalScrollBar().maximum(), 0)

    def test_expanded_paint_uses_actual_application_gradient_for_live_switch(self):
        w = self.win
        w.set_expanded(True, animate=False)
        for tokens in (LIGHT_TOKENS, DARK_TOKENS):
            with self.subTest(mode=tokens.name), patch.object(theme.manager(), "_tokens", tokens):
                w.apply_theme()
                self.show_idle()
                self.app.processEvents()
                img = w.grab().toImage()
                # Sample inside the pill, not in the transparent rounded corner.
                body, _ = w._surface_rects()
                dpr = img.devicePixelRatio()
                pixel = img.pixelColor(round(body.center().x() * dpr), round((body.top() + 5) * dpr))
                self.assertGreaterEqual(pixel.alpha(), 240)
                self.assertEqual(pixel.lightness() > 128, tokens.name == "light")
                self.assertIn(tokens.text_strong, w.expanded_host.styleSheet())
                self.assertIn(tokens.scroll_thumb, w.expanded_host.styleSheet())

    def test_header_and_session_rows_fit_and_server_heading_precedes_values(self):
        w = self.win
        self.publish()
        w.set_expanded(True, animate=False)
        self.app.processEvents()
        self.assert_body_fits()
        vbar = w.body_scroll.verticalScrollBar()
        assert vbar is not None
        self.assertEqual(vbar.maximum(), 0)
        for row in w._agent_rows:
            self.assertLessEqual(row.caption_lbl.fontMetrics().horizontalAdvance(row.caption_lbl.text()), row.caption_lbl.width())
            self.assertGreater(row.title_btn.height(), row.caption_lbl.height())
        w.server_status_btn.click()
        self.app.processEvents()
        self.assertFalse(w.session_search.isVisible())
        self.assertLess(w.detail_title.mapToGlobal(QPoint()).y(), w.srv_facets_label.mapToGlobal(QPoint()).y())
        self.assertEqual(w.geometry(), w.compute_target_rect())
        self.assertEqual(w.detail_back_btn.mapToGlobal(QPoint()).x(), w.detail_title.mapToGlobal(QPoint()).x())

    def test_long_unbroken_detail_does_not_force_horizontal_scrolling(self):
        w = self.win
        self.publish()
        w.set_expanded(True, animate=False)
        w._agent_rows[0].title_btn.click()
        self.app.processEvents()
        self.assert_body_fits()
        self.assertGreater(w.detail_title.height(), w.detail_title.fontMetrics().height())
        avail = QRect(-800, -280, 800, 540)
        self.assertTrue(avail.contains(w._window_rect_for_body_size(w._compute_desired_body_size(avail), avail)))

    def assert_body_fits(self):
        hbar = self.win.body_scroll.horizontalScrollBar()
        assert hbar is not None
        self.assertEqual(hbar.maximum(), 0)

    @patch("app.ui.dynamic_island.theme.animations_enabled", return_value=True)
    def test_confirmation_is_not_actionable_under_invisible_reveal(self, _motion):
        w = self.win
        self.publish()
        event = ActivityEvent(1, "synthetic", "workspaces", "awaiting_confirmation", "test", "Synthetic",
                              confirmation_supported=True)
        w.update_presentation(underlying_state="awaiting_confirmation", backend_running=True, current_event=event,
                              active_count=1, active_index=0, has_real_confirm=True)
        w.set_expanded(True)
        w._anim.setCurrentTime(80)
        self.app.processEvents()
        self.assertIsNone(w.expanded_host.graphicsEffect())
        self.assertTrue(w.expanded_host.isHidden())
        center = w.mapFromGlobal(w.confirm_btn.mapToGlobal(w.confirm_btn.rect().center()))
        self.assertTrue(w.rect().contains(center))
        self.assertIsNot(w.childAt(center), w.confirm_btn)
        self.assertFalse(w.confirm_btn.isEnabled())
        w._anim.setCurrentTime(w._anim.duration() - 16)
        self.assertTrue(w.expanded_host.isVisible())
        self.assertTrue(w.rect().contains(w.expanded_host.geometry()))
        w._anim.setCurrentTime(w._anim.duration())
        self.assertTrue(w.confirm_btn.isEnabled())
        self.assertIs(w.childAt(w.mapFromGlobal(w.confirm_btn.mapToGlobal(w.confirm_btn.rect().center()))), w.confirm_btn)

    def test_widget_actions_and_switcher_fit_without_hiding_commands(self):
        w = self.win
        self.publish()
        actions = [dict(id="one", label="One very long item"), dict(id="two", label="Two very long item")]
        w.update_live_hub_panels(widget_cards=[dict(extension_id="synthetic", title="Long title for widget about something",
                                                   compact_value="This is a very long value", actions=actions)])
        w.set_expanded(True, animate=False)
        self.app.processEvents()
        self.assert_body_fits()
        calls = []
        w.widget_action_requested.connect(lambda ext, key, _params: calls.append((ext, key)))
        for action, button in zip(actions, w._widget_cards[0].act_btns, strict=True):
            self.assertEqual(button.accessibleName(), action["label"])
            self.assertTrue(button.isVisible())
            button.click()
        self.assertEqual(calls, [("synthetic", "one"), ("synthetic", "two")])
        event = ActivityEvent(2, "synthetic", "extensions", "tool_running",
                              "ext:windows_workspace_management_and_monitor_service", "Title", duration_ms=4600000)
        w.update_presentation(underlying_state="tool_running", backend_running=True, current_event=event,
                              active_count=5, active_index=0, has_real_confirm=False)
        self.app.processEvents()
        self.assertTrue(w.next_btn.isVisible())
        self.assert_body_fits()

    def test_server_measured_after_detail_and_history_and_not_from_old_layout(self):
        w = self.win
        self.publish()
        w.set_expanded(True, animate=False)
        w._agent_rows[0].title_btn.click()
        self.app.processEvents()
        w.history_for_btn.click()
        self.app.processEvents()
        w.set_hub_section("now")
        w.server_status_btn.click()
        self.app.processEvents()
        self.assertEqual(w.geometry(), w.compute_target_rect())

    def test_unknown_review_state_is_distinct_from_empty(self):
        w = self.win
        self.publish()
        w.set_expanded(True, animate=False)
        self.assertFalse(w.approval_queue.isVisible())
        w.update_live_hub_panels(approval_requests=None)
        self.assertTrue(w.approval_queue.status.isVisible())
        w.update_live_hub_panels(approval_requests=[dict(request_id="r", action_label="Test", source_label="Demo")])
        self.assertTrue(w.approval_queue.items.isVisible())

    @patch("app.ui.dynamic_island.theme.animations_enabled", return_value=True)
    def test_first_populated_open_uses_final_row_heights_before_status_tick(self, _motion):
        w = self.win
        self.publish()
        self.show_idle()
        self.app.processEvents()
        w.set_expanded(True)
        w._anim.setCurrentTime(65)
        target = w._target_rect
        w.update_live_hub_panels(server_facets={"uptime": "1m"})
        self.assertEqual(target, w.compute_target_rect())
        self.assertEqual(w._anim.currentTime(), 65)

    def test_visible_review_rows_fit_when_font_grows_without_new_data(self):
        w = self.win
        reviews = [dict(request_id=str(i), action_label="Test", source_label="Demo") for i in range(3)]
        w.update_live_hub_panels(approval_requests=reviews)
        w.set_expanded(True, animate=False)
        with patch.object(theme.manager(), "_ui_font_size", 18):
            w.apply_theme()
            w.update_live_hub_panels(approval_requests=reviews)
            self.app.processEvents()
            items = w.approval_queue.items
            viewport = items.viewport()
            assert viewport is not None
            self.assertTrue(viewport.rect().contains(items.visualItemRect(items.item(2))))
            self.assertEqual(w.geometry(), w.compute_target_rect())
