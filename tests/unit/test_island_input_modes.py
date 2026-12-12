"""Pointer and keyboard boundaries of the island. No provider or real desktop input."""

import os
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QEvent, QPoint, QRect, Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QPushButton, QWidget

from app.ui import theme
from app.ui.dynamic_island import DynamicIslandWindow
from app.ui.i18n import LANG_RU, i18n, tr
from backend.activity_bus import ActivityEvent


class IslandInputModeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.win = w = DynamicIslandWindow()
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
        w._animations_enabled = False
        w.show()
        self.addCleanup(w.close)
        w.update_presentation(underlying_state="idle", backend_running=False, current_event=None,
                              active_count=0, active_index=0, has_real_confirm=False)
        self.app.processEvents()

    def chrome_click(self):
        w = self.win
        QTest.mouseClick(w, Qt.MouseButton.LeftButton, pos=QPoint(w.width() // 2, 4))
        self.app.processEvents()

    def leave(self):
        w = self.win
        with patch("app.ui.dynamic_island.QCursor.pos", return_value=w.geometry().bottomRight() + QPoint(90, 90)):
            QApplication.sendEvent(w, QEvent(QEvent.Type.Leave))
            self.assertTrue(w._hover_exit_timer.isActive())
            w._verify_hover_exit()
            self.assertFalse(w.is_expanded)

    def test_click_chrome_toggles_but_controls_and_leave_do_not(self):
        w = self.win
        self.chrome_click()
        self.assertTrue(w.is_expanded)
        self.assertFalse(w.windowFlags() & Qt.WindowType.WindowDoesNotAcceptFocus)
        QApplication.sendEvent(w, QEvent(QEvent.Type.Leave))
        self.assertTrue(w.is_expanded)
        QTest.mouseClick(w.server_status_btn, Qt.MouseButton.LeftButton)
        self.assertEqual(w._detail_kind, "server")
        QTest.mouseClick(w.history_for_btn, Qt.MouseButton.LeftButton)
        self.assertEqual(w.hub_section, "history")
        self.assertTrue(w.is_expanded)
        self.chrome_click()
        self.assertFalse(w.is_expanded)
        self.assertTrue(w.windowFlags() & Qt.WindowType.WindowDoesNotAcceptFocus)

    def test_click_away_and_escape_restore_passive_window(self):
        w = self.win
        self.chrome_click()
        self.assertTrue(w.is_expanded)
        QApplication.sendEvent(w, QEvent(QEvent.Type.WindowDeactivate))
        self.assertFalse(w.is_expanded)
        self.assertFalse(w.interactive_input_active)
        self.chrome_click()
        self.assertTrue(w.is_expanded)
        QTest.keyClick(w, Qt.Key.Key_Escape)
        self.assertFalse(w.is_expanded)
        self.assertTrue(w.testAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating))

    def test_hover_ignores_click_double_click_and_never_latches(self):
        w = self.win
        w._expand_trigger = "hover"
        self.chrome_click()
        self.assertFalse(w.is_expanded)
        with patch("app.ui.dynamic_island.QCursor.pos", return_value=w.geometry().center()):
            w._on_hover_expand_timeout()
        self.chrome_click()
        QTest.mouseDClick(w, Qt.MouseButton.LeftButton)
        self.assertTrue(w.is_expanded)
        self.assertFalse(w.interactive_input_active)
        self.leave()

    def test_dark_hover_row_and_cancel_confirmation_stay_local_without_pinning(self):
        w = self.win
        manager = theme.manager()
        self.addCleanup(manager.set_mode, manager.mode)
        manager.set_mode(theme.THEME_DARK)
        w.apply_theme()
        w._expand_trigger = "hover"
        decisions = []
        w.open_main_requested.connect(lambda: decisions.append("open"))
        w.agent_session_cancel_requested.connect(decisions.append)
        w.update_live_hub_panels(agent_provider_available=True, agent_sessions=[dict(
            session_id="sample", session_key="s1", title="Fixture", agent_name="Local",
            status="running", cancellable=True,
        )])
        w.set_expanded(True, animate=False)
        self.app.processEvents()
        QTest.mouseClick(w._agent_rows[0].status_lbl, Qt.MouseButton.LeftButton, pos=QPoint(2, 2))
        self.assertEqual(w._detail_key, "s1")
        self.assertTrue(w.detail_stop_btn.isVisible())
        QTest.mouseClick(w.detail_stop_btn, Qt.MouseButton.LeftButton)
        self.assertTrue(w.detail_keep_btn.isVisible())
        QTest.mouseClick(w.detail_keep_btn, Qt.MouseButton.LeftButton)
        self.assertFalse(w.detail_keep_btn.isVisible())
        self.assertFalse(decisions)
        self.assertFalse(w.interactive_input_active)
        self.leave()

    def test_no_generic_footer_or_chevron_and_context_keyboard_still_works(self):
        w = self.win
        w.set_expanded(True, animate=False)
        visible = [b.text() for b in w.findChildren(QPushButton) if b.isVisible()]
        self.assertNotIn("⌃", visible)
        self.assertNotIn(tr("island.workspace.open_app"), visible)
        w.set_expanded(False)
        menu = w.build_context_menu()
        self.assertIn(w.open_app_action, menu.actions())
        next(a for a in menu.actions() if a.text() == tr("island.workspace.keyboard")).trigger()
        self.assertTrue(w.is_expanded)
        self.assertTrue(w.interactive_input_active)
        self.assertIsNotNone(w.focusWidget())

    @patch("app.ui.dynamic_island.theme.animations_enabled", return_value=True)
    def test_click_mode_reverses_at_live_frame_on_all_dismissal_paths(self, _motion):
        w = self.win
        w._animations_enabled = True
        w.update_live_hub_panels(agent_provider_available=True, approval_requests=[], agent_sessions=[
            dict(session_id=str(n), session_key=f"row{n}", title="Fixture", agent_name="Local", status="ready")
            for n in range(4)
        ])
        for route in ("click", "escape", "deactivate"):
            with self.subTest(route=route):
                start = w.geometry()
                QTest.mouseClick(w, Qt.MouseButton.LeftButton, pos=QPoint(w.width() // 2, 4))
                w._anim.setCurrentTime(60)
                mid = w.geometry()
                self.assertLess(start.width(), mid.width())
                self.assertLess(mid.width(), w._target_rect.width())
                if route == "click":
                    QTest.mouseClick(w, Qt.MouseButton.LeftButton, pos=QPoint(w.width() // 2, 4))
                elif route == "escape":
                    QTest.keyClick(w, Qt.Key.Key_Escape)
                else:
                    QApplication.sendEvent(w, QEvent(QEvent.Type.WindowDeactivate))
                self.assertFalse(w.is_expanded)
                frame = w.geometry()
                w._anim.setCurrentTime(w._anim.duration())
                self.assertEqual(frame, mid)
                self.assertEqual(w.geometry(), start)

    def test_repeated_real_qt_activation_transfers_focus_to_destination(self):
        if self.app.platformName() != "offscreen":
            self.skipTest("Only switch active top-levels on a virtual desktop")
        w = self.win
        w.hide()
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, False)
        w.show()
        other = QWidget()
        self.addCleanup(other.close)
        other.show()
        self.app.processEvents()
        for _ in range(3):
            self.chrome_click()
            self.assertTrue(w.is_expanded and w.isActiveWindow())
            other.activateWindow()
            QTest.mouseClick(other, Qt.MouseButton.LeftButton)
            self.app.processEvents()
            self.assertFalse(w.is_expanded)
            self.assertTrue(other.isActiveWindow())

    def test_hover_search_mouse_selection_does_not_implicitly_hold_editor(self):
        w = self.win
        w._expand_trigger = "hover"
        w.update_live_hub_panels(agent_provider_available=True, agent_sessions=[
            dict(session_id=str(n), session_key=f"row{n}", title="Fixture", agent_name="Local",
                 status="ready", can_send=True) for n in range(8)
        ])
        w.set_expanded(True, animate=False)
        self.app.processEvents()
        QTest.mouseClick(w.session_search, Qt.MouseButton.LeftButton)
        self.assertTrue(w._holds_hover())
        QTest.mouseClick(w._agent_rows[0].title_btn, Qt.MouseButton.LeftButton)
        self.assertTrue(w.inline_prompt_input.isVisible())
        self.assertFalse(w._holds_hover())
        QTest.mouseClick(w.inline_prompt_input.viewport(), Qt.MouseButton.LeftButton)
        self.assertTrue(w._holds_hover())
        QTest.mouseClick(w.detail_back_btn, Qt.MouseButton.LeftButton)
        self.leave()

    def test_tab_from_rail_reveals_first_body_control_after_scroll(self):
        w = self.win
        self.addCleanup(i18n.set_language, i18n.language)
        i18n.set_language(LANG_RU)
        manager = theme.manager()
        self.addCleanup(manager.set_mode, manager.mode)
        self.addCleanup(manager.set_typography, manager.ui_font_family, manager.mono_font_family,
                        manager.ui_font_size, self.app, ui_font_style=manager.ui_font_style,
                        mono_font_style=manager.mono_font_style)
        manager.set_mode(theme.THEME_DARK)
        manager.set_typography(ui_font_size=18, app=self.app)
        w.retranslate()
        w.apply_theme()
        display = Mock()
        display.availableGeometry.return_value = QRect(-800, -150, 800, 540)
        w.set_layout_preferences(screen=display, position="top_center", margin_top=0, margin_x=12,
                                 expand_trigger="click", animations_enabled=False)
        w.update_live_hub_panels(agent_provider_available=True, agent_sessions=[
            dict(session_id=str(n), session_key=f"row{n}", agent_name="Local", title="Task " + "W" * 90,
                 status="awaiting_confirmation" if n else "ready", can_send=not n) for n in range(4)
        ], approval_requests=[
            dict(request_id=str(n), source_label="Agent", action_label=f"Review {n}",
                 workspace_label="Sample", can_open=True) for n in range(3)
        ])
        pending = ActivityEvent(1, "test", "clients", "awaiting_confirmation", "local:owner_auth",
                                "Synthetic", confirmation_supported=True)
        w.update_presentation(underlying_state="awaiting_confirmation", backend_running=True,
                              current_event=pending, active_count=1, active_index=0,
                              has_real_confirm=True, connection_state="blocked")
        self.chrome_click()
        self.addCleanup(QApplication.setActiveWindow, None)
        QApplication.setActiveWindow(w)
        w.session_search.setFocus(Qt.FocusReason.TabFocusReason)
        bar = w.body_scroll.verticalScrollBar()
        self.assertGreater(bar.maximum(), 0)
        bar.setValue(bar.maximum())
        self.assertEqual(w.body_scroll.horizontalScrollBar().maximum(), 0)
        self.assertTrue(w.confirm_btn.visibleRegion().isEmpty())
        QTest.keyClick(w.session_search, Qt.Key.Key_Tab)
        self.app.processEvents()
        self.assertIs(w.focusWidget(), w.confirm_btn)
        self.assertFalse(w.confirm_btn.visibleRegion().isEmpty())
