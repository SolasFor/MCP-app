"""Landscape Island behavior and renderer, with synthetic data only."""
import os
import unittest
from dataclasses import replace
from functools import partial
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QRect, QRectF, Qt
from PyQt6.QtGui import QImage, QPainter
from PyQt6.QtWidgets import QApplication

from app.ui import theme
from app.ui.dynamic_island import DynamicIslandWindow, paint_island_chrome
from app.ui.tokens import DARK_TOKENS, LIGHT_TOKENS, contrast_ratio


class LandscapeIslandTests(unittest.TestCase):
    app: QApplication

    @classmethod
    def setUpClass(cls):
        app: object = QApplication.instance() or QApplication(["island-test"])
        assert isinstance(app, QApplication)
        cls.app = app

    def render(self, level, *, expanded=True, state="idle", handle=False, style="notch", phase=0.0):
        if handle:
            x, y = (18, 0) if style == "notch" else (8, 5)
            body = QRectF(x, y, 106, 24)
            width, height = 106 + 2 * x, 24 + y + 8
        else:
            body = QRectF(18, 0, 704, 312)
            width, height = 740, 344
        image = QImage(width, height, QImage.Format.Format_ARGB32_Premultiplied)
        image.fill(0)
        painter = QPainter(image)
        try:
            paint_island_chrome(
                painter, body_rect=body, pulse_phase=phase, style=style, docked_top=style == "notch",
                expanded=expanded, underlying_state=state, neon_level=level, minimal_idle=handle,
            )
        finally:
            painter.end()
        return image

    def test_halo_falls_off_outside_the_panel_without_tinting_content(self):
        for tokens in (DARK_TOKENS, LIGHT_TOKENS):
            with self.subTest(theme=tokens.name), patch.object(theme.manager(), "_tokens", tokens):
                off, soft, strong = (self.render(level) for level in ("off", "soft", "expressive"))
                self.assertEqual(soft.pixelColor(310, 120), off.pixelColor(310, 120))
                self.assertEqual(soft.pixelColor(350, 330).alpha(), 0)
                for x in (120, 600):
                    inner = soft.pixelColor(x, 313)
                    outer = soft.pixelColor(x, 317)
                    self.assertGreater(inner.blue(), inner.green())
                    self.assertGreater(inner.alpha(), outer.alpha())
                    self.assertGreater(outer.alpha(), off.pixelColor(x, 317).alpha())
                    self.assertGreater(strong.pixelColor(x, 317).alpha(), outer.alpha())
                self.assertEqual(self.render("soft", state="error"), soft)
                self.assertEqual(self.render("soft", state="completed"), soft)

    def test_active_compact_glows_and_forced_colors_suppress_all_neon(self):
        compact = self.render("soft", expanded=False, state="agent_working")
        self.assertGreater(compact.pixelColor(120, 317).alpha(), 0)
        with patch.object(theme.manager(), "_tokens", replace(DARK_TOKENS, forced_colors=True)):
            self.assertEqual(self.render("off"), self.render("expressive"))
            for style in ("capsule", "notch"):
                self.assertEqual(self.render("off", expanded=False, handle=True, style=style),
                                 self.render("expressive", expanded=False, handle=True, style=style))

    def test_idle_grip_is_flat_themed_and_static_with_bounded_outside_light(self):
        for style in ("notch", "capsule"):
            for tokens in (DARK_TOKENS, LIGHT_TOKENS):
                with self.subTest(style=style, theme=tokens.name), patch.object(theme.manager(), "_tokens", tokens):
                    idle = partial(self.render, expanded=False, handle=True, style=style)
                    off, soft, strong = (idle(level) for level in ("off", "soft", "expressive"))
                    self.assertEqual(strong, idle("expressive", phase=0.75))
                    cx = soft.width() // 2
                    cy = soft.height() - 20
                    outside = cy + 13
                    self.assertEqual(off.pixelColor(cx, outside).alpha(), 0)
                    edge = soft.pixelColor(cx, outside)
                    self.assertGreater(edge.alpha(), 0)
                    self.assertGreater(edge.blue(), edge.green())
                    self.assertGreater(strong.pixelColor(cx, outside).alpha(), edge.alpha())
                    self.assertEqual(strong.pixelColor(cx, cy + 17).alpha(), 0)
                    for image in (off, soft):
                        for x in (cx - 12, cx, cx + 12):
                            ink = image.pixelColor(x, cy)
                            surface = image.pixelColor(x, cy - 5)
                            self.assertEqual(surface.lightness() > 128, tokens.name == "light")
                            self.assertGreaterEqual(contrast_ratio(ink.name(), surface.name()), 4.5)

    @patch("app.ui.dynamic_island.theme.animations_enabled", return_value=True)
    def test_landscape_moves_sideways_first_with_rail_and_pager_aligned(self, _motion):
        win = DynamicIslandWindow()
        win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        self.addCleanup(win.close)
        display = Mock()
        display.availableGeometry.return_value = QRect(-1440, -120, 1440, 900)
        win.set_layout_preferences(
            screen=display, position="top_center", margin_top=0, margin_x=12,
            expand_trigger="click", animations_enabled=True,
        )
        win.update_presentation(underlying_state="idle", backend_running=True, current_event=None,
                                active_count=0, active_index=0, has_real_confirm=False)
        win.update_live_hub_panels(agent_provider_available=True, approval_requests=[], agent_sessions=[
            dict(session_id=str(i), session_key=f"demo{i}", agent_name="Demo", title="Synthetic row",
                 project="Example", status="ready") for i in range(4)
        ])
        win.show()
        self.app.processEvents()
        start = win.geometry()
        win.set_expanded(True)
        win._anim.setCurrentTime(60)
        mid = win.geometry()
        end = win._target_rect
        self.assertEqual(mid.top(), start.top())
        self.assertLessEqual(abs(start.center().x() - mid.center().x()), 1)
        x = (mid.width() - start.width()) / (end.width() - start.width())
        y = (mid.height() - start.height()) / (end.height() - start.height())
        self.assertGreater(x - y, 0.10)
        win._anim.setCurrentTime(win._anim.duration())
        self.app.processEvents()
        self.assertTrue(680 <= win.width() <= 780)
        self.assertGreater(win.width() / win.height(), 2.1)
        for first, second in ((win.server_status_btn, win.session_search), (win.agents_title, win.agent_pager)):
            self.assertLessEqual(abs(first.geometry().center().y() - second.geometry().center().y()), 2)
        for area in (QRect(-800, -280, 800, 540), QRect(0, 0, 640, 480)):
            self.assertTrue(area.contains(win._window_rect_for_body_size(win._compute_desired_body_size(area), area)))

    @patch("app.ui.dynamic_island.theme.animations_enabled", return_value=True)
    def test_neon_space_does_not_shift_the_anchor_of_floating_displays(self, _motion):
        win = DynamicIslandWindow()
        win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        self.addCleanup(win.close)
        display = Mock()
        display.availableGeometry.return_value = QRect(-1200, -220, 1200, 720)
        win.update_presentation(underlying_state="idle", backend_running=False, current_event=None,
                                active_count=0, active_index=0, has_real_confirm=False)
        win.show()
        for style in ("notch", "capsule"):
            for position in ("top_left", "top_right"):
                with self.subTest(style=style, position=position):
                    win.set_layout_preferences(screen=display, position=position, margin_top=16, margin_x=24,
                                               expand_trigger="click", animations_enabled=True, style_mode=style)
                    start = win.geometry()
                    top = start.top() + win._chrome_margins()[1]
                    win.set_expanded(True)
                    win._anim.setCurrentTime(45)
                    edge = "left" if position == "top_left" else "right"
                    self.assertEqual(getattr(start, edge)(), getattr(win.geometry(), edge)())
                    self.assertEqual(top, win.geometry().top() + win._chrome_margins()[1])
                    win.set_expanded(False, animate=False)
