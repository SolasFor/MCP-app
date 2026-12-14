"""Synthetic lifecycle regressions for the island's actual Qt clocks."""
from __future__ import annotations

import os
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QAbstractAnimation, QEvent, QPointF, Qt
from PyQt6.QtGui import QEnterEvent, QKeyEvent
from PyQt6.QtWidgets import QApplication

from app.ui import theme
from app.ui.dynamic_island import DynamicIslandWindow


class IslandMotionLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        motion = patch.object(theme, "animations_enabled", return_value=True)
        motion.start()
        self.addCleanup(motion.stop)
        self.win = DynamicIslandWindow()
        self.win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        self.addCleanup(self.win.close)
        self.addCleanup(self.win.stop_timers_and_animations)
        self._preferences()
        self._present()
        self.win.show()

    def _preferences(self, *, motion: bool = True, trigger: str = "click") -> None:
        self.win.set_layout_preferences(
            screen=self.app.primaryScreen(), position="top_center", margin_top=0, margin_x=8,
            expand_trigger=trigger, animations_enabled=motion, neon_level="expressive",
        )

    def _present(self, state: str = "idle") -> None:
        self.win.update_presentation(
            underlying_state=state, backend_running=False, current_event=None,
            active_count=0, active_index=0, has_real_confirm=False,
        )

    def _assert_quiet(self) -> None:
        for clock in (self.win._anim, self.win._pulse_anim, self.win._glow_anim):
            self.assertEqual(clock.state(), QAbstractAnimation.State.Stopped)
        self.assertFalse(self.win._morphing)
        self.assertEqual(self.win.geometry(), self.win._target_rect)
        self.assertEqual(self.win._current_glow_color, self.win._target_glow_color)

    def test_identical_settings_and_updates_preserve_running_and_paused_frames(self) -> None:
        self.win.set_expanded(True)
        clock = self.win._anim
        clock.setCurrentTime(48)
        frame = self.win.geometry()
        self._preferences()
        self.assertEqual(self.win.geometry(), frame)
        self.assertEqual(clock.state(), QAbstractAnimation.State.Running)
        clock.pause()
        self._present()
        self.assertEqual(clock.state(), QAbstractAnimation.State.Paused)
        self.assertEqual(clock.currentTime(), 48)
        clock.resume()
        clock.setCurrentTime(clock.duration())
        self._assert_quiet()

    def test_compact_status_transition_is_settled_on_hide(self) -> None:
        self._present("tool_running")
        self.assertEqual(self.win._glow_anim.state(), QAbstractAnimation.State.Running)
        self.win.hide()
        self._assert_quiet()

    def test_motion_disabled_during_status_transition_settles_every_clock(self) -> None:
        self._present("tool_running")
        self._preferences(motion=False)
        self._assert_quiet()
        self.win.set_expanded(True)
        self._assert_quiet()

    def test_stopping_a_paused_morph_never_exposes_an_incomplete_panel(self) -> None:
        self.win.set_expanded(True)
        self.win._anim.setCurrentTime(48)
        self.win._anim.pause()
        self.win.stop_timers_and_animations()
        self._assert_quiet()

    def test_escape_cancels_pending_hover(self) -> None:
        self._preferences(trigger="hover")
        point = QPointF(4, 4)
        self.win.enterEvent(QEnterEvent(point, point, point))
        self.assertTrue(self.win._hover_timer.isActive())
        self.win.keyPressEvent(QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Escape, Qt.KeyboardModifier.NoModifier))
        self.assertFalse(self.win._hover_timer.isActive())
        self.assertFalse(self.win.is_expanded)
