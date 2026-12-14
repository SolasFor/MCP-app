from __future__ import annotations

import unittest
from unittest.mock import patch

from app.config import Settings
from app.ui.dynamic_island import DynamicIslandController
from backend.activity_bus import ActivityEventBus
from PyQt6.QtWidgets import QApplication


class ToolStreamPrecisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.application = QApplication.instance() or QApplication([])

    def setUp(self):
        settings = Settings(
            island_enabled=True,
            island_display_mode="always",
            island_animations_enabled=False,
            island_hide_fullscreen=False,
        )
        self.ctrl = DynamicIslandController(
            settings=settings,
            admin_client_provider=lambda: None,
            backend_running_checker=lambda: True,
            fullscreen_checker=lambda _screen: False,
            sound_player=lambda _sound: None,
        )
        self.addCleanup(self.ctrl.shutdown)
        self.bus = ActivityEventBus()
        self.generation = self.ctrl._stream_generation

    def _publish(self, event_id, state, timestamp):
        with patch("time.time", return_value=timestamp):
            event = self.bus.publish(event_id=event_id, category="mcp_tools", state=state, source="mcp_core")
            packet = event.to_dict()
            self.ctrl._on_stream_event(self.generation, packet)
        return packet

    def test_completion_cannot_be_rounded_into_the_future(self):
        for i, state in enumerate(("completed", "error")):
            with self.subTest(state=state):
                event_id = f"tool:qa-{i}"
                self._publish(event_id, "tool_running", 1797166600.12361 + i)
                self.assertIn(event_id, {event.event_id for event in self.ctrl.active_items()})
                now = 1797166600.12372 + i
                final = self._publish(event_id, state, now)
                self.assertFalse(self.bus.snapshot()["active"])
                self.assertNotIn(event_id, {event.event_id for event in self.ctrl.active_items()})
                self.assertLessEqual(final["updated_at"], now)
                self.assertLessEqual(final["started_at"], final["updated_at"])

    def test_out_of_order_and_future_terminals_do_not_retire_a_live_call(self):
        now = 1797166610.1237
        current = self._publish("tool:live", "tool_running", now)
        for i, timestamp in enumerate((now - 3.0, now + 3.0)):
            with self.subTest(timestamp=timestamp), patch("time.time", return_value=now):
                bad = {**current, "seq": current["seq"] + i + 1, "updated_at": timestamp, "state": "completed"}
                self.ctrl._on_stream_event(self.generation, bad)
                self.assertEqual([x.event_id for x in self.ctrl.active_items()], ["tool:live"])

    def test_millisecond_wire_times_are_monotone_and_never_later_than_the_source(self):
        import math

        base = 1797166601.0
        previous = 0
        for i in range(1000):
            mark = base + i / 1000
            for when in (math.nextafter(mark, -math.inf), mark, mark + 0.00001, mark + 0.0006, mark + 0.00099):
                with patch("time.time", return_value=when):
                    event = self.bus.publish(
                        event_id="tool:stamp", category="mcp_tools", state="tool_running", source="mcp_core",
                        started_at=when,
                    )
                packet = event.to_dict()
                stamp = packet["updated_at"]
                self.assertEqual(packet["started_at"], stamp)
                self.assertGreaterEqual(stamp, previous)
                self.assertLessEqual(stamp, when)
                self.assertLess(when - stamp, 0.001001)
                previous = stamp
