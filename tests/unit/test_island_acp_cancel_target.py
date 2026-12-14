"""Pin an owner-approved ACP cancellation to the observed task, not to a reusable session."""
from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tests.unit import test_agent_island_controller_data as base

from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QPushButton

from app.config import Settings
from app.ui.agent_session_snapshot import AgentSessionSnapshot
from app.ui.dynamic_island import DynamicIslandController
from app.ui.island_session_journal import IslandSessionJournal
from backend.activity_bus import ActivityEvent, ActivityEventBus
from backend.extensions.providers import validate_workspace_agent_sessions
from backend.extensions.ui_schema import validate_extension_island_event

ACP = "acp_connector"
SID = "s" * 43
FIRST, NEXT = "1" * 32, "2" * 32


def proposal(task=FIRST):
    return {"session_id": SID, "task_id": task}


def session(task=FIRST):
    return dict(proposal(task), agent="opencode", title="Build", state="ready", task_state="running",
                cancellable=True, cancel_payload=proposal(task))


def checked(row):
    return validate_workspace_agent_sessions({"source": ACP, "available": True, "sessions": [row]})


def island_event(task=FIRST, ext=ACP):
    return validate_extension_island_event(
        ext, "ACP", dict(event_id="work", title="Build", state="agent_working",
                         open_params={"session_id": SID}, cancel_action_id="island_cancel_task",
                         cancel_payload=proposal(task)), declared_pages=set(), granted_permissions=set(),
        declared_actions={"island_cancel_task": SimpleNamespace(kind="cancel_task")},
    )


def gesture(simulate: Callable[..., None], button: QPushButton, key: Qt.Key | Qt.MouseButton) -> None:
    # QTest is a C++ namespace even on PyQt builds whose stubs declare instance methods.
    simulate(button, key)


class ACPCancelBindingTests(unittest.TestCase):
    app: QApplication

    @classmethod
    def setUpClass(cls):
        app: object = QApplication.instance() or QApplication([])
        assert isinstance(app, QApplication)
        cls.app = app

    def test_legacy_or_malformed_acp_never_gets_a_session_wide_stop(self):
        invalid = [
            dict(cancel_payload={}), dict(cancel_payload=proposal(NEXT)), dict(cancel_payload=dict(proposal(), other=1)),
            dict(cancel_payload=dict(proposal(), session_id="t" * 43)), dict(task_id=" " + FIRST),
            dict(task_id="X" * 32, cancel_payload=proposal("X" * 32)), dict(task_id=True),
            dict(task_state="queued"), dict(task_state="completed"), dict(state="suspended"),
        ]
        for change in invalid:
            for row in (dict(session(), **change), checked(dict(session(), **change))["sessions"][0]):
                projected, = AgentSessionSnapshot().replace(ACP, [row], "", str)
                self.assertFalse(projected["cancellable"], change)
        legacy, = AgentSessionSnapshot().replace("other", [dict(session(), cancel_payload=None)], "", str)
        self.assertTrue(legacy["cancellable"])

    def test_replacement_invalidates_the_old_action_without_changing_session_or_journal_identity(self):
        journal = IslandSessionJournal()
        snapshot = AgentSessionSnapshot()

        def publish(task):
            projected, = journal.project(ACP, 1, snapshot.replace(ACP, checked(session(task))["sessions"], "", str), [])
            return projected

        first = publish(FIRST)
        self.assertEqual(first["cancel_key"], publish(FIRST)["cancel_key"])
        self.assertNotIn(FIRST, repr(first))
        self.assertEqual(first["session_key"], publish(NEXT)["session_key"])
        current = publish(FIRST)
        self.assertNotEqual(first["cancel_key"], current["cancel_key"])
        for stale in (first["session_key"], first["cancel_key"]):
            self.assertIsNone(journal.begin(stale, "cancel_session", ACP, 1))
        self.assertIsNotNone(journal.begin(current["cancel_key"], "cancel_session", ACP, 1))
        self.assertNotIn(FIRST, repr(journal.history()))
        self.assertNotIn(NEXT, repr(journal.history()))
        self.assertNotIn(FIRST, repr(snapshot.on_failure(ACP)))

    def test_sdk_bridge_forwards_only_the_validated_pair_and_keeps_it_out_of_navigation(self):
        bus = ActivityEventBus()
        for data in ({}, {"session_id": SID}, dict(proposal(), action_id="other"), proposal("bad")):
            event = bus.publish_extension_event(dict(island_event(), cancel_payload=data))
            assert event is not None
            self.assertFalse(event.cancellable or event.cancel_target)
        raw = island_event()
        event = bus.publish_extension_event(raw)
        assert event is not None
        raw["cancel_payload"]["task_id"] = NEXT
        wire = event.to_dict()
        self.assertNotIn(FIRST, repr(wire["open_params"]))
        self.assertEqual(wire["cancel_target"]["task_id"], FIRST)
        self.assertEqual(wire["cancel_target"]["session_id"], SID)
        self.assertTrue(ActivityEvent.from_dict(wire).cancellable)
        for bad in ("", " " + FIRST, "z" * 32):
            wire["cancel_target"]["task_id"] = bad
            self.assertFalse(ActivityEvent.from_dict(wire).cancellable)
        finished = bus.publish_extension_event(dict(raw, state="completed"))
        assert finished is not None
        self.assertNotIn(FIRST, repr(finished.to_dict()))

    def test_direct_and_stream_buttons_never_retarget_the_held_gesture(self):
        app = self.app
        controller = DynamicIslandController(
            settings=Settings(island_enabled=True, island_animations_enabled=False),
            admin_client_provider=lambda: None, backend_running_checker=lambda: False,
            extension_action_invoker=lambda *_: self.fail("no live invocations"),
            fullscreen_checker=lambda *_: False,
        )
        self.addCleanup(controller.shutdown)
        w = controller.window
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        w.show()
        w.set_expanded(True, animate=False)
        bus = ActivityEventBus()

        def show(event, streamed):
            if streamed:
                record = bus.publish_extension_event(event)
                assert record is not None
                controller.ingest_event_dict(record.to_dict())
            else:
                controller.ingest_extension_notification(event)
            controller._refresh_ui_now()
            app.processEvents()

        for streamed in (False, True):
            with patch("app.ui.dynamic_island.threading.Thread") as thread:
                show(dict(island_event(), cancel_payload={}), streamed)
                self.assertFalse(w.cancel_btn.isVisible())
                show(island_event(), streamed)
                self.assertTrue(w.cancel_btn.isVisible())
                gesture(QTest.mousePress, w.cancel_btn, Qt.MouseButton.LeftButton)
                show(island_event(NEXT), streamed)
                gesture(QTest.mouseRelease, w.cancel_btn, Qt.MouseButton.LeftButton)
                thread.assert_not_called()
                gesture(QTest.mouseClick, w.cancel_btn, Qt.MouseButton.LeftButton)
                self.assertEqual(thread.call_args.kwargs["args"], (ACP, "island_cancel_task", proposal(NEXT)))
                thread.return_value.start.assert_called_once()
        controller.clear_extension_events(ACP)
        with patch("app.ui.dynamic_island.threading.Thread") as thread:
            show(dict(island_event(ext="other"), cancel_payload={}), False)
            w.cancel_btn.click()
            self.assertEqual(thread.call_args.kwargs["args"],
                             ("other", "island_cancel_task", {"session_id": SID, "event_id": "ext:other:work"}))


class ACPMainWindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base.IslandProviderRoutingTests.setUpClass()

    def setUp(self):
        self.calls: list[dict[str, str]] = []
        self.task = FIRST
        self.host = base.IslandProviderRoutingTests()
        with patch.object(self.host, "reply", side_effect=self.reply):
            self.host.setUp()
        self.addCleanup(self.host.tearDown)
        self.host.provider = ACP
        self.win = self.host.win
        self.w = self.win.dynamic_island.window
        self.w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        self.host.refresh()
        self.w.show()
        self.w.set_expanded(True, animate=False)
        self.w._agent_rows[0].title_btn.click()

    def reply(self, contract, op, args, **kwargs):
        if op == "list_sessions":
            return checked(session(self.task))
        if op == "cancel_session":
            self.calls.append(dict(args))
            return dict(session_id=SID, ok=True, cancelled=False, pending=True, state="cancelling")
        return {"available": True, "supports_cancel": True}

    def test_intermediate_task_change_disarms_confirmation_then_next_intent_carries_the_new_pair(self):
        button = self.w.detail_stop_btn
        self.assertTrue(button.isVisible())
        button.click()
        self.assertTrue(self.w.detail_keep_btn.isVisible())
        gesture(QTest.keyPress, button, Qt.Key.Key_Space)
        self.task = NEXT
        self.host.refresh()
        gesture(QTest.keyRelease, button, Qt.Key.Key_Space)
        self.assertFalse(self.w.detail_keep_btn.isVisible())
        self.assertFalse(self.calls)
        button.click()
        self.host.refresh()
        button.click()
        self.host.pump(lambda: not self.win._live_hub_workers)
        self.assertEqual(self.calls, [proposal(NEXT)])
        events = self.win._island_journal.history()
        self.assertIn("cancel_accepted", [r["status"] for r in events])
        self.assertNotIn("cancelled", [r["status"] for r in events])
        self.assertNotIn(NEXT, repr(events))

    def test_preflight_reads_must_not_substitute_a_new_task_in_the_same_session(self):
        button = self.w.detail_stop_btn
        button.click()
        self.task = NEXT  # The screen still shows FIRST, but preflight sees another task.
        button.click()
        self.host.pump(lambda: not self.win._live_hub_workers)
        self.assertFalse(self.calls)
        self.assertNotIn("cancel_accepted", repr(self.win._island_journal.history()))
