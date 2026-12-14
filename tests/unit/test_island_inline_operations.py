"""Selected-only native Island operations, using an isolated Qt window and synthetic providers."""
from __future__ import annotations

import threading
import unittest
from unittest.mock import patch

from tests.unit import test_agent_island_controller_data as base


class IslandInlineOperationsTests(unittest.TestCase):
    setUpClass = classmethod(base.IslandProviderRoutingTests.setUpClass.__func__)
    pump = base.IslandProviderRoutingTests.pump
    refresh = base.IslandProviderRoutingTests.refresh
    tearDown = base.IslandProviderRoutingTests.tearDown

    def setUp(self):
        self.calls = []
        self.ids = ["same", "another"]
        self.agents = [{"id": "opencode", "readiness": "configured"}]
        self.source_rows = [
            {"session_id": sid, "agent": "opencode", "state": "ready", "project_id": "demo"}
            for sid in self.ids
        ]
        self.snap = {}
        self.release_call = threading.Event()
        self.enter_call = threading.Event()
        self.hold_action = False
        self.hold_refresh = False
        self.receipt = None
        base.IslandProviderRoutingTests.setUp(self)
        self.addCleanup(self.release_call.set)
        self.panel = patch.object(self.win.dynamic_island, "update_live_hub_panels",
                                  side_effect=lambda **kwargs: self.snap.update(kwargs))
        self.panel.start()
        self.addCleanup(self.panel.stop)

    def reply(self, _, op, params, **kwargs):
        provider = kwargs.get("expected_provider_id")
        self.calls.append((op, dict(params), provider))
        if op == "describe_capabilities":
            return {"available": True, "agents": self.agents, "supports_cancel": True, "supports_resume": True}
        if op == "list_sessions":
            if self.hold_refresh:
                self.enter_call.set()
                self.release_call.wait(3)
            return {"available": True, "sessions": [dict(r) for r in self.source_rows]}
        if self.hold_action:
            self.enter_call.set()
            self.release_call.wait(3)
        if self.receipt is not None:
            return self.receipt
        return {"session_id": params["session_id"], "task_id": "new-turn", "ok": True}

    def keys(self):
        rows = self.snap.get("agent_sessions", [])
        self.assertTrue(rows and all(isinstance(r.get("session_key"), str) for r in rows), "no scoped UI handle")
        return {r["session_id"]: r["session_key"] for r in rows}

    def actions(self):
        return [c for c in self.calls if c[0] in {"send_prompt", "cancel_session", "resume_session"}]

    def test_submit_only_selected_existing_session_without_main_or_quick_ai(self):
        self.refresh()
        key = self.keys()["another"]
        self.assertNotIn(key, {"another", "same"})
        with patch.object(self.win, "open_from_island") as nav, patch.object(self.win, "show_and_raise") as show, \
             patch.object(self.win, "open_quick_ai_prompt") as modal:
            self.win._on_island_inline_prompt(key, "  synthetic private draft  ")
            self.pump(lambda: not self.win._live_hub_workers)
            self.assertFalse(nav.called or show.called or modal.called)
        self.assertEqual(self.actions(), [("send_prompt", {"session_id": "another", "prompt": "synthetic private draft"}, "acp")])
        self.assertEqual(self.snap["action_feedback"], {"session_key": key, "action": "send_prompt", "state": "accepted"})
        history = self.snap["history_items"]
        self.assertIn("send_accepted", [x["status"] for x in history if x["session_key"] == key])
        self.assertNotIn("synthetic private draft", repr(history))
        self.assertNotIn("turn_completed", [x["status"] for x in history])

    def test_busy_unsupported_empty_long_and_duplicate_provider_ids_cannot_dispatch(self):
        self.refresh()
        old = self.keys()["same"]
        self.win._on_island_inline_prompt("same", "not a scoped key")
        for text in ("   ", "x" * 16001):
            self.win._on_island_inline_prompt(old, text)
        # Fresh preflight: changed before periodic repaint.
        self.source_rows[0]["task_state"] = "running"
        self.win._on_island_inline_prompt(old, "not while running")
        self.pump(lambda: not self.win._live_hub_workers)
        self.assertFalse(self.actions())
        self.provider = "B"
        self.source_rows[0]["task_state"] = ""
        self.refresh()
        new = self.keys()["same"]
        self.assertNotEqual(old, new)
        self.win._on_island_inline_prompt(old, "stale provider A")
        self.agents[0]["readiness"] = "unavailable"
        self.win._on_island_inline_prompt(new, "capability revoked before send")
        self.pump(lambda: not self.win._live_hub_workers)
        self.assertFalse(self.actions())

    def test_preflight_removed_row_and_aba_grant_do_not_dispatch(self):
        self.refresh()
        old = self.keys()["same"]
        generation = self.ext.providers.approval_generation("workspace_agent_provider")
        with patch.object(self.ext.providers, "approval_generation", return_value=generation + 2):
            self.win._on_island_inline_prompt(old, "old approval")
            self.pump(lambda: not self.win._live_hub_workers)
            self.assertFalse(self.actions())
        self.refresh()
        self.source_rows.pop(0)
        self.win._on_island_inline_prompt(self.keys()["same"], "removed just before dispatch")
        self.pump(lambda: not self.win._live_hub_workers)
        self.assertFalse(self.actions())

    def test_revoke_during_preflight_then_late_error_never_reaches_replacement(self):
        self.refresh()
        old = self.keys()["same"]
        self.hold_refresh = True
        self.win._on_island_inline_prompt(old, "do not send after revoke")
        self.pump(self.enter_call.is_set)
        self.provider = None
        self.win._refresh_live_hub_agents_async()
        self.release_call.set()
        self.pump(lambda: not self.win._live_hub_workers)
        self.assertEqual(self.actions(), [])
        self.assertEqual(self.snap["history_items"], [])
        self.hold_refresh = False
        self.provider = "acp"
        self.refresh()
        live = self.keys()["same"]
        self.assertNotEqual(old, live)
        self.hold_action = True
        self.receipt = {"source": "core", "available": False, "transport_unavailable": True}
        self.enter_call.clear()
        self.release_call.clear()
        self.win._on_island_inline_prompt(live, "no retry")
        self.pump(self.enter_call.is_set)
        self.win._on_island_inline_prompt(live, "duplicate")
        self.provider = "B"
        self.win._refresh_live_hub_agents_async()
        self.release_call.set()
        self.pump(lambda: not self.win._live_hub_workers)
        self.assertEqual(len(self.actions()), 1)
        self.assertNotEqual(self.snap.get("action_feedback", {}).get("session_key"), live)
        self.assertFalse(any(x["session_key"] == live for x in self.snap["history_items"]))

    def test_ambiguous_receipt_cancel_and_unknown_transport_do_not_claim_completion_or_retry(self):
        self.refresh()
        key = self.keys()["same"]
        for receipt in ({"session_id": "another", "task_id": "wrong"}, {},
                        {"source": "core", "available": False, "transport_unavailable": True}):
            self.receipt = receipt
            self.win._on_island_inline_prompt(key, "explicit retry")
            self.pump(lambda: not self.win._live_hub_workers)
            self.assertEqual(self.snap["action_feedback"]["state"], "unknown")
        self.assertEqual(len(self.actions()), 3)
        self.source_rows[0].update(state="busy", cancellable=True)
        self.refresh()
        self.receipt = {"session_id": "same", "ok": True, "cancelled": False}
        self.win._on_island_agent_session_cancel(key)
        self.pump(lambda: not self.win._live_hub_workers)
        self.assertNotEqual(self.snap["action_feedback"]["state"], "accepted")

    def test_shutdown_retires_delayed_command_and_releases_native_thread_parent(self):
        self.refresh()
        key = self.keys()["same"]
        self.hold_refresh = True
        self.win._on_island_inline_prompt(key, "must never be dispatched after shutdown")
        self.pump(self.enter_call.is_set)
        worker, = self.win._live_hub_workers
        try:
            self.win.shutdown_subsystems()
            self.assertFalse(worker.isRunning() and worker.parent() is self.win)
        finally:
            self.release_call.set()
            self.assertTrue(worker.wait(3000))
        self.app.processEvents()
        self.assertFalse(self.actions())

    def test_history_is_bounded_status_only_with_no_poll_duplicates_and_clears_on_revoke(self):
        self.source_rows[0].update(result_preview="synthetic private result", title="private title")
        self.refresh()
        key = self.keys()["same"]
        before = list(self.snap["history_items"])
        self.refresh()
        self.assertEqual(before, self.snap["history_items"])
        self.source_rows[0].update(task_state="completed")
        self.refresh()
        hist = self.snap["history_items"]
        self.assertTrue(any(h["session_key"] == key and h["status"] == "turn_completed" for h in hist))
        self.assertNotIn("private", repr(hist))
        self.assertNotIn("new-turn", repr(hist))
        self.provider = None
        self.refresh()
        self.assertEqual(self.snap["history_items"], [])
