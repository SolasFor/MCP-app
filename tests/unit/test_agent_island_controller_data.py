"""Native Qt controller and fail-closed provider routing; all application data is temporary."""
from __future__ import annotations

import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication
from app.config import Settings
from app.core.logging_manager import LogConfig, configure_logging
from app.core.service_manager import ServiceManager
from app.ui.main_window import MainWindow
from backend.extensions.manager import ExtensionManager


class IslandProviderRoutingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.env = patch.dict(os.environ, {"APPDATA": str(root / "roaming"), "LOCALAPPDATA": str(root / "local")})
        self.env.start()
        configure_logging(base_dir=root / "logs", config=LogConfig(enabled=False, level="WARNING"))
        settings = Settings(island_enabled=True, island_animations_enabled=False, global_palette_hotkey_enabled=False)
        self.manager = ServiceManager(settings)
        self.win = MainWindow(self.manager, settings, tray_available=True)
        self.ext = self.win.extensions_page.manager
        self.provider = "acp"
        self.released = threading.Event()
        self.entered = threading.Event()
        self.ids = ["one", "two", "three", "four"]
        self.fallback = None
        self.calls = []
        self.approved = patch.object(self.ext.providers, "active_provider_id", side_effect=lambda _: self.provider)
        self.approved.start()
        self.rpc = patch.object(self.ext, "call_service_provider", side_effect=self.reply)
        self.rpc.start()

    def tearDown(self):
        self.released.set()
        self.win.allow_close()
        self.win.close()
        self.win.shutdown_subsystems()
        self.manager.stop_all()
        self.rpc.stop()
        self.approved.stop()
        self.env.stop()
        self.app.processEvents()
        self.tmp.cleanup()

    def reply(self, contract, op, args, **kwargs):
        self.calls.append((op, dict(args), kwargs.get("expected_provider_id")))
        if op == "describe_capabilities":
            return {"available": True, "supports_cancel": True, "supports_resume": True, "workspaces": [{"id": "w"}]}
        if op == "list_sessions":
            if self.fallback == "pause":
                self.entered.set()
                self.released.wait(3)
            elif self.fallback:
                return {"source": "core", "available": False, "sessions": [], "fallback_reason": "unavailable",
                        "transport_unavailable": self.fallback == "timeout"}
            return {"available": True, "sessions": [
                {"session_id": key, "agent": "ACP", "state": "busy" if key != "two" else "suspended",
                 "project_id": "w", "cancellable": key != "two", "resumable": key == "two"}
                for key in self.ids
            ]}
        return {"ok": True, "session_id": args["session_id"]}

    def pump(self, predicate):
        deadline = time.monotonic() + 5
        while not predicate() and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.01)
        self.app.processEvents()
        self.assertTrue(predicate(), str(self.calls))

    @property
    def rows(self):
        return self.win.dynamic_island.window._agent_sessions_data

    def key(self, sid):
        return next(r["session_key"] for r in self.rows if r["session_id"] == sid)

    def refresh(self):
        self.win._refresh_live_hub_agents_async()
        self.pump(lambda: not self.win._live_hub_workers)

    def test_collapsed_snapshot_outage_recovery_and_privacy_failure(self):
        self.refresh()
        self.assertEqual([r["session_id"] for r in self.rows], self.ids)
        self.assertTrue(all(not r["nav_page_id"] for r in self.rows))  # no route published
        self.fallback = "timeout"
        self.refresh()
        self.assertEqual([r["status"] for r in self.rows], ["disconnected"] * 4)
        self.win._on_island_agent_session_cancel(self.key("one"))
        self.assertFalse(any(c[0] == "cancel_session" for c in self.calls))
        self.fallback = None
        self.refresh()
        self.assertEqual(self.rows[0]["status"], "running")
        self.fallback = "denial"
        self.refresh()
        self.assertEqual(self.rows, [])

    def test_actions_are_pinned_to_provider_and_selected_session(self):
        self.refresh()
        one, two = self.key("one"), self.key("two")
        with patch.object(self.win, "open_quick_ai_prompt"):
            self.win._on_island_agent_session_cancel("not-present")
            self.win._on_island_agent_session_cancel(two)
            self.win._on_island_agent_session_resume(one)
            self.win._on_island_agent_session_cancel(one)
            self.win._on_island_agent_session_resume(two)
        self.pump(lambda: not self.win._live_hub_workers)
        ops = [c for c in self.calls if c[0] in ("cancel_session", "resume_session")]
        self.assertCountEqual(ops, [("cancel_session", {"session_id": "one"}, "acp"),
                                    ("resume_session", {"session_id": "two"}, "acp")])
        # The registry changed after the row was painted, before another click.
        self.provider = "different"
        self.win._on_island_agent_session_cancel(one)
        self.assertEqual([c for c in self.calls if c[0] in ("cancel_session", "resume_session")], ops)

    def test_refresh_requested_during_old_snapshot_is_replayed_once(self):
        self.refresh()
        original = self.reply
        seen = []
        entered, release = threading.Event(), threading.Event()

        def delayed(contract, op, args, **opts):
            result = original(contract, op, args, **opts)
            if op == "list_sessions":
                seen.append([r["session_id"] for r in result["sessions"]])
                if len(seen) == 1:
                    entered.set()
                    release.wait(3)
            return result

        self.ext.call_service_provider.side_effect = delayed
        self.ids = ["prior"]
        try:
            self.win._refresh_live_hub_agents_async()
            self.pump(entered.is_set)
            self.ids = ["after-disconnect"]
            for _ in range(4):
                self.win._refresh_live_hub_agents_async()
        finally:
            release.set()
        self.pump(lambda: not self.win._live_hub_workers)
        self.assertEqual(seen, [["prior"], ["after-disconnect"]])
        self.assertEqual([r["session_id"] for r in self.rows], ["after-disconnect"])

    def test_delayed_result_cannot_repopulate_revoked_source(self):
        self.fallback = "pause"
        self.win._refresh_live_hub_agents_async()
        self.pump(self.entered.is_set)
        self.provider = None
        self.win._refresh_live_hub_agents_async()
        self.released.set()
        self.pump(lambda: not self.win._live_hub_workers)
        self.assertEqual(self.rows, [])

    def test_dispatching_an_old_row_cannot_send_to_replacement_provider(self):
        with patch.object(self.ext.providers, "active_provider_id", return_value="replacement"), \
             patch.object(self.ext.store, "get", side_effect=AssertionError("wrong provider contacted")) as get:
            result = ExtensionManager.call_service_provider(
                self.ext, "workspace_agent_provider", "cancel_session", {"session_id": "one"},
                expected_provider_id="old",
            )
        self.assertFalse(result["available"])
        get.assert_not_called()

    def test_review_palette_and_open_signal_never_treat_provider_data_as_approval(self):
        island = self.win.dynamic_island
        widget = island.window.approval_queue
        self.assertTrue(widget.initialized)
        self.assertEqual(widget._rows, {})
        self.refresh()  # provider sessions can neither create nor approve a workspace review
        self.assertEqual(widget._rows, {})
        with patch.object(island.window, "focus_approval_queue") as focus, \
             patch.object(self.win.workspaces_page, "open_deferred_review", wraps=self.win.workspaces_page.open_deferred_review) as open_review, \
             patch.object(self.win, "open_from_island") as navigate:
            action = next(a for a in self.win.build_palette_actions() if a.action_id == "hub.review_queue")
            self.assertTrue(action.available)
            action.callback()
            focus.assert_called_once()
            open_review.assert_not_called()
            island.approval_open_requested.emit("invented-hook-token")
            open_review.assert_called_once()
            navigate.assert_not_called()
            self.win.settings.island_categories = ["backend"]
            self.win._publish_island_reviews()
            self.assertIsNone(widget._rows)
            disabled = next(a for a in self.win.build_palette_actions() if a.action_id == "hub.review_queue")
            self.assertFalse(disabled.available)
            action.callback()  # stale palette entry cannot bypass a category change
            island.approval_open_requested.emit("invented-hook-token")
            focus.assert_called_once()
            open_review.assert_called_once()
            navigate.assert_not_called()

    def test_queued_session_cleanup_survives_native_worker_deletion(self):
        import sys

        from PyQt6 import sip
        from PyQt6.QtCore import QCoreApplication, QEvent

        self.refresh()
        self.fallback = "pause"
        self.win._refresh_live_hub_agents_async()
        self.assertTrue(self.entered.wait(3))
        worker, = self.win._live_hub_workers
        self.released.set()
        self.assertTrue(worker.wait(3000))  # finished is now queued, no GUI event has been pumped
        errors = []
        with patch.object(self.win, "_subsystems_shut_down", True), \
             patch.object(sys, "excepthook", side_effect=lambda typ, err, tb: errors.append(type(err).__name__)):
            # Qt parent destruction can delete a finished child before a queued Python callback runs.
            sip.delete(worker)
            QCoreApplication.sendPostedEvents(None, QEvent.Type.MetaCall.value)
        self.assertEqual(errors, [])
        self.assertNotIn(worker, self.win._live_hub_workers)
        self.assertFalse(self.win._agent_query_inflight)
