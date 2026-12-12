"""No-UI scope/capacity tests for the owner-local journal and registry grant epochs."""
from types import SimpleNamespace
import unittest

from app.ui.agent_session_snapshot import AgentSessionSnapshot
from app.ui.island_session_journal import IslandSessionJournal, reply_state
from backend.extensions.providers import ExtensionServiceProviderRegistry


class IslandScopeTests(unittest.TestCase):
    def setUp(self):
        self.j = IslandSessionJournal()

    @staticmethod
    def row(state, **kwargs):
        return dict({"session_id": "agent:codex:same", "agent_name": "codex", "project": "demo",
                     "status": state, "can_send": True, "cancellable": True, "resumable": True,
                     "title": "private title", "last_event": "private text"}, **kwargs)

    def test_duplicate_provider_and_hook_ids_are_distinct_with_no_hook_action_under_any_flag(self):
        p, ext = self.j.project("A", 1, [self.row("ready", source_kind="hook")],
                                [self.row("running", source_kind="provider", observed_at=123.0)])
        self.assertEqual((p["source_kind"], ext["source_kind"]), ("provider", "hook"))
        self.assertNotEqual(p["session_key"], ext["session_key"])
        for op in ("send_prompt", "cancel_session", "resume_session"):
            self.assertIsNone(self.j.begin(ext["session_key"], op, "A", 1))
        self.assertIsNotNone(self.j.begin(p["session_key"], "send_prompt", "A", 1))
        self.assertFalse(ext["can_send"] or ext["cancellable"] or ext["resumable"])
        self.assertNotIn("private", repr(self.j.history()))

    def test_disconnection_retires_already_armed_dispatch_without_waiting_for_recovery(self):
        r, = self.j.project("p", 1, [self.row("ready")], [])
        old = self.j.begin(r["session_key"], "send_prompt", "p", 1)
        self.j.project("p", 1, [self.row("disconnected", can_send=False)], [])
        self.assertTrue(old.retired.is_set())
        self.j.finish(old, "send_prompt", "accepted")
        self.assertNotIn("send_accepted", [e["status"] for e in self.j.history()])

    def test_async_cancel_receipt_is_acceptance_not_a_completed_cancellation(self):
        receipt = {"session_id": "mine", "ok": True, "accepted": True, "cancelled": False, "state": "cancelling"}
        self.assertEqual(reply_state("cancel_session", "mine", receipt), "accepted")
        self.assertEqual(reply_state("cancel_session", "other", receipt), "unknown")
        for update in ({"accepted": False}, {"accepted": 1}, {"ok": 1}, {"state": "cancelled"}, {"state": ""},
                       {"state": "terminating"}, {"cancelled": "false"}):
            with self.subTest(update=update):
                self.assertNotEqual(reply_state("cancel_session", "mine", dict(receipt, **update)), "accepted")
        self.assertEqual(reply_state("cancel_session", "mine", {"session_id": "mine", "ok": True, "cancelled": False}),
                         "unavailable")
        self.assertEqual(reply_state("cancel_session", "mine", {"session_id": "mine", "ok": True, "cancelled": True}),
                         "accepted")  # old affirmative provider acknowledgement remains valid
        h, = self.j.project("p", 1, [self.row("running")], [])
        handle = self.j.begin(h["session_key"], "cancel_session", "p", 1)
        self.j.finish(handle, "cancel_session", reply_state("cancel_session", "mine", receipt))
        self.assertIn("cancel_accepted", [e["status"] for e in self.j.history()])
        self.assertNotIn("cancelled", [e["status"] for e in self.j.history()])

    def test_private_command_failures_do_not_retain_exception_echoing_the_input(self):
        from unittest.mock import patch
        g = ExtensionServiceProviderRegistry()
        def bad(*_args):
            raise RuntimeError("synthetic private input echoed by untrusted provider")
        with patch.object(g, "active_provider_id", return_value="p"):
            result = g.call_with_fallback("workspace_agent_provider", "send_prompt", {}, invoker=bad,
                                          private_errors=True)
        self.assertNotIn("synthetic private input", repr(result))
        self.assertNotIn("synthetic private input", g.last_error("workspace_agent_provider"))
        self.assertFalse(result["available"])

    def test_hook_metadata_aging_without_a_new_event_does_not_add_history(self):
        self.j.project("", 0, [], [self.row("running", observed_at=10.0)])
        before = self.j.history()
        self.j.project("", 0, [], [self.row("observed", observed_at=10.0)])
        self.assertEqual(self.j.history(), before)
        self.j.project("", 0, [], [self.row("observed", observed_at=30.0)])
        self.assertEqual(len(self.j.history()), 2)

    def test_successful_empty_reappearance_disconnect_and_project_reuse_retire_old_actions(self):
        k, = self.j.project("A", 1, [self.row("ready")], [])
        old = self.j.begin(k["session_key"], "send_prompt", "A", 1)
        self.j.project("A", 1, [], [])
        self.assertTrue(old.retired.is_set())
        returning, = self.j.project("A", 1, [self.row("ready")], [])
        self.assertNotEqual(k["session_key"], returning["session_key"])
        self.j.finish(old, "send_prompt", "accepted")
        self.assertNotIn("send_accepted", [e["status"] for e in self.j.history()])
        self.j.project("A", 1, [self.row("disconnected", can_send=False)], [])
        reconnected, = self.j.project("A", 1, [self.row("ready")], [])
        self.assertNotEqual(reconnected["session_key"], returning["session_key"])
        replaced, = self.j.project("A", 1, [self.row("ready", project="another")], [])
        self.assertNotEqual(replaced["session_key"], reconnected["session_key"])

    def test_status_history_bounded_coalesced_and_grant_epoch_flush_preserves_only_native_hooks(self):
        for n in range(self.j.LIMIT + 20):
            self.j.project("p", 5, [self.row("running" if n % 2 else "ready")], [])
        self.assertEqual(len(self.j.history()), self.j.LIMIT)
        new = self.j.history()
        self.assertEqual(len({x["event_id"] for x in new}), self.j.LIMIT)
        self.assertTrue(all(x["occurred_at"] > 0 for x in new))
        self.assertNotIn("private", repr(new))
        self.j.project("p", 5, [], [self.row("observed", observed_at=99.0)])
        self.j.project("p", 6, [], [self.row("observed", observed_at=99.0)])
        self.assertEqual([(x["source_label"], x["occurred_at"]) for x in self.j.history()], [("Codex", 99.0)])
        self.j.clear()
        self.assertEqual(self.j.history(), [])

    def test_duplicate_rows_in_same_authoritative_source_are_display_only(self):
        snap = AgentSessionSnapshot()
        raw = {"session_id": "same", "state": "ready", "agent": "codex", "resumable": True}
        r, = snap.replace("p", [raw, raw], "route", str, ready_agents=frozenset({"codex"}))
        self.assertFalse(r["resumable"] or r["can_send"])

    def test_same_grant_repeated_sync_is_stable_but_reapproval_or_package_replacement_increments(self):
        contract = "workspace_agent_provider"
        g = ExtensionServiceProviderRegistry()
        ext = SimpleNamespace(enabled=True, granted_permissions=(), package_sha256="one",
                              approved_service_providers=(contract,), manifest=SimpleNamespace(
                                  id="example", name="Example", version="1.0", permissions=(),
                                  service_providers=({"contract": contract, "required_permissions": []},)))
        self.assertEqual(g.approval_generation(contract), 0)
        g.sync([ext])
        self.assertEqual(g.active_provider_id(contract), "example")
        first = g.approval_generation(contract)
        self.assertGreater(first, 0)
        g.sync([ext])
        self.assertEqual(g.approval_generation(contract), first)
        ext.approved_service_providers = ()
        g.sync([ext])
        ext.approved_service_providers = (contract,)
        g.sync([ext])
        self.assertGreater(g.approval_generation(contract), first + 1)
        epoch = g.approval_generation(contract)
        ext.package_sha256 = "two"
        g.sync([ext])
        self.assertGreater(g.approval_generation(contract), epoch)
