import time
import unittest

from backend.extensions.providers import (
    ExtensionServiceProviderRegistry, validate_workspace_agent_sessions, validate_workspace_agent_capabilities,
)
from app.ui.agent_session_snapshot import AgentSessionSnapshot, agent_session_counts


class AgentSessionSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = AgentSessionSnapshot()
        self.rows = [
            {"session_id": "one", "agent": "Codex", "workspace_id": "atlas", "status": "busy",
             "last_preview": "SECRET task", "cancellable": True},
            {"session_id": "two", "agent": "Antigravity", "status": "ready", "resumable": True},
        ]

    def test_transport_loss_keeps_rows_but_disables_controls(self):
        self.snapshot.replace("acp", self.rows, "ext:acp:dashboard", lambda text: text.replace("SECRET", "[redacted]"))
        stale = self.snapshot.on_failure("acp")
        self.assertEqual([r["session_id"] for r in stale], ["one", "two"])
        self.assertTrue(all(r["status"] == "disconnected" and not r["cancellable"]
                            and not r["resumable"] and not r["nav_page_id"] for r in stale))
        self.assertEqual(stale[0]["result_preview"], "[redacted] task")
        self.assertEqual(agent_session_counts(stale), (0, 2))
        self.assertEqual(self.snapshot.replace("acp", self.rows, "extensions", str)[0]["status"], "running")

    def test_provider_change_or_successful_empty_does_not_leak_stale_rows(self):
        self.snapshot.replace("acp", self.rows, "extensions", str)
        self.assertEqual(self.snapshot.on_failure("different"), [])
        self.assertEqual(self.snapshot.on_failure("acp"), [])
        self.snapshot.replace("acp", self.rows, "extensions", str)
        self.assertEqual(self.snapshot.replace("acp", [], "extensions", str), [])
        self.assertEqual(self.snapshot.on_failure("acp"), [])

    def test_missing_ids_and_duplicates_are_not_counted(self):
        rows = self.snapshot.replace("acp", [{}, self.rows[0], self.rows[0], self.rows[1]], "extensions", str)
        self.assertEqual(agent_session_counts(rows), (1, 0))
        self.assertEqual(rows[0]["workspace"], "atlas")
        self.assertFalse(rows[1]["cancellable"])

    def test_count_uses_all_rows_and_keeps_verified_attention_distinct(self):
        rows = self.snapshot.replace("acp", [
            *[{"session_id": str(i), "status": "running"} for i in range(4)],
            {"session_id": "error", "status": "failed"},
        ], "extensions", str)
        self.assertEqual(agent_session_counts(rows), (4, 1))


class SessionContractTests(unittest.TestCase):
    def test_malformed_flags_and_missing_state_never_invent_state_or_actions(self):
        item = validate_workspace_agent_sessions({"sessions": [{
            "session_id": "s", "cancellable": "false", "resumable": "1",
        }]})["sessions"][0]
        self.assertEqual("unknown", item["state"])
        self.assertIs(item["cancellable"], False)
        self.assertIs(item["resumable"], False)
        caps = validate_workspace_agent_capabilities({"agents": [], "supports_cancel": "false",
                                                     "supports_resume": "yes"})
        self.assertFalse(caps["supports_cancel"] or caps["supports_resume"])

    def test_fallback_classifies_transport_only_for_timeouts_and_connection_loss(self):
        registry = ExtensionServiceProviderRegistry()
        from unittest.mock import patch
        with patch.object(registry, "active_provider_id", return_value="example"):
            for error in (TimeoutError(), ConnectionError(), PermissionError(), ValueError(), RuntimeError()):
                with self.subTest(error=type(error).__name__):
                    def fail(*args, failure=error):
                        raise failure
                    result = registry.call_with_fallback("workspace_agent_provider", "list_sessions",
                                                         {}, invoker=fail)
                    self.assertEqual(isinstance(error, (TimeoutError, ConnectionError)),
                                     result.get("transport_unavailable"))

    def test_snapshot_uses_provider_contract_fields_and_caps(self):
        snap = AgentSessionSnapshot()
        rows = snap.replace("acp", [
            {"session_id": "a", "project_id": "p", "state": "ready", "task_state": "running",
             "cancellable": True, "result_preview": "token secret!"},
            {"session_id": "b", "state": "suspended", "task_state": "completed", "resumable": True},
            {"session_id": "c", "state": "mystery", "model": "guess", "prompt": "raw"},
            {"session_id": "d", "state": "disconnected", "task_state": "completed", "resumable": True},
        ], "ext:acp:dashboard", lambda s: s.replace("secret", "***"), supports_cancel=False)
        self.assertEqual([r["status"] for r in rows], ["running", "suspended", "unknown", "disconnected"])
        self.assertEqual(rows[0]["project"], "p")
        self.assertEqual(rows[0]["result_preview"], "token ***!")
        self.assertEqual((rows[0]["cancellable"], rows[3]["nav_page_id"], rows[3]["resumable"]), (False, "", False))
        self.assertNotIn("raw", str(rows))
        self.assertNotIn("guess", str(rows))
        self.assertEqual(snap.action_row("acp", "a", "cancellable"), None)
        self.assertEqual(snap.action_row("different", "b", "resumable"), None)

    def test_hook_results_are_observations_not_completed_sessions(self):
        from app.ui.agent_session_snapshot import external_session_rows
        from app.ui.live_hub_model import LiveHubFeedItem
        def ev(eid, source, state, age=0):
            return LiveHubFeedItem(item_id=eid, event_id=eid, category="agents", severity="info",
                                   state=state, source=source, title="Codex", summary="Turn completed",
                                   timestamp=time.time() - age)
        rows = external_session_rows([
            ev("agent:codex:one", "codex", "completed"),
            ev("agent:claude_code:two", "claude_code", "awaiting_confirmation"),
            ev("agent:codex:spoof", "ext:third_party", "agent_working"),
            ev("agent:claude_code:quiet", "claude_code", "agent_working", age=86400),
            ev("agent:codex:default", "codex", "completed"),
        ], "en")
        self.assertEqual([r["status"] for r in rows], ["observed", "awaiting_confirmation", "observed"])
        self.assertEqual(rows[0]["last_event"], "Turn completed")
        self.assertTrue(all(not r["nav_page_id"] and not r["cancellable"] and not r["resumable"] for r in rows))
        self.assertEqual(agent_session_counts(rows), (0, 1))
