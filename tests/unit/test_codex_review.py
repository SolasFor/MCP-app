"""A project review is a short-lived scoped receipt, never a general Codex session."""
from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from threading import Event
from unittest.mock import patch

from app.core.redaction import SecretRedactor
from backend.codex_review import (
    LOCAL,
    CodexReviews,
    Grant,
    Principal,
    ReviewError,
    decode_turn,
)
from backend.workspaces.history import WorkspaceHistory
from backend.workspaces.manager import WorkspaceManager
from backend.workspaces.models import WorkspacePermissions, WorkspaceProfile
from backend.workspaces.store import WorkspaceStore


def events(text="README explains installation."):
    return [
        {"type": "thread.started", "thread_id": "test-thread"},
        {"type": "turn.started"},
        {"type": "item.completed", "item": {"type": "agent_message", "text": text}},
        {"type": "turn.completed"},
    ]


def wire(rows):
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


class Fixture:
    def __init__(self):
        self.inputs = []
        self.entered = Event()
        self.release = Event()
        self.release.set()
        self.out = wire(events())
        self.code = 0

    def readiness(self):
        return "ready"

    def run(self, payload, stop):
        self.inputs.append(json.loads(payload))
        self.stop = stop
        self.entered.set()
        if not self.release.wait(3):
            raise TimeoutError
        return self.code, self.out


class ReviewTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        path = Path(td.name)
        project = path / "project"
        project.mkdir()
        (project / "README.md").write_text("Install with the package manager.\nnot-for-output", encoding="utf8")
        (project / "other.txt").write_text("do-not-forward", encoding="utf8")
        self.store = WorkspaceStore(path / "workspaces.json")
        self.manager = WorkspaceManager(
            self.store,
            WorkspaceHistory(path / "history"),
            redactor=SecretRedactor(["not-for-output"]),
        )
        self.addCleanup(self.manager.close)
        self.prof = WorkspaceProfile("docs", "Docs", str(project), allowed_clients=("alice", "bob"))
        self.store.upsert_workspace(self.prof)
        self.actor = Principal("alice", "https://a", "https://a/mcp", "allowlist", "session-a")
        self.now = 1000.0
        self.runner = Fixture()
        self.grant = Grant.bind(self.prof, self.actor, "README.md", expires=1100)
        self.service = self.make_service()

    def make_service(self):
        svc = CodexReviews(self.manager, lambda _: self.grant, self.runner, clock=lambda: self.now)
        self.addCleanup(svc.close)
        self.addCleanup(self.runner.release.set)
        return svc

    def start(self, actor=None, brief="setup"):
        return self.service.call(actor or self.actor, "docs", "start", brief=brief)

    def inspect(self, receipt, actor=None, operation="result", workspace="docs"):
        return self.service.call(actor or self.actor, workspace, operation, review_id=receipt["review_id"])

    def wait(self):
        self.assertTrue(self.service.wait(3))

    def test_disabled_unsupported_and_offline_never_access_documents(self):
        with patch.object(self.manager, "read_file", side_effect=AssertionError):
            self.assertEqual(CodexReviews(self.manager).call(LOCAL, "docs", "start", brief="setup")["state"], "disabled")
            svc = CodexReviews(self.manager, lambda _: self.grant, clock=lambda: self.now)
            self.assertEqual(svc.call(self.actor, "docs", "start", brief="setup")["state"], "unsupported")
            self.runner.readiness = lambda: "offline"
            self.assertEqual(self.start()["state"], "offline")
            self.runner.readiness = lambda: "missing"
            self.assertEqual(self.start()["state"], "missing")
        self.assertFalse(self.runner.inputs)

    def test_only_explicit_workspace_document_and_terminal_receipt(self):
        before = self.store.path.read_bytes()
        self.runner.out = wire(events("Useful answer not-for-output"))
        receipt = self.start()
        self.assertEqual(receipt["state"], "accepted")
        self.wait()
        self.assertNotIn("answer", self.inspect(receipt, operation="status"))
        result = self.inspect(receipt)
        self.assertEqual(result["state"], "completed")
        self.assertIn("Useful answer", result["answer"])
        self.assertNotIn("not-for-output", result["answer"])
        self.assertEqual(len(self.runner.inputs), 1)
        payload = self.runner.inputs[0]
        self.assertEqual(payload["document"], "README.md")
        self.assertIn("Install with the package manager.", payload["content"])
        for word in ("do-not-forward", "not-for-output", self.prof.root_path, "alice", "session-a"):
            self.assertNotIn(word, str(payload))
            self.assertNotIn(word, str(result))
        self.assertEqual(self.store.path.read_bytes(), before)

    def test_brief_is_a_closed_choice_no_path_or_raw_command(self):
        for brief in ("", "../docs", "my own instructions", "setup\n", "x" * 10000, ["setup"]):
            with self.subTest(brief=brief), self.assertRaises(ReviewError):
                self.start(brief=brief)
        for operation in ("resume", "cancel", "run", "history"):
            with self.assertRaises(ReviewError):
                self.service.call(self.actor, "docs", operation)
        with self.assertRaises(ReviewError):
            self.service.call(self.actor, "docs", "start", brief="setup", review_id="old")
        with self.assertRaises(ReviewError):
            Grant.bind(self.prof, LOCAL, "../outside", expires=1100)
        self.assertFalse(self.runner.inputs)

    def test_exact_principal_workspace_and_session_no_replay(self):
        receipt = self.start()
        self.wait()
        for actor in (LOCAL, replace(self.actor, client_id="bob"), replace(self.actor, issuer="elsewhere"),
                      replace(self.actor, resource="other"), replace(self.actor, profile="full"),
                      replace(self.actor, session="session-b")):
            with self.assertRaises(PermissionError):
                self.inspect(receipt, actor)
        with self.assertRaises(PermissionError):
            self.inspect(receipt, workspace="other")
        with self.assertRaises(PermissionError):
            self.inspect({"review_id": "f" * 32})
        self.assertEqual(self.inspect(receipt)["state"], "completed")
        self.now += 101
        with self.assertRaises(PermissionError):
            self.inspect(receipt)

    def test_missing_allowlist_owner_alias_and_read_denied_even_if_bound(self):
        for profile in (
            replace(self.prof, enabled=False), replace(self.prof, allowed_clients=()),
            replace(self.prof, permissions=WorkspacePermissions(read=False)),
            replace(self.prof, allow_oauth_clients=False), replace(self.prof, min_profile="full"),
        ):
            self.store.upsert_workspace(profile)
            self.grant = Grant.bind(profile, self.actor, "README.md", expires=1100)
            with self.assertRaises(PermissionError):
                self.start()
        for bad in ("owner", "", " OWNER "):
            with self.assertRaises(PermissionError):
                Grant.bind(self.prof, replace(self.actor, client_id=bad), "README.md", expires=1100)
        self.assertFalse(self.runner.inputs)

    def test_single_run_revocation_no_queue_no_late_result(self):
        self.runner.release.clear()
        receipt = self.start()
        self.assertTrue(self.runner.entered.wait(2))
        self.assertEqual(self.start()["state"], "busy")
        self.assertEqual(self.inspect(receipt)["state"], "running")
        self.grant = None
        with self.assertRaises(PermissionError):
            self.inspect(receipt)
        self.assertTrue(self.runner.stop.is_set())
        self.runner.release.set()
        self.wait()
        self.assertEqual(len(self.runner.inputs), 1)
        with self.assertRaises(PermissionError):
            self.inspect(receipt)

    def test_retarget_and_workspace_revocation_invalidate_results(self):
        receipt = self.start()
        self.wait()
        self.store.upsert_workspace(replace(self.prof, root_path=str(self.store.path.parent)))
        with self.assertRaises(PermissionError):
            self.inspect(receipt)
        self.store.upsert_workspace(self.prof)
        with self.assertRaises(PermissionError):
            self.inspect(receipt)

    def test_timeout_and_bad_output_never_imply_success(self):
        self.runner.release.clear()
        receipt = self.start()
        self.assertTrue(self.runner.entered.wait(2))
        self.now += 61
        self.assertEqual(self.inspect(receipt)["state"], "timeout")
        self.assertTrue(self.runner.stop.is_set())
        self.runner.release.set()
        self.wait()
        self.assertNotIn("answer", self.inspect(receipt))
        self.runner.code = 1
        receipt = self.start()
        self.wait()
        self.assertEqual(self.inspect(receipt)["state"], "failed")
        self.runner.code = 0
        self.runner.out = b"not JSON"
        receipt = self.start()
        self.wait()
        self.assertEqual(self.inspect(receipt)["state"], "failed")

    def test_terminal_response_forgotten_at_expiry_without_another_poll(self):
        with patch("backend.codex_review.RECEIPT_SECONDS", 1.0):
            receipt = self.start()
            self.wait()
            self.assertEqual(self.inspect(receipt)["state"], "completed")
            current = self.service._job
            self.assertTrue(current.stop.wait(5))
            with self.assertRaises(PermissionError):
                self.inspect(receipt)
            self.assertEqual(current.answer, "")

    def test_content_limit_and_shutdown_erase_inflight_request(self):
        document = Path(self.prof.root_path) / "README.md"
        document.write_text("я" * 18000, encoding="utf8")
        self.runner.release.clear()
        receipt = self.start()
        self.assertTrue(self.runner.entered.wait(2))
        self.assertTrue(self.inspect(receipt)["truncated"])
        self.assertLessEqual(len(self.runner.inputs[0]["content"].encode("utf8")), 16384)
        self.service.close()
        self.assertTrue(self.runner.stop.is_set())
        self.runner.release.set()
        self.wait()
        with self.assertRaises(PermissionError):
            self.inspect(receipt)

    def test_only_one_complete_unambiguous_agent_turn_is_accepted(self):
        self.assertEqual(decode_turn(wire(events())), "README explains installation.")
        for rows in (events()[:-1], events() + events(), events(""), events("x" * 9000),
                     [{"type": "turn.completed"}], events() + [{"type": "error"}],
                     events()[:2] + [{"type": "item.completed", "item": {"type": "command_execution"}}] + events()[2:]):
            with self.assertRaises(ReviewError):
                decode_turn(wire(rows))
        with self.assertRaises(ReviewError):
            decode_turn(b" " * 100000 + wire(events()))
