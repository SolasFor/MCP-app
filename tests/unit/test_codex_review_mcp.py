"""OAuth review access requires two explicit tools and one owner-scoped document."""
from __future__ import annotations

import asyncio
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mcp.server.auth.provider import AccessToken
from mcp.shared.auth import OAuthClientInformationFull
from mcp.types import ListToolsResult, Tool

from backend.codex_review import CodexReviews, Principal, ReviewLease, oauth_principal
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_store import OAuthStore
from backend.tool_permissions import allowed_tools, make_tool_middleware
from backend.tool_registry import CODEX_REVIEW, WS_READ
from backend.workspaces.history import WorkspaceHistory
from backend.workspaces.manager import WorkspaceManager
from backend.workspaces.models import WorkspaceProfile
from backend.workspaces.store import WorkspaceStore
from tests.unit.test_codex_review import Fixture


class OAuthReviews(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        path = Path(td.name).resolve(strict=True)
        self.store = OAuthStore(path / "oauth.sqlite3", "https://test.invalid", "https://test.invalid/mcp")
        self.store.bind_owner("synthetic-owner")
        self.approvals = ExecutionApprovals(self.store)
        self.store.save_client(OAuthClientInformationFull(
            client_id="alice", client_name="Synthetic client",
            redirect_uris=["http://127.0.0.1:41732/callback"],
            token_endpoint_auth_method="none",
        ))
        self.store.mark_approved("alice")
        self.token = AccessToken(token="synthetic-fixture", client_id="alice", scopes=["mcp:read"],
                                 resource=self.store.resource_url, expires_at=int(time.time()) + 600)
        self.store.save_token(self.token, "access", "test-family")
        self.approvals.set_profile("allowlist")
        self.manager = WorkspaceManager(WorkspaceStore(path / "workspaces.json"), WorkspaceHistory(path / "history"))
        self.addCleanup(self.manager.close)
        project = path / "demo"
        project.mkdir()
        (project / "README.md").write_text("Fixture project.", encoding="utf8")
        self.profile = WorkspaceProfile("demo", "Demo", str(project), allowed_clients=("alice",))
        self.manager.store.upsert_workspace(self.profile)
        self.lease = ReviewLease(self.manager)
        self.runner = Fixture()

    def allow(self):
        self.approvals.set_client_tool_policy("alice", allowed_tools_only=[CODEX_REVIEW, WS_READ])
        return oauth_principal(self.approvals, self.token)

    def service(self):
        reviews = CodexReviews(self.manager, self.lease.read, self.runner,
                               live=lambda a: a.live(self.approvals))
        self.addCleanup(reviews.close)
        return reviews

    def test_never_implicitly_granted_even_with_full_access(self):
        for mode in ("safe", "allowlist", "full"):
            self.approvals.set_profile(mode)
            for policy in ([], [CODEX_REVIEW], [WS_READ]):
                self.approvals.set_client_tool_policy("alice", allowed_tools_only=policy)
                self.assertNotIn(CODEX_REVIEW, allowed_tools(self.store, self.token, self.approvals))
                with self.assertRaises(PermissionError):
                    oauth_principal(self.approvals, self.token)
        self.allow()
        self.assertIn(CODEX_REVIEW, allowed_tools(self.store, self.token, self.approvals))
        self.approvals.set_profile("safe")
        self.assertNotIn(CODEX_REVIEW, allowed_tools(self.store, self.token, self.approvals))

    def test_public_tools_list_hides_review_until_two_explicit_rights(self):
        middleware = make_tool_middleware(self.store, self.approvals)
        ctx = SimpleNamespace(method="tools/list", params={})

        async def catalog(_ctx):
            return ListToolsResult(tools=[
                Tool(name=name, input_schema={"type": "object", "properties": {}})
                for name in ("server_info", WS_READ, CODEX_REVIEW)
            ])

        def visible(token):
            with patch("backend.tool_permissions.get_access_token", return_value=token):
                return {tool.name for tool in asyncio.run(middleware(ctx, catalog)).tools}

        for mode in ("safe", "allowlist", "full"):
            self.approvals.set_profile(mode)
            for only in ([], [WS_READ], [CODEX_REVIEW]):
                self.approvals.set_client_tool_policy("alice", allowed_tools_only=only)
                self.assertNotIn(CODEX_REVIEW, visible(self.token))
        self.allow()
        self.assertIn(CODEX_REVIEW, visible(self.token))
        self.assertNotIn(CODEX_REVIEW, visible(self.token.model_copy(update={"scopes": []})))
        self.assertNotIn(CODEX_REVIEW, visible(self.token.model_copy(update={"client_id": "unknown"})))
        self.assertNotIn(CODEX_REVIEW, visible(None))

    def test_lease_one_run_only_same_authenticated_client_no_persisted_result(self):
        actor = self.allow()
        svc = self.service()
        self.assertEqual(svc.call(actor, "demo", "start", brief="setup")["state"], "disabled")
        self.assertFalse(self.lease.directory.exists())
        self.lease.enable(self.profile, self.approvals, "alice", "README.md")
        result = svc.call(actor, "demo", "start", brief="setup")
        self.assertTrue(svc.wait(3))
        self.assertEqual(svc.call(actor, "demo", "result", review_id=result["review_id"])["state"], "completed")
        with self.assertRaises(PermissionError):
            svc.call(replace(actor, session="wrong"), "demo", "result", review_id=result["review_id"])
        self.assertEqual(self.service().call(actor, "demo", "start", brief="setup")["state"], "spent")
        self.assertEqual(len(self.runner.inputs), 1)
        for item in self.lease.directory.rglob("*"):
            if item.is_file():
                for value in (b"synthetic-fixture", b"Fixture project", b"README explains"):
                    self.assertNotIn(value, item.read_bytes())
        self.lease.revoke()
        with self.assertRaises(PermissionError):
            svc.call(actor, "demo", "result", review_id=result["review_id"])

    def test_revocation_and_expired_access_denied(self):
        actor = self.allow()
        self.lease.enable(self.profile, self.approvals, "alice", "README.md")
        svc = self.service()
        receipt = svc.call(actor, "demo", "start", brief="summary")
        self.assertTrue(svc.wait(3))
        self.store.revoke_family("test-family")
        self.assertFalse(actor.live(self.approvals))
        with self.assertRaises(PermissionError):
            svc.call(actor, "demo", "result", review_id=receipt["review_id"])
        with self.assertRaises(PermissionError):
            oauth_principal(self.approvals, self.token)

    def test_exact_resource_profile_client_identity(self):
        actor = self.allow()
        self.assertIsInstance(actor, Principal)
        for other in (
            self.token.model_copy(update={"resource": "https://other.invalid"}),
            self.token.model_copy(update={"scopes": []}),
            self.token.model_copy(update={"client_id": "owner"}),
        ):
            with self.assertRaises(PermissionError):
                oauth_principal(self.approvals, other)
        self.lease.enable(self.profile, self.approvals, "alice", "README.md")
        self.approvals.set_client_tool_policy("alice", denied_tools=[WS_READ])
        self.assertFalse(actor.live(self.approvals))
        with self.assertRaises(PermissionError):
            self.service().call(actor, "demo", "start", brief="consistency")
        self.assertFalse(self.runner.inputs)
