"""N07 provider ownership and issuer isolation regressions; no real providers or credentials."""
from __future__ import annotations

from contextlib import closing
import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp.shared.auth import OAuthClientInformationFull
from mcp.server.auth.provider import AccessToken

from app.core.secret_store import SecretStore
from app.core.tunnels import ConnectionManager, TailscaleFunnelProvider
from backend.oauth_provider import LocalConsentOAuthProvider
from backend.oauth_store import OAuthStore


class N07ProviderSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_quick_new_origin_preserves_other_issuers_but_cannot_use_their_tokens(self):
        path = self.root / "oauth.sqlite3"
        owner = "n07-test-owner-not-real"
        old = OAuthStore(path, "https://old.trycloudflare.com", "https://old.trycloudflare.com/mcp")
        old.bind_owner(owner)
        old.save_client(OAuthClientInformationFull(client_id="old-client", client_name="Old", redirect_uris=["http://localhost/cb"]))
        old.mark_approved("old-client")
        old.save_token(AccessToken(token="n07-old-token-canary", client_id="old-client", scopes=["mcp:read"],
                                  expires_at=int(time.time()) + 3600, resource=old.resource_url), "access", "old-family")
        def rows():
            with closing(sqlite3.connect(path)) as db:
                return {table: db.execute(f"SELECT * FROM {table} WHERE issuer=?", (old.issuer,)).fetchall()
                        for table in ("clients", "tokens", "meta")}
        before = rows()
        kwargs = dict(issuer=old.issuer, resource_url=old.resource_url, owner_secret=owner, store_path=path)
        LocalConsentOAuthProvider(**kwargs)
        self.assertEqual(rows(), before)
        new = LocalConsentOAuthProvider(issuer="https://new.trycloudflare.com", resource_url="https://new.trycloudflare.com/mcp",
                                        owner_secret=owner, store_path=path)
        self.assertEqual(rows(), before)
        self.assertIsNone(new.store.get_client("old-client"))
        self.assertIsNone(new.store.get_token("n07-old-token-canary", "access"))
        self.assertIsNotNone(old.get_token("n07-old-token-canary", "access"))

    def test_named_restart_preserves_ciphertext_owner_and_permissions(self):
        path = self.root / "named.sqlite3"
        owner = "n07-named-owner-not-real"
        store = OAuthStore(path, "https://approved.example.com", "https://approved.example.com/mcp")
        store.bind_owner(owner)
        store.save_client(OAuthClientInformationFull(client_id="approved-client", redirect_uris=["http://localhost/cb"]))
        store.mark_approved("approved-client")
        from backend.oauth_execution import ExecutionApprovals
        execution = ExecutionApprovals(store)
        execution.set_client_profile("approved-client", "allowlist")
        before = path.read_bytes()
        LocalConsentOAuthProvider(issuer=store.issuer, resource_url=store.resource_url, owner_secret=owner, store_path=path)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(execution.profile_for("approved-client"), "allowlist")

    def test_tailscale_foreign_identical_port_is_never_adopted_or_removed(self):
        manager = ConnectionManager(self.root, SecretStore(self.root / "secrets"))
        ts = manager.get("tailscale_funnel")
        self.assertIsInstance(ts, TailscaleFunnelProvider)
        config = {"Web": {"demo.tailnet.ts.net:443": {"Handlers": {"/mcp": {"Proxy": "http://127.0.0.1:8000/foreign"}}}}}
        status = {"BackendState": "Running", "Self": {"DNSName": "demo.tailnet.ts.net."}}
        calls = []
        def cli(cmd, **kwargs):
            calls.append(cmd)
            return 0, json.dumps(status if cmd[1] == "status" else config), ""
        with patch("app.core.tunnels.tailscale._find_tailscale", return_value="tailscale"), patch(
                "app.core.tunnels.tailscale.run_cli_capture", side_effect=cli):
            self.assertFalse(ts.start(local_host="127.0.0.1", local_port=8000, mcp_path="/mcp")[0])
            self.assertTrue(ts.stop()[0])
        self.assertFalse(any("--bg" in cmd or "off" in cmd for cmd in calls))

    def test_tailscale_stale_owned_record_cannot_delete_replacement_route(self):
        manager = ConnectionManager(self.root)
        ts = manager.get("tailscale_funnel")
        manager.ownership.record_route("tailscale_funnel", {"host_key": "demo.tailnet.ts.net:443", "https_port": 443,
            "mcp_path": "/mcp", "proxy_target": "http://127.0.0.1:8000/mcp", "public_url": "https://demo.tailnet.ts.net/mcp"})
        with patch("app.core.tunnels.tailscale._find_tailscale", return_value="tailscale"), patch.object(
                ts, "_query_status_json", return_value=({"BackendState": "Running"}, "")), patch.object(
                ts, "_query_funnel_json", return_value=({"Web": {"demo.tailnet.ts.net:443": {
                    "Handlers": {"/mcp": {"Proxy": "http://127.0.0.1:8000/foreign"}}}}}, "")), patch(
                "app.core.tunnels.tailscale.run_cli_capture") as cli:
            self.assertEqual(ts.stop(), (False, "foreign_route"))
            cli.assert_not_called()
            self.assertEqual(ts.check_owned_route(), (False, "foreign_route"))
        self.assertIsNotNone(manager.ownership.get_route("tailscale_funnel"))


if __name__ == "__main__":
    unittest.main()
