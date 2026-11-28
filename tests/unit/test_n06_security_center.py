"""Unit tests for N06 Security Center: read-only stores, audit, effective rights & Admin API."""
from __future__ import annotations

import asyncio
import hashlib
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from typing import Any

from mcp.server.auth.provider import AccessToken
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyHttpUrl

from backend.desktop.models import DesktopPolicy, DesktopPolicyStore
from backend.gateway.models import ISOLATION_PER_CLIENT, ISOLATION_SHARED, UpstreamServerProfile, UpstreamToolEntry
from backend.gateway.router import GatewayRouter
from backend.gateway.store import GatewayConfigStore
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_provider import LocalConsentOAuthProvider
from backend.oauth_store import OAuthStore


def _sha256_bytes(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class N06Step1ReadOnlyAndConcurrencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.oauth_db = self.root / "oauth" / "connections.sqlite3"
        self.issuer = "https://n06-unit.example"
        self.resource = f"{self.issuer}/mcp"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_read_only_store_does_not_create_missing_files_or_mutate_bytes(self) -> None:
        missing_db = self.root / "missing" / "connections.sqlite3"
        ro_missing = OAuthStore(missing_db, self.issuer, self.resource, read_only=True)
        ro_exec_missing = ExecutionApprovals(ro_missing, read_only=True)
        self.assertFalse(missing_db.exists())
        self.assertFalse(missing_db.with_suffix(".key").exists())
        self.assertEqual(ro_missing.list_clients(), [])
        self.assertEqual(ro_missing.count_clients(), 0)
        self.assertEqual(ro_missing.client_token_summaries(), {})
        self.assertEqual(ro_exec_missing.profile(), "safe")
        self.assertEqual(ro_exec_missing.list_all_temporary_grants(), [])
        with self.assertRaises(RuntimeError):
            ro_missing.set_emergency_stop(True, "should fail")

        # Now initialize a real DB and record exact file SHA-256 hashes
        rw = OAuthStore(self.oauth_db, self.issuer, self.resource)
        rw.bind_owner("owner-secret-1234")
        rw.save_client(
            OAuthClientInformationFull(
                client_id="c1",
                client_name="Client One",
                client_secret="top-secret-client-secret",
                redirect_uris=[AnyHttpUrl("http://127.0.0.1:9001/cb")],
            )
        )
        rw.mark_approved("c1")
        rw.save_token(
            AccessToken(
                token="raw-access-token-secret",
                client_id="c1",
                scopes=["mcp:read"],
                expires_at=int(time.time()) + 3600,
                resource=self.resource,
            ),
            "access",
            "fam-1",
        )
        rw_exec = ExecutionApprovals(rw, default_profile="allowlist")
        rw_exec.set_client_profile("c1", "allowlist")
        rw_exec.grant_temporary_access("c1", profile="full", ttl_seconds=600, reason="debug")

        db_hash_before = _sha256_bytes(self.oauth_db)
        key_hash_before = _sha256_bytes(self.oauth_db.with_suffix(".key"))

        ro = OAuthStore(self.oauth_db, self.issuer, self.resource, read_only=True)
        ro_exec = ExecutionApprovals(ro, default_profile="allowlist", read_only=True)
        self.assertEqual(len(ro.list_clients()), 1)
        summaries = ro.client_token_summaries()
        self.assertIn("c1", summaries)
        self.assertEqual(summaries["c1"]["active_access_count"], 1)
        self.assertTrue(summaries["c1"]["has_mcp_read"])
        self.assertNotIn("raw-access-token-secret", str(summaries))
        meta = ro.get_client_metadata_safe("c1")
        self.assertEqual(meta["client_name"], "Client One")
        self.assertNotIn("client_secret", meta)
        self.assertNotIn("top-secret-client-secret", str(meta))
        self.assertEqual(ro_exec.profile_for("c1"), "full")
        details = ro_exec.client_profile_details("c1")
        self.assertEqual(details["source"], "temporary_grant")
        self.assertEqual(len(ro_exec.list_all_temporary_grants()), 1)

        self.assertEqual(_sha256_bytes(self.oauth_db), db_hash_before)
        self.assertEqual(_sha256_bytes(self.oauth_db.with_suffix(".key")), key_hash_before)

    def test_corrupt_allowlist_and_temp_grants_fail_closed(self) -> None:
        rw = OAuthStore(self.oauth_db, self.issuer, self.resource)
        rw.save_client(
            OAuthClientInformationFull(
                client_id="c-corrupt",
                client_name="Corrupt Test",
                redirect_uris=[AnyHttpUrl("http://127.0.0.1:9002/cb")],
            )
        )
        rw.mark_approved("c-corrupt")
        ex = ExecutionApprovals(rw, default_profile="allowlist")
        ex.set_policy(windows="whoami", hosts="srv1", ssh_commands="uptime")
        ex.set_client_allowlist("c-corrupt", windows="echo ok", hosts="", ssh_commands="")
        ex.grant_temporary_access("c-corrupt", profile="full", ttl_seconds=600, reason="ok")

        with closing(sqlite3.connect(self.oauth_db)) as db:
            db.execute(
                "UPDATE exec_client_allowlists SET encrypted=? WHERE client_id=?",
                (b"not-valid-fernet", "c-corrupt"),
            )
            db.execute(
                "UPDATE exec_temp_grants SET encrypted=? WHERE client_id=?",
                (b"not-valid-fernet", "c-corrupt"),
            )
            db.commit()

        ro = OAuthStore(self.oauth_db, self.issuer, self.resource, read_only=True)
        ro_ex = ExecutionApprovals(ro, read_only=True)
        cal = ro_ex.client_allowlist("c-corrupt")
        self.assertIsNotNone(cal)
        assert cal is not None
        self.assertTrue(cal.get("corrupt"))
        self.assertEqual(cal["windows"], ())
        self.assertFalse(ro_ex.can_request("c-corrupt", "windows", command="whoami"))
        self.assertEqual(ro_ex.active_temporary_grants("c-corrupt"), [])
        self.assertEqual(ro_ex.profile_for("c-corrupt"), "allowlist")

    def test_concurrent_set_profile_and_set_policy_do_not_clobber(self) -> None:
        rw = OAuthStore(self.oauth_db, self.issuer, self.resource)
        ex = ExecutionApprovals(rw, default_profile="allowlist")
        errors: list[BaseException] = []

        def worker_profile() -> None:
            try:
                for i in range(20):
                    ex.set_profile("full" if i % 2 == 0 else "allowlist")
                ex.set_profile("full")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def worker_policy() -> None:
            try:
                for i in range(20):
                    ex.set_policy(windows=f"whoami\necho v{i}", hosts="srv1", ssh_commands="uptime")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        t1 = threading.Thread(target=worker_profile)
        t2 = threading.Thread(target=worker_policy)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertEqual(errors, [])
        pol = ex.policy()
        self.assertEqual(pol["profile"], "full")
        self.assertIn("echo v19", pol["windows"])

    def test_desktop_policy_store_concurrent_update_and_corrupt_status(self) -> None:
        pol_path = self.root / "desktop" / "policy.json"
        store = DesktopPolicyStore(pol_path)
        store.save(DesktopPolicy(enabled=True, allow_screen_capture=True))

        t1 = threading.Thread(target=lambda: store.update(allow_input_control=True))
        t2 = threading.Thread(target=lambda: store.set_client_override("c1", "view"))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        loaded, is_corrupt, _ = store.load_with_status()
        self.assertFalse(is_corrupt)
        self.assertTrue(loaded.allow_input_control)
        self.assertEqual(loaded.client_overrides.get("c1"), "view")

        pol_path.write_text("{corrupt json", encoding="utf-8")
        bad_pol, bad_corrupt, bad_err = store.load_with_status()
        self.assertTrue(bad_corrupt)
        self.assertTrue(bool(bad_err))
        self.assertFalse(bad_pol.enabled)

    def test_provider_revoke_client_memory_and_gateway_disconnect_client(self) -> None:
        prov = LocalConsentOAuthProvider(
            self.issuer,
            self.resource,
            "owner-secret-1234",
            store_path=self.oauth_db,
        )
        c1 = OAuthClientInformationFull(
            client_id="c1",
            client_name="C1",
            redirect_uris=[AnyHttpUrl("http://127.0.0.1:9001/cb")],
        )
        c2 = OAuthClientInformationFull(
            client_id="c2",
            client_name="C2",
            redirect_uris=[AnyHttpUrl("http://127.0.0.1:9002/cb")],
        )
        prov.store.save_client(c1)
        prov.store.save_client(c2)
        tok1 = prov._issue_tokens("c1", ["mcp:read"], "fam1")
        tok2 = prov._issue_tokens("c2", ["mcp:read"], "fam2")
        prov.store.revoke_client("c1")
        prov.revoke_client_memory("c1")
        self.assertNotIn(
            tok1.access_token,
            [v.token for v in prov.access.values()],
        )
        self.assertIn(
            tok2.access_token,
            [v.token for v in prov.access.values()],
        )

        # Gateway disconnect_client only closes per_client handles for that client
        gw_store = GatewayConfigStore(self.root / "gateway" / "servers.json")
        gw_store.upsert(
            UpstreamServerProfile(
                server_id="gw1",
                name="GW1",
                transport="stdio",
                command="python",
                session_isolation=ISOLATION_PER_CLIENT,
                approved_by_owner=True,
            )
        )
        gw_store.upsert(
            UpstreamServerProfile(
                server_id="gw_shared",
                name="GWShared",
                transport="stdio",
                command="python",
                session_isolation=ISOLATION_SHARED,
                approved_by_owner=True,
            )
        )
        router = GatewayRouter(gw_store)
        closed_calls: list[str] = []

        class _FakeHandle:
            def __init__(self, label: str) -> None:
                self.label = label
                self.session = object()

            async def close(self) -> None:
                closed_calls.append(self.label)

        router._handles[("gw1", "client:c1")] = _FakeHandle("c1")  # type: ignore[assignment]
        router._handles[("gw1", "client:c2")] = _FakeHandle("c2")  # type: ignore[assignment]
        router._handles[("gw_shared", "__shared__")] = _FakeHandle("shared")  # type: ignore[assignment]
        router._catalog["gw1_ping"] = UpstreamToolEntry("gw1_ping", "gw1", "ping", "", {})
        removed = asyncio.run(router.disconnect_client("c1"))
        self.assertEqual(removed, 1)
        self.assertEqual(closed_calls, ["c1"])
        self.assertNotIn(("gw1", "client:c1"), router._handles)
        self.assertIn(("gw1", "client:c2"), router._handles)
        self.assertIn(("gw_shared", "__shared__"), router._handles)


class N06Step2SecurityAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.logs_dir = self.root / "logs"
        self.audit_path = self.logs_dir / "security_events.jsonl"
        self.exec_audit_path = self.logs_dir / "mcp_execution_audit.jsonl"
        self.desktop_audit_path = self.root / "desktop" / "desktop_policy_audit.jsonl"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_secret_canaries_crlf_and_non_whitelisted_metadata_redacted(self) -> None:
        from app.core.redaction import SecretRedactor
        from backend.security_audit import SecurityAuditStore

        red = SecretRedactor(["CANARY-OWNER-TOK-9911"])
        store = SecurityAuditStore(
            self.audit_path,
            redactor=red,
            execution_audit_path=self.exec_audit_path,
            desktop_audit_path=self.desktop_audit_path,
        )
        pem_head = " ".join(("-----BEGIN", "PRIVATE", "KEY-----"))
        pem_tail = " ".join(("-----END", "PRIVATE", "KEY-----"))
        pem = f"{pem_head}\nMIIEvQIBADANBgkqhkiG9w0BAQE=\n{pem_tail}"
        canary_reason = (
            "Auth failed\r\nFAKE: line CANARY-OWNER-TOK-9911 "
            "Authorization: Bearer tok-secret-123456 "
            "https://alice:hunter2@proxy.example/path "
            f"tskey-auth-k99887766 {pem}"
        )
        ev = store.record_event(
            category="auth",
            event="mcp_auth_rejected",
            outcome="denied",
            client_id="c1\r\ninjected",
            actor="client",
            reason=canary_reason,
            details={
                "profile": "allowlist",
                "http_status": 401,
                "secret_dump": "MUST_NOT_PERSIST",
                "command": "cat /etc/shadow",
                "stdout": "secret output",
            },
        )
        raw_disk = self.audit_path.read_text(encoding="utf-8")
        for forbidden in (
            "CANARY-OWNER-TOK-9911",
            "tok-secret-123456",
            "hunter2",
            "tskey-auth-k99887766",
            "MIIEvQIBADANBgkqhkiG9w0BAQE",
            "MUST_NOT_PERSIST",
            "cat /etc/shadow",
            "secret output",
            "\r",
        ):
            self.assertNotIn(forbidden, raw_disk)
            self.assertNotIn(forbidden, str(ev))
        self.assertEqual(len(raw_disk.splitlines()), 1)
        self.assertLessEqual(len(raw_disk.encode("utf-8")), 2048)
        self.assertEqual(ev["details"].get("http_status"), 401)
        self.assertNotIn("secret_dump", ev["details"])

    def test_rotation_bounded_pagination_malformed_rows_missing_and_no_fake_last_seen(self) -> None:
        from app.core.logging_manager import LogConfig, LoggingManager
        from backend.desktop.models import record_desktop_policy_audit
        from backend.execution_audit import ExecutionAudit
        from backend.security_audit import SecurityAuditStore

        store = SecurityAuditStore(
            self.audit_path,
            max_file_bytes=1200,
            max_backups=2,
            execution_audit_path=self.exec_audit_path,
            desktop_audit_path=self.desktop_audit_path,
        )
        # Missing files -> empty results, never synthetic last_seen
        empty_res = store.query_events(limit=20)
        self.assertEqual(empty_res["events"], [])
        self.assertEqual(empty_res["read_errors"], [])
        act_empty = store.summarize_client_activity(["c-missing"])
        self.assertIsNone(act_empty["c-missing"]["last_token_issued_at"])
        self.assertIsNone(act_empty["c-missing"]["last_authenticated_request_at"])

        # Rotation under multiple writes
        for idx in range(30):
            store.record_event(
                category="access",
                event="tool_call_denied",
                outcome="denied",
                client_id=f"c-{idx % 3}",
                actor="client",
                reason=f"Denied iteration {idx} " + ("x" * 120),
                details={"tool_name": "oauth_windows_command"},
            )
        self.assertTrue(self.audit_path.is_file())
        self.assertTrue(self.audit_path.with_name("security_events.jsonl.1").is_file())

        # Append malformed row + execution audit + desktop audit
        with open(self.audit_path, "a", encoding="utf-8") as fh:
            fh.write("{corrupt-json-line\n")
        with ExecutionAudit(self.exec_audit_path) as ea:
            ea.record(
                client_id="c-0",
                kind="windows",
                profile="allowlist",
                event="completed",
                command="whoami",
                exit_code=0,
                duration_ms=12,
            )
        record_desktop_policy_audit(
            self.desktop_audit_path,
            DesktopPolicy(),
            DesktopPolicy(enabled=True, allow_screen_capture=True),
        )

        page1 = store.query_events(limit=5, offset=0)
        self.assertEqual(len(page1["events"]), 5)
        self.assertTrue(page1["has_more"])
        self.assertGreaterEqual(page1["malformed_count"], 1)
        filtered = store.query_events(limit=20, category="execution", client_id="c-0")
        self.assertTrue(any(ev["category"] == "execution" for ev in filtered["events"]))
        self.assertNotIn("whoami", str(filtered))

        # LoggingManager.clear_normal_logs must preserve security_events.jsonl
        lm = LoggingManager(self.logs_dir, config=LogConfig(enabled=True), auto_start=True)
        try:
            lm.clear_normal_logs("all")
            self.assertTrue(self.audit_path.is_file())
        finally:
            lm.shutdown(timeout=2.0)

        # Throttled authenticated activity updates real last_authenticated_request_at
        self.assertTrue(store.record_authenticated_activity("c-1", "server_info", min_interval_s=60.0))
        self.assertFalse(store.record_authenticated_activity("c-1", "server_info", min_interval_s=60.0))
        summary = store.summarize_client_activity(["c-1", "c-never"])
        self.assertIsNotNone(summary["c-1"]["last_authenticated_request_at"])
        self.assertIsNone(summary["c-never"]["last_authenticated_request_at"])


class N06Step3EffectiveRightsAndParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.oauth_db = self.root / "oauth" / "connections.sqlite3"
        self.desktop_path = self.root / "desktop" / "policy.json"
        self.ws_path = self.root / "workspaces" / "workspaces.json"
        self.srv_path = self.root / "servers" / "managed_servers.json"
        self.dev_path = self.root / "remote" / "devices.json"
        self.ext_dir = self.root / "extensions"
        self.gw_path = self.root / "gateway" / "servers.json"
        self.audit_path = self.root / "logs" / "security_events.jsonl"
        self.issuer = "https://n06-eval.example"
        self.resource = f"{self.issuer}/mcp"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _seed_clients_and_resources(self):
        from backend.extensions.models import ExtensionManifest, ExtensionToolSpec, InstalledExtension
        from backend.extensions.store import ExtensionStore
        from backend.remote.models import DevicePermissions, DeviceProfile
        from backend.remote.store import DeviceStore
        from backend.servers.models import ServerProfile
        from backend.servers.store import ServerConfigStore
        from backend.workspaces.models import WorkspacePermissions, WorkspaceProfile
        from backend.workspaces.store import WorkspaceStore

        store = OAuthStore(self.oauth_db, self.issuer, self.resource)
        store.bind_owner("owner-secret-9876")
        for cid, name, approved in (
            ("c-safe", "Safe Client", True),
            ("c-allow", "Allowlist Client", True),
            ("c-full", "Full Client", True),
            ("c-unapproved", "Unapproved Client", False),
            ("c-noscope", "No Scope Client", True),
            ("c-notoken", "No Token Client", True),
        ):
            store.save_client(
                OAuthClientInformationFull(
                    client_id=cid,
                    client_name=name,
                    client_secret="secret-" + cid,
                    redirect_uris=[AnyHttpUrl("http://127.0.0.1:9100/cb")],
                )
            )
            if approved:
                store.mark_approved(cid)

        now = int(time.time())
        for cid, scopes in (
            ("c-safe", ["mcp:read"]),
            ("c-allow", ["mcp:read"]),
            ("c-full", ["mcp:read"]),
            ("c-noscope", ["mcp:other"]),
        ):
            store.save_token(
                AccessToken(
                    token=f"tok-{cid}",
                    client_id=cid,
                    scopes=scopes,
                    expires_at=now + 3600,
                    resource=self.resource,
                ),
                "access",
                f"fam-{cid}",
            )

        ex = ExecutionApprovals(store, default_profile="allowlist")
        ex.set_profile("allowlist")
        ex.set_policy(windows="whoami\necho", hosts="srv1", ssh_commands="uptime")
        ex.set_client_profile("c-safe", "safe")
        ex.set_client_profile("c-allow", "allowlist")
        ex.set_client_profile("c-full", "full")
        ex.set_client_tool_policy("c-allow", denied_tools=["workspace_delete_file"])

        dt_store = DesktopPolicyStore(self.desktop_path)
        dt_store.save(
            DesktopPolicy(
                enabled=True,
                allow_screen_capture=True,
                allow_input_control=False,
                allowed_clients=("c-allow", "c-full"),
            )
        )

        # N04 deny-by-default workspace vs accessible workspace
        ws_store = WorkspaceStore(self.ws_path)
        ws_dir_1 = self.root / "proj1"
        ws_dir_2 = self.root / "proj2"
        ws_dir_1.mkdir()
        ws_dir_2.mkdir()
        ws_store.upsert_workspace(
            WorkspaceProfile(
                workspace_id="ws_open",
                name="Open WS",
                root_path=str(ws_dir_1),
                allow_oauth_clients=True,
                permissions=WorkspacePermissions(read=True, write=True),
            )
        )
        ws_store.upsert_workspace(
            WorkspaceProfile(
                workspace_id="ws_deny",
                name="DenyByDefault WS",
                root_path=str(ws_dir_2),
                allow_oauth_clients=False,
            )
        )

        # N03 workspace_scoped server
        srv_store = ServerConfigStore(self.srv_path)
        srv_store.upsert_profile(
            ServerProfile(
                name="srv_scoped",
                argv=("python.exe", "-V"),
                cwd=str(ws_dir_1),
                min_profile="allowlist",
                workspace_scoped=True,
            )
        )

        # N05 deny-by-default device
        dev_store = DeviceStore(self.dev_path)
        dev_store.upsert(
            DeviceProfile(
                device_id="dev_denied",
                name="New SSH Node",
                host="192.0.2.55",
                allow_oauth_clients=False,
                permissions=DevicePermissions(),
            )
        )

        # Extension
        ext_store = ExtensionStore(self.ext_dir)
        ext_dir_1 = self.ext_dir / "installed" / "demo_ext" / "1.0.0"
        ext_dir_1.mkdir(parents=True)
        (ext_dir_1 / "main.py").write_text("print('ok')\n", encoding="utf-8")
        ext_store.upsert(
            InstalledExtension(
                manifest=ExtensionManifest(
                    id="demo_ext",
                    name="Demo Ext",
                    version="1.0.0",
                    api_version="1.0",
                    entrypoint="main.py",
                    permissions=("read_metrics",),
                    tools=(ExtensionToolSpec(name="ping", permission="read_metrics", read_only=True),),
                ),
                enabled=True,
                granted_permissions=("read_metrics",),
                install_dir=str(ext_dir_1),
            )
        )
        return store, ex, dt_store

    def test_snapshot_read_only_full_matrix_and_tool_registry_parity(self) -> None:
        from backend.security_audit import SecurityAuditStore
        from backend.security_center import SecurityCenterService
        from backend.tool_registry import BASIC_TOOLS, DEFAULT_REGISTRY

        store, ex, dt_store = self._seed_clients_and_resources()
        audit = SecurityAuditStore(self.audit_path)
        svc = SecurityCenterService(
            oauth_store_path=self.oauth_db,
            oauth_url=self.resource,
            default_profile="allowlist",
            desktop_policy_path=self.desktop_path,
            workspaces_path=self.ws_path,
            servers_path=self.srv_path,
            devices_path=self.dev_path,
            extensions_dir=self.ext_dir,
            gateway_path=self.gw_path,
            audit_store=audit,
        )

        db_hash = _sha256_bytes(self.oauth_db)
        snap = svc.build_snapshot(online=True, active_provider="cloudflare_quick")
        self.assertEqual(_sha256_bytes(self.oauth_db), db_hash)
        self.assertEqual(snap["overview"]["mode"], "live")
        self.assertNotIn("owner-secret-9876", str(snap))
        self.assertNotIn("secret-c-allow", str(snap))
        self.assertNotIn("tok-c-allow", str(snap))

        clients_by_id = {c["client_id"]: c for c in snap["clients"]}
        self.assertEqual(clients_by_id["c-safe"]["effective_profile"], "safe")
        self.assertEqual(clients_by_id["c-allow"]["effective_profile"], "allowlist")
        self.assertEqual(clients_by_id["c-full"]["effective_profile"], "full")
        self.assertEqual(clients_by_id["c-unapproved"]["effective_profile"], "safe")

        # Exact parity with DEFAULT_REGISTRY.allowed_tools and authorize_call
        for cid, scopes in (
            ("c-safe", ["mcp:read"]),
            ("c-allow", ["mcp:read"]),
            ("c-full", ["mcp:read"]),
            ("c-unapproved", ["mcp:read"]),
            ("c-noscope", ["mcp:other"]),
        ):
            principal = AccessToken(
                token=f"tok-{cid}",
                client_id=cid,
                scopes=scopes,
                expires_at=int(time.time()) + 3600,
                resource=self.resource,
            )
            real_allowed = DEFAULT_REGISTRY.allowed_tools(
                store, principal, ex, desktop_policy_store=dt_store
            )
            ui_allowed = {
                t["name"]
                for t in clients_by_id[cid]["tools"]
                if t["status"] in ("allowed", "conditional")
            }
            self.assertEqual(ui_allowed, set(real_allowed), f"Parity mismatch for {cid}")
            for tool_name in DEFAULT_REGISTRY.registered_names():
                if tool_name in ui_allowed:
                    DEFAULT_REGISTRY.authorize_call(
                        tool_name, store, principal, ex, desktop_policy_store=dt_store
                    )
                else:
                    with self.assertRaises(PermissionError):
                        DEFAULT_REGISTRY.authorize_call(
                            tool_name, store, principal, ex, desktop_policy_store=dt_store
                        )

        # c-allow has workspace_delete_file explicitly denied and desktop_click denied (control=False)
        allow_tools = {t["name"]: t for t in clients_by_id["c-allow"]["tools"]}
        self.assertEqual(allow_tools["workspace_delete_file"]["status"], "denied")
        self.assertEqual(allow_tools["desktop_screenshot"]["status"], "allowed")
        self.assertEqual(allow_tools["desktop_click"]["status"], "denied")
        self.assertEqual(allow_tools["oauth_windows_command"]["status"], "conditional")
        # Resource ACL honesty: N04 workspace ws_deny & N05 device dev_denied are deny-by-default
        res_acc = clients_by_id["c-allow"]["resource_access"]
        self.assertEqual(res_acc["workspaces"]["total"], 2)
        self.assertEqual(res_acc["workspaces"]["accessible"], 1)
        self.assertEqual(res_acc["workspaces"]["deny_by_default_count"], 1)
        self.assertEqual(res_acc["devices"]["accessible"], 0)
        self.assertEqual(res_acc["devices"]["deny_by_default_count"], 1)

        # c-notoken has no active access token -> tools beyond BASIC_TOOLS are conditional (never falsely unconditional)
        notok_tools = {t["name"]: t for t in clients_by_id["c-notoken"]["tools"]}
        for tname, tinfo in notok_tools.items():
            if tname not in BASIC_TOOLS and tinfo["status"] != "denied":
                self.assertEqual(tinfo["status"], "conditional")
                self.assertIn("no_active_access_token", tinfo["reasons"])

        # Emergency stop forces all clients to safe & only server_info
        store.set_emergency_stop(True, "unit stop")
        snap_stop = svc.build_snapshot(online=False, offline_reason="stopped")
        self.assertEqual(snap_stop["overview"]["mode"], "offline_readonly")
        self.assertTrue(snap_stop["overview"]["emergency_stop"]["active"])
        stop_allow = {
            t["name"]
            for t in {c["client_id"]: c for c in snap_stop["clients"]}["c-full"]["tools"]
            if t["status"] in ("allowed", "conditional")
        }
        self.assertEqual(stop_allow, set(BASIC_TOOLS))

    def test_corrupt_desktop_and_resource_stores_marked_honestly(self) -> None:
        from backend.security_center import SecurityCenterService

        self._seed_clients_and_resources()
        self.desktop_path.write_text("{bad-json", encoding="utf-8")
        self.ws_path.write_text("{bad-json", encoding="utf-8")
        svc = SecurityCenterService(
            oauth_store_path=self.oauth_db,
            oauth_url=self.resource,
            default_profile="allowlist",
            desktop_policy_path=self.desktop_path,
            workspaces_path=self.ws_path,
        )
        snap = svc.build_snapshot(online=False, offline_reason="backend stopped")
        self.assertTrue(snap["overview"]["storage_health"]["desktop_corrupt"])
        self.assertIn("workspaces", snap["overview"]["storage_health"]["resource_errors"])
        codes = {w["code"] for w in snap["warnings"]}
        self.assertIn("storage_corrupt", codes)
        self.assertIn("offline_readonly", codes)


class N06Step4AdminApiAndLiveEnforcementTests(unittest.TestCase):
    """Step 4 TDD tests for Security Center Admin API, 409 conflict, live revoke, and ServiceManager."""

    def test_admin_api_security_routes_security_guards_and_409_conflict(self) -> None:
        from starlette.testclient import TestClient

        from backend.automation.admin_api import SecurityRevisionConflictError, build_admin_app

        seen: list[tuple[str, Any]] = []

        def _snap(cid: str) -> dict[str, Any]:
            return {"policy_revision": "rev-1", "client_filter": cid, "overview": {"mode": "live"}}

        def _events(**kwargs: Any) -> dict[str, Any]:
            seen.append(("events", kwargs))
            return {"events": [], "total_matched": 0, "limit": 50, "offset": 0, "has_more": False}

        def _revoke(cid: str, body: dict[str, Any]) -> dict[str, Any]:
            if body.get("expected_revision") not in (None, "", "rev-1"):
                raise SecurityRevisionConflictError("Stale policy revision")
            seen.append(("revoke", cid))
            return {"revoked": True, "client_id": cid, "policy_revision": "rev-2"}

        def _reset(cid: str, body: dict[str, Any]) -> dict[str, Any]:
            return {"reset": True, "client_id": cid, "body": body}

        def _profile(cid: str, body: dict[str, Any]) -> dict[str, Any]:
            return {"updated": True, "client_id": cid, "profile": body.get("profile")}

        def _issue_grant(cid: str, body: dict[str, Any]) -> dict[str, Any]:
            return {"grant_id": "g-1", "client_id": cid, "profile": body.get("profile")}

        def _del_grant(gid: str, exp_rev: str) -> dict[str, Any]:
            if exp_rev not in ("", "rev-1"):
                raise SecurityRevisionConflictError("Stale policy revision")
            return {"revoked": True, "grant_id": gid}

        def _emg(body: dict[str, Any]) -> dict[str, Any]:
            return {"active": bool(body.get("active"))}

        def _desktop(body: dict[str, Any]) -> dict[str, Any]:
            return {"desktop": body}

        app = build_admin_app(
            admin_tokens={
                "write-tok": frozenset({"admin:read", "admin:write"}),
                "read-tok": frozenset({"admin:read"}),
            },
            snapshot_provider=lambda: {"status": "ok"},
            scheduler_list_provider=list,
            scheduler_trigger_fn=lambda sid: {},
            diagnostics_export_fn=lambda: "{}",
            security_snapshot_fn=_snap,
            security_events_fn=_events,
            security_revoke_client_fn=_revoke,
            security_reset_client_fn=_reset,
            security_set_client_profile_fn=_profile,
            security_issue_temp_grant_fn=_issue_grant,
            security_revoke_temp_grant_fn=_del_grant,
            security_emergency_stop_fn=_emg,
            security_desktop_policy_fn=_desktop,
        )
        tc = TestClient(app, base_url="http://127.0.0.1:8765", client=("127.0.0.1", 50000))
        remote_tc = TestClient(app, base_url="http://127.0.0.1:8765", client=("203.0.113.10", 50000))
        rw_hdr = {"Authorization": "Bearer write-tok"}
        ro_hdr = {"Authorization": "Bearer read-tok"}

        # Loopback / tunnel / auth / scope checks
        self.assertEqual(remote_tc.get("/api/v1/security/snapshot", headers=rw_hdr).status_code, 403)
        self.assertEqual(tc.get("/api/v1/security/snapshot").status_code, 401)
        self.assertEqual(tc.get("/api/v1/security/snapshot", headers={"Authorization": "Bearer oauth-client-tok"}).status_code, 401)
        self.assertEqual(tc.get("/api/v1/security/snapshot", headers={**rw_hdr, "Host": "evil.example"}).status_code, 403)
        self.assertEqual(tc.get("/api/v1/security/snapshot", headers={**rw_hdr, "cf-ray": "abc"}).status_code, 403)
        self.assertEqual(tc.get("/api/v1/security/snapshot", headers={**rw_hdr, "x-forwarded-for": "1.2.3.4"}).status_code, 403)
        self.assertEqual(tc.get("/api/v1/security/snapshot", headers=ro_hdr).status_code, 200)
        self.assertEqual(tc.post("/api/v1/security/clients/c1/revoke", json={}, headers=ro_hdr).status_code, 403)

        # Conflict 409 vs 200 OK
        self.assertEqual(
            tc.post("/api/v1/security/clients/c1/revoke", json={"expected_revision": "stale"}, headers=rw_hdr).status_code,
            409,
        )
        r_rev = tc.post("/api/v1/security/clients/c1/revoke", json={"expected_revision": "rev-1"}, headers=rw_hdr)
        self.assertEqual(r_rev.status_code, 200)
        self.assertTrue(r_rev.json()["revoked"])
        self.assertEqual(
            tc.delete("/api/v1/security/temp-grants/g-1?expected_revision=stale", headers=rw_hdr).status_code,
            409,
        )
        self.assertEqual(
            tc.delete("/api/v1/security/temp-grants/g-1?expected_revision=rev-1", headers=rw_hdr).status_code,
            200,
        )
        self.assertEqual(tc.post("/api/v1/security/emergency-stop", json={"active": True}, headers=rw_hdr).status_code, 200)
        self.assertEqual(tc.post("/api/v1/security/desktop-policy", json={"enabled": True}, headers=rw_hdr).status_code, 200)

    def test_live_server_admin_revoke_emergency_stop_and_service_manager(self) -> None:
        import os
        import subprocess
        import sys

        repo_root = str(Path(__file__).resolve().parents[2])
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["APPDATA"] = tmp
            env["LOCALAPPDATA"] = str(Path(tmp) / "local")
            env["PYTHONPATH"] = repo_root
            env["MCP_SECRET_TOKEN"] = "owner-secret-tok-123"
            env["MCP_ADMIN_TOKEN"] = "admin-secret-tok-123"
            env["MCP_PUBLIC_URL"] = "https://n06-live.example/mcp"
            env["MCP_OAUTH_STORE_PATH"] = str(Path(tmp) / "oauth" / "connections.sqlite3")
            env["MCP_DESKTOP_POLICY_PATH"] = str(Path(tmp) / "desktop" / "policy.json")
            env["MCP_WORKSPACES_CONFIG_PATH"] = str(Path(tmp) / "workspaces" / "workspaces.json")
            env["MCP_MANAGED_SERVERS_PATH"] = str(Path(tmp) / "servers" / "managed_servers.json")
            env["MCP_DEVICES_CONFIG_PATH"] = str(Path(tmp) / "remote" / "devices.json")
            env["MCP_EXTENSIONS_DIR"] = str(Path(tmp) / "extensions")
            env["MCP_GATEWAY_CONFIG_PATH"] = str(Path(tmp) / "gateway" / "servers.json")
            env["MCP_TASKS_DB_PATH"] = str(Path(tmp) / "tasks" / "tasks.sqlite3")
            env["MCP_TASKS_ARTIFACTS_DIR"] = str(Path(tmp) / "tasks" / "artifacts")
            env["MCP_SPOOL_DIR"] = str(Path(tmp) / "tasks" / "spool")
            env["MCP_AUTOMATION_DIR"] = str(Path(tmp) / "automation")
            env["MCP_LOGS_DIR"] = str(Path(tmp) / "logs")
            env["MCP_SECURITY_AUDIT_PATH"] = str(Path(tmp) / "logs" / "security_events.jsonl")
            env["MCP_ENABLE_OAUTH"] = "1"
            env["MCP_ENABLE_ADVANCED"] = "1"
            env["MCP_ENABLE_EXECUTION"] = "1"
            env["MCP_LOGGING_ENABLED"] = "0"
            env["MCP_DEFAULT_ACCESS_PROFILE"] = "allowlist"

            script = r'''
import asyncio
import json
import os
import traceback
from pathlib import Path
try:
    from starlette.testclient import TestClient
    from mcp.server.auth.provider import AccessToken
    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyHttpUrl
    import backend.server as srv
    from backend.automation.scheduler import ScheduleSpec
    from backend.desktop.models import DesktopPolicy
    from backend.gateway.models import ISOLATION_PER_CLIENT, UpstreamServerProfile
    from backend.remote.models import DevicePermissions, DeviceProfile
    from backend.servers.models import ServerProfile
    from backend.tasks.models import TaskSpec
    from backend.tool_permissions import allowed_tools
    from backend.tool_registry import DEFAULT_REGISTRY, DT_SCREENSHOT, EXEC_WINDOWS, RM_SSH_EXECUTE, SERVER_START, WS_RUN_TASK
    from backend.workspaces.models import WorkspacePermissions, WorkspaceProfile

    # 1. Public MCP app must NEVER expose /api/v1/security/* or admin tools
    pub_tc = TestClient(srv.build_app(), base_url="http://127.0.0.1:8000", client=("127.0.0.1", 50000))
    assert pub_tc.get("/api/v1/security/snapshot").status_code in (401, 404)
    assert all(not t.name.startswith("security_") for t in srv.mcp._tool_manager.list_tools())

    # 2. Seed client, desktop policy (with allowed_clients=["c-live"]), task, gateway handle, and schedule
    store = srv.oauth_provider.store
    store.save_client(OAuthClientInformationFull(
        client_id="c-live",
        client_name="Live Client",
        client_secret="sec-live",
        redirect_uris=[AnyHttpUrl("http://127.0.0.1:9999/cb")],
    ))
    store.mark_approved("c-live")
    tok = AccessToken(token="tok-live-123", client_id="c-live", scopes=["mcp:read"], resource=srv.RESOURCE_URL)
    srv.oauth_provider.access[tok.token] = tok
    store.save_token(tok, "access", "fam-live")
    srv.oauth_execution.set_client_profile("c-live", "full")

    srv.DESKTOP_POLICY_STORE.save(DesktopPolicy(
        enabled=True,
        allow_screen_capture=True,
        allow_input_control=False,
        allow_secret_typing=False,
        allowed_clients=("c-live",),
        client_overrides={"c-live": "view"},
    ))
    ws_abs = str(Path(os.environ["APPDATA"]) / "ws_live")
    Path(ws_abs).mkdir(parents=True, exist_ok=True)
    srv.WORKSPACE_STORE.upsert_workspace(WorkspaceProfile(
        workspace_id="ws-live", name="WS", root_path=ws_abs, enabled=True, allow_oauth_clients=True, min_profile="full",
        allowed_clients=("c-live",), permissions=WorkspacePermissions(read=True, execute=True),
    ))
    srv.MANAGED_SERVERS.store.upsert_profile(ServerProfile(
        name="srv-live", argv=("python", "-c", "print(1)"), cwd=ws_abs, enabled=True, min_profile="full", allowed_clients=("c-live",),
    ))
    srv.REMOTE_STORE.upsert(DeviceProfile(
        device_id="dev-live", name="Dev Live", host="10.0.0.5", username="ops", enabled=True, allow_oauth_clients=True,
        min_profile="full", allowed_clients=("c-live",), permissions=DevicePermissions(),
    ))
    srv.GATEWAY_STORE.upsert(UpstreamServerProfile(
        server_id="gw1", name="GW", transport="stdio", command="python", enabled=True, approved_by_owner=True,
        session_isolation=ISOLATION_PER_CLIENT,
    ))
    disconnected = []
    orig_disc = srv.GATEWAY_ROUTER.disconnect_client
    def _spy_disc(cid):
        disconnected.append(cid)
        return orig_disc(cid)
    srv.GATEWAY_ROUTER.disconnect_client = _spy_disc

    rec, _ = srv.TASK_STORE.create_task(
        owner_client_id="c-live", profile="full", title="queued-task",
        spec=TaskSpec(kind="windows", command="whoami"),
    )
    sched_spec = ScheduleSpec.from_dict({
        "schedule_id": "s-live", "name": "Live Sched", "trigger_type": "interval", "interval_seconds": 60,
        "tool_name": EXEC_WINDOWS, "arguments": {"command": "whoami", "shell": "cmd"}, "client_id": "c-live",
    })
    srv.AUTOMATION_SCHEDULER.upsert_schedule(sched_spec, actor_id="c-live", actor_profile="full")
    assert srv._scheduler_permission_check(sched_spec)[0] is True

    adm_tc = TestClient(srv.build_local_admin_app(), base_url="http://127.0.0.1:8765", client=("127.0.0.1", 50000))
    hdr = {"Authorization": f"Bearer {srv.ADMIN_TOKEN}"}

    # Reject client_id="owner" spoof
    assert adm_tc.post("/api/v1/security/clients/owner/revoke", json={}, headers=hdr).status_code in (400, 403)

    # Snapshot & revision check
    snap = adm_tc.get("/api/v1/security/snapshot", headers=hdr).json()
    rev = snap["policy_revision"]
    assert adm_tc.post("/api/v1/security/clients/c-live/profile", json={"profile": "allowlist", "expected_revision": "bad"}, headers=hdr).status_code == 409

    # Emergency stop ON -> blocks tools + scheduler + desktop without removing desktop.enabled
    r_emg = adm_tc.post("/api/v1/security/emergency-stop", json={"active": True, "reason": "panic-test", "expected_revision": rev}, headers=hdr)
    assert r_emg.status_code == 200, r_emg.text
    assert srv.oauth_execution.emergency_stopped() is True
    assert srv.DESKTOP_POLICY_STORE.load().emergency_stop is True
    assert srv._scheduler_permission_check(sched_spec)[0] is False
    try:
        srv._live_client_authorizer("c-live", WS_RUN_TASK)
        raise AssertionError("Expected emergency stop denial")
    except PermissionError:
        pass

    # Clear emergency stop -> desktop enabled remains preserved ONLY if it was already enabled, and when disabled it MUST NOT auto-enable!
    assert srv.TASK_STORE.get_task(rec.task_id).status == "cancelled"
    snap2 = adm_tc.get("/api/v1/security/snapshot", headers=hdr).json()
    r_dt = adm_tc.post("/api/v1/security/desktop-policy", json={"enabled": False, "expected_revision": snap2["policy_revision"]}, headers=hdr)
    assert r_dt.status_code == 200, r_dt.text
    snap3 = adm_tc.get("/api/v1/security/snapshot", headers=hdr).json()
    r_clr = adm_tc.post("/api/v1/security/emergency-stop", json={"active": False, "expected_revision": snap3["policy_revision"]}, headers=hdr)
    assert r_clr.status_code == 200
    assert srv.DESKTOP_POLICY_STORE.load().enabled is False
    assert srv.DESKTOP_POLICY_STORE.load().emergency_stop is False

    # Revoke c-live -> cancels second queued task, disconnects gateway, clears memory tokens, unapproves client, preserves Desktop allowed_clients!
    rec2, _ = srv.TASK_STORE.create_task(
        owner_client_id="c-live", profile="full", title="queued-task-2",
        spec=TaskSpec(kind="windows", command="whoami"),
    )
    disconnected.clear()
    snap4 = adm_tc.get("/api/v1/security/snapshot", headers=hdr).json()
    r_rev = adm_tc.post("/api/v1/security/clients/c-live/revoke", json={"reason": "compromised", "expected_revision": snap4["policy_revision"]}, headers=hdr)
    assert r_rev.status_code == 200, r_rev.text
    rev_data = r_rev.json()
    assert rev_data["cancelled_tasks"] >= 1
    assert disconnected == ["c-live"]
    assert asyncio.run(srv.oauth_provider.load_access_token("tok-live-123")) is None
    assert srv.TASK_STORE.get_task(rec2.task_id).status == "cancelled"
    dt_after = srv.DESKTOP_POLICY_STORE.load()
    assert dt_after.allowed_clients == ("c-live",)
    assert dt_after.client_overrides.get("c-live") is None
    assert srv._scheduler_permission_check(sched_spec)[0] is False

    for tcheck in (EXEC_WINDOWS, SERVER_START, WS_RUN_TASK, RM_SSH_EXECUTE, DT_SCREENSHOT):
        try:
            srv._live_client_authorizer("c-live", tcheck)
            raise AssertionError(f"Expected denial for {tcheck}")
        except PermissionError:
            pass
    assert allowed_tools(store, tok, srv.oauth_execution, DEFAULT_REGISTRY, desktop_policy_store=srv.DESKTOP_POLICY_STORE) == frozenset({"server_info"})

    # Security event recorded without secret leak
    evs = adm_tc.get("/api/v1/security/events?category=revoke", headers=hdr).json()
    assert any(e["event"] == "client_revoked" and e["client_id"] == "c-live" for e in evs["events"])
    print("SERVER_ADMIN_LIVE_OK")
except Exception:
    traceback.print_exc()
    raise
'''
            proc = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
            self.assertIn("SERVER_ADMIN_LIVE_OK", proc.stdout)

    def test_service_manager_passes_audit_path_and_logs_emergency_and_token_events(self) -> None:
        import os
        import subprocess
        import sys

        repo_root = str(Path(__file__).resolve().parents[2])
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            env = os.environ.copy()
            env["APPDATA"] = tmp
            env["LOCALAPPDATA"] = str(Path(tmp) / "local")
            env["PYTHONPATH"] = repo_root
            env["QT_QPA_PLATFORM"] = "offscreen"
            script = r'''
import json
from pathlib import Path
from PyQt6.QtWidgets import QApplication
from app.config import Settings
from app.core.service_manager import ServiceManager
from backend.oauth_store import OAuthStore
from backend.security_audit import SecurityAuditStore

_app = QApplication([])
mgr = ServiceManager(Settings(active_provider="cloudflare_quick"))
env = mgr._server_env()
assert Path(env["MCP_SECURITY_AUDIT_PATH"]) == mgr.security_audit_path()
store = OAuthStore(mgr.oauth_store_path, "http://127.0.0.1:8000", "http://127.0.0.1:8000/mcp")
store.bind_owner(mgr._token)
res = mgr.emergency_stop("manual unit panic")
assert res["reason"] == "manual unit panic"
assert store.emergency_stop_state()["active"] is True
mgr.clear_emergency_stop()
assert store.emergency_stop_state()["active"] is False
mgr.set_token("new-owner-secret-value-456")

audit = SecurityAuditStore(mgr.security_audit_path())
events = audit.query_events(limit=20)["events"]
names = {e["event"] for e in events}
assert {"emergency_stop_triggered", "emergency_stop_cleared", "owner_token_rotated"} <= names, names
assert "new-owner-secret-value-456" not in json.dumps(events)
print("SERVICE_MGR_AUDIT_OK")
'''
            proc = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
            self.assertIn("SERVICE_MGR_AUDIT_OK", proc.stdout)



if __name__ == "__main__":
    unittest.main()
