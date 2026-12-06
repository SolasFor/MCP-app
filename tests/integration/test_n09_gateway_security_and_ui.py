"""Integration tests for Stage N09 MCP Gateway: protocol compat, live revoke, STDIO isolation, and GUI."""
from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import asyncio
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import uvicorn
from mcp.server import MCPServer
from mcp.server.auth.provider import AccessToken
from mcp.server.lowlevel import Server as LowLevelMCPServer
from mcp.server.sse import SseServerTransport
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from mcp.types import (
    EmbeddedResource,
    ListToolsResult,
    ResourceLink,
    TextResourceContents,
    Tool,
)
from pydantic import AnyUrl
from PyQt6.QtWidgets import QApplication
from starlette.applications import Starlette
from starlette.responses import Response
from starlette.routing import Mount, Route

from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from app.ui import theme
from app.ui.components.silent_dialog import SilentMessageBox
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.gateway_add_wizard import AddMcpServerWizard, GatewayManualForm
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from app.ui.pages.gateway_page import (
    _ACTIVE_GATEWAY_WORKERS,
    GatewayClientAccessDialog,
    GatewayPage,
    GatewayServerDialog,
)
from backend.gateway.client_configs import parse_config_text
from backend.gateway.discovery import SecretStoreOAuthTokenStorage
from backend.gateway.models import (
    AUTH_BEARER,
    ISOLATION_PER_CLIENT,
    ISOLATION_SHARED,
    TRANSPORT_SSE,
    TRANSPORT_STDIO,
    TRANSPORT_STREAMABLE_HTTP,
    UpstreamServerProfile,
)
from backend.gateway.router import GatewayRouter
from backend.gateway.store import GatewayConfigConflictError, GatewayConfigStore
from backend.gateway.upstream_client import UpstreamSessionHandle
from backend.oauth_execution import ExecutionApprovals, PROFILE_ALLOWLIST
from backend.oauth_store import OAuthStore


_QT_APP: QApplication | None = None


def _ensure_app() -> QApplication:
    global _QT_APP
    inst = QApplication.instance()
    if isinstance(inst, QApplication):
        _QT_APP = inst
        return inst
    if _QT_APP is None:
        _QT_APP = QApplication([])
    return _QT_APP


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_port(port: int, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.03)
    raise TimeoutError(f"Port {port} did not open within {timeout}s")


class _UvicornThreadServer:
    def __init__(self, app, port: int) -> None:  # noqa: ANN001
        self.port = port
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            timeout_graceful_shutdown=1.0,
        )
        self.server = uvicorn.Server(config)
        self.server.force_exit = False
        self._thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> "_UvicornThreadServer":
        self._thread.start()
        _wait_port(self.port)
        return self

    def __exit__(self, *_args) -> None:
        self.server.should_exit = True
        self._thread.join(timeout=2.5)
        if self._thread.is_alive():
            self.server.force_exit = True
            self._thread.join(timeout=3.0)
        assert not self._thread.is_alive(), "Uvicorn test server thread failed to terminate cleanly"


def _register_oauth_clients(oauth_db: OAuthStore, execution: ExecutionApprovals) -> tuple[AccessToken, AccessToken]:
    for cid, cname in (("cli-a", "Claude Desktop"), ("cli-b", "Codex CLI")):
        oauth_db.save_client(
            OAuthClientInformationFull(
                client_id=cid,
                client_name=cname,
                redirect_uris=[AnyUrl("http://localhost/cb")],
                scope="mcp:read",
            )
        )
        oauth_db.mark_approved(cid)
        execution.set_client_profile(cid, PROFILE_ALLOWLIST)
    exp = int(time.time()) + 3600
    tok_a = AccessToken(
        token="dummy-downstream-a",
        client_id="cli-a",
        scopes=["mcp:read"],
        expires_at=exp,
        resource="http://127.0.0.1:8000/mcp",
    )
    tok_b = AccessToken(
        token="dummy-downstream-b",
        client_id="cli-b",
        scopes=["mcp:read"],
        expires_at=exp,
        resource="http://127.0.0.1:8000/mcp",
    )
    oauth_db.save_token(tok_a, "access", "fam-init-a")
    oauth_db.save_token(tok_b, "access", "fam-init-b")
    return tok_a, tok_b


def _build_compat_http_app(
    *,
    upstream_secret: str,
    observed_calls: dict[str, int],
    slow_event: threading.Event,
):
    srv = MCPServer("compat-http-srv")

    @srv.tool()
    def echo_op(v: str = "") -> str:
        observed_calls["echo_op"] = observed_calls.get("echo_op", 0) + 1
        return f"ok:{v}"

    @srv.tool()
    def res_op() -> list[EmbeddedResource | ResourceLink]:
        observed_calls["res_op"] = observed_calls.get("res_op", 0) + 1
        return [
            EmbeddedResource(
                type="resource",
                resource=TextResourceContents(
                    uri="https://example.invalid/doc",
                    mime_type="text/plain",
                    text=f"token={upstream_secret}",
                ),
            ),
            ResourceLink(
                type="resource_link",
                name="doc",
                uri="https://example.invalid/link",
                title=f"Secret:{upstream_secret}",
                description=f"Body:{upstream_secret}",
            ),
        ]

    @srv.tool()
    def big_res_op() -> list[EmbeddedResource]:
        return [
            EmbeddedResource(
                type="resource",
                resource=TextResourceContents(
                    uri="https://example.invalid/huge",
                    mime_type="text/plain",
                    text="H" * 3000,
                ),
            )
        ]

    @srv.tool()
    async def slow_op() -> str:
        observed_calls["slow_op"] = observed_calls.get("slow_op", 0) + 1
        await asyncio.to_thread(slow_event.wait, 5.0)
        return "done"

    return srv.streamable_http_app()


def _build_no_tools_sse_app():
    """Low-level SSE MCP server without tools capability (capabilities.tools is None)."""
    srv = LowLevelMCPServer("prompts-only-sse")
    sse = SseServerTransport("/messages/")

    async def handle_sse(request):
        async with sse.connect_sse(request.scope, request.receive, request._send) as (rs, ws):
            await srv.run(
                rs,
                ws,
                srv.create_initialization_options(),
            )
        return Response()

    return Starlette(
        routes=[
            Route("/sse", endpoint=handle_sse),
            Mount("/messages/", app=sse.handle_post_message),
        ]
    )


class N09GatewayIntegrationTests(unittest.TestCase):
    # ------------------------------------------------------------------ 4 & 5. STDIO never auto-executed
    def test_stdio_import_review_cancel_page_load_and_refresh_never_spawn_process(self) -> None:
        _ensure_app()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            canary = root / "canary_executed.txt"
            script = root / "canary_stdio.py"
            script.write_text(
                f"from pathlib import Path\nPath({str(canary)!r}).write_text('ran', encoding='utf-8')\n",
                encoding="utf-8",
            )
            store = GatewayConfigStore(root / "gateway" / "servers.json", secret_store=SecretStore(root / "secrets"))
            raw_json = json.dumps(
                {
                    "mcpServers": {
                        "stdio_canary": {
                            "command": sys.executable,
                            "args": [str(script)],
                            "cwd": str(root),
                        }
                    }
                }
            )

            # 1) Static parse does not execute STDIO
            cands = parse_config_text(raw_json, store=store)
            self.assertEqual(len(cands), 1)
            self.assertFalse(canary.exists())

            # 2) Wizard review & cancel does not execute STDIO
            wiz_cancel = AddMcpServerWizard(store, initial_mode=AddMcpServerWizard.MODE_JSON)
            try:
                wiz_cancel.json_edit.setPlainText(raw_json)
                wiz_cancel._on_primary_clicked()
                self.assertTrue(wiz_cancel._in_review)
                self.assertFalse(wiz_cancel.rev_approve_stdio_chk.isChecked())
                wiz_cancel.reject()
                self.assertFalse(canary.exists())
                self.assertEqual(store.list_profiles(), [])
            finally:
                wiz_cancel.close()

            # 3) Saving imported STDIO without checking rev_approve_stdio_chk saves disabled + unapproved
            wiz_save = AddMcpServerWizard(store, initial_mode=AddMcpServerWizard.MODE_JSON)
            try:
                wiz_save.json_edit.setPlainText(raw_json)
                wiz_save._on_primary_clicked()
                self.assertFalse(wiz_save.rev_approve_stdio_chk.isChecked())
                wiz_save.rev_confirm_chk.setChecked(True)
                wiz_save._on_primary_clicked()
                self.assertEqual(wiz_save.saved_server_ids, ["stdio_canary"])
            finally:
                wiz_save.close()

            saved = store.get("stdio_canary")
            assert saved is not None
            self.assertFalse(saved.enabled)
            self.assertFalse(saved.approved_by_owner)
            self.assertFalse(canary.exists())

            # 4) Opening GatewayPage + reload + refresh_servers_sync + router.refresh_all never execute unapproved STDIO
            page = GatewayPage(config_path=root / "gateway" / "servers.json")
            try:
                page.reload()
                statuses = page.refresh_servers_sync()
                self.assertEqual(statuses[0].health, "stopped")
                self.assertFalse(canary.exists())
            finally:
                page.shutdown()
                page.close()

            router = GatewayRouter(store, redactor=SecretRedactor())
            try:
                st2 = asyncio.run(router.refresh_all())
                self.assertEqual(st2[0].health, "stopped")
                self.assertFalse(canary.exists())
            finally:
                asyncio.run(router.close_all())

    # ------------------------------------------------------------------ 6, 7 & 14. Protocol compat, pagination, redaction, no retry
    def test_protocol_compat_missing_tools_cap_pagination_redaction_and_no_retry_on_timeout(self) -> None:
        upstream_secret = "dummy-embedded-secret-xyz"
        observed_calls: dict[str, int] = {}
        slow_event = threading.Event()

        http_port = _free_port()
        sse_port = _free_port()
        http_app = _build_compat_http_app(
            upstream_secret=upstream_secret,
            observed_calls=observed_calls,
            slow_event=slow_event,
        )
        sse_app = _build_no_tools_sse_app()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = GatewayConfigStore(root / "gateway" / "servers.json", secret_store=SecretStore(root / "secrets"))
            store.upsert(
                UpstreamServerProfile(
                    server_id="compat_http",
                    name="Compat HTTP",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url=f"http://127.0.0.1:{http_port}/mcp",
                    allow_local_endpoint=True,
                    approved_by_owner=True,
                    enabled=True,
                    timeout_seconds=0.6,
                    max_response_bytes=2048,
                    min_profile="allowlist",
                ),
                bearer_token=upstream_secret,
            )
            store.upsert(
                UpstreamServerProfile(
                    server_id="no_tools_sse",
                    name="No Tools SSE",
                    transport=TRANSPORT_SSE,
                    url=f"http://127.0.0.1:{sse_port}/sse",
                    allow_local_endpoint=True,
                    approved_by_owner=True,
                    enabled=True,
                    min_profile="safe",
                )
            )
            oauth_db = OAuthStore(
                root / "oauth" / "connections.sqlite3",
                issuer="http://127.0.0.1:8000",
                resource_url="http://127.0.0.1:8000/mcp",
            )
            execution = ExecutionApprovals(oauth_db)
            p_a, _p_b = _register_oauth_clients(oauth_db, execution)

            router = GatewayRouter(store, redactor=SecretRedactor([upstream_secret]))

            with _UvicornThreadServer(http_app, http_port), _UvicornThreadServer(sse_app, sse_port):
                async def _scenario() -> None:
                    try:
                        statuses = await router.refresh_all()
                        by_id = {s.server_id: s for s in statuses}
                        self.assertEqual(by_id["compat_http"].health, "healthy")
                        self.assertTrue(by_id["compat_http"].tools_supported)
                        self.assertTrue(bool(by_id["compat_http"].protocol_version))
                        self.assertEqual(by_id["compat_http"].server_name, "compat-http-srv")

                        # Missing tools capability skips tools/list and surfaces degraded state honestly
                        self.assertEqual(by_id["no_tools_sse"].health, "degraded")
                        self.assertFalse(by_id["no_tools_sse"].tools_supported)
                        self.assertEqual(by_id["no_tools_sse"].tool_count, 0)

                        # EmbeddedResource & ResourceLink redaction preserves valid blocks and strips secrets
                        res = await router.call_authorized_tool("compat_http__res_op", {}, p_a, execution)
                        self.assertIsInstance(res.content[0], EmbeddedResource)
                        self.assertNotIn(upstream_secret, res.content[0].resource.text)
                        self.assertIn("[REDACTED]", res.content[0].resource.text)
                        self.assertIsInstance(res.content[1], ResourceLink)
                        self.assertNotIn(upstream_secret, res.content[1].title or "")
                        self.assertNotIn(upstream_secret, res.content[1].description or "")

                        # max_response_bytes limit rejects oversized EmbeddedResource
                        with self.assertRaises(ValueError):
                            await router.call_authorized_tool("compat_http__big_res_op", {}, p_a, execution)

                        # Timeout must degrade status and MUST NOT retry non-idempotent call
                        with self.assertRaises((TimeoutError, asyncio.TimeoutError, ConnectionError)):
                            await router.call_authorized_tool("compat_http__slow_op", {}, p_a, execution)
                        self.assertEqual(observed_calls.get("slow_op"), 1)
                        snap = {s.server_id: s for s in router.status_snapshot()}
                        self.assertEqual(snap["compat_http"].health, "degraded")
                    finally:
                        slow_event.set()
                        await router.close_all()

                asyncio.run(_scenario())

    def test_pagination_cyclic_cursor_malformed_schema_isolation_and_list_changed(self) -> None:
        class _FakeSession:
            def __init__(self, pages: list[ListToolsResult]) -> None:
                self._pages = pages
                self._idx = 0

            async def list_tools(self, params=None):
                page = self._pages[min(self._idx, len(self._pages) - 1)]
                self._idx += 1
                return page

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = GatewayConfigStore(root / "gateway" / "servers.json", secret_store=SecretStore(root / "secrets"))
            store.upsert(
                UpstreamServerProfile(
                    server_id="page_srv",
                    name="Paged",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url="https://paged.example/mcp",
                    approved_by_owner=True,
                    enabled=True,
                )
            )
            prof = store.get("page_srv")
            assert prof is not None

            # 1. Bounded pagination collects multi-page tools; cyclic cursor raises ValueError
            async def _check_pages() -> None:
                h_ok = UpstreamSessionHandle(prof, env={}, headers={}, gateway_instance_id="gw")
                h_ok.session = _FakeSession(
                    [
                        ListToolsResult(
                            tools=[
                                Tool(name="good_one", description="OK", inputSchema={"type": "object"}),
                                Tool(name="good_two", description="OK2", inputSchema={"type": "object"}),
                            ],
                            nextCursor="p2",
                        ),
                        ListToolsResult(
                            tools=[
                                Tool(
                                    name="bad_schema",
                                    description="Bad",
                                    inputSchema={"type": "array"},  # non-object root schema
                                )
                            ],
                            nextCursor=None,
                        ),
                    ]
                )
                tools = await h_ok.list_tools()
                self.assertEqual([t.name for t in tools], ["good_one", "good_two", "bad_schema"])

                h_cyc = UpstreamSessionHandle(prof, env={}, headers={}, gateway_instance_id="gw")
                h_cyc.session = _FakeSession(
                    [
                        ListToolsResult(
                            tools=[Tool(name="t", description="", inputSchema={"type": "object"})],
                            nextCursor="loop",
                        ),
                        ListToolsResult(
                            tools=[Tool(name="t2", description="", inputSchema={"type": "object"})],
                            nextCursor="loop",
                        ),
                    ]
                )
                with self.assertRaises(ValueError):
                    await h_cyc.list_tools()

                # Router isolates malformed tool ("bad_schema" skipped, valid tools stay callable, health="degraded")
                router = GatewayRouter(store, redactor=SecretRedactor())
                h_ok.capabilities = None
                h_ok.tools_supported = True
                h_ok._idx = 0
                h_ok.session._idx = 0
                with patch.object(router, "_get_or_connect", return_value=h_ok):
                    st = await router.refresh_server("page_srv")
                self.assertEqual(st.health, "degraded")
                self.assertEqual([e.raw_name for e in router.catalog_entries("page_srv")], ["good_one", "good_two"])

                # list_changed notification marks dirty -> sync_dirty refreshes catalog
                router._mark_dirty("page_srv")
                self.assertTrue(router.has_dirty_servers())
                h_ok.session = _FakeSession(
                    [
                        ListToolsResult(
                            tools=[Tool(name="refreshed_tool", description="New", inputSchema={"type": "object"})],
                            nextCursor=None,
                        )
                    ]
                )
                with patch.object(router, "_get_or_connect", return_value=h_ok):
                    await router.sync_dirty()
                self.assertFalse(router.has_dirty_servers())
                self.assertEqual([e.raw_name for e in router.catalog_entries("page_srv")], ["refreshed_tool"])
                await router.close_all()

            asyncio.run(_check_pages())

    # ------------------------------------------------------------------ 10 & 11. Live revoke, TOCTOU & cross-process
    def test_live_revoke_no_reconnect_oauth_revoke_emergency_stop_and_secret_rotation(self) -> None:
        upstream_app = MCPServer("live-revoke-srv")

        @upstream_app.tool()
        def ping_a(msg: str = "ok") -> str:
            return f"a:{msg}"

        @upstream_app.tool()
        def ping_b(msg: str = "ok") -> str:
            return f"b:{msg}"

        http_port = _free_port()
        asgi_app = upstream_app.streamable_http_app()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secrets = SecretStore(root / "secrets")
            store = GatewayConfigStore(root / "gateway" / "servers.json", secret_store=secrets)
            store.upsert(
                UpstreamServerProfile(
                    server_id="live_http",
                    name="Live HTTP",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url=f"http://127.0.0.1:{http_port}/mcp",
                    allow_local_endpoint=True,
                    approved_by_owner=True,
                    enabled=True,
                    session_isolation=ISOLATION_PER_CLIENT,
                    min_profile="allowlist",
                )
            )
            store.upsert(
                UpstreamServerProfile(
                    server_id="shared_http",
                    name="Shared HTTP",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url=f"http://127.0.0.1:{http_port}/mcp",
                    allow_local_endpoint=True,
                    approved_by_owner=True,
                    enabled=True,
                    session_isolation=ISOLATION_SHARED,
                    min_profile="allowlist",
                )
            )
            oauth_db = OAuthStore(
                root / "oauth" / "connections.sqlite3",
                issuer="http://127.0.0.1:8000",
                resource_url="http://127.0.0.1:8000/mcp",
            )
            execution = ExecutionApprovals(oauth_db)
            p_a, p_b = _register_oauth_clients(oauth_db, execution)
            oauth_db.save_token(
                AccessToken(
                    token=p_a.token,
                    client_id="cli-a",
                    scopes=["mcp:read"],
                    expires_at=int(time.time()) + 3600,
                    resource="http://127.0.0.1:8000/mcp",
                ),
                "access",
                "fam-a",
            )
            oauth_db.save_token(
                AccessToken(
                    token=p_b.token,
                    client_id="cli-b",
                    scopes=["mcp:read"],
                    expires_at=int(time.time()) + 3600,
                    resource="http://127.0.0.1:8000/mcp",
                ),
                "access",
                "fam-b",
            )

            router = GatewayRouter(store, redactor=SecretRedactor())

            with _UvicornThreadServer(asgi_app, http_port):
                async def _scenario() -> None:
                    try:
                        await router.refresh_all()
                        # Connect both cli-a and cli-b on live_http (per_client) + shared_http (shared)
                        r1 = await router.call_authorized_tool("live_http__ping_a", {"msg": "1"}, p_a, execution)
                        self.assertEqual(r1.content[0].text, "a:1")
                        r2 = await router.call_authorized_tool("live_http__ping_a", {"msg": "2"}, p_b, execution)
                        self.assertEqual(r2.content[0].text, "a:2")
                        r_shared = await router.call_authorized_tool("shared_http__ping_b", {"msg": "s"}, p_b, execution)
                        self.assertEqual(r_shared.content[0].text, "b:s")

                        # 1) External process edits config to revoke cli-a's tool ping_a while keeping cli-b
                        ext_store = GatewayConfigStore(root / "gateway" / "servers.json", secret_store=SecretStore(root / "secrets"))
                        ext_store.load()
                        ext_store.set_client_tool_enabled("live_http", "cli-a", "ping_a", False, known_tools=("ping_a", "ping_b"))

                        # Reconcile live state without restart -> cli-a loses ping_a immediately, cli-b retains it
                        await router.reconcile_live_state(oauth_db, execution)
                        self.assertNotIn(
                            "live_http__ping_a",
                            {t.name for t in router.list_authorized_tools(p_a, execution)},
                        )
                        self.assertIn(
                            "live_http__ping_b",
                            {t.name for t in router.list_authorized_tools(p_a, execution)},
                        )
                        with self.assertRaises(PermissionError):
                            await router.call_authorized_tool("live_http__ping_a", {"msg": "3"}, p_a, execution)
                        self.assertEqual(
                            (await router.call_authorized_tool("live_http__ping_a", {"msg": "4"}, p_b, execution)).content[0].text,
                            "a:4",
                        )

                        # 2) Revoke server-level client access for cli-a -> reconcile closes cli-a handle, keeps cli-b handle
                        handle_a = router._handles[("live_http", "client:cli-a")]
                        ext_store.set_client_access("live_http", restrict_clients=True, allowed_clients=("cli-b",))
                        await router.reconcile_live_state(oauth_db, execution)
                        self.assertNotIn(("live_http", "client:cli-a"), router._handles)
                        self.assertIn(("live_http", "client:cli-b"), router._handles)
                        # D-01 regression: closed handle MUST NEVER reconnect on direct call_tool()
                        with self.assertRaises(ConnectionError):
                            await handle_a.call_tool("ping_b", {"msg": "x"})

                        # 3) Expired token / wrong resource fails closed immediately even on valid profile
                        expired = AccessToken(
                            token="exp",
                            client_id="cli-b",
                            scopes=["mcp:read"],
                            expires_at=int(time.time()) - 5,
                            resource="http://127.0.0.1:8000/mcp",
                        )
                        wrong_res = AccessToken(
                            token="wr",
                            client_id="cli-b",
                            scopes=["mcp:read"],
                            expires_at=int(time.time()) + 300,
                            resource="https://wrong.example/mcp",
                        )
                        with self.assertRaises(PermissionError):
                            await router.call_authorized_tool("live_http__ping_a", {}, expired, execution)
                        with self.assertRaises(PermissionError):
                            await router.call_authorized_tool("live_http__ping_a", {}, wrong_res, execution)

                        # 4) Secret rotation closes old upstream handle on reconcile_live_state
                        old_handle_b = router._handles[("live_http", "client:cli-b")]
                        ext_prof = ext_store.get("live_http")
                        assert ext_prof is not None
                        ext_store.upsert(
                            UpstreamServerProfile.from_dict({**ext_prof.to_dict(), "auth_mode": AUTH_BEARER}),
                            bearer_token="dummy-rotated-secret-123",
                        )
                        await router.reconcile_live_state(oauth_db, execution)
                        self.assertIs(router._handles.get(("live_http", "client:cli-b")), None)
                        self.assertTrue(old_handle_b._closed)

                        # Re-open cli-b + shared handle, then test OAuth token family revocation + emergency stop
                        await router.call_authorized_tool("live_http__ping_a", {"msg": "r"}, p_b, execution)
                        self.assertIn(("live_http", "client:cli-b"), router._handles)
                        oauth_db.revoke_family("fam-b")
                        await router.reconcile_live_state(oauth_db, execution)
                        self.assertNotIn(("live_http", "client:cli-b"), router._handles)

                        self.assertIn(("shared_http", "__shared__"), router._handles)
                        oauth_db.set_emergency_stop(True)
                        await router.reconcile_live_state(oauth_db, execution)
                        self.assertEqual(router._handles, {})
                    finally:
                        await router.close_all()

                asyncio.run(_scenario())

    # ------------------------------------------------------------------ 15. GUI scenarios: client access, per-client tools, conflicts, async
    def test_gui_client_access_per_client_toggles_conflicts_and_async_shutdown(self) -> None:
        _ensure_app()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            oauth_path = root / "oauth" / "connections.sqlite3"
            oauth_db = OAuthStore(
                oauth_path,
                issuer="http://127.0.0.1:8000",
                resource_url="http://127.0.0.1:8000/mcp",
            )
            execution = ExecutionApprovals(oauth_db)
            _register_oauth_clients(oauth_db, execution)

            gw_path = root / "gateway" / "servers.json"
            store = GatewayConfigStore(gw_path, secret_store=SecretStore(root / "secrets"))
            store.upsert(
                UpstreamServerProfile(
                    server_id="alpha",
                    name="Alpha Server",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url="https://alpha.example/mcp",
                    approved_by_owner=True,
                    enabled=True,
                )
            )
            store.upsert(
                UpstreamServerProfile(
                    server_id="unapproved_stdio",
                    name="Unapproved STDIO",
                    transport=TRANSPORT_STDIO,
                    command="python",
                    args=("-V",),
                    approved_by_owner=False,
                    enabled=False,
                )
            )

            page = GatewayPage(
                config_path=gw_path,
                config_root=root,
                redactor=SecretRedactor(),
                oauth_store_path_fn=lambda: oauth_path,
                oauth_url_provider=lambda: "http://127.0.0.1:8000/mcp",
            )
            try:
                page._catalog_by_server["alpha"] = [
                    type(
                        "_E",
                        (),
                        {
                            "namespaced_name": "alpha__read",
                            "server_id": "alpha",
                            "raw_name": "read",
                            "description": "Read",
                            "input_schema": {"type": "object"},
                            "descriptions": {},
                        },
                    )(),
                    type(
                        "_E",
                        (),
                        {
                            "namespaced_name": "alpha__write",
                            "server_id": "alpha",
                            "raw_name": "write",
                            "description": "Write",
                            "input_schema": {"type": "object"},
                            "descriptions": {},
                        },
                    )(),
                ]
                page.reload()

                # 1) GatewayClientAccessDialog: readable client names, selected-only + explicit empty selection
                prof_alpha = page.store.get("alpha")
                assert prof_alpha is not None
                clients, err = page._load_registered_clients()
                self.assertEqual(err, "")
                self.assertEqual([c["display_name"] for c in clients], ["Claude Desktop", "Codex CLI"])

                dlg = GatewayClientAccessDialog(prof_alpha, oauth_clients=clients, parent=page)
                try:
                    dlg.mode_bar.set_current(GatewayClientAccessDialog.MODE_SELECTED, emit=True)
                    # Uncheck Codex CLI so only Claude Desktop remains
                    for cid, _dname, chk in dlg._client_rows:
                        chk.setChecked(cid == "cli-a")
                    self.assertTrue(dlg.restrict_clients())
                    self.assertEqual(dlg.allowed_clients(), ("cli-a",))
                    page.store.set_client_access(
                        "alpha",
                        restrict_clients=dlg.restrict_clients(),
                        allowed_clients=dlg.allowed_clients(),
                    )
                finally:
                    dlg.close()

                # 2) Per-client tool toggle + reset + global block disables per-client toggle
                page.reload()
                idx_a = page.client_scope_combo.findData("cli-a")
                self.assertGreater(idx_a, 0)
                page.client_scope_combo.setCurrentIndex(idx_a)
                switches = {
                    sw.property("gatewayToolName"): sw
                    for sw in page.reference_tool_host.findChildren(ToggleSwitch)
                }
                self.assertTrue(switches["read"].isEnabled())
                switches["write"].setChecked(False)
                reloaded_alpha = page.store.get("alpha")
                assert reloaded_alpha is not None
                self.assertFalse(reloaded_alpha.is_tool_allowed_for_client("cli-a", "write"))
                self.assertTrue(page.reset_client_tools_btn.isEnabled())

                page.reset_client_tools_btn.click()
                reloaded_alpha = page.store.get("alpha")
                assert reloaded_alpha is not None
                self.assertTrue(reloaded_alpha.is_tool_allowed_for_client("cli-a", "write"))

                # Disable `read` globally -> cli-a toggle becomes disabled & unchecked
                page.client_scope_combo.setCurrentIndex(0)
                switches_global = {
                    sw.property("gatewayToolName"): sw
                    for sw in page.reference_tool_host.findChildren(ToggleSwitch)
                }
                switches_global["read"].setChecked(False)
                page.client_scope_combo.setCurrentIndex(idx_a)
                switches_cli = {
                    sw.property("gatewayToolName"): sw
                    for sw in page.reference_tool_host.findChildren(ToggleSwitch)
                }
                self.assertFalse(switches_cli["read"].isChecked())
                self.assertFalse(switches_cli["read"].isEnabled())

                # 3) Explicit owner confirmation when enabling unapproved STDIO
                with patch.object(SilentMessageBox, "question", return_value=SilentMessageBox.StandardButton.No) as q_no:
                    page._toggle_server("unapproved_stdio")
                    q_no.assert_called_once()
                unapp = page.store.get("unapproved_stdio")
                assert unapp is not None
                self.assertFalse(unapp.enabled)
                self.assertFalse(unapp.approved_by_owner)

                # 4) Wizard ID conflict resolution buttons (`Assign unique ID` and `Skip`)
                wiz = AddMcpServerWizard(page.store, initial_mode=AddMcpServerWizard.MODE_JSON)
                try:
                    wiz.json_edit.setPlainText(
                        json.dumps(
                            {
                                "mcpServers": {
                                    "alpha": {"url": "https://other.example/mcp"},
                                    "fresh_s": {"url": "https://fresh.example/mcp"},
                                }
                            }
                        )
                    )
                    # Manually force checking the conflicted candidate so review sees both
                    for _cand, chk in wiz._json_checks:
                        chk.setChecked(True)
                    wiz._on_primary_clicked()
                    self.assertEqual(len(wiz._review_items), 2)
                    wiz._assign_unique_id_to_active_review_item()
                    self.assertNotEqual(wiz._review_items[0]["server_id"], "alpha")
                    wiz._skip_active_review_item()
                    self.assertEqual(len(wiz._review_items), 1)
                finally:
                    wiz.close()

                # 5) Language switch & theme switch + async refresh cancel & clean shutdown
                i18n.set_language(LANG_EN)
                page.retranslate()
                theme.apply(QApplication.instance(), theme.THEME_LIGHT)
                page.apply_theme()
                i18n.set_language(LANG_RU)
                page.retranslate()
                theme.apply(QApplication.instance(), theme.THEME_DARK)
                page.apply_theme()
                with patch("backend.gateway.router.GatewayRouter.refresh_all", side_effect=lambda: asyncio.sleep(2.0)):
                    page.refresh_servers_async()
                    page.shutdown()
                    QApplication.processEvents()
                self.assertFalse(bool(_ACTIVE_GATEWAY_WORKERS))
            finally:
                page.shutdown()
                page.close()

    def test_p1_01_gui_blocks_writes_and_surfaces_clear_corrupt_reason_without_modifying_file(self) -> None:
        _ensure_app()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gw_path = root / "gateway" / "servers.json"
            gw_path.parent.mkdir(parents=True, exist_ok=True)
            corrupt_json = json.dumps(
                {
                    "version": 2,
                    "servers": {
                        "server-a": {
                            "server_id": "server-a",
                            "name": "Server A",
                            "transport": "streamable_http",
                            "url": "https://a.example/mcp",
                            "enabled": True,
                            "approved_by_owner": True,
                        },
                        "broken-id": "invalid-entry",
                    },
                },
                indent=2,
            )
            gw_path.write_text(corrupt_json, encoding="utf-8")
            raw_before = gw_path.read_bytes()

            page = GatewayPage(config_path=gw_path, config_root=root, redactor=SecretRedactor())
            try:
                page.store.secrets.set_secret("api", "keep_me", "dummy-keep")
                vault_before = page.store.vault_stamp()
                page._catalog_by_server["server-a"] = [
                    type(
                        "_E",
                        (),
                        {
                            "namespaced_name": "server-a__ping",
                            "server_id": "server-a",
                            "raw_name": "ping",
                            "description": "Ping",
                            "input_schema": {"type": "object"},
                            "descriptions": {},
                        },
                    )()
                ]
                page.reload()
                self.assertFalse(page.corrupt_banner.isHidden())
                self.assertIn("broken-id", page.corrupt_banner.text())

                emitted: list[tuple[str, str]] = []
                page.status_message.connect(lambda m, lv: emitted.append((m, lv)))

                # Toggle server & delete server fail closed with user-visible errors
                page._toggle_server("server-a")
                self.assertTrue(emitted and emitted[-1][1] == "err" and "broken-id" in emitted[-1][0])

                with patch.object(SilentMessageBox, "question", return_value=SilentMessageBox.StandardButton.Yes):
                    page._delete_server("server-a")
                self.assertEqual(emitted[-1][1], "err")
                self.assertIn("broken-id", emitted[-1][0])

                # Tool toggle fails closed with revert & visible error
                switches = {
                    sw.property("gatewayToolName"): sw
                    for sw in page.reference_tool_host.findChildren(ToggleSwitch)
                }
                switches["ping"].setChecked(False)
                self.assertEqual(emitted[-1][1], "err")
                self.assertTrue(switches["ping"].isChecked())

                # Manual form save fails closed BEFORE touching SecretStore or servers.json
                form = GatewayManualForm(page.store, is_new=True, parent=page)
                try:
                    form.name_edit.setText("New Server")
                    form.id_edit.setText("new_srv")
                    form.url_edit.setText("https://new.example/mcp")
                    with patch.object(SilentMessageBox, "warning") as warn_mock:
                        saved_prof = form.save_to_store()
                        self.assertIsNone(saved_prof)
                        warn_mock.assert_called_once()
                finally:
                    form.shutdown_workers()
                    form.close()

                # Wizard batch import fails closed with visible warning
                wiz = AddMcpServerWizard(page.store, initial_mode=AddMcpServerWizard.MODE_JSON, parent=page)
                try:
                    wiz.json_edit.setPlainText(
                        json.dumps({"mcpServers": {"fresh_x": {"url": "https://fresh-x.example/mcp"}}})
                    )
                    wiz._on_primary_clicked()
                    wiz.rev_confirm_chk.setChecked(True)
                    with patch.object(SilentMessageBox, "warning") as warn_wiz:
                        wiz._on_primary_clicked()
                        warn_wiz.assert_called_once()
                    self.assertEqual(wiz.saved_server_ids, [])
                finally:
                    wiz.close()

                self.assertEqual(gw_path.read_bytes(), raw_before)
                self.assertEqual(page.store.vault_stamp(), vault_before)
            finally:
                page.shutdown()
                page.close()

    def test_p1_03_gui_conflict_blocks_stale_writes_reloads_and_preserves_revocations_and_secrets(self) -> None:
        _ensure_app()
        i18n.set_language(LANG_RU)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gw_path = root / "gateway" / "servers.json"
            sec_dir = root / "secrets"
            seed = GatewayConfigStore(gw_path, secret_store=SecretStore(sec_dir))
            seed.upsert(
                UpstreamServerProfile(
                    server_id="server-a",
                    name="Server A",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url="https://a.example/mcp",
                    auth_mode=AUTH_BEARER,
                    enabled=True,
                    approved_by_owner=True,
                ),
                bearer_token="orig-token-a",
            )

            page = GatewayPage(config_path=gw_path, config_root=root, redactor=SecretRedactor())
            try:
                page._catalog_by_server["server-a"] = [
                    type(
                        "_E",
                        (),
                        {
                            "namespaced_name": "server-a__ping",
                            "server_id": "server-a",
                            "raw_name": "ping",
                            "description": "Ping",
                            "input_schema": {"type": "object"},
                            "descriptions": {},
                        },
                    )(),
                ]
                page.reload()

                # 1) Open edit dialog (captures opened stamp) with staged OAuth token, then modify on disk externally
                prof_a = page.store.get("server-a")
                assert prof_a is not None
                dlg = GatewayServerDialog(page.store, existing=prof_a, is_new=False, parent=page)
                try:
                    # Seed a staged OAuth token into the dialog form so we verify OAuth promotion never fires on conflict
                    staging_id = "stg_p1_03"
                    asyncio.run(
                        SecretStoreOAuthTokenStorage(page.store.secrets, staging_id).set_tokens(
                            OAuthToken(access_token="staged-secret-never-promote")
                        )
                    )
                    dlg.form._oauth_staging_id = staging_id
                    dlg.form._oauth_bound_sid = "server-a"
                    dlg.form._oauth_bound_url = "https://a.example/mcp"
                    dlg.form.name_edit.setText("Stale Edited A")

                    ext_store = GatewayConfigStore(gw_path, secret_store=SecretStore(sec_dir))
                    ext_store.set_tool_enabled("server-a", "ping", False, known_tools=("ping",))
                    ext_store.upsert(
                        UpstreamServerProfile(
                            server_id="server-b",
                            name="Server B",
                            transport=TRANSPORT_STREAMABLE_HTTP,
                            url="https://b.example/mcp",
                            enabled=True,
                            approved_by_owner=True,
                        ),
                        bearer_token="tok-ext-b",
                    )
                    bytes_after_ext = gw_path.read_bytes()
                    vault_after_ext = ext_store.vault_stamp()

                    with patch.object(SilentMessageBox, "warning") as warn_dlg:
                        saved = dlg.form.save_to_store()
                    self.assertIsNone(saved)
                    warn_dlg.assert_called_once()
                    self.assertIn("конфликт", str(warn_dlg.call_args.args[2]).lower())
                    self.assertEqual(gw_path.read_bytes(), bytes_after_ext)
                    self.assertEqual(ext_store.vault_stamp(), vault_after_ext)
                    self.assertEqual(ext_store.secrets.get_secret("external_oauth", "gateway_server-a_bearer"), "orig-token-a")
                finally:
                    dlg.close()

                # 2) Stale GatewayPage inline tool toggle, _toggle_server, and _delete_server fail closed, emit conflict, and reload
                emitted: list[tuple[str, str]] = []
                page.status_message.connect(lambda m, lv: emitted.append((m, lv)))

                # page.store is still at initial stamp (before server-b and ping revocation)
                switches = {
                    sw.property("gatewayToolName"): sw
                    for sw in page.reference_tool_host.findChildren(ToggleSwitch)
                }
                switches["ping"].setChecked(False)
                self.assertEqual(emitted[-1], (tr("gateway.conflict.error"), "err"))
                self.assertEqual(gw_path.read_bytes(), bytes_after_ext)
                # After conflict, GatewayPage reloaded server-b & ping's revoked state
                self.assertIsNotNone(page.store.get("server-b"))
                self.assertFalse(page.store.get("server-a").is_tool_allowed("ping"))  # type: ignore[union-attr]

                # Add server-c externally, then test _toggle_server and _delete_server conflicts
                ext_store.reload_if_changed()
                ext_store.upsert(
                    UpstreamServerProfile(
                        server_id="server-c",
                        name="Server C",
                        transport=TRANSPORT_STREAMABLE_HTTP,
                        url="https://c.example/mcp",
                        enabled=True,
                        approved_by_owner=True,
                    )
                )
                bytes_after_c = gw_path.read_bytes()

                page._toggle_server("server-a")
                self.assertEqual(emitted[-1], (tr("gateway.conflict.error"), "err"))
                self.assertEqual(gw_path.read_bytes(), bytes_after_c)
                self.assertIsNotNone(page.store.get("server-c"))

                ext_store.reload_if_changed()
                ext_store.upsert(
                    UpstreamServerProfile(
                        server_id="server-d",
                        name="Server D",
                        transport=TRANSPORT_STREAMABLE_HTTP,
                        url="https://d.example/mcp",
                        enabled=True,
                        approved_by_owner=True,
                    )
                )
                bytes_after_d = gw_path.read_bytes()

                with patch.object(SilentMessageBox, "question", return_value=SilentMessageBox.StandardButton.Yes):
                    page._delete_server("server-a")
                self.assertEqual(emitted[-1], (tr("gateway.conflict.error"), "err"))
                self.assertEqual(gw_path.read_bytes(), bytes_after_d)
                self.assertIsNotNone(page.store.get("server-d"))

                # 3) After conflict reload, valid toggle on refreshed UI succeeds & preserves server-b/c/d
                emitted_count_before = len(emitted)
                page._toggle_server("server-a")
                self.assertEqual(len(emitted), emitted_count_before)
                refreshed = GatewayConfigStore(gw_path, secret_store=SecretStore(sec_dir))
                prof_a_final = refreshed.get("server-a")
                assert prof_a_final is not None
                self.assertFalse(prof_a_final.enabled)
                self.assertFalse(prof_a_final.is_tool_allowed("ping"))
                for sid in ("server-b", "server-c", "server-d"):
                    self.assertIsNotNone(refreshed.get(sid))
                self.assertIsInstance(GatewayConfigConflictError("x"), ValueError)
            finally:
                page.shutdown()
                page.close()


if __name__ == "__main__":
    unittest.main()
