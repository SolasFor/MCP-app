"""Integration tests for Stage 4 MCP Gateway across stdio, Streamable HTTP, SSE, OAuth permissions & GUI."""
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

import httpx2 as httpx
import uvicorn
from mcp.server import MCPServer
from mcp.server.auth.provider import AccessToken
from mcp.shared.auth import OAuthClientInformationFull
from mcp.types import ImageContent, TextContent
from pydantic import AnyUrl
from PyQt6.QtWidgets import QApplication
from starlette.responses import JSONResponse

from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from app.ui import theme
from app.ui.components.silent_dialog import SilentMessageBox
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from app.ui.pages.gateway_page import GatewayPage, GatewayServerDialog
from backend.gateway.models import (
    AUTH_BEARER,
    ISOLATION_PER_CLIENT,
    ISOLATION_SHARED,
    TRANSPORT_SSE,
    TRANSPORT_STDIO,
    TRANSPORT_STREAMABLE_HTTP,
    UpstreamServerProfile,
    UpstreamToolEntry,
)
from backend.gateway.router import GatewayRouter
from backend.gateway.security import GATEWAY_HOP_HEADER, GATEWAY_ID_HEADER, check_loop_headers
from backend.gateway.store import GatewayConfigStore
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_store import OAuthStore
from backend.tool_permissions import FORBIDDEN_TOOL, make_tool_middleware

REPO_ROOT = Path(__file__).resolve().parents[2]
STDIO_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "gateway_stdio_server.py"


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
        time.sleep(0.05)
    raise TimeoutError(f"Port {port} did not open within {timeout}s")


class _UvicornThreadServer:
    """Runs an ASGI app cleanly inside a daemon thread on loopback for integration tests."""

    def __init__(self, app, port: int) -> None:  # noqa: ANN001
        self.port = port
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            timeout_graceful_shutdown=0.2,
        )
        self.server = uvicorn.Server(config)
        self.server.force_exit = True
        self._thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> "_UvicornThreadServer":
        self._thread.start()
        _wait_port(self.port)
        return self

    def __exit__(self, *_args) -> None:
        self.server.should_exit = True
        self._thread.join(timeout=5.0)


def _build_http_upstream_app(expected_token: str, forbidden_downstream_token: str, observed: dict):
    srv = MCPServer("upstream-http")

    @srv.tool()
    def collide() -> str:
        return "from_streamable_http"

    @srv.tool()
    def remote_add(a: int, b: int) -> int:
        return a + b

    base_app = srv.streamable_http_app(json_response=True, streamable_http_path="/mcp")

    class _HeaderInspectMiddleware:
        def __init__(self, app):  # noqa: ANN001
            self.app = app

        async def __call__(self, scope, receive, send):
            if scope["type"] == "http":
                hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
                auth = hdrs.get("authorization", "")
                observed["auth_headers"].append(auth)
                if forbidden_downstream_token and forbidden_downstream_token in auth:
                    await JSONResponse({"error": "downstream_token_leaked"}, status_code=500)(scope, receive, send)
                    return
                if auth != f"Bearer {expected_token}":
                    await JSONResponse({"error": "unauthorized"}, status_code=401)(scope, receive, send)
                    return
                sid = hdrs.get("mcp-session-id")
                if sid:
                    observed["session_ids"].add(sid)
            await self.app(scope, receive, send)

    return _HeaderInspectMiddleware(base_app)


def _build_sse_upstream_app():
    srv = MCPServer("upstream-sse")

    @srv.tool()
    def sse_ping(msg: str = "pong") -> str:
        return f"sse:{msg}"

    return srv.sse_app()


class GatewayIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_multi_transport_gateway_permissions_isolation_and_redaction(self) -> None:
        upstream_secret = "upstream-bearer-only-777"
        downstream_secret = "downstream-oauth-token-should-never-forward"
        stdio_secret = "super-stdio-secret-42"

        http_port = _free_port()
        sse_port = _free_port()
        dead_port = _free_port()
        observed = {"auth_headers": [], "session_ids": set()}

        http_app = _build_http_upstream_app(upstream_secret, downstream_secret, observed)
        sse_app = _build_sse_upstream_app()

        with _UvicornThreadServer(http_app, http_port), _UvicornThreadServer(sse_app, sse_port):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                secrets = SecretStore(root / "secrets")
                store = GatewayConfigStore(root / "gateway" / "servers.json", secret_store=secrets)

                # 1. Real stdio upstream (per_client isolation, allowlist profile, denied_tools, bounded payload)
                self.assertEqual(
                    store.upsert(
                        UpstreamServerProfile(
                            server_id="stdio_srv",
                            name="Local Stdio",
                            transport=TRANSPORT_STDIO,
                            command=sys.executable,
                            args=(str(STDIO_FIXTURE),),
                            session_isolation=ISOLATION_PER_CLIENT,
                            min_profile="allowlist",
                            denied_tools=("denied_tool",),
                            max_response_bytes=2048,
                            approved_by_owner=True,
                        ),
                        secret_env={"TEST_GATEWAY_SECRET": stdio_secret},
                    ),
                    [],
                )

                # 2. Real Streamable HTTP upstream with bearer isolation + per_client sessions
                self.assertEqual(
                    store.upsert(
                        UpstreamServerProfile(
                            server_id="http_srv",
                            name="Remote HTTP",
                            transport=TRANSPORT_STREAMABLE_HTTP,
                            url=f"http://127.0.0.1:{http_port}/mcp",
                            auth_mode=AUTH_BEARER,
                            allow_local_endpoint=True,
                            session_isolation=ISOLATION_PER_CLIENT,
                            min_profile="allowlist",
                            approved_by_owner=True,
                        ),
                        bearer_token=upstream_secret,
                    ),
                    [],
                )

                # 3. Real legacy SSE upstream (available even to safe clients)
                self.assertEqual(
                    store.upsert(
                        UpstreamServerProfile(
                            server_id="sse_srv",
                            name="Legacy SSE",
                            transport=TRANSPORT_SSE,
                            url=f"http://127.0.0.1:{sse_port}/sse",
                            allow_local_endpoint=True,
                            session_isolation=ISOLATION_SHARED,
                            min_profile="safe",
                            approved_by_owner=True,
                        )
                    ),
                    [],
                )

                # 4. Failing 4th upstream (must isolate fault cleanly)
                self.assertEqual(
                    store.upsert(
                        UpstreamServerProfile(
                            server_id="dead_srv",
                            name="Unreachable Server",
                            transport=TRANSPORT_STREAMABLE_HTTP,
                            url=f"http://127.0.0.1:{dead_port}/mcp",
                            allow_local_endpoint=True,
                            timeout_seconds=1.5,
                            min_profile="safe",
                            approved_by_owner=True,
                        )
                    ),
                    [],
                )

                # Configure OAuthStore + ExecutionApprovals for multiple clients
                oauth_db = OAuthStore(
                    root / "oauth" / "connections.sqlite3",
                    issuer="http://127.0.0.1:8000",
                    resource_url="http://127.0.0.1:8000/mcp",
                )
                for cid, cname in (
                    ("client-safe", "Safe Client"),
                    ("client-allow-a", "Allow A"),
                    ("client-allow-b", "Allow B"),
                    ("client-pending", "Pending"),
                ):
                    oauth_db.save_client(
                        OAuthClientInformationFull(
                            client_id=cid,
                            client_name=cname,
                            redirect_uris=[AnyUrl("http://localhost/cb")],
                            scope="mcp:read",
                        )
                    )
                oauth_db.mark_approved("client-safe")
                oauth_db.mark_approved("client-allow-a")
                oauth_db.mark_approved("client-allow-b")

                execution = ExecutionApprovals(oauth_db)
                execution.set_client_profile("client-safe", "safe")
                execution.set_client_profile("client-allow-a", "allowlist")
                execution.set_client_profile("client-allow-b", "allowlist")

                p_safe = AccessToken(token=downstream_secret, client_id="client-safe", scopes=["mcp:read"])
                p_allow_a = AccessToken(token=downstream_secret, client_id="client-allow-a", scopes=["mcp:read"])
                p_allow_b = AccessToken(token=downstream_secret, client_id="client-allow-b", scopes=["mcp:read"])
                p_pending = AccessToken(token=downstream_secret, client_id="client-pending", scopes=["mcp:read"])

                redactor = SecretRedactor([downstream_secret])
                router = GatewayRouter(store, redactor=redactor)

                async def _scenario() -> None:
                    try:
                        statuses = await router.refresh_all()
                        by_id = {s.server_id: s for s in statuses}
                        self.assertEqual(by_id["stdio_srv"].health, "healthy")
                        self.assertEqual(by_id["http_srv"].health, "healthy")
                        self.assertEqual(by_id["sse_srv"].health, "healthy")
                        self.assertEqual(by_id["dead_srv"].health, "error")

                        # Safe client sees only SSE tool; pending client sees zero; allowlist sees stdio + http + sse minus denied
                        safe_names = {t.name for t in router.list_authorized_tools(p_safe, execution)}
                        self.assertIn("sse_srv__sse_ping", safe_names)
                        self.assertNotIn("stdio_srv__echo_text", safe_names)
                        self.assertNotIn("http_srv__remote_add", safe_names)
                        self.assertEqual(router.list_authorized_tools(p_pending, execution), [])

                        allow_names = {t.name for t in router.list_authorized_tools(p_allow_a, execution)}
                        self.assertIn("stdio_srv__echo_text", allow_names)
                        self.assertIn("stdio_srv__render_preview", allow_names)
                        self.assertIn("stdio_srv__collide", allow_names)
                        self.assertIn("http_srv__collide", allow_names)
                        self.assertIn("http_srv__remote_add", allow_names)
                        self.assertIn("sse_srv__sse_ping", allow_names)
                        self.assertNotIn("stdio_srv__denied_tool", allow_names)

                        # Fail-closed denial on direct call for safe / pending / denied_tool
                        with self.assertRaises(PermissionError):
                            await router.call_authorized_tool("stdio_srv__echo_text", {"text": "hi"}, p_safe, execution)
                        with self.assertRaises(PermissionError):
                            await router.call_authorized_tool("sse_srv__sse_ping", {}, p_pending, execution)
                        with self.assertRaises(PermissionError):
                            await router.call_authorized_tool("stdio_srv__denied_tool", {}, p_allow_a, execution)

                        # Calls across all 3 transports succeed for authorized client
                        r_stdio = await router.call_authorized_tool(
                            "stdio_srv__echo_text", {"text": "hello"}, p_allow_a, execution
                        )
                        self.assertIn("stdio:hello|has_secret=yes", r_stdio.content[0].text)

                        r_http = await router.call_authorized_tool(
                            "http_srv__remote_add", {"a": 19, "b": 23}, p_allow_a, execution
                        )
                        self.assertEqual(r_http.content[0].text, "42")

                        r_sse = await router.call_authorized_tool(
                            "sse_srv__sse_ping", {"msg": "ok"}, p_safe, execution
                        )
                        self.assertEqual(r_sse.content[0].text, "sse:ok")

                        # Collision routing targets distinct backends
                        c1 = await router.call_authorized_tool("stdio_srv__collide", {}, p_allow_a, execution)
                        c2 = await router.call_authorized_tool("http_srv__collide", {}, p_allow_a, execution)
                        self.assertTrue(c1.content[0].text.startswith("from_stdio_pid="))
                        self.assertEqual(c2.content[0].text, "from_streamable_http")

                        # Session isolation: allow_a vs allow_b obtain separate stdio PIDs & HTTP sessions
                        c1_b = await router.call_authorized_tool("stdio_srv__collide", {}, p_allow_b, execution)
                        self.assertNotEqual(c1.content[0].text, c1_b.content[0].text)
                        await router.call_authorized_tool(
                            "http_srv__remote_add", {"a": 1, "b": 2}, p_allow_b, execution
                        )
                        self.assertGreaterEqual(len(observed["session_ids"]), 2)
                        self.assertTrue(
                            all(downstream_secret not in h for h in observed["auth_headers"])
                        )

                        # Multimodal content + structured_content
                        r_mm = await router.call_authorized_tool(
                            "stdio_srv__render_preview", {"label": "bracket"}, p_allow_a, execution
                        )
                        self.assertTrue(any(isinstance(b, TextContent) for b in r_mm.content))
                        self.assertTrue(any(isinstance(b, ImageContent) for b in r_mm.content))
                        self.assertEqual(r_mm.structured_content["label"], "bracket")

                        # Secret redaction in both TextContent and structured_content
                        r_leak = await router.call_authorized_tool(
                            "stdio_srv__leak_secret", {}, p_allow_a, execution
                        )
                        self.assertNotIn(stdio_secret, r_leak.content[0].text)
                        self.assertNotIn(stdio_secret, json.dumps(r_leak.structured_content))

                        # max_response_bytes limit enforced
                        with self.assertRaises(ValueError):
                            await router.call_authorized_tool("stdio_srv__large_payload", {}, p_allow_a, execution)

                        # Dynamic tool + notifications/tools/list_changed updates catalog cleanly
                        await router.call_authorized_tool("stdio_srv__unlock_dynamic_tool", {}, p_allow_a, execution)
                        await asyncio.sleep(0.15)
                        await router.sync_dirty()
                        after_names = {t.name for t in router.list_authorized_tools(p_allow_a, execution)}
                        self.assertIn("stdio_srv__dynamic_ping", after_names)
                        r_dyn = await router.call_authorized_tool("stdio_srv__dynamic_ping", {}, p_allow_a, execution)
                        self.assertEqual(r_dyn.content[0].text, "dynamic_pong")

                        # Downstream MCPServer middleware test (fails closed on safe + routes allowlist)
                        class _Ctx:
                            def __init__(self, method: str, params=None) -> None:
                                self.method = method
                                self.params = params or {}

                        mw = make_tool_middleware(oauth_db, execution, gateway_router=router)
                        with patch("backend.tool_permissions.get_access_token", return_value=p_safe):
                            with self.assertRaises(Exception) as cm_forbid:
                                await mw(_Ctx("tools/call", {"name": "http_srv__remote_add", "arguments": {"a": 1, "b": 2}}), None)
                            self.assertEqual(getattr(cm_forbid.exception, "code", None), FORBIDDEN_TOOL)

                        with patch("backend.tool_permissions.get_access_token", return_value=p_allow_a):
                            res = await mw(
                                _Ctx("tools/call", {"name": "http_srv__remote_add", "arguments": {"a": 5, "b": 7}}),
                                None,
                            )
                            self.assertEqual(res.content[0].text, "12")

                        # Revoke / emergency stop blocks immediately on next call
                        oauth_db.set_emergency_stop(True)
                        with self.assertRaises(PermissionError):
                            await router.call_authorized_tool("sse_srv__sse_ping", {}, p_safe, execution)
                    finally:
                        await router.close_all()

                asyncio.run(_scenario())

                # Verify loop guard catches own instance_id / max hops cleanly (unit + live HTTP ASGI middleware)
                self.assertIsNotNone(check_loop_headers({GATEWAY_ID_HEADER: router.instance_id}, router.instance_id))
                self.assertIsNotNone(check_loop_headers({GATEWAY_HOP_HEADER: "2"}, router.instance_id))

                from tests.fixtures.n07a_environment import assert_server_isolated, isolated_server

                srv_root = root / "srv_iso"
                with isolated_server(srv_root) as backend_srv:
                    assert_server_isolated(backend_srv, srv_root)
                    loop_app = backend_srv.build_app()

                    async def _http_loop_check() -> int:
                        transport = httpx.ASGITransport(app=loop_app)
                        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as cli:
                            resp = await cli.post(
                                "/mcp",
                                json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                                headers={
                                    "Host": "127.0.0.1:8000",
                                    GATEWAY_ID_HEADER: backend_srv.GATEWAY_ROUTER.instance_id,
                                },
                            )
                            return resp.status_code

                    self.assertEqual(asyncio.run(_http_loop_check()), 400)

    def test_gateway_gui_page_discovery_and_redacted_export(self) -> None:
        i18n.set_language(LANG_RU)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            page = GatewayPage(config_path=root / "gateway" / "servers.json")
            self.assertFalse(page.table_card.isVisibleTo(page))
            self.assertTrue(page.empty_state.isVisibleTo(page))

            # Configure real stdio fixture server via Store (approved)
            page.store.upsert(
                UpstreamServerProfile(
                    server_id="stdio_gui",
                    name="GUI Stdio Test",
                    transport=TRANSPORT_STDIO,
                    command=sys.executable,
                    args=(str(STDIO_FIXTURE),),
                    approved_by_owner=True,
                    enabled=True,
                ),
                secret_env={"TEST_GATEWAY_SECRET": "gui-secret-999"},
            )
            page.reload()
            self.assertEqual(page.server_table.rowCount(), 1)
            self.assertFalse(page.empty_state.isVisibleTo(page))

            # Discover tools synchronously & inspect JSON schema
            statuses = page.refresh_servers_sync()
            self.assertEqual(statuses[0].health, "healthy")
            self.assertGreaterEqual(statuses[0].tool_count, 4)
            self.assertGreaterEqual(page.tools_table.rowCount(), 4)
            self.assertIn('"properties"', page.schema_view.toPlainText())

            # Redacted export contains zero plaintext secret
            exported = page.export_redacted_text()
            self.assertNotIn("gui-secret-999", exported)

            # Toggle & delete with confirmation
            page._toggle_selected()
            self.assertFalse(page.store.get("stdio_gui").enabled)  # type: ignore[union-attr]
            with patch.object(SilentMessageBox, "question", return_value=SilentMessageBox.StandardButton.Yes):
                page._delete_selected()
            self.assertIsNone(page.store.get("stdio_gui"))
            page.close()

    def test_gateway_page_interactive_tool_toggles_persistence_sync_and_error_rollback(self) -> None:
        i18n.set_language(LANG_RU)
        theme.apply(self.app, theme.THEME_DARK)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "gateway" / "servers.json"
            with patch.dict(os.environ, {"MCP_SECRETS_DIR": str(root / "secrets")}):
                page = GatewayPage(config_path=cfg_path)
                try:
                    for sid, label in (("srv_a", "Server A"), ("srv_b", "Server B")):
                        self.assertEqual(
                            page.store.upsert(
                                UpstreamServerProfile(
                                    server_id=sid,
                                    name=label,
                                    transport=TRANSPORT_STDIO,
                                    command=sys.executable,
                                    args=(str(STDIO_FIXTURE),),
                                    approved_by_owner=True,
                                    enabled=True,
                                )
                            ),
                            [],
                        )
                    page.reload()
                    statuses = page.refresh_servers_sync()
                    self.assertEqual([st.health for st in statuses], ["healthy", "healthy"])

                    page.server_table.selectRow(0)
                    self.app.processEvents()
                    self.assertIn("echo_text", page._tool_switches)
                    self.assertIn("collide", page._tool_switches)

                    # All switches interactive (no read-only lock) and localized across RU/EN & themes.
                    for sw in page._tool_switches.values():
                        self.assertIsInstance(sw, ToggleSwitch)
                        self.assertTrue(sw.isEnabled())
                        self.assertFalse(bool(sw.property("referenceReadOnly")))
                        self.assertTrue(sw.isChecked())
                    self.assertFalse(hasattr(page, "tool_policy_note"))
                    for lang in (LANG_EN, LANG_RU):
                        i18n.set_language(lang)
                        for mode in theme.THEME_MODES:
                            theme.apply(self.app, mode)
                            page.retranslate()
                            page.apply_theme()
                            self.assertEqual(page.tool_policy_info.toolTip(), tr("gateway.reference.policy_note"))
                            self.assertNotIn("gateway.reference.", page._tool_switches["echo_text"].toolTip())

                    # 1. Disable single tool on srv_a -> srv_b identical tool remains enabled.
                    page._tool_switches["echo_text"].setChecked(False)
                    self.app.processEvents()
                    prof_a = page.store.get("srv_a")
                    prof_b = page.store.get("srv_b")
                    assert prof_a is not None and prof_b is not None
                    self.assertFalse(prof_a.is_tool_allowed("echo_text"))
                    self.assertTrue(prof_a.is_tool_allowed("collide"))
                    self.assertTrue(prof_b.is_tool_allowed("echo_text"))
                    self.assertTrue(prof_b.is_tool_allowed("collide"))

                    # Rediscovery preserves disabled tool and does not widen permissions.
                    page.refresh_servers_sync("srv_a")
                    self.app.processEvents()
                    self.assertFalse(page._tool_switches["echo_text"].isChecked())
                    self.assertTrue(page._tool_switches["collide"].isChecked())

                    # Fresh GatewayPage instance (simulated restart) preserves persisted switch state.
                    restarted = GatewayPage(config_path=cfg_path)
                    try:
                        restarted._catalog_by_server = {
                            k: list(v) for k, v in page._catalog_by_server.items()
                        }
                        restarted.reload()
                        restarted.server_table.selectRow(0)
                        self.app.processEvents()
                        self.assertFalse(restarted._tool_switches["echo_text"].isChecked())
                        self.assertTrue(restarted._tool_switches["collide"].isChecked())

                        # 2. Disable ALL remaining tools of srv_a.
                        for raw_name, sw in list(restarted._tool_switches.items()):
                            if sw.isChecked():
                                sw.setChecked(False)
                                self.app.processEvents()
                                self.assertIn(raw_name, restarted.store.get("srv_a").denied_tools)  # type: ignore[union-attr]
                        prof_all_off = restarted.store.get("srv_a")
                        assert prof_all_off is not None
                        self.assertTrue(prof_all_off.allowed_tools)
                        for entry in restarted._catalog_by_server["srv_a"]:
                            self.assertFalse(prof_all_off.is_tool_allowed(entry.raw_name))
                        self.assertFalse(prof_all_off.is_tool_allowed("brand_new_future_tool"))

                        # Re-enable ONLY one tool -> others remain disabled.
                        restarted._tool_switches["collide"].setChecked(True)
                        self.app.processEvents()
                        prof_one = restarted.store.get("srv_a")
                        assert prof_one is not None
                        self.assertTrue(prof_one.is_tool_allowed("collide"))
                        self.assertFalse(prof_one.is_tool_allowed("echo_text"))
                        self.assertFalse(prof_one.is_tool_allowed("brand_new_future_tool"))

                        # 3. Dialog synchronization (inline toggle -> dialog -> inline toggle).
                        dlg = GatewayServerDialog(restarted.store, existing=prof_one, is_new=False, parent=restarted)
                        try:
                            self.assertIn("collide", dlg.allowed_tools_edit.text())
                            self.assertIn("echo_text", dlg.denied_tools_edit.text())
                            dlg.allowed_tools_edit.setText("echo_text, collide")
                            dlg.denied_tools_edit.setText("")
                            dlg._on_accept()
                            restarted.reload()
                            restarted.server_table.selectRow(0)
                            self.app.processEvents()
                            self.assertTrue(restarted._tool_switches["echo_text"].isChecked())
                            self.assertTrue(restarted._tool_switches["collide"].isChecked())
                            self.assertFalse(restarted._tool_switches["render_preview"].isChecked())
                        finally:
                            dlg.close()

                        # 4. Save error reverts toggle and emits single toast message without duplicate modal dialog.
                        err_events: list[tuple[str, str]] = []
                        restarted.status_message.connect(lambda msg, lvl: err_events.append((msg, lvl)))
                        with (
                            patch.object(restarted.store, "save", side_effect=OSError("disk full")),
                            patch.object(SilentMessageBox, "warning") as warn_mock,
                        ):
                            restarted._tool_switches["echo_text"].setChecked(False)
                            self.app.processEvents()
                        warn_mock.assert_not_called()
                        self.assertTrue(restarted._tool_switches["echo_text"].isChecked())
                        self.assertTrue(restarted.store.get("srv_a").is_tool_allowed("echo_text"))  # type: ignore[union-attr]
                        self.assertTrue(any(lvl == "err" and "disk full" in msg for msg, lvl in err_events))

                        # 4b. Bulk "Disable all" and "Enable all" act atomically across ALL server tools even when filtered,
                        # and NEVER emit success/ok toasts (toggle + counter is sufficient visual confirmation).
                        ok_events: list[tuple[str, str]] = []
                        restarted.status_message.connect(lambda msg, lvl: ok_events.append((msg, lvl)))
                        restarted.tool_search.setText("echo")
                        self.app.processEvents()
                        with patch.object(restarted.store, "save", wraps=restarted.store.save) as save_spy:
                            restarted.disable_all_tools_btn.click()
                            self.app.processEvents()
                            self.assertEqual(save_spy.call_count, 1)
                        prof_bulk_off = restarted.store.get("srv_a")
                        assert prof_bulk_off is not None
                        for entry in restarted._catalog_by_server["srv_a"]:
                            self.assertFalse(prof_bulk_off.is_tool_allowed(entry.raw_name))
                        self.assertFalse(restarted.disable_all_tools_btn.isEnabled())
                        self.assertTrue(restarted.enable_all_tools_btn.isEnabled())
                        self.assertEqual(ok_events, [])

                        with patch.object(restarted.store, "save", wraps=restarted.store.save) as save_spy:
                            restarted.enable_all_tools_btn.click()
                            self.app.processEvents()
                            self.assertEqual(save_spy.call_count, 1)
                        prof_bulk_on = restarted.store.get("srv_a")
                        assert prof_bulk_on is not None
                        for entry in restarted._catalog_by_server["srv_a"]:
                            self.assertTrue(prof_bulk_on.is_tool_allowed(entry.raw_name))
                        self.assertEqual(ok_events, [])
                        restarted.tool_search.clear()
                        self.app.processEvents()
                        restarted._tool_switches["echo_text"].setChecked(False)
                        restarted._tool_switches["echo_text"].setChecked(True)
                        self.app.processEvents()
                        self.assertEqual(ok_events, [])

                        # 4c. Live localization updates Gateway tool descriptions without translating raw tool names/schemas.
                        restarted._catalog_by_server["srv_a"][0] = UpstreamToolEntry(
                            "srv_a__echo_text",
                            "srv_a",
                            "echo_text",
                            "Upstream echo",
                            {"type": "object", "properties": {"text": {"type": "string"}}},
                            descriptions={"ru": "Повтор текста в RU", "en": "Echo text in EN"},
                        )
                        restarted._on_server_selected()
                        i18n.set_language(LANG_RU)
                        self.app.processEvents()
                        self.assertEqual(restarted.tools_table.item(0, 1).text(), "echo_text")
                        self.assertEqual(restarted.tools_table.item(0, 2).text(), "Повтор текста в RU")
                        i18n.set_language(LANG_EN)
                        self.app.processEvents()
                        self.assertEqual(restarted.tools_table.item(0, 1).text(), "echo_text")
                        self.assertEqual(restarted.tools_table.item(0, 2).text(), "Echo text in EN")
                        i18n.set_language(LANG_RU)
                        self.app.processEvents()

                        # 5. Disabled/unapproved server preserves enabled=False / approved_by_owner=False.
                        restarted.store.upsert(
                            UpstreamServerProfile(
                                server_id="srv_inactive",
                                name="Inactive",
                                transport=TRANSPORT_STDIO,
                                command="python",
                                enabled=False,
                                approved_by_owner=False,
                            )
                        )
                        restarted._catalog_by_server["srv_inactive"] = [
                            UpstreamToolEntry("srv_inactive__ping", "srv_inactive", "ping", "", {}),
                        ]
                        restarted.reload()
                        restarted.server_table.selectRow(2)
                        self.app.processEvents()
                        self.assertEqual(
                            restarted.tool_policy_info.toolTip(),
                            tr("gateway.reference.policy_note_inactive"),
                        )
                        restarted._tool_switches["ping"].setChecked(False)
                        self.app.processEvents()
                        inactive_prof = restarted.store.get("srv_inactive")
                        assert inactive_prof is not None
                        self.assertFalse(inactive_prof.enabled)
                        self.assertFalse(inactive_prof.approved_by_owner)
                        self.assertFalse(inactive_prof.is_tool_allowed("ping"))
                    finally:
                        restarted.close()
                finally:
                    page.close()

    def test_gateway_live_tool_toggle_list_changed_per_client_and_post_connect_recheck(self) -> None:
        from tests.fixtures.n07a_environment import isolated_server

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with isolated_server(root / "srv_iso") as backend_srv:
                store = backend_srv.GATEWAY_STORE
                gui_store = GatewayConfigStore(store.path, secret_store=store.secrets)

                for sid, label in (("srv_a", "Stdio A"), ("srv_b", "Stdio B")):
                    self.assertEqual(
                        gui_store.upsert(
                            UpstreamServerProfile(
                                server_id=sid,
                                name=label,
                                transport=TRANSPORT_STDIO,
                                command=sys.executable,
                                args=(str(STDIO_FIXTURE),),
                                min_profile="allowlist",
                                approved_by_owner=True,
                                enabled=True,
                            )
                        ),
                        [],
                    )

                oauth_db = backend_srv.oauth_provider.store
                execution = backend_srv.oauth_execution
                assert oauth_db is not None and execution is not None
                for cid in ("c_allow", "c_safe", "c_restricted"):
                    oauth_db.save_client(
                        OAuthClientInformationFull(
                            client_id=cid,
                            client_name=cid,
                            redirect_uris=[AnyUrl("http://127.0.0.1/cb")],
                            scope="mcp:read",
                        )
                    )
                    oauth_db.mark_approved(cid)
                execution.set_client_profile("c_allow", "allowlist")
                execution.set_client_profile("c_safe", "safe")
                execution.set_client_profile("c_restricted", "allowlist")
                execution.set_client_tool_policy("c_restricted", denied_tools=["srv_a__echo_text"])

                p_allow = AccessToken(token="t1", client_id="c_allow", scopes=["mcp:read"])
                p_safe = AccessToken(token="t2", client_id="c_safe", scopes=["mcp:read"])
                p_restricted = AccessToken(token="t3", client_id="c_restricted", scopes=["mcp:read"])
                p_no_scope = AccessToken(token="t4", client_id="c_allow", scopes=["other"])

                class _FakeSession:
                    def __init__(self) -> None:
                        self.list_changed_count = 0

                    async def send_tool_list_changed(self) -> None:
                        self.list_changed_count += 1

                class _Ctx:
                    def __init__(self, method: str, params=None, session=None) -> None:  # noqa: ANN001
                        self.method = method
                        self.params = params or {}
                        self.session = session

                async def _noop_next(_ctx):  # noqa: ANN001
                    return {"tools": []}

                router = backend_srv.GATEWAY_ROUTER
                tracker = backend_srv.SESSION_TRACKER
                mw = make_tool_middleware(
                    oauth_db,
                    execution,
                    gateway_router=router,
                    session_tracker=tracker,
                )

                async def _scenario() -> None:
                    session = _FakeSession()
                    try:
                        # 1. Live client lists tools; session_tracker records full gateway baseline.
                        with patch("backend.tool_permissions.get_access_token", return_value=p_allow):
                            res0 = await mw(_Ctx("tools/list", session=session), _noop_next)
                        names0 = {t.name for t in res0["tools"]}
                        self.assertIn("srv_a__echo_text", names0)
                        self.assertIn("srv_a__collide", names0)
                        self.assertIn("srv_b__echo_text", names0)

                        # 2. Separate-process GUI disables srv_a/echo_text -> policy fingerprint & list_changed fire.
                        fp_before = backend_srv._policy_fingerprint()
                        srv_a_known = [e.raw_name for e in router.catalog_entries("srv_a")]
                        gui_store.set_tool_enabled("srv_a", "echo_text", False, known_tools=srv_a_known)
                        self.assertNotEqual(backend_srv._policy_fingerprint(), fp_before)
                        await tracker.check_and_notify()
                        self.assertEqual(session.list_changed_count, 1)

                        with patch("backend.tool_permissions.get_access_token", return_value=p_allow):
                            res1 = await mw(_Ctx("tools/list", session=session), _noop_next)
                            names1 = {t.name for t in res1["tools"]}
                            self.assertNotIn("srv_a__echo_text", names1)
                            self.assertIn("srv_b__echo_text", names1)

                            # Direct call using previously known namespaced_name MUST fail closed.
                            with self.assertRaises(Exception) as cm_denied:
                                await mw(
                                    _Ctx("tools/call", {"name": "srv_a__echo_text", "arguments": {"text": "x"}}, session),
                                    _noop_next,
                                )
                            self.assertEqual(getattr(cm_denied.exception, "code", None), FORBIDDEN_TOOL)

                            # Identical raw tool on srv_b STILL works.
                            res_b = await mw(
                                _Ctx("tools/call", {"name": "srv_b__echo_text", "arguments": {"text": "ok"}}, session),
                                _noop_next,
                            )
                            self.assertIn("stdio:ok", res_b.content[0].text)

                        # 3. Unlock dynamic tool on srv_a before disabling all known tools & before sync_dirty().
                        with patch("backend.tool_permissions.get_access_token", return_value=p_allow):
                            await mw(
                                _Ctx("tools/call", {"name": "srv_a__unlock_dynamic_tool", "arguments": {}}, session),
                                _noop_next,
                            )
                        await asyncio.sleep(0.15)
                        for raw_name in srv_a_known:
                            gui_store.set_tool_enabled("srv_a", raw_name, False, known_tools=srv_a_known)
                        await tracker.check_and_notify()
                        self.assertEqual(session.list_changed_count, 2)

                        # Rediscovery on srv_a discovers dynamic_ping, but MUST NOT widen permissions.
                        await router.sync_dirty()
                        await router.refresh_server("srv_a")
                        with patch("backend.tool_permissions.get_access_token", return_value=p_allow):
                            res_all_off = await mw(_Ctx("tools/list", session=session), _noop_next)
                        names_all_off = {t.name for t in res_all_off["tools"]}
                        self.assertFalse(any(n.startswith("srv_a__") for n in names_all_off))
                        self.assertIn("srv_b__echo_text", names_all_off)

                        # 4. Re-enable ONLY echo_text on srv_a -> only echo_text returns; dynamic_ping remains blocked.
                        gui_store.set_tool_enabled("srv_a", "echo_text", True, known_tools=srv_a_known)
                        await tracker.check_and_notify()
                        self.assertEqual(session.list_changed_count, 3)
                        with patch("backend.tool_permissions.get_access_token", return_value=p_allow):
                            res_one_on = await mw(_Ctx("tools/list", session=session), _noop_next)
                        srv_a_visible = {t.name for t in res_one_on["tools"] if t.name.startswith("srv_a__")}
                        self.assertEqual(srv_a_visible, {"srv_a__echo_text"})

                        # 5. Per-client restrictions, scopes, & emergency stop stay enforced even when global toggle is ON.
                        for denied_principal in (p_safe, p_restricted, p_no_scope):
                            self.assertFalse(
                                any(t.name == "srv_a__echo_text" for t in router.list_authorized_tools(denied_principal, execution))
                            )
                            with self.assertRaises(PermissionError):
                                await router.call_authorized_tool("srv_a__echo_text", {"text": "nope"}, denied_principal, execution)

                        oauth_db.set_emergency_stop(True)
                        with self.assertRaises(PermissionError):
                            await router.call_authorized_tool("srv_a__echo_text", {"text": "nope"}, p_allow, execution)
                        oauth_db.set_emergency_stop(False)

                        # 6. Post-connect re-check: revoke tool permission mid-_get_or_connect before handle.call_tool.
                        orig_get_or_connect = router._get_or_connect
                        called_upstream = 0

                        async def _racing_connect(prof, client_id):  # noqa: ANN001
                            handle = await orig_get_or_connect(prof, client_id)
                            orig_call = handle.call_tool

                            async def _wrapped_call(raw_name, arguments):  # noqa: ANN001
                                nonlocal called_upstream
                                called_upstream += 1
                                return await orig_call(raw_name, arguments)

                            handle.call_tool = _wrapped_call  # type: ignore[method-assign]
                            gui_store.set_tool_enabled("srv_a", "echo_text", False, known_tools=srv_a_known)
                            return handle

                        with patch.object(router, "_get_or_connect", side_effect=_racing_connect):
                            with self.assertRaises(PermissionError):
                                await router.call_authorized_tool(
                                    "srv_a__echo_text", {"text": "race"}, p_allow, execution
                                )
                        self.assertEqual(called_upstream, 0)
                    finally:
                        await router.close_all()

                asyncio.run(_scenario())


if __name__ == "__main__":
    unittest.main()
