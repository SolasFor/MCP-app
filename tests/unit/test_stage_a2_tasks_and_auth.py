"""Unit tests for Stage A2 Blocks B, C, and D: tasks, non-blocking tools, tunnel log filter, and auth aggregation."""
from __future__ import annotations

import asyncio
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import uuid
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from app.core.logging_manager import LogConfig, LoggingManager
from app.core.redaction import SecretRedactor
from app.core.tunnel_log import TunnelLogDisplayFilter, classify_tunnel_event
from backend.auth_log_aggregator import AuthRejectionAggregator
from backend.tasks.errors import (
    ALL_TASK_ERROR_CODES,
    TASK_INVALID_ARGUMENT,
    TASK_QUEUE_FULL,
    classify_task_exception,
)
from backend.tasks.models import TaskSpec
from backend.tasks.store import IdempotencyConflictError, TaskStore
from backend.tool_permissions import make_tool_middleware
from backend.tool_registry import DEFAULT_REGISTRY
from tests.fixtures.n07a_environment import isolated_env

_REPO_ROOT = Path(__file__).resolve().parents[2]

_ISOLATED_SERVER_AUTH_SCRIPT = r"""
import gc
import logging
import sys
from pathlib import Path

from starlette.testclient import TestClient

repo_root = Path(sys.argv[1]).resolve()
temp_root = Path(sys.argv[2]).resolve()
sentinel_appdata_mcp = Path(sys.argv[3]).resolve()
canary = sys.argv[4]
sys.path.insert(0, str(repo_root))

from tests.fixtures.n07a_environment import assert_server_isolated, close_server
import backend.server as srv

try:
    assert_server_isolated(srv, temp_root)
    assert not Path(srv.AUDIT_LOG).resolve().is_relative_to(sentinel_appdata_mcp)

    srv.logger.info("isolation-canary=%s", canary)
    with TestClient(srv.build_app()) as client:
        r_unauth = client.get("/mcp")
        assert r_unauth.status_code == 401, r_unauth.status_code
        assert "www-authenticate" in {k.lower() for k in r_unauth.headers}

        r_bad = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer canary-invalid-bearer-{canary}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert r_bad.status_code == 401, r_bad.status_code
        assert "www-authenticate" in {k.lower() for k in r_bad.headers}

        r_bearer_get = client.get(
            "/mcp",
            headers={"Authorization": f"Bearer {srv.SECRET_TOKEN}"},
        )
        assert r_bearer_get.status_code == 405, r_bearer_get.status_code

        r_prm = client.get("/.well-known/oauth-protected-resource/mcp")
        assert r_prm.status_code == 200, r_prm.status_code
        r_oas = client.get("/.well-known/oauth-authorization-server")
        assert r_oas.status_code == 200, r_oas.status_code

    srv._LOGGING_MGR.flush(timeout=2.0)
    audit_text = srv.AUDIT_LOG.read_text(encoding="utf-8") if srv.AUDIT_LOG.is_file() else ""
    assert canary in audit_text
    assert f"canary-invalid-bearer-{canary}" not in audit_text
    assert srv.SECRET_TOKEN not in audit_text
finally:
    close_server(srv)
    logging.shutdown()
    for lname in ("", "MCPApp", "uvicorn", "uvicorn.error", "uvicorn.access"):
        lgr = logging.getLogger(lname)
        for h in list(lgr.handlers):
            lgr.removeHandler(h)
            try:
                h.close()
            except Exception:
                pass
        assert not any(isinstance(h, logging.FileHandler) for h in lgr.handlers)
    gc.collect()
    gc.collect()
"""


def _read_log_offsets(base: Path | None) -> dict[str, int]:
    if base is None or not base.is_dir():
        return {}
    offsets: dict[str, int] = {}
    for rel in (
        "logs/mcp_audit.log",
        "logs/mcp_execution_audit.jsonl",
        "logs/security_events.jsonl",
        "logs/oauth.log",
        "logs/backend.log",
        "logs/tasks.log",
    ):
        p = base / rel
        if p.is_file():
            try:
                offsets[rel] = p.stat().st_size
            except OSError:
                pass
    return offsets


def _read_appended_text(base: Path | None, before_offsets: dict[str, int]) -> str:
    if base is None or not base.is_dir():
        return ""
    chunks: list[str] = []
    for rel, start_off in before_offsets.items():
        p = base / rel
        if p.is_file():
            try:
                data = p.read_bytes()
                if len(data) > start_off:
                    chunks.append(data[start_off:].decode("utf-8", errors="replace"))
            except OSError:
                pass
    return "\n".join(chunks)


def _snapshot_nonlog_stores(base: Path | None) -> dict[str, tuple[int, int]]:
    if base is None or not base.is_dir():
        return {}
    snap: dict[str, tuple[int, int]] = {}
    for sub in ("oauth", "secrets", "tasks"):
        target = base / sub
        if not target.is_dir():
            continue
        for item in target.rglob("*"):
            if item.is_file():
                try:
                    st = item.stat()
                    snap[str(item.relative_to(base))] = (st.st_size, st.st_mtime_ns)
                except OSError:
                    pass
    return snap


class _SlowGatewayRouter:
    def __init__(self) -> None:
        self.called = 0

    async def ensure_initialized(self) -> None:
        self.called += 1
        await asyncio.sleep(0.5)

    async def sync_dirty(self) -> None:
        self.called += 1

    async def list_authorized_tools(self, _principal, _execution):  # noqa: ANN001
        return []

    def is_gateway_tool(self, _name: str) -> bool:
        return False


class StageA2TasksAndAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_builtin_tool_call_skips_gateway_sync_and_does_not_stall(self) -> None:
        router = _SlowGatewayRouter()
        restrict_tools = make_tool_middleware(
            store=None,
            execution=None,
            registry=DEFAULT_REGISTRY,
            gateway_router=router,
        )

        class _Ctx:
            method = "tools/call"
            session = None
            params = type("P", (), {"name": "server_info"})()

        async def _call_next(_ctx):  # noqa: ANN001
            return "ok"

        res = asyncio.run(restrict_tools(_Ctx(), _call_next))
        self.assertEqual(res, "ok")
        self.assertEqual(router.called, 0)

    def test_task_store_idempotency_conflict_and_error_classification(self) -> None:
        self.assertEqual(len(ALL_TASK_ERROR_CODES), 13)
        store = TaskStore(self.root / "tasks.sqlite3")
        spec1 = TaskSpec(kind="windows", command="echo one")
        rec1, reused1 = store.create_task(
            owner_client_id="client-a",
            profile="full",
            title="t1",
            spec=spec1,
            idempotency_key="idem-1",
        )
        self.assertFalse(reused1)

        # Identical parameters return existing task idempotently.
        rec2, reused2 = store.create_task(
            owner_client_id="client-a",
            profile="full",
            title="t1",
            spec=spec1,
            idempotency_key="idem-1",
        )
        self.assertTrue(reused2)
        self.assertEqual(rec2.task_id, rec1.task_id)

        # Mismatched parameters with same idempotency_key raise IdempotencyConflictError.
        spec_conflict = TaskSpec(kind="windows", command="echo different")
        with self.assertRaises(IdempotencyConflictError) as ctx:
            store.create_task(
                owner_client_id="client-a",
                profile="full",
                title="t1",
                spec=spec_conflict,
                idempotency_key="idem-1",
            )

        err = classify_task_exception(ctx.exception, tool_name="task_start")
        self.assertEqual(err.code, TASK_INVALID_ARGUMENT)
        self.assertEqual(err.category, "idempotency_conflict")

        # Queue concurrency timeout maps to TASK_QUEUE_FULL with category="timeout_queue".
        q_err = classify_task_exception(
            RuntimeError("Task concurrency queue timeout after 30.0s"),
            tool_name="task_start",
        )
        self.assertEqual(q_err.code, TASK_QUEUE_FULL)
        self.assertEqual(q_err.category, "timeout_queue")

        # Verify SQLite WAL mode is enabled at initialization, not reset per call.
        db_file = self.root / "tasks.sqlite3"
        with closing(sqlite3.connect(db_file)) as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(str(mode).lower(), "wal")

    def test_tunnel_log_filter_suppresses_healthy_dns_noise_and_keeps_persistent_log(self) -> None:
        flt = TunnelLogDisplayFilter(window_seconds=60.0)
        dns_line = "2026-12-02T10:00:00Z ERR Failed to refresh DNS local resolver error=lookup region1.v2.argotunnel.com: i/o timeout"
        d1 = flt.process(dns_line, tunnel_healthy=True, now=10.0)
        d2 = flt.process(dns_line, tunnel_healthy=True, now=12.0)
        self.assertEqual(d1.persist_level, "INFO")
        self.assertTrue(d1.suppress_raw)
        self.assertIsNotNone(d1.display_line)
        self.assertIsNone(d2.display_line)

        # Time alone must not re-emit routine healthy DNS messages.
        d3 = flt.process(dns_line, tunnel_healthy=True, now=75.0)
        self.assertIsNone(d3.display_line)
        self.assertTrue(d3.suppress_raw)
        flt.observe_health(False)
        flt.observe_health(True)
        self.assertIsNotNone(flt.process(dns_line, tunnel_healthy=True, now=76.0).display_line)

        # Hard TLS / origin errors are never hidden or downgraded.
        tls_line = "2026-12-02T10:01:00Z ERR Failed to dial to edge error=x509: certificate signed by unknown authority"
        ev = classify_tunnel_event(tls_line)
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev.category, "network_error")
        d_tls = flt.process(tls_line, tunnel_healthy=True, now=76.0)
        self.assertFalse(d_tls.suppress_raw)
        self.assertEqual(d_tls.display_line, tls_line)

        # Persistent LoggingManager keeps tunnel DNS INFO out of errors.log while recording redacted tunnel.log.
        redactor = SecretRedactor()
        redactor.register("super-secret-token-value")
        lm = LoggingManager(self.root / "logs", config=LogConfig(enabled=True, level="INFO"), redactor=redactor)
        try:
            lm.log("tunnel", d1.persist_level, f"{dns_line} token=super-secret-token-value", event_code="tunnel_log")
            lm.flush(timeout=2.0)
            tunnel_rows, _, _ = lm.read_tail_page("tunnel", max_lines=10)
            err_rows, _, _ = lm.read_tail_page("errors", max_lines=10)
            self.assertTrue(
                any(
                    "DNS local resolver" in str(row) and "super-secret-token-value" not in str(row)
                    for row in tunnel_rows
                )
            )
            self.assertEqual(err_rows, [])
        finally:
            lm.shutdown()

    def test_auth_rejection_aggregator_bounds_memory_and_never_leaks_tokens(self) -> None:
        agg = AuthRejectionAggregator(window_seconds=60.0, max_keys=8, summary_threshold=5)
        e1 = agg.record(
            category="missing_bearer",
            status=401,
            method="GET",
            path="/mcp",
            peer="127.0.0.1",
            now=10.0,
        )
        self.assertEqual(len(e1), 1)
        self.assertFalse(e1[0].is_summary)

        # Repeated identical rejections inside window are suppressed until threshold.
        for i in range(4):
            ev = agg.record(
                category="missing_bearer",
                status=401,
                method="GET",
                path="/mcp",
                peer="127.0.0.1",
                now=11.0 + i,
            )
            self.assertEqual(ev, [])

        # 5th suppressed triggers summary event.
        e5 = agg.record(
            category="missing_bearer",
            status=401,
            method="GET",
            path="/mcp",
            peer="127.0.0.1",
            now=16.0,
        )
        self.assertEqual(len(e5), 1)
        self.assertTrue(e5[0].is_summary)
        self.assertEqual(e5[0].count, 5)

        # Flooding unique peer keys stays strictly bounded to max_keys.
        for idx in range(50):
            agg.record(
                category="invalid_bearer",
                status=401,
                method="POST",
                path="/mcp",
                peer=f"10.0.0.{idx}",
                now=20.0 + idx * 0.1,
            )
        self.assertLessEqual(len(agg._buckets), 8)

    def test_unauthenticated_get_mcp_returns_401_under_json_response_mode(self) -> None:
        was_loaded = "backend.server" in sys.modules
        canary = f"stage-a21-{uuid.uuid4().hex}"
        sentinel_appdata = (self.root / "sentinel_appdata_auth").resolve()
        sentinel_mcp_dir = sentinel_appdata / "MCPApp"
        (sentinel_mcp_dir / "logs").mkdir(parents=True, exist_ok=True)
        (sentinel_mcp_dir / "logs" / "mcp_audit.log").write_text("seed-audit\n", encoding="utf-8")
        (sentinel_mcp_dir / "oauth").mkdir(parents=True, exist_ok=True)
        (sentinel_mcp_dir / "oauth" / "state.sqlite3").write_bytes(b"seed")
        before_logs = _read_log_offsets(sentinel_mcp_dir)
        before_stores = _snapshot_nonlog_stores(sentinel_mcp_dir)

        with patch.dict(os.environ, {"APPDATA": str(sentinel_appdata)}, clear=False):
            with tempfile.TemporaryDirectory() as srv_tmp:
                temp_root = Path(srv_tmp).resolve()
                workspace = temp_root / "workspace"
                workspace.mkdir(parents=True, exist_ok=True)
                env = isolated_env(temp_root, MCP_JSON_RESPONSE="1")
                res = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-W",
                        "error::ResourceWarning",
                        "-c",
                        _ISOLATED_SERVER_AUTH_SCRIPT,
                        str(_REPO_ROOT),
                        str(temp_root),
                        str(sentinel_mcp_dir),
                        canary,
                    ],
                    cwd=workspace,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"STDOUT:\n{res.stdout[-1500:]}\nSTDERR:\n{res.stderr[-2500:]}")
                self.assertTrue((temp_root / "logs" / "mcp_audit.log").is_file())
                self.assertTrue((temp_root / "tasks" / "tasks.sqlite3").is_file())
                self.assertEqual("backend.server" in sys.modules, was_loaded)

        self.assertEqual(_read_appended_text(sentinel_mcp_dir, before_logs), "")
        self.assertEqual(_snapshot_nonlog_stores(sentinel_mcp_dir), before_stores)

        # Verify no accidental log files created in repo root or backend/.
        self.assertFalse(any(_REPO_ROOT.glob("*.log")))
        self.assertFalse(any((_REPO_ROOT / "backend").glob("*.log")))

    def test_isolated_server_never_uses_real_user_data_dir(self) -> None:
        canary = f"iso-canary-{uuid.uuid4().hex}"
        sentinel_appdata = (self.root / "sentinel_appdata_probe").resolve()
        sentinel_mcp_dir = sentinel_appdata / "MCPApp"
        (sentinel_mcp_dir / "logs").mkdir(parents=True, exist_ok=True)
        (sentinel_mcp_dir / "logs" / "mcp_audit.log").write_text("seed-audit\n", encoding="utf-8")
        (sentinel_mcp_dir / "oauth").mkdir(parents=True, exist_ok=True)
        (sentinel_mcp_dir / "oauth" / "state.sqlite3").write_bytes(b"seed")
        before_logs = _read_log_offsets(sentinel_mcp_dir)
        before_stores = _snapshot_nonlog_stores(sentinel_mcp_dir)

        with patch.dict(os.environ, {"APPDATA": str(sentinel_appdata)}, clear=False):
            with tempfile.TemporaryDirectory() as srv_tmp:
                temp_root = Path(srv_tmp).resolve()
                env = isolated_env(temp_root)
                probe_code = r"""
import gc, logging, sys
from pathlib import Path
repo_root, temp_root, canary = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), sys.argv[3]
sys.path.insert(0, str(repo_root))
from tests.fixtures.n07a_environment import assert_server_isolated, close_server
import backend.server as srv
try:
    srv.logger.info("isolation-probe=%s", canary)
    srv.EXEC_AUDIT.record(client_id=f"iso-client-{canary}", kind="windows", profile="safe", event="denied", command="echo hi")
    srv.SECURITY_AUDIT.record_event(category="auth", event=f"iso_check_{canary}", outcome="ok", actor="system")
    assert_server_isolated(srv, temp_root)
finally:
    close_server(srv)
    logging.shutdown()
    for lname in ("", "MCPApp", "uvicorn", "uvicorn.error", "uvicorn.access"):
        lgr = logging.getLogger(lname)
        for h in list(lgr.handlers):
            lgr.removeHandler(h)
            try:
                h.close()
            except Exception:
                pass
    gc.collect()
"""
                res = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-W",
                        "error::ResourceWarning",
                        "-c",
                        probe_code,
                        str(_REPO_ROOT),
                        str(temp_root),
                        canary,
                    ],
                    cwd=temp_root,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr[-2500:])
                self.assertIn(canary, (temp_root / "logs" / "mcp_audit.log").read_text(encoding="utf-8"))
                self.assertIn(f"iso-client-{canary}", (temp_root / "mcp_execution_audit.jsonl").read_text(encoding="utf-8"))
                self.assertIn(f"iso_check_{canary}", (temp_root / "logs" / "security_events.jsonl").read_text(encoding="utf-8"))
                self.assertFalse(any((temp_root / "tasks" / "spool").glob("real_*")))

        self.assertEqual(_read_appended_text(sentinel_mcp_dir, before_logs), "")
        self.assertEqual(_snapshot_nonlog_stores(sentinel_mcp_dir), before_stores)


if __name__ == "__main__":
    unittest.main()
