"""Regression tests for logging state preservation, cleanup errors, and server isolation boundaries."""
from __future__ import annotations

import gc
import importlib
import logging
import os
import sys
import tempfile
import threading
import unittest
import uuid
import warnings
from pathlib import Path
from unittest.mock import MagicMock, patch

from starlette.testclient import TestClient

import app.core.logging_manager as logging_manager_mod
from tests.fixtures.n07a_environment import (
    ServerCleanupError,
    ServerCleanupResult,
    _LoggingSnapshot,
    _capture_logging_snapshot,
    _restore_logging_snapshot,
    assert_server_isolated,
    close_server,
    isolated_env,
    isolated_server,
)


class _KeepFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return True


class _CaptureHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


class ServerIsolationLoggingTests(unittest.TestCase):
    def _preserve_logging_around_test(self) -> _LoggingSnapshot:
        snap = _capture_logging_snapshot()
        self.addCleanup(lambda: _restore_logging_snapshot(snap))
        return snap

    def test_root_logger_error_level_and_named_logger_attributes_preserved(self) -> None:
        self._preserve_logging_around_test()
        root_lgr = logging.getLogger()
        mcp_lgr = logging.getLogger("MCPApp")
        uv_lgr = logging.getLogger("uvicorn")
        uv_err_lgr = logging.getLogger("uvicorn.error")
        uv_acc_lgr = logging.getLogger("uvicorn.access")

        root_lgr.setLevel(logging.ERROR)
        mcp_lgr.setLevel(logging.DEBUG)
        mcp_lgr.propagate = False
        uv_lgr.setLevel(logging.WARNING)
        uv_err_lgr.setLevel(logging.CRITICAL)
        uv_acc_lgr.disabled = True
        uv_acc_lgr.propagate = False

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "srv_iso"
            with isolated_server(root) as srv:
                srv.logger.info("inside-isolated-server")

            self.assertEqual(root_lgr.level, logging.ERROR)
            self.assertEqual(mcp_lgr.level, logging.DEBUG)
            self.assertFalse(mcp_lgr.propagate)
            self.assertEqual(uv_lgr.level, logging.WARNING)
            self.assertEqual(uv_err_lgr.level, logging.CRITICAL)
            self.assertTrue(uv_acc_lgr.disabled)
            self.assertFalse(uv_acc_lgr.propagate)

    def test_preexisting_root_uvicorn_mcpapp_and_foreign_filehandler_preserved(self) -> None:
        self._preserve_logging_around_test()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            foreign_root_log = base / "foreign_root.log"
            foreign_mcp_log = base / "foreign_mcp.log"

            root_lgr = logging.getLogger()
            mcp_lgr = logging.getLogger("MCPApp")
            uv_lgr = logging.getLogger("uvicorn")
            uv_err_lgr = logging.getLogger("uvicorn.error")
            uv_acc_lgr = logging.getLogger("uvicorn.access")

            foreign_root_fh = logging.FileHandler(foreign_root_log, encoding="utf-8")
            foreign_mcp_fh = logging.FileHandler(foreign_mcp_log, encoding="utf-8")
            try:
                keep_root_cap = _CaptureHandler()
                keep_uv_cap = _CaptureHandler()
                keep_mcp_filter = _KeepFilter()
                keep_handler_filter = _KeepFilter()
                keep_uv_cap.addFilter(keep_handler_filter)

                root_lgr.setLevel(logging.ERROR)
                root_lgr.addHandler(foreign_root_fh)
                root_lgr.addHandler(keep_root_cap)
                mcp_lgr.addHandler(foreign_mcp_fh)
                mcp_lgr.addFilter(keep_mcp_filter)
                uv_lgr.addHandler(keep_uv_cap)
                uv_err_lgr.addHandler(_CaptureHandler())
                uv_acc_lgr.addHandler(_CaptureHandler())

                prev_handlers_by_name = {
                    name: list(logging.getLogger(name).handlers)
                    for name in ("", "MCPApp", "uvicorn", "uvicorn.error", "uvicorn.access")
                }
                prev_sys_hook = sys.excepthook
                prev_thread_hook = threading.excepthook
                prev_global_mgr = logging_manager_mod._GLOBAL_MANAGER

                with isolated_server(base / "srv_iso") as srv:
                    srv.logger.info("server-active-msg")

                for name, expected_handlers in prev_handlers_by_name.items():
                    self.assertEqual(logging.getLogger(name).handlers, expected_handlers, name)

                self.assertIn(keep_mcp_filter, mcp_lgr.filters)
                self.assertIn(keep_handler_filter, keep_uv_cap.filters)
                self.assertIsNotNone(foreign_root_fh.stream)
                self.assertFalse(foreign_root_fh.stream.closed)
                self.assertIsNotNone(foreign_mcp_fh.stream)
                self.assertFalse(foreign_mcp_fh.stream.closed)

                root_lgr.error("foreign-root-still-works")
                mcp_lgr.error("foreign-mcp-still-works")
                foreign_root_fh.flush()
                foreign_mcp_fh.flush()
                self.assertIn("foreign-root-still-works", foreign_root_log.read_text(encoding="utf-8"))
                self.assertIn("foreign-mcp-still-works", foreign_mcp_log.read_text(encoding="utf-8"))

                self.assertIs(sys.excepthook, prev_sys_hook)
                self.assertIs(threading.excepthook, prev_thread_hook)
                self.assertIs(logging_manager_mod._GLOBAL_MANAGER, prev_global_mgr)
            finally:
                root_lgr.removeHandler(foreign_root_fh)
                mcp_lgr.removeHandler(foreign_mcp_fh)
                foreign_root_fh.close()
                foreign_mcp_fh.close()

    def test_server_created_filehandlers_closed_and_filters_removed_including_standalone_close_server(self) -> None:
        self._preserve_logging_around_test()
        root_lgr = logging.getLogger()
        mcp_lgr = logging.getLogger("MCPApp")
        uv_lgr = logging.getLogger("uvicorn")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            srv_created_fhs: list[logging.FileHandler] = []
            with isolated_server(base / "srv1") as srv:
                srv_created_fhs.extend(
                    h for h in root_lgr.handlers if isinstance(h, logging.FileHandler)
                )
                backend_handler = srv._BACKEND_LOG_HANDLER
                redact_filter = srv._REDACT_FILTER
                self.assertTrue(srv_created_fhs)
                self.assertIn(backend_handler, mcp_lgr.handlers)
                self.assertIn(redact_filter, mcp_lgr.filters)

            for fh in srv_created_fhs:
                self.assertTrue(fh.stream is None or fh.stream.closed)
            for lgr in (root_lgr, mcp_lgr, uv_lgr):
                self.assertNotIn(redact_filter, lgr.filters)
                self.assertNotIn(backend_handler, lgr.handlers)
                for h in lgr.handlers:
                    self.assertNotIn(redact_filter, h.filters)

            # Standalone close_server() must close server FileHandler AND basicConfig StreamHandler,
            # while leaving pre-existing handlers on named loggers intact.
            prev_root = list(root_lgr.handlers)
            prev_uv = list(uv_lgr.handlers)
            root_lgr.handlers = []
            pre_uv_handler = _CaptureHandler()
            uv_lgr.addHandler(pre_uv_handler)
            logging_manager_mod._GLOBAL_MANAGER = None
            srv_root2 = base / "srv2"
            srv2 = None
            try:
                with patch.dict(os.environ, isolated_env(srv_root2), clear=True):
                    sys.modules.pop("backend.server", None)
                    srv2 = importlib.import_module("backend.server")
                    standalone_fhs = [h for h in root_lgr.handlers if isinstance(h, logging.FileHandler)]
                    standalone_redact = srv2._REDACT_FILTER
                    standalone_backend_h = srv2._BACKEND_LOG_HANDLER
                    self.assertEqual(len(standalone_fhs), 1)
                    self.assertGreaterEqual(len(root_lgr.handlers), 2)

                    res = close_server(srv2)
                    srv2 = None
                    self.assertTrue(res.ok)
                    self.assertEqual(root_lgr.handlers, [])
                    self.assertEqual(uv_lgr.handlers, prev_uv + [pre_uv_handler])
                    self.assertNotIn(standalone_redact, uv_lgr.filters)
                    self.assertNotIn(standalone_redact, pre_uv_handler.filters)
                    self.assertNotIn(standalone_backend_h, mcp_lgr.handlers)
                    for fh in standalone_fhs:
                        self.assertTrue(fh.stream is None or fh.stream.closed)
            finally:
                if srv2 is not None:
                    close_server(srv2, raise_on_error=False)
                root_lgr.handlers = prev_root
                uv_lgr.handlers = prev_uv

    def test_cleanup_exceptions_collected_and_surfaced_without_skipping_remaining_cleanup(self) -> None:
        self._preserve_logging_around_test()
        root_lgr = logging.getLogger()
        root_lgr.setLevel(logging.ERROR)
        baseline_cwd = Path.cwd().resolve()

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # 1. isolated_server surfaces ServerCleanupError when body succeeds but cleanup fails,
            #    while still closing AUDIT_LOG, EXEC_AUDIT, LOGGING_MGR, and restoring logging/cwd/env.
            with self.assertRaises(ServerCleanupError) as ctx_err:
                with isolated_server(base / "srv_err") as srv:
                    orig_close = srv.REMOTE_MANAGER.close

                    def _fail_remote_close() -> None:
                        orig_close()
                        raise RuntimeError("simulated-remote-close-failure")

                    srv.REMOTE_MANAGER.close = MagicMock(side_effect=_fail_remote_close)
            self.assertIn("REMOTE_MANAGER", str(ctx_err.exception))
            self.assertIn("simulated-remote-close-failure", str(ctx_err.exception))
            self.assertFalse(ctx_err.exception.result.ok)
            self.assertIn("LOGGING_MGR", ctx_err.exception.result.closed_steps)
            self.assertIn("EXEC_AUDIT", ctx_err.exception.result.closed_steps)
            self.assertEqual(root_lgr.level, logging.ERROR)
            self.assertEqual(Path.cwd().resolve(), baseline_cwd)
            self.assertNotIn("backend.server", sys.modules)

            # 2. Body error preserves primary exception and attaches cleanup failure note.
            with self.assertRaises(ValueError) as ctx_body:
                with isolated_server(base / "srv_body_err") as srv:
                    orig_close2 = srv.REMOTE_MANAGER.close

                    def _fail_remote_close2() -> None:
                        orig_close2()
                        raise RuntimeError("simulated-second-failure")

                    srv.REMOTE_MANAGER.close = MagicMock(side_effect=_fail_remote_close2)
                    raise ValueError("primary-body-error")
            self.assertIn("primary-body-error", str(ctx_body.exception))
            notes = getattr(ctx_body.exception, "__notes__", [])
            self.assertTrue(any("simulated-second-failure" in note for note in notes))

            # 3. close_server(..., raise_on_error=False) returns structured ServerCleanupResult.
            snap = _capture_logging_snapshot()
            logging_manager_mod._GLOBAL_MANAGER = None
            root_lgr.handlers = []
            try:
                with patch.dict(os.environ, isolated_env(base / "srv_direct"), clear=True):
                    sys.modules.pop("backend.server", None)
                    srv_direct = importlib.import_module("backend.server")
                    with patch.object(
                        srv_direct.MANAGED_SERVERS,
                        "close",
                        side_effect=OSError("simulated-managed-close"),
                    ):
                        res = close_server(srv_direct, raise_on_error=False)
                self.assertIsInstance(res, ServerCleanupResult)
                self.assertFalse(res.ok)
                self.assertEqual(len(res.errors), 1)
                self.assertEqual(res.errors[0][0], "MANAGED_SERVERS")
                self.assertIn("LOGGING_MGR", res.closed_steps)
            finally:
                _restore_logging_snapshot(snap)

    def test_assert_server_isolated_enforces_all_new_paths_and_rejects_missing_stores(self) -> None:
        self._preserve_logging_around_test()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            srv_root = base / "srv_iso"
            outside = base / "outside_escape"
            with isolated_server(srv_root) as srv:
                assert_server_isolated(srv, srv_root)

                for attr_name in ("WORKSPACE_DIR", "_SERVERS_DEFAULT_PATH"):
                    with self.subTest(escaped=attr_name), patch.object(srv, attr_name, outside):
                        with self.assertRaises(AssertionError):
                            assert_server_isolated(srv, srv_root)

                with self.subTest(escaped="WORKSPACE_HISTORY.history_dir"), patch.object(
                    srv.WORKSPACE_HISTORY, "history_dir", outside
                ):
                    with self.assertRaises(AssertionError):
                        assert_server_isolated(srv, srv_root)

                with self.subTest(escaped="WORKSPACE_MANAGER.artifacts_dir"), patch.object(
                    srv.WORKSPACE_MANAGER, "artifacts_dir", outside
                ):
                    with self.assertRaises(AssertionError):
                        assert_server_isolated(srv, srv_root)

                with self.subTest(escaped="TASK_MANAGER.artifacts_dir"), patch.object(
                    srv.TASK_MANAGER, "artifacts_dir", outside
                ):
                    with self.assertRaises(AssertionError):
                        assert_server_isolated(srv, srv_root)

                with self.subTest(escaped="SECURITY_AUDIT.desktop_audit_path"), patch.object(
                    srv.SECURITY_AUDIT, "desktop_audit_path", outside / "desktop_policy_audit.jsonl"
                ):
                    with self.assertRaises(AssertionError):
                        assert_server_isolated(srv, srv_root)

                with self.subTest(escaped="env:MCP_EXTENSIONS_DIR"), patch.dict(
                    os.environ, {"MCP_EXTENSIONS_DIR": str(outside / "ext")}, clear=False
                ):
                    with self.assertRaises(AssertionError):
                        assert_server_isolated(srv, srv_root)

                with self.subTest(missing="_SERVER_SECRET_STORE"), patch.object(
                    srv, "_SERVER_SECRET_STORE", None
                ):
                    with self.assertRaises(AssertionError):
                        assert_server_isolated(srv, srv_root)

                with self.subTest(missing="oauth_provider"), patch.object(srv, "oauth_provider", None):
                    with self.assertRaises(AssertionError):
                        assert_server_isolated(srv, srv_root)

    def test_multiple_isolated_server_cycles_emit_zero_resource_warnings(self) -> None:
        self._preserve_logging_around_test()
        with warnings.catch_warnings():
            warnings.simplefilter("error", ResourceWarning)
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                for idx in range(3):
                    with isolated_server(base / f"cycle_{idx}") as srv:
                        srv.logger.info("cycle=%s", idx)
                        with TestClient(srv.build_app()) as tc:
                            self.assertEqual(tc.get("/health").status_code, 200)
                gc.collect()
                gc.collect()

    def test_newly_created_named_logger_state_reset_after_isolated_server(self) -> None:
        self._preserve_logging_around_test()
        root_lgr = logging.getLogger()
        name = f"MCPApp.StageA221.CustomNew.{uuid.uuid4().hex}"
        self.assertNotIn(name, logging.Logger.manager.loggerDict)

        pre_h = _CaptureHandler()
        root_lgr.addHandler(pre_h)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                new_fh = None
                with isolated_server(base / "srv_a"):
                    new_lgr = logging.getLogger(name)
                    new_lgr.setLevel(logging.DEBUG)
                    new_lgr.disabled = True
                    new_lgr.propagate = False
                    new_fh = logging.FileHandler(base / "new_lgr.log", encoding="utf-8")
                    new_lgr.addHandler(new_fh)
                    new_lgr.addHandler(_CaptureHandler())
                    new_lgr.addHandler(pre_h)
                    new_lgr.addFilter(_KeepFilter())

                self.assertEqual(new_lgr.level, logging.NOTSET)
                self.assertFalse(new_lgr.disabled)
                self.assertTrue(new_lgr.propagate)
                self.assertEqual(new_lgr.handlers, [])
                self.assertEqual(new_lgr.filters, [])
                self.assertIsNotNone(new_fh)
                assert new_fh is not None
                self.assertTrue(new_fh.stream is None or new_fh.stream.closed)
                self.assertIn(pre_h, root_lgr.handlers)
        finally:
            root_lgr.removeHandler(pre_h)

    def test_real_execution_audit_logger_state_reset_after_isolated_server(self) -> None:
        self._preserve_logging_around_test()
        before_names = set(logging.Logger.manager.loggerDict.keys())
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            discovered: list[logging.Logger] = []
            with isolated_server(base / f"srv_b_{uuid.uuid4().hex}"):
                after_names = set(logging.Logger.manager.loggerDict.keys())
                audit_names = sorted(
                    n
                    for n in (after_names - before_names)
                    if n.startswith("MCPApp.ExecutionAudit.")
                    and isinstance(logging.Logger.manager.loggerDict.get(n), logging.Logger)
                )
                self.assertTrue(audit_names, "Expected MCPApp.ExecutionAudit.* logger created inside isolated_server")
                for audit_name in audit_names:
                    lgr = logging.getLogger(audit_name)
                    self.assertEqual(lgr.level, logging.INFO)
                    self.assertFalse(lgr.propagate)
                    discovered.append(lgr)

            for lgr in discovered:
                self.assertEqual(lgr.level, logging.NOTSET)
                self.assertFalse(lgr.disabled)
                self.assertTrue(lgr.propagate)
                self.assertEqual(lgr.handlers, [])
                self.assertEqual(lgr.filters, [])

    def test_newly_created_loggers_reset_across_multiple_cycles(self) -> None:
        self._preserve_logging_around_test()
        name = f"MCPApp.StageA221.Cyclic.{uuid.uuid4().hex}"
        self.assertNotIn(name, logging.Logger.manager.loggerDict)
        seen_audit_loggers: list[logging.Logger] = []

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for idx, lvl in enumerate((logging.DEBUG, logging.WARNING, logging.CRITICAL)):
                before_names = set(logging.Logger.manager.loggerDict.keys())
                with isolated_server(base / f"cycle_{idx}_{uuid.uuid4().hex}"):
                    lgr = logging.getLogger(name)
                    self.assertEqual(lgr.level, logging.NOTSET)
                    self.assertFalse(lgr.disabled)
                    self.assertTrue(lgr.propagate)
                    self.assertEqual(lgr.handlers, [])
                    self.assertEqual(lgr.filters, [])

                    lgr.setLevel(lvl)
                    lgr.disabled = True
                    lgr.propagate = False
                    lgr.addHandler(_CaptureHandler())
                    lgr.addFilter(_KeepFilter())

                    cycle_audits = [
                        logging.getLogger(n)
                        for n in sorted(set(logging.Logger.manager.loggerDict.keys()) - before_names)
                        if n.startswith("MCPApp.ExecutionAudit.")
                        and isinstance(logging.Logger.manager.loggerDict.get(n), logging.Logger)
                    ]
                    self.assertTrue(cycle_audits)
                    seen_audit_loggers.extend(cycle_audits)

                custom_after = logging.getLogger(name)
                self.assertEqual(custom_after.level, logging.NOTSET)
                self.assertFalse(custom_after.disabled)
                self.assertTrue(custom_after.propagate)
                self.assertEqual(custom_after.handlers, [])
                self.assertEqual(custom_after.filters, [])
                for audit_lgr in seen_audit_loggers:
                    self.assertEqual(audit_lgr.level, logging.NOTSET)
                    self.assertFalse(audit_lgr.disabled)
                    self.assertTrue(audit_lgr.propagate)
                    self.assertEqual(audit_lgr.handlers, [])
                    self.assertEqual(audit_lgr.filters, [])

    def test_newly_created_logger_restored_on_body_and_cleanup_exceptions(self) -> None:
        self._preserve_logging_around_test()
        name1 = f"MCPApp.StageA221.ExcBody.{uuid.uuid4().hex}"
        name2 = f"MCPApp.StageA221.ExcBoth.{uuid.uuid4().hex}"
        self.assertNotIn(name1, logging.Logger.manager.loggerDict)
        self.assertNotIn(name2, logging.Logger.manager.loggerDict)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            with self.assertRaises(ValueError):
                with isolated_server(base / "exc_body"):
                    lgr1 = logging.getLogger(name1)
                    lgr1.setLevel(logging.DEBUG)
                    lgr1.disabled = True
                    lgr1.propagate = False
                    lgr1.addHandler(_CaptureHandler())
                    lgr1.addFilter(_KeepFilter())
                    raise ValueError("body-fail")

            lgr1_after = logging.getLogger(name1)
            self.assertEqual(lgr1_after.level, logging.NOTSET)
            self.assertFalse(lgr1_after.disabled)
            self.assertTrue(lgr1_after.propagate)
            self.assertEqual(lgr1_after.handlers, [])
            self.assertEqual(lgr1_after.filters, [])

            with self.assertRaises(ValueError) as ctx:
                with isolated_server(base / "exc_both") as srv:
                    lgr2 = logging.getLogger(name2)
                    lgr2.setLevel(logging.DEBUG)
                    lgr2.disabled = True
                    lgr2.propagate = False
                    lgr2.addHandler(_CaptureHandler())
                    lgr2.addFilter(_KeepFilter())

                    orig_close = srv.REMOTE_MANAGER.close

                    def _fail_remote() -> None:
                        orig_close()
                        raise RuntimeError("remote-close-boom")

                    srv.REMOTE_MANAGER.close = MagicMock(side_effect=_fail_remote)
                    raise ValueError("primary-body-exc")

            notes = getattr(ctx.exception, "__notes__", [])
            self.assertTrue(any("remote-close-boom" in note for note in notes))
            lgr2_after = logging.getLogger(name2)
            self.assertEqual(lgr2_after.level, logging.NOTSET)
            self.assertFalse(lgr2_after.disabled)
            self.assertTrue(lgr2_after.propagate)
            self.assertEqual(lgr2_after.handlers, [])
            self.assertEqual(lgr2_after.filters, [])


if __name__ == "__main__":
    unittest.main()
