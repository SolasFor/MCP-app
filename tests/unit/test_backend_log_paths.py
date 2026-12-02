"""Backend audit files must never depend on the launch working directory."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.fixtures.n07a_environment import isolated_env

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from backend import server
from tests.fixtures.n07a_environment import close_server
try:
    assert server.AUDIT_LOG == Path(sys.argv[2])
    assert server.EXEC_AUDIT.path == Path(sys.argv[3])
    server.logger.info("audit-location-test")
    server.EXEC_AUDIT.record(
        client_id="test-client", kind="windows", profile="safe",
        event="denied", command="private-command-canary",
    )
finally:
    close_server(server)
"""


class BackendLogPathTests(unittest.TestCase):
    def test_default_and_overridden_paths_are_independent_of_cwd(self) -> None:
        for mode in ("default", "custom", "explicit-execution"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                workspace = root / "workspace"
                workspace.mkdir()
                env = isolated_env(root)
                env.pop("MCP_LOGS_DIR")
                env.pop("MCP_EXEC_AUDIT_PATH")
                env.pop("MCP_SECURITY_AUDIT_PATH")
                logs = root / "appdata" / "MCPApp" / "logs"
                if mode != "default":
                    logs = root / "custom-logs"
                    env["MCP_LOGS_DIR"] = str(logs)
                execution = logs / "mcp_execution_audit.jsonl"
                if mode == "explicit-execution":
                    execution = root / "custom-audit" / "execution.jsonl"
                    env["MCP_EXEC_AUDIT_PATH"] = str(execution)
                audit = logs / "mcp_audit.log"
                result = subprocess.run(
                    [sys.executable, "-B", "-c", SCRIPT, str(ROOT), str(audit), str(execution)],
                    cwd=workspace, env=env, capture_output=True, text=True,
                    timeout=60, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr[-3000:])
                self.assertIn("audit-location-test", audit.read_text(encoding="utf-8"))
                records = execution.read_text(encoding="utf-8")
                self.assertIn('"event": "denied"', records)
                self.assertNotIn("private-command-canary", records)
                self.assertFalse((workspace / "mcp_audit.log").exists())
                self.assertFalse((workspace / "mcp_execution_audit.jsonl").exists())
