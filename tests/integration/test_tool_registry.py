"""Integration-level profile registration checks using the installed MCP SDK."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.fixtures.n07a_environment import isolated_env

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = """
import asyncio
import json
from tests.fixtures.n07a_environment import assert_server_isolated, close_server
from pathlib import Path
import backend.server as srv
assert_server_isolated(srv, Path(srv.os.environ["MCP_ISOLATION_ROOT"]))
async def main():
    registered = await srv.mcp.list_tools()
    tools = sorted(t.name for t in registered)
    review_schema = next((getattr(t, "input_schema", None) or getattr(t, "inputSchema", None)
                          for t in registered if t.name == "codex_review"), None)
    resources = sorted(str(r.uri) for r in await srv.mcp.list_resources())
    call = await srv.mcp.call_tool("server_info", {})
    result_text = " ".join(getattr(c, "text", "") for c in call.content)
    print(json.dumps({"tools": tools, "review_schema": review_schema, "resources": resources, "info": srv.server_info(), "call": result_text}))
try:
    asyncio.run(main())
finally:
    close_server(srv)
"""


def registry(*, advanced: bool = False, execute: bool = False, oauth: bool = False,
             hosts: str = "", executables: str = "") -> dict:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        env = isolated_env(
            root,
            PYTHONPATH=str(ROOT),
            MCP_ISOLATION_ROOT=str(root),
            MCP_PUBLIC_URL="https://mcp-ci.example.com/mcp",
            MCP_SECRET_TOKEN="test-only-not-a-real-token",
            MCP_ALLOW_QUERY_TOKEN="0",
            MCP_JSON_RESPONSE="1",
            MCP_ENABLE_ADVANCED="1" if advanced else "0",
            MCP_ENABLE_EXECUTION="1" if execute else "0",
            MCP_ENABLE_OAUTH="1" if oauth else "0",
            MCP_ALLOWED_HOSTS=hosts,
            MCP_ALLOWED_EXECUTABLES=executables,
        )
        proc = subprocess.run(
            [sys.executable, "-c", SCRIPT],
            cwd=root, env=env, text=True, capture_output=True,
            timeout=20, check=True,
        )
        return json.loads(proc.stdout.strip().splitlines()[-1])


class ToolRegistryTests(unittest.TestCase):
    def test_public_profile_is_only_safe_server_info(self) -> None:
        result = registry()
        self.assertEqual(result["tools"], ["server_info"])
        self.assertEqual(result["resources"], [])
        self.assertNotIn("test-only-not-a-real-token", result["info"])
        self.assertIn("MCP app ready", result["call"])

    def test_oauth_registers_one_fixed_windows_and_ssh_capability(self) -> None:
        result = registry(advanced=True, execute=True, oauth=True,
                          hosts="prod.example", executables=Path(sys.executable).name)
        self.assertEqual(
            result["tools"],
            [
                "codex_review",
                "desktop_click",
                "desktop_close_window",
                "desktop_drag",
                "desktop_focus_window",
                "desktop_get_ui_tree",
                "desktop_keypress",
                "desktop_list_monitors",
                "desktop_list_windows",
                "desktop_open_app",
                "desktop_screenshot",
                "desktop_scroll",
                "desktop_type",
                "desktop_wait_for_element",
                "device_health",
                "device_info",
                "device_list",
                "extension_call_tool",
                "extension_disable",
                "extension_enable",
                "extension_info",
                "extension_list",
                "extension_logs",
                "git_branches",
                "git_checkout",
                "git_commit",
                "git_diff",
                "git_log",
                "git_status",
                "oauth_managed_server",
                "oauth_ssh_command",
                "oauth_windows_command",
                "remote_metrics",
                "remote_service_list",
                "remote_service_start",
                "remote_service_stop",
                "server_health",
                "server_info",
                "server_list",
                "server_logs",
                "server_metrics",
                "server_restart",
                "server_start",
                "server_status",
                "server_stop",
                "sftp_download",
                "sftp_list",
                "sftp_upload",
                "ssh_execute",
                "ssh_task_start",
                "task_artifacts",
                "task_cancel",
                "task_list",
                "task_output",
                "task_restart",
                "task_result",
                "task_start",
                "task_status",
                "workspace_apply_patch",
                "workspace_delete_file",
                "workspace_diff",
                "workspace_history",
                "workspace_info",
                "workspace_list",
                "workspace_move_file",
                "workspace_read_file",
                "workspace_run_task",
                "workspace_search",
                "workspace_tree",
                "workspace_write_file",
            ],
        )
        self.assertEqual(result["resources"], [])
        self.assertEqual(set(result["review_schema"]["properties"]), {"workspace_id", "operation", "brief", "review_id"})
        self.assertEqual(set(result["review_schema"]["required"]), {"workspace_id", "operation"})
        for prohibited in (
            "run_local_command", "run_ssh_command",
            "read_workspace_file", "write_workspace_file",
            "shared_notes_list", "shared_note_read", "shared_note_write",
        ):
            self.assertNotIn(prohibited, result["tools"])

    def test_execution_flag_cannot_bypass_advanced_flag(self) -> None:
        result = registry(execute=True, hosts="example.com", executables="python")
        self.assertEqual(result["tools"], ["server_info"])

    def test_advanced_files_do_not_enable_remote_execution(self) -> None:
        result = registry(advanced=True)
        self.assertEqual(
            result["tools"],
            ["read_workspace_file", "server_info", "write_workspace_file"],
        )
        self.assertIn("system://environment", result["resources"])

    def test_both_opt_ins_still_require_exact_allowlists(self) -> None:
        result = registry(advanced=True, execute=True)
        self.assertNotIn("run_local_command", result["tools"])
        self.assertNotIn("run_ssh_command", result["tools"])

    def test_execution_requires_both_flags_and_allowlists(self) -> None:
        result = registry(advanced=True, execute=True, hosts="host.example", executables=Path(sys.executable).name)
        self.assertIn("run_local_command", result["tools"])
        self.assertIn("run_ssh_command", result["tools"])


if __name__ == "__main__":
    unittest.main()
