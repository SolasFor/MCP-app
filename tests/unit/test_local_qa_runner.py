"""Unit tests for the local-first QA runner script tools/verify_local.ps1."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "verify_local.ps1"


class LocalQaRunnerTests(unittest.TestCase):
    def test_verify_local_ps1_parses_cleanly_and_protects_host_env(self) -> None:
        self.assertTrue(SCRIPT.is_file())
        text = SCRIPT.read_text(encoding="utf-8")
        for mode in ("Full", "Targeted", "Packaging", "Updater"):
            self.assertIn(f'"{mode}"', text)
        self.assertNotIn('GITHUB_ACTIONS = "true"', text)
        self.assertNotIn("GITHUB_ACTIONS='true'", text)
        self.assertNotIn("MCPAppSigning", text)

        ps_cmd = (
            "$errs = $null; $toks = $null; "
            f"[void][System.Management.Automation.Language.Parser]::ParseFile('{SCRIPT}', [ref]$toks, [ref]$errs); "
            "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.Message }; exit 1 }"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")

    def test_verify_local_targeted_mode_executes_and_writes_redacted_report(self) -> None:
        if os.environ.get("MCP_QA_INNER_RUN") == "1":
            self.skipTest("Prevent recursive inner runner invocation")

        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "qa_report.json"
            env = dict(os.environ)
            env["MCP_QA_INNER_RUN"] = "1"
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(SCRIPT),
                    "-Mode",
                    "Targeted",
                    "-Python",
                    sys.executable,
                    "-Targets",
                    "tests.unit.test_n08_monitoring_metrics",
                    "-ReportPath",
                    str(report),
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
            self.assertTrue(report.is_file())
            raw_report = report.read_text(encoding="utf-8")
            data = json.loads(raw_report)
            self.assertEqual(data["mode"], "Targeted")
            self.assertEqual(data["overall_status"], "PASS")
            self.assertTrue(data["git_sha"])
            step_names = [s["name"] for s in data["steps"]]
            self.assertIn("Compile modules", step_names)
            self.assertIn("Ruff lint check", step_names)
            self.assertIn("Mypy static type check", step_names)
            self.assertIn("Targeted unit/integration tests", step_names)
            self.assertTrue(all(s["status"] == "PASS" for s in data["steps"]))
            self.assertNotIn("MCP_SECRET_TOKEN", raw_report)
            self.assertNotIn("GH_TOKEN", raw_report)

    def test_ci_scope_cli_manual_outputs_all_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gh_out = Path(tmp) / "github_output.txt"
            env = dict(os.environ)
            env["CI_EVENT"] = "workflow_dispatch"
            env["GITHUB_OUTPUT"] = str(gh_out)
            proc = subprocess.run(
                [sys.executable, str(ROOT / "tools" / "ci_scope.py")],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=20,
            )
            self.assertIn("full=True", proc.stdout)
            text = gh_out.read_text(encoding="utf-8")
            self.assertIn("full=true\n", text)
            self.assertIn("installer=true\n", text)
            self.assertIn("updater=true\n", text)
            self.assertIn("docs_only=false\n", text)


if __name__ == "__main__":
    unittest.main()
