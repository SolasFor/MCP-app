"""Regression tests for conservative CI scope and fail-closed release evidence."""
from __future__ import annotations

import copy
import unittest

from tools.ci_scope import docs_only
from tools.require_transport_ci import JOB, REQUIRED_STEPS, WORKFLOW, require_jobs, select_run


class A34CIEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sha = "a" * 40
        self.repo = "owner/repo"
        self.run = {"id": 20, "run_attempt": 1, "head_sha": self.sha, "head_branch": "main",
                    "event": "workflow_dispatch", "path": WORKFLOW, "status": "completed",
                    "conclusion": "success", "created_at": "2026-12-06T00:00:00Z",
                    "repository": {"id": 7, "full_name": self.repo},
                    "head_repository": {"id": 7, "full_name": self.repo}}
        self.job = {"name": JOB, "head_sha": self.sha, "run_id": 20, "run_attempt": 1,
                    "status": "completed", "conclusion": "success", "steps": [
                        {"name": name, "status": "completed", "conclusion": "success"}
                        for name in sorted(REQUIRED_STEPS)]}

    def select(self, runs):
        return select_run({"total_count": len(runs), "workflow_runs": runs},
                          repo=self.repo, repo_id=7, sha=self.sha)

    def test_full_exact_manual_run_and_job_accepted(self):
        self.assertEqual(self.select([self.run]), self.run)
        require_jobs({"total_count": 1, "jobs": [self.job]}, self.run)

    def test_wrong_sha_branch_event_workflow_and_repository_rejected(self):
        for key, value in (("head_sha", "b" * 40), ("head_branch", "dev"),
                           ("event", "pull_request"), ("path", ".github/workflows/build.yml"),
                           ("repository", {"id": 8, "full_name": self.repo}),
                           ("head_repository", {"id": 7, "full_name": "fork/repo"})):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.select([{**self.run, key: value}])

    def test_no_fallback_to_old_success(self):
        for conclusion, status in (("failure", "completed"), (None, "in_progress")):
            with self.subTest(status=status), self.assertRaises(ValueError):
                self.select([self.run, {**self.run, "id": 21, "status": status, "conclusion": conclusion}])
        with self.assertRaises(ValueError):
            self.select([])
        with self.assertRaises(ValueError):
            select_run({"total_count": 2, "workflow_runs": [self.run]}, repo=self.repo, repo_id=7, sha=self.sha)

    def test_skipped_missing_duplicate_steps_and_wrong_attempt_fail_closed(self):
        for mode in ("skip", "missing", "duplicate", "attempt", "sha", "failure"):
            job = copy.deepcopy(self.job)
            if mode == "skip":
                job["steps"][0]["conclusion"] = "skipped"
            elif mode == "missing":
                job["steps"].pop()
            elif mode == "duplicate":
                job["steps"].append(job["steps"][0])
            elif mode == "attempt":
                job["run_attempt"] = 2
            elif mode == "sha":
                job["head_sha"] = "b" * 40
            else:
                job["conclusion"] = "failure"
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                require_jobs({"total_count": 1, "jobs": [job]}, self.run)

    def test_docs_only_allowlist_conservative(self):
        self.assertTrue(docs_only(["README.md", "docs/mcp-gateway.md", "docs/screenshots/n09/a.png"]))
        for path in ("app/gui.py", "docs/releases/approval.md", "docs/archive/x.py",
                     "docs/design-reference/index.html", ".github/workflows/build.yml",
                     "requirements/runtime.lock", "tools/ci_scope.py", "tests/unit/test_a34_ci_evidence.py"):
            with self.subTest(path=path):
                self.assertFalse(docs_only(["README.md", path]))
        self.assertFalse(docs_only([]))
