"""Regression tests for conservative CI scope and fail-closed release evidence."""
from __future__ import annotations

import copy
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tools.ci_scope import docs_only
from tools.require_transport_ci import (
    JOB,
    REQUIRED_STEPS,
    WORKFLOW,
    require_jobs,
    select_run,
    verify_transport_ci,
)


def _git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", *args], cwd=str(cwd), stderr=subprocess.DEVNULL, text=True
    ).strip()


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


class PrTransportReuseTests(unittest.TestCase):
    def _init_repo_with_merge_and_ff(self, root: Path) -> dict[str, str]:
        _git(root, "init", "-b", "main")
        _git(root, "config", "user.email", "qa@example.invalid")
        _git(root, "config", "user.name", "QA")
        (root / "app.py").write_text("v1\n", encoding="utf-8")
        _git(root, "add", "app.py")
        _git(root, "commit", "-m", "base")
        base_sha = _git(root, "rev-parse", "HEAD")

        # Feature branch for 2-parent merge
        _git(root, "checkout", "-b", "dev")
        (root / "feature.py").write_text("feat\n", encoding="utf-8")
        _git(root, "add", "feature.py")
        _git(root, "commit", "-m", "feature")
        pr_sha = _git(root, "rev-parse", "HEAD")

        _git(root, "checkout", "main")
        (root / "other.py").write_text("main-only\n", encoding="utf-8")
        _git(root, "add", "other.py")
        _git(root, "commit", "-m", "main diverge")
        merge_base_sha = _git(root, "rev-parse", "HEAD")

        _git(root, "merge", "--no-ff", "-m", "Merge PR #77", "dev")
        merge_commit_sha = _git(root, "rev-parse", "HEAD")

        # Evil merge (amended tree on merge commit without matching merge-tree)
        _git(root, "checkout", merge_commit_sha)
        (root / "evil.txt").write_text("tampered\n", encoding="utf-8")
        _git(root, "add", "evil.txt")
        _git(root, "commit", "--amend", "--no-edit")
        evil_merge_sha = _git(root, "rev-parse", "HEAD")

        # Fast-forward commit from merge_commit_sha
        _git(root, "checkout", "-B", "ff_branch", merge_commit_sha)
        (root / "ff.py").write_text("ff\n", encoding="utf-8")
        _git(root, "add", "ff.py")
        _git(root, "commit", "-m", "fast-forward pr")
        ff_pr_sha = _git(root, "rev-parse", "HEAD")

        return {
            "base_sha": base_sha,
            "merge_base_sha": merge_base_sha,
            "pr_sha": pr_sha,
            "merge_commit_sha": merge_commit_sha,
            "evil_merge_sha": evil_merge_sha,
            "ff_base_sha": merge_commit_sha,
            "ff_pr_sha": ff_pr_sha,
        }

    def _make_pr_run_and_job(
        self,
        *,
        repo: str = "owner/repo",
        repo_id: int = 7,
        head_repo_id: int = 7,
        head_repo_name: str = "owner/repo",
        pr_sha: str,
        run_id: int = 101,
        steps_override: list[dict[str, Any]] | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        run = {
            "id": run_id,
            "run_attempt": 1,
            "head_sha": pr_sha,
            "head_branch": "dev",
            "event": "pull_request",
            "path": WORKFLOW,
            "status": "completed",
            "conclusion": "success",
            "created_at": "2026-12-06T01:00:00Z",
            "repository": {"id": repo_id, "full_name": repo},
            "head_repository": {"id": head_repo_id, "full_name": head_repo_name},
        }
        job = {
            "name": JOB,
            "head_sha": pr_sha,
            "run_id": run_id,
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "success",
            "steps": steps_override
            if steps_override is not None
            else [{"name": name, "status": "completed", "conclusion": "success"} for name in sorted(REQUIRED_STEPS)],
        }
        return run, job

    def test_pr_transport_reuse_accepts_exact_merge_and_fast_forward(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shas = self._init_repo_with_merge_and_ff(root)

            # 1. Exact 2-parent merge commit reuse
            pr_run, pr_job = self._make_pr_run_and_job(pr_sha=shas["pr_sha"], run_id=201)
            pr_meta = [
                {
                    "number": 77,
                    "merged_at": "2026-12-06T02:00:00Z",
                    "merge_commit_sha": shas["merge_commit_sha"],
                    "base": {"ref": "main", "sha": shas["merge_base_sha"], "repo": {"id": 7, "full_name": "owner/repo"}},
                    "head": {"sha": shas["pr_sha"], "repo": {"id": 7, "full_name": "owner/repo"}},
                }
            ]

            def api_get(path: str) -> dict[str, Any]:
                if f"head_sha={shas['merge_commit_sha']}" in path:
                    return {"total_count": 0, "workflow_runs": []}
                if f"head_sha={shas['pr_sha']}" in path:
                    return {"total_count": 1, "workflow_runs": [pr_run]}
                if "runs/201/attempts/1/jobs" in path:
                    return {"total_count": 1, "jobs": [pr_job]}
                raise AssertionError(f"Unexpected api path: {path}")

            msg = verify_transport_ci(
                repo="owner/repo",
                repo_id=7,
                sha=shas["merge_commit_sha"],
                api_get=api_get,
                api_get_list=lambda _p: pr_meta,
                repo_root=root,
            )
            self.assertIn("Full PR Transport CI reused", msg)
            self.assertIn("pr=#77", msg)

            # 2. Fast-forward commit reuse (candidate pr_sha == main sha)
            ff_run, ff_job = self._make_pr_run_and_job(pr_sha=shas["ff_pr_sha"], run_id=202)
            ff_meta = [
                {
                    "number": 78,
                    "merged_at": "2026-12-06T03:00:00Z",
                    "merge_commit_sha": shas["ff_pr_sha"],
                    "base": {"ref": "main", "sha": shas["ff_base_sha"], "repo": {"id": 7, "full_name": "owner/repo"}},
                    "head": {"sha": shas["ff_pr_sha"], "repo": {"id": 7, "full_name": "owner/repo"}},
                }
            ]

            def api_get_ff(path: str) -> dict[str, Any]:
                if f"branch=main&head_sha={shas['ff_pr_sha']}" in path:
                    return {"total_count": 0, "workflow_runs": []}
                if f"head_sha={shas['ff_pr_sha']}" in path:
                    return {"total_count": 1, "workflow_runs": [ff_run]}
                if "runs/202/attempts/1/jobs" in path:
                    return {"total_count": 1, "jobs": [ff_job]}
                raise AssertionError(f"Unexpected api path: {path}")

            ff_msg = verify_transport_ci(
                repo="owner/repo",
                repo_id=7,
                sha=shas["ff_pr_sha"],
                api_get=api_get_ff,
                api_get_list=lambda _p: ff_meta,
                repo_root=root,
            )
            self.assertIn("pr=#78", ff_msg)

    def test_pr_transport_reuse_rejects_fork_docs_only_drift_evil_merge_and_pending(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shas = self._init_repo_with_merge_and_ff(root)
            base_pr = {
                "number": 77,
                "merged_at": "2026-12-06T02:00:00Z",
                "merge_commit_sha": shas["merge_commit_sha"],
                "base": {"ref": "main", "sha": shas["merge_base_sha"], "repo": {"id": 7, "full_name": "owner/repo"}},
                "head": {"sha": shas["pr_sha"], "repo": {"id": 7, "full_name": "owner/repo"}},
            }
            pr_run, pr_job = self._make_pr_run_and_job(pr_sha=shas["pr_sha"], run_id=201)

            # 1. Evil merge (commit tree tampered relative to merge-tree(base, pr))
            evil_pr = copy.deepcopy(base_pr)
            evil_pr["merge_commit_sha"] = shas["evil_merge_sha"]
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["evil_merge_sha"],
                    api_get=lambda p: {"total_count": 0, "workflow_runs": []},
                    api_get_list=lambda _p: [evil_pr],
                    repo_root=root,
                )

            # 2. Fork PR rejected
            fork_pr = copy.deepcopy(base_pr)
            fork_pr["head"]["repo"] = {"id": 999, "full_name": "evil/repo"}
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: {"total_count": 0, "workflow_runs": []},
                    api_get_list=lambda _p: [fork_pr],
                    repo_root=root,
                )

            # 3. Base drift rejected (PR ran against an older main SHA)
            drift_pr = copy.deepcopy(base_pr)
            drift_pr["base"]["sha"] = shas["base_sha"]
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: {"total_count": 0, "workflow_runs": []},
                    api_get_list=lambda _p: [drift_pr],
                    repo_root=root,
                )

            # 4. Docs-only skipped step rejected
            skipped_job = copy.deepcopy(pr_job)
            skipped_job["steps"][0]["conclusion"] = "skipped"
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: (
                        {"total_count": 0, "workflow_runs": []}
                        if f"head_sha={shas['merge_commit_sha']}" in p
                        else ({"total_count": 1, "workflow_runs": [pr_run]} if "workflows/" in p else {"total_count": 1, "jobs": [skipped_job]})
                    ),
                    api_get_list=lambda _p: [base_pr],
                    repo_root=root,
                )

            # 5. Failed manual main run must NEVER fall back to PR reuse
            failed_main = {
                "id": 99,
                "run_attempt": 1,
                "head_sha": shas["merge_commit_sha"],
                "head_branch": "main",
                "event": "workflow_dispatch",
                "path": WORKFLOW,
                "status": "completed",
                "conclusion": "failure",
                "created_at": "2026-12-06T03:00:00Z",
                "repository": {"id": 7, "full_name": "owner/repo"},
                "head_repository": {"id": 7, "full_name": "owner/repo"},
            }
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: {"total_count": 1, "workflow_runs": [failed_main]},
                    api_get_list=lambda _p: [base_pr],
                    repo_root=root,
                )

            # 6. Pending newer PR run blocks reuse
            pending_pr_run = {**pr_run, "id": 202, "status": "in_progress", "conclusion": None}
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: (
                        {"total_count": 0, "workflow_runs": []}
                        if f"head_sha={shas['merge_commit_sha']}" in p
                        else {"total_count": 2, "workflow_runs": [pr_run, pending_pr_run]}
                    ),
                    api_get_list=lambda _p: [base_pr],
                    repo_root=root,
                )


if __name__ == "__main__":
    unittest.main()
