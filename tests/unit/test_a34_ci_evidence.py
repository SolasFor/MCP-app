"""Regression tests for conservative CI scope and fail-closed release evidence."""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any
import unittest
from unittest import mock
from zipfile import ZipFile

from tools.ci_scope import docs_only
from tools.require_transport_ci import (
    EVIDENCE_ARTIFACT,
    EVIDENCE_FILENAME,
    JOB,
    REQUIRED_STEPS,
    WORKFLOW,
    build_evidence_payload,
    require_jobs,
    select_pr_run,
    select_run,
    verify_transport_ci,
    verify_transport_ci_details,
    write_evidence_file,
)


def _git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", *args], cwd=str(cwd), stderr=subprocess.DEVNULL, text=True
    ).strip()


def _make_evidence_zip(payload: dict[str, Any], *, member_name: str = EVIDENCE_FILENAME) -> tuple[bytes, str]:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    buf = io.BytesIO()
    with ZipFile(buf, "w") as zf:
        zf.writestr(member_name, raw)
    archive = buf.getvalue()
    digest = "sha256:" + hashlib.sha256(archive).hexdigest()
    return archive, digest


class A34CIEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sha = "a" * 40
        self.repo = "owner/repo"
        self.run = {
            "id": 20,
            "run_attempt": 1,
            "head_sha": self.sha,
            "head_branch": "main",
            "event": "workflow_dispatch",
            "path": WORKFLOW,
            "status": "completed",
            "conclusion": "success",
            "created_at": "2026-12-06T00:00:00Z",
            "repository": {"id": 7, "full_name": self.repo},
            "head_repository": {"id": 7, "full_name": self.repo},
        }
        self.job = {
            "name": JOB,
            "head_sha": self.sha,
            "run_id": 20,
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "success",
            "steps": [
                {"name": name, "status": "completed", "conclusion": "success"}
                for name in sorted(REQUIRED_STEPS)
            ],
        }

    def select(self, runs: list[dict[str, Any]]) -> dict[str, Any]:
        return select_run(
            {"total_count": len(runs), "workflow_runs": runs},
            repo=self.repo,
            repo_id=7,
            sha=self.sha,
        )

    def test_full_exact_manual_run_and_job_accepted(self) -> None:
        self.assertEqual(self.select([self.run]), self.run)
        require_jobs({"total_count": 1, "jobs": [self.job]}, self.run)

    def test_wrong_sha_branch_event_workflow_and_repository_rejected(self) -> None:
        for key, value in (
            ("head_sha", "b" * 40),
            ("head_branch", "dev"),
            ("event", "pull_request"),
            ("path", ".github/workflows/build.yml"),
            ("repository", {"id": 8, "full_name": self.repo}),
            ("head_repository", {"id": 7, "full_name": "fork/repo"}),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.select([{**self.run, key: value}])

    def test_no_fallback_to_old_success(self) -> None:
        for conclusion, status in (("failure", "completed"), (None, "in_progress")):
            with self.subTest(status=status), self.assertRaises(ValueError):
                self.select([self.run, {**self.run, "id": 21, "status": status, "conclusion": conclusion}])
        with self.assertRaises(ValueError):
            self.select([])
        with self.assertRaises(ValueError):
            select_run({"total_count": 2, "workflow_runs": [self.run]}, repo=self.repo, repo_id=7, sha=self.sha)

    def test_skipped_missing_duplicate_steps_and_wrong_attempt_fail_closed(self) -> None:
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

    def test_docs_only_allowlist_conservative(self) -> None:
        self.assertTrue(docs_only(["README.md", "docs/mcp-gateway.md", "docs/screenshots/n09/a.png"]))
        for path in (
            "app/gui.py",
            "docs/releases/approval.md",
            "docs/archive/x.py",
            "docs/design-reference/index.html",
            ".github/workflows/build.yml",
            "requirements/runtime.lock",
            "tools/ci_scope.py",
            "tests/unit/test_a34_ci_evidence.py",
        ):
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
        merge_tree_sha = _git(root, "rev-parse", f"{merge_commit_sha}^{{tree}}")

        # Empty advance on main (same tree as merge_base_sha, different commit SHA)
        _git(root, "checkout", merge_base_sha)
        _git(root, "commit", "--allow-empty", "-m", "empty advance on main")
        empty_base_sha = _git(root, "rev-parse", "HEAD")
        _git(root, "merge", "--no-ff", "-m", "Merge PR #77 after empty advance", "dev")
        empty_advance_merge_sha = _git(root, "rev-parse", "HEAD")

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
        ff_tree_sha = _git(root, "rev-parse", f"{ff_pr_sha}^{{tree}}")

        return {
            "base_sha": base_sha,
            "merge_base_sha": merge_base_sha,
            "empty_base_sha": empty_base_sha,
            "empty_advance_merge_sha": empty_advance_merge_sha,
            "pr_sha": pr_sha,
            "merge_commit_sha": merge_commit_sha,
            "merge_tree_sha": merge_tree_sha,
            "evil_merge_sha": evil_merge_sha,
            "ff_base_sha": merge_commit_sha,
            "ff_pr_sha": ff_pr_sha,
            "ff_tree_sha": ff_tree_sha,
        }

    def _make_pr_bundle(
        self,
        *,
        repo: str = "owner/repo",
        repo_id: int = 7,
        head_repo_id: int = 7,
        head_repo_name: str = "owner/repo",
        pr_number: int = 77,
        base_sha: str,
        pr_sha: str,
        tested_tree_sha: str,
        checked_out_sha: str,
        run_id: int = 201,
        run_attempt: int = 1,
        artifact_id: int = 9001,
        pull_requests: list[dict[str, Any]] | None = None,
        steps_override: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if pull_requests is None:
            pull_requests = [
                {
                    "id": 500 + pr_number,
                    "number": pr_number,
                    "base": {
                        "ref": "main",
                        "sha": base_sha,
                        "repo": {
                            "id": repo_id,
                            "name": repo.split("/", 1)[1],
                            "url": f"https://api.github.com/repos/{repo}",
                        },
                    },
                    "head": {
                        "ref": "dev",
                        "sha": pr_sha,
                        "repo": {
                            "id": head_repo_id,
                            "name": head_repo_name.split("/", 1)[1],
                            "url": f"https://api.github.com/repos/{head_repo_name}",
                        },
                    },
                }
            ]
        run = {
            "id": run_id,
            "run_attempt": run_attempt,
            "head_sha": pr_sha,
            "head_branch": "dev",
            "event": "pull_request",
            "path": WORKFLOW,
            "status": "completed",
            "conclusion": "success",
            "created_at": "2026-12-06T01:00:00Z",
            "repository": {"id": repo_id, "full_name": repo},
            "head_repository": {"id": head_repo_id, "full_name": head_repo_name},
            "pull_requests": pull_requests,
        }
        job = {
            "name": JOB,
            "head_sha": pr_sha,
            "run_id": run_id,
            "run_attempt": run_attempt,
            "status": "completed",
            "conclusion": "success",
            "steps": steps_override
            if steps_override is not None
            else [{"name": name, "status": "completed", "conclusion": "success"} for name in sorted(REQUIRED_STEPS)],
        }
        evidence_payload = {
            "schema": 1,
            "workflow": WORKFLOW,
            "run_id": run_id,
            "run_attempt": run_attempt,
            "event": "pull_request",
            "repository": repo,
            "repository_id": repo_id,
            "checked_out_sha": checked_out_sha,
            "tested_tree_sha": tested_tree_sha,
            "pr": {
                "number": pr_number,
                "base_ref": "main",
                "base_sha": base_sha,
                "base_repo_id": repo_id,
                "base_repo_full_name": repo,
                "head_ref": "dev",
                "head_sha": pr_sha,
                "head_repo_id": head_repo_id,
                "head_repo_full_name": head_repo_name,
            },
        }
        archive, digest = _make_evidence_zip(evidence_payload)
        artifact = {
            "id": artifact_id,
            "name": EVIDENCE_ARTIFACT,
            "expired": False,
            "size_in_bytes": len(archive),
            "digest": digest,
            "archive_download_url": f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact_id}/zip",
            "workflow_run": {"id": run_id, "head_sha": pr_sha},
        }
        return {
            "run": run,
            "job": job,
            "evidence": evidence_payload,
            "archive": archive,
            "artifact": artifact,
        }

    def test_select_pr_run_rejects_wrong_number_base_missing_or_fork_pr(self) -> None:
        pr_sha = "1" * 40
        base_sha = "2" * 40
        bundle = self._make_pr_bundle(
            pr_number=77,
            base_sha=base_sha,
            pr_sha=pr_sha,
            tested_tree_sha="3" * 40,
            checked_out_sha="4" * 40,
        )
        run = bundle["run"]

        # Valid single matching pull_requests entry succeeds even before evidence binding
        selected = select_pr_run(
            {"total_count": 1, "workflow_runs": [run]},
            repo="owner/repo",
            repo_id=7,
            pr_sha=pr_sha,
            pr_number=77,
            base_sha=base_sha,
        )
        self.assertEqual(selected["id"], 201)

        # Wrong PR number, wrong base.sha, wrong base.ref, empty/missing pull_requests, multiple entries, fork
        mutations: list[tuple[str, dict[str, Any]]] = [
            ("wrong_pr_number", {**run, "pull_requests": [{**run["pull_requests"][0], "number": 88}]}),
            (
                "wrong_base_sha",
                {
                    **run,
                    "pull_requests": [
                        {**run["pull_requests"][0], "base": {**run["pull_requests"][0]["base"], "sha": "9" * 40}}
                    ],
                },
            ),
            (
                "wrong_base_ref",
                {
                    **run,
                    "pull_requests": [
                        {**run["pull_requests"][0], "base": {**run["pull_requests"][0]["base"], "ref": "dev"}}
                    ],
                },
            ),
            ("empty_pull_requests_without_evidence", {**run, "pull_requests": []}),
            ("missing_pull_requests_key", {k: v for k, v in run.items() if k != "pull_requests"}),
            ("multi_pull_requests", {**run, "pull_requests": [run["pull_requests"][0], run["pull_requests"][0]]}),
            (
                "fork_head_repo_in_pull_requests",
                {
                    **run,
                    "pull_requests": [
                        {
                            **run["pull_requests"][0],
                            "head": {
                                **run["pull_requests"][0]["head"],
                                "repo": {"id": 999, "name": "repo", "url": "https://api.github.com/repos/evil/repo"},
                            },
                        }
                    ],
                },
            ),
        ]
        for label, bad_run in mutations:
            with self.subTest(case=label), self.assertRaises(ValueError):
                select_pr_run(
                    {"total_count": 1, "workflow_runs": [bad_run]},
                    repo="owner/repo",
                    repo_id=7,
                    pr_sha=pr_sha,
                    pr_number=77,
                    base_sha=base_sha,
                )

    def test_write_evidence_file_records_and_verifies_real_git_merge_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shas = self._init_repo_with_merge_and_ff(root)
            _git(root, "checkout", shas["merge_commit_sha"])
            event_path = root / "event.json"
            event_path.write_text(
                json.dumps(
                    {
                        "pull_request": {
                            "number": 77,
                            "base": {
                                "ref": "main",
                                "sha": shas["merge_base_sha"],
                                "repo": {"id": 7, "full_name": "owner/repo"},
                            },
                            "head": {
                                "ref": "dev",
                                "sha": shas["pr_sha"],
                                "repo": {"id": 7, "full_name": "owner/repo"},
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            env = {
                "GITHUB_REPOSITORY": "owner/repo",
                "GITHUB_REPOSITORY_ID": "7",
                "GITHUB_RUN_ID": "201",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_EVENT_PATH": str(event_path),
                "GITHUB_SHA": shas["merge_commit_sha"],
            }
            # Untracked build artifacts (e.g. build/SBOM.cdx.json) must not block recording
            (root / "build").mkdir(exist_ok=True)
            (root / "build" / "SBOM.cdx.json").write_text("{}", encoding="utf-8")
            with mock.patch.dict(os.environ, env, clear=False):
                out_file = write_evidence_file(root / "evidence" / EVIDENCE_FILENAME, repo_root=root)
            payload = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(payload["tested_tree_sha"], shas["merge_tree_sha"])
            self.assertEqual(payload["pr"]["number"], 77)
            self.assertEqual(payload["pr"]["base_sha"], shas["merge_base_sha"])

            # Tampered checkout tree fails closed when recording PR evidence even when GITHUB_SHA matches HEAD
            _git(root, "checkout", shas["evil_merge_sha"])
            evil_env = {**env, "GITHUB_SHA": shas["evil_merge_sha"]}
            with mock.patch.dict(os.environ, evil_env, clear=False), self.assertRaises(ValueError):
                build_evidence_payload(repo_root=root)

            # workflow_dispatch on exact main commit works cleanly with pr=None
            _git(root, "checkout", shas["merge_commit_sha"])
            dispatch_env = {
                "GITHUB_REPOSITORY": "owner/repo",
                "GITHUB_REPOSITORY_ID": "7",
                "GITHUB_RUN_ID": "301",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_SHA": shas["merge_commit_sha"],
            }
            with mock.patch.dict(os.environ, dispatch_env, clear=False):
                dispatch_payload = build_evidence_payload(repo_root=root)
            self.assertIsNone(dispatch_payload["pr"])
            self.assertEqual(dispatch_payload["tested_tree_sha"], shas["merge_tree_sha"])

    def test_write_evidence_rejects_dirty_tracked_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shas = self._init_repo_with_merge_and_ff(root)
            _git(root, "checkout", shas["merge_commit_sha"])
            event_path = root / "event.json"
            event_path.write_text(
                json.dumps(
                    {
                        "pull_request": {
                            "number": 77,
                            "base": {
                                "ref": "main",
                                "sha": shas["merge_base_sha"],
                                "repo": {"id": 7, "full_name": "owner/repo"},
                            },
                            "head": {
                                "ref": "dev",
                                "sha": shas["pr_sha"],
                                "repo": {"id": 7, "full_name": "owner/repo"},
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            pr_env = {
                "GITHUB_REPOSITORY": "owner/repo",
                "GITHUB_REPOSITORY_ID": "7",
                "GITHUB_RUN_ID": "201",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_EVENT_PATH": str(event_path),
                "GITHUB_SHA": shas["merge_commit_sha"],
            }
            dispatch_env = {
                "GITHUB_REPOSITORY": "owner/repo",
                "GITHUB_REPOSITORY_ID": "7",
                "GITHUB_RUN_ID": "301",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_SHA": shas["merge_commit_sha"],
            }

            # Unstaged modification to a tracked source file must fail closed
            (root / "app.py").write_text("v1-dirty\n", encoding="utf-8")
            for mode, env in (("pull_request_unstaged", pr_env), ("dispatch_unstaged", dispatch_env)):
                with self.subTest(mode=mode), mock.patch.dict(os.environ, env, clear=False), self.assertRaises(ValueError):
                    build_evidence_payload(repo_root=root)

            # Staged modification to a tracked source file must also fail closed
            _git(root, "add", "app.py")
            for mode, env in (("pull_request_staged", pr_env), ("dispatch_staged", dispatch_env)):
                with self.subTest(mode=mode), mock.patch.dict(os.environ, env, clear=False), self.assertRaises(ValueError):
                    build_evidence_payload(repo_root=root)

    def test_write_evidence_rejects_pull_request_head_github_sha_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shas = self._init_repo_with_merge_and_ff(root)
            _git(root, "checkout", shas["merge_commit_sha"])
            event_path = root / "event.json"
            event_path.write_text(
                json.dumps(
                    {
                        "pull_request": {
                            "number": 77,
                            "base": {
                                "ref": "main",
                                "sha": shas["merge_base_sha"],
                                "repo": {"id": 7, "full_name": "owner/repo"},
                            },
                            "head": {
                                "ref": "dev",
                                "sha": shas["pr_sha"],
                                "repo": {"id": 7, "full_name": "owner/repo"},
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            base_env = {
                "GITHUB_REPOSITORY": "owner/repo",
                "GITHUB_REPOSITORY_ID": "7",
                "GITHUB_RUN_ID": "201",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_EVENT_PATH": str(event_path),
            }
            for bad_sha in (shas["pr_sha"], shas["merge_base_sha"], ""):
                env = {**base_env, "GITHUB_SHA": bad_sha}
                with self.subTest(github_sha=bad_sha), mock.patch.dict(os.environ, env, clear=False), self.assertRaises(ValueError):
                    build_evidence_payload(repo_root=root)

    def test_pr_transport_reuse_accepts_exact_merge_empty_post_merge_prs_and_ff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shas = self._init_repo_with_merge_and_ff(root)

            # 1. Exact 2-parent merge commit reuse (even when GitHub clears run['pull_requests'] post-merge)
            bundle = self._make_pr_bundle(
                pr_number=77,
                base_sha=shas["merge_base_sha"],
                pr_sha=shas["pr_sha"],
                tested_tree_sha=shas["merge_tree_sha"],
                checked_out_sha=shas["merge_commit_sha"],
                run_id=201,
                artifact_id=9001,
                pull_requests=[],
            )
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
                    return {"total_count": 1, "workflow_runs": [bundle["run"]]}
                if "runs/201/attempts/1/jobs" in path:
                    return {"total_count": 1, "jobs": [bundle["job"]]}
                if "runs/201/artifacts" in path:
                    return {"total_count": 1, "artifacts": [bundle["artifact"]]}
                raise AssertionError(f"Unexpected api path: {path}")

            details = verify_transport_ci_details(
                repo="owner/repo",
                repo_id=7,
                sha=shas["merge_commit_sha"],
                api_get=api_get,
                api_get_list=lambda _p: pr_meta,
                api_bytes=lambda _url: bundle["archive"],
                repo_root=root,
            )
            self.assertEqual(details.mode, "pr_reused")
            self.assertEqual(details.pr_number, 77)
            self.assertEqual(details.tested_tree_sha, shas["merge_tree_sha"])
            self.assertIn("Full PR Transport CI reused", details.summary())

            # 2. Fast-forward commit reuse (candidate pr_sha == main sha)
            ff_bundle = self._make_pr_bundle(
                pr_number=78,
                base_sha=shas["ff_base_sha"],
                pr_sha=shas["ff_pr_sha"],
                tested_tree_sha=shas["ff_tree_sha"],
                checked_out_sha=shas["ff_pr_sha"],
                run_id=202,
                artifact_id=9002,
            )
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
                    return {"total_count": 1, "workflow_runs": [ff_bundle["run"]]}
                if "runs/202/attempts/1/jobs" in path:
                    return {"total_count": 1, "jobs": [ff_bundle["job"]]}
                if "runs/202/artifacts" in path:
                    return {"total_count": 1, "artifacts": [ff_bundle["artifact"]]}
                raise AssertionError(f"Unexpected api path: {path}")

            ff_msg = verify_transport_ci(
                repo="owner/repo",
                repo_id=7,
                sha=shas["ff_pr_sha"],
                api_get=api_get_ff,
                api_get_list=lambda _p: ff_meta,
                api_bytes=lambda _url: ff_bundle["archive"],
                repo_root=root,
            )
            self.assertIn("pr=#78", ff_msg)

    def test_pr_transport_reuse_rejects_stale_base_tree_mismatch_missing_evidence_and_abuse(self) -> None:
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
            bundle = self._make_pr_bundle(
                pr_number=77,
                base_sha=shas["merge_base_sha"],
                pr_sha=shas["pr_sha"],
                tested_tree_sha=shas["merge_tree_sha"],
                checked_out_sha=shas["merge_commit_sha"],
                run_id=201,
                artifact_id=9001,
            )

            # 1. Missing PR metadata (commits/{pr}/pulls == [] or missing evidence artifact)
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: {"total_count": 0, "workflow_runs": []},
                    api_get_list=lambda _p: [],
                    api_bytes=lambda _u: bundle["archive"],
                    repo_root=root,
                )
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: (
                        {"total_count": 0, "workflow_runs": []}
                        if f"head_sha={shas['merge_commit_sha']}" in p
                        else (
                            {"total_count": 1, "workflow_runs": [bundle["run"]]}
                            if "workflows/" in p
                            else (
                                {"total_count": 1, "jobs": [bundle["job"]]}
                                if "/jobs" in p
                                else {"total_count": 0, "artifacts": []}
                            )
                        )
                    ),
                    api_get_list=lambda _p: [base_pr],
                    api_bytes=lambda _u: bundle["archive"],
                    repo_root=root,
                )

            # 2. Evil merge (commit tree differs from merge-tree(base, pr))
            evil_pr = copy.deepcopy(base_pr)
            evil_pr["merge_commit_sha"] = shas["evil_merge_sha"]
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["evil_merge_sha"],
                    api_get=lambda p: {"total_count": 0, "workflow_runs": []},
                    api_get_list=lambda _p: [evil_pr],
                    api_bytes=lambda _u: bundle["archive"],
                    repo_root=root,
                )

            # 3. CI ran BEFORE base branch changed (both file advance and empty base advance!)
            # PR #77 ran when main was at merge_base_sha; main then moved to empty_base_sha and merged dev.
            # GitHub updated base_pr.base.sha = empty_base_sha post-merge, and cleared pull_requests = [].
            advanced_pr = copy.deepcopy(base_pr)
            advanced_pr["merge_commit_sha"] = shas["empty_advance_merge_sha"]
            advanced_pr["base"]["sha"] = shas["empty_base_sha"]
            stale_base_bundle = self._make_pr_bundle(
                pr_number=77,
                base_sha=shas["merge_base_sha"],  # CI ran BEFORE empty_base_sha!
                pr_sha=shas["pr_sha"],
                tested_tree_sha=shas["merge_tree_sha"],
                checked_out_sha=shas["merge_commit_sha"],
                run_id=201,
                artifact_id=9001,
                pull_requests=[],
            )
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["empty_advance_merge_sha"],
                    api_get=lambda p: (
                        {"total_count": 0, "workflow_runs": []}
                        if f"head_sha={shas['empty_advance_merge_sha']}" in p
                        else (
                            {"total_count": 1, "workflow_runs": [stale_base_bundle["run"]]}
                            if "workflows/" in p
                            else (
                                {"total_count": 1, "jobs": [stale_base_bundle["job"]]}
                                if "/jobs" in p
                                else {"total_count": 1, "artifacts": [stale_base_bundle["artifact"]]}
                            )
                        )
                    ),
                    api_get_list=lambda _p: [advanced_pr],
                    api_bytes=lambda _u: stale_base_bundle["archive"],
                    repo_root=root,
                )

            # 4. Tested tree mismatch inside evidence artifact
            bad_tree_bundle = self._make_pr_bundle(
                pr_number=77,
                base_sha=shas["merge_base_sha"],
                pr_sha=shas["pr_sha"],
                tested_tree_sha="f" * 40,
                checked_out_sha=shas["merge_commit_sha"],
                run_id=201,
                artifact_id=9001,
                pull_requests=[],
            )
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: (
                        {"total_count": 0, "workflow_runs": []}
                        if f"head_sha={shas['merge_commit_sha']}" in p
                        else (
                            {"total_count": 1, "workflow_runs": [bad_tree_bundle["run"]]}
                            if "workflows/" in p
                            else (
                                {"total_count": 1, "jobs": [bad_tree_bundle["job"]]}
                                if "/jobs" in p
                                else {"total_count": 1, "artifacts": [bad_tree_bundle["artifact"]]}
                            )
                        )
                    ),
                    api_get_list=lambda _p: [base_pr],
                    api_bytes=lambda _u: bad_tree_bundle["archive"],
                    repo_root=root,
                )

            # 5. Wrong PR number inside evidence artifact or pulls record
            wrong_pr_evidence = self._make_pr_bundle(
                pr_number=999,
                base_sha=shas["merge_base_sha"],
                pr_sha=shas["pr_sha"],
                tested_tree_sha=shas["merge_tree_sha"],
                checked_out_sha=shas["merge_commit_sha"],
                run_id=201,
                artifact_id=9001,
                pull_requests=[],
            )
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: (
                        {"total_count": 0, "workflow_runs": []}
                        if f"head_sha={shas['merge_commit_sha']}" in p
                        else (
                            {"total_count": 1, "workflow_runs": [wrong_pr_evidence["run"]]}
                            if "workflows/" in p
                            else (
                                {"total_count": 1, "jobs": [wrong_pr_evidence["job"]]}
                                if "/jobs" in p
                                else {"total_count": 1, "artifacts": [wrong_pr_evidence["artifact"]]}
                            )
                        )
                    ),
                    api_get_list=lambda _p: [base_pr],
                    api_bytes=lambda _u: wrong_pr_evidence["archive"],
                    repo_root=root,
                )

            # 6. Fork PR, docs-only skipped step, failed PR run, failed manual main run, pending PR run
            fork_pr = copy.deepcopy(base_pr)
            fork_pr["head"]["repo"] = {"id": 999, "full_name": "evil/repo"}
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: {"total_count": 0, "workflow_runs": []},
                    api_get_list=lambda _p: [fork_pr],
                    api_bytes=lambda _u: bundle["archive"],
                    repo_root=root,
                )

            skipped_job = copy.deepcopy(bundle["job"])
            skipped_job["steps"][0]["conclusion"] = "skipped"
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: (
                        {"total_count": 0, "workflow_runs": []}
                        if f"head_sha={shas['merge_commit_sha']}" in p
                        else ({"total_count": 1, "workflow_runs": [bundle["run"]]} if "workflows/" in p else {"total_count": 1, "jobs": [skipped_job]})
                    ),
                    api_get_list=lambda _p: [base_pr],
                    api_bytes=lambda _u: bundle["archive"],
                    repo_root=root,
                )

            failed_pr_run = {**bundle["run"], "id": 205, "conclusion": "failure"}
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: (
                        {"total_count": 0, "workflow_runs": []}
                        if f"head_sha={shas['merge_commit_sha']}" in p
                        else {"total_count": 2, "workflow_runs": [bundle["run"], failed_pr_run]}
                    ),
                    api_get_list=lambda _p: [base_pr],
                    api_bytes=lambda _u: bundle["archive"],
                    repo_root=root,
                )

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
                    api_bytes=lambda _u: bundle["archive"],
                    repo_root=root,
                )

            pending_pr_run = {**bundle["run"], "id": 202, "status": "in_progress", "conclusion": None}
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: (
                        {"total_count": 0, "workflow_runs": []}
                        if f"head_sha={shas['merge_commit_sha']}" in p
                        else {"total_count": 2, "workflow_runs": [bundle["run"], pending_pr_run]}
                    ),
                    api_get_list=lambda _p: [base_pr],
                    api_bytes=lambda _u: bundle["archive"],
                    repo_root=root,
                )

            # 7. Artifact byte digest mismatch (tampered ZIP) rejected
            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=lambda p: (
                        {"total_count": 0, "workflow_runs": []}
                        if f"head_sha={shas['merge_commit_sha']}" in p
                        else (
                            {"total_count": 1, "workflow_runs": [bundle["run"]]}
                            if "workflows/" in p
                            else (
                                {"total_count": 1, "jobs": [bundle["job"]]}
                                if "/jobs" in p
                                else {"total_count": 1, "artifacts": [bundle["artifact"]]}
                            )
                        )
                    ),
                    api_get_list=lambda _p: [base_pr],
                    api_bytes=lambda _u: bundle["archive"] + b"tamper",
                    repo_root=root,
                )

    def test_pr_transport_reuse_rejects_toctou_mutations_during_verification(self) -> None:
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
            bundle = self._make_pr_bundle(
                pr_number=77,
                base_sha=shas["merge_base_sha"],
                pr_sha=shas["pr_sha"],
                tested_tree_sha=shas["merge_tree_sha"],
                checked_out_sha=shas["merge_commit_sha"],
                run_id=201,
                artifact_id=9001,
                pull_requests=[],
            )

            # A) PR runs stream changes to a newer attempt mid-verification
            calls = {"pr_runs": 0}

            def api_get_new_attempt(path: str) -> dict[str, Any]:
                if f"head_sha={shas['merge_commit_sha']}" in path:
                    return {"total_count": 0, "workflow_runs": []}
                if f"head_sha={shas['pr_sha']}" in path:
                    calls["pr_runs"] += 1
                    if calls["pr_runs"] == 1:
                        return {"total_count": 1, "workflow_runs": [bundle["run"]]}
                    return {"total_count": 1, "workflow_runs": [{**bundle["run"], "run_attempt": 2}]}
                if "runs/201/attempts/1/jobs" in path:
                    return {"total_count": 1, "jobs": [bundle["job"]]}
                if "runs/201/artifacts" in path:
                    return {"total_count": 1, "artifacts": [bundle["artifact"]]}
                raise AssertionError(f"Unexpected api path: {path}")

            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=api_get_new_attempt,
                    api_get_list=lambda _p: [base_pr],
                    api_bytes=lambda _u: bundle["archive"],
                    repo_root=root,
                )

            # B) Artifact digest mutates mid-verification
            art_calls = {"count": 0}

            def api_get_changed_artifact(path: str) -> dict[str, Any]:
                if f"head_sha={shas['merge_commit_sha']}" in path:
                    return {"total_count": 0, "workflow_runs": []}
                if f"head_sha={shas['pr_sha']}" in path:
                    return {"total_count": 1, "workflow_runs": [bundle["run"]]}
                if "runs/201/attempts/1/jobs" in path:
                    return {"total_count": 1, "jobs": [bundle["job"]]}
                if "runs/201/artifacts" in path:
                    art_calls["count"] += 1
                    if art_calls["count"] == 1:
                        return {"total_count": 1, "artifacts": [bundle["artifact"]]}
                    return {"total_count": 1, "artifacts": [{**bundle["artifact"], "id": 9002}]}
                raise AssertionError(f"Unexpected api path: {path}")

            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=api_get_changed_artifact,
                    api_get_list=lambda _p: [base_pr],
                    api_bytes=lambda _u: bundle["archive"],
                    repo_root=root,
                )

            # C) New manual main run appears mid-verification
            main_calls = {"count": 0}

            def api_get_main_appears(path: str) -> dict[str, Any]:
                if f"head_sha={shas['merge_commit_sha']}" in path:
                    main_calls["count"] += 1
                    if main_calls["count"] == 1:
                        return {"total_count": 0, "workflow_runs": []}
                    return {"total_count": 1, "workflow_runs": [{"id": 555, "status": "in_progress"}]}
                if f"head_sha={shas['pr_sha']}" in path:
                    return {"total_count": 1, "workflow_runs": [bundle["run"]]}
                if "runs/201/attempts/1/jobs" in path:
                    return {"total_count": 1, "jobs": [bundle["job"]]}
                if "runs/201/artifacts" in path:
                    return {"total_count": 1, "artifacts": [bundle["artifact"]]}
                raise AssertionError(f"Unexpected api path: {path}")

            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=api_get_main_appears,
                    api_get_list=lambda _p: [base_pr],
                    api_bytes=lambda _u: bundle["archive"],
                    repo_root=root,
                )

            # D) Merged PR metadata mutates mid-verification (number changes)
            pulls_calls = {"count": 0}

            def api_get_list_mutates(_path: str) -> list[dict[str, Any]]:
                pulls_calls["count"] += 1
                if pulls_calls["count"] == 1:
                    return [base_pr]
                return [{**base_pr, "number": 999}]

            def api_get_stable(path: str) -> dict[str, Any]:
                if f"head_sha={shas['merge_commit_sha']}" in path:
                    return {"total_count": 0, "workflow_runs": []}
                if f"head_sha={shas['pr_sha']}" in path:
                    return {"total_count": 1, "workflow_runs": [bundle["run"]]}
                if "runs/201/attempts/1/jobs" in path:
                    return {"total_count": 1, "jobs": [bundle["job"]]}
                if "runs/201/artifacts" in path:
                    return {"total_count": 1, "artifacts": [bundle["artifact"]]}
                raise AssertionError(f"Unexpected api path: {path}")

            with self.assertRaises(ValueError):
                verify_transport_ci(
                    repo="owner/repo",
                    repo_id=7,
                    sha=shas["merge_commit_sha"],
                    api_get=api_get_stable,
                    api_get_list=api_get_list_mutates,
                    api_bytes=lambda _u: bundle["archive"],
                    repo_root=root,
                )


if __name__ == "__main__":
    unittest.main()
