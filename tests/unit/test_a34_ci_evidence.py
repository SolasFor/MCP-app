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

from tools.ci_scope import CIScope, _norm_path, changed_paths_for_range, compute_scope, docs_only
from tools.require_transport_ci import (
    ALLOWED_JOBS,
    EVIDENCE_ARTIFACT,
    EVIDENCE_FILENAME,
    INSTALLER_JOB,
    INSTALLER_REQUIRED_STEPS,
    JOB,
    REQUIRED_STEPS,
    UPDATER_JOB,
    UPDATER_REQUIRED_STEPS,
    WORKFLOW,
    build_evidence_payload,
    encode_evidence,
    require_jobs,
    select_pr_run,
    select_run,
    verify_transport_ci,
    verify_transport_ci_details,
)


def _steps_ok(names: frozenset[str]) -> list[dict[str, Any]]:
    return [{"name": name, "status": "completed", "conclusion": "success"} for name in sorted(names)]


def _make_3jobs(
    sha: str,
    run_id: int,
    run_attempt: int,
    *,
    transport_steps: list[dict[str, Any]] | None = None,
    installer_conclusion: str = "success",
    updater_conclusion: str = "success",
) -> list[dict[str, Any]]:
    return [
        {
            "name": JOB,
            "head_sha": sha,
            "run_id": run_id,
            "run_attempt": run_attempt,
            "status": "completed",
            "conclusion": "success",
            "steps": transport_steps if transport_steps is not None else _steps_ok(REQUIRED_STEPS),
        },
        {
            "name": INSTALLER_JOB,
            "head_sha": sha,
            "run_id": run_id,
            "run_attempt": run_attempt,
            "status": "completed",
            "conclusion": installer_conclusion,
            "steps": _steps_ok(INSTALLER_REQUIRED_STEPS) if installer_conclusion == "success" else [],
        },
        {
            "name": UPDATER_JOB,
            "head_sha": sha,
            "run_id": run_id,
            "run_attempt": run_attempt,
            "status": "completed",
            "conclusion": updater_conclusion,
            "steps": _steps_ok(UPDATER_REQUIRED_STEPS) if updater_conclusion == "success" else [],
        },
    ]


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
        self.jobs = _make_3jobs(self.sha, 20, 1)
        self.job = self.jobs[0]

    def select(self, runs: list[dict[str, Any]]) -> dict[str, Any]:
        return select_run(
            {"total_count": len(runs), "workflow_runs": runs},
            repo=self.repo,
            repo_id=7,
            sha=self.sha,
        )

    def test_full_exact_manual_run_and_job_accepted(self) -> None:
        self.assertEqual(self.select([self.run]), self.run)
        require_jobs({"total_count": 3, "jobs": self.jobs}, self.run)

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
        older_in_prog = {
            **self.run,
            "id": 19,
            "created_at": "2026-12-05T00:00:00Z",
            "status": "in_progress",
            "conclusion": None,
        }
        with self.assertRaises(ValueError):
            self.select([older_in_prog, self.run])
        with self.assertRaises(ValueError):
            self.select([])
        with self.assertRaises(ValueError):
            select_run({"total_count": 2, "workflow_runs": [self.run]}, repo=self.repo, repo_id=7, sha=self.sha)

    def test_bool_integers_rejected_fail_closed(self) -> None:
        bad_jobs = copy.deepcopy(self.jobs)
        bad_jobs[0]["run_attempt"] = True
        with self.assertRaises(ValueError):
            require_jobs({"total_count": 3, "jobs": bad_jobs}, self.run)

    def test_skipped_missing_duplicate_steps_and_wrong_attempt_fail_closed(self) -> None:
        for mode in ("skip", "missing", "duplicate", "attempt", "sha", "failure"):
            jobs = copy.deepcopy(self.jobs)
            job = jobs[0]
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
                require_jobs({"total_count": 3, "jobs": jobs}, self.run)

    def test_ci_scope_matrix_conservative_and_pr_vs_manual(self) -> None:
        # _norm_path must preserve leading dot in dotfiles / dotdirs while stripping './'
        self.assertEqual(_norm_path(".github/workflows/build.yml"), ".github/workflows/build.yml")
        self.assertEqual(_norm_path("./.github/workflows/build.yml"), ".github/workflows/build.yml")
        self.assertEqual(_norm_path(".agents/rules/graphify.md"), ".agents/rules/graphify.md")
        self.assertEqual(_norm_path("./.gitignore"), ".gitignore")

        self.assertEqual(compute_scope(["README.md", "docs/mcp-gateway.md"]), CIScope(False, False, False, True, ("docs_only",)))

        # Low-risk economy preserved for genuine UI, tunnel helpers, non-packaging backend features, tests, and agent meta
        for path in (
            "app/ui/theme.py",
            "app/ui/pages/devices_page.py",
            "app/core/tunnels/cloudflare.py",
            "app/core/reconnect.py",
            "backend/remote/manager.py",
            "backend/extensions/manager.py",
            "tests/unit/test_remote_security.py",
            "tests/integration/test_n10_devices_capabilities.py",
            ".agents/rules/graphify.md",
            ".gitignore",
        ):
            with self.subTest(low_risk=path):
                sc = compute_scope([path])
                self.assertTrue(sc.full and not sc.installer and not sc.updater and not sc.docs_only, msg=repr(sc))

        # Historical Installer-only stores/extensions/assets
        for path in (
            "backend/remote/store.py",
            "backend/gateway/store.py",
            "backend/extensions/store.py",
            "extensions_official/system_monitor/manifest.json",
            "app/assets/logo.png",
        ):
            with self.subTest(installer_only=path):
                sc = compute_scope([path])
                self.assertTrue(sc.full and sc.installer and not sc.updater, msg=repr(sc))

        # Critical, release tooling, startup, permissions, migrations, dependencies, workflows & unknown files -> FULL (installer+updater)
        for path in (
            "tools/download_ci_artifact.py",
            "backend/new_security_module.py",
            "app/core/new_startup_helper.py",
            "backend/new_sub/helper.py",
            "tools/new_script.py",
            ".pre-commit-config.yaml",
            "new_root_script.py",
            "./.github/workflows/build.yml",
            ".github/workflows/transport-checks.yml",
            "tools/offline_release.py",
            "tools/refresh_release_assets.py",
            "tools/prepare_offline_release.ps1",
            "tools/updater_keygen.py",
            "tools/release_manifest.py",
            "tools/accept_signed_update.py",
            "tools/verify_windows_installer.ps1",
            "main.py",
            "app/gui.py",
            "app/selftest.py",
            "app/migrate.py",
            "app/core/atomic_io.py",
            "app/core/autostart.py",
            "app/core/acl_recovery.py",
            "app/platform/windows.py",
            "app/updater/manager.py",
            "backend/server.py",
            "backend/oauth_execution.py",
            "backend/tool_permissions.py",
            "backend/workspaces/migration_v3.py",
            "requirements/runtime.lock",
            "requirements/release.lock",
            "packaging/build.ps1",
            "pyproject.toml",
            "tests/unit/test_a34_ci_evidence.py",
        ):
            with self.subTest(full_gates=path):
                sc = compute_scope([path])
                self.assertTrue(sc.full and sc.installer and sc.updater and not sc.docs_only, msg=f"{path} -> {sc}")

        s_manual = compute_scope(["README.md"], force_full=True)
        self.assertTrue(s_manual.full and s_manual.installer and s_manual.updater and not s_manual.docs_only)

    def test_ci_scope_git_rename_and_delete_critical_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _git(root, "init", "-b", "main")
            _git(root, "config", "user.email", "qa@example.invalid")
            _git(root, "config", "user.name", "QA")
            (root / "app" / "ui").mkdir(parents=True)
            (root / "app" / "updater").mkdir(parents=True)
            (root / "app" / "ui" / "widget.py").write_text("x = 1\n", encoding="utf-8")
            (root / "app" / "updater" / "helper.py").write_text("y = 2\n", encoding="utf-8")
            _git(root, "add", ".")
            _git(root, "commit", "-m", "base")
            c0 = _git(root, "rev-parse", "HEAD")

            # Rename low-risk UI file into unknown app/core path (identical content) + delete updater file
            (root / "app" / "core").mkdir(parents=True)
            _git(root, "mv", "app/ui/widget.py", "app/core/new_startup_helper.py")
            _git(root, "rm", "app/updater/helper.py")
            _git(root, "commit", "-m", "rename and delete")
            c1 = _git(root, "rev-parse", "HEAD")

            changed = changed_paths_for_range(c0, c1, repo_root=root)
            self.assertIn("app/core/new_startup_helper.py", changed)
            self.assertIn("app/updater/helper.py", changed)
            sc = compute_scope(changed)
            self.assertTrue(sc.full and sc.installer and sc.updater)

    def test_require_jobs_3job_inventory_and_scope_matrix(self) -> None:
        # Legacy single-job payload MUST fail closed
        with self.assertRaises(ValueError):
            require_jobs({"total_count": 1, "jobs": [self.job]}, self.run)
        # Duplicate / unexpected job names fail closed
        with self.assertRaises(ValueError):
            require_jobs({"total_count": 3, "jobs": [self.jobs[0], self.jobs[0], self.jobs[2]]}, self.run)
        with self.assertRaises(ValueError):
            extra = {**self.jobs[1], "name": "Unknown Job"}
            require_jobs({"total_count": 3, "jobs": [self.jobs[0], extra, self.jobs[2]]}, self.run)
        # Manual run rejects skipped installer/updater gates even if caller passes smaller scope
        pr_run = {**self.run, "event": "pull_request", "head_branch": "dev"}
        full_jobs_skip_both = _make_3jobs(self.sha, 20, 1, installer_conclusion="skipped", updater_conclusion="skipped")
        with self.assertRaises(ValueError):
            require_jobs({"total_count": 3, "jobs": full_jobs_skip_both}, self.run, expected_scope=CIScope(True, False, False, False))
        # PR run accepts skipped optional gates when independent scope says unnecessary, rejects if required
        require_jobs(
            {"total_count": 3, "jobs": full_jobs_skip_both},
            pr_run,
            expected_scope=CIScope(True, False, False, False),
        )
        with self.assertRaises(ValueError):
            require_jobs(
                {"total_count": 3, "jobs": full_jobs_skip_both},
                pr_run,
                expected_scope=CIScope(True, True, False, False),
            )
        with self.assertRaises(ValueError):
            require_jobs(
                {"total_count": 3, "jobs": full_jobs_skip_both},
                pr_run,
                expected_scope=CIScope(True, False, True, False),
            )
        # Docs-only scope rejected for release verification
        with self.assertRaises(ValueError):
            require_jobs({"total_count": 3, "jobs": self.jobs}, pr_run, expected_scope=CIScope(False, False, False, True))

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
        jobs = _make_3jobs(
            pr_sha,
            run_id,
            run_attempt,
            transport_steps=steps_override,
        )
        job = jobs[0]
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
            "jobs": jobs,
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

    def _pr_event_env(self, root: Path, shas: dict[str, str]) -> dict[str, str]:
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
        return {
            "GITHUB_REPOSITORY": "owner/repo",
            "GITHUB_REPOSITORY_ID": "7",
            "GITHUB_RUN_ID": "201",
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_EVENT_PATH": str(event_path),
            "GITHUB_SHA": shas["merge_commit_sha"],
        }

    def test_write_evidence_file_records_and_verifies_real_git_merge_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shas = self._init_repo_with_merge_and_ff(root)
            _git(root, "checkout", shas["merge_commit_sha"])
            env = self._pr_event_env(root, shas)
            # Untracked build artifacts (e.g. build/SBOM.cdx.json) must not block recording
            (root / "build").mkdir(exist_ok=True)
            (root / "build" / "SBOM.cdx.json").write_text("{}", encoding="utf-8")
            with mock.patch.dict(os.environ, env, clear=False):
                payload = json.loads(encode_evidence(repo_root=root))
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
            pr_env = self._pr_event_env(root, shas)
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
            base_env = self._pr_event_env(root, shas)
            for bad_sha in (shas["pr_sha"], shas["merge_base_sha"], ""):
                env = {**base_env, "GITHUB_SHA": bad_sha}
                with self.subTest(github_sha=bad_sha), mock.patch.dict(os.environ, env, clear=False), self.assertRaises(ValueError):
                    build_evidence_payload(repo_root=root)

    def _fixture_api(self, path: str, sha: str, bundle: dict[str, Any], *,
                     main_runs: list[dict[str, Any]] | None = None,
                     pr_runs: list[dict[str, Any]] | None = None,
                     artifacts: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        if f"branch=main&head_sha={sha}" in path:
            values = main_runs if main_runs is not None else []
            key = "workflow_runs"
        elif f"head_sha={bundle['run']['head_sha']}" in path:
            values = pr_runs if pr_runs is not None else [bundle["run"]]
            key = "workflow_runs"
        elif f"runs/{bundle['run']['id']}/attempts/{bundle['run']['run_attempt']}/jobs" in path:
            values, key = bundle["jobs"], "jobs"
        elif f"runs/{bundle['run']['id']}/artifacts" in path:
            values = artifacts if artifacts is not None else [bundle["artifact"]]
            key = "artifacts"
        else:
            raise AssertionError(f"Unexpected api path: {path}")
        return {"total_count": len(values), key: values}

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
                return self._fixture_api(path, shas["merge_commit_sha"], bundle)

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
                return self._fixture_api(path, shas["ff_pr_sha"], ff_bundle)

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

    def _merge_case(self, shas: dict[str, str], *, pull_requests: list[dict[str, Any]] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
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
            pull_requests=pull_requests,
        )
        return base_pr, bundle

    def test_pr_transport_reuse_rejects_stale_base_tree_mismatch_missing_evidence_and_abuse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shas = self._init_repo_with_merge_and_ff(root)
            base_pr, bundle = self._merge_case(shas)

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
                    api_get=lambda p: self._fixture_api(p, shas["merge_commit_sha"], bundle, artifacts=[]),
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
                    api_get=lambda p: self._fixture_api(p, shas["empty_advance_merge_sha"], stale_base_bundle),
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
                    api_get=lambda p: self._fixture_api(p, shas["merge_commit_sha"], bad_tree_bundle),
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
                    api_get=lambda p: self._fixture_api(p, shas["merge_commit_sha"], wrong_pr_evidence),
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
                        else (
                            {"total_count": 1, "workflow_runs": [bundle["run"]]}
                            if "workflows/" in p
                            else {"total_count": 3, "jobs": [skipped_job, *bundle["jobs"][1:]]}
                        )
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
                    api_get=lambda p: self._fixture_api(p, shas["merge_commit_sha"], bundle),
                    api_get_list=lambda _p: [base_pr],
                    api_bytes=lambda _u: bundle["archive"] + b"tamper",
                    repo_root=root,
                )

    def test_pr_transport_reuse_rejects_toctou_mutations_during_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shas = self._init_repo_with_merge_and_ff(root)
            base_pr, bundle = self._merge_case(shas, pull_requests=[])

            # A) PR runs stream changes to a newer attempt mid-verification
            calls = {"pr_runs": 0}

            def api_get_new_attempt(path: str) -> dict[str, Any]:
                if f"head_sha={shas['pr_sha']}" in path:
                    calls["pr_runs"] += 1
                    if calls["pr_runs"] > 1:
                        return self._fixture_api(path, shas["merge_commit_sha"], bundle,
                                                 pr_runs=[{**bundle["run"], "run_attempt": 2}])
                return self._fixture_api(path, shas["merge_commit_sha"], bundle)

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
                if "runs/201/artifacts" in path:
                    art_calls["count"] += 1
                    if art_calls["count"] > 1:
                        return self._fixture_api(path, shas["merge_commit_sha"], bundle,
                                                 artifacts=[{**bundle["artifact"], "id": 9002}])
                return self._fixture_api(path, shas["merge_commit_sha"], bundle)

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
                    if main_calls["count"] > 1:
                        return self._fixture_api(path, shas["merge_commit_sha"], bundle,
                                                 main_runs=[{"id": 555, "status": "in_progress"}])
                return self._fixture_api(path, shas["merge_commit_sha"], bundle)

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
                return self._fixture_api(path, shas["merge_commit_sha"], bundle)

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

    def test_three_active_workflows_and_release_signer_isolated_import(self) -> None:
        import sys

        repo_root = Path(__file__).resolve().parents[2]
        wf_dir = repo_root / ".github" / "workflows"
        wf_files = sorted(p.name for p in wf_dir.glob("*.y*ml"))
        self.assertEqual(wf_files, ["build.yml", "release-offline.yml", "transport-checks.yml"])
        for wf_name in wf_files:
            content = (wf_dir / wf_name).read_text(encoding="utf-8")
            self.assertNotIn("actions/checkout@v4", content)
            self.assertNotIn("actions/setup-python@v5", content)
            self.assertNotIn("actions/upload-artifact@v4", content)

        tc_text = (wf_dir / "transport-checks.yml").read_text(encoding="utf-8")
        for job_name in ALLOWED_JOBS:
            self.assertIn(job_name, tc_text)

        # Simulate Release Signer isolated interpreter (-I -c) compatibility check
        code = (
            "import json, sys; "
            f"sys.path.insert(0, {str(repo_root)!r}); "
            "from tools.require_transport_ci import verify_transport_ci_details, TransportVerification; "
            "v = TransportVerification(mode='main_manual', run_id=10, run_attempt=1, sha='a'*40, tested_tree_sha='b'*40); "
            "print(json.dumps({'mode': v.mode, 'run_id': v.run_id, 'run_attempt': v.run_attempt, 'sha': v.sha, 'tested_tree_sha': v.tested_tree_sha}))"
        )
        res = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True, timeout=20)
        parsed = json.loads(res.stdout.strip())
        self.assertEqual(parsed["mode"], "main_manual")
        self.assertEqual(parsed["run_id"], 10)
        self.assertEqual(parsed["tested_tree_sha"], "b" * 40)


if __name__ == "__main__":
    unittest.main()
