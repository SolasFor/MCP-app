"""Require full successful Transport evidence for the exact official main SHA or a verified identical merged PR."""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Callable

WORKFLOW = ".github/workflows/transport-checks.yml"
JOB = "Verify & Test (windows-latest)"
REQUIRED_STEPS = frozenset({
    "CI scope", "Install pinned runtime and dev dependencies", "Compile modules",
    "Ruff lint check", "Mypy static type check", "License policy check",
    "SBOM generation smoke check", "Dependency vulnerability audit", "Unit tests",
    "Integration tests", "Verify ASGI app initialization",
})
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def complete_list(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    entries = data[key]
    if not isinstance(entries, list) or data["total_count"] != len(entries):
        raise ValueError("Incomplete GitHub evidence list")
    if not all(isinstance(entry, dict) for entry in entries):
        raise ValueError("Malformed GitHub evidence list")
    return entries


def _validate_same_repo_identity(run: dict[str, Any], *, repo: str, repo_id: int) -> None:
    for key in ("repository", "head_repository"):
        obj = run.get(key)
        if not isinstance(obj, dict):
            raise ValueError("Missing Transport repository identity")
        if obj.get("id") != repo_id or str(obj.get("full_name") or "").casefold() != repo.casefold():
            raise ValueError("Transport repository identity mismatch")
    if type(run.get("id")) is not int or run["id"] <= 0 or type(run.get("run_attempt")) is not int or run["run_attempt"] <= 0:
        raise ValueError("Invalid Transport run identity")


def select_run(data: dict[str, Any], *, repo: str, repo_id: int, sha: str) -> dict[str, Any]:
    runs = complete_list(data, "workflow_runs")
    if not runs:
        raise ValueError("No exact main Transport run; dispatch Transport on main first")
    run = max(runs, key=lambda item: (item["created_at"], item["id"]))
    if (run["head_sha"] != sha or run["head_branch"] != "main"
            or run["event"] != "workflow_dispatch" or run["path"].split("@", 1)[0] != WORKFLOW
            or run["status"] != "completed" or run["conclusion"] != "success"):
        raise ValueError("Latest exact main Transport run is not a successful manual run")
    _validate_same_repo_identity(run, repo=repo, repo_id=repo_id)
    return run


def select_pr_run(data: dict[str, Any], *, repo: str, repo_id: int, pr_sha: str) -> dict[str, Any]:
    runs = complete_list(data, "workflow_runs")
    if not runs:
        raise ValueError("No PR Transport run found for merged candidate commit")
    if any(item.get("status") != "completed" for item in runs):
        raise ValueError("Pending or in-progress PR Transport run prevents reuse")
    run = max(runs, key=lambda item: (item["created_at"], item["id"]))
    if (run["head_sha"] != pr_sha
            or run["event"] != "pull_request" or run["path"].split("@", 1)[0] != WORKFLOW
            or run["status"] != "completed" or run["conclusion"] != "success"):
        raise ValueError("Latest PR Transport run is not a successful pull_request run")
    _validate_same_repo_identity(run, repo=repo, repo_id=repo_id)
    return run


def require_jobs(data: dict[str, Any], run: dict[str, Any]) -> None:
    jobs = complete_list(data, "jobs")
    if len(jobs) != 1:
        raise ValueError("Unexpected Transport job inventory")
    job = jobs[0]
    if (job["name"] != JOB or job["head_sha"] != run["head_sha"]
            or job["run_id"] != run["id"] or job["run_attempt"] != run["run_attempt"]
            or job["status"] != "completed" or job["conclusion"] != "success"):
        raise ValueError("Transport job does not match successful exact run attempt")
    steps = job["steps"]
    for name in REQUIRED_STEPS:
        matches = [step for step in steps if step["name"] == name]
        if len(matches) != 1 or matches[0]["status"] != "completed" or matches[0]["conclusion"] != "success":
            raise ValueError(f"Missing or unsuccessful required source check: {name}")


def api(path: str) -> dict[str, Any]:
    result = json.loads(subprocess.check_output(["gh", "api", path], timeout=30))
    if not isinstance(result, dict):
        raise ValueError("Malformed GitHub response")
    return result


def api_list(path: str) -> list[dict[str, Any]]:
    result = json.loads(subprocess.check_output(["gh", "api", path], timeout=30))
    if not isinstance(result, list) or not all(isinstance(item, dict) for item in result):
        raise ValueError("Malformed GitHub list response")
    return result


def git_stdout(args: list[str], *, cwd: Path | None = None) -> str:
    return subprocess.check_output(
        ["git", *args],
        cwd=str(cwd) if cwd is not None else None,
        text=True,
        timeout=30,
    ).strip()


def resolve_merged_pr_candidate(sha: str, *, repo_root: Path | None = None) -> tuple[str, str, str]:
    """Return (base_sha, pr_sha, main_tree_sha) if commit `sha` is an unmodified merge or fast-forward."""
    line = git_stdout(["rev-list", "--parents", "-n", "1", sha], cwd=repo_root)
    tokens = line.split()
    if not tokens or tokens[0] != sha or any(not _SHA_RE.fullmatch(tok) for tok in tokens):
        raise ValueError("Unexpected git rev-list topology")
    parents = tokens[1:]
    main_tree_sha = git_stdout(["rev-parse", f"{sha}^{{tree}}"], cwd=repo_root)
    if not _SHA_RE.fullmatch(main_tree_sha):
        raise ValueError("Invalid main tree SHA")

    if len(parents) == 2:
        base_sha, pr_sha = parents
        merged_tree = git_stdout(["merge-tree", "--write-tree", base_sha, pr_sha], cwd=repo_root)
        if merged_tree != main_tree_sha:
            raise ValueError("Merge commit tree differs from clean merge of its parents")
        return base_sha, pr_sha, main_tree_sha

    if len(parents) == 1:
        base_sha = parents[0]
        return base_sha, sha, main_tree_sha

    raise ValueError("Commit topology is not eligible for PR Transport CI reuse")


def verify_merged_pr_record(
    pulls: list[dict[str, Any]],
    *,
    repo: str,
    repo_id: int,
    main_sha: str,
    base_sha: str,
    pr_sha: str,
) -> dict[str, Any]:
    """Confirm commit `pr_sha` belongs to a merged same-repository PR targeting `main` at exact `base_sha`."""
    for pr in pulls:
        if not pr.get("merged_at"):
            continue
        head = pr.get("head")
        base = pr.get("base")
        if not isinstance(head, dict) or not isinstance(base, dict):
            continue
        head_repo = head.get("repo")
        base_repo = base.get("repo")
        if not isinstance(head_repo, dict) or not isinstance(base_repo, dict):
            continue
        if (
            head_repo.get("id") != repo_id
            or str(head_repo.get("full_name") or "").casefold() != repo.casefold()
            or base_repo.get("id") != repo_id
            or str(base_repo.get("full_name") or "").casefold() != repo.casefold()
        ):
            continue
        if head.get("sha") != pr_sha:
            continue
        if base.get("ref") != "main" or base.get("sha") != base_sha:
            continue
        if pr_sha != main_sha and pr.get("merge_commit_sha") != main_sha:
            continue
        return pr
    raise ValueError("No matching merged same-repository PR on main for Transport CI reuse")


def verify_transport_ci(
    *,
    repo: str,
    repo_id: int,
    sha: str,
    api_get: Callable[[str], dict[str, Any]] = api,
    api_get_list: Callable[[str], list[dict[str, Any]]] = api_list,
    repo_root: Path | None = None,
) -> str:
    prefix = f"repos/{repo}/actions/"
    main_query = prefix + f"workflows/transport-checks.yml/runs?branch=main&head_sha={sha}&per_page=100"
    main_data = api_get(main_query)
    main_runs = complete_list(main_data, "workflow_runs")
    if main_runs:
        run = select_run(main_data, repo=repo, repo_id=repo_id, sha=sha)
        require_jobs(api_get(prefix + f"runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100"), run)
        # Refuse a newer failed/pending attempt or run discovered during verification.
        current = select_run(api_get(main_query), repo=repo, repo_id=repo_id, sha=sha)
        if (current["id"], current["run_attempt"]) != (run["id"], run["run_attempt"]):
            raise ValueError("Transport evidence changed during verification")
        return f"Full Transport CI verified: {sha}, run {run['id']}, attempt {run['run_attempt']}"

    base_sha, pr_sha, main_tree_sha = resolve_merged_pr_candidate(sha, repo_root=repo_root)
    pulls = api_get_list(f"repos/{repo}/commits/{pr_sha}/pulls?per_page=100")
    pr = verify_merged_pr_record(
        pulls,
        repo=repo,
        repo_id=repo_id,
        main_sha=sha,
        base_sha=base_sha,
        pr_sha=pr_sha,
    )
    pr_query = prefix + f"workflows/transport-checks.yml/runs?head_sha={pr_sha}&per_page=100"
    run = select_pr_run(api_get(pr_query), repo=repo, repo_id=repo_id, pr_sha=pr_sha)
    require_jobs(api_get(prefix + f"runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100"), run)

    # Re-check both main and PR run streams to block TOCTOU races during verification.
    if complete_list(api_get(main_query), "workflow_runs"):
        raise ValueError("New main Transport run appeared during PR reuse verification")
    current_pr = select_pr_run(api_get(pr_query), repo=repo, repo_id=repo_id, pr_sha=pr_sha)
    if (current_pr["id"], current_pr["run_attempt"]) != (run["id"], run["run_attempt"]):
        raise ValueError("PR Transport evidence changed during verification")

    return (
        f"Full PR Transport CI reused for main {sha} "
        f"(pr=#{pr.get('number')}, pr_sha={pr_sha}, base={base_sha}, tree={main_tree_sha}, "
        f"run={run['id']}, attempt={run['run_attempt']})"
    )


def main() -> None:
    repo = os.environ["GITHUB_REPOSITORY"]
    repo_id = int(os.environ["GITHUB_REPOSITORY_ID"])
    sha = os.environ["GITHUB_SHA"]
    if (os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or not _SHA_RE.fullmatch(sha)
            or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo)
            or repo_id <= 0):
        raise ValueError("Official Build requires a manual dispatch on main")
    msg = verify_transport_ci(repo=repo, repo_id=repo_id, sha=sha)
    print(msg)


if __name__ == "__main__":
    main()
