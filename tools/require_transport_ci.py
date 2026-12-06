"""Require full successful Transport evidence for the exact official main SHA."""
from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any

WORKFLOW = ".github/workflows/transport-checks.yml"
JOB = "Verify & Test (windows-latest)"
REQUIRED_STEPS = frozenset({
    "CI scope", "Install pinned runtime and dev dependencies", "Compile modules",
    "Ruff lint check", "Mypy static type check", "License policy check",
    "SBOM generation smoke check", "Dependency vulnerability audit", "Unit tests",
    "Integration tests", "Verify ASGI app initialization",
})


def complete_list(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    entries = data[key]
    if not isinstance(entries, list) or data["total_count"] != len(entries):
        raise ValueError("Incomplete GitHub evidence list")
    if not all(isinstance(entry, dict) for entry in entries):
        raise ValueError("Malformed GitHub evidence list")
    return entries


def select_run(data: dict[str, Any], *, repo: str, repo_id: int, sha: str) -> dict[str, Any]:
    runs = complete_list(data, "workflow_runs")
    if not runs:
        raise ValueError("No exact main Transport run; dispatch Transport on main first")
    run = max(runs, key=lambda item: (item["created_at"], item["id"]))
    if (run["head_sha"] != sha or run["head_branch"] != "main"
            or run["event"] != "workflow_dispatch" or run["path"].split("@", 1)[0] != WORKFLOW
            or run["status"] != "completed" or run["conclusion"] != "success"):
        raise ValueError("Latest exact main Transport run is not a successful manual run")
    for key in ("repository", "head_repository"):
        if run[key]["id"] != repo_id or run[key]["full_name"].casefold() != repo.casefold():
            raise ValueError("Transport repository identity mismatch")
    if type(run["id"]) is not int or run["id"] <= 0 or type(run["run_attempt"]) is not int or run["run_attempt"] <= 0:
        raise ValueError("Invalid Transport run identity")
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


def main() -> None:
    repo = os.environ["GITHUB_REPOSITORY"]
    repo_id = int(os.environ["GITHUB_REPOSITORY_ID"])
    sha = os.environ["GITHUB_SHA"]
    if (os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or not re.fullmatch(r"[0-9a-f]{40}", sha)
            or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo)
            or repo_id <= 0):
        raise ValueError("Official Build requires a manual dispatch on main")
    prefix = f"repos/{repo}/actions/"
    query = prefix + f"workflows/transport-checks.yml/runs?branch=main&head_sha={sha}&per_page=100"
    run = select_run(api(query), repo=repo, repo_id=repo_id, sha=sha)
    require_jobs(api(prefix + f"runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100"), run)
    # Refuse a newer failed/pending attempt or run discovered during verification.
    current = select_run(api(query), repo=repo, repo_id=repo_id, sha=sha)
    if (current["id"], current["run_attempt"]) != (run["id"], run["run_attempt"]):
        raise ValueError("Transport evidence changed during verification")
    print(f"Full Transport CI verified: {sha}, run {run['id']}, attempt {run['run_attempt']}")


if __name__ == "__main__":
    main()
