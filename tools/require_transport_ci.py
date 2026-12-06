"""Require full successful Transport evidence for the exact official main SHA or a verified identical merged PR."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import Any, Callable
import urllib.parse
import urllib.request
from zipfile import ZipFile

try:
    from tools.ci_scope import CIScope, changed_paths_for_range, compute_scope
except ImportError:
    from ci_scope import CIScope, changed_paths_for_range, compute_scope  # type: ignore[import-not-found,no-redef]

WORKFLOW = ".github/workflows/transport-checks.yml"
JOB = "Verify & Test (windows-latest)"
INSTALLER_JOB = "Windows Installer RC (windows-latest)"
UPDATER_JOB = "Signed Updater Acceptance (windows-latest)"
ALLOWED_JOBS = frozenset({JOB, INSTALLER_JOB, UPDATER_JOB})
REQUIRED_STEPS = frozenset({
    "CI scope", "Install pinned runtime and dev dependencies", "Compile modules",
    "Ruff lint check", "Mypy static type check", "License policy check",
    "SBOM generation smoke check", "Dependency vulnerability audit", "Unit tests",
    "Integration tests", "Verify ASGI app initialization",
})
INSTALLER_REQUIRED_STEPS = frozenset({
    "Build PyInstaller, pinned cloudflared, portable ZIP, Setup.exe, SBOM and SHA256SUMS",
    "Verify actual Windows installer, portable ZIP, SBOM and selftest",
    "Test MCPApp-Setup installer, upgrade, and uninstall in clean environment",
})
UPDATER_REQUIRED_STEPS = frozenset({
    "Install pinned acceptance dependencies",
    "Build two disposable versions and exercise real update and recovery",
})
EVIDENCE_ARTIFACT = "transport-ci-evidence"
EVIDENCE_FILENAME = "transport-ci-evidence.json"
MAX_EVIDENCE_BYTES = 64 * 1024
_DOS_REPARSE_ATTR = 0x0400
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


@dataclass(frozen=True)
class TransportVerification:
    mode: str
    run_id: int
    run_attempt: int
    sha: str
    tested_tree_sha: str
    pr_number: int | None = None
    pr_sha: str | None = None
    base_sha: str | None = None

    def summary(self) -> str:
        if self.mode == "main_manual":
            return f"Full Transport CI verified: {self.sha}, run {self.run_id}, attempt {self.run_attempt}"
        return (
            f"Full PR Transport CI reused for main {self.sha} "
            f"(pr=#{self.pr_number}, pr_sha={self.pr_sha}, base={self.base_sha}, "
            f"tree={self.tested_tree_sha}, run={self.run_id}, attempt={self.run_attempt})"
        )


def _positive_int(value: Any, label: str) -> int:
    if type(value) is not int or value <= 0:
        raise ValueError(f"Invalid positive integer for {label}")
    return value


def _positive_int_str(raw: str | None, label: str) -> int:
    if not raw or not raw.isdigit():
        raise ValueError(f"Invalid positive integer environment value for {label}")
    value = int(raw)
    if value <= 0:
        raise ValueError(f"Invalid positive integer environment value for {label}")
    return value


def _require_sha(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _SHA_RE.fullmatch(value):
        raise ValueError(f"Invalid SHA-1 for {label}")
    return value


def _loads_strict_json(raw: bytes | str) -> dict[str, Any]:
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"Duplicate JSON key: {key}")
            obj[key] = value
        return obj

    loaded = json.loads(text, object_pairs_hook=reject_duplicate_keys)
    if not isinstance(loaded, dict):
        raise ValueError("Expected JSON object")
    return loaded


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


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
    _positive_int(run.get("id"), "run.id")
    _positive_int(run.get("run_attempt"), "run.run_attempt")


def _match_repo_ref(obj: Any, *, repo: str, repo_id: int) -> bool:
    """Validate repo reference across both full Repository objects and workflow_run.pull_requests entries."""
    if not isinstance(obj, dict) or obj.get("id") != repo_id:
        return False
    has_identity_field = False
    if "full_name" in obj:
        has_identity_field = True
        if str(obj.get("full_name") or "").casefold() != repo.casefold():
            return False
    if "url" in obj:
        has_identity_field = True
        expected_url = f"https://api.github.com/repos/{repo}".casefold()
        if str(obj.get("url") or "").casefold() != expected_url:
            return False
    if "name" in obj:
        has_identity_field = True
        repo_short = repo.split("/", 1)[1].casefold()
        if str(obj.get("name") or "").casefold() != repo_short:
            return False
    return has_identity_field


def _matches_pr_entry(
    entry: dict[str, Any],
    *,
    repo: str,
    repo_id: int,
    pr_number: int,
    base_sha: str,
    pr_sha: str,
) -> bool:
    if type(entry.get("number")) is not int or entry["number"] != pr_number:
        return False
    base = entry.get("base")
    head = entry.get("head")
    if not isinstance(base, dict) or not isinstance(head, dict):
        return False
    if base.get("ref") != "main" or base.get("sha") != base_sha:
        return False
    if head.get("sha") != pr_sha:
        return False
    return _match_repo_ref(base.get("repo"), repo=repo, repo_id=repo_id) and _match_repo_ref(
        head.get("repo"), repo=repo, repo_id=repo_id
    )


def _validate_run_pull_requests(
    run: dict[str, Any],
    *,
    repo: str,
    repo_id: int,
    pr_number: int,
    base_sha: str,
    pr_sha: str,
    allow_empty: bool,
) -> None:
    prs = run.get("pull_requests")
    if not isinstance(prs, list) or not all(isinstance(item, dict) for item in prs):
        raise ValueError("PR Transport run is missing pull_requests list")
    if not prs:
        if not allow_empty:
            raise ValueError("PR Transport run has empty pull_requests and no verified run-bound evidence")
        return
    if len(prs) != 1 or not _matches_pr_entry(
        prs[0],
        repo=repo,
        repo_id=repo_id,
        pr_number=pr_number,
        base_sha=base_sha,
        pr_sha=pr_sha,
    ):
        raise ValueError("PR Transport run pull_requests metadata does not match merged PR identity")


def _select_pr_run_header(data: dict[str, Any], *, repo: str, repo_id: int, pr_sha: str) -> dict[str, Any]:
    _require_sha(pr_sha, "pr_sha")
    runs = complete_list(data, "workflow_runs")
    if not runs:
        raise ValueError("No PR Transport run found for merged candidate commit")
    if any(item.get("status") != "completed" for item in runs):
        raise ValueError("Pending or in-progress PR Transport run prevents reuse")
    run = max(runs, key=lambda item: (item["created_at"], item["id"]))
    if (
        run["head_sha"] != pr_sha
        or run["event"] != "pull_request"
        or str(run.get("path") or "").split("@", 1)[0] != WORKFLOW
        or run["status"] != "completed"
        or run["conclusion"] != "success"
    ):
        raise ValueError("Latest PR Transport run is not a successful pull_request run")
    _validate_same_repo_identity(run, repo=repo, repo_id=repo_id)
    return run


def select_run(data: dict[str, Any], *, repo: str, repo_id: int, sha: str) -> dict[str, Any]:
    runs = complete_list(data, "workflow_runs")
    if not runs:
        raise ValueError("No exact main Transport run; dispatch Transport on main first")
    if any(item.get("status") != "completed" for item in runs):
        raise ValueError("Pending or in-progress main Transport run prevents verification")
    run = max(runs, key=lambda item: (item["created_at"], item["id"]))
    if (
        run["head_sha"] != sha
        or run["head_branch"] != "main"
        or run["event"] != "workflow_dispatch"
        or str(run.get("path") or "").split("@", 1)[0] != WORKFLOW
        or run["status"] != "completed"
        or run["conclusion"] != "success"
    ):
        raise ValueError("Latest exact main Transport run is not a successful manual run")
    _validate_same_repo_identity(run, repo=repo, repo_id=repo_id)
    return run


def verify_pr_evidence_payload(
    payload: dict[str, Any],
    *,
    run: dict[str, Any],
    repo: str,
    repo_id: int,
    pr_number: int,
    base_sha: str,
    pr_sha: str,
    expected_tree_sha: str,
) -> dict[str, Any]:
    _require_sha(base_sha, "base_sha")
    _require_sha(pr_sha, "pr_sha")
    _require_sha(expected_tree_sha, "expected_tree_sha")
    _positive_int(pr_number, "pr_number")
    if type(payload.get("schema")) is not int or payload["schema"] != 1:
        raise ValueError("Unsupported Transport CI evidence schema")
    if payload.get("workflow") != WORKFLOW or payload.get("event") != "pull_request":
        raise ValueError("Transport CI evidence is not a pull_request run for transport-checks.yml")
    if (
        _positive_int(payload.get("run_id"), "evidence.run_id") != run["id"]
        or _positive_int(payload.get("run_attempt"), "evidence.run_attempt") != run["run_attempt"]
    ):
        raise ValueError("Transport CI evidence run identity mismatch")
    if (
        _positive_int(payload.get("repository_id"), "evidence.repository_id") != repo_id
        or str(payload.get("repository") or "").casefold() != repo.casefold()
    ):
        raise ValueError("Transport CI evidence repository mismatch")
    _require_sha(payload.get("checked_out_sha"), "evidence.checked_out_sha")
    if payload.get("tested_tree_sha") != expected_tree_sha:
        raise ValueError("Transport CI tested tree SHA does not match main candidate tree")

    pr_info = payload.get("pr")
    if not isinstance(pr_info, dict):
        raise ValueError("Transport CI evidence missing pull request metadata")
    if type(pr_info.get("number")) is not int or pr_info["number"] != pr_number:
        raise ValueError("Transport CI evidence PR number mismatch")
    if pr_info.get("base_ref") != "main" or pr_info.get("base_sha") != base_sha:
        raise ValueError("Transport CI evidence base branch or base SHA mismatch")
    if pr_info.get("head_sha") != pr_sha:
        raise ValueError("Transport CI evidence head SHA mismatch")
    if (
        pr_info.get("base_repo_id") != repo_id
        or str(pr_info.get("base_repo_full_name") or "").casefold() != repo.casefold()
        or pr_info.get("head_repo_id") != repo_id
        or str(pr_info.get("head_repo_full_name") or "").casefold() != repo.casefold()
    ):
        raise ValueError("Transport CI evidence PR repository mismatch")
    return payload


def select_pr_run(
    data: dict[str, Any],
    *,
    repo: str,
    repo_id: int,
    pr_sha: str,
    pr_number: int,
    base_sha: str,
    expected_tree_sha: str | None = None,
    attested_evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    _positive_int(pr_number, "pr_number")
    _require_sha(base_sha, "base_sha")
    if expected_tree_sha is not None:
        _require_sha(expected_tree_sha, "expected_tree_sha")
    run = _select_pr_run_header(data, repo=repo, repo_id=repo_id, pr_sha=pr_sha)
    _validate_run_pull_requests(
        run,
        repo=repo,
        repo_id=repo_id,
        pr_number=pr_number,
        base_sha=base_sha,
        pr_sha=pr_sha,
        allow_empty=attested_evidence is not None,
    )
    if attested_evidence is not None:
        if expected_tree_sha is None:
            raise ValueError("expected_tree_sha is required when verifying run-bound evidence")
        verify_pr_evidence_payload(
            attested_evidence,
            run=run,
            repo=repo,
            repo_id=repo_id,
            pr_number=pr_number,
            base_sha=base_sha,
            pr_sha=pr_sha,
            expected_tree_sha=expected_tree_sha,
        )
    elif expected_tree_sha is not None:
        raise ValueError("Cannot verify tested merge tree without run-bound CI evidence")
    return run


def _validate_job_header(job: dict[str, Any], run: dict[str, Any]) -> None:
    if (
        job.get("head_sha") != run["head_sha"]
        or type(job.get("run_id")) is not int
        or job["run_id"] != run["id"]
        or type(job.get("run_attempt")) is not int
        or job["run_attempt"] != run["run_attempt"]
        or job.get("status") != "completed"
    ):
        raise ValueError(f"CI job {job.get('name')!r} does not match exact run attempt")


def _require_job_steps(job: dict[str, Any], required_steps: frozenset[str], label: str) -> None:
    steps = job.get("steps")
    if not isinstance(steps, list):
        raise ValueError(f"Malformed steps for {label}")
    for name in required_steps:
        matches = [step for step in steps if step.get("name") == name]
        if len(matches) != 1 or matches[0].get("status") != "completed" or matches[0].get("conclusion") != "success":
            raise ValueError(f"Missing or unsuccessful required {label}: {name}")


def require_jobs(
    data: dict[str, Any],
    run: dict[str, Any],
    *,
    expected_scope: CIScope | None = None,
) -> None:
    scope = expected_scope or CIScope(
        full=True,
        installer=True,
        updater=True,
        docs_only=False,
        reasons=("default_full",),
    )
    if scope.docs_only or not scope.full:
        raise ValueError("Docs-only run cannot satisfy full release Transport CI")

    jobs = complete_list(data, "jobs")
    if len(jobs) != len(ALLOWED_JOBS):
        raise ValueError("Unexpected Transport job inventory")

    by_name: dict[str, dict[str, Any]] = {}
    for job in jobs:
        jname = str(job.get("name") or "")
        if jname not in ALLOWED_JOBS or jname in by_name:
            raise ValueError(f"Unexpected or duplicate CI job: {jname!r}")
        by_name[jname] = job

    transport_job = by_name[JOB]
    _validate_job_header(transport_job, run)
    if transport_job.get("conclusion") != "success":
        raise ValueError("Transport job does not match successful exact run attempt")
    _require_job_steps(transport_job, REQUIRED_STEPS, "source check")

    for gate_name, gate_required, gate_steps in (
        (INSTALLER_JOB, scope.installer, INSTALLER_REQUIRED_STEPS),
        (UPDATER_JOB, scope.updater, UPDATER_REQUIRED_STEPS),
    ):
        gate_job = by_name[gate_name]
        _validate_job_header(gate_job, run)
        must_succeed = gate_required or (run.get("event") != "pull_request")
        conclusion = gate_job.get("conclusion")
        if conclusion == "success":
            _require_job_steps(gate_job, gate_steps, gate_name)
        elif conclusion == "skipped" and not must_succeed:
            continue
        else:
            raise ValueError(f"Required CI gate {gate_name!r} was not successful (conclusion={conclusion!r})")


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urllib.parse.urljoin(req.full_url, str(newurl))
        parsed = urllib.parse.urlparse(resolved)
        if parsed.scheme != "https":
            raise ValueError("Non-HTTPS redirect rejected")
        redirected = super().redirect_request(req, fp, code, msg, headers, resolved)
        if redirected is not None and (parsed.hostname or "").lower() != "api.github.com":
            for sensitive in ("Authorization", "Cookie"):
                redirected.remove_header(sensitive)
                redirected.unredirected_hdrs.pop(sensitive, None)
        return redirected


def download_artifact_zip(url: str, *, max_bytes: int = MAX_EVIDENCE_BYTES) -> bytes:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != "api.github.com":
        raise ValueError("GitHub artifact download URL rejected")
    token = os.environ.get("GH_TOKEN", "").strip()
    if not token:
        token = subprocess.check_output(["gh", "auth", "token"], text=True, timeout=30).strip()
    if not token:
        raise ValueError("GitHub token required to download Transport CI evidence artifact")
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "MCPApp-transport-ci-verifier",
        },
    )
    chunks: list[bytes] = []
    total = 0
    with urllib.request.build_opener(_SafeRedirect()).open(request, timeout=60) as response:
        while True:
            chunk = response.read(16 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("Transport CI evidence archive exceeds size limit")
            chunks.append(chunk)
    return b"".join(chunks)


def _select_evidence_artifact(
    data: dict[str, Any],
    *,
    repo: str,
    run_id: int,
    head_sha: str,
) -> dict[str, Any]:
    artifacts = complete_list(data, "artifacts")
    matches = [item for item in artifacts if item.get("name") == EVIDENCE_ARTIFACT]
    if len(matches) != 1:
        raise ValueError(
            "PR Transport run lacks unique transport-ci-evidence artifact; "
            "dispatch MCP transport checks manually on exact main SHA"
        )
    artifact = matches[0]
    artifact_id = _positive_int(artifact.get("id"), "artifact.id")
    workflow_run = artifact.get("workflow_run") or {}
    if (
        artifact.get("expired") is not False
        or type(workflow_run.get("id")) is not int
        or workflow_run.get("id") != run_id
        or workflow_run.get("head_sha") != head_sha
        or type(artifact.get("size_in_bytes")) is not int
        or not (0 < artifact["size_in_bytes"] <= MAX_EVIDENCE_BYTES)
        or not isinstance(artifact.get("digest"), str)
        or not _DIGEST_RE.fullmatch(artifact["digest"])
    ):
        raise ValueError("Transport CI evidence artifact metadata is expired or invalid")
    expected_url = f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact_id}/zip".casefold()
    download_url = str(artifact.get("archive_download_url") or "")
    if download_url.casefold() != expected_url:
        raise ValueError("Unexpected Transport CI evidence archive download URL")
    return artifact


def extract_evidence_payload(
    archive: bytes,
    artifact: dict[str, Any],
    *,
    run_id: int,
    head_sha: str,
) -> dict[str, Any]:
    workflow_run = artifact.get("workflow_run") or {}
    if (
        artifact.get("name") != EVIDENCE_ARTIFACT
        or artifact.get("expired") is not False
        or workflow_run.get("id") != run_id
        or workflow_run.get("head_sha") != head_sha
        or not (0 < len(archive) <= MAX_EVIDENCE_BYTES)
        or artifact.get("size_in_bytes") != len(archive)
        or artifact.get("digest") != "sha256:" + hashlib.sha256(archive).hexdigest()
    ):
        raise ValueError("Transport CI evidence artifact digest or identity mismatch")
    with ZipFile(io.BytesIO(archive)) as zf:
        members = zf.infolist()
        if (
            len(members) != 1
            or members[0].filename != EVIDENCE_FILENAME
            or not (0 < members[0].file_size <= MAX_EVIDENCE_BYTES)
            or (members[0].flag_bits & 1)
            or stat.S_ISLNK(members[0].external_attr >> 16)
            or (members[0].external_attr & _DOS_REPARSE_ATTR)
        ):
            raise ValueError("Unsafe Transport CI evidence archive contents")
        with zf.open(members[0]) as fh:
            raw = fh.read(MAX_EVIDENCE_BYTES + 1)
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise ValueError("Transport CI evidence payload exceeds size limit")
    return _loads_strict_json(raw)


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
    main_tree_sha = _require_sha(git_stdout(["rev-parse", f"{sha}^{{tree}}"], cwd=repo_root), "main_tree_sha")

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
    """Confirm commit `pr_sha` uniquely belongs to a merged same-repository PR targeting `main` at `base_sha`."""
    matches: list[dict[str, Any]] = []
    for pr in pulls:
        if type(pr.get("number")) is not int or pr["number"] <= 0:
            continue
        if not pr.get("merged_at") or pr.get("merge_commit_sha") != main_sha:
            continue
        head = pr.get("head")
        base = pr.get("base")
        if not isinstance(head, dict) or not isinstance(base, dict):
            continue
        head_repo = head.get("repo")
        base_repo = base.get("repo")
        if not (_match_repo_ref(head_repo, repo=repo, repo_id=repo_id) and _match_repo_ref(base_repo, repo=repo, repo_id=repo_id)):
            continue
        if head.get("sha") != pr_sha:
            continue
        if base.get("ref") != "main" or base.get("sha") != base_sha:
            continue
        matches.append(pr)
    if len(matches) != 1:
        raise ValueError("No unique matching merged same-repository PR on main for Transport CI reuse")
    return matches[0]


def _resolve_pr_expected_scope(base_sha: str, sha: str, *, repo_root: Path | None) -> CIScope:
    try:
        changed = changed_paths_for_range(base_sha, sha, repo_root=repo_root)
    except (subprocess.SubprocessError, ValueError, OSError):
        return CIScope(
            full=True,
            installer=True,
            updater=True,
            docs_only=False,
            reasons=("diff_unavailable_conservative",),
        )
    scope = compute_scope(changed, force_full=False)
    if scope.docs_only or not scope.full:
        raise ValueError("Docs-only PR cannot satisfy release Transport CI reuse")
    return scope


def verify_transport_ci_details(
    *,
    repo: str,
    repo_id: int,
    sha: str,
    api_get: Callable[[str], dict[str, Any]] = api,
    api_get_list: Callable[[str], list[dict[str, Any]]] = api_list,
    api_bytes: Callable[[str], bytes] = download_artifact_zip,
    repo_root: Path | None = None,
) -> TransportVerification:
    prefix = f"repos/{repo}/actions/"
    main_query = prefix + f"workflows/transport-checks.yml/runs?branch=main&head_sha={sha}&per_page=100"
    main_data = api_get(main_query)
    main_runs = complete_list(main_data, "workflow_runs")
    if main_runs:
        run = select_run(main_data, repo=repo, repo_id=repo_id, sha=sha)
        main_scope = CIScope(full=True, installer=True, updater=True, docs_only=False, reasons=("main_manual",))
        require_jobs(
            api_get(prefix + f"runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100"),
            run,
            expected_scope=main_scope,
        )
        # Refuse a newer failed/pending attempt or run discovered during verification.
        current = select_run(api_get(main_query), repo=repo, repo_id=repo_id, sha=sha)
        if (current["id"], current["run_attempt"]) != (run["id"], run["run_attempt"]):
            raise ValueError("Transport evidence changed during verification")
        tested_tree_sha = ""
        if repo_root is not None:
            tested_tree_sha = _require_sha(git_stdout(["rev-parse", f"{sha}^{{tree}}"], cwd=repo_root), "main_tree_sha")
        return TransportVerification(
            mode="main_manual",
            run_id=run["id"],
            run_attempt=run["run_attempt"],
            sha=sha,
            tested_tree_sha=tested_tree_sha,
        )

    base_sha, pr_sha, main_tree_sha = resolve_merged_pr_candidate(sha, repo_root=repo_root)
    pr_scope = _resolve_pr_expected_scope(base_sha, sha, repo_root=repo_root)
    pulls_query = f"repos/{repo}/commits/{pr_sha}/pulls?per_page=100"
    pr = verify_merged_pr_record(
        api_get_list(pulls_query),
        repo=repo,
        repo_id=repo_id,
        main_sha=sha,
        base_sha=base_sha,
        pr_sha=pr_sha,
    )
    pr_number: int = pr["number"]
    pr_query = prefix + f"workflows/transport-checks.yml/runs?head_sha={pr_sha}&per_page=100"
    pr_runs_data = api_get(pr_query)
    candidate_run = _select_pr_run_header(pr_runs_data, repo=repo, repo_id=repo_id, pr_sha=pr_sha)
    _validate_run_pull_requests(
        candidate_run,
        repo=repo,
        repo_id=repo_id,
        pr_number=pr_number,
        base_sha=base_sha,
        pr_sha=pr_sha,
        allow_empty=True,
    )
    require_jobs(
        api_get(prefix + f"runs/{candidate_run['id']}/attempts/{candidate_run['run_attempt']}/jobs?per_page=100"),
        candidate_run,
        expected_scope=pr_scope,
    )

    artifacts_query = prefix + f"runs/{candidate_run['id']}/artifacts?per_page=100"
    artifact = _select_evidence_artifact(
        api_get(artifacts_query),
        repo=repo,
        run_id=candidate_run["id"],
        head_sha=pr_sha,
    )
    archive = api_bytes(artifact["archive_download_url"])
    evidence = extract_evidence_payload(
        archive,
        artifact,
        run_id=candidate_run["id"],
        head_sha=pr_sha,
    )
    run = select_pr_run(
        pr_runs_data,
        repo=repo,
        repo_id=repo_id,
        pr_sha=pr_sha,
        pr_number=pr_number,
        base_sha=base_sha,
        expected_tree_sha=main_tree_sha,
        attested_evidence=evidence,
    )

    # Re-check all mutable streams to block TOCTOU races during verification.
    if complete_list(api_get(main_query), "workflow_runs"):
        raise ValueError("New main Transport run appeared during PR reuse verification")
    current_pr_record = verify_merged_pr_record(
        api_get_list(pulls_query),
        repo=repo,
        repo_id=repo_id,
        main_sha=sha,
        base_sha=base_sha,
        pr_sha=pr_sha,
    )
    if current_pr_record["number"] != pr_number:
        raise ValueError("Merged PR metadata changed during verification")
    current_artifact = _select_evidence_artifact(
        api_get(artifacts_query),
        repo=repo,
        run_id=run["id"],
        head_sha=pr_sha,
    )
    if (current_artifact["id"], current_artifact["digest"]) != (artifact["id"], artifact["digest"]):
        raise ValueError("Transport CI evidence artifact changed during verification")
    current_pr = select_pr_run(
        api_get(pr_query),
        repo=repo,
        repo_id=repo_id,
        pr_sha=pr_sha,
        pr_number=pr_number,
        base_sha=base_sha,
        expected_tree_sha=main_tree_sha,
        attested_evidence=evidence,
    )
    if (current_pr["id"], current_pr["run_attempt"]) != (run["id"], run["run_attempt"]):
        raise ValueError("PR Transport evidence changed during verification")

    return TransportVerification(
        mode="pr_reused",
        run_id=run["id"],
        run_attempt=run["run_attempt"],
        sha=sha,
        tested_tree_sha=main_tree_sha,
        pr_number=pr_number,
        pr_sha=pr_sha,
        base_sha=base_sha,
    )


def verify_transport_ci(
    *,
    repo: str,
    repo_id: int,
    sha: str,
    api_get: Callable[[str], dict[str, Any]] = api,
    api_get_list: Callable[[str], list[dict[str, Any]]] = api_list,
    api_bytes: Callable[[str], bytes] = download_artifact_zip,
    repo_root: Path | None = None,
) -> str:
    return verify_transport_ci_details(
        repo=repo,
        repo_id=repo_id,
        sha=sha,
        api_get=api_get,
        api_get_list=api_get_list,
        api_bytes=api_bytes,
        repo_root=repo_root,
    ).summary()


def build_evidence_payload(*, repo_root: Path | None = None) -> dict[str, Any]:
    repo = os.environ["GITHUB_REPOSITORY"]
    if not _REPO_RE.fullmatch(repo):
        raise ValueError("Invalid GITHUB_REPOSITORY")
    repo_id = _positive_int_str(os.environ.get("GITHUB_REPOSITORY_ID"), "GITHUB_REPOSITORY_ID")
    run_id = _positive_int_str(os.environ.get("GITHUB_RUN_ID"), "GITHUB_RUN_ID")
    run_attempt = _positive_int_str(os.environ.get("GITHUB_RUN_ATTEMPT"), "GITHUB_RUN_ATTEMPT")
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    if event_name not in ("pull_request", "workflow_dispatch"):
        raise ValueError("Unsupported Transport CI event for evidence generation")

    checked_out_sha = _require_sha(git_stdout(["rev-parse", "HEAD"], cwd=repo_root), "checked_out_sha")
    expected_sha = _require_sha(os.environ.get("GITHUB_SHA"), "GITHUB_SHA")
    if checked_out_sha != expected_sha:
        raise ValueError("Checked-out SHA does not match GITHUB_SHA")
    if git_stdout(["status", "--porcelain", "--untracked-files=no"], cwd=repo_root):
        raise ValueError("Working tree has uncommitted changes to tracked files")
    tested_tree_sha = _require_sha(git_stdout(["rev-parse", "HEAD^{tree}"], cwd=repo_root), "tested_tree_sha")

    pr_payload: dict[str, Any] | None = None
    if event_name == "pull_request":
        event_path_raw = os.environ.get("GITHUB_EVENT_PATH", "").strip()
        if not event_path_raw:
            raise ValueError("GITHUB_EVENT_PATH is required for pull_request evidence")
        event_data = _loads_strict_json(Path(event_path_raw).read_bytes())
        pr = event_data.get("pull_request")
        if not isinstance(pr, dict):
            raise ValueError("Missing pull_request payload in GITHUB_EVENT_PATH")
        base = pr.get("base")
        head = pr.get("head")
        if not isinstance(base, dict) or not isinstance(head, dict):
            raise ValueError("Malformed pull_request base/head in event payload")
        base_repo = base.get("repo")
        head_repo = head.get("repo")
        if not isinstance(base_repo, dict) or not isinstance(head_repo, dict):
            raise ValueError("Missing repository metadata in pull_request event payload")
        base_repo_id = _positive_int(base_repo.get("id"), "pull_request.base.repo.id")
        base_repo_full_name = str(base_repo.get("full_name") or "")
        head_repo_id = _positive_int(head_repo.get("id"), "pull_request.head.repo.id")
        head_repo_full_name = str(head_repo.get("full_name") or "")
        if base_repo_id != repo_id or base_repo_full_name.casefold() != repo.casefold():
            raise ValueError("Pull request base repository does not match GITHUB_REPOSITORY")
        base_sha = _require_sha(base.get("sha"), "pull_request.base.sha")
        head_sha = _require_sha(head.get("sha"), "pull_request.head.sha")
        expected_tree = git_stdout(["merge-tree", "--write-tree", base_sha, head_sha], cwd=repo_root)
        if expected_tree != tested_tree_sha:
            raise ValueError("Checked-out merge tree does not match git merge-tree(base_sha, head_sha)")
        pr_payload = {
            "number": _positive_int(pr.get("number"), "pull_request.number"),
            "base_ref": str(base.get("ref") or ""),
            "base_sha": base_sha,
            "base_repo_id": base_repo_id,
            "base_repo_full_name": base_repo_full_name,
            "head_ref": str(head.get("ref") or ""),
            "head_sha": head_sha,
            "head_repo_id": head_repo_id,
            "head_repo_full_name": head_repo_full_name,
        }

    return {
        "schema": 1,
        "workflow": WORKFLOW,
        "run_id": run_id,
        "run_attempt": run_attempt,
        "event": event_name,
        "repository": repo,
        "repository_id": repo_id,
        "checked_out_sha": checked_out_sha,
        "tested_tree_sha": tested_tree_sha,
        "pr": pr_payload,
    }


def encode_evidence(*, repo_root: Path | None = None) -> bytes:
    raw = _canonical_json_bytes(build_evidence_payload(repo_root=repo_root))
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise ValueError("Generated Transport CI evidence exceeds size limit")
    return raw


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Write or verify Transport CI evidence.")
    parser.add_argument(
        "--write-evidence",
        action="store_true",
        help="Emit canonical Transport CI evidence to stdout for the active GitHub Actions run.",
    )
    args = parser.parse_args(argv)
    if args.write_evidence:
        print(encode_evidence().decode("utf-8"))
        return

    repo = os.environ["GITHUB_REPOSITORY"]
    repo_id = int(os.environ["GITHUB_REPOSITORY_ID"])
    sha = os.environ["GITHUB_SHA"]
    if (
        os.environ.get("GITHUB_REF") != "refs/heads/main"
        or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
        or not _SHA_RE.fullmatch(sha)
        or not _REPO_RE.fullmatch(repo)
        or repo_id <= 0
    ):
        raise ValueError("Official Build requires a manual dispatch on main")
    msg = verify_transport_ci(repo=repo, repo_id=repo_id, sha=sha)
    print(msg)


if __name__ == "__main__":
    main()
