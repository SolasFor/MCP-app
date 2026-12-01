"""Download one exact GitHub Actions artifact, verify GitHub's archive digest, then safely extract it."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.updater.staging import is_reparse_or_symlink  # noqa: E402

MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024
MAX_UNPACKED_BYTES = 3 * 1024 * 1024 * 1024
API_ROOT = "https://api.github.com"
_DOS_REPARSE_ATTR = 0x0400
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> urllib.request.Request | None:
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


def _gh_token() -> str:
    result = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=False)
    token = result.stdout.strip()
    if result.returncode != 0 or not token:
        raise RuntimeError("GitHub CLI authentication is required (gh auth login)")
    return token


def _api_json(url: str, token: str) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != "api.github.com":
        raise ValueError("GitHub API URL rejected")
    request = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "MCPApp-offline-release",
    })
    with urllib.request.build_opener(_SafeRedirect()).open(request, timeout=60) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Unexpected GitHub API response")
    return payload


def _download_archive(url: str, token: str, max_bytes: int) -> bytes:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != "api.github.com":
        raise ValueError("GitHub artifact download URL rejected")
    request = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "MCPApp-offline-release",
    })
    chunks: list[bytes] = []
    total = 0
    with urllib.request.build_opener(_SafeRedirect()).open(request, timeout=180) as response:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("GitHub artifact archive exceeds size limit")
            chunks.append(chunk)
    return b"".join(chunks)


def _validate_run_metadata(run: dict[str, Any], *, run_id: int, repo: str, expected_head_sha: str) -> None:
    if int(run.get("id") or 0) != run_id:
        raise ValueError("Workflow run ID mismatch")
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        raise ValueError("CI workflow run did not complete successfully")
    if run.get("head_sha") != expected_head_sha or run.get("head_branch") != "main":
        raise ValueError("CI workflow run is not on main for the expected commit")
    if str(run.get("path") or "").split("@", 1)[0] != ".github/workflows/build.yml":
        raise ValueError("CI workflow run is not from .github/workflows/build.yml")
    if run.get("event") not in ("push", "workflow_dispatch"):
        raise ValueError("CI workflow run event is not trusted for release artifacts")
    repo_info = run.get("repository") or {}
    head_repo = run.get("head_repository") or {}
    if (
        str(repo_info.get("full_name") or "").casefold() != repo.casefold()
        or str(head_repo.get("full_name") or "").casefold() != repo.casefold()
        or type(repo_info.get("id")) is not int
        or type(head_repo.get("id")) is not int
    ):
        raise ValueError("CI workflow run repository mismatch")


def _validate_artifact_metadata(artifact: dict[str, Any], *, run_id: int, repo: str, name: str,
                                expected_head_sha: str, expected_artifact_id: int | None = None) -> tuple[str, str, int]:
    artifact_id = int(artifact.get("id") or 0)
    if expected_artifact_id is not None and artifact_id != expected_artifact_id:
        raise ValueError("CI artifact ID mismatch")
    if artifact.get("name") != name or artifact.get("expired") is not False:
        raise ValueError("Required CI artifact is missing, expired, or has a different name")
    workflow = artifact.get("workflow_run")
    if not isinstance(workflow, dict) or int(workflow.get("id") or 0) != run_id:
        raise ValueError("CI artifact is not bound to the requested workflow run")
    if workflow.get("head_sha") != expected_head_sha:
        raise ValueError("CI artifact commit does not match the reviewed tag commit")
    digest = str(artifact.get("digest") or "")
    if not digest.startswith("sha256:") or len(digest) != 71:
        raise ValueError("GitHub did not provide a SHA-256 artifact digest")
    archive_url = str(artifact.get("archive_download_url") or "")
    parsed_archive_url = urllib.parse.urlparse(archive_url)
    expected_path = f"/repos/{repo}/actions/artifacts/{artifact_id}/zip"
    if parsed_archive_url.scheme != "https" or parsed_archive_url.hostname != "api.github.com" or parsed_archive_url.path != expected_path:
        raise ValueError("Unexpected GitHub artifact download URL")
    size = int(artifact.get("size_in_bytes") or 0)
    if size <= 0 or size > MAX_ARCHIVE_BYTES:
        raise ValueError("GitHub artifact size is invalid or exceeds the configured limit")
    return digest.removeprefix("sha256:").lower(), archive_url, size


def _safe_output_path(path: Path) -> Path:
    absolute = Path(os.path.abspath(path))
    if any(is_reparse_or_symlink(p) for p in (absolute, *absolute.parents)):
        raise ValueError("Output path must not contain symlinks or reparse points")
    resolved = absolute.resolve()
    roots = (ROOT.resolve(), Path(tempfile.gettempdir()).resolve())
    if not any(resolved != root and resolved.is_relative_to(root) for root in roots):
        raise ValueError("Artifact output must be within the project or temporary directory")
    return resolved


def extract_verified_artifact(archive_bytes: bytes, output_dir: Path) -> None:
    if not archive_bytes or len(archive_bytes) > MAX_ARCHIVE_BYTES:
        raise ValueError("Invalid GitHub artifact archive size")
    output_dir = _safe_output_path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=False)
    seen: set[str] = set()
    total = 0
    total_written = 0
    try:
        import io
        with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as archive:
            infos = archive.infolist()
            for info in infos:
                name = info.filename
                pure = PurePosixPath(name)
                if (not name or "\x00" in name or "\\" in name or ":" in name or pure.is_absolute()
                        or any(part in ("", ".", "..") for part in pure.parts)):
                    raise ValueError("Unsafe path in GitHub artifact archive")
                if info.flag_bits & 1:
                    raise ValueError("Encrypted entries are not permitted in GitHub build artifacts")
                normalized = pure.as_posix().casefold()
                if normalized in seen:
                    raise ValueError("Duplicate/case-colliding path in GitHub artifact")
                seen.add(normalized)
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000 or ((info.external_attr & 0xFFFF) & _DOS_REPARSE_ATTR):
                    raise ValueError("Symlinks/reparse points are not permitted in GitHub build artifacts")
                total += max(0, info.file_size)
                if total > MAX_UNPACKED_BYTES:
                    raise ValueError("GitHub artifact expands beyond the configured size limit")
            for info in infos:
                destination = output_dir.joinpath(*PurePosixPath(info.filename).parts)
                if info.is_dir():
                    destination.mkdir(parents=True, exist_ok=True)
                    continue
                destination.parent.mkdir(parents=True, exist_ok=True)
                written = 0
                with archive.open(info, "r") as source, destination.open("xb") as target:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        written += len(chunk)
                        total_written += len(chunk)
                        if written > info.file_size or total_written > MAX_UNPACKED_BYTES:
                            raise ValueError("GitHub artifact entry expanded past declared/allowed size")
                        target.write(chunk)
                if written != info.file_size:
                    raise ValueError("GitHub artifact entry truncated")
    except BaseException:
        shutil.rmtree(output_dir, ignore_errors=True)
        raise


def _fetch_run_artifact(
    *,
    repo: str,
    run_id: int,
    artifact_name: str,
    artifact_id: int | None,
    auth: str,
) -> dict[str, Any]:
    if artifact_id is not None:
        return _api_json(f"{API_ROOT}/repos/{repo}/actions/artifacts/{artifact_id}", auth)
    matches: list[dict[str, Any]] = []
    page = 1
    while True:
        data = _api_json(
            f"{API_ROOT}/repos/{repo}/actions/runs/{run_id}/artifacts?per_page=100&page={page}",
            auth,
        )
        artifacts = data.get("artifacts")
        if not isinstance(artifacts, list):
            raise ValueError("GitHub artifact list is malformed")
        for item in artifacts:
            if isinstance(item, dict) and item.get("name") == artifact_name:
                matches.append(item)
        total_count = int(data.get("total_count") or len(artifacts))
        if len(artifacts) < 100 or page * 100 >= total_count:
            break
        page += 1
    if len(matches) != 1:
        raise ValueError("Expected exactly one artifact with the requested name")
    return matches[0]


def download_and_extract(*, run_id: int, repo: str, artifact_name: str,
                         expected_head_sha: str, artifact_id: int | None = None,
                         output_dir: Path | None = None, archive_output: Path | None = None,
                         token: str | None = None, verify_run: bool = True) -> str:
    if run_id <= 0 or (artifact_id is not None and artifact_id <= 0):
        raise ValueError("Invalid workflow run or artifact ID")
    if not _REPO_RE.fullmatch(repo or "") or not _SHA_RE.fullmatch(expected_head_sha or ""):
        raise ValueError("Invalid repository or expected commit")
    if (output_dir is None) == (archive_output is None):
        raise ValueError("Specify exactly one of output_dir or archive_output")
    auth = token or _gh_token()
    if verify_run:
        run_meta = _api_json(f"{API_ROOT}/repos/{repo}/actions/runs/{run_id}", auth)
        _validate_run_metadata(run_meta, run_id=run_id, repo=repo, expected_head_sha=expected_head_sha)
    selected = _fetch_run_artifact(
        repo=repo, run_id=run_id, artifact_name=artifact_name, artifact_id=artifact_id, auth=auth,
    )
    expected_digest, url, expected_size = _validate_artifact_metadata(
        selected, run_id=run_id, repo=repo, name=artifact_name,
        expected_head_sha=expected_head_sha, expected_artifact_id=artifact_id,
    )
    archive = _download_archive(url, auth, MAX_ARCHIVE_BYTES)
    if len(archive) != expected_size:
        raise ValueError("Downloaded artifact size does not match GitHub metadata")
    actual_digest = hashlib.sha256(archive).hexdigest()
    if actual_digest != expected_digest:
        raise ValueError("GitHub artifact archive SHA-256 does not match GitHub metadata")
    if archive_output is not None:
        target = _safe_output_path(archive_output)
        if not target.parent.is_dir() or target.exists():
            raise ValueError("Archive output parent must exist and target must be new")
        with target.open("xb") as fh:
            fh.write(archive)
    else:
        assert output_dir is not None
        extract_verified_artifact(archive, output_dir)
    return actual_digest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--artifact-id", type=int)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--artifact-name", required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--archive-output", type=Path)
    args = parser.parse_args()
    if (args.output_dir is None) == (args.archive_output is None):
        parser.error("Specify exactly one of --output-dir or --archive-output")
    digest = download_and_extract(
        run_id=args.run_id, repo=args.repo, artifact_name=args.artifact_name,
        expected_head_sha=args.head_sha, artifact_id=args.artifact_id,
        output_dir=args.output_dir, archive_output=args.archive_output,
    )
    print(f"GitHub artifact digest verified: sha256:{digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
