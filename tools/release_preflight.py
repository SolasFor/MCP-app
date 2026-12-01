"""Bind final distribution review to an earlier successful verify-only run.

No write access to GitHub or signing keys. The publication job still repeats
offline signature verification and requires the protected release environment.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app import __version__  # noqa: E402
from app.updater.models import OFFICIAL_REPO  # noqa: E402
from app.updater.staging import is_reparse_or_symlink  # noqa: E402
from tools.download_ci_artifact import _download_archive  # noqa: E402
from tools.offline_release import canonical, metadata  # noqa: E402
from tools.refresh_release_assets import confined_dir  # noqa: E402
from tools.verify_distribution_notices import verify  # noqa: E402

RECEIPT = "release-preflight.json"
ARTIFACT = "release-preflight"
LIMIT = 64 * 1024
OWNER = OFFICIAL_REPO.split("/")[0]


def candidate_evidence(directory: Path, *, version: str, commit: str, run_id: int,
                       artifact_id: int) -> dict:
    """Check the complete verified output; never execute its binaries."""
    if not re.fullmatch(r"[a-f0-9]{40}", commit) or run_id <= 0 or artifact_id <= 0:
        raise ValueError("Invalid candidate identity")
    portable = f"MCPApp-{version}-portable.zip"
    expected = {f"MCPApp-Setup-{version}.exe", portable, "SBOM.cdx.json",
                "update-manifest.json", "update-manifest.json.sig",
                "release-approval.json", "SHA256SUMS.txt"}
    if {path.name for path in directory.iterdir()} != expected:
        raise ValueError("Unexpected verified output inventory")
    hashes = {}
    for name in sorted(expected):
        path = directory / name
        if not path.is_file() or is_reparse_or_symlink(path):
            raise ValueError("Unsafe verified output file")
        with path.open("rb") as fh:
            hashes[name] = {"sha256": hashlib.file_digest(fh, "sha256").hexdigest(),
                            "size": path.stat().st_size}
    checksums = {}
    for line in (directory / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ([^\r\n]+)", line)
        if not match or match[2] in checksums:
            raise ValueError("Invalid or duplicate checksum line")
        checksums[match[2]] = match[1]
    if checksums != {name: hashes[name]["sha256"] for name in expected - {"SHA256SUMS.txt"}}:
        raise ValueError("Verified output checksums disagree")
    with ZipFile(directory / portable) as archive:
        notice_count = verify(lambda name: archive.read("MCPApp/" + name))
    sbom = json.loads((directory / "SBOM.cdx.json").read_bytes())
    if (sbom.get("bomFormat") != "CycloneDX"
            or sbom["metadata"]["component"]["version"] != version
            or not isinstance(sbom.get("components"), list) or not sbom["components"]):
        raise ValueError("Invalid SBOM version/inventory")
    return {"version": version, "commit": commit, "build_run_id": run_id,
            "candidate_artifact_id": artifact_id, "files": hashes,
            "notice_distributions": notice_count, "sbom_components": len(sbom["components"])}


def validate_prior_run(run: dict, jobs: dict, *, run_id: int, commit: str) -> int:
    if (run.get("id") != run_id or run.get("status") != "completed"
            or run.get("conclusion") != "success" or run.get("event") != "workflow_dispatch"
            or run.get("head_branch") != "main" or run.get("head_sha") != commit
            or str(run.get("path", "")).split("@", 1)[0] != ".github/workflows/release-offline.yml"
            or (run.get("repository") or {}).get("full_name") != OFFICIAL_REPO
            or (run.get("actor") or {}).get("login") != OWNER
            or (run.get("triggering_actor") or {}).get("login") != OWNER):
        raise ValueError("Expected successful owner-dispatched verify-only run on exact main commit")
    entries = jobs.get("jobs") or []
    if (jobs.get("total_count") != 2 or len(entries) != 2
            or any(j.get("status") != "completed" for j in entries)
            or {j["name"]: j.get("conclusion") for j in entries} != {"verify": "success", "publish": "skipped"}):
        raise ValueError("Prior workflow did not complete in verify-only mode")
    attempt = run.get("run_attempt")
    if type(attempt) is not int or attempt <= 0:
        raise ValueError("Invalid workflow attempt")
    return attempt


def check_receipt(archive: bytes, artifact: dict, *, run_id: int, attempt: int,
                  expected: dict) -> None:
    workflow = artifact.get("workflow_run") or {}
    if (artifact.get("name") != ARTIFACT or artifact.get("expired") is not False
            or workflow.get("id") != run_id or workflow.get("head_sha") != expected["commit"]
            or artifact.get("size_in_bytes") != len(archive) or not 0 < len(archive) <= LIMIT
            or artifact.get("digest") != "sha256:" + hashlib.sha256(archive).hexdigest()):
        raise ValueError("Verify-only receipt artifact identity or digest mismatch")
    with ZipFile(io.BytesIO(archive)) as z:
        members = z.infolist()
        if (len(members) != 1 or members[0].filename != RECEIPT
                or not 0 < members[0].file_size <= LIMIT or members[0].flag_bits & 1
                or stat.S_ISLNK(members[0].external_attr >> 16)
                or members[0].external_attr & 0x400):
            raise ValueError("Unsafe verification receipt archive")
        with z.open(members[0]) as f:
            raw = f.read(LIMIT + 1)
    if raw != canonical({"schema": 1, "verify_run_id": run_id,
                         "verify_run_attempt": attempt, "candidate": expected}):
        raise ValueError("Prior verify-only receipt does not match exact signed candidate")


def require_prior_verification(run_id: int, expected: dict) -> None:
    run = metadata(f"/actions/runs/{run_id}")
    attempt = run.get("run_attempt")
    if type(attempt) is not int or attempt <= 0:
        raise ValueError("Invalid prior run attempt")
    jobs = metadata(f"/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    validate_prior_run(run, jobs, run_id=run_id, commit=expected["commit"])
    collection = metadata(f"/actions/runs/{run_id}/artifacts?per_page=100")
    matches = [item for item in collection["artifacts"] if item.get("name") == ARTIFACT]
    if len(matches) != 1 or type(matches[0].get("id")) is not int or matches[0]["id"] <= 0:
        raise ValueError("Missing unique verify-only receipt artifact")
    artifact_id = matches[0]["id"]
    artifact = metadata(f"/actions/artifacts/{artifact_id}")
    if artifact.get("id") != artifact_id:
        raise ValueError("Receipt artifact ID mismatch")
    token = os.environ.get("GH_TOKEN", "").strip()
    if not token:
        raise ValueError("Missing GitHub Actions token")
    archive = _download_archive(
        f"https://api.github.com/repos/{OFFICIAL_REPO}/actions/artifacts/{artifact_id}/zip",
        token, LIMIT,
    )
    check_receipt(archive, artifact, run_id=run_id, attempt=attempt, expected=expected)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verified", required=True, type=Path)
    parser.add_argument("--run-id", required=True, type=int)
    parser.add_argument("--artifact-id", required=True, type=int)
    parser.add_argument("--verify-only-run-id", type=int, default=0)
    parser.add_argument("--publish", action="store_true")
    args = parser.parse_args()
    directory = confined_dir(args.verified)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    expected = candidate_evidence(directory, version=__version__, commit=commit,
                                  run_id=args.run_id, artifact_id=args.artifact_id)
    if args.publish:
        if args.verify_only_run_id <= 0:
            raise ValueError("Publication requires prior successful verify-only run ID")
        require_prior_verification(args.verify_only_run_id, expected)
        print("Exact signed candidate, notices, checksums and prior verify-only receipt verified.")
    else:
        if args.verify_only_run_id != 0:
            raise ValueError("Verify-only run must not reference an earlier verification")
        run_id = int(os.environ["GITHUB_RUN_ID"])
        attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
        with (directory.parent / RECEIPT).open("xb") as f:
            f.write(canonical({"schema": 1, "verify_run_id": run_id,
                               "verify_run_attempt": attempt, "candidate": expected}))
        print("Exact signed candidate, notices and checksums verified; receipt created.")


if __name__ == "__main__":
    main()
