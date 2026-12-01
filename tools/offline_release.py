"""Verify and sign the exact successful main CI artifact; never execute its contents."""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import __version__  # noqa: E402
from app.updater.models import DEFAULT_MANIFEST_LIFETIME_DAYS, OFFICIAL_REPO, parse_semver  # noqa: E402
from app.updater.staging import is_reparse_or_symlink, verify_portable_zip_and_compute_map  # noqa: E402
from app.platform import get_platform  # noqa: E402
from app.updater.trust import TrustPolicy, verify_manifest_and_signature  # noqa: E402
from tools.release_manifest import build_manifest_payload, _sha256_and_size  # noqa: E402

DOMAIN = b"MCPApp offline release approval v1\x00"
MAX_ARCHIVE = 2 * 1024**3
MAX_APPROVAL = 64 * 1024
MAX_METADATA_BYTES = 1024 * 1024
_DOS_REPARSE_ATTR = 0x0400


class _MetadataRedirect(urllib.request.HTTPRedirectHandler):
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


def canonical(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def metadata(path: str) -> dict[str, Any]:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "MCPApp-offline-release"}
    token = (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        "https://api.github.com/repos/" + OFFICIAL_REPO + path,
        headers=headers,
    )
    opener = urllib.request.build_opener(_MetadataRedirect())
    with opener.open(request, timeout=30) as response:
        raw = response.read(MAX_METADATA_BYTES + 1)
    if len(raw) > MAX_METADATA_BYTES:
        raise ValueError("GitHub metadata response exceeds size limit")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Expected GitHub metadata object")
    return data


def bind_candidate(
    archive: Path, *, run: dict[str, Any], artifact: dict[str, Any],
    commit: str, version: str, run_id: int, artifact_id: int,
) -> dict[str, Any]:
    version = parse_semver(version).raw
    workflow = artifact.get("workflow_run") or {}
    repo = run.get("repository") or {}
    head = run.get("head_repository") or {}
    if (
        run_id <= 0 or artifact_id <= 0
        or not re.fullmatch(r"[a-f0-9]{40}", commit)
        or run.get("id") != run_id or run.get("status") != "completed" or run.get("conclusion") != "success"
        or run.get("head_sha") != commit or run.get("head_branch") != "main"
        or run.get("path", "").split("@", 1)[0] != ".github/workflows/build.yml"
        or run.get("event") not in ("push", "workflow_dispatch")
        or repo.get("full_name", "").casefold() != OFFICIAL_REPO.casefold()
        or head.get("full_name", "").casefold() != OFFICIAL_REPO.casefold()
        or type(repo.get("id")) is not int or type(head.get("id")) is not int
        or artifact.get("id") != artifact_id or artifact.get("expired") is not False
        or artifact.get("name") != f"MCPApp-{version}"
        or workflow.get("id") != run_id or workflow.get("head_sha") != commit
        or workflow.get("head_branch") != "main"
        or workflow.get("repository_id") != repo.get("id") or workflow.get("head_repository_id") != head.get("id")
    ):
        raise ValueError("Artifact is not from the successful official main Build for this commit")
    if not archive.is_file() or is_reparse_or_symlink(archive) or not 0 < archive.stat().st_size <= MAX_ARCHIVE:
        raise ValueError("Invalid candidate archive")
    digest, size = _sha256_and_size(archive)
    if artifact.get("digest") != "sha256:" + digest or artifact.get("size_in_bytes") != size:
        raise ValueError("GitHub artifact digest/size mismatch")
    return {"repository": OFFICIAL_REPO, "commit": commit, "version": version, "run_id": run_id,
            "artifact_id": artifact_id, "archive_sha256": digest}


def unpack_candidate(archive: Path, output: Path, version: str) -> tuple[Path, Path]:
    setup = f"MCPApp-Setup-{version}.exe"
    portable = f"MCPApp-{version}-portable.zip"
    names = {f"dist/{name}" for name in (setup, portable, "SBOM.cdx.json", "SHA256SUMS.txt",
                                         "update-manifest.json")}
    names.add("build/selftest.txt")
    output.mkdir(parents=True, exist_ok=False)
    with zipfile.ZipFile(archive) as zf:
        entries = [i for i in zf.infolist() if not i.is_dir()]
        if len(entries) != len(names) or {i.filename for i in entries} != names:
            raise ValueError("Unexpected or duplicate CI artifact entries")
        if sum(max(0, i.file_size) for i in entries) > MAX_ARCHIVE:
            raise ValueError("Candidate exceeds extraction limit")
        total_written = 0
        for info in entries:
            if (
                stat.S_ISLNK(info.external_attr >> 16)
                or ((info.external_attr & 0xFFFF) & _DOS_REPARSE_ATTR)
                or info.flag_bits & 1
            ):
                raise ValueError("Unsafe candidate ZIP member")
            written = 0
            with zf.open(info) as src, (output / Path(info.filename).name).open("xb") as dst:
                while chunk := src.read(1024 * 1024):
                    written += len(chunk)
                    total_written += len(chunk)
                    if written > info.file_size or total_written > MAX_ARCHIVE:
                        raise ValueError("Candidate member exceeded declared/archive extraction limit")
                    dst.write(chunk)
            if written != info.file_size:
                raise ValueError("Candidate member truncated")
    selftest_path = output / "selftest.txt"
    if selftest_path.stat().st_size > 1024 * 1024:
        raise ValueError("Candidate selftest report exceeds size limit")
    if "RESULT OK" not in selftest_path.read_text(encoding="utf-8-sig"):
        raise ValueError("CI candidate selftest not successful")
    sbom_path = output / "SBOM.cdx.json"
    if sbom_path.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("Candidate SBOM exceeds size limit")
    sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    comp_ver = (((sbom.get("metadata") or {}).get("component") or {}).get("version") if isinstance(sbom, dict) else None)
    if comp_ver != version:
        raise ValueError("Candidate SBOM component version mismatch")
    return output / setup, output / portable


def require_policy(policy: TrustPolicy) -> None:
    if (not policy.trust_roots or policy.require_authenticode_for_installer
            or not policy.require_manifest_expiry or not policy.require_signed_portable_source):
        raise ValueError("Ed25519-only production policy has not been fully activated")


def create_approval(
    receipt: dict[str, Any], inst: Path, port: Path, *,
    key: Ed25519PrivateKey, key_id: str, policy: TrustPolicy,
) -> bytes:
    require_policy(policy)
    manifest, raw = build_manifest_payload(
        version=receipt["version"], installer_path=inst, portable_path=port,
        min_supported_version="1.2.2", require_authenticode=False,
        expires_days=DEFAULT_MANIFEST_LIFETIME_DAYS,
    )
    verify_portable_zip_and_compute_map(port, expected_sha256=manifest.portable.sha256,
                                        expected_size=manifest.portable.size)
    sig = base64.b64encode(key.sign(raw)).decode("ascii")
    verify_manifest_and_signature(manifest_bytes=raw, key_id=key_id, signature_b64=sig,
                                  current_version=receipt["version"], highest_seen_version=receipt["version"], policy=policy)
    payload = {"receipt": receipt, "manifest_b64": base64.b64encode(raw).decode("ascii"),
               "key_id": key_id, "manifest_signature_b64": sig}
    return canonical({"payload": payload, "approval_signature_b64":
                      base64.b64encode(key.sign(DOMAIN + canonical(payload))).decode("ascii")})


def verify_approval(
    approval: bytes, receipt: dict[str, Any], inst: Path, port: Path, *,
    policy: TrustPolicy,
) -> tuple[bytes, bytes]:
    require_policy(policy)
    if len(approval) > MAX_APPROVAL:
        raise ValueError("Approval too large")
    obj = json.loads(approval)
    if not isinstance(obj, dict) or set(obj.keys()) != {"payload", "approval_signature_b64"}:
        raise ValueError("Unexpected approval envelope structure")
    if canonical(obj) != approval:
        raise ValueError("Approval is not canonical")
    payload = obj["payload"]
    if not isinstance(payload, dict) or set(payload.keys()) != {
        "receipt", "manifest_b64", "key_id", "manifest_signature_b64",
    }:
        raise ValueError("Unexpected approval payload structure")
    if payload["receipt"] != receipt:
        raise ValueError("Approval belongs to another candidate")
    raw = base64.b64decode(payload["manifest_b64"], validate=True)
    key_id, sig = payload["key_id"], payload["manifest_signature_b64"]
    manifest = verify_manifest_and_signature(manifest_bytes=raw, key_id=key_id, signature_b64=sig,
                                             current_version=receipt["version"], highest_seen_version=receipt["version"],
                                             policy=policy)
    root = next(root for root in policy.trust_roots if root.key_id == key_id)
    Ed25519PublicKey.from_public_bytes(base64.b64decode(root.public_key_b64, validate=True)).verify(
        base64.b64decode(obj["approval_signature_b64"], validate=True), DOMAIN + canonical(payload),
    )
    if (manifest.version != receipt["version"] or manifest.installer.authenticode_required
            or manifest.publisher_thumbprints or manifest.min_supported_version != "1.2.2"):
        raise ValueError("Manifest does not satisfy offline release profile")
    for asset, path in ((manifest.installer, inst), (manifest.portable, port)):
        if asset.name != path.name or (asset.sha256, asset.size) != _sha256_and_size(path):
            raise ValueError("Signed asset differs from CI candidate")
    verify_portable_zip_and_compute_map(port, expected_sha256=manifest.portable.sha256,
                                        expected_size=manifest.portable.size)
    return raw, canonical({"key_id": key_id, "signature_b64": sig})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("sign", "verify"))
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--artifact-id", type=int, required=True)
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--signing-key-file", type=Path)
    parser.add_argument("--key-id")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    policy = TrustPolicy.production_default()
    require_policy(policy)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=ROOT, text=True).strip():
        raise ValueError("Source tree must be completely clean, including untracked files")
    # Copy first, verify the private snapshot, then unpack that same snapshot. No signing of a mutable external file.
    if not args.archive.is_file() or is_reparse_or_symlink(args.archive) or not 0 < args.archive.stat().st_size <= MAX_ARCHIVE:
        raise ValueError("Invalid candidate archive")
    with tempfile.TemporaryDirectory(prefix="mcpapp-offline-") as temp:
        private_dir = Path(temp)
        if not get_platform().restrict_path_acl(private_dir, is_dir=True):
            raise OSError("Cannot protect candidate staging directory")
        snapshot = private_dir / "candidate.zip"
        with args.archive.open("rb") as src, snapshot.open("xb") as dst:
            remaining = MAX_ARCHIVE
            while chunk := src.read(1024 * 1024):
                remaining -= len(chunk)
                if remaining < 0:
                    raise ValueError("Candidate exceeds archive limit")
                dst.write(chunk)
        receipt = bind_candidate(
            snapshot, run=metadata(f"/actions/runs/{args.run_id}"),
            artifact=metadata(f"/actions/artifacts/{args.artifact_id}"), commit=commit,
            version=__version__, run_id=args.run_id, artifact_id=args.artifact_id,
        )
        candidate = private_dir / "candidate"
        inst, port = unpack_candidate(snapshot, candidate, __version__)
        if args.mode == "sign":
            if not sys.stdin.isatty() or not sys.stdout.isatty() or not args.signing_key_file or not args.key_id:
                raise ValueError("Owner must sign interactively with encrypted PEM and pinned key ID")
            if args.approval.exists():
                raise ValueError("Approval already exists")
            raw_key_file = args.signing_key_file.absolute()
            if any(is_reparse_or_symlink(item) for item in (raw_key_file, *raw_key_file.parents)):
                raise ValueError("Private key path must not contain symlinks/reparse points")
            key_file = raw_key_file.resolve(strict=True)
            if ROOT == key_file or ROOT in key_file.parents:
                raise ValueError("Private key must remain outside repository")
            approval_path = Path(os.path.normpath(os.path.abspath(args.approval)))
            if (ROOT == approval_path or ROOT in approval_path.parents
                    or not approval_path.parent.is_dir()
                    or any(is_reparse_or_symlink(item) for item in (approval_path, *approval_path.parents))):
                raise ValueError("Public approval output must be a new safe path outside repository")
            pem = key_file.read_bytes()
            if not pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
                raise ValueError("Encrypted PKCS8 required")
            print(json.dumps(receipt, indent=2))
            if input("Approve these exact CI artifacts? Type SIGN: ") != "SIGN":
                raise ValueError("Owner did not approve")
            key = serialization.load_pem_private_key(pem, password=getpass.getpass("Signing passphrase: ").encode())
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError("Ed25519 key required")
            approval = create_approval(receipt, inst, port, key=key, key_id=args.key_id, policy=policy)
            with approval_path.open("xb") as fh:
                fh.write(approval)
            print("Public approval file saved; no private material included.")
        else:
            if args.signing_key_file or args.key_id or not args.output:
                raise ValueError("Verification requires output directory and no private key")
            if not args.approval.is_file() or is_reparse_or_symlink(args.approval):
                raise ValueError("Invalid approval file path")
            if args.approval.stat().st_size > MAX_APPROVAL:
                raise ValueError("Approval exceeds size limit")
            approval_bytes = args.approval.read_bytes()
            raw, sig = verify_approval(approval_bytes, receipt, inst, port, policy=policy)
            output = args.output
            output.mkdir(parents=True, exist_ok=False)
            for path in (inst, port, candidate / "SBOM.cdx.json"):
                shutil.copy2(path, output / path.name)
            (output / "update-manifest.json").write_bytes(raw)
            (output / "update-manifest.json.sig").write_bytes(sig)
            (output / "release-approval.json").write_bytes(approval_bytes)
            lines = [f"{_sha256_and_size(f)[0]}  {f.name}" for f in sorted(output.iterdir())]
            (output / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="ascii")
            print("Verified exact successful CI candidate and owner signature.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
