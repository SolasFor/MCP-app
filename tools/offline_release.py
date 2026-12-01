"""Verify and sign the exact successful main CI artifact; never execute its contents."""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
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
from app.updater.models import (  # noqa: E402
    DEFAULT_MANIFEST_LIFETIME_DAYS,
    OFFICIAL_REPO,
    UpdateManifest,
    parse_semver,
)
from app.updater.staging import is_reparse_or_symlink, verify_portable_zip_and_compute_map  # noqa: E402
from app.platform import get_platform  # noqa: E402
from app.updater.trust import (  # noqa: E402
    TrustPolicy,
    _parse_iso_utc,
    verify_manifest_and_signature,
    verify_release_manifest_signature,
)
from tools.release_manifest import build_manifest_payload, _sha256_and_size  # noqa: E402

DOMAIN = b"MCPApp offline release approval v1\x00"
DOMAIN_REFRESH = b"MCPApp offline manifest refresh v1\x00"
_TAG_RE = re.compile(r"^v((0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*))$")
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


def _resolve_tag_commit(tag: str) -> str:
    if not _TAG_RE.match(tag):
        raise ValueError(f"Release tag must match vX.Y.Z: {tag!r}")
    ref = metadata(f"/git/ref/tags/{urllib.parse.quote(tag, safe='')}")
    obj = ref.get("object") or {}
    if obj.get("type") == "tag":
        sha = str(obj.get("sha") or "")
        if not re.fullmatch(r"[a-f0-9]{40}", sha):
            raise ValueError("Invalid annotated tag object SHA")
        tag_obj = metadata(f"/git/tags/{sha}")
        obj = tag_obj.get("object") or {}
    commit = str(obj.get("sha") or "")
    if obj.get("type") != "commit" or not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError(f"Tag {tag} does not resolve to a valid commit")
    return commit


def _download_release_asset(asset_id: int, dest: Path, *, max_bytes: int = MAX_ARCHIVE) -> None:
    if asset_id <= 0 or is_reparse_or_symlink(dest.parent):
        raise ValueError("Invalid release asset download target")
    headers = {"Accept": "application/octet-stream", "User-Agent": "MCPApp-offline-release"}
    token = (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        f"https://api.github.com/repos/{OFFICIAL_REPO}/releases/assets/{asset_id}",
        headers=headers,
    )
    opener = urllib.request.build_opener(_MetadataRedirect())
    remaining = max_bytes
    with opener.open(req, timeout=180) as response, dest.open("xb") as out:
        while chunk := response.read(1024 * 1024):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError(f"Downloaded asset {dest.name} exceeds size limit")
            out.write(chunk)


def bind_published_release(
    release: dict[str, Any],
    *,
    tag_commit: str,
    inst: Path,
    port: Path,
    prev_manifest_bytes: bytes,
    prev_sig_bytes: bytes,
    policy: TrustPolicy,
) -> tuple[dict[str, Any], UpdateManifest]:
    require_policy(policy)
    tag_name = str(release.get("tag_name") or "")
    tag_match = _TAG_RE.match(tag_name)
    if (
        not tag_match
        or release.get("draft") is not False
        or release.get("prerelease") is not False
        or type(release.get("id")) is not int
        or int(release["id"]) <= 0
        or not re.fullmatch(r"[a-f0-9]{40}", tag_commit)
    ):
        raise ValueError("Target GitHub Release must be a published non-prerelease SemVer release")
    target_commitish = str(release.get("target_commitish") or "")
    if re.fullmatch(r"[a-f0-9]{40}", target_commitish) and target_commitish != tag_commit:
        raise ValueError("Release target_commitish disagrees with tag commit")
    version = parse_semver(tag_match.group(1)).raw
    sig_obj = json.loads(prev_sig_bytes.decode("utf-8"))
    if not isinstance(sig_obj, dict):
        raise ValueError("Existing release signature metadata must be a JSON object")
    prev_manifest = verify_release_manifest_signature(
        manifest_bytes=prev_manifest_bytes,
        key_id=str(sig_obj.get("key_id") or ""),
        signature_b64=str(sig_obj.get("signature_b64") or ""),
        policy=policy,
    )
    if (
        prev_manifest.schema_version != 2
        or prev_manifest.version != version
        or prev_manifest.installer.authenticode_required
        or prev_manifest.publisher_thumbprints
        or prev_manifest.installer.name != f"MCPApp-Setup-{version}.exe"
        or prev_manifest.portable.name != f"MCPApp-{version}-portable.zip"
    ):
        raise ValueError("Existing signed manifest does not satisfy the published Ed25519 release profile")
    for path in (inst, port):
        if not path.is_file() or is_reparse_or_symlink(path):
            raise ValueError(f"Missing or unsafe release binary: {path}")
    if inst.name != prev_manifest.installer.name or port.name != prev_manifest.portable.name:
        raise ValueError("Release binary names do not match previous signed manifest")
    inst_digest, inst_size = _sha256_and_size(inst)
    if (inst_digest, inst_size) != (prev_manifest.installer.sha256, prev_manifest.installer.size):
        raise ValueError("Existing installer binary does not match previous signed manifest")
    verify_portable_zip_and_compute_map(
        port,
        expected_sha256=prev_manifest.portable.sha256,
        expected_size=prev_manifest.portable.size,
    )
    assets = release.get("assets")
    if isinstance(assets, list):
        by_name = {a.get("name"): a for a in assets if isinstance(a, dict)}
        for required_name in (
            prev_manifest.installer.name,
            prev_manifest.portable.name,
            "SBOM.cdx.json",
            "update-manifest.json",
            "update-manifest.json.sig",
        ):
            if required_name not in by_name:
                raise ValueError(f"Published release is missing required asset: {required_name}")
        for asset_meta, expected_sha, expected_size in (
            (by_name[prev_manifest.installer.name], prev_manifest.installer.sha256, prev_manifest.installer.size),
            (by_name[prev_manifest.portable.name], prev_manifest.portable.sha256, prev_manifest.portable.size),
        ):
            if asset_meta.get("size") != expected_size:
                raise ValueError("Published release asset size mismatch")
            digest = asset_meta.get("digest")
            if digest is not None and digest != f"sha256:{expected_sha}":
                raise ValueError("Published release asset digest mismatch")
    receipt = {
        "repository": OFFICIAL_REPO,
        "release_id": release["id"],
        "tag": tag_name,
        "commit": tag_commit,
        "version": version,
        "previous_manifest_sha256": hashlib.sha256(prev_manifest_bytes).hexdigest(),
        "installer_name": prev_manifest.installer.name,
        "installer_sha256": prev_manifest.installer.sha256,
        "installer_size": prev_manifest.installer.size,
        "portable_name": prev_manifest.portable.name,
        "portable_sha256": prev_manifest.portable.sha256,
        "portable_size": prev_manifest.portable.size,
    }
    return receipt, prev_manifest


def create_manifest_refresh_approval(
    receipt: dict[str, Any],
    prev_manifest: UpdateManifest,
    inst: Path,
    port: Path,
    *,
    key: Ed25519PrivateKey,
    key_id: str,
    policy: TrustPolicy,
    expires_days: int = DEFAULT_MANIFEST_LIFETIME_DAYS,
) -> bytes:
    """Create a domain-separated manifest refresh approval without altering release binaries."""
    require_policy(policy)
    manifest, raw = build_manifest_payload(
        version=prev_manifest.version,
        installer_path=inst,
        portable_path=port,
        min_supported_version=prev_manifest.min_supported_version,
        changelog=prev_manifest.changelog,
        require_authenticode=False,
        expires_days=expires_days,
    )
    if manifest.installer != prev_manifest.installer or manifest.portable != prev_manifest.portable:
        raise ValueError("Refreshed manifest assets differ from existing signed release")
    if (
        manifest.expires_at is None
        or prev_manifest.expires_at is None
        or _parse_iso_utc(manifest.published_at) < _parse_iso_utc(prev_manifest.published_at)
        or _parse_iso_utc(manifest.expires_at) <= _parse_iso_utc(prev_manifest.expires_at)
    ):
        raise ValueError("Refreshed manifest must extend the previous signed manifest validity window")
    sig = base64.b64encode(key.sign(raw)).decode("ascii")
    verify_manifest_and_signature(
        manifest_bytes=raw,
        key_id=key_id,
        signature_b64=sig,
        current_version=prev_manifest.version,
        highest_seen_version=prev_manifest.version,
        policy=policy,
    )
    payload = {
        "receipt": receipt,
        "manifest_b64": base64.b64encode(raw).decode("ascii"),
        "key_id": key_id,
        "manifest_signature_b64": sig,
    }
    return canonical(
        {
            "payload": payload,
            "refresh_signature_b64": base64.b64encode(key.sign(DOMAIN_REFRESH + canonical(payload))).decode("ascii"),
        }
    )


def verify_manifest_refresh_approval(
    approval: bytes,
    receipt: dict[str, Any],
    prev_manifest: UpdateManifest,
    inst: Path,
    port: Path,
    *,
    policy: TrustPolicy,
) -> tuple[bytes, bytes]:
    """Verify a manifest refresh approval strictly preserves immutable binaries and release metadata."""
    require_policy(policy)
    if len(approval) > MAX_APPROVAL:
        raise ValueError("Refresh approval too large")
    obj = json.loads(approval)
    if not isinstance(obj, dict) or set(obj.keys()) != {"payload", "refresh_signature_b64"}:
        raise ValueError("Unexpected refresh approval envelope structure")
    if canonical(obj) != approval:
        raise ValueError("Refresh approval is not canonical")
    payload = obj["payload"]
    if not isinstance(payload, dict) or set(payload.keys()) != {
        "receipt",
        "manifest_b64",
        "key_id",
        "manifest_signature_b64",
    }:
        raise ValueError("Unexpected refresh approval payload structure")
    if payload["receipt"] != receipt:
        raise ValueError("Refresh approval belongs to another published release")
    raw = base64.b64decode(payload["manifest_b64"], validate=True)
    key_id, sig = payload["key_id"], payload["manifest_signature_b64"]
    manifest = verify_manifest_and_signature(
        manifest_bytes=raw,
        key_id=key_id,
        signature_b64=sig,
        current_version=prev_manifest.version,
        highest_seen_version=prev_manifest.version,
        policy=policy,
    )
    root = next(root for root in policy.trust_roots if root.key_id == key_id)
    Ed25519PublicKey.from_public_bytes(base64.b64decode(root.public_key_b64, validate=True)).verify(
        base64.b64decode(obj["refresh_signature_b64"], validate=True),
        DOMAIN_REFRESH + canonical(payload),
    )
    if (
        manifest.schema_version != 2
        or manifest.version != receipt["version"]
        or manifest.channel != prev_manifest.channel
        or manifest.min_supported_version != prev_manifest.min_supported_version
        or manifest.changelog != prev_manifest.changelog
        or manifest.installer.authenticode_required
        or manifest.publisher_thumbprints
        or manifest.installer != prev_manifest.installer
        or manifest.portable != prev_manifest.portable
        or manifest.expires_at is None
        or prev_manifest.expires_at is None
        or _parse_iso_utc(manifest.published_at) < _parse_iso_utc(prev_manifest.published_at)
        or _parse_iso_utc(manifest.expires_at) <= _parse_iso_utc(prev_manifest.expires_at)
    ):
        raise ValueError("Refreshed manifest altered immutable release fields or failed to extend expiry")
    for asset, path in ((manifest.installer, inst), (manifest.portable, port)):
        if asset.name != path.name or (asset.sha256, asset.size) != _sha256_and_size(path):
            raise ValueError("Refreshed manifest does not match existing release binary")
    verify_portable_zip_and_compute_map(
        port,
        expected_sha256=manifest.portable.sha256,
        expected_size=manifest.portable.size,
    )
    return raw, canonical({"key_id": key_id, "signature_b64": sig})


def _fetch_published_release_snapshot(
    release_tag: str,
    dest: Path,
    policy: TrustPolicy,
) -> tuple[dict[str, Any], UpdateManifest, Path, Path, list[Path]]:
    release = metadata(f"/releases/tags/{urllib.parse.quote(release_tag, safe='')}")
    tag_commit = _resolve_tag_commit(release_tag)
    assets = release.get("assets")
    if not isinstance(assets, list):
        raise ValueError("Published release assets missing")
    by_name = {a.get("name"): a for a in assets if isinstance(a, dict)}
    tag_match = _TAG_RE.match(str(release.get("tag_name") or ""))
    if not tag_match:
        raise ValueError("Published release tag must match vX.Y.Z")
    version = parse_semver(tag_match.group(1)).raw
    setup_name = f"MCPApp-Setup-{version}.exe"
    portable_name = f"MCPApp-{version}-portable.zip"
    required = (setup_name, portable_name, "SBOM.cdx.json", "update-manifest.json", "update-manifest.json.sig")
    for name in required:
        if name not in by_name or type(by_name[name].get("id")) is not int:
            raise ValueError(f"Published release asset missing or malformed: {name}")
    dest.mkdir(parents=True, exist_ok=False)
    for name in required:
        limit = MAX_ARCHIVE if name in (setup_name, portable_name) else 16 * 1024 * 1024
        _download_release_asset(int(by_name[name]["id"]), dest / name, max_bytes=limit)
    extra_immutable: list[Path] = [dest / setup_name, dest / portable_name, dest / "SBOM.cdx.json"]
    if "release-approval.json" in by_name and type(by_name["release-approval.json"].get("id")) is int:
        approval_path = dest / "release-approval.json"
        _download_release_asset(int(by_name["release-approval.json"]["id"]), approval_path, max_bytes=MAX_APPROVAL)
        extra_immutable.append(approval_path)
    sbom = json.loads((dest / "SBOM.cdx.json").read_text(encoding="utf-8"))
    comp_ver = (((sbom.get("metadata") or {}).get("component") or {}).get("version") if isinstance(sbom, dict) else None)
    if comp_ver != version:
        raise ValueError("Published SBOM component version mismatch")
    receipt, prev_manifest = bind_published_release(
        release,
        tag_commit=tag_commit,
        inst=dest / setup_name,
        port=dest / portable_name,
        prev_manifest_bytes=(dest / "update-manifest.json").read_bytes(),
        prev_sig_bytes=(dest / "update-manifest.json.sig").read_bytes(),
        policy=policy,
    )
    return receipt, prev_manifest, dest / setup_name, dest / portable_name, extra_immutable


def _sign_interactively_and_write(
    *,
    prompt_label: str,
    confirm_word: str,
    receipt: dict[str, Any],
    args: argparse.Namespace,
    build_bytes: Any,
) -> None:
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
    if (
        ROOT == approval_path
        or ROOT in approval_path.parents
        or not approval_path.parent.is_dir()
        or any(is_reparse_or_symlink(item) for item in (approval_path, *approval_path.parents))
    ):
        raise ValueError("Public approval output must be a new safe path outside repository")
    pem = key_file.read_bytes()
    if not pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        raise ValueError("Encrypted PKCS8 required")
    print(json.dumps(receipt, indent=2))
    if input(f"{prompt_label} Type {confirm_word}: ") != confirm_word:
        raise ValueError("Owner did not approve")
    key = serialization.load_pem_private_key(pem, password=getpass.getpass("Signing passphrase: ").encode())
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Ed25519 key required")
    approval = build_bytes(key)
    with approval_path.open("xb") as fh:
        fh.write(approval)


def _read_approval_file(path: Path) -> bytes:
    absolute = Path(os.path.abspath(path))
    if any(is_reparse_or_symlink(p) for p in (absolute, *absolute.parents)):
        raise ValueError("Invalid approval file path")
    path = absolute.resolve(strict=True)
    roots = [ROOT.resolve(), Path(tempfile.gettempdir()).resolve()]
    if os.environ.get("LOCALAPPDATA"):
        roots.append((Path(os.environ["LOCALAPPDATA"]) / "MCPAppReleaseApprovals").resolve())
    if path.suffix.lower() != ".json" or not path.is_file() or not any(path.is_relative_to(root) for root in roots):
        raise ValueError("Approval must be a JSON file in the project, temp or release approvals directory")
    with path.open("rb") as fh:
        data = fh.read(MAX_APPROVAL + 1)
    if len(data) > MAX_APPROVAL:
        raise ValueError("Approval exceeds size limit")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("sign", "verify", "refresh-sign", "refresh-verify"))
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--run-id", type=int)
    parser.add_argument("--artifact-id", type=int)
    parser.add_argument("--release-tag")
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--signing-key-file", type=Path)
    parser.add_argument("--key-id")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    policy = TrustPolicy.production_default()
    require_policy(policy)
    is_refresh = args.mode in ("refresh-sign", "refresh-verify")
    if is_refresh:
        if not args.release_tag or args.archive or args.run_id or args.artifact_id:
            raise ValueError("Refresh mode requires --release-tag and must not use --archive/--run-id/--artifact-id")
    else:
        if args.release_tag or not args.archive or not args.run_id or not args.artifact_id:
            raise ValueError("Release mode requires --archive, --run-id, and --artifact-id")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=ROOT, text=True).strip():
        raise ValueError("Source tree must be completely clean, including untracked files")

    with tempfile.TemporaryDirectory(prefix="mcpapp-offline-") as temp:
        private_dir = Path(temp)
        if not get_platform().restrict_path_acl(private_dir, is_dir=True):
            raise OSError("Cannot protect candidate staging directory")
        if is_refresh:
            receipt, prev_manifest, inst, port, immutable = _fetch_published_release_snapshot(
                args.release_tag, private_dir / "published", policy,
            )
            if args.mode == "refresh-sign":
                _sign_interactively_and_write(
                    prompt_label="Approve manifest expiry refresh for these exact existing release binaries?",
                    confirm_word="REFRESH",
                    receipt=receipt,
                    args=args,
                    build_bytes=lambda key: create_manifest_refresh_approval(
                        receipt, prev_manifest, inst, port, key=key, key_id=args.key_id, policy=policy,
                    ),
                )
                print("Public manifest refresh file saved; no private material included.")
            else:
                if args.signing_key_file or args.key_id or not args.output:
                    raise ValueError("Verification requires output directory and no private key")
                approval_bytes = _read_approval_file(args.approval)
                raw, sig = verify_manifest_refresh_approval(
                    approval_bytes, receipt, prev_manifest, inst, port, policy=policy,
                )
                output = args.output
                output.mkdir(parents=True, exist_ok=False)
                (output / "update-manifest.json").write_bytes(raw)
                (output / "update-manifest.json.sig").write_bytes(sig)
                (output / "release-manifest-refresh.json").write_bytes(approval_bytes)
                sum_files = list(immutable) + [
                    output / "update-manifest.json",
                    output / "update-manifest.json.sig",
                    output / "release-manifest-refresh.json",
                ]
                lines = [
                    f"{_sha256_and_size(f)[0]}  {f.name}"
                    for f in sorted(sum_files, key=lambda p: p.name)
                ]
                (output / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="ascii")
                print("Verified manifest expiry refresh against exact existing release binaries.")
            return 0

        # Copy first, verify the private snapshot, then unpack that same snapshot. No signing of a mutable external file.
        if not args.archive.is_file() or is_reparse_or_symlink(args.archive) or not 0 < args.archive.stat().st_size <= MAX_ARCHIVE:
            raise ValueError("Invalid candidate archive")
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
            _sign_interactively_and_write(
                prompt_label="Approve these exact CI artifacts?",
                confirm_word="SIGN",
                receipt=receipt,
                args=args,
                build_bytes=lambda key: create_approval(
                    receipt, inst, port, key=key, key_id=args.key_id, policy=policy,
                ),
            )
            print("Public approval file saved; no private material included.")
        else:
            if args.signing_key_file or args.key_id or not args.output:
                raise ValueError("Verification requires output directory and no private key")
            approval_bytes = _read_approval_file(args.approval)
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
