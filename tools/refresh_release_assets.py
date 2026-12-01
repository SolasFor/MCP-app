"""Recoverable replacement of signed release metadata; never change binary assets.

The caller must first perform offline_release.py refresh-verify. Snapshot the old
metadata and upload the backup as a CI artifact before any remote mutation.
GitHub asset replacement is not atomic; on errors restore the original bytes.
A backup survives runner termination for explicit owner-operated restoration.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.updater.models import OFFICIAL_REPO, UpdateManifest  # noqa: E402
from app.updater.staging import is_reparse_or_symlink  # noqa: E402
from app.updater.trust import TrustPolicy, verify_release_manifest_signature  # noqa: E402
from tools.offline_release import (  # noqa: E402
    DOMAIN_REFRESH, _download_release_asset, _resolve_tag_commit, canonical, metadata,
)

MUTABLE = frozenset({
    "update-manifest.json", "update-manifest.json.sig",
    "release-manifest-refresh.json", "SHA256SUMS.txt",
})
REQUIRED_OLD = MUTABLE - {"release-manifest-refresh.json"}
MAX_METADATA = 1024 * 1024
TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def digest(data: bytes) -> tuple[str, int]:
    return "sha256:" + hashlib.sha256(data).hexdigest(), len(data)


def file_bytes(path: Path) -> bytes:
    if not path.is_file() or any(is_reparse_or_symlink(p) for p in (path, *path.parents)):
        raise ValueError(f"Unsafe or missing metadata: {path.name}")
    with path.open("rb") as f:
        data = f.read(MAX_METADATA + 1)
    if len(data) > MAX_METADATA:
        raise ValueError(f"Metadata too large: {path.name}")
    return data


def assets(release: dict) -> dict[str, dict]:
    result = {}
    for item in release["assets"]:
        name = item["name"]
        if name in result or type(item["id"]) is not int or item["id"] <= 0:
            raise ValueError("Duplicate or malformed release asset")
        valid_digest = bool(re.fullmatch(r"sha256:[0-9a-f]{64}", str(item.get("digest"))))
        # GitHub may retain a zero-byte starter asset after a failed upload.
        # Allow that state only for replaceable metadata, never for binaries.
        starter = name in MUTABLE and item.get("state") == "starter" and item.get("size") == 0
        if (not valid_digest and not starter) or type(item["size"]) is not int:
            raise ValueError("Missing SHA-256/size for release asset")
        result[name] = {"id": item["id"], "digest": item["digest"] if valid_digest else "incomplete",
                        "size": item["size"]}
    return result


def content_map(items: dict[str, dict]) -> dict[str, tuple[str, int]]:
    return {name: (item["digest"], item["size"]) for name, item in items.items() if name in MUTABLE}


def immutable_map(items: dict[str, dict]) -> dict[str, dict]:
    return {name: item for name, item in items.items() if name not in MUTABLE}


def signed_manifest(raw: bytes, sig: bytes) -> UpdateManifest:
    obj = json.loads(sig)
    return verify_release_manifest_signature(
        manifest_bytes=raw, key_id=obj["key_id"], signature_b64=obj["signature_b64"],
        policy=TrustPolicy.production_default(),
    )


def get_release(tag: str) -> dict:
    if not TAG.fullmatch(tag):
        raise ValueError("Invalid release tag")
    rel = metadata(f"/releases/tags/{tag}")
    if rel["tag_name"] != tag or rel["draft"] or rel["prerelease"] or type(rel["id"]) is not int:
        raise ValueError("Expected published stable release")
    return rel


def validate_metadata_set(source: Path, items: dict[str, dict], *, tag: str,
                          release_id: int, commit: str, previous_sha: str | None = None) -> UpdateManifest:
    """Authenticate metadata bytes, exact binary identities, checksum list and refresh receipt."""
    raw = file_bytes(source / "update-manifest.json")
    sig = file_bytes(source / "update-manifest.json.sig")
    manifest = signed_manifest(raw, sig)
    if manifest.version != tag[1:]:
        raise ValueError("Manifest version mismatch")
    for entry in (manifest.installer, manifest.portable):
        item = items[entry.name]
        if (item["digest"], item["size"]) != ("sha256:" + entry.sha256, entry.size):
            raise ValueError("Signed manifest does not bind unchanged binary")
    sums: dict[str, str] = {}
    for line in file_bytes(source / "SHA256SUMS.txt").decode("ascii").splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"([a-f0-9]{64})  ([^\r\n]+)", line)
        if not match or match[2] in sums:
            raise ValueError("Invalid or duplicate checksum line")
        sums[match[2]] = "sha256:" + match[1]
    if sums != {name: item["digest"] for name, item in items.items() if name != "SHA256SUMS.txt"}:
        raise ValueError("Checksum inventory does not bind exact release assets")
    receipt_name = "release-manifest-refresh.json"
    if previous_sha is not None and receipt_name not in items:
        raise ValueError("Missing new refresh approval")
    if receipt_name in items:
        approval_raw = file_bytes(source / receipt_name)
        approval = json.loads(approval_raw)
        if canonical(approval) != approval_raw or set(approval) != {"payload", "refresh_signature_b64"}:
            raise ValueError("Invalid refresh approval envelope")
        payload = approval["payload"]
        if set(payload) != {"receipt", "manifest_b64", "key_id", "manifest_signature_b64"}:
            raise ValueError("Invalid refresh approval payload")
        sig_obj = json.loads(sig)
        if (base64.b64decode(payload["manifest_b64"], validate=True) != raw
                or payload["key_id"] != sig_obj["key_id"]
                or payload["manifest_signature_b64"] != sig_obj["signature_b64"]):
            raise ValueError("Refresh approval and signed manifest disagree")
        root = next(root for root in TrustPolicy.production_default().trust_roots
                    if root.key_id == payload["key_id"])
        Ed25519PublicKey.from_public_bytes(base64.b64decode(root.public_key_b64, validate=True)).verify(
            base64.b64decode(approval["refresh_signature_b64"], validate=True),
            DOMAIN_REFRESH + canonical(payload),
        )
        receipt = payload["receipt"]
        expected = {"repository": OFFICIAL_REPO, "release_id": release_id, "tag": tag,
                    "commit": commit, "version": manifest.version,
                    "installer_name": manifest.installer.name, "installer_sha256": manifest.installer.sha256,
                    "installer_size": manifest.installer.size, "portable_name": manifest.portable.name,
                    "portable_sha256": manifest.portable.sha256, "portable_size": manifest.portable.size}
        if any(receipt.get(name) != value for name, value in expected.items()):
            raise ValueError("Refresh approval belongs to another release")
        if not re.fullmatch(r"[a-f0-9]{64}", str(receipt.get("previous_manifest_sha256"))):
            raise ValueError("Invalid prior manifest receipt digest")
        if previous_sha is not None and receipt["previous_manifest_sha256"] != previous_sha:
            raise ValueError("Refresh approval does not bind prior manifest")
    return manifest


def validate_backup(backup: Path, tag: str, release: dict) -> dict:
    snapshot = json.loads(file_bytes(backup / "before.json"))
    if (snapshot["tag"] != tag or snapshot["release_id"] != release["id"]
            or snapshot["commit"] != _resolve_tag_commit(tag)):
        raise ValueError("Backup belongs to another release")
    old = snapshot["assets"]
    if immutable_map(old) != immutable_map(assets(release)):
        raise ValueError("Immutable release assets changed; refusing to modify metadata")
    if not REQUIRED_OLD <= set(old):
        raise ValueError("Incomplete old metadata")
    for name, expected in content_map(old).items():
        if digest(file_bytes(backup / name)) != expected:
            raise ValueError(f"Backup digest mismatch: {name}")
    validate_metadata_set(backup, old, tag=tag, release_id=release["id"], commit=snapshot["commit"])
    return old


def snapshot_old(tag: str, backup: Path, verified: Path) -> None:
    rel = get_release(tag)
    before = assets(rel)
    if not REQUIRED_OLD <= set(before):
        raise ValueError("Existing release metadata is incomplete")
    backup.mkdir(parents=True, exist_ok=False)
    for name in sorted(MUTABLE & set(before)):
        _download_release_asset(before[name]["id"], backup / name, max_bytes=MAX_METADATA)
        if digest(file_bytes(backup / name)) != content_map(before)[name]:
            raise ValueError(f"Remote metadata digest mismatch: {name}")
    receipt = json.loads(file_bytes(verified / "release-manifest-refresh.json"))["payload"]["receipt"]
    commit = _resolve_tag_commit(tag)
    if (receipt["repository"] != OFFICIAL_REPO or receipt["release_id"] != rel["id"]
            or receipt["tag"] != tag or receipt["commit"] != commit
            or receipt["previous_manifest_sha256"] != digest(file_bytes(backup / "update-manifest.json"))[0][7:]):
        raise ValueError("Verified refresh receipt does not bind current metadata")
    (backup / "before.json").write_text(json.dumps({
        "tag": tag, "release_id": rel["id"], "commit": commit, "assets": before,
    }, sort_keys=True), encoding="utf-8")
    validate_backup(backup, tag, get_release(tag))


def reconcile(
    desired: dict[str, tuple[str, int]],
    source: Path,
    immutable: dict[str, dict],
    current: Callable[[], dict[str, dict]],
    upload: Callable[[Path], None],
    delete: Callable[[int], None],
) -> None:
    """Reconcile only named metadata; never operate on immutable assets."""
    if not set(desired) <= MUTABLE:
        raise ValueError("Unexpected mutable asset")
    for name, expected in desired.items():
        if digest(file_bytes(source / name)) != expected:
            raise ValueError(f"Local metadata mismatch: {name}")
    for name in sorted(MUTABLE):
        now = current()
        if immutable_map(now) != immutable:
            raise ValueError("Immutable release assets changed")
        actual = content_map(now).get(name)
        wanted = desired.get(name)
        if actual == wanted:
            continue
        if wanted is None:
            delete(now[name]["id"])
        else:
            upload(source / name)
    after = current()
    if immutable_map(after) != immutable or content_map(after) != desired:
        raise ValueError("Remote metadata verification failed")


def replace_with_restore(
    old: dict[str, dict],
    backup: Path,
    verified: Path,
    current: Callable[[], dict[str, dict]],
    upload: Callable[[Path], None],
    delete: Callable[[int], None],
    retry_pause: Callable[[float], None] = time.sleep,
) -> None:
    if current() != old:
        raise ValueError("Release changed after backup; no assets modified")
    expected = {name: digest(file_bytes(verified / name)) for name in sorted(MUTABLE)}
    try:
        reconcile(expected, verified, immutable_map(old), current, upload, delete)
    except Exception:
        for attempt in range(3):
            try:
                reconcile(content_map(old), backup, immutable_map(old), current, upload, delete)
                print("Previous signed release metadata restored and verified.", flush=True)
                break
            except Exception as restore_error:
                if attempt == 2:
                    raise RuntimeError("Refresh and automatic restore failed; use durable backup artifact") from restore_error
                retry_pause(2.0 * (attempt + 1))
        raise


def operations(tag: str, release_id: int):
    def current() -> dict[str, dict]:
        rel = get_release(tag)
        if rel["id"] != release_id:
            raise ValueError("Release ID changed")
        return assets(rel)

    def upload(path: Path) -> None:
        if path.name not in MUTABLE:
            raise ValueError("Not a replaceable metadata file")
        subprocess.run(["gh", "release", "upload", tag, str(path), "--clobber", "--repo", OFFICIAL_REPO],
                       check=True, timeout=180)

    def delete(asset_id: int) -> None:
        # Look up the ID again; refuse deletion if it no longer refers to a fixed metadata name.
        now = current()
        if not any(name in MUTABLE and item["id"] == asset_id for name, item in now.items()):
            raise ValueError("Refusing to delete immutable or missing asset")
        subprocess.run(["gh", "api", "-X", "DELETE", f"repos/{OFFICIAL_REPO}/releases/assets/{asset_id}"],
                       check=True, timeout=90)

    return current, upload, delete


def confined_dir(raw: Path) -> Path:
    absolute = Path(os.path.abspath(raw))
    if any(is_reparse_or_symlink(p) for p in (absolute, *absolute.parents)):
        raise ValueError("Unsafe metadata directory")
    resolved = absolute.resolve()
    roots = (Path(tempfile.gettempdir()).resolve(), ROOT.resolve())
    if not any(resolved != root and resolved.is_relative_to(root) for root in roots):
        raise ValueError("Metadata directory must be under the project or temporary directory")
    return resolved


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("snapshot", "replace", "restore"))
    parser.add_argument("--tag", required=True)
    parser.add_argument("--backup", required=True, type=Path)
    parser.add_argument("--verified", type=Path)
    args = parser.parse_args()
    args.backup = confined_dir(args.backup)
    if args.verified is not None:
        args.verified = confined_dir(args.verified)
    if args.mode == "snapshot":
        if args.verified is None:
            parser.error("snapshot requires verified refresh output")
        snapshot_old(args.tag, args.backup, args.verified)
        print("Old signed metadata backed up; no remote mutations.")
        return
    rel = get_release(args.tag)
    old = validate_backup(args.backup, args.tag, rel)
    current, upload, delete = operations(args.tag, rel["id"])
    if args.mode == "replace":
        if args.verified is None:
            parser.error("replace requires verified refresh output")
        if (os.environ.get("GITHUB_REPOSITORY") != OFFICIAL_REPO
                or os.environ.get("GITHUB_REF") != "refs/heads/main"
                or os.environ.get("GITHUB_ACTOR") != OFFICIAL_REPO.split("/")[0]):
            raise ValueError("Replacement requires the owner-dispatched main workflow")
        items = immutable_map(old)
        for name in MUTABLE:
            sha, size = digest(file_bytes(args.verified / name))
            items[name] = {"id": 0, "digest": sha, "size": size}
        new = validate_metadata_set(
            args.verified, items, tag=args.tag, release_id=rel["id"],
            commit=_resolve_tag_commit(args.tag),
            previous_sha=digest(file_bytes(args.backup / "update-manifest.json"))[0][7:],
        )
        prev = signed_manifest(file_bytes(args.backup / "update-manifest.json"),
                               file_bytes(args.backup / "update-manifest.json.sig"))
        if (new.version != prev.version or new.installer != prev.installer or new.portable != prev.portable
                or new.channel != prev.channel or new.min_supported_version != prev.min_supported_version
                or new.changelog != prev.changelog or new.publisher_thumbprints != prev.publisher_thumbprints
                or new.schema_version != prev.schema_version or not new.expires_at or not prev.expires_at
                or new.expires_at <= prev.expires_at or new.published_at < prev.published_at):
            raise ValueError("Refresh changes immutable signed fields or does not extend expiry")
        replace_with_restore(old, args.backup, args.verified, current, upload, delete)
        print("Refreshed metadata and unchanged binary identities verified.")
    else:
        if os.environ.get("GITHUB_ACTIONS") == "true" or not sys.stdin.isatty():
            raise ValueError("Manual restore requires interactive local owner")
        owner = subprocess.check_output(["gh", "api", "user", "--jq", ".login"], text=True).strip()
        if owner != OFFICIAL_REPO.split("/")[0] or input(f"Restore original signed metadata for {args.tag}? Type RESTORE: ") != "RESTORE":
            raise ValueError("Owner did not authorize restoration")
        reconcile(content_map(old), args.backup, immutable_map(old), current, upload, delete)
        print("Previous signed release metadata restored and verified.")


if __name__ == "__main__":
    main()
