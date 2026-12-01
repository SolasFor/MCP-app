"""Provision the existing installed-update rollback contract on explicit update only."""
from __future__ import annotations

import json
import shutil
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable

from app.platform import get_platform
from app.updater.detector import verify_cached_rollback_bundle, _verify_rollback_manifest_file
from app.updater.models import UpdateBlockReason, UpdateError, parse_semver
from app.updater.network import download_verified_asset, fetch_release_info_for_version, fetch_release_text_asset
from app.updater.staging import (
    ensure_disk_headroom, is_reparse_or_symlink, verify_portable_zip_and_compute_map, reverify_staged_bundle,
)
from app.updater.trust import TrustPolicy, verify_release_manifest_signature, verify_windows_authenticode


def _prepare_rollback(
    cache: Path,
    *,
    current_version: str,
    portable: bool,
    policy: TrustPolicy,
    cancel_event: threading.Event,
    fetch_bytes: Callable[[str], bytes] | None = None,
    open_url: Callable[..., Any] | None = None,
    on_progress: Callable[[int, int], None] | None = None,
) -> None:
    """Download and independently verify the exact installed release; never execute it here."""
    version = parse_semver(current_version).raw
    if not policy.auto_install_permitted() or (policy.require_authenticode_for_installer and not policy.allowed_thumbprints):
        raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Rollback requires production trust and policy-required publisher pins")
    target = cache / version
    if any(is_reparse_or_symlink(p) for p in (target, *target.parents)):
        raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Unsafe rollback cache path")
    verifier = verify_cached_portable_rollback if portable else verify_cached_rollback_bundle
    if verifier(cache, expected_version=version, policy=policy) is not None:
        return
    if target.exists():
        raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Existing rollback cache is invalid; manual inspection required")
    if cancel_event.is_set():
        raise UpdateError(UpdateBlockReason.CANCELLED, "Cancelled")
    release = fetch_release_info_for_version(version, fetch_bytes=fetch_bytes)
    manifest_url = release.assets.get("update-manifest.json")
    sig_url = release.assets.get("update-manifest.json.sig")
    if not manifest_url or not sig_url:
        raise UpdateError(UpdateBlockReason.SIGNATURE_INVALID, "Installed release has no signed rollback manifest")
    raw = fetch_release_text_asset(manifest_url, fetch_bytes=fetch_bytes)
    sig_raw = fetch_release_text_asset(sig_url, fetch_bytes=fetch_bytes)
    try:
        sig = json.loads(sig_raw.decode("utf-8"))
        if not isinstance(sig, dict):
            raise ValueError("Signature object required")
    except (ValueError, UnicodeError) as exc:
        raise UpdateError(UpdateBlockReason.SIGNATURE_INVALID, "Invalid rollback signature metadata") from exc
    manifest = verify_release_manifest_signature(
        manifest_bytes=raw, key_id=str(sig.get("key_id") or ""),
        signature_b64=str(sig.get("signature_b64") or ""), policy=policy,
    )
    if manifest.version != version:
        raise UpdateError(UpdateBlockReason.SIGNATURE_INVALID, "Rollback manifest must match the running version")
    asset = manifest.portable if portable else manifest.installer
    if not portable and policy.require_authenticode_for_installer and not asset.authenticode_required:
        raise UpdateError(UpdateBlockReason.AUTHENTICODE_FAILED, "Rollback installer must require Authenticode")
    url = release.assets.get(asset.name)
    if not url:
        raise UpdateError(UpdateBlockReason.NETWORK_POLICY, "Missing rollback installer")
    ensure_disk_headroom(cache, asset.size)
    cache.mkdir(parents=True, exist_ok=True)
    if not get_platform().restrict_path_acl(cache, is_dir=True):
        raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Cannot protect rollback cache")
    temp = Path(tempfile.mkdtemp(prefix=".rollback-", dir=cache))
    try:
        if not get_platform().restrict_path_acl(temp, is_dir=True):
            raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Cannot protect rollback staging directory")
        installer = temp / asset.name
        download_verified_asset(
            url, installer, expected_sha256=asset.sha256, expected_size=asset.size,
            cancel_event=cancel_event, on_progress=on_progress, open_url=open_url,
        )
        if not portable and (policy.require_authenticode_for_installer or asset.authenticode_required) and (
                not policy.allowed_thumbprints or not verify_windows_authenticode(installer, allowed_thumbprints=policy.allowed_thumbprints).verified):
            raise UpdateError(UpdateBlockReason.AUTHENTICODE_FAILED, "Rollback publisher check failed")
        (temp / "update-manifest.json").write_bytes(raw)
        (temp / "update-manifest.json.sig").write_bytes(sig_raw)
        if verifier(temp, expected_version=version, policy=policy) is None:
            raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Rollback contract verification failed")
        if cancel_event.is_set():
            raise UpdateError(UpdateBlockReason.CANCELLED, "Cancelled")
        if target.exists() or is_reparse_or_symlink(target):
            raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Rollback target already exists")
        temp.rename(target)
    finally:
        if temp.exists():
            shutil.rmtree(temp)


def verify_cached_portable_rollback(
    cache: Path, *, expected_version: str, policy: TrustPolicy,
) -> dict[str, str] | None:
    """Re-derive the exact source tree from an authenticated, version-bound release ZIP."""
    version = parse_semver(expected_version).raw
    target = cache / version
    base = target if target.is_dir() else cache
    if any(is_reparse_or_symlink(p) for p in (base, *base.parents)):
        return None
    manifest = _verify_rollback_manifest_file(
        base / "update-manifest.json", base / "update-manifest.json.sig", version, policy,
    )
    if manifest is None:
        return None
    try:
        return verify_portable_zip_and_compute_map(
            base / manifest.portable.name, expected_sha256=manifest.portable.sha256,
            expected_size=manifest.portable.size,
        )
    except (OSError, ValueError, UpdateError):
        return None


def verify_portable_source(
    cache: Path, source: Path, *, expected_version: str, policy: TrustPolicy,
) -> None:
    hashes = verify_cached_portable_rollback(cache, expected_version=expected_version, policy=policy)
    if not hashes:
        raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Signed portable source release missing or invalid")
    reverify_staged_bundle(source, hashes)


def prepare_installed_rollback(
    cache: Path, *, current_version: str, policy: TrustPolicy, cancel_event: threading.Event,
    fetch_bytes: Callable[[str], bytes] | None = None, open_url: Callable[..., Any] | None = None,
    on_progress: Callable[[int, int], None] | None = None,
) -> None:
    _prepare_rollback(cache, current_version=current_version, portable=False, policy=policy,
                      cancel_event=cancel_event, fetch_bytes=fetch_bytes, open_url=open_url, on_progress=on_progress)


def prepare_portable_rollback(
    cache: Path, source: Path, *, current_version: str, policy: TrustPolicy,
    cancel_event: threading.Event, fetch_bytes: Callable[[str], bytes] | None = None,
    open_url: Callable[..., Any] | None = None, on_progress: Callable[[int, int], None] | None = None,
) -> None:
    _prepare_rollback(cache, current_version=current_version, portable=True, policy=policy,
                      cancel_event=cancel_event, fetch_bytes=fetch_bytes, open_url=open_url, on_progress=on_progress)
    verify_portable_source(cache, source, expected_version=current_version, policy=policy)
