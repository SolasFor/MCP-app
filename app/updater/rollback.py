"""Provision the existing installed-update rollback contract on explicit update only."""
from __future__ import annotations

import json
import shutil
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable

from app.paths import APP_ID
from app.platform import get_platform
from app.updater.detector import verify_cached_rollback_bundle, _verify_rollback_manifest_file
from app.updater.models import UpdateBlockReason, UpdateError, parse_semver
from app.updater.network import download_verified_asset, fetch_release_info_for_version, fetch_release_text_asset
from app.updater.staging import (
    _collect_actual_stage_files,
    compute_file_sha256,
    ensure_disk_headroom,
    is_reparse_or_symlink,
    reverify_staged_bundle,
    verify_portable_zip_and_compute_map,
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
    if portable:
        if verify_cached_portable_rollback(cache, expected_version=version, policy=policy) is not None:
            return
    elif (
        verify_cached_rollback_bundle(cache, expected_version=version, policy=policy) is not None
        and verify_cached_portable_rollback(cache, expected_version=version, policy=policy) is not None
    ):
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
        raise UpdateError(UpdateBlockReason.NETWORK_POLICY, "Missing rollback asset")
    portable_url = release.assets.get(manifest.portable.name) if not portable else None
    if not portable and not portable_url:
        raise UpdateError(UpdateBlockReason.NETWORK_POLICY, "Missing signed Portable runtime asset for recovery")
    ensure_disk_headroom(cache, asset.size + (manifest.portable.size if not portable else 0))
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
        if not portable:
            assert portable_url is not None
            portable_path = temp / manifest.portable.name
            download_verified_asset(
                portable_url, portable_path, expected_sha256=manifest.portable.sha256,
                expected_size=manifest.portable.size, cancel_event=cancel_event,
                on_progress=on_progress, open_url=open_url,
            )
            if verify_cached_portable_rollback(temp, expected_version=version, policy=policy) is None:
                raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Signed Portable runtime cache verification failed")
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
    if is_reparse_or_symlink(target):
        return None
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


_ALLOWED_PORTABLE_LEGAL_FILES = frozenset({"LICENSE"})
_ALLOWED_PORTABLE_LEGAL_PREFIX = "licenses-and-source/"
_FORBIDDEN_INSTALLED_EXTS = (
    ".exe",
    ".dll",
    ".pyd",
    ".ocx",
    ".scr",
    ".com",
    ".cpl",
    ".drv",
    ".sys",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".msi",
    ".msp",
    ".local",
    ".manifest",
    ".pth",
    "._pth",
    ".py",
    ".pyc",
    ".pyo",
    ".pyw",
)


def _extract_verified_runtime_hashes(hashes: dict[str, str], *, error_msg: str) -> dict[str, str]:
    """Validate allowed archive entries (app exe, _internal/, legal notices) and return runtime subset."""
    runtime_hashes: dict[str, str] = {}
    app_exe_name = f"{APP_ID}.exe"
    for name, digest in hashes.items():
        if name == app_exe_name or name.startswith("_internal/"):
            runtime_hashes[name] = digest
        elif name in _ALLOWED_PORTABLE_LEGAL_FILES or name.startswith(_ALLOWED_PORTABLE_LEGAL_PREFIX):
            continue
        else:
            raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, error_msg)
    if app_exe_name not in runtime_hashes:
        raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Signed portable payload missing application executable")
    return runtime_hashes


def verify_portable_runtime_subset(
    cache: Path, runtime: Path, *, expected_version: str, policy: TrustPolicy,
) -> None:
    """Verify the out-of-tree helper runtime against signed Portable payload files only."""
    hashes = verify_cached_portable_rollback(cache, expected_version=expected_version, policy=policy)
    if not hashes:
        raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Signed Portable runtime archive missing or invalid")
    runtime_hashes = _extract_verified_runtime_hashes(
        hashes, error_msg="Portable runtime contains unexpected root files",
    )
    reverify_staged_bundle(runtime, runtime_hashes)


def _verify_installed_runtime_against_hashes(install_dir: Path, hashes: dict[str, str]) -> None:
    """Verify an Installed directory's executable and `_internal/` tree against verified runtime hashes."""
    runtime_hashes = _extract_verified_runtime_hashes(
        hashes, error_msg="Signed Portable archive contains unexpected root files",
    )
    if not install_dir.is_dir() or is_reparse_or_symlink(install_dir):
        raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Installed directory missing or unsafe")
    app_exe_name = f"{APP_ID}.exe"
    dotlocal = install_dir / f"{app_exe_name}.local"
    if dotlocal.exists() or is_reparse_or_symlink(dotlocal):
        raise UpdateError(
            UpdateBlockReason.FOREIGN_FILES_IN_INSTALL_DIR,
            f"Unexpected DotLocal redirection in install directory: {dotlocal.name}",
        )
    actual = _collect_actual_stage_files(install_dir)
    expected_internal = {k: v for k, v in runtime_hashes.items() if k.startswith("_internal/")}
    actual_internal = {k: v for k, v in actual.items() if k.startswith("_internal/")}
    if set(actual_internal.keys()) != set(expected_internal.keys()):
        raise UpdateError(UpdateBlockReason.HASH_MISMATCH, "Installed _internal tree differs from signed release")
    if app_exe_name not in actual:
        raise UpdateError(UpdateBlockReason.HASH_MISMATCH, "Installed application executable missing")
    if compute_file_sha256(actual[app_exe_name]) != runtime_hashes[app_exe_name]:
        raise UpdateError(UpdateBlockReason.HASH_MISMATCH, "Installed application executable hash mismatch")
    for rel, digest in expected_internal.items():
        if compute_file_sha256(actual_internal[rel]) != digest:
            raise UpdateError(UpdateBlockReason.HASH_MISMATCH, f"Installed runtime file hash mismatch: {rel}")
    for rel in actual:
        if rel == app_exe_name or rel.startswith("_internal/") or rel.lower() == "unins000.exe":
            continue
        if rel.lower().endswith(_FORBIDDEN_INSTALLED_EXTS):
            raise UpdateError(
                UpdateBlockReason.FOREIGN_FILES_IN_INSTALL_DIR,
                f"Unexpected executable/library in install directory: {rel}",
            )


def verify_installed_runtime_files(
    cache: Path, install_dir: Path, *, expected_version: str, policy: TrustPolicy,
) -> None:
    """Verify an Installed directory's executable and `_internal/` tree against the signed Portable archive."""
    hashes = verify_cached_portable_rollback(cache, expected_version=expected_version, policy=policy)
    if not hashes:
        raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Signed Portable archive missing for installed verification")
    _verify_installed_runtime_against_hashes(install_dir, hashes)


def verify_installed_runtime_from_zip(
    zip_path: Path, install_dir: Path, *, expected_sha256: str, expected_size: int,
) -> None:
    """Verify an Installed directory directly against the signed target Portable ZIP before executing it."""
    hashes = verify_portable_zip_and_compute_map(
        zip_path, expected_sha256=expected_sha256, expected_size=expected_size,
    )
    _verify_installed_runtime_against_hashes(install_dir, hashes)
