"""Coordinator tying GitHub checks, trust policy, staging, cancellation, and UI handoff together."""
from __future__ import annotations

import json
import math
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from app import __version__
from app.config import Settings
from app.paths import APP_ID
from app.core.atomic_io import atomic_write_json
from app.paths import tasks_db_path
from app.platform import get_platform
from app.updater.detector import InstallEnvironment, detect_install_environment
from app.updater.helper import (
    _load_strict_boot_state,
    acquire_updater_lock,
    check_active_operations,
    has_active_tasks,
)
from app.updater.models import (
    UpdateBlockReason,
    UpdateError,
    UpdateManifest,
    UpdaterPersistentState,
    UpdateState,
    parse_semver,
)
from app.updater.network import (
    ReleaseInfo,
    _fetch_bounded_bytes,
    download_verified_asset,
    fetch_latest_release_info,
    fetch_release_text_asset,
)
from app.updater.rollback import (
    prepare_installed_rollback,
    prepare_portable_rollback,
    verify_installed_runtime_files,
    verify_portable_runtime_subset,
    verify_portable_source,
)
from app.updater.recovery_startup import (
    cleanup_stale_helper_runs,
    clear_recovery_helper,
    has_live_pending_handoff,
    register_recovery_helper,
)
from app.updater.staging import (
    ensure_disk_headroom,
    extract_verified_portable_zip,
    is_reparse_or_symlink,
    verify_portable_zip_and_compute_map,
)
from app.updater.trust import TrustPolicy, verify_manifest_and_signature, verify_windows_authenticode

@dataclass(frozen=True)
class UpdateCheckSnapshot:
    """Thread-safe immutable snapshot returned to UI and controllers."""

    state: str
    current_version: str
    latest_version: str = ""
    changelog: str = ""
    install_type: str = "dev"
    block_reason: str = UpdateBlockReason.OK
    block_detail: str = ""
    progress_done: int = 0
    progress_total: int = 0
    manifest: UpdateManifest | None = None
    staged_path: str = ""
    expected_hashes: dict[str, str] | str | None = None
    reported_version: str = ""  # GitHub metadata only; never an installation authority.


@dataclass
class _StagedArtifact:
    manifest: UpdateManifest
    install_type: str
    staged_path: Path
    expected_hashes: dict[str, str] | str
    installer_url: str = ""


class UpdateManager:
    """Fail-closed updater lifecycle manager with opt-in downloads and explicit Quit handoff."""

    def __init__(
        self,
        settings: Settings,
        data_dir: Path,
        *,
        policy: TrustPolicy | None = None,
        current_version: str | None = None,
        environment: InstallEnvironment | None = None,
    ) -> None:
        self._settings = settings
        self._data_dir = Path(data_dir)
        self._updates_dir = self._data_dir / "updates"
        self._state_path = self._updates_dir / "state.json"
        self._policy = policy or TrustPolicy.production_default()
        self._current_version = current_version or __version__
        self._env_override = environment
        self._cancel_event = threading.Event()
        self._lock = threading.RLock()
        self._staged: _StagedArtifact | None = None
        self._latest_release_assets: dict[str, str] = {}
        self._snapshot = self._initial_snapshot()

    def _environment(self) -> InstallEnvironment:
        if self._env_override is not None:
            return self._env_override
        return detect_install_environment(
            current_version=self._current_version,
            rollback_cache_dir=self._updates_dir / "rollback",
            policy=self._policy,
        )

    def _initial_snapshot(self) -> UpdateCheckSnapshot:
        env = self._environment()
        reason = self.evaluate_block_reason(env)
        return UpdateCheckSnapshot(
            state=UpdateState.BLOCKED if reason != UpdateBlockReason.OK else UpdateState.IDLE,
            current_version=self._current_version,
            install_type=env.install_type,
            block_reason=reason,
        )

    def snapshot(self) -> UpdateCheckSnapshot:
        with self._lock:
            return self._snapshot

    def evaluate_block_reason(self, env: InstallEnvironment | None = None) -> str:
        """Return primary block reason preventing automatic install, or UpdateBlockReason.OK."""
        if not self._policy.auto_install_permitted():
            return self._policy.block_reason()
        cur_env = env or self._environment()
        if cur_env.block_reasons:
            return cur_env.block_reasons[0]
        if cur_env.install_type == "installed" and self._policy.require_authenticode_for_installer:
            if not self._policy.allowed_thumbprints:
                return UpdateBlockReason.NO_AUTHENTICODE_POLICY
        if has_active_tasks(tasks_db_path(self._data_dir)):
            return UpdateBlockReason.ACTIVE_TASKS
        active_op = check_active_operations(self._data_dir)
        if active_op != UpdateBlockReason.OK:
            return active_op
        return UpdateBlockReason.OK

    def can_prepare_update(self, snap: UpdateCheckSnapshot | None = None) -> bool:
        """Permit explicit staging only for a verified newer manifest and safe environment."""
        snap = snap or self.snapshot()
        if (not self._policy.auto_install_permitted() or snap.state != UpdateState.AVAILABLE
                or snap.manifest is None or parse_semver(snap.manifest.version) <= parse_semver(self._current_version)):
            return False
        env = self._environment()
        reason = self.evaluate_block_reason(env)
        if reason == UpdateBlockReason.OK:
            return True
        return (
            env.install_type == "installed" and env.writable
            and env.block_reasons == (UpdateBlockReason.NO_ROLLBACK_CONTRACT,)
            and (not self._policy.require_authenticode_for_installer or bool(self._policy.allowed_thumbprints))
            and not has_active_tasks(tasks_db_path(self._data_dir))
            and check_active_operations(self._data_dir) == UpdateBlockReason.OK
        )

    def can_auto_install(self) -> bool:
        """Legacy query: automatic installation is disabled."""
        return False

    def cancel(self) -> None:
        self._cancel_event.set()

    def _startup_allowed(self) -> bool:
        return (
            self._settings.update_check_on_startup is True
            and not self._cancel_event.is_set()
            and self._policy.auto_install_permitted()
            and self._policy.require_manifest_expiry
        )

    def should_auto_check(self, now: float | None = None) -> bool:
        """One opt-in attempt per 24 hours, including offline and manual attempts."""
        if not self._startup_allowed() or self.snapshot().state not in (UpdateState.IDLE, UpdateState.BLOCKED):
            return False
        try:
            active, invalid = _load_strict_boot_state(self._state_path)
            if invalid is not None or active is not None:
                return False
            state = UpdaterPersistentState.load(self._state_path)
            parse_semver(state.highest_seen_version)
            if has_live_pending_handoff(self._updates_dir, consumed_ids=set(state.consumed_handoff_ids)):
                return False
            last = state.last_check_at
            current = time.time() if now is None else now
            return last == 0 or (math.isfinite(last) and last > 0 and current - last >= 24 * 60 * 60)
        except (OSError, TypeError, ValueError, OverflowError, UpdateError):
            return False

    def _fetch_verified_release_manifest(
        self,
        *,
        release: ReleaseInfo,
        highest_seen_version: str,
        fetch_bytes: Callable[[str], bytes] | None,
    ) -> tuple[dict[str, str], Any]:
        manifest_url = release.assets.get("update-manifest.json")
        sig_url = release.assets.get("update-manifest.json.sig")
        if not manifest_url or not sig_url:
            raise UpdateError(
                UpdateBlockReason.SIGNATURE_INVALID,
                "Release does not publish update-manifest.json and update-manifest.json.sig",
            )
        manifest_raw = fetch_release_text_asset(manifest_url, fetch_bytes=fetch_bytes)
        try:
            sig_text = fetch_release_text_asset(sig_url, fetch_bytes=fetch_bytes).decode("utf-8")
            sig_raw = json.loads(sig_text)
            if not isinstance(sig_raw, dict):
                raise ValueError("Expected a signature object")
        except (ValueError, UnicodeError) as exc:
            raise UpdateError(UpdateBlockReason.SIGNATURE_INVALID, "Invalid detached signature metadata") from exc
        manifest = verify_manifest_and_signature(
            manifest_bytes=manifest_raw,
            key_id=str(sig_raw.get("key_id") or ""),
            signature_b64=str(sig_raw.get("signature_b64") or ""),
            current_version=self._current_version,
            highest_seen_version=highest_seen_version,
            policy=self._policy,
        )
        if parse_semver(release.tag_name.removeprefix("v")) != parse_semver(manifest.version):
            raise UpdateError(UpdateBlockReason.SIGNATURE_INVALID, "Release tag and signed manifest differ")
        manifest_dir = self._updates_dir / "manifests" / manifest.version
        manifest_dir.mkdir(parents=True, exist_ok=True)
        get_platform().restrict_path_acl(manifest_dir, is_dir=True)
        (manifest_dir / "update-manifest.json").write_bytes(manifest_raw)
        (manifest_dir / "update-manifest.json.sig").write_text(sig_text, encoding="utf-8")
        return dict(release.assets), manifest

    def check_for_updates(
        self,
        *,
        force: bool = True,
        fetch_bytes: Callable[[str], bytes] | None = None,
    ) -> UpdateCheckSnapshot:
        """Query official stable GitHub release, verify signed manifest, and update state."""
        if force:
            self._cancel_event.clear()
            return self._check_release(fetch_bytes=fetch_bytes)

        # A background attempt must not replace staging, offer an unsigned GitHub
        # fallback, or continue fetching metadata after opt-out / shutdown.
        previous = self.snapshot()
        lock_path = self._updates_dir / ".updater.lock"
        if not self._startup_allowed() or any(is_reparse_or_symlink(p) for p in (lock_path, *lock_path.parents)):
            return previous

        def read_metadata(url: str) -> bytes:
            if not self._startup_allowed():
                raise UpdateError(UpdateBlockReason.CANCELLED, "Startup version check cancelled")
            return (fetch_bytes or _fetch_bounded_bytes)(url)

        try:
            with acquire_updater_lock(lock_path):
                if not self.should_auto_check():
                    return previous
                result = self._check_release(fetch_bytes=read_metadata, startup=True)
                if result.manifest is not None and self._startup_allowed():
                    return result
        except (OSError, TypeError, ValueError, OverflowError, UpdateError):
            # Inaccessible storage, another updater or a malformed response: no alert.
            pass
        with self._lock:
            self._snapshot = previous
            self._latest_release_assets = {}
        return previous

    def _check_release(
        self, *, fetch_bytes: Callable[[str], bytes] | None, startup: bool = False,
    ) -> UpdateCheckSnapshot:
        env = self._environment()
        st = UpdaterPersistentState.load(self._state_path)
        st.last_check_at = time.time()
        if startup:
            # Persist before the first request. An offline restart must not create
            # another attempt, and a failed reservation must not contact GitHub.
            st.save(self._state_path)

        reported = ""
        with self._lock:
            # A new check invalidates stale staging authority; the helper still independently verifies.
            self._latest_release_assets = {}
            self._staged = None
            self._snapshot = UpdateCheckSnapshot(
                state=UpdateState.CHECKING, current_version=self._current_version,
                install_type=env.install_type, block_reason=self.evaluate_block_reason(env),
            )
        try:
            release = fetch_latest_release_info(fetch_bytes=fetch_bytes)
            if len(release.tag_name) > 64:
                raise UpdateError(UpdateBlockReason.SIGNATURE_INVALID, "Stable release tag exceeds length bound")
            public_version = parse_semver(release.tag_name.removeprefix("v"))
            reported = public_version.raw
            if not self._policy.auto_install_permitted():
                # Informational only: never fetch an unsigned manifest or cache install authority.
                st.save(self._state_path)
                with self._lock:
                    self._snapshot = UpdateCheckSnapshot(
                        state=UpdateState.MANUAL_AVAILABLE if public_version > parse_semver(self._current_version) else UpdateState.IDLE,
                        current_version=self._current_version, reported_version=reported,
                        install_type=env.install_type, block_reason=self._policy.block_reason(),
                    )
                return self._snapshot
            assets, manifest = self._fetch_verified_release_manifest(
                release=release,
                highest_seen_version=st.highest_seen_version,
                fetch_bytes=fetch_bytes,
            )
            st.last_known_version = manifest.version
            st.last_changelog = manifest.changelog
            st.save(self._state_path)

            newer = parse_semver(manifest.version) > parse_semver(self._current_version)
            reason = self.evaluate_block_reason(env)
            with self._lock:
                self._latest_release_assets = assets
                self._snapshot = UpdateCheckSnapshot(
                    state=UpdateState.AVAILABLE if newer else UpdateState.IDLE,
                    current_version=self._current_version,
                    latest_version=manifest.version,
                    reported_version=reported,
                    changelog=manifest.changelog,
                    install_type=env.install_type,
                    block_reason=reason,
                    manifest=manifest,
                )
            return self._snapshot
        except UpdateError as exc:
            st.save(self._state_path)
            if reported and exc.code in {
                UpdateBlockReason.SIGNATURE_INVALID,
                UpdateBlockReason.MANIFEST_EXPIRED,
                UpdateBlockReason.NETWORK_POLICY,
            }:
                informational_state = (
                    UpdateState.MANUAL_AVAILABLE
                    if parse_semver(reported) > parse_semver(self._current_version)
                    else UpdateState.IDLE
                )
                detail = (
                    "Signed update manifest has expired; manual installation required"
                    if exc.code == UpdateBlockReason.MANIFEST_EXPIRED
                    else "Release metadata is not trusted; manual installation only"
                )
                with self._lock:
                    self._snapshot = UpdateCheckSnapshot(
                        state=informational_state,
                        current_version=self._current_version,
                        reported_version=reported,
                        install_type=env.install_type,
                        block_reason=exc.code,
                        block_detail=detail,
                    )
                return self._snapshot
            blocked_codes = {
                UpdateBlockReason.MISSING_TRUST_ROOTS,
                UpdateBlockReason.KEY_REVOKED,
                UpdateBlockReason.KEY_EXPIRED,
                UpdateBlockReason.DOWNGRADE_BLOCKED,
            }
            with self._lock:
                self._snapshot = UpdateCheckSnapshot(
                    state=UpdateState.BLOCKED if exc.code in blocked_codes else UpdateState.FAILED,
                    current_version=self._current_version,
                    install_type=env.install_type,
                    block_reason=exc.code,
                    block_detail=str(exc),
                    reported_version=reported,
                )
            return self._snapshot

    def _stage_verified_asset(
        self,
        dl_path: Path,
        asset: Any,
        manifest: Any,
        env: Any,
    ) -> tuple[Path, dict[str, str] | str]:
        if env.install_type != "installed":
            staged = self._updates_dir / "staged" / manifest.version
            return staged, extract_verified_portable_zip(dl_path, staged)
        if self._policy.require_authenticode_for_installer or asset.authenticode_required:
            thumbs = self._policy.allowed_thumbprints
            if not thumbs:
                raise UpdateError(UpdateBlockReason.NO_AUTHENTICODE_POLICY, "Pinned publisher certificate required")
            auth = verify_windows_authenticode(dl_path, allowed_thumbprints=thumbs)
            if not auth.verified:
                dl_path.unlink(missing_ok=True)
                raise UpdateError(UpdateBlockReason.AUTHENTICODE_FAILED, auth.reason)
        return dl_path, str(asset.sha256)

    def download_and_stage(
        self,
        *,
        on_progress: Callable[[int, int], None] | None = None,
        open_url: Callable[..., Any] | None = None,
        fetch_bytes: Callable[[str], bytes] | None = None,
    ) -> UpdateCheckSnapshot:
        """Download matching verified asset for install_type and stage securely without touching install dir."""
        snap = self.snapshot()
        manifest = snap.manifest
        env = self._environment()
        if manifest is None:
            raise UpdateError(UpdateBlockReason.SIGNATURE_INVALID, "No verified manifest available to stage")
        if env.install_type == "dev":
            raise UpdateError(UpdateBlockReason.DEV_MODE, "Staging blocked in development workspace mode")

        if not self.can_prepare_update(snap):
            reason = self.evaluate_block_reason(env)
            raise UpdateError(reason if reason != UpdateBlockReason.OK else UpdateBlockReason.SIGNATURE_INVALID,
                              "Update staging is not permitted")
        self._cancel_event.clear()
        if env.install_type == "installed" and (
            not env.has_rollback_contract or self._policy.require_signed_portable_source
        ):
            prepare_installed_rollback(
                self._updates_dir / "rollback", current_version=self._current_version,
                policy=self._policy, cancel_event=self._cancel_event,
                fetch_bytes=fetch_bytes, open_url=open_url, on_progress=on_progress,
            )
            env = self._environment()
            reason = self.evaluate_block_reason(env)
            if reason != UpdateBlockReason.OK:
                raise UpdateError(reason, "Update remains blocked after rollback preparation")

        if env.install_type == "portable" and self._policy.require_signed_portable_source:
            prepare_portable_rollback(
                self._updates_dir / "rollback" / "portable", env.install_dir,
                current_version=self._current_version, policy=self._policy,
                cancel_event=self._cancel_event, fetch_bytes=fetch_bytes,
                open_url=open_url, on_progress=on_progress,
            )
            reason = self.evaluate_block_reason()
            if reason != UpdateBlockReason.OK:
                raise UpdateError(reason, "Update remains blocked after source verification")

        asset = manifest.installer if env.install_type == "installed" else manifest.portable
        asset_url = self._latest_release_assets.get(asset.name, "")
        if not asset_url:
            raise UpdateError(UpdateBlockReason.NETWORK_POLICY, f"Release asset missing: {asset.name}")
        target_portable_url = ""
        need_target_portable = env.install_type == "installed" and self._policy.require_signed_portable_source
        if need_target_portable:
            target_portable_url = self._latest_release_assets.get(manifest.portable.name, "")
            if not target_portable_url:
                raise UpdateError(UpdateBlockReason.NETWORK_POLICY, f"Release asset missing: {manifest.portable.name}")

        self._updates_dir.mkdir(parents=True, exist_ok=True)
        get_platform().restrict_path_acl(self._updates_dir, is_dir=True)
        required_bytes = asset.size * 2 + (manifest.portable.size if need_target_portable else 0)
        ensure_disk_headroom(self._updates_dir, required_bytes)

        dl_path = self._updates_dir / "downloads" / asset.name
        download_verified_asset(
            asset_url,
            dl_path,
            expected_sha256=asset.sha256,
            expected_size=asset.size,
            cancel_event=self._cancel_event,
            on_progress=on_progress,
            open_url=open_url,
        )
        if need_target_portable:
            target_portable_path = self._updates_dir / "downloads" / manifest.portable.name
            download_verified_asset(
                target_portable_url,
                target_portable_path,
                expected_sha256=manifest.portable.sha256,
                expected_size=manifest.portable.size,
                cancel_event=self._cancel_event,
                on_progress=on_progress,
                open_url=open_url,
            )
            try:
                verify_portable_zip_and_compute_map(
                    target_portable_path,
                    expected_sha256=manifest.portable.sha256,
                    expected_size=manifest.portable.size,
                )
            except Exception:
                target_portable_path.unlink(missing_ok=True)
                raise

        staged, expected = self._stage_verified_asset(dl_path, asset, manifest, env)
        reason = self.evaluate_block_reason(env)
        with self._lock:
            self._staged = _StagedArtifact(
                manifest=manifest,
                install_type=env.install_type,
                staged_path=staged,
                expected_hashes=expected,
                installer_url=asset_url,
            )
            self._snapshot = UpdateCheckSnapshot(
                state=UpdateState.READY_TO_INSTALL if reason == UpdateBlockReason.OK else UpdateState.STAGED,
                current_version=self._current_version,
                latest_version=manifest.version,
                changelog=manifest.changelog,
                install_type=env.install_type,
                block_reason=reason,
                progress_done=asset.size,
                progress_total=asset.size,
                manifest=manifest,
                staged_path=str(staged),
                expected_hashes=expected,
            )
            return self._snapshot

    def launch_staged_install_handoff(self, *, restart_gui: bool = True) -> bool:
        """Spawn out-of-tree helper process in `%APPDATA%/MCPApp/updates/helper_run/<tx_id>` with RunAsInvoker."""
        with self._lock:
            staged = self._staged
        if staged is None:
            return False
        env_info = self._environment()
        block = self.evaluate_block_reason(env_info)
        if block != UpdateBlockReason.OK:
            return False

        helper_root = self._updates_dir / "helper_run"
        if any(is_reparse_or_symlink(p) for p in (self._updates_dir, *self._updates_dir.parents, helper_root)):
            raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Unsafe updates/helper_run directory")
        recovery_required = (
            env_info.install_type in {"installed", "portable"}
            and self._policy.require_signed_portable_source
        )
        lock_path = self._updates_dir / ".updater.lock"
        if is_reparse_or_symlink(lock_path):
            raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Unsafe updater lock path")
        try:
            lock_cm = acquire_updater_lock(lock_path)
            lock_cm.__enter__()
        except UpdateError:
            return False

        try:
            st, early_blocked = _load_strict_boot_state(self._state_path)
            if early_blocked is not None or (st is not None and st.active_transaction is not None):
                return False
            consumed = set(st.consumed_handoff_ids) if st else set()
            if has_live_pending_handoff(self._updates_dir, consumed_ids=consumed):
                return False

            if env_info.install_type == "portable" and self._policy.require_signed_portable_source:
                verify_portable_source(
                    self._updates_dir / "rollback" / "portable", env_info.install_dir,
                    expected_version=self._current_version, policy=self._policy,
                )
            elif env_info.install_type == "installed" and self._policy.require_signed_portable_source:
                verify_installed_runtime_files(
                    self._updates_dir / "rollback", env_info.install_dir,
                    expected_version=self._current_version, policy=self._policy,
                )

            tx_id = uuid.uuid4().hex[:12]
            self._updates_dir.mkdir(parents=True, exist_ok=True)
            helper_root.mkdir(parents=True, exist_ok=True)
            adapter = get_platform()
            updates_acl_ok = adapter.restrict_path_acl(self._updates_dir, is_dir=True)
            root_acl_ok = adapter.restrict_path_acl(helper_root, is_dir=True)
            if any(is_reparse_or_symlink(p) for p in (self._updates_dir, *self._updates_dir.parents, helper_root)):
                raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Unsafe updates/helper_run directory")
            if recovery_required and not (updates_acl_ok and root_acl_ok):
                raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Cannot protect updates/helper_run directory")
            cleanup_stale_helper_runs(self._updates_dir, consumed_ids=consumed)

            helper_dir = helper_root / tx_id
            helper_dir.mkdir(parents=True, exist_ok=False)
            helper_acl_ok = adapter.restrict_path_acl(helper_dir, is_dir=True)
            if recovery_required and not helper_acl_ok:
                shutil.rmtree(helper_dir, ignore_errors=True)
                raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Cannot protect out-of-tree recovery helper directory")

            # Keep a complete, signed, out-of-tree runtime so recovery still launches if the
            # Portable install directory is absent after power loss during the directory swap.
            helper_exe = Path(sys.executable)
            recovery_registered = False
            if recovery_required:
                runtime_dir = helper_dir / "runtime"
                try:
                    if env_info.install_type == "portable":
                        shutil.copytree(env_info.install_dir, runtime_dir)
                        verify_portable_source(
                            self._updates_dir / "rollback" / "portable", runtime_dir,
                            expected_version=self._current_version, policy=self._policy,
                        )
                    else:
                        runtime_dir.mkdir()
                        shutil.copy2(env_info.install_dir / f"{APP_ID}.exe", runtime_dir / f"{APP_ID}.exe")
                        shutil.copytree(env_info.install_dir / "_internal", runtime_dir / "_internal")
                        verify_portable_runtime_subset(
                            self._updates_dir / "rollback", runtime_dir,
                            expected_version=self._current_version, policy=self._policy,
                        )
                    if not get_platform().restrict_path_acl(runtime_dir, is_dir=True):
                        raise UpdateError(UpdateBlockReason.NO_ROLLBACK_CONTRACT, "Cannot protect copied recovery runtime")
                except Exception:
                    shutil.rmtree(helper_dir, ignore_errors=True)
                    raise
                helper_exe = runtime_dir / f"{APP_ID}.exe"
            elif env_info.install_dir.exists() and (env_info.install_dir / "MCPApp.exe").is_file():
                shutil.copy2(env_info.install_dir / "MCPApp.exe", helper_dir / "MCPApp.exe")
                internal_src = env_info.install_dir / "_internal"
                if internal_src.is_dir():
                    shutil.copytree(internal_src, helper_dir / "_internal", dirs_exist_ok=True)
                helper_exe = helper_dir / "MCPApp.exe"

            token = secrets.token_urlsafe(32)
            parent_id = adapter.capture_process_identity(os.getpid())
            if parent_id is None:
                shutil.rmtree(helper_dir, ignore_errors=True)
                return False
            plan_path = helper_dir / "plan.json"
            plan = {
                "tx_id": tx_id,
                "install_type": staged.install_type,
                "install_dir": str(env_info.install_dir),
                "target_version": staged.manifest.version,
                "expected_token": token,
                "issued_at": time.time(),
                "parent_identity": {
                    "pid": parent_id.pid,
                    "create_time": parent_id.create_time,
                    "executable": parent_id.executable,
                    "captured_at": parent_id.captured_at,
                },
                "restart_gui": restart_gui,
            }
            proc_env = dict(os.environ)
            proc_env["__COMPAT_LAYER"] = "RunAsInvoker"
            proc_env["MCP_UPDATER_HANDOFF_TOKEN"] = token
            flags = adapter.subprocess_creation_flags(detached=True, hide_console=True, breakaway_from_job=True)
            try:
                atomic_write_json(plan_path, plan, restrict_acl=True)
                if recovery_required:
                    register_recovery_helper(helper_exe, self._updates_dir)
                    recovery_registered = True
                subprocess.Popen(
                    [str(helper_exe), "--apply-update", "--plan", str(plan_path)],
                    cwd=str(helper_dir),
                    env=proc_env,
                    creationflags=flags,
                    close_fds=True,
                )
            except Exception:
                plan_path.unlink(missing_ok=True)
                if recovery_registered:
                    clear_recovery_helper()
                shutil.rmtree(helper_dir, ignore_errors=True)
                raise
            return True
        finally:
            lock_cm.__exit__(None, None, None)
