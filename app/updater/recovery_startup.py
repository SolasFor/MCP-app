"""Temporary per-user recovery launcher for interrupted Installed/Portable updates."""
from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from app import APP_ID
from app.platform import get_platform
from app.updater.staging import is_reparse_or_symlink

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE_NAME = f"{APP_ID}UpdaterRecovery"
_LIVE_HANDOFF_TTL_S = 150.0


def register_recovery_helper(helper_exe: Path, updates_root: Path) -> None:
    """Register the already verified out-of-tree helper before Installed/Portable update handoff."""
    if sys.platform != "win32":
        raise OSError("Portable crash recovery launcher is Windows-only")
    if any(is_reparse_or_symlink(item) for item in (updates_root, *updates_root.parents)):
        raise OSError("Recovery updates root contains a symlink or reparse point")
    root = Path(os.path.realpath(updates_root / "helper_run"))
    exe = Path(helper_exe).resolve(strict=True)
    if not exe.is_file() or not exe.name.lower().endswith(".exe"):
        raise OSError("Recovery helper executable is missing")
    if any(is_reparse_or_symlink(item) for item in (root, exe, *exe.parents)):
        raise OSError("Recovery helper path contains a symlink or reparse point")
    if not exe.is_relative_to(root):
        raise OSError("Recovery helper must remain outside the install directory under helper_run")
    import winreg

    command = subprocess.list2cmdline([str(exe), "--recover-update"])
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, VALUE_NAME, 0, winreg.REG_SZ, command)


def clear_recovery_helper() -> None:
    """Remove the temporary recovery launcher; the normal application autostart is untouched."""
    if sys.platform != "win32":
        return
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            try:
                winreg.DeleteValue(key, VALUE_NAME)
            except FileNotFoundError:
                pass
    except OSError:
        # Cleanup is best-effort; the recovery CLI itself remains fail-closed.
        pass


def _is_live_pending_handoff_dir(
    child: Path,
    *,
    consumed_ids: set[str] | frozenset[str] = frozenset(),
    now: float | None = None,
) -> bool:
    """Return True only for a fresh, unconsumed `helper_run/<tx_id>` directory with a valid `plan.json`."""
    if not child.is_dir() or is_reparse_or_symlink(child):
        return False
    plan_path = child / "plan.json"
    if not plan_path.is_file() or is_reparse_or_symlink(plan_path):
        return False
    try:
        raw = json.loads(plan_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(raw, dict):
        return False
    tx_id = raw.get("tx_id")
    issued_at = raw.get("issued_at")
    if not isinstance(tx_id, str) or tx_id != child.name or tx_id in consumed_ids:
        return False
    if isinstance(issued_at, bool) or not isinstance(issued_at, (int, float)) or not math.isfinite(float(issued_at)):
        return False
    cur = time.time() if now is None else now
    return (cur - _LIVE_HANDOFF_TTL_S) <= float(issued_at) <= (cur + 5.0)


def has_live_pending_handoff(
    updates_root: Path,
    *,
    consumed_ids: set[str] | frozenset[str] = frozenset(),
    ignore_tx_id: str = "",
) -> bool:
    """Return True if a freshly registered, unconsumed out-of-tree handoff awaits startup."""
    helper_root = updates_root / "helper_run"
    if not helper_root.is_dir() or is_reparse_or_symlink(updates_root) or is_reparse_or_symlink(helper_root):
        return False
    try:
        entries = list(helper_root.iterdir())
    except OSError:
        return False
    for child in entries:
        if ignore_tx_id and child.name == ignore_tx_id:
            continue
        if _is_live_pending_handoff_dir(child, consumed_ids=consumed_ids):
            return True
    return False


def cleanup_stale_helper_runs(
    updates_root: Path,
    *,
    active_tx_id: str = "",
    consumed_ids: set[str] | frozenset[str] = frozenset(),
) -> int:
    """Best-effort cleanup of finished out-of-tree helper directories under `updates/helper_run`."""
    helper_root = updates_root / "helper_run"
    if not helper_root.is_dir() or is_reparse_or_symlink(updates_root) or is_reparse_or_symlink(helper_root):
        return 0
    current_exe = Path(os.path.realpath(sys.executable)) if sys.executable else None
    removed = 0
    try:
        entries = list(helper_root.iterdir())
    except OSError:
        return 0
    for child in entries:
        if is_reparse_or_symlink(child):
            continue
        if active_tx_id and child.name == active_tx_id:
            continue
        if _is_live_pending_handoff_dir(child, consumed_ids=consumed_ids):
            continue
        if current_exe is not None:
            try:
                if current_exe.is_relative_to(Path(os.path.realpath(child))):
                    continue
            except OSError:
                continue
        try:
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
                if not child.exists():
                    removed += 1
            else:
                child.unlink(missing_ok=True)
                removed += 1
        except OSError:
            continue
    return removed


def cleanup_stale_helper_runs_under_lock(
    updates_root: Path,
    *,
    clear_run_entry: bool = False,
    active_tx_id: str = "",
    ignore_tx_id: str = "",
) -> int:
    """Acquire `.updater.lock` non-blocking before cleaning stale `helper_run` dirs and `HKCU Run`."""
    from app.updater.helper import _load_strict_boot_state, acquire_updater_lock
    from app.updater.models import UpdateError, UpdateState

    lock_path = updates_root / ".updater.lock"
    if is_reparse_or_symlink(updates_root) or is_reparse_or_symlink(lock_path):
        return 0
    try:
        with acquire_updater_lock(lock_path):
            st, early_blocked = _load_strict_boot_state(updates_root / "state.json")
            if early_blocked is not None:
                return 0
            consumed = set(st.consumed_handoff_ids) if st else set()
            effective_active_tx = active_tx_id or (
                st.active_transaction.tx_id if st and st.active_transaction is not None else ""
            )
            removed = cleanup_stale_helper_runs(
                updates_root,
                active_tx_id=effective_active_tx,
                consumed_ids=consumed,
            )
            if clear_run_entry:
                has_active = st is not None and st.active_transaction is not None and st.active_transaction.state not in (
                    UpdateState.COMMITTED,
                    UpdateState.ROLLED_BACK,
                    UpdateState.FAILED,
                    UpdateState.BLOCKED,
                )
                if not has_active and not has_live_pending_handoff(
                    updates_root,
                    consumed_ids=consumed,
                    ignore_tx_id=ignore_tx_id,
                ):
                    clear_recovery_helper()
            return removed
    except UpdateError:
        return 0


def _extract_autostart_exe(command: str) -> str:
    text = command.strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 1:
            return text[1:end]
    return text.split(None, 1)[0]


def launch_recovered_app_if_autostart(install_dir: Path) -> bool:
    """Resume the user's normal minimized startup only when app autostart was already enabled."""
    from app.core import autostart

    if not autostart.is_enabled():
        return False
    root = Path(install_dir).resolve(strict=True)
    exe = (root / f"{APP_ID}.exe").resolve(strict=True)
    if (not exe.is_file() or not exe.is_relative_to(root)
            or any(is_reparse_or_symlink(item) for item in (root, exe, *exe.parents))):
        return False
    configured = autostart._read()
    if configured:
        configured_exe = _extract_autostart_exe(configured)
        if not configured_exe:
            return False
        if os.path.normcase(os.path.realpath(configured_exe)) != os.path.normcase(str(exe)):
            return False
    env = dict(os.environ)
    env["__COMPAT_LAYER"] = "RunAsInvoker"
    try:
        subprocess.Popen(
            [str(exe), "--minimized"], cwd=str(root), env=env,
            creationflags=get_platform().subprocess_creation_flags(detached=True, hide_console=True),
        )
    except OSError:
        return False
    return True
