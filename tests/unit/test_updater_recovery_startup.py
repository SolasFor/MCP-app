from __future__ import annotations

import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from app.updater.recovery_startup import (
    VALUE_NAME,
    cleanup_stale_helper_runs,
    cleanup_stale_helper_runs_under_lock,
    clear_recovery_helper,
    launch_recovered_app_if_autostart,
    register_recovery_helper,
)
from app import __version__
from app.updater.helper import (
    _clear_recovery_if_no_active_tx,
    acquire_updater_lock,
    run_apply_update_cli,
    run_recover_update_cli,
    try_handoff_to_out_of_tree_recovery,
)
from app.updater.models import (
    ManifestAsset,
    UpdateError,
    UpdateManifest,
    UpdateState,
    UpdateTransaction,
    UpdaterPersistentState,
)


class _Registry:
    HKEY_CURRENT_USER = object()
    KEY_SET_VALUE = 2
    REG_SZ = 1

    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    class _Key:
        def __init__(self, owner: "_Registry") -> None:
            self.owner = owner

        def __enter__(self) -> "_Registry._Key":
            return self

        def __exit__(self, *_args: object) -> None:
            return None

    def CreateKeyEx(self, *_args: object) -> "_Registry._Key":
        return self._Key(self)

    def OpenKey(self, *_args: object) -> "_Registry._Key":
        return self._Key(self)

    def SetValueEx(self, _key: object, name: str, _reserved: int, _kind: int, value: str) -> None:
        self.values[name] = value

    def DeleteValue(self, _key: object, name: str) -> None:
        self.values.pop(name, None)


class RecoveryStartupTests(unittest.TestCase):
    def test_register_and_clear_temporary_recovery_run_value(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            updates = Path(tmp) / "updates"
            helper_root = updates / "helper_run" / "tx-123" / "runtime"
            helper_root.mkdir(parents=True)
            exe = helper_root / "MCPApp.exe"
            exe.write_bytes(b"verified-fixture")
            registry = _Registry()
            with patch("app.updater.recovery_startup.sys", Mock(wraps=sys, platform="win32", executable=sys.executable)), patch.dict(
                sys.modules, {"winreg": registry},
            ):
                register_recovery_helper(exe, updates)
                self.assertIn(VALUE_NAME, registry.values)
                command = registry.values[VALUE_NAME]
                self.assertIn("--recover-update", command)
                self.assertEqual(command, subprocess.list2cmdline([str(exe.resolve()), "--recover-update"]))
                clear_recovery_helper()
                self.assertNotIn(VALUE_NAME, registry.values)

    def test_register_rejects_helper_outside_protected_helper_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            updates = root / "updates"
            helper = root / "attacker.exe"
            helper.write_bytes(b"not a helper")
            with patch("app.updater.recovery_startup.sys", Mock(wraps=sys, platform="win32", executable=sys.executable)):
                with self.assertRaises(OSError):
                    register_recovery_helper(helper, updates)

    def test_out_of_tree_recovery_cli_handles_missing_install_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_root = root / "MCPApp"
            updates = data_root / "updates"
            runtime = updates / "helper_run" / "tx-123" / "runtime"
            runtime.mkdir(parents=True)
            helper_exe = runtime / "MCPApp.exe"
            helper_exe.write_bytes(b"verified-runtime")
            install_dir = root / "PortableApp"
            tx = UpdateTransaction(
                tx_id="tx-123", state=UpdateState.ROLLING_BACK, install_type="portable",
                source_version=__version__, target_version="99.0.0",
                install_dir=str(install_dir), backup_dir=str(root / ".PortableApp-old-tx-123"),
            )
            state = UpdaterPersistentState(active_transaction=tx)
            registry = _Registry()
            with patch("app.paths.user_data_dir", return_value=data_root), patch.object(
                sys, "frozen", True, create=True,
            ), patch.object(sys, "executable", str(helper_exe)), patch.dict(
                sys.modules, {"winreg": registry},
            ), patch("app.updater.recovery_startup.sys", Mock(wraps=sys, platform="win32", executable=sys.executable)), patch(
                "app.updater.helper._load_strict_boot_state", return_value=(state, None),
            ), patch("app.updater.helper.verify_portable_source") as verify, patch(
                "app.updater.helper.recover_interrupted_update_on_boot",
                return_value=UpdateTransaction(
                    tx_id="tx-123", state=UpdateState.ROLLED_BACK, install_type="portable",
                    source_version=__version__, target_version="99.0.0", install_dir=str(install_dir),
                ),
            ) as recover, patch("app.updater.recovery_startup.launch_recovered_app_if_autostart") as restart:
                self.assertEqual(run_recover_update_cli(), 0)
                restart.assert_called_once_with(install_dir)
                verify.assert_called_once()
                self.assertEqual(verify.call_args.args[1], runtime.resolve())
                recover.assert_called_once()
                self.assertEqual(recover.call_args.kwargs["install_dir"], install_dir)
                self.assertNotIn(VALUE_NAME, registry.values)

    def test_out_of_tree_recovery_cli_verifies_installed_runtime_subset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_root = root / "MCPApp"
            updates = data_root / "updates"
            runtime = updates / "helper_run" / "tx-456" / "runtime"
            runtime.mkdir(parents=True)
            helper_exe = runtime / "MCPApp.exe"
            helper_exe.write_bytes(b"verified-installed-runtime")
            install_dir = root / "ProgramFiles" / "MCPApp"
            tx = UpdateTransaction(
                tx_id="tx-456", state=UpdateState.ROLLING_BACK, install_type="installed",
                source_version=__version__, target_version="99.0.0",
                install_dir=str(install_dir),
            )
            state = UpdaterPersistentState(active_transaction=tx)
            registry = _Registry()
            with patch("app.paths.user_data_dir", return_value=data_root), patch.object(
                sys, "frozen", True, create=True,
            ), patch.object(sys, "executable", str(helper_exe)), patch.dict(
                sys.modules, {"winreg": registry},
            ), patch("app.updater.recovery_startup.sys", Mock(wraps=sys, platform="win32", executable=sys.executable)), patch(
                "app.updater.helper._load_strict_boot_state", return_value=(state, None),
            ), patch("app.updater.helper.verify_portable_runtime_subset") as verify, patch(
                "app.updater.helper.recover_interrupted_update_on_boot",
                return_value=UpdateTransaction(
                    tx_id="tx-456", state=UpdateState.ROLLED_BACK, install_type="installed",
                    source_version=__version__, target_version="99.0.0", install_dir=str(install_dir),
                ),
            ) as recover, patch("app.updater.recovery_startup.launch_recovered_app_if_autostart") as restart:
                self.assertEqual(run_recover_update_cli(), 0)
                restart.assert_called_once_with(install_dir)
                verify.assert_called_once()
                self.assertEqual(verify.call_args.args[1], runtime.resolve())
                self.assertEqual(verify.call_args.args[0], updates / "rollback")
                recover.assert_called_once()
                self.assertEqual(recover.call_args.kwargs["install_dir"], install_dir)
                self.assertNotIn(VALUE_NAME, registry.values)

    def test_recovered_gui_restarts_only_when_normal_autostart_is_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            install_dir = Path(tmp) / "MCPApp"
            install_dir.mkdir()
            exe = install_dir / "MCPApp.exe"
            exe.write_bytes(b"verified-app")
            adapter = Mock()
            adapter.subprocess_creation_flags.return_value = 0
            with patch("app.core.autostart.is_enabled", return_value=True), patch(
                "app.core.autostart._read", return_value=None,
            ), patch(
                "app.updater.recovery_startup.get_platform", return_value=adapter,
            ), patch("app.updater.recovery_startup.subprocess.Popen") as launch:
                self.assertTrue(launch_recovered_app_if_autostart(install_dir))
                args = launch.call_args.args[0]
                self.assertEqual(args, [str(exe.resolve()), "--minimized"])
                launch.assert_called_once()
            # Mismatched autostart path targeting a different install dir must not launch recovered dir.
            with patch("app.core.autostart.is_enabled", return_value=True), patch(
                "app.core.autostart._read", return_value=r'"C:\OtherInstall\MCPApp.exe" --minimized',
            ), patch("app.updater.recovery_startup.subprocess.Popen") as launch:
                self.assertFalse(launch_recovered_app_if_autostart(install_dir))
                launch.assert_not_called()
            with patch("app.core.autostart.is_enabled", return_value=False), patch(
                "app.updater.recovery_startup.subprocess.Popen",
            ) as launch:
                self.assertFalse(launch_recovered_app_if_autostart(install_dir))
                launch.assert_not_called()

    def test_recovery_cli_preserves_run_entry_when_updater_lock_is_held(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_root = root / "MCPApp"
            updates = data_root / "updates"
            runtime = updates / "helper_run" / "tx-lock" / "runtime"
            runtime.mkdir(parents=True)
            helper_exe = runtime / "MCPApp.exe"
            helper_exe.write_bytes(b"verified-runtime")
            registry = _Registry()
            registry.values[VALUE_NAME] = f'"{helper_exe}" --recover-update'
            with patch("app.paths.user_data_dir", return_value=data_root), patch.object(
                sys, "frozen", True, create=True,
            ), patch.object(sys, "executable", str(helper_exe)), patch.dict(
                sys.modules, {"winreg": registry},
            ), patch("app.updater.recovery_startup.sys", Mock(wraps=sys, platform="win32", executable=sys.executable)), patch(
                "app.updater.helper.acquire_updater_lock",
                side_effect=UpdateError("active_tasks", "locked"),
            ):
                self.assertEqual(run_recover_update_cli(), 5)
                self.assertIn(VALUE_NAME, registry.values)

    def test_cleanup_stale_helper_runs_and_early_apply_abort_clears_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            updates = root / "MCPApp" / "updates"
            old_dir = updates / "helper_run" / "old-tx"
            active_dir = updates / "helper_run" / "cur-tx"
            old_dir.mkdir(parents=True)
            active_dir.mkdir(parents=True)
            (old_dir / "plan.json").write_text("{}", encoding="utf-8")
            (active_dir / "plan.json").write_text("{}", encoding="utf-8")
            removed = cleanup_stale_helper_runs(updates, active_tx_id="cur-tx")
            self.assertEqual(removed, 1)
            self.assertFalse(old_dir.exists())
            self.assertTrue(active_dir.exists())

            registry = _Registry()
            registry.values[VALUE_NAME] = "stale-entry"
            with patch.dict(sys.modules, {"winreg": registry}), patch(
                "app.updater.recovery_startup.sys", Mock(wraps=sys, platform="win32", executable=sys.executable),
            ):
                rc = run_apply_update_cli(
                    ["--plan", str(root / "outside.json")],
                    _policy_override=Mock(auto_install_permitted=Mock(return_value=True)),
                    _data_dir_override=root / "MCPApp",
                )
                self.assertEqual(rc, 2)
                self.assertNotIn(VALUE_NAME, registry.values)

    def test_boot_recovery_in_gui_blocks_failed_or_blocked_tx_and_allows_preswap_failed(self) -> None:
        from app.gui import _run_boot_update_recovery

        with tempfile.TemporaryDirectory() as tmp:
            data_root = Path(tmp)
            lm = Mock()
            with patch.object(sys, "frozen", True, create=True), patch(
                "app.updater.helper.try_handoff_to_out_of_tree_recovery", return_value=False,
            ), patch("app.updater.recovery_startup.clear_recovery_helper"):
                with patch(
                    "app.updater.helper.recover_interrupted_update_on_boot",
                    return_value=UpdateTransaction(
                        tx_id="tx-blocked", state=UpdateState.BLOCKED, install_type="portable",
                        source_version="1.2.1", target_version="1.2.2", install_dir=tmp,
                        error="signature invalid",
                    ),
                ):
                    self.assertFalse(_run_boot_update_recovery(data_root, lm, minimized=True))

                with patch(
                    "app.updater.helper.recover_interrupted_update_on_boot",
                    return_value=UpdateTransaction(
                        tx_id="tx-failed-swap", state=UpdateState.FAILED, install_type="portable",
                        source_version="1.2.1", target_version="1.2.2", install_dir=tmp,
                        error="rollback failed",
                    ),
                ):
                    self.assertFalse(_run_boot_update_recovery(data_root, lm, minimized=True))

                with patch(
                    "app.updater.helper.recover_interrupted_update_on_boot",
                    return_value=UpdateTransaction(
                        tx_id="tx-preswap", state=UpdateState.FAILED, install_type="portable",
                        source_version="1.2.1", target_version="1.2.2", install_dir=tmp,
                        error="Interrupted before file swap; no changes applied",
                    ),
                ):
                    self.assertTrue(_run_boot_update_recovery(data_root, lm, minimized=True))

    def test_register_is_windows_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            helper = root / "MCPApp.exe"
            helper.write_bytes(b"fixture")
            with patch("app.updater.recovery_startup.sys", Mock(wraps=sys, platform="linux", executable=sys.executable)):
                with self.assertRaises(OSError):
                    register_recovery_helper(helper, root)

    def test_try_handoff_does_not_spawn_duplicate_when_updater_lock_is_held(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            updates = root / "updates"
            install_dir = root / "PortableApp"
            updates.mkdir()
            install_dir.mkdir()
            with acquire_updater_lock(updates / ".updater.lock"), patch.object(
                sys, "frozen", True, create=True,
            ), patch("app.updater.helper.subprocess.Popen") as popen:
                self.assertTrue(try_handoff_to_out_of_tree_recovery(updates, install_dir))
                popen.assert_not_called()

    def test_cleanup_stale_helper_runs_under_lock_skips_when_locked_or_live_or_active(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            updates = root / "updates"
            stale_dir = updates / "helper_run" / "stale-tx"
            live_dir = updates / "helper_run" / "live-tx"
            stale_dir.mkdir(parents=True)
            live_dir.mkdir(parents=True)
            (stale_dir / "plan.json").write_text("{}", encoding="utf-8")
            (live_dir / "plan.json").write_text(
                f'{{"tx_id": "live-tx", "issued_at": {time.time()}}}',
                encoding="utf-8",
            )
            registry = _Registry()
            registry.values[VALUE_NAME] = "keep-me"
            with patch.dict(sys.modules, {"winreg": registry}), patch(
                "app.updater.recovery_startup.sys", Mock(wraps=sys, platform="win32", executable=sys.executable),
            ):
                # Locked -> skip cleanup and keep Run entry.
                with acquire_updater_lock(updates / ".updater.lock"):
                    self.assertEqual(cleanup_stale_helper_runs_under_lock(updates, clear_run_entry=True), 0)
                self.assertTrue(stale_dir.exists())
                self.assertTrue(live_dir.exists())
                self.assertIn(VALUE_NAME, registry.values)

                # Unlocked with live unconsumed handoff -> removes stale_dir only and keeps live_dir + Run entry.
                self.assertEqual(cleanup_stale_helper_runs_under_lock(updates, clear_run_entry=True), 1)
                self.assertFalse(stale_dir.exists())
                self.assertTrue(live_dir.exists())
                self.assertIn(VALUE_NAME, registry.values)

                # Unlocked with no live handoff (plan burned) and active transaction -> keeps Run entry.
                (live_dir / "plan.json").unlink()
                UpdaterPersistentState(
                    active_transaction=UpdateTransaction(
                        tx_id="live-tx", state=UpdateState.INSTALLING, install_type="installed",
                        source_version="1.2.1", target_version="1.2.2", install_dir=str(root / "App"),
                    )
                ).save(updates / "state.json")
                self.assertEqual(cleanup_stale_helper_runs_under_lock(updates, clear_run_entry=True), 0)
                self.assertTrue(live_dir.exists())
                self.assertIn(VALUE_NAME, registry.values)

                # Once transaction reaches terminal state -> clears Run entry and removes finished helper dir.
                UpdaterPersistentState(
                    active_transaction=UpdateTransaction(
                        tx_id="live-tx", state=UpdateState.COMMITTED, install_type="installed",
                        source_version="1.2.1", target_version="1.2.2", install_dir=str(root / "App"),
                    )
                ).save(updates / "state.json")
                self.assertEqual(cleanup_stale_helper_runs_under_lock(updates, clear_run_entry=True), 0)
                # Empty active_tx_id parameter still protects active_transaction.tx_id until state clears;
                # clearing state allows full cleanup and Run entry removal.
                self.assertNotIn(VALUE_NAME, registry.values)
                UpdaterPersistentState().save(updates / "state.json")
                self.assertEqual(cleanup_stale_helper_runs_under_lock(updates, clear_run_entry=True), 1)
                self.assertFalse(live_dir.exists())

    def test_clear_recovery_if_no_active_tx_preserves_run_when_locked_or_live_handoff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            updates = root / "updates"
            live_dir = updates / "helper_run" / "live-tx"
            live_dir.mkdir(parents=True)
            (live_dir / "plan.json").write_text(
                f'{{"tx_id": "live-tx", "issued_at": {time.time()}}}',
                encoding="utf-8",
            )
            state_path = updates / "state.json"
            UpdaterPersistentState().save(state_path)
            registry = _Registry()
            registry.values[VALUE_NAME] = "keep-me"
            with patch.dict(sys.modules, {"winreg": registry}), patch(
                "app.updater.recovery_startup.sys", Mock(wraps=sys, platform="win32", executable=sys.executable),
            ):
                with acquire_updater_lock(updates / ".updater.lock"):
                    _clear_recovery_if_no_active_tx(state_path)
                self.assertIn(VALUE_NAME, registry.values)
                _clear_recovery_if_no_active_tx(state_path)
                self.assertIn(VALUE_NAME, registry.values)
                _clear_recovery_if_no_active_tx(state_path, ignore_tx_id="live-tx")
                self.assertNotIn(VALUE_NAME, registry.values)

    def test_launch_staged_install_handoff_refuses_when_locked_or_active_tx_exists(self) -> None:
        from app.config import Settings
        from app.updater.detector import InstallEnvironment
        from app.updater.manager import UpdateManager, _StagedArtifact
        from app.updater.models import UpdateBlockReason
        from app.updater.trust import TrustPolicy

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            install_dir = root / "PortableApp"
            install_dir.mkdir()
            (install_dir / "MCPApp.exe").write_bytes(b"APP")
            updates = data_dir / "updates"
            updates.mkdir(parents=True)
            env = InstallEnvironment(
                install_type="portable", install_dir=install_dir, exe_path=install_dir / "MCPApp.exe",
                uninstall_exe=None, writable=True, has_rollback_contract=True, rollback_installer=None,
            )
            mgr = UpdateManager(
                Settings(), data_dir,
                policy=TrustPolicy(require_authenticode_for_installer=False),
                current_version="1.2.1", environment=env,
            )
            manifest = UpdateManifest(
                schema_version=2, version="1.2.2", channel="stable",
                published_at="2026-12-01T00:00:00Z", min_supported_version="1.0.0",
                changelog="",
                installer=ManifestAsset("MCPApp-Setup-1.2.2.exe", "0" * 64, 10, False),
                portable=ManifestAsset("MCPApp-1.2.2-portable.zip", "0" * 64, 10, False),
                expires_at="2027-03-01T00:00:00Z",
            )
            mgr._staged = _StagedArtifact(
                manifest=manifest, install_type="portable", staged_path=updates / "staged" / "1.2.2",
                expected_hashes={"MCPApp.exe": "0" * 64},
            )
            with patch.object(mgr, "evaluate_block_reason", return_value=UpdateBlockReason.OK), patch(
                "app.updater.manager.subprocess.Popen",
            ) as popen:
                with acquire_updater_lock(updates / ".updater.lock"):
                    self.assertFalse(mgr.launch_staged_install_handoff())
                UpdaterPersistentState(
                    active_transaction=UpdateTransaction(
                        tx_id="tx-existing", state=UpdateState.SWAPPING, install_type="portable",
                        source_version="1.2.1", target_version="1.2.2", install_dir=str(install_dir),
                    )
                ).save(updates / "state.json")
                self.assertFalse(mgr.launch_staged_install_handoff())
                popen.assert_not_called()
