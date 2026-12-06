"""TDD reproduction and regression tests for N01 independent ChatGPT review follow-up."""
from __future__ import annotations

import errno
import json
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import paramiko
import psutil
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyHttpUrl
from PyQt6.QtWidgets import QApplication

from app.core.acl_recovery import diagnose_data_acls
from app.core.atomic_io import atomic_write_json, atomic_write_text
from app.core.secret_store import SecretStore
from app.platform.base import ProcessJobHandle
from backend.backup import BackupManager
from backend.extensions.runtime import ExtensionProcessHost
from backend.oauth_store import OAuthStore
from backend.remote.models import DeviceProfile
from backend.remote.ssh_client import SSHConnectionError, SSHConnectionManager
from backend.remote.store import DeviceStore


def _stat_attr(*, mode: int, size: int = 0, ino: int = 0, dev: int = 0) -> paramiko.SFTPAttributes:
    attr = paramiko.SFTPAttributes()
    attr.st_mode = mode
    attr.st_size = size
    attr.st_ino = ino  # type: ignore[attr-defined]
    attr.st_dev = dev  # type: ignore[attr-defined]
    return attr


class _MemSFTPHandle:
    def __init__(self, initial: bytes = b"", *, stat_attr: paramiko.SFTPAttributes | None = None) -> None:
        self._buf = bytearray(initial)
        self._stat_attr = stat_attr or _stat_attr(mode=0o100600, size=len(initial), ino=1001, dev=1)

    def __enter__(self) -> _MemSFTPHandle:
        return self

    def __exit__(self, *_a: object) -> None:
        return None

    def read(self, n: int = -1) -> bytes:
        return bytes(self._buf if n < 0 else self._buf[:n])

    def write(self, data: bytes) -> int:
        self._buf.extend(data)
        self._stat_attr.st_size = len(self._buf)
        return len(data)

    def stat(self) -> paramiko.SFTPAttributes:
        return self._stat_attr


class SftpReviewSecurityTests(unittest.TestCase):
    def _device(self) -> DeviceProfile:
        return DeviceProfile(
            device_id="srv1",
            name="srv1",
            host="10.0.0.10",
            allowed_sftp_roots=("/sandbox",),
            sftp_max_bytes=1024 * 64,
        )

    def test_sftp_upload_rejects_existing_target_symlink_and_dangling_target_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = SSHConnectionManager(DeviceStore(Path(tmp) / "devices.json"))
            dev = self._device()

            # Case 1: existing symlink at target pointing outside allowed_sftp_roots
            sftp = MagicMock()
            sftp.normalize.side_effect = lambda p: {
                "/sandbox": "/sandbox",
                "/sandbox/sym_out.txt": "/outside/secret.txt",
            }[p]
            sftp.lstat.return_value = _stat_attr(mode=0o120777, size=18)
            fake_cli = MagicMock()
            fake_cli.open_sftp.return_value = sftp
            with patch.object(mgr, "_open_client", return_value=fake_cli):
                with self.assertRaises(PermissionError):
                    mgr.sftp_upload(dev, "/sandbox/sym_out.txt", b"overwrite-pwn")
            sftp.open.assert_not_called()

            # Case 2: dangling target symlink (normalize raises ENOENT, lstat sees S_IFLNK)
            sftp2 = MagicMock()
            sftp2.normalize.side_effect = lambda p: (
                "/sandbox" if p == "/sandbox" else (_ for _ in ()).throw(FileNotFoundError(errno.ENOENT, "No such file"))
            )
            sftp2.lstat.return_value = _stat_attr(mode=0o120777, size=18)
            fake_cli2 = MagicMock()
            fake_cli2.open_sftp.return_value = sftp2
            with patch.object(mgr, "_open_client", return_value=fake_cli2):
                with self.assertRaises(PermissionError):
                    mgr.sftp_upload(dev, "/sandbox/dangling.txt", b"dangling-pwn")
            sftp2.open.assert_not_called()

    def test_sftp_upload_rejects_parent_symlink_escape_and_intermediate_dangling_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = SSHConnectionManager(DeviceStore(Path(tmp) / "devices.json"))
            dev = self._device()

            # Case 1: parent dir symlink escapes /sandbox
            sftp_escape = MagicMock()
            sftp_escape.normalize.side_effect = lambda p: "/outside" if p == "/sandbox/sym_dir" else p
            fake_cli = MagicMock()
            fake_cli.open_sftp.return_value = sftp_escape
            with patch.object(mgr, "_open_client", return_value=fake_cli):
                with self.assertRaises(PermissionError):
                    mgr.sftp_upload(dev, "/sandbox/sym_dir/new.txt", b"escape")
            sftp_escape.open.assert_not_called()

            # Case 2: intermediate dangling symlink dir (normalize raises ENOENT, lstat shows S_IFLNK)
            sftp_dang = MagicMock()

            def _norm_dang(p: str) -> str:
                if p == "/sandbox":
                    return "/sandbox"
                raise FileNotFoundError(errno.ENOENT, "No such file")

            sftp_dang.normalize.side_effect = _norm_dang
            sftp_dang.lstat.side_effect = lambda p: (
                _stat_attr(mode=0o120777)
                if p == "/sandbox/dang_dir"
                else (_ for _ in ()).throw(FileNotFoundError(errno.ENOENT, "No such file"))
            )
            fake_cli2 = MagicMock()
            fake_cli2.open_sftp.return_value = sftp_dang
            with patch.object(mgr, "_open_client", return_value=fake_cli2):
                with self.assertRaises(PermissionError):
                    mgr.sftp_upload(dev, "/sandbox/dang_dir/new.txt", b"escape")
            sftp_dang.open.assert_not_called()

    def test_sftp_canonical_fails_closed_on_permission_error_and_io_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = SSHConnectionManager(DeviceStore(Path(tmp) / "devices.json"))
            for err in (
                PermissionError(errno.EACCES, "Permission denied"),
                OSError(errno.EIO, "I/O error"),
            ):
                sftp = MagicMock()
                sftp.normalize.side_effect = lambda p, e=err: (
                    "/sandbox" if p == "/sandbox" else (_ for _ in ()).throw(e)
                )
                with self.assertRaises(PermissionError):
                    mgr._verify_sftp_canonical(
                        sftp, "/sandbox/locked/out.txt", ("/sandbox",), for_write=True
                    )

    def test_sftp_upload_new_and_overwrite_toctou_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = SSHConnectionManager(DeviceStore(Path(tmp) / "devices.json"))
            dev = self._device()

            # New file uses exclusive create ("xb") and rejects concurrent EEXIST race
            sftp_new = MagicMock()
            sftp_new.normalize.side_effect = lambda p: (
                "/sandbox" if p == "/sandbox" else (_ for _ in ()).throw(FileNotFoundError(errno.ENOENT, "No such file"))
            )
            sftp_new.lstat.side_effect = FileNotFoundError(errno.ENOENT, "No such file")
            sftp_new.open.side_effect = OSError(errno.EEXIST, "File exists")
            cli_new = MagicMock()
            cli_new.open_sftp.return_value = sftp_new
            with patch.object(mgr, "_open_client", return_value=cli_new):
                with self.assertRaises(PermissionError):
                    mgr.sftp_upload(dev, "/sandbox/race.txt", b"hello")
            self.assertEqual(sftp_new.open.call_args.args, ("/sandbox/race.txt", "wxb"))

            # Overwrite existing regular file stages to .tmp with "wxb" and uses posix_rename
            sftp_ovr = MagicMock()
            sftp_ovr.normalize.return_value = "/sandbox/report.txt"
            # Wait: for_write calls normalize("/sandbox") and normalize("/sandbox/report.txt")
            sftp_ovr.normalize.side_effect = lambda p: p
            reg = _stat_attr(mode=0o100600, size=3, ino=42, dev=7)
            sftp_ovr.lstat.return_value = reg
            mem_handle = _MemSFTPHandle(stat_attr=_stat_attr(mode=0o100600, size=0, ino=43, dev=7))
            sftp_ovr.open.return_value = mem_handle
            cli_ovr = MagicMock()
            cli_ovr.open_sftp.return_value = sftp_ovr
            with patch.object(mgr, "_open_client", return_value=cli_ovr):
                res = mgr.sftp_upload(dev, "/sandbox/report.txt", b"clean-bytes")
            self.assertEqual(res["bytes_written"], 11)
            open_path, open_mode = sftp_ovr.open.call_args.args
            self.assertEqual(open_mode, "wxb")
            self.assertIn("/sandbox/.report.txt.mcp-", open_path)
            sftp_ovr.posix_rename.assert_called_once_with(open_path, "/sandbox/report.txt")

            # When posix_rename raises EOPNOTSUPP (or is unsupported), fail closed, clean temp file, and NEVER open "wb"
            sftp_fb = MagicMock()
            sftp_fb.normalize.side_effect = lambda p: p
            reg_fb = _stat_attr(mode=0o100600, size=5, ino=77, dev=3)
            sftp_fb.lstat.return_value = reg_fb
            stage_h = _MemSFTPHandle(stat_attr=_stat_attr(mode=0o100600, size=0, ino=78, dev=3))
            sftp_fb.open.side_effect = [stage_h]
            sftp_fb.posix_rename.side_effect = OSError(errno.EOPNOTSUPP, "Operation unsupported")
            cli_fb = MagicMock()
            cli_fb.open_sftp.return_value = sftp_fb
            with patch.object(mgr, "_open_client", return_value=cli_fb):
                with self.assertRaises(PermissionError):
                    mgr.sftp_upload(dev, "/sandbox/fallback.txt", b"abc")
            sftp_fb.remove.assert_called_once()
            self.assertEqual(sftp_fb.open.call_count, 1)
            self.assertEqual(sftp_fb.open.call_args.args[1], "wxb")

            # Also refuse EOPNOTSUPP when server reports st_ino=0 (clean temp, zero extra opens)
            sftp_zero_ino = MagicMock()
            sftp_zero_ino.normalize.side_effect = lambda p: p
            sftp_zero_ino.lstat.return_value = _stat_attr(mode=0o100600, size=5, ino=0, dev=0)
            sftp_zero_ino.open.side_effect = [_MemSFTPHandle(stat_attr=_stat_attr(mode=0o100600, size=0, ino=0, dev=0))]
            sftp_zero_ino.posix_rename.side_effect = OSError(errno.EOPNOTSUPP, "Operation unsupported")
            cli_zero = MagicMock()
            cli_zero.open_sftp.return_value = sftp_zero_ino
            with patch.object(mgr, "_open_client", return_value=cli_zero):
                with self.assertRaises(PermissionError):
                    mgr.sftp_upload(dev, "/sandbox/no_ino.txt", b"abc")
            sftp_zero_ino.remove.assert_called_once()
            self.assertEqual(sftp_zero_ino.open.call_count, 1)

    def test_sftp_overwrite_failure_never_clobbers_target_or_outside_files(self) -> None:
        class _StatefulFakeSFTP:
            def __init__(self, *, mode_override: str = "eopnotsupp") -> None:
                self.mode_override = mode_override
                self.files: dict[str, dict[str, Any]] = {
                    "/sandbox/doc.txt": {"data": bytearray(b"ORIGINAL_IMPORTANT_DATA"), "ino": 100, "dev": 1, "mode": 0o100600, "flags": 0},
                    "/outside/secret.txt": {"data": bytearray(b"OUTSIDE_SECRET"), "ino": 200, "dev": 1, "mode": 0o100600, "flags": 0},
                }
                self.parent_real = "/sandbox"
                self.lstat_calls_on_doc = 0
                self.posix_rename_calls = 0

            def normalize(self, p: str) -> str:
                if p == "/sandbox":
                    return self.parent_real
                if p == "/sandbox/doc.txt":
                    return f"{self.parent_real}/doc.txt"
                return p

            def lstat(self, p: str) -> paramiko.SFTPAttributes:
                if p == "/sandbox/doc.txt":
                    self.lstat_calls_on_doc += 1
                    rec = self.files[p]
                    if self.mode_override == "inode_swap" and self.lstat_calls_on_doc >= 3:
                        a = _stat_attr(mode=rec["mode"], size=len(rec["data"]), ino=999, dev=rec["dev"])
                        return a
                    if self.mode_override == "inode_vanish" and self.lstat_calls_on_doc >= 3:
                        return _stat_attr(mode=rec["mode"], size=len(rec["data"]), ino=0, dev=0)
                    if self.mode_override == "reparse" and self.lstat_calls_on_doc >= 3:
                        a = _stat_attr(mode=rec["mode"], size=len(rec["data"]), ino=rec["ino"], dev=rec["dev"])
                        a.st_flags = 0x0400  # type: ignore[attr-defined]
                        return a
                    if self.mode_override == "parent_escape" and self.lstat_calls_on_doc >= 2:
                        self.parent_real = "/outside"
                    return _stat_attr(mode=rec["mode"], size=len(rec["data"]), ino=rec["ino"], dev=rec["dev"])
                if p in self.files:
                    rec = self.files[p]
                    return _stat_attr(mode=rec["mode"], size=len(rec["data"]), ino=rec["ino"], dev=rec["dev"])
                raise FileNotFoundError(errno.ENOENT, "No such file")

            def open(self, p: str, mode: str) -> Any:
                if mode == "wxb":
                    if p in self.files:
                        raise FileExistsError(errno.EEXIST, "exists")
                    self.files[p] = {"data": bytearray(), "ino": 500, "dev": 1, "mode": 0o100600, "flags": 0}
                    fail_write = self.mode_override == "write_io_error"

                    class _H:
                        def __init__(self, rec: dict[str, Any]) -> None:
                            self.rec = rec
                        def __enter__(self) -> Any:
                            return self
                        def __exit__(self, *_a: object) -> None:
                            return None
                        def stat(self) -> paramiko.SFTPAttributes:
                            return _stat_attr(mode=self.rec["mode"], size=len(self.rec["data"]), ino=self.rec["ino"], dev=self.rec["dev"])
                        def write(self, d: bytes) -> int:
                            if fail_write:
                                raise OSError(errno.EIO, "disk write error")
                            self.rec["data"].extend(d)
                            return len(d)

                    return _H(self.files[p])
                if mode == "wb" and p in self.files:
                    # Simulate real POSIX truncation if an insecure implementation opens "wb".
                    self.files[p]["data"].clear()
                raise AssertionError(f"Unexpected sftp.open({p!r}, {mode!r})")

            def posix_rename(self, old: str, new: str) -> None:
                self.posix_rename_calls += 1
                if self.mode_override == "eopnotsupp":
                    raise OSError(errno.EOPNOTSUPP, "posix-rename unsupported")
                if self.mode_override == "attr_err":
                    raise AttributeError("no posix_rename")
                if self.parent_real != "/sandbox":
                    # Would overwrite /outside/secret.txt if reached!
                    self.files["/outside/secret.txt"]["data"] = bytearray(self.files[old]["data"])
                    return
                self.files[new] = self.files.pop(old)

            def remove(self, p: str) -> None:
                self.files.pop(p, None)

            def close(self) -> None:
                return None

        with tempfile.TemporaryDirectory() as tmp:
            mgr = SSHConnectionManager(DeviceStore(Path(tmp) / "devices.json"))
            dev = self._device()
            scenarios = [
                ("eopnotsupp", PermissionError),
                ("attr_err", PermissionError),
                ("inode_swap", PermissionError),
                ("inode_vanish", PermissionError),
                ("reparse", PermissionError),
                ("parent_escape", PermissionError),
                ("write_io_error", SSHConnectionError),
            ]
            for scenario, expected_exc in scenarios:
                with self.subTest(scenario=scenario):
                    fake_sftp = _StatefulFakeSFTP(mode_override=scenario)
                    cli = MagicMock()
                    cli.open_sftp.return_value = fake_sftp
                    with patch.object(mgr, "_open_client", return_value=cli):
                        with self.assertRaises(expected_exc):
                            mgr.sftp_upload(dev, "/sandbox/doc.txt", b"OVERWRITTEN")
                    self.assertEqual(bytes(fake_sftp.files["/sandbox/doc.txt"]["data"]), b"ORIGINAL_IMPORTANT_DATA")
                    self.assertEqual(bytes(fake_sftp.files["/outside/secret.txt"]["data"]), b"OUTSIDE_SECRET")
                    self.assertEqual(
                        set(fake_sftp.files.keys()),
                        {"/sandbox/doc.txt", "/outside/secret.txt"},
                        "Staging temp file leaked after failure",
                    )
                    if scenario not in ("eopnotsupp", "attr_err"):
                        self.assertEqual(fake_sftp.posix_rename_calls, 0)

    def test_sftp_download_rejects_fstat_type_or_inode_swap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = SSHConnectionManager(DeviceStore(Path(tmp) / "devices.json"))
            dev = self._device()
            sftp = MagicMock()
            sftp.normalize.return_value = "/sandbox/data.txt"
            sftp.lstat.return_value = _stat_attr(mode=0o100600, size=10, ino=101, dev=1)
            swapped_handle = _MemSFTPHandle(
                b"secret",
                stat_attr=_stat_attr(mode=0o100600, size=10, ino=999, dev=1),
            )
            sftp.open.return_value = swapped_handle
            cli = MagicMock()
            cli.open_sftp.return_value = sftp
            with patch.object(mgr, "_open_client", return_value=cli):
                with self.assertRaises(PermissionError):
                    mgr.sftp_download(dev, "/sandbox/data.txt")

    def test_sftp_positive_operations_and_reject_policy_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = SSHConnectionManager(DeviceStore(Path(tmp) / "devices.json"))
            dev = self._device()
            with patch("backend.remote.ssh_client.paramiko.SSHClient") as cli_cls:
                fake_cli = MagicMock()
                cli_cls.return_value = fake_cli
                mgr._open_client(dev)
                self.assertIsInstance(
                    fake_cli.set_missing_host_key_policy.call_args.args[0],
                    paramiko.RejectPolicy,
                )

            # Positive list + upload + download on a clean regular directory/file
            sftp = MagicMock()
            sftp.normalize.side_effect = lambda p: p
            sftp.lstat.side_effect = [
                _stat_attr(mode=0o040700, size=0, ino=10, dev=1),  # sftp_list dir check
                FileNotFoundError(errno.ENOENT, "missing"),  # upload verify_sftp_canonical target lstat
                FileNotFoundError(errno.ENOENT, "missing"),  # upload _inspect_regular_target
                _stat_attr(mode=0o100600, size=5, ino=11, dev=1),  # download _inspect_regular_target
            ]
            entry = _stat_attr(mode=0o100600, size=5, ino=11, dev=1)
            entry.filename = "ok.txt"
            sftp.listdir_attr.return_value = [entry]
            up_handle = _MemSFTPHandle(stat_attr=_stat_attr(mode=0o100600, size=0, ino=11, dev=1))
            dl_handle = _MemSFTPHandle(b"hello", stat_attr=_stat_attr(mode=0o100600, size=5, ino=11, dev=1))
            sftp.open.side_effect = [up_handle, dl_handle]
            cli = MagicMock()
            cli.open_sftp.return_value = sftp
            with patch.object(mgr, "_open_client", return_value=cli):
                listed = mgr.sftp_list(dev, "/sandbox")
                self.assertEqual([e["name"] for e in listed["entries"]], ["ok.txt"])
                up = mgr.sftp_upload(dev, "/sandbox/ok.txt", b"hello")
                self.assertEqual(up["bytes_written"], 5)
                dl = mgr.sftp_download(dev, "/sandbox/ok.txt")
                self.assertEqual(dl["content"], "hello")


class ExtensionRuntimeFaultInjectionTests(unittest.TestCase):
    def _write_worker(self, root: Path, *, spawn_grandchild: bool = False, fail_init: bool = False) -> Path:
        root.mkdir(parents=True, exist_ok=True)
        ep = root / "worker.py"
        marker = root / "grandchild_pid.txt"
        ep.write_text(
            f"""
import json, subprocess, sys, time
from pathlib import Path

gc_file = Path({str(marker)!r})
if {spawn_grandchild!r}:
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    gc_file.write_text(str(child.pid), encoding="utf-8")

for line in sys.stdin:
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        if {fail_init!r}:
            time.sleep(30)
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"ok": True}}}}) + "\\n")
        sys.stdout.flush()
    elif m == "ping":
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"pong": True}}}}) + "\\n")
        sys.stdout.flush()
    elif m == "shutdown":
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"bye": True}}}}) + "\\n")
        sys.stdout.flush()
        break
""",
            encoding="utf-8",
        )
        return ep

    def _host(self, root: Path, ep: Path) -> ExtensionProcessHost:
        logs: list[str] = []
        return ExtensionProcessHost(
            extension_id="fault_ext",
            entrypoint=ep,
            data_dir=root / "data",
            declared_secrets={},
            on_log=logs.append,
        )

    def test_fault_injection_create_and_assign_job_never_leak_and_recover(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ep = self._write_worker(root)
            host = self._host(root, ep)

            # 1. create_job raises OSError
            mock_adapter = MagicMock()
            mock_adapter.create_job.side_effect = OSError("create_job failed")
            try:
                with patch("backend.extensions.runtime.get_platform", return_value=mock_adapter):
                    with self.assertRaises(OSError):
                        host.start(timeout_seconds=2.0)
                self.assertIsNone(host._proc)
                self.assertIsNone(host._job)

                # 2. assign_process_to_job raises OSError -> job MUST be closed (not leaked)
                mock_adapter2 = MagicMock()
                fake_job = ProcessJobHandle(handle=12345, name="ext-fault_ext", kill_on_close=True, active=True)
                mock_adapter2.create_job.return_value = fake_job
                mock_adapter2.assign_process_to_job.side_effect = OSError("assign failed")
                mock_adapter2.capture_process_identity.return_value = None
                with patch("backend.extensions.runtime.get_platform", return_value=mock_adapter2):
                    with self.assertRaises(OSError):
                        host.start(timeout_seconds=2.0)
                mock_adapter2.close_job.assert_called_once_with(fake_job)
                self.assertIsNone(host._proc)
                self.assertIsNone(host._job)

                # 3. assign_process_to_job returns False -> fail closed, close job, clear handles
                mock_adapter3 = MagicMock()
                fake_job3 = ProcessJobHandle(handle=67890, name="ext-fault_ext", kill_on_close=True, active=True)
                mock_adapter3.create_job.return_value = fake_job3
                mock_adapter3.assign_process_to_job.return_value = False
                mock_adapter3.capture_process_identity.return_value = None
                with patch("backend.extensions.runtime.get_platform", return_value=mock_adapter3):
                    with self.assertRaises(RuntimeError):
                        host.start(timeout_seconds=2.0)
                mock_adapter3.close_job.assert_called_once_with(fake_job3)
                self.assertIsNone(host._proc)
                self.assertIsNone(host._job)

                # 4. Subsequent clean start() succeeds
                init_res = host.start(timeout_seconds=5.0)
                self.assertTrue(init_res.get("ok"))
                self.assertEqual(host.request("ping"), {"pong": True})
            finally:
                host.stop()

    def test_partial_startup_and_stop_job_errors_cleanup_descendants_and_allow_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ep_hang = self._write_worker(root / "hang", spawn_grandchild=True, fail_init=True)
            (root / "hang").mkdir(exist_ok=True)
            host = self._host(root / "hang", ep_hang)
            try:
                with self.assertRaises(TimeoutError):
                    host.start(timeout_seconds=0.8)
                self.assertIsNone(host._proc)
                self.assertIsNone(host._job)
                gc_file = root / "hang" / "grandchild_pid.txt"
                if gc_file.is_file():
                    gc_pid = int(gc_file.read_text(encoding="utf-8").strip())
                    # Poll briefly for OS cleanup
                    deadline = time.monotonic() + 2.0
                    while psutil.pid_exists(gc_pid) and time.monotonic() < deadline:
                        time.sleep(0.05)
                    self.assertFalse(psutil.pid_exists(gc_pid), f"Orphan grandchild PID {gc_pid} survived")

                # Reconfigure host to healthy script and verify stop() fault tolerance + restart
                ep_ok = self._write_worker(root)
                host.entrypoint = ep_ok
                host.start(timeout_seconds=5.0)
                worker_pid = host.pid
                assert worker_pid is not None
                fake_job = host._job
                assert fake_job is not None

                from app.platform import get_platform as real_get_platform

                real_adapter = real_get_platform()
                faulty = MagicMock(wraps=real_adapter)
                faulty.terminate_job.side_effect = OSError("terminate_job failed")
                faulty.close_job.side_effect = RuntimeError("close_job failed")
                # Force kill path by making shutdown + terminate appear slow
                with (
                    patch("backend.extensions.runtime.get_platform", return_value=faulty),
                    patch.object(host, "_rpc_locked", side_effect=RuntimeError("shutdown failed")),
                ):
                    try:
                        host.stop()
                    finally:
                        # Ensure underlying OS job handle is actually released even though close_job was faulted
                        real_adapter.close_job(fake_job)
                self.assertIsNone(host._proc)
                self.assertIsNone(host._job)
                self.assertFalse(psutil.pid_exists(worker_pid))

                # Restart again after faulted stop()
                res = host.start(timeout_seconds=5.0)
                self.assertTrue(res.get("ok"))
            finally:
                host.stop()


class AtomicIoAndAclFollowupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_atomic_write_cleans_tmp_on_enospc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "diag.json"
            dest.write_text('{"preserved":true}', encoding="utf-8")

            with patch("os.replace", side_effect=OSError(errno.ENOSPC, "No space left")):
                with self.assertRaises(OSError):
                    atomic_write_text(dest, '{"replacement":true}', restrict_acl=True)

            self.assertEqual(json.loads(dest.read_text(encoding="utf-8")), {"preserved": True})
            self.assertEqual([p.name for p in root.rglob("*.tmp")], [])

    def test_concurrent_atomic_writes_permission_error_and_oauth_token_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "concurrent.json"
            errors: list[BaseException] = []

            def _writer(wid: int) -> None:
                try:
                    for i in range(25):
                        atomic_write_json(target, {"w": wid, "i": i}, restrict_acl=False)
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=_writer, args=(idx,)) for idx in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=20)
            self.assertEqual(errors, [])
            parsed = json.loads(target.read_text(encoding="utf-8"))
            self.assertIn("w", parsed)
            self.assertEqual([p.name for p in root.glob("*.tmp")], [])

            # PermissionError preserves target and cleans tmp; OAuthStore & SecretStore stay intact
            with patch("os.replace", side_effect=PermissionError(errno.EACCES, "Denied")):
                with self.assertRaises(PermissionError):
                    atomic_write_text(target, '{"corrupt":1}', restrict_acl=False)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), parsed)
            self.assertEqual([p.name for p in root.glob("*.tmp")], [])

            sec = SecretStore(root / "secrets", use_credman=False)
            sec.set_secret("owner", "bearer_token", "owner-tok-1234")
            store = OAuthStore(root / "oauth" / "state.sqlite3", "https://ex", "https://ex/mcp")
            store.save_client(
                OAuthClientInformationFull(
                    client_id="keep-me",
                    client_name="Keep",
                    redirect_uris=[AnyHttpUrl("http://127.0.0.1/cb")],
                )
            )
            with patch("os.replace", side_effect=OSError(errno.ENOSPC, "No space left")):
                with self.assertRaises(OSError):
                    BackupManager.create_backup(root, root / "bk.zip")
            self.assertEqual(sec.get_secret("owner", "bearer_token"), "owner-tok-1234")
            self.assertEqual([c["client_id"] for c in store.list_clients()], ["keep-me"])

    @unittest.skipUnless(sys.platform == "win32", "Windows NTFS DACL verification")
    def test_windows_overwrite_enforces_protected_user_only_dacl(self) -> None:
        import win32api
        import win32con
        import win32security as security

        token = security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        try:
            expected_sid = security.GetTokenInformation(token, security.TokenUser)[0]
        finally:
            token.Close()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "profile_data"
            root.mkdir()
            target = root / "state.json"
            target.write_text('{"before":1}', encoding="utf-8")
            # Target starts with inherited permissions from Temp dir; atomic overwrite must lock down DACL
            atomic_write_text(target, '{"after":2}', restrict_acl=True)
            report = diagnose_data_acls(root)
            self.assertFalse(report.has_issues, f"ACL diagnostic reported issues: {report.issues}")
            sd = security.GetNamedSecurityInfo(
                str(target), security.SE_FILE_OBJECT, security.DACL_SECURITY_INFORMATION
            )
            self.assertTrue(sd.GetSecurityDescriptorControl()[0] & security.SE_DACL_PROTECTED)
            dacl = sd.GetSecurityDescriptorDacl()
            self.assertEqual(dacl.GetAceCount(), 1)
            self.assertEqual(dacl.GetAce(0)[2], expected_sid)


if __name__ == "__main__":
    unittest.main()
