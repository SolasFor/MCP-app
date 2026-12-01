"""Simulate GitHub asset replacement failures, including delete-then-upload."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tools.refresh_release_assets import MUTABLE, assets, confined_dir, content_map, digest, replace_with_restore


class RefreshAssetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.backup = root / "backup"
        self.new = root / "new"
        self.backup.mkdir()
        self.new.mkdir()
        self.remote: dict = {"MCPApp.exe": {"id": 99, "digest": "sha256:" + "a" * 64, "size": 42}}
        self.next_id = 100
        for name in sorted(MUTABLE):
            (self.new / name).write_bytes(("new-" + name).encode())
            if name != "release-manifest-refresh.json":
                (self.backup / name).write_bytes(("old-" + name).encode())
                self.upload(self.backup / name)
        self.old = {k: v.copy() for k, v in self.remote.items()}

    def current(self) -> dict:
        return {k: v.copy() for k, v in self.remote.items()}

    def upload(self, path: Path) -> None:
        h, size = digest(path.read_bytes())
        self.next_id += 1
        self.remote[path.name] = {"id": self.next_id, "digest": h, "size": size}

    def delete(self, ident: int) -> None:
        name = next(k for k, v in self.remote.items() if v["id"] == ident)
        self.assertIn(name, MUTABLE)
        del self.remote[name]

    def test_success_updates_only_metadata(self) -> None:
        replace_with_restore(self.old, self.backup, self.new, self.current, self.upload, self.delete)
        self.assertEqual(self.remote["MCPApp.exe"], self.old["MCPApp.exe"])
        self.assertEqual(content_map(self.remote), {n: digest((self.new / n).read_bytes()) for n in MUTABLE})

    def test_failed_upload_restores_original_signed_files_and_removes_new_asset(self) -> None:
        def broken(path: Path) -> None:
            if path.parent == self.new and path.name == "update-manifest.json":
                self.remote.pop(path.name, None)
                raise OSError("connection dropped after deleting old asset")
            self.upload(path)

        with self.assertRaises(OSError):
            replace_with_restore(self.old, self.backup, self.new, self.current, broken, self.delete,
                                 retry_pause=lambda _: None)
        self.assertEqual(content_map(self.remote), content_map(self.old))
        self.assertEqual(self.remote["MCPApp.exe"], self.old["MCPApp.exe"])

    def test_rollback_retries_transient_failure(self) -> None:
        attempts = 0

        def broken(path: Path) -> None:
            nonlocal attempts
            if path.parent == self.new and path.name == "update-manifest.json":
                self.remote.pop(path.name, None)
                raise OSError("target upload failed")
            if path.parent == self.backup and attempts == 0:
                attempts += 1
                raise OSError("restore network failure")
            self.upload(path)

        with self.assertRaises(OSError):
            replace_with_restore(self.old, self.backup, self.new, self.current, broken, self.delete,
                                 retry_pause=lambda _: None)
        self.assertEqual(attempts, 1)
        self.assertEqual(content_map(self.remote), content_map(self.old))

    def test_concurrent_change_rejected_before_any_mutation(self) -> None:
        self.remote["MCPApp.exe"]["size"] = 1
        before = self.current()
        with self.assertRaises(ValueError):
            replace_with_restore(self.old, self.backup, self.new, self.current, self.upload, self.delete)
        self.assertEqual(self.current(), before)

    def test_incomplete_metadata_asset_after_failed_upload_is_repaired(self) -> None:
        def broken(path: Path) -> None:
            if path.parent == self.new and path.name == "update-manifest.json":
                self.remote[path.name] = {"id": 500, "digest": "incomplete", "size": 0}
                raise OSError("GitHub left a starter asset")
            self.upload(path)

        with self.assertRaises(OSError):
            replace_with_restore(self.old, self.backup, self.new, self.current, broken, self.delete,
                                 retry_pause=lambda _: None)
        self.assertEqual(content_map(self.remote), content_map(self.old))

    def test_starter_asset_is_allowed_only_for_mutable_metadata(self) -> None:
        item = {"id": 1, "name": "update-manifest.json", "digest": None, "size": 0, "state": "starter"}
        self.assertEqual(assets({"assets": [item]})[item["name"]]["digest"], "incomplete")
        with self.assertRaises(ValueError):
            assets({"assets": [{**item, "name": "MCPApp.exe"}]})

    def test_metadata_directory_is_confined(self) -> None:
        self.assertEqual(confined_dir(self.backup), self.backup.resolve())
        with self.assertRaises(ValueError):
            confined_dir(Path.home())

    def test_persistent_restore_failure_retains_backup_and_fails_closed(self) -> None:
        def broken(path: Path) -> None:
            if path.name == "update-manifest.json":
                self.remote.pop(path.name, None)
                raise OSError("network unavailable")
            self.upload(path)

        with self.assertRaisesRegex(RuntimeError, "durable backup"):
            replace_with_restore(self.old, self.backup, self.new, self.current, broken, self.delete,
                                 retry_pause=lambda _: None)
        self.assertTrue((self.backup / "update-manifest.json").exists())
        self.assertEqual(self.remote["MCPApp.exe"], self.old["MCPApp.exe"])
