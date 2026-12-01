"""Simulate GitHub asset replacement failures, including delete-then-upload."""
from __future__ import annotations

import base64
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.updater.models import OFFICIAL_REPO, TrustRootKey
from app.updater.trust import TrustPolicy
from tools.offline_release import DOMAIN_REFRESH, canonical
from tools.release_manifest import build_manifest_payload

from tools.refresh_release_assets import (
    MUTABLE, assets, confined_dir, content_map, digest, replace_with_restore, validate_metadata_set,
)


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


class SignedMetadataTests(unittest.TestCase):
    def test_authenticate_backup_and_receipt_before_remote_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            inst = root / "MCPApp-Setup-1.2.2.exe"
            port = root / "MCPApp-1.2.2-portable.zip"
            inst.write_bytes(b"fixture installer")
            port.write_bytes(b"fixture portable")
            manifest, raw = build_manifest_payload(
                version="1.2.2", installer_path=inst, portable_path=port, require_authenticode=False,
            )
            key = Ed25519PrivateKey.generate()
            policy = TrustPolicy(
                trust_roots=(TrustRootKey("fixture", base64.b64encode(key.public_key().public_bytes_raw()).decode()),),
                require_authenticode_for_installer=False, require_manifest_expiry=True,
                require_signed_portable_source=True,
            )
            signature = base64.b64encode(key.sign(raw)).decode()
            (root / "update-manifest.json").write_bytes(raw)
            (root / "update-manifest.json.sig").write_bytes(canonical({
                "key_id": "fixture", "signature_b64": signature,
            }))
            receipt = {"repository": OFFICIAL_REPO, "release_id": 1, "tag": "v1.2.2",
                       "commit": "a" * 40, "version": "1.2.2",
                       "previous_manifest_sha256": "b" * 64,
                       "installer_name": inst.name, "installer_sha256": manifest.installer.sha256,
                       "installer_size": manifest.installer.size, "portable_name": port.name,
                       "portable_sha256": manifest.portable.sha256, "portable_size": manifest.portable.size}
            payload = {"receipt": receipt, "manifest_b64": base64.b64encode(raw).decode(),
                       "key_id": "fixture", "manifest_signature_b64": signature}
            approval = root / "release-manifest-refresh.json"
            approval.write_bytes(canonical({"payload": payload, "refresh_signature_b64":
                                            base64.b64encode(key.sign(DOMAIN_REFRESH + canonical(payload))).decode()}))

            def items():
                sums = root / "SHA256SUMS.txt"
                sums.write_text("".join(f"{digest(f.read_bytes())[0][7:]}  {f.name}\n"
                                        for f in sorted(root.iterdir()) if f != sums), encoding="ascii")
                return {f.name: {"id": i, "digest": digest(f.read_bytes())[0], "size": f.stat().st_size}
                        for i, f in enumerate(root.iterdir(), 1)}

            with patch.object(TrustPolicy, "production_default", return_value=policy):
                original = items()
                self.assertEqual(validate_metadata_set(root, original, tag="v1.2.2", release_id=1,
                                                       commit="a" * 40, previous_sha="b" * 64), manifest)
                with self.assertRaises(ValueError):
                    validate_metadata_set(root, original, tag="v1.2.2", release_id=2, commit="a" * 40)
                (root / "SHA256SUMS.txt").write_text("0" * 64 + "  MCPApp-Setup-1.2.2.exe\n", encoding="ascii")
                with self.assertRaises(ValueError):
                    validate_metadata_set(root, original, tag="v1.2.2", release_id=1, commit="a" * 40)
                payload["receipt"]["commit"] = "c" * 40
                approval.write_bytes(canonical({"payload": payload, "refresh_signature_b64":
                                                base64.b64encode(key.sign(DOMAIN_REFRESH + canonical(payload))).decode()}))
                with self.assertRaises(ValueError):
                    validate_metadata_set(root, items(), tag="v1.2.2", release_id=1, commit="a" * 40)
