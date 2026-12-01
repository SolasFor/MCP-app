"""Stage B: real Ed25519/hash checks, simulated Authenticode (no production keys)."""
from __future__ import annotations

import base64
import io
import json
import os
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import __version__
from app.updater.detector import detect_install_environment, verify_cached_rollback_bundle
from app.updater.models import (
    DEFAULT_MANIFEST_LIFETIME_DAYS, MAX_MANIFEST_LIFETIME_DAYS,
    TrustRootKey, UpdateBlockReason, UpdateError, UpdateState, UpdateTransaction, UpdaterPersistentState,
)
from app.updater.rollback import (
    prepare_installed_rollback, prepare_portable_rollback, verify_portable_source,
    verify_cached_portable_rollback, verify_installed_runtime_files,
    verify_installed_runtime_from_zip, verify_portable_runtime_subset,
)
from app.updater.helper import recover_interrupted_update_on_boot, _recover_installed_tx, run_apply_update_cli
from app.updater.trust import (
    AuthenticodeResult, TrustPolicy, sign_manifest_bytes, verify_manifest_and_signature,
    verify_release_manifest_signature,
)
from tools.release_manifest import build_manifest_payload, main as release_manifest_main
from tools.updater_keygen import create_keypair


class SignedRollbackPreparationTests(unittest.TestCase):

    def test_manifest_cli_rejects_outside_root_and_wrong_suffix(self) -> None:
        from tools.release_manifest import _safe_cli_path

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowed = root / "allowed"
            allowed.mkdir()
            sibling = root / "allowed-other"
            sibling.mkdir()
            with patch("tools.release_manifest.tempfile.gettempdir", return_value=str(allowed)):
                output = allowed / "update-manifest.json"
                self.assertEqual(_safe_cli_path(output, expected_suffix=".json"), output.resolve())
                for invalid in (allowed, sibling / "update-manifest.json", allowed / ".." / "outside.json", allowed / "other.exe"):
                    with self.assertRaises(ValueError):
                        _safe_cli_path(invalid, expected_suffix=".json")

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = Ed25519PrivateKey.generate()
        public = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )
        self.thumbprint = "A" * 40
        self.policy = TrustPolicy(
            trust_roots=(TrustRootKey("fixture", base64.b64encode(public).decode("ascii")),),
            allowed_thumbprints=(self.thumbprint,),
        )
        self.exe = self.root / "MCPApp.exe"
        self.exe.write_bytes(b"MZ-FIXTURE")
        self.setup = self.root / "MCPApp-Setup-1.2.2.exe"
        self.setup.write_bytes(b"MZ-SETUP-FIXTURE")
        self.portable = self.root / "MCPApp-1.2.2-portable.zip"
        with zipfile.ZipFile(self.portable, "w") as zf:
            zf.write(self.exe, "MCPApp/MCPApp.exe")
        self.key_bytes = self.key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption(),
        )
        _, self.raw = build_manifest_payload(
            version="1.2.2", installer_path=self.setup, portable_path=self.portable,
            thumbprints=[self.thumbprint],
        )
        self.sig = json.dumps({
            "key_id": "fixture", "signature_b64": sign_manifest_bytes(self.raw, self.key_bytes),
        }).encode()
        self.cache = self.root / "rollback"
        self.base = "https://github.com/SolasFor/MCP-app/releases/download/v1.2.2/"
        self.tag = "v1.2.2"
        self.assets = ["update-manifest.json", "update-manifest.json.sig", self.setup.name, self.portable.name]
        self.calls: list[str] = []

    def encrypted_key_file(self, name: str = "fixture-signing.pem") -> tuple[Path, bytes]:
        password = b"fixture-passphrase-not-production"
        path = self.root / name
        path.write_bytes(self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password),
        ))
        return path, password

    def fetch(self, url: str) -> bytes:
        self.calls.append(url)
        if url.endswith("/releases/tags/v1.2.2"):
            return json.dumps({
                "tag_name": self.tag, "draft": False, "prerelease": False,
                "assets": [{"name": a, "browser_download_url": self.base + a} for a in self.assets],
            }).encode()
        if url.endswith("/update-manifest.json"):
            return self.raw
        if url.endswith("/update-manifest.json.sig"):
            return self.sig
        raise AssertionError(url)

    def prepare(self, *, body: bytes | None = None, cancel: bool = False, auth: bool = True) -> None:
        event = threading.Event()
        if cancel:
            event.set()
        result = AuthenticodeResult(verified=auth, thumbprint=self.thumbprint)
        with patch("app.updater.detector._rollback_policy_ready", return_value=True), patch(
            "app.updater.detector.verify_windows_authenticode", return_value=result,
        ), patch("app.updater.rollback.verify_windows_authenticode", return_value=result):
            prepare_installed_rollback(
                self.cache, current_version="1.2.2", policy=self.policy,
                cancel_event=event, fetch_bytes=self.fetch,
                open_url=lambda req, **_kw: io.BytesIO(
                    self.portable.read_bytes() if self.portable.name in (
                        req.full_url if hasattr(req, "full_url") else str(req)
                    ) else self.setup.read_bytes() if body is None else body
                ),
            )
            self.assertIsNotNone(verify_cached_rollback_bundle(
                self.cache, expected_version="1.2.2", policy=self.policy,
            ))
            self.assertIsNotNone(verify_cached_portable_rollback(
                self.cache, expected_version="1.2.2", policy=self.policy,
            ))

    def test_exact_signed_bundle_is_cached_and_reused(self) -> None:
        self.prepare()
        self.assertEqual((self.cache / "1.2.2" / self.setup.name).read_bytes(), self.setup.read_bytes())
        count = len(self.calls)
        self.prepare()
        self.assertEqual(len(self.calls), count)

    def test_wrong_tag_missing_signature_and_cancel_do_not_stage(self) -> None:
        self.tag = "v1.2.3"
        with self.assertRaises(UpdateError) as wrong:
            self.prepare()
        self.assertEqual(wrong.exception.code, UpdateBlockReason.SIGNATURE_INVALID)
        self.tag = "v1.2.2"
        self.assets.remove("update-manifest.json.sig")
        with self.assertRaises(UpdateError) as missing:
            self.prepare()
        self.assertEqual(missing.exception.code, UpdateBlockReason.SIGNATURE_INVALID)
        with self.assertRaises(UpdateError) as cancelled:
            self.prepare(cancel=True)
        self.assertEqual(cancelled.exception.code, UpdateBlockReason.CANCELLED)
        self.assertFalse((self.cache / "1.2.2").exists())

    def test_bad_hash_or_publisher_never_commits_rollback(self) -> None:
        with self.assertRaises(UpdateError) as bad_hash:
            self.prepare(body=b"BAD")
        self.assertEqual(bad_hash.exception.code, UpdateBlockReason.HASH_MISMATCH)
        with self.assertRaises(UpdateError) as bad_auth:
            self.prepare(auth=False)
        self.assertEqual(bad_auth.exception.code, UpdateBlockReason.AUTHENTICODE_FAILED)
        self.assertFalse((self.cache / "1.2.2").exists())
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_release_gate_requires_real_policy_and_produces_detached_signature(self) -> None:
        output = self.root / "update-manifest.json"
        args = [
            "--version", "1.2.2", "--installer", str(self.setup), "--portable", str(self.portable),
            "--output", str(output), "--app-exe", str(self.exe), "--thumbprint", self.thumbprint,
            "--require-production-signature",
        ]
        key_file, password = self.encrypted_key_file()
        args += ["--key-id", "fixture", "--signing-key-file", str(key_file)]
        with patch("tools.release_manifest.sys.stdin.isatty", return_value=True), patch(
            "tools.release_manifest.sys.stdout.isatty", return_value=True,
        ), patch("tools.release_manifest.getpass.getpass", return_value=password.decode("ascii")):
            with patch("tools.release_manifest.TrustPolicy.production_default", return_value=TrustPolicy()):
                with self.assertRaises(ValueError):
                    release_manifest_main(args)
            self.assertFalse(output.exists())
            with patch("tools.release_manifest.TrustPolicy.production_default", return_value=self.policy), patch(
                "tools.release_manifest.verify_windows_authenticode",
                return_value=AuthenticodeResult(verified=True, thumbprint=self.thumbprint),
            ):
                self.assertEqual(release_manifest_main(args), 0)
                self.assertTrue(output.with_name("update-manifest.json.sig").is_file())
                with patch("tools.release_manifest.verify_windows_authenticode", return_value=AuthenticodeResult(False)):
                    with self.assertRaises(ValueError):
                        release_manifest_main(args)

    def test_ed25519_only_rollback_and_release_manifest(self) -> None:
        self.policy = TrustPolicy(
            trust_roots=self.policy.trust_roots,
            require_authenticode_for_installer=False,
        )
        _, self.raw = build_manifest_payload(
            version="1.2.2", installer_path=self.setup, portable_path=self.portable,
            require_authenticode=False,
        )
        self.sig = json.dumps({
            "key_id": "fixture", "signature_b64": sign_manifest_bytes(self.raw, self.key_bytes),
        }).encode()
        # A negative Authenticode result must be irrelevant only to an explicitly Ed25519-only manifest/policy.
        self.prepare(auth=False)
        output = self.root / "update-manifest.json"
        args = [
            "--version", "1.2.2", "--installer", str(self.setup), "--portable", str(self.portable),
            "--output", str(output), "--app-exe", str(self.exe), "--require-production-signature",
        ]
        key_file, password = self.encrypted_key_file("ed-only-signing.pem")
        args += ["--key-id", "fixture", "--signing-key-file", str(key_file)]
        with patch("tools.release_manifest.sys.stdin.isatty", return_value=True), patch(
            "tools.release_manifest.sys.stdout.isatty", return_value=True,
        ), patch("tools.release_manifest.getpass.getpass", return_value=password.decode("ascii")), patch(
            "tools.release_manifest.TrustPolicy.production_default", return_value=self.policy,
        ), patch("tools.release_manifest.verify_windows_authenticode") as authenticode:
            self.assertEqual(release_manifest_main(args), 0)
            authenticode.assert_not_called()
        manifest = json.loads(output.read_bytes())
        self.assertFalse(manifest["installer"]["authenticode_required"])
        self.assertEqual(manifest["publisher_thumbprints"], [])

    def test_installed_rollback_cache_also_authenticates_out_of_tree_runtime(self) -> None:
        self.policy = TrustPolicy(
            trust_roots=self.policy.trust_roots,
            require_authenticode_for_installer=False,
            require_manifest_expiry=True,
        )
        self.raw = build_manifest_payload(
            version="1.2.2", installer_path=self.setup, portable_path=self.portable,
            require_authenticode=False,
        )[1]
        self.sig = json.dumps({
            "key_id": "fixture", "signature_b64": sign_manifest_bytes(self.raw, self.key_bytes),
        }).encode()
        self.prepare()
        runtime = self.root / "runtime"
        runtime.mkdir()
        (runtime / "MCPApp.exe").write_bytes(self.exe.read_bytes())
        verify_portable_runtime_subset(
            self.cache, runtime, expected_version="1.2.2", policy=self.policy,
        )
        (runtime / "MCPApp.exe").write_bytes(b"TAMPERED")
        with self.assertRaises(UpdateError):
            verify_portable_runtime_subset(
                self.cache, runtime, expected_version="1.2.2", policy=self.policy,
            )

    def test_installed_recovery_can_recreate_a_missing_install_directory(self) -> None:
        self.policy = TrustPolicy(
            trust_roots=self.policy.trust_roots,
            require_authenticode_for_installer=False,
            require_manifest_expiry=True,
        )
        self.raw = build_manifest_payload(
            version="1.2.2", installer_path=self.setup, portable_path=self.portable,
            require_authenticode=False,
        )[1]
        self.sig = json.dumps({
            "key_id": "fixture", "signature_b64": sign_manifest_bytes(self.raw, self.key_bytes),
        }).encode()
        updates = self.root / "updates"
        self.cache = updates / "rollback"
        self.prepare()
        install_dir = self.root / "InstalledApp"
        tx = UpdateTransaction(
            tx_id="tx-installed-recovery", state=UpdateState.ROLLING_BACK, install_type="installed",
            source_version="1.2.2", target_version="1.2.3", install_dir=str(install_dir),
        )
        state_path = updates / "state.json"
        UpdaterPersistentState(active_transaction=tx).save(state_path)

        def install(_cmd: list[str], _env: dict[str, str]) -> int:
            install_dir.mkdir()
            (install_dir / "MCPApp.exe").write_bytes(self.exe.read_bytes())
            (install_dir / "_internal").mkdir()
            (install_dir / "unins000.exe").write_bytes(b"uninstaller")
            return 0

        with patch("app.updater.helper._default_run_installer", side_effect=install):
            result = _recover_installed_tx(
                tx, install_dir, updates, state_path, self.policy,
                lambda directory, _data: (directory / "MCPApp.exe").read_bytes() == self.exe.read_bytes(),
            )
        self.assertEqual(result.state, UpdateState.ROLLED_BACK)
        self.assertEqual((install_dir / "MCPApp.exe").read_bytes(), self.exe.read_bytes())

    def test_schema_v2_expiry_and_key_rotation_policy(self) -> None:
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)
        key_id = "fixture"
        public = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )
        public_b64 = base64.b64encode(public).decode("ascii")
        policy = TrustPolicy(
            trust_roots=(TrustRootKey(
                key_id, public_b64,
                not_before=(now - timedelta(days=40)).isoformat(),
                not_after=(now + timedelta(days=30)).isoformat(),
            ),),
            require_authenticode_for_installer=False,
            require_manifest_expiry=True,
        )
        _, valid_raw = build_manifest_payload(
            version="1.2.2", installer_path=self.setup, portable_path=self.portable,
            require_authenticode=False, expires_days=7,
        )
        signature = sign_manifest_bytes(valid_raw, self.key_bytes)
        manifest = verify_manifest_and_signature(
            manifest_bytes=valid_raw, key_id=key_id, signature_b64=signature,
            current_version="1.2.1", highest_seen_version="1.2.1", policy=policy,
        )
        self.assertEqual(manifest.schema_version, 2)

        expired_raw = build_manifest_payload(
            version="1.2.2", installer_path=self.setup, portable_path=self.portable,
            published_at=(now - timedelta(days=20)).isoformat(),
            require_authenticode=False, expires_days=14,
        )[1]
        expired_sig = sign_manifest_bytes(expired_raw, self.key_bytes)
        with self.assertRaises(UpdateError) as exp_err:
            verify_manifest_and_signature(
                manifest_bytes=expired_raw, key_id=key_id, signature_b64=expired_sig,
                current_version="1.2.1", highest_seen_version="1.2.1", policy=policy,
            )
        self.assertEqual(exp_err.exception.code, UpdateBlockReason.MANIFEST_EXPIRED)
        # 90-day default and 180-day maximum accepted; >180-day rejected.
        default_manifest, default_raw = build_manifest_payload(
            version="1.2.2", installer_path=self.setup, portable_path=self.portable,
            require_authenticode=False,
        )
        self.assertEqual(DEFAULT_MANIFEST_LIFETIME_DAYS, 90)
        self.assertEqual(MAX_MANIFEST_LIFETIME_DAYS, 180)
        max_raw = build_manifest_payload(
            version="1.2.2", installer_path=self.setup, portable_path=self.portable,
            require_authenticode=False, expires_days=MAX_MANIFEST_LIFETIME_DAYS,
        )[1]
        self.assertEqual(
            verify_manifest_and_signature(
                manifest_bytes=max_raw, key_id=key_id,
                signature_b64=sign_manifest_bytes(max_raw, self.key_bytes),
                current_version="1.2.1", highest_seen_version="1.2.1", policy=policy,
            ).version,
            "1.2.2",
        )
        with self.assertRaises(ValueError):
            build_manifest_payload(
                version="1.2.2", installer_path=self.setup, portable_path=self.portable,
                require_authenticode=False, expires_days=MAX_MANIFEST_LIFETIME_DAYS + 1,
            )
        # Expired manifests remain cryptographically verifiable for exact-source rollback.
        rollback_manifest = verify_release_manifest_signature(
            manifest_bytes=expired_raw, key_id=key_id, signature_b64=expired_sig, policy=policy,
        )
        self.assertEqual(rollback_manifest.version, "1.2.2")

        revoked = TrustPolicy(
            trust_roots=policy.trust_roots, revoked_key_ids=frozenset({key_id}),
            require_authenticode_for_installer=False, require_manifest_expiry=True,
        )
        with self.assertRaises(UpdateError):
            verify_release_manifest_signature(
                manifest_bytes=valid_raw, key_id=key_id, signature_b64=signature, policy=revoked,
            )
        expired_key = TrustPolicy(
            trust_roots=(TrustRootKey(
                key_id, public_b64,
                not_before=(now - timedelta(days=30)).isoformat(),
                not_after=(now - timedelta(days=1)).isoformat(),
            ),),
            require_authenticode_for_installer=False, require_manifest_expiry=True,
        )
        with self.assertRaises(UpdateError):
            verify_manifest_and_signature(
                manifest_bytes=valid_raw, key_id=key_id, signature_b64=signature,
                current_version="1.2.1", highest_seen_version="1.2.1", policy=expired_key,
            )

    def test_installed_recovery_replaces_an_incomplete_install_directory(self) -> None:
        self.policy = TrustPolicy(
            trust_roots=self.policy.trust_roots,
            require_authenticode_for_installer=False,
            require_manifest_expiry=True,
        )
        self.raw = build_manifest_payload(
            version="1.2.2", installer_path=self.setup, portable_path=self.portable,
            require_authenticode=False,
        )[1]
        self.sig = json.dumps({
            "key_id": "fixture", "signature_b64": sign_manifest_bytes(self.raw, self.key_bytes),
        }).encode()
        updates = self.root / "updates"
        self.cache = updates / "rollback"
        self.prepare()
        install_dir = self.root / "PartialInstall"
        install_dir.mkdir()
        (install_dir / "MCPApp.exe").write_bytes(b"PARTIAL")
        tx = UpdateTransaction(
            tx_id="tx-installed-partial", state=UpdateState.ROLLING_BACK, install_type="installed",
            source_version="1.2.2", target_version="1.2.3", install_dir=str(install_dir),
        )
        state_path = updates / "state.json"
        UpdaterPersistentState(active_transaction=tx).save(state_path)

        def install(_cmd: list[str], _env: dict[str, str]) -> int:
            (install_dir / "MCPApp.exe").write_bytes(self.exe.read_bytes())
            (install_dir / "_internal").mkdir(exist_ok=True)
            (install_dir / "unins000.exe").write_bytes(b"uninstaller")
            return 0

        with patch("app.updater.helper._default_run_installer", side_effect=install):
            result = _recover_installed_tx(
                tx, install_dir, updates, state_path, self.policy,
                lambda directory, _data: (directory / "MCPApp.exe").read_bytes() == self.exe.read_bytes(),
            )
        self.assertEqual(result.state, UpdateState.ROLLED_BACK)
        self.assertEqual((install_dir / "MCPApp.exe").read_bytes(), self.exe.read_bytes())

    def test_key_rotation_accepts_overlapping_new_root_without_replacing_old_root(self) -> None:
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)
        next_key = Ed25519PrivateKey.generate()
        next_public = next_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )
        next_id = "fixture-next"
        policy = TrustPolicy(
            trust_roots=(
                self.policy.trust_roots[0],
                TrustRootKey(
                    next_id, base64.b64encode(next_public).decode("ascii"),
                    not_before=(now - timedelta(days=1)).isoformat(),
                    not_after=(now + timedelta(days=365)).isoformat(),
                ),
            ),
            require_authenticode_for_installer=False,
            require_manifest_expiry=True,
        )
        _, raw = build_manifest_payload(
            version="1.2.2", installer_path=self.setup, portable_path=self.portable,
            require_authenticode=False,
        )
        signature = sign_manifest_bytes(raw, next_key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption(),
        ))
        verified = verify_manifest_and_signature(
            manifest_bytes=raw, key_id=next_id, signature_b64=signature,
            current_version="1.2.1", highest_seen_version="1.2.1", policy=policy,
        )
        self.assertEqual(verified.version, "1.2.2")
        self.assertEqual(len(policy.trust_roots), 2)

    def test_owner_keygen_encrypted_and_local_signing(self) -> None:
        # All private material here is ephemeral test data and must never become a production root.
        directory = self.root / "owner-test-key"
        password = b"fixture-passphrase-not-production"
        public = create_keypair(directory, password)
        private = directory / "mcpapp-update-private.pem"
        self.assertTrue(private.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        self.assertEqual(json.loads((directory / "mcpapp-update-public.json").read_bytes()), public)
        with self.assertRaises((ValueError, TypeError)):
            serialization.load_pem_private_key(private.read_bytes(), password=None)
        with self.assertRaises(FileExistsError):
            create_keypair(directory, password)
        policy = TrustPolicy(
            trust_roots=(TrustRootKey(public["key_id"], public["public_key_b64"]),),
            require_authenticode_for_installer=False,
            require_manifest_expiry=True,
        )
        output = self.root / "offline-manifest.json"
        args = [
            "--version", "1.2.2", "--installer", str(self.setup), "--portable", str(self.portable),
            "--output", str(output), "--app-exe", str(self.exe), "--require-production-signature",
            "--key-id", public["key_id"], "--signing-key-file", str(private),
        ]
        with patch(
            "tools.release_manifest.TrustPolicy.production_default", return_value=policy,
        ), patch("tools.release_manifest.sys.stdin.isatty", return_value=True), patch(
            "tools.release_manifest.sys.stdout.isatty", return_value=True,
        ), patch("tools.release_manifest.getpass.getpass", return_value=password.decode("ascii")):
            self.assertEqual(release_manifest_main(args), 0)
            self.assertTrue(output.with_name("offline-manifest.json.sig").is_file())
        manifest = json.loads(output.read_bytes())
        self.assertEqual(manifest["schema_version"], 2)
        self.assertTrue(manifest["expires_at"])

    def test_portable_rollback_requires_exact_signed_source_before_execution(self) -> None:
        policy = TrustPolicy(
            trust_roots=self.policy.trust_roots,
            require_authenticode_for_installer=False,
            require_signed_portable_source=True,
        )
        self.assets.append(self.portable.name)
        source = self.root / "source"
        source.mkdir()
        (source / "MCPApp.exe").write_bytes(self.exe.read_bytes())
        cache = self.cache / "portable"
        kwargs = dict(current_version="1.2.2", policy=policy,
                      cancel_event=threading.Event(), fetch_bytes=self.fetch,
                      open_url=lambda *_a, **_kw: io.BytesIO(self.portable.read_bytes()))
        prepare_portable_rollback(cache, source, **kwargs)
        verify_portable_source(cache, source, expected_version="1.2.2", policy=policy)
        # Extra executable or a modified byte must be rejected before any self-test.
        (source / "extra.dll").write_bytes(b"unexpected")
        with self.assertRaises(UpdateError):
            verify_portable_source(cache, source, expected_version="1.2.2", policy=policy)
        (source / "extra.dll").unlink()
        (source / "MCPApp.exe").write_bytes(b"tampered")
        with self.assertRaises(UpdateError):
            prepare_portable_rollback(cache, source, **kwargs)
        (source / "MCPApp.exe").write_bytes(self.exe.read_bytes())
        (cache / "1.2.2" / self.portable.name).write_bytes(b"tampered archive")
        with self.assertRaises(UpdateError):
            verify_portable_source(cache, source, expected_version="1.2.2", policy=policy)

    def test_boot_recovery_after_power_loss_with_missing_install_and_expired_transaction_manifest(self) -> None:
        from datetime import datetime, timedelta, timezone

        policy = TrustPolicy(
            trust_roots=self.policy.trust_roots,
            require_authenticode_for_installer=False,
            require_signed_portable_source=True,
            require_manifest_expiry=True,
        )
        self.assets.append(self.portable.name)
        updates = self.root / "updates"
        source_cache = updates / "rollback" / "portable"
        backup_dir = self.root / ".MCPApp-old-tx-power"
        install_dir = self.root / "MCPApp"
        backup_dir.mkdir()
        (backup_dir / "MCPApp.exe").write_bytes(self.exe.read_bytes())
        (backup_dir / "_internal").mkdir()
        prepare_portable_rollback(
            source_cache, backup_dir, current_version="1.2.2", policy=policy,
            cancel_event=threading.Event(), fetch_bytes=self.fetch,
            open_url=lambda *_a, **_kw: io.BytesIO(self.portable.read_bytes()),
        )

        target_setup = self.root / "MCPApp-Setup-1.2.3.exe"
        target_portable = self.root / "MCPApp-1.2.3-portable.zip"
        target_setup.write_bytes(b"SETUP-1.2.3")
        with zipfile.ZipFile(target_portable, "w") as archive:
            archive.write(self.exe, "MCPApp/MCPApp.exe")
        target_raw = build_manifest_payload(
            version="1.2.3", installer_path=target_setup, portable_path=target_portable,
            published_at=(datetime.now(timezone.utc) - timedelta(days=20)).isoformat(),
            require_authenticode=False, expires_days=14,
        )[1]
        manifest_dir = updates / "manifests" / "1.2.3"
        manifest_dir.mkdir(parents=True)
        (manifest_dir / "update-manifest.json").write_bytes(target_raw)
        (manifest_dir / "update-manifest.json.sig").write_text(json.dumps({
            "key_id": "fixture", "signature_b64": sign_manifest_bytes(target_raw, self.key_bytes),
        }), encoding="utf-8")

        tx = UpdateTransaction(
            tx_id="tx-power", state=UpdateState.ROLLING_BACK, install_type="portable",
            source_version="1.2.2", target_version="1.2.3",
            install_dir=str(install_dir), backup_dir=str(backup_dir),
        )
        state_path = updates / "state.json"
        UpdaterPersistentState(highest_seen_version="1.2.2", active_transaction=tx).save(state_path)
        result = recover_interrupted_update_on_boot(
            state_path, updates, install_dir=install_dir, policy=policy,
            verify_callback=lambda d, _dd: (d / "MCPApp.exe").read_bytes() == self.exe.read_bytes(),
        )
        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual(result.state, UpdateState.ROLLED_BACK)
        self.assertTrue(install_dir.is_dir())
        self.assertEqual((install_dir / "MCPApp.exe").read_bytes(), self.exe.read_bytes())
        self.assertFalse(backup_dir.exists())

    def test_portable_source_signature_cannot_be_omitted(self) -> None:
        source = self.root / "source"
        source.mkdir()
        (source / "MCPApp.exe").write_bytes(self.exe.read_bytes())
        policy = TrustPolicy(trust_roots=self.policy.trust_roots, require_authenticode_for_installer=False,
                             require_signed_portable_source=True)
        self.assets.remove("update-manifest.json.sig")
        self.assets.append(self.portable.name)
        with self.assertRaises(UpdateError) as missing:
            prepare_portable_rollback(
                self.cache / "portable", source, current_version="1.2.2", policy=policy,
                cancel_event=threading.Event(), fetch_bytes=self.fetch,
                open_url=lambda *_a, **_kw: io.BytesIO(self.portable.read_bytes()),
            )
        self.assertEqual(missing.exception.code, UpdateBlockReason.SIGNATURE_INVALID)

    def test_real_build_portable_layout_with_notices_passes_and_rejects_foreign_files(self) -> None:
        real_zip = self.root / "MCPApp-1.2.2-portable.zip"
        with zipfile.ZipFile(real_zip, "w") as zf:
            zf.writestr("MCPApp/MCPApp.exe", self.exe.read_bytes())
            zf.writestr("MCPApp/_internal/core.pyd", b"CORE")
            zf.writestr("MCPApp/LICENSE", b"GPL-3.0")
            zf.writestr("MCPApp/licenses-and-source/NOTICE-INVENTORY.json", b"{}")
        self.portable.write_bytes(real_zip.read_bytes())
        self.policy = TrustPolicy(
            trust_roots=self.policy.trust_roots,
            require_authenticode_for_installer=False,
            require_signed_portable_source=True,
            require_manifest_expiry=True,
        )
        policy = self.policy
        self.raw = build_manifest_payload(
            version="1.2.2", installer_path=self.setup, portable_path=self.portable,
            require_authenticode=False,
        )[1]
        self.sig = json.dumps({
            "key_id": "fixture", "signature_b64": sign_manifest_bytes(self.raw, self.key_bytes),
        }).encode()
        self.prepare()

        portable_dir = self.root / "RealPortable"
        portable_dir.mkdir()
        (portable_dir / "MCPApp.exe").write_bytes(self.exe.read_bytes())
        (portable_dir / "_internal").mkdir()
        (portable_dir / "_internal" / "core.pyd").write_bytes(b"CORE")
        (portable_dir / "LICENSE").write_bytes(b"GPL-3.0")
        (portable_dir / "licenses-and-source").mkdir()
        (portable_dir / "licenses-and-source" / "NOTICE-INVENTORY.json").write_bytes(b"{}")

        env = detect_install_environment(frozen=True, app_dir=portable_dir, current_version="1.2.2", policy=policy)
        self.assertEqual(env.install_type, "portable")
        self.assertEqual(env.block_reasons, ())

        runtime = self.root / "runtime-subset"
        runtime.mkdir()
        (runtime / "MCPApp.exe").write_bytes(self.exe.read_bytes())
        (runtime / "_internal").mkdir()
        (runtime / "_internal" / "core.pyd").write_bytes(b"CORE")
        verify_portable_runtime_subset(self.cache, runtime, expected_version="1.2.2", policy=policy)

        # Installed runtime check passes intact tree and rejects tampered exe or extra _internal DLL before launch.
        installed_dir = self.root / "RealInstalled"
        installed_dir.mkdir()
        (installed_dir / "MCPApp.exe").write_bytes(self.exe.read_bytes())
        (installed_dir / "unins000.exe").write_bytes(b"UNINS")
        (installed_dir / "_internal").mkdir()
        (installed_dir / "_internal" / "core.pyd").write_bytes(b"CORE")
        verify_installed_runtime_files(self.cache, installed_dir, expected_version="1.2.2", policy=policy)

        (installed_dir / "_internal" / "evil.dll").write_bytes(b"EVIL")
        with self.assertRaises(UpdateError) as extra_err:
            verify_installed_runtime_files(self.cache, installed_dir, expected_version="1.2.2", policy=policy)
        self.assertEqual(extra_err.exception.code, UpdateBlockReason.HASH_MISMATCH)
        (installed_dir / "_internal" / "evil.dll").unlink()

        (installed_dir / "MCPApp.exe").write_bytes(b"TAMPERED")
        with self.assertRaises(UpdateError) as tampered_err:
            verify_installed_runtime_files(self.cache, installed_dir, expected_version="1.2.2", policy=policy)
        self.assertEqual(tampered_err.exception.code, UpdateBlockReason.HASH_MISMATCH)

        # Unexpected root binary inside archive itself must be rejected.
        bad_zip = self.root / "bad-root.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("MCPApp/MCPApp.exe", self.exe.read_bytes())
            zf.writestr("MCPApp/unexpected.dll", b"BAD")
        self.portable.write_bytes(bad_zip.read_bytes())
        self.raw = build_manifest_payload(
            version="1.2.2", installer_path=self.setup, portable_path=self.portable,
            require_authenticode=False,
        )[1]
        self.sig = json.dumps({
            "key_id": "fixture", "signature_b64": sign_manifest_bytes(self.raw, self.key_bytes),
        }).encode()
        bad_cache = self.root / "bad-cache"
        with patch("app.updater.detector._rollback_policy_ready", return_value=True):
            prepare_installed_rollback(
                bad_cache, current_version="1.2.2", policy=policy,
                cancel_event=threading.Event(), fetch_bytes=self.fetch,
                open_url=lambda req, **_kw: io.BytesIO(
                    self.portable.read_bytes() if self.portable.name in (
                        req.full_url if hasattr(req, "full_url") else str(req)
                    ) else self.setup.read_bytes()
                ),
            )
        with self.assertRaises(UpdateError):
            verify_portable_runtime_subset(bad_cache, runtime, expected_version="1.2.2", policy=policy)

    def _setup_installed_cli_fixture(
        self, name: str = "default",
    ) -> tuple[Path, Path, Path, TrustPolicy, bytes, bytes, Path, Path]:
        src_ver = __version__
        tgt_ver = "99.0.0"
        policy = TrustPolicy(
            trust_roots=self.policy.trust_roots,
            require_authenticode_for_installer=False,
            require_signed_portable_source=True,
            require_manifest_expiry=True,
        )
        case_root = self.root / f"cli-{name}"
        data_dir = case_root / "installed-cli-data"
        updates = data_dir / "updates"
        install_dir = case_root / "InstalledTargetDir"
        install_dir.mkdir(parents=True)

        src_exe = b"MZ-SOURCE-EXE"
        src_core = b"CORE-SOURCE-DLL"
        src_setup = case_root / f"MCPApp-Setup-{src_ver}.exe"
        src_setup.write_bytes(b"SETUP-SOURCE")
        src_port = case_root / f"MCPApp-{src_ver}-portable.zip"
        with zipfile.ZipFile(src_port, "w") as zf:
            zf.writestr("MCPApp/MCPApp.exe", src_exe)
            zf.writestr("MCPApp/_internal/core.dll", src_core)
            zf.writestr("MCPApp/LICENSE", b"GPL-3.0")
            zf.writestr("MCPApp/licenses-and-source/NOTICE-INVENTORY.json", b"{}")
        src_raw = build_manifest_payload(
            version=src_ver, installer_path=src_setup, portable_path=src_port, require_authenticode=False,
        )[1]
        src_sig = json.dumps({
            "key_id": "fixture", "signature_b64": sign_manifest_bytes(src_raw, self.key_bytes),
        }).encode("utf-8")

        rb_ver_dir = updates / "rollback" / src_ver
        rb_ver_dir.mkdir(parents=True)
        (rb_ver_dir / src_setup.name).write_bytes(src_setup.read_bytes())
        (rb_ver_dir / src_port.name).write_bytes(src_port.read_bytes())
        (rb_ver_dir / "update-manifest.json").write_bytes(src_raw)
        (rb_ver_dir / "update-manifest.json.sig").write_bytes(src_sig)

        tgt_exe = b"MZ-TARGET-EXE"
        tgt_core = b"CORE-TARGET-DLL"
        tgt_setup = updates / "downloads" / f"MCPApp-Setup-{tgt_ver}.exe"
        tgt_setup.parent.mkdir(parents=True, exist_ok=True)
        tgt_setup.write_bytes(b"SETUP-TARGET")
        tgt_port = updates / "downloads" / f"MCPApp-{tgt_ver}-portable.zip"
        with zipfile.ZipFile(tgt_port, "w") as zf:
            zf.writestr("MCPApp/MCPApp.exe", tgt_exe)
            zf.writestr("MCPApp/_internal/core.dll", tgt_core)
            zf.writestr("MCPApp/LICENSE", b"GPL-3.0")
            zf.writestr("MCPApp/licenses-and-source/NOTICE-INVENTORY.json", b"{}")
        tgt_raw = build_manifest_payload(
            version=tgt_ver, installer_path=tgt_setup, portable_path=tgt_port, require_authenticode=False,
        )[1]
        tgt_sig = json.dumps({
            "key_id": "fixture", "signature_b64": sign_manifest_bytes(tgt_raw, self.key_bytes),
        }).encode("utf-8")
        manifest_dir = updates / "manifests" / tgt_ver
        manifest_dir.mkdir(parents=True)
        (manifest_dir / "update-manifest.json").write_bytes(tgt_raw)
        (manifest_dir / "update-manifest.json.sig").write_bytes(tgt_sig)

        (install_dir / "MCPApp.exe").write_bytes(src_exe)
        (install_dir / "unins000.exe").write_bytes(b"UNINS")
        (install_dir / "unins000.dat").write_bytes(b"DAT")
        (install_dir / "_internal").mkdir()
        (install_dir / "_internal" / "core.dll").write_bytes(src_core)
        (install_dir / "LICENSE").write_bytes(b"GPL-3.0")
        (install_dir / "licenses-and-source").mkdir()
        (install_dir / "licenses-and-source" / "NOTICE-INVENTORY.json").write_bytes(b"{}")
        return data_dir, updates, install_dir, policy, src_exe, tgt_exe, src_setup, tgt_setup

    def _write_cli_plan(self, updates: Path, install_dir: Path, tx_id: str, *, target_ver: str = "99.0.0") -> Path:
        h_dir = updates / "helper_run" / tx_id
        h_dir.mkdir(parents=True, exist_ok=True)
        plan_path = h_dir / "plan.json"
        plan_path.write_text(
            json.dumps({
                "tx_id": tx_id,
                "install_type": "installed",
                "install_dir": str(install_dir),
                "target_version": target_ver,
                "expected_token": "tok-inst",
                "issued_at": time.time(),
                "parent_identity": {
                    "pid": 99999999,
                    "create_time": 1000.0,
                    "executable": str(install_dir / "MCPApp.exe"),
                    "captured_at": 1000.0,
                },
                "restart_gui": True,
            }),
            encoding="utf-8",
        )
        return plan_path

    def test_installed_cli_target_hash_rejection_preserves_recovery_journal(self) -> None:
        data_dir, updates, install_dir, policy, src_exe, _tgt_exe, _src_setup, _tgt_setup = (
            self._setup_installed_cli_fixture()
        )
        target = updates / "downloads" / "MCPApp-Setup-99.0.0.exe"
        raw = target.read_bytes()
        target.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        plan_path = self._write_cli_plan(updates, install_dir, "tx-target-hash")
        with (
            patch.dict(os.environ, {"MCP_UPDATER_HANDOFF_TOKEN": "tok-inst"}),
            patch("app.updater.helper._is_gui_mutex_held", return_value=False),
            patch("app.updater.helper._default_run_installer") as installer,
            patch("app.updater.helper.verify_updated_binary") as verify_bin,
            patch("app.updater.helper._maybe_restart_gui") as restart,
            patch("app.updater.recovery_startup.clear_recovery_helper") as clear_recovery,
        ):
            rc = run_apply_update_cli(["--plan", str(plan_path)], _policy_override=policy,
                                      _data_dir_override=data_dir)
        self.assertEqual(rc, 6)
        installer.assert_not_called()
        verify_bin.assert_not_called()
        restart.assert_not_called()
        clear_recovery.assert_not_called()
        self.assertEqual((install_dir / "MCPApp.exe").read_bytes(), src_exe)
        state = UpdaterPersistentState.load(updates / "state.json")
        self.assertIsNotNone(state.active_transaction)
        assert state.active_transaction is not None
        self.assertEqual(state.active_transaction.state, UpdateState.PREPARED)
        self.assertFalse(plan_path.exists())

    def test_installed_cli_tx_never_executes_source_exe_before_crypto_verification(self) -> None:
        data_dir, updates, install_dir, policy, src_exe, _tgt_exe, _src_setup, _tgt_setup = (
            self._setup_installed_cli_fixture()
        )
        # 1) Tampered source MCPApp.exe must fail with exit 6 and NEVER invoke _query_binary_version/subprocess.
        (install_dir / "MCPApp.exe").write_bytes(b"TROJAN-SOURCE-EXE")
        p1 = self._write_cli_plan(updates, install_dir, "tx-src-tamper")
        with (
            patch.dict(os.environ, {"MCP_UPDATER_HANDOFF_TOKEN": "tok-inst"}),
            patch("app.updater.helper._is_gui_mutex_held", return_value=False),
            patch("app.updater.helper._query_binary_version") as query_ver,
            patch("app.updater.helper.verify_updated_binary") as selftest_bin,
            patch("app.updater.helper._maybe_restart_gui") as restart_gui,
            patch("app.updater.helper.subprocess.Popen") as popen,
        ):
            rc = run_apply_update_cli(["--plan", str(p1)], _policy_override=policy, _data_dir_override=data_dir)
        self.assertEqual(rc, 6)
        query_ver.assert_not_called()
        selftest_bin.assert_not_called()
        restart_gui.assert_not_called()
        popen.assert_not_called()

        # 2) Restore EXE but plant extra DLL inside _internal and root -> still never executes source binary.
        (install_dir / "MCPApp.exe").write_bytes(src_exe)
        (install_dir / "extra.dll").write_bytes(b"SIDELOAD")
        p2 = self._write_cli_plan(updates, install_dir, "tx-src-dll")
        with (
            patch.dict(os.environ, {"MCP_UPDATER_HANDOFF_TOKEN": "tok-inst"}),
            patch("app.updater.helper._is_gui_mutex_held", return_value=False),
            patch("app.updater.helper._query_binary_version") as query_ver,
            patch("app.updater.helper.verify_updated_binary") as selftest_bin,
            patch("app.updater.helper.subprocess.Popen") as popen,
        ):
            rc2 = run_apply_update_cli(["--plan", str(p2)], _policy_override=policy, _data_dir_override=data_dir)
        self.assertEqual(rc2, 6)
        query_ver.assert_not_called()
        selftest_bin.assert_not_called()
        popen.assert_not_called()

    def test_installed_cli_tx_verifies_target_runtime_before_selftest_and_rejects_tampered_exe_or_dll(self) -> None:
        src_ver = __version__
        tgt_ver = "99.0.0"

        def _write_clean_tree(install_dir: Path, exe_bytes: bytes, core_bytes: bytes) -> None:
            (install_dir / "MCPApp.exe").write_bytes(exe_bytes)
            (install_dir / "_internal").mkdir(exist_ok=True)
            (install_dir / "_internal" / "core.dll").write_bytes(core_bytes)
            (install_dir / "unins000.exe").write_bytes(b"UNINS")
            (install_dir / "unins000.dat").write_bytes(b"DAT")

        for mode in ("tampered_target_exe", "tampered_target_dll", "extra_root_dll", "nested_notice_dll"):
            data_dir, updates, install_dir, policy, src_exe, tgt_exe, src_setup, tgt_setup = (
                self._setup_installed_cli_fixture(mode)
            )
            plan_path = self._write_cli_plan(updates, install_dir, f"tx-{mode}")

            def _installer_runner(cmd: list[str], _env: dict[str, str], _m: str = mode,
                                  _s_exe: bytes = src_exe, _t_exe: bytes = tgt_exe,
                                  _t_setup: str = tgt_setup.name, _inst: Path = install_dir) -> int:
                exe_name = Path(cmd[0]).name
                if exe_name == _t_setup:
                    _write_clean_tree(
                        _inst,
                        b"TROJAN-TARGET" if _m == "tampered_target_exe" else _t_exe,
                        b"TROJAN-CORE" if _m == "tampered_target_dll" else b"CORE-TARGET-DLL",
                    )
                    if _m == "extra_root_dll":
                        (_inst / "version.dll").write_bytes(b"HIJACK")
                    elif _m == "nested_notice_dll":
                        (_inst / "licenses-and-source" / "hijack.dll").write_bytes(b"HIJACK")
                    return 0
                (_inst / "licenses-and-source" / "hijack.dll").unlink(missing_ok=True)
                (_inst / "version.dll").unlink(missing_ok=True)
                _write_clean_tree(_inst, _s_exe, b"CORE-SOURCE-DLL")
                return 0

            with (
                patch.dict(os.environ, {"MCP_UPDATER_HANDOFF_TOKEN": "tok-inst"}),
                patch("app.updater.helper._is_gui_mutex_held", return_value=False),
                patch("app.updater.helper._query_binary_version") as query_ver,
                patch("app.updater.helper._default_run_installer", side_effect=_installer_runner),
                patch("app.updater.helper.verify_updated_binary", return_value=True) as verify_bin,
                patch("app.updater.helper._maybe_restart_gui") as restart_gui,
            ):
                rc = run_apply_update_cli(["--plan", str(plan_path)], _policy_override=policy, _data_dir_override=data_dir)
            self.assertEqual(rc, 1, msg=f"mode={mode}")
            query_ver.assert_not_called()
            # Target binary must NEVER be executed for --selftest when runtime is tampered/extra DLL exists.
            called_versions = [call.args[1] for call in verify_bin.call_args_list]
            self.assertNotIn(tgt_ver, called_versions, msg=f"mode={mode}")
            self.assertEqual(called_versions, [src_ver], msg=f"mode={mode}")
            restart_gui.assert_called_once_with(
                {
                    "tx_id": f"tx-{mode}",
                    "install_type": "installed",
                    "install_dir": str(install_dir),
                    "target_version": tgt_ver,
                    "expected_token": "tok-inst",
                    "issued_at": restart_gui.call_args.args[0]["issued_at"],
                    "parent_identity": {
                        "pid": 99999999,
                        "create_time": 1000.0,
                        "executable": str(install_dir / "MCPApp.exe"),
                        "captured_at": 1000.0,
                    },
                    "restart_gui": True,
                },
                install_dir.resolve(),
            )

        # If BOTH target and rollback deposit an unexpected DLL, neither binary may EVER be executed.
        data_dir, updates, install_dir, policy, src_exe, tgt_exe, src_setup, tgt_setup = (
            self._setup_installed_cli_fixture("both-bad")
        )
        plan_both = self._write_cli_plan(updates, install_dir, "tx-both-tampered")

        def _both_bad(cmd: list[str], _env: dict[str, str]) -> int:
            if Path(cmd[0]).name == tgt_setup.name:
                _write_clean_tree(install_dir, tgt_exe, b"CORE-TARGET-DLL")
            else:
                _write_clean_tree(install_dir, src_exe, b"CORE-SOURCE-DLL")
            (install_dir / "evil.dll").write_bytes(b"EVIL")
            return 0

        with (
            patch.dict(os.environ, {"MCP_UPDATER_HANDOFF_TOKEN": "tok-inst"}),
            patch("app.updater.helper._is_gui_mutex_held", return_value=False),
            patch("app.updater.helper._query_binary_version") as query_ver,
            patch("app.updater.helper._default_run_installer", side_effect=_both_bad),
            patch("app.updater.helper.verify_updated_binary") as verify_bin,
            patch("app.updater.helper._maybe_restart_gui") as restart_gui,
        ):
            rc_bad = run_apply_update_cli(["--plan", str(plan_both)], _policy_override=policy, _data_dir_override=data_dir)
        self.assertEqual(rc_bad, 1)
        query_ver.assert_not_called()
        verify_bin.assert_not_called()
        restart_gui.assert_not_called()
        st = UpdaterPersistentState.load(updates / "state.json")
        self.assertIsNone(st.active_transaction)
        self.assertIsNotNone(st.last_completed_tx)
        assert st.last_completed_tx is not None
        self.assertEqual(st.last_completed_tx["state"], UpdateState.FAILED)

    def test_installed_cli_tx_pre_restart_guard_blocks_gui_launch_on_post_commit_tamper(self) -> None:
        data_dir, updates, install_dir, policy, _src_exe, tgt_exe, _src_setup, _tgt_setup = (
            self._setup_installed_cli_fixture("post-commit-tamper")
        )
        plan_path = self._write_cli_plan(updates, install_dir, "tx-post-commit-tamper")

        def _clean_install(_cmd: list[str], _env: dict[str, str]) -> int:
            (install_dir / "MCPApp.exe").write_bytes(tgt_exe)
            (install_dir / "_internal" / "core.dll").write_bytes(b"CORE-TARGET-DLL")
            return 0

        def _tamper_after_selftest(tgt: Path, _ver: str, _dd: Path | None) -> bool:
            (tgt / "_internal" / "late.dll").write_bytes(b"LATE-INJECTION")
            return True

        with (
            patch.dict(os.environ, {"MCP_UPDATER_HANDOFF_TOKEN": "tok-inst"}),
            patch("app.updater.helper._is_gui_mutex_held", return_value=False),
            patch("app.updater.helper._default_run_installer", side_effect=_clean_install),
            patch("app.updater.helper.verify_updated_binary", side_effect=_tamper_after_selftest),
            patch("app.updater.helper._maybe_restart_gui") as restart_gui,
        ):
            rc = run_apply_update_cli(["--plan", str(plan_path)], _policy_override=policy, _data_dir_override=data_dir)
        self.assertEqual(rc, 6)
        restart_gui.assert_not_called()

    def test_verify_installed_runtime_from_zip_rejects_nested_executables_and_dotlocal(self) -> None:
        data_dir, updates, install_dir, _policy, _src_exe, tgt_exe, _src_setup, _tgt_setup = (
            self._setup_installed_cli_fixture("dotlocal")
        )
        zip_path = updates / "downloads" / "MCPApp-99.0.0-portable.zip"
        from app.updater.staging import compute_file_sha256

        sha = compute_file_sha256(zip_path)
        size = zip_path.stat().st_size
        (install_dir / "MCPApp.exe").write_bytes(tgt_exe)
        (install_dir / "_internal" / "core.dll").write_bytes(b"CORE-TARGET-DLL")
        verify_installed_runtime_from_zip(zip_path, install_dir, expected_sha256=sha, expected_size=size)

        (install_dir / "licenses-and-source" / "helper.ps1").write_bytes(b"evil")
        with self.assertRaises(UpdateError) as nested_err:
            verify_installed_runtime_from_zip(zip_path, install_dir, expected_sha256=sha, expected_size=size)
        self.assertEqual(nested_err.exception.code, UpdateBlockReason.FOREIGN_FILES_IN_INSTALL_DIR)
        (install_dir / "licenses-and-source" / "helper.ps1").unlink()

        dotlocal = install_dir / "MCPApp.exe.local"
        dotlocal.mkdir()
        with self.assertRaises(UpdateError) as dotlocal_err:
            verify_installed_runtime_from_zip(zip_path, install_dir, expected_sha256=sha, expected_size=size)
        self.assertEqual(dotlocal_err.exception.code, UpdateBlockReason.FOREIGN_FILES_IN_INSTALL_DIR)
