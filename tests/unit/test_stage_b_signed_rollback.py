"""Stage B: real Ed25519/hash checks, simulated Authenticode (no production keys)."""
from __future__ import annotations

import base64
import io
import json
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.updater.detector import verify_cached_rollback_bundle
from app.updater.models import TrustRootKey, UpdateBlockReason, UpdateError
from app.updater.rollback import prepare_installed_rollback
from app.updater.trust import AuthenticodeResult, TrustPolicy, sign_manifest_bytes
from tools.release_manifest import build_manifest_payload, main as release_manifest_main


class SignedRollbackPreparationTests(unittest.TestCase):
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
        self.assets = ["update-manifest.json", "update-manifest.json.sig", self.setup.name]
        self.calls: list[str] = []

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
                open_url=lambda *_a, **_kw: io.BytesIO(self.setup.read_bytes() if body is None else body),
            )
            self.assertIsNotNone(verify_cached_rollback_bundle(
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
        env = {"MCPAPP_UPDATER_KEY_ID": "fixture",
               "MCPAPP_UPDATER_ED25519_PRIV_B64": base64.b64encode(self.key_bytes).decode("ascii")}
        with patch.dict("os.environ", env):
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
