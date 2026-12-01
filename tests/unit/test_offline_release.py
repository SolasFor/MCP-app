"""Offline release approval binds the owner's signature to a specific CI artifact."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.updater.models import OFFICIAL_REPO, TrustRootKey, UpdateError
from app.updater.trust import TrustPolicy
from tools.offline_release import bind_candidate, canonical, create_approval, unpack_candidate, verify_approval


class OfflineReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.key = Ed25519PrivateKey.generate()
        pub = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )
        self.policy = TrustPolicy(trust_roots=(TrustRootKey("fixture", base64.b64encode(pub).decode()),),
                                  require_authenticode_for_installer=False)
        self.archive = self.root / "candidate.zip"
        self.version = "1.2.2"
        self.commit = "a" * 40
        self.run_id, self.artifact_id = 12, 34
        portable = io.BytesIO()
        with zipfile.ZipFile(portable, "w") as zf:
            zf.writestr("MCPApp/MCPApp.exe", b"MZ-FIXTURE")
        with zipfile.ZipFile(self.archive, "w") as zf:
            zf.writestr("dist/MCPApp-Setup-1.2.2.exe", b"MZ-SETUP-FIXTURE")
            zf.writestr("dist/MCPApp-1.2.2-portable.zip", portable.getvalue())
            zf.writestr("dist/update-manifest.json", "{}")
            zf.writestr("dist/SBOM.cdx.json", "{}")
            zf.writestr("dist/SHA256SUMS.txt", "fixture")
            zf.writestr("build/selftest.txt", "RESULT OK")
        repo = {"full_name": OFFICIAL_REPO, "id": 1}
        self.run = {
            "id": self.run_id, "status": "completed", "conclusion": "success",
            "head_sha": self.commit, "head_branch": "main", "path": ".github/workflows/build.yml",
            "event": "push", "repository": repo, "head_repository": repo,
        }
        self.artifact = {
            "id": self.artifact_id, "expired": False, "name": f"MCPApp-{self.version}",
            "digest": "sha256:" + hashlib.sha256(self.archive.read_bytes()).hexdigest(),
            "size_in_bytes": self.archive.stat().st_size,
            "workflow_run": {
                "id": self.run_id, "head_sha": self.commit, "head_branch": "main",
                "repository_id": 1, "head_repository_id": 1,
            },
        }

    def receipt(self) -> dict:
        return bind_candidate(self.archive, run=self.run, artifact=self.artifact,
                              commit=self.commit, version=self.version, run_id=self.run_id,
                              artifact_id=self.artifact_id)

    def test_valid_owner_approval_and_asset_substitution(self) -> None:
        receipt = self.receipt()
        inst, port = unpack_candidate(self.archive, self.root / "out", self.version)
        approval = create_approval(receipt, inst, port, key=self.key, key_id="fixture", policy=self.policy)
        manifest, signature = verify_approval(approval, receipt, inst, port, policy=self.policy)
        self.assertEqual(json.loads(manifest)["version"], self.version)
        self.assertFalse(json.loads(manifest)["installer"]["authenticode_required"])
        self.assertEqual(json.loads(signature)["key_id"], "fixture")
        with self.assertRaises(ValueError):
            verify_approval(approval, {**receipt, "artifact_id": 35}, inst, port, policy=self.policy)
        inst.write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            verify_approval(approval, receipt, inst, port, policy=self.policy)

    def test_bad_run_wrong_repository_and_wrong_digest_are_rejected(self) -> None:
        self.run["conclusion"] = "failure"
        with self.assertRaises(ValueError):
            self.receipt()
        self.run["conclusion"] = "success"
        self.run["head_repository"] = {"id": 2, "full_name": "fork/project"}
        with self.assertRaises(ValueError):
            self.receipt()
        self.run["head_repository"] = self.run["repository"]
        self.artifact["workflow_run"]["head_sha"] = "b" * 40
        with self.assertRaises(ValueError):
            self.receipt()
        self.artifact["workflow_run"]["head_sha"] = self.commit
        self.archive.write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            self.receipt()

    def test_bad_approval_wrong_key_and_revocation(self) -> None:
        receipt = self.receipt()
        inst, port = unpack_candidate(self.archive, self.root / "out", self.version)
        approval = create_approval(receipt, inst, port, key=self.key, key_id="fixture", policy=self.policy)
        obj = json.loads(approval)
        obj["approval_signature_b64"] = base64.b64encode(b"0" * 64).decode()
        with self.assertRaises(InvalidSignature):
            verify_approval(canonical(obj), receipt, inst, port, policy=self.policy)
        revoked = TrustPolicy(trust_roots=self.policy.trust_roots, revoked_key_ids=frozenset({"fixture"}),
                              require_authenticode_for_installer=False)
        with self.assertRaises(UpdateError):
            verify_approval(approval, receipt, inst, port, policy=revoked)
        with self.assertRaises(UpdateError):
            create_approval(receipt, inst, port, key=Ed25519PrivateKey.generate(), key_id="fixture",
                            policy=self.policy)
        with self.assertRaises(ValueError):
            verify_approval(approval, receipt, inst, port, policy=TrustPolicy())

    def test_unexpected_archive_members_rejected(self) -> None:
        with zipfile.ZipFile(self.archive, "a") as zf:
            zf.writestr("../unsafe.exe", b"MZ")
        with self.assertRaises(ValueError):
            unpack_candidate(self.archive, self.root / "out", self.version)
        self.assertFalse((self.root / "unsafe.exe").exists())


if __name__ == "__main__":
    unittest.main()
