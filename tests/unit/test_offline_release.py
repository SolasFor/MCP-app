"""Offline release approval binds the owner's signature to a specific CI artifact."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.updater.models import OFFICIAL_REPO, TrustRootKey, UpdateBlockReason, UpdateError
from app.updater.trust import TrustPolicy, sign_manifest_bytes, verify_manifest_and_signature
from tools.offline_release import (
    bind_candidate,
    bind_published_release,
    canonical,
    create_approval,
    create_manifest_refresh_approval,
    unpack_candidate,
    verify_approval,
    verify_manifest_refresh_approval,
)
from tools.release_manifest import build_manifest_payload


class OfflineReleaseTests(unittest.TestCase):
    def test_approval_reader_rejects_non_json_and_outside_roots(self) -> None:
        from unittest.mock import patch
        from tools.offline_release import _read_approval_file

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowed = root / "allowed"
            allowed.mkdir()
            good = allowed / "approval.json"
            good.write_bytes(b"{}")
            wrong_type = allowed / "approval.txt"
            wrong_type.write_bytes(b"{}")
            outside = root / "outside.json"
            outside.write_bytes(b"{}")
            with patch("tools.offline_release.tempfile.gettempdir", return_value=str(allowed)):
                self.assertEqual(_read_approval_file(good), b"{}")
                with self.assertRaises(ValueError):
                    _read_approval_file(wrong_type)
                with self.assertRaises(ValueError):
                    _read_approval_file(outside)

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.key = Ed25519PrivateKey.generate()
        pub = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )
        self.policy = TrustPolicy(trust_roots=(TrustRootKey("fixture", base64.b64encode(pub).decode()),),
                                  require_authenticode_for_installer=False,
                                  require_manifest_expiry=True, require_signed_portable_source=True)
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
            zf.writestr(
                "dist/SBOM.cdx.json",
                json.dumps({"bomFormat": "CycloneDX", "metadata": {"component": {"version": self.version}}}),
            )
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
                              require_authenticode_for_installer=False,
                              require_manifest_expiry=True, require_signed_portable_source=True)
        with self.assertRaises(UpdateError):
            verify_approval(approval, receipt, inst, port, policy=revoked)
        with self.assertRaises(UpdateError):
            create_approval(receipt, inst, port, key=Ed25519PrivateKey.generate(), key_id="fixture",
                            policy=self.policy)
        with self.assertRaises(ValueError):
            verify_approval(approval, receipt, inst, port, policy=TrustPolicy())

    def test_approval_requires_full_ed25519_only_production_policy(self) -> None:
        receipt = self.receipt()
        inst, port = unpack_candidate(self.archive, self.root / "out", self.version)
        incomplete = TrustPolicy(
            trust_roots=self.policy.trust_roots,
            require_authenticode_for_installer=False,
        )
        with self.assertRaises(ValueError):
            create_approval(receipt, inst, port, key=self.key, key_id="fixture", policy=incomplete)

    def test_unexpected_archive_members_rejected(self) -> None:
        with zipfile.ZipFile(self.archive, "a") as zf:
            zf.writestr("../unsafe.exe", b"MZ")
        with self.assertRaises(ValueError):
            unpack_candidate(self.archive, self.root / "out", self.version)
        self.assertFalse((self.root / "unsafe.exe").exists())

    def test_extra_unsigned_envelope_keys_and_sbom_mismatch_rejected(self) -> None:
        receipt = self.receipt()
        inst, port = unpack_candidate(self.archive, self.root / "out-ok", self.version)
        approval = create_approval(receipt, inst, port, key=self.key, key_id="fixture", policy=self.policy)
        obj = json.loads(approval)
        obj["extra_unsigned"] = "evil"
        with self.assertRaises(ValueError):
            verify_approval(canonical(obj), receipt, inst, port, policy=self.policy)

        bad_sbom_archive = self.root / "bad-sbom.zip"
        with zipfile.ZipFile(self.archive, "r") as src_zf, zipfile.ZipFile(bad_sbom_archive, "w") as dst_zf:
            for item in src_zf.infolist():
                if item.filename == "dist/SBOM.cdx.json":
                    dst_zf.writestr(item, json.dumps({"metadata": {"component": {"version": "9.9.9"}}}))
                else:
                    dst_zf.writestr(item, src_zf.read(item.filename))
        with self.assertRaises(ValueError):
            unpack_candidate(bad_sbom_archive, self.root / "out-bad-sbom", self.version)

    def test_metadata_redirect_strips_token_on_foreign_host(self) -> None:
        import urllib.request
        from tools.offline_release import _MetadataRedirect

        handler = _MetadataRedirect()
        req = urllib.request.Request(
            "https://api.github.com/repos/SolasFor/MCP-app/actions/runs/1",
            headers={"Authorization": "Bearer secret", "Cookie": "c=1"},
        )
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://api.github.com/evil")
        redirected = handler.redirect_request(req, None, 302, "Found", {}, "https://objects.githubusercontent.com/blob")
        assert redirected is not None
        self.assertNotIn("Authorization", redirected.headers)
        self.assertNotIn("Cookie", redirected.headers)

    def test_manifest_refresh_extends_expired_manifest_without_changing_binaries(self) -> None:
        inst, port = unpack_candidate(self.archive, self.root / "pub", self.version)
        old_published = (datetime.now(timezone.utc) - timedelta(days=95)).isoformat()
        _, prev_raw = build_manifest_payload(
            version=self.version,
            installer_path=inst,
            portable_path=port,
            min_supported_version="1.2.2",
            changelog="Stable 1.2.2",
            published_at=old_published,
            require_authenticode=False,
            expires_days=90,
        )
        key_bytes = self.key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption(),
        )
        prev_sig = json.dumps(
            {"key_id": "fixture", "signature_b64": sign_manifest_bytes(prev_raw, key_bytes)},
            sort_keys=True,
        ).encode("utf-8")

        # Expired original manifest is rejected for fresh installs before refresh.
        with self.assertRaises(UpdateError) as exp_err:
            verify_manifest_and_signature(
                manifest_bytes=prev_raw,
                key_id="fixture",
                signature_b64=json.loads(prev_sig)["signature_b64"],
                current_version="1.2.1",
                highest_seen_version="1.2.1",
                policy=self.policy,
            )
        self.assertEqual(exp_err.exception.code, UpdateBlockReason.MANIFEST_EXPIRED)

        release = {
            "id": 99,
            "tag_name": f"v{self.version}",
            "target_commitish": self.commit,
            "draft": False,
            "prerelease": False,
            "assets": [
                {"name": inst.name, "size": inst.stat().st_size, "digest": "sha256:" + hashlib.sha256(inst.read_bytes()).hexdigest()},
                {"name": port.name, "size": port.stat().st_size, "digest": "sha256:" + hashlib.sha256(port.read_bytes()).hexdigest()},
                {"name": "SBOM.cdx.json", "size": 10},
                {"name": "update-manifest.json", "size": len(prev_raw)},
                {"name": "update-manifest.json.sig", "size": len(prev_sig)},
            ],
        }
        receipt, prev_manifest = bind_published_release(
            release,
            tag_commit=self.commit,
            inst=inst,
            port=port,
            prev_manifest_bytes=prev_raw,
            prev_sig_bytes=prev_sig,
            policy=self.policy,
        )
        refresh_bytes = create_manifest_refresh_approval(
            receipt, prev_manifest, inst, port, key=self.key, key_id="fixture", policy=self.policy,
        )
        new_raw, new_sig = verify_manifest_refresh_approval(
            refresh_bytes, receipt, prev_manifest, inst, port, policy=self.policy,
        )
        new_sig_obj = json.loads(new_sig)
        verified = verify_manifest_and_signature(
            manifest_bytes=new_raw,
            key_id=new_sig_obj["key_id"],
            signature_b64=new_sig_obj["signature_b64"],
            current_version="1.2.2",
            highest_seen_version="1.2.2",
            policy=self.policy,
        )
        self.assertEqual(verified.installer, prev_manifest.installer)
        self.assertEqual(verified.portable, prev_manifest.portable)
        self.assertEqual(verified.min_supported_version, "1.2.2")
        self.assertEqual(verified.changelog, "Stable 1.2.2")

    def test_manifest_refresh_rejects_binary_substitution_metadata_tamper_and_revoked_key(self) -> None:
        inst, port = unpack_candidate(self.archive, self.root / "pub2", self.version)
        old_published = (datetime.now(timezone.utc) - timedelta(days=95)).isoformat()
        _, prev_raw = build_manifest_payload(
            version=self.version,
            installer_path=inst,
            portable_path=port,
            min_supported_version="1.2.2",
            changelog="Stable 1.2.2",
            published_at=old_published,
            require_authenticode=False,
            expires_days=90,
        )
        key_bytes = self.key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption(),
        )
        prev_sig = json.dumps(
            {"key_id": "fixture", "signature_b64": sign_manifest_bytes(prev_raw, key_bytes)},
            sort_keys=True,
        ).encode("utf-8")
        release = {
            "id": 100,
            "tag_name": f"v{self.version}",
            "target_commitish": self.commit,
            "draft": False,
            "prerelease": False,
        }
        receipt, prev_manifest = bind_published_release(
            release,
            tag_commit=self.commit,
            inst=inst,
            port=port,
            prev_manifest_bytes=prev_raw,
            prev_sig_bytes=prev_sig,
            policy=self.policy,
        )
        refresh_bytes = create_manifest_refresh_approval(
            receipt, prev_manifest, inst, port, key=self.key, key_id="fixture", policy=self.policy,
        )

        # Revoked key must be rejected even on previous expired manifest bind or refresh verify.
        revoked = TrustPolicy(
            trust_roots=self.policy.trust_roots,
            revoked_key_ids=frozenset({"fixture"}),
            require_authenticode_for_installer=False,
            require_manifest_expiry=True,
            require_signed_portable_source=True,
        )
        with self.assertRaises(UpdateError):
            bind_published_release(
                release,
                tag_commit=self.commit,
                inst=inst,
                port=port,
                prev_manifest_bytes=prev_raw,
                prev_sig_bytes=prev_sig,
                policy=revoked,
            )

        # Binary substitution on disk must fail verify_manifest_refresh_approval.
        orig_inst = inst.read_bytes()
        inst.write_bytes(b"REPLACED-INSTALLER")
        with self.assertRaises(ValueError):
            verify_manifest_refresh_approval(
                refresh_bytes, receipt, prev_manifest, inst, port, policy=self.policy,
            )
        inst.write_bytes(orig_inst)

        # Forging a refreshed manifest that mutates changelog/min_supported fails immutability check.
        _, altered_raw = build_manifest_payload(
            version=self.version,
            installer_path=inst,
            portable_path=port,
            min_supported_version="1.0.0",
            changelog="Altered",
            require_authenticode=False,
            expires_days=90,
        )
        altered_sig = sign_manifest_bytes(altered_raw, key_bytes)
        altered_payload = {
            "receipt": receipt,
            "manifest_b64": base64.b64encode(altered_raw).decode("ascii"),
            "key_id": "fixture",
            "manifest_signature_b64": altered_sig,
        }
        altered_refresh = canonical(
            {
                "payload": altered_payload,
                "refresh_signature_b64": base64.b64encode(
                    self.key.sign(b"MCPApp offline manifest refresh v1\x00" + canonical(altered_payload))
                ).decode("ascii"),
            }
        )
        with self.assertRaises(ValueError):
            verify_manifest_refresh_approval(
                altered_refresh, receipt, prev_manifest, inst, port, policy=self.policy,
            )


if __name__ == "__main__":
    unittest.main()
