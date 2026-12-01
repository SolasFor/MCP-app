"""Fail-closed exact-candidate and prior verify-only receipt gates."""
from __future__ import annotations

import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from tools.offline_release import canonical
from tools.release_preflight import (
    ARTIFACT, OFFICIAL_REPO, OWNER, RECEIPT, candidate_evidence, check_receipt, validate_prior_run,
)


class PreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.commit = "a" * 40
        self.run = {"id": 10, "status": "completed", "conclusion": "success",
                    "event": "workflow_dispatch", "head_branch": "main", "head_sha": self.commit,
                    "path": ".github/workflows/release-offline.yml", "repository": {"full_name": OFFICIAL_REPO},
                    "actor": {"login": OWNER}, "triggering_actor": {"login": OWNER}, "run_attempt": 1}
        self.jobs = {"total_count": 2, "jobs": [
            {"name": "verify", "status": "completed", "conclusion": "success"},
            {"name": "publish", "status": "completed", "conclusion": "skipped"},
        ]}
        self.expected = {"commit": self.commit, "build_run_id": 20, "candidate_artifact_id": 30,
                         "files": {"release-approval.json": {"sha256": "b" * 64, "size": 10}}}
        buf = io.BytesIO()
        with ZipFile(buf, "w") as z:
            z.writestr(RECEIPT, canonical({"schema": 1, "verify_run_id": 10,
                                         "verify_run_attempt": 1, "candidate": self.expected}))
        self.archive = buf.getvalue()
        self.artifact = {"name": ARTIFACT, "expired": False, "size_in_bytes": len(self.archive),
                         "digest": "sha256:" + hashlib.sha256(self.archive).hexdigest(),
                         "workflow_run": {"id": 10, "head_sha": self.commit}}

    def test_exact_verify_only_run(self) -> None:
        self.assertEqual(validate_prior_run(self.run, self.jobs, run_id=10, commit=self.commit), 1)
        check_receipt(self.archive, self.artifact, run_id=10, attempt=1, expected=self.expected)

    def test_wrong_commit_owner_or_workflow_fails(self) -> None:
        for change in ({"head_sha": "c" * 40}, {"actor": {"login": "other"}},
                       {"path": ".github/workflows/build.yml"}, {"conclusion": "failure"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_prior_run({**self.run, **change}, self.jobs, run_id=10, commit=self.commit)

    def test_actual_publish_run_is_not_verify_only(self) -> None:
        jobs = {"total_count": 2, "jobs": [self.jobs["jobs"][0],
                                         {**self.jobs["jobs"][1], "conclusion": "success"}]}
        with self.assertRaises(ValueError):
            validate_prior_run(self.run, jobs, run_id=10, commit=self.commit)

    def test_receipt_replay_and_tamper_rejected(self) -> None:
        with self.assertRaises(ValueError):
            check_receipt(self.archive, self.artifact, run_id=10, attempt=2, expected=self.expected)
        with self.assertRaises(ValueError):
            check_receipt(self.archive, self.artifact, run_id=10, attempt=1,
                          expected={**self.expected, "candidate_artifact_id": 31})
        with self.assertRaises(ValueError):
            check_receipt(self.archive, {**self.artifact, "expired": True},
                          run_id=10, attempt=1, expected=self.expected)
        with self.assertRaises(ValueError):
            check_receipt(self.archive + b"x", self.artifact, run_id=10, attempt=1, expected=self.expected)

    def test_distribution_checksum_and_inventory_review(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("MCPApp-Setup-1.2.2.exe", "update-manifest.json", "update-manifest.json.sig",
                         "release-approval.json"):
                (root / name).write_bytes(b"fixture")
            (root / "SBOM.cdx.json").write_bytes(canonical({
                "bomFormat": "CycloneDX", "metadata": {"component": {"version": "1.2.2"}},
                "components": [{"name": "fixture"}],
            }))
            with ZipFile(root / "MCPApp-1.2.2-portable.zip", "w") as z:
                z.writestr("MCPApp/LICENSE", "fixture")
            (root / "SHA256SUMS.txt").write_text("".join(
                f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in sorted(root.iterdir())
            ), encoding="ascii", newline="\n")
            with patch("tools.release_preflight.verify", return_value=1):
                evidence = candidate_evidence(root, version="1.2.2", commit=self.commit,
                                              run_id=20, artifact_id=30)
                self.assertEqual(evidence["notice_distributions"], 1)
                (root / "release-approval.json").write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    candidate_evidence(root, version="1.2.2", commit=self.commit, run_id=20, artifact_id=30)
