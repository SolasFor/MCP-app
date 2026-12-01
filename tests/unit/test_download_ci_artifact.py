from __future__ import annotations

import hashlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from tools.download_ci_artifact import _SafeRedirect, download_and_extract, extract_verified_artifact


class DownloadCiArtifactTests(unittest.TestCase):
    def test_artifact_output_rejects_path_outside_authorized_roots(self) -> None:
        from tools.download_ci_artifact import ROOT, _safe_output_path

        with tempfile.TemporaryDirectory() as tmp:
            with patch("tools.download_ci_artifact.tempfile.gettempdir", return_value=tmp):
                self.assertEqual(_safe_output_path(Path(tmp) / "new.zip"), (Path(tmp) / "new.zip").resolve())
                with self.assertRaises(ValueError):
                    _safe_output_path(ROOT.parent.parent / "outside-artifact.zip")
                with self.assertRaises(ValueError):
                    _safe_output_path(Path(tmp))

    def _archive(self, *, unsafe_name: str = "") -> bytes:
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("dist/MCPApp-Setup-1.2.2.exe", b"setup-fixture")
            if unsafe_name:
                archive.writestr(unsafe_name, b"unsafe")
        return out.getvalue()

    def _run_meta(self, *, head_sha: str = "a" * 40, conclusion: str = "success") -> dict:
        return {
            "id": 456,
            "status": "completed",
            "conclusion": conclusion,
            "head_sha": head_sha,
            "head_branch": "main",
            "path": ".github/workflows/build.yml@refs/heads/main",
            "event": "push",
            "repository": {"id": 1, "full_name": "SolasFor/MCP-app"},
            "head_repository": {"id": 1, "full_name": "SolasFor/MCP-app"},
        }

    def _artifact_meta(self, archive: bytes, *, head_sha: str = "a" * 40) -> dict:
        return {
            "id": 123,
            "name": "MCPApp-candidate-1.2.2",
            "expired": False,
            "digest": "sha256:" + hashlib.sha256(archive).hexdigest(),
            "size_in_bytes": len(archive),
            "archive_download_url": "https://api.github.com/repos/SolasFor/MCP-app/actions/artifacts/123/zip",
            "workflow_run": {"id": 456, "head_sha": head_sha, "head_branch": "main"},
        }

    def _metadata(self, archive: bytes, *, head_sha: str = "a" * 40) -> dict:
        return {"total_count": 1, "artifacts": [self._artifact_meta(archive, head_sha=head_sha)]}

    def _api_router(self, archive: bytes, *, head_sha: str = "a" * 40, conclusion: str = "success"):
        run_meta = self._run_meta(head_sha=head_sha, conclusion=conclusion)
        art_meta = self._artifact_meta(archive, head_sha=head_sha)
        list_meta = self._metadata(archive, head_sha=head_sha)

        def _fake(url: str, _token: str) -> dict:
            if "/actions/runs/456/artifacts" in url:
                return list_meta
            if url.endswith("/actions/runs/456"):
                return run_meta
            if url.endswith("/actions/artifacts/123"):
                return art_meta
            raise AssertionError(url)

        return _fake

    def test_exact_run_artifact_digest_is_verified_before_extraction(self) -> None:
        archive = self._archive()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "candidate"
            with patch("tools.download_ci_artifact._api_json", side_effect=self._api_router(archive)), patch(
                "tools.download_ci_artifact._download_archive", return_value=archive,
            ):
                digest = download_and_extract(
                    run_id=456, repo="SolasFor/MCP-app", artifact_name="MCPApp-candidate-1.2.2",
                    expected_head_sha="a" * 40, output_dir=target, token="fixture-token",
                )
            self.assertEqual(digest, hashlib.sha256(archive).hexdigest())
            self.assertEqual((target / "dist/MCPApp-Setup-1.2.2.exe").read_bytes(), b"setup-fixture")

    def test_verified_archive_can_be_saved_unchanged_for_offline_signing_with_artifact_id(self) -> None:
        archive = self._archive()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "candidate.zip"
            with patch("tools.download_ci_artifact._api_json", side_effect=self._api_router(archive)), patch(
                "tools.download_ci_artifact._download_archive", return_value=archive,
            ):
                digest = download_and_extract(
                    run_id=456, artifact_id=123, repo="SolasFor/MCP-app",
                    artifact_name="MCPApp-candidate-1.2.2", expected_head_sha="a" * 40,
                    archive_output=target, token="fixture-token",
                )
            self.assertEqual(target.read_bytes(), archive)
            self.assertEqual(digest, hashlib.sha256(archive).hexdigest())

    def test_wrong_run_commit_conclusion_and_archive_digest_fail_closed(self) -> None:
        archive = self._archive()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "wrong-commit"
            with patch("tools.download_ci_artifact._api_json", side_effect=self._api_router(archive, head_sha="b" * 40)):
                with self.assertRaises(ValueError):
                    download_and_extract(
                        run_id=456, repo="SolasFor/MCP-app", artifact_name="MCPApp-candidate-1.2.2",
                        expected_head_sha="a" * 40, output_dir=target, token="fixture-token",
                    )
            self.assertFalse(target.exists())

            with patch("tools.download_ci_artifact._api_json", side_effect=self._api_router(archive, conclusion="failure")):
                with self.assertRaises(ValueError):
                    download_and_extract(
                        run_id=456, repo="SolasFor/MCP-app", artifact_name="MCPApp-candidate-1.2.2",
                        expected_head_sha="a" * 40, output_dir=target, token="fixture-token",
                    )

            with patch("tools.download_ci_artifact._api_json", side_effect=self._api_router(archive)), patch(
                "tools.download_ci_artifact._download_archive", return_value=archive + b"tampered",
            ):
                with self.assertRaises(ValueError):
                    download_and_extract(
                        run_id=456, repo="SolasFor/MCP-app", artifact_name="MCPApp-candidate-1.2.2",
                        expected_head_sha="a" * 40, output_dir=target, token="fixture-token",
                    )
            self.assertFalse(target.exists())

            with self.assertRaises(ValueError):
                download_and_extract(
                    run_id=456, repo="SolasFor/MCP-app/../../evil", artifact_name="MCPApp-candidate-1.2.2",
                    expected_head_sha="a" * 40, output_dir=target, token="fixture-token",
                )

    def test_zip_slip_ads_reparse_encrypted_and_redirect_are_rejected(self) -> None:
        import urllib.request

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "unsafe"
            for bad_name in ("../escape.txt", "dist/file.exe:ads", "/abs/path.exe"):
                with self.assertRaises(ValueError):
                    extract_verified_artifact(self._archive(unsafe_name=bad_name), target)
                self.assertFalse(target.exists())

            zi_backslash = zipfile.ZipInfo("dist/slash.exe")
            zi_backslash.filename = "dist\\slash.exe"
            with patch("zipfile.ZipFile.infolist", return_value=[zi_backslash]):
                with self.assertRaises(ValueError):
                    extract_verified_artifact(self._archive(), target)
            self.assertFalse(target.exists())

            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as archive:
                info = zipfile.ZipInfo("link.exe")
                info.external_attr = (0o120777 << 16)
                archive.writestr(info, "target.exe")
            with self.assertRaises(ValueError):
                extract_verified_artifact(out.getvalue(), target)
            self.assertFalse(target.exists())

            out_reparse = io.BytesIO()
            with zipfile.ZipFile(out_reparse, "w") as archive:
                info = zipfile.ZipInfo("dist/reparse.exe")
                info.external_attr = 0x0400
                archive.writestr(info, "payload")
            with self.assertRaises(ValueError):
                extract_verified_artifact(out_reparse.getvalue(), target)

            out_enc = io.BytesIO()
            with zipfile.ZipFile(out_enc, "w") as archive:
                archive.writestr("dist/enc.exe", b"payload")
            raw_enc = bytearray(out_enc.getvalue())
            lfh = raw_enc.index(b"PK\x03\x04")
            cdh = raw_enc.index(b"PK\x01\x02")
            raw_enc[lfh + 6] |= 1
            raw_enc[cdh + 8] |= 1
            with zipfile.ZipFile(io.BytesIO(bytes(raw_enc)), "r") as check_zf:
                self.assertEqual(check_zf.infolist()[0].flag_bits & 1, 1)
            with self.assertRaises(ValueError):
                extract_verified_artifact(bytes(raw_enc), target)

        handler = _SafeRedirect()
        req = urllib.request.Request("https://api.github.com/test", headers={"Authorization": "Bearer sec"})
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://api.github.com/downgrade")
