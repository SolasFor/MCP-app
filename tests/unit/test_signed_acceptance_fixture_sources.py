"""Regression for per-version signed updater acceptance fixture sources."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools import accept_signed_update as acceptance


class SignedAcceptanceFixtureSourcesTests(unittest.TestCase):
    def test_built_versions_keep_distinct_fixture_sources(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            def fake_run(args, *, cwd=acceptance.ROOT, **kwargs):
                if args[0] == "git":
                    source = Path(args[-2])
                    (source / "app/updater").mkdir(parents=True)
                    (source / "backend").mkdir()
                    (source / "docs/releases").mkdir(parents=True)
                    (source / "dist").mkdir()
                    (source / "app/__init__.py").write_text(
                        f'__version__ = "{acceptance.TARGET}"', encoding="utf-8"
                    )
                    (source / "app/updater/trust.py").write_text(
                        "PRODUCTION_TRUST_ROOTS: tuple[TrustRootKey, ...] = ()\\n"
                        "PRODUCTION_REVOKED_KEY_IDS: tuple[str, ...] = ()\\n",
                        encoding="utf-8",
                    )
                    (source / "backend/__init__.py").touch()
                else:
                    for version in (acceptance.SOURCE, acceptance.TARGET):
                        if version in (cwd / "app/__init__.py").read_text(encoding="utf-8"):
                            (cwd / "dist" / f"MCPApp-Setup-{version}.exe").write_bytes(b"fixture")
                            (cwd / "dist" / f"MCPApp-{version}-portable.zip").write_bytes(b"fixture")

            with (
                patch.object(acceptance, "run", side_effect=fake_run),
                patch.object(acceptance, "build_manifest_payload",
                      side_effect=lambda **kw: (SimpleNamespace(version=kw["version"]), b"fixture")),
            ):
                bundles = acceptance.build_pair(root)
            for version in (acceptance.SOURCE, acceptance.TARGET):
                fixture = bundles[version] / "fixture-source"
                self.assertEqual((fixture / "app/__init__.py").read_text(encoding="utf-8"),
                                 f'__version__ = "{version}"')
                self.assertTrue((fixture / "backend/__init__.py").is_file())
