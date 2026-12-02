"""Release-only wheel lock must track the exact reviewed runtime pins."""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class ReleaseDependencyLockTests(unittest.TestCase):
    def test_release_lock_matches_runtime_pins_and_requires_wheel_hashes(self) -> None:
        runtime = [
            line.strip() for line in (ROOT / "requirements/runtime.lock").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        release = (ROOT / "requirements/release.lock").read_text(encoding="utf-8")
        entries = []
        for line in release.replace("\\\n", " ").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line == "--only-binary=:all:":
                continue
            pin, _, hashes = line.partition("--hash=sha256:")
            self.assertTrue(hashes, line)
            self.assertRegex(hashes.strip(), r"^[a-f0-9]{64}(?:\s+--hash=sha256:[a-f0-9]{64})*$")
            entries.append(pin.strip())
        self.assertEqual(entries, runtime)
        self.assertIn("--only-binary=:all:", release)
        workflow = (ROOT / ".github/workflows/release-offline.yml").read_text(encoding="utf-8")
        self.assertEqual(workflow.count("pip install --require-hashes --only-binary=:all: --no-deps -r requirements/release.lock"), 2)
