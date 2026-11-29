"""N07 deterministic recovery contracts: clocks, budgets, identity and privacy."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.core.connection_history import ConnectionHistory
from app.core.health import canonical_public_origin, loopback_http_url
from app.core.network_watch import NetworkChangeTracker, network_interface_fingerprint
from app.core.reconnect import BackoffPolicy, RecoveryBudget
from app.core.redaction import SecretRedactor
from app.core.tunnels.base import RouteOwnershipStore


class N07RecoveryTests(unittest.TestCase):
    def test_shared_budget_exhaustion_cooldown_stable_reset_and_manual_retry(self) -> None:
        budget = RecoveryBudget(BackoffPolicy(jitter_ratio=0, stable_uptime_seconds=60))
        for attempt in range(1, 6):
            self.assertEqual(budget.reserve(float(attempt)), 2 ** attempt)
            self.assertEqual(budget.attempt, attempt)
        self.assertIsNone(budget.reserve(6))
        self.assertTrue(budget.exhausted)
        # Network hints cannot reopen the circuit; only stable health or explicit Retry.
        budget.observe_healthy(False, 100)
        self.assertIsNone(budget.reserve(1000))
        budget.observe_healthy(True, 1001)
        budget.observe_healthy(True, 1060)
        self.assertEqual(budget.attempt, 5)
        budget.observe_healthy(True, 1062)
        self.assertEqual(budget.attempt, 0)
        self.assertFalse(budget.exhausted)
        budget.reserve(1063)
        budget.reset()
        self.assertEqual(budget.attempt, 0)

    def test_network_debounce_unknown_and_flap(self) -> None:
        tracker = NetworkChangeTracker(debounce_seconds=5)
        a, b = (("eth", True, ("192.0.2.1",)),), ()
        self.assertIsNone(tracker.observe(a, 0))
        self.assertIsNone(tracker.observe(b, 1))
        self.assertIsNone(tracker.observe(a, 2))
        self.assertIsNone(tracker.observe(None, 20))
        self.assertIsNone(tracker.observe(b, 21))
        self.assertEqual(tracker.observe(b, 27), b)
        with patch("app.core.network_watch.psutil.net_if_addrs", side_effect=OSError("enumeration failed")):
            self.assertIsNone(network_interface_fingerprint())

    def test_strict_origin_no_credentials_query_fragment_or_unexpected_scheme(self) -> None:
        self.assertEqual(canonical_public_origin("https://EXAMPLE.com:443/mcp"), "https://example.com")
        for raw in ("http://example.com/mcp", "https://u:p@example.com/mcp", "https://example.com/mcp?token=canary",
                    "https://example.com/#secret", "https://*.example.com", "https://127.0.0.1", "https://example.com:bad",
                    "https://example.com\\@evil.test", "https://example.com./mcp"):
            with self.subTest(raw=raw):
                self.assertEqual(canonical_public_origin(raw), "")

    def test_loopback_http_construction_rejects_public_destinations_and_paths(self) -> None:
        self.assertEqual(loopback_http_url("localhost", 8000, "/health"), "http://127.0.0.1:8000/health")
        self.assertEqual(loopback_http_url("::1", 8000, "/health"), "http://[::1]:8000/health")
        for host, port, path in (("example.com", 8000, "/health"), ("0.0.0.0", 8000, "/health"),
                                 ("127.0.0.1", 0, "/health"), ("127.0.0.1", 8000, "//evil"),
                                 ("127.0.0.1", 8000, "/health?token=canary")):
            with self.assertRaises(ValueError):
                loopback_http_url(host, port, path)

    def test_frozen_smoke_cli_cannot_escape_isolated_paths(self) -> None:
        from tools.smoke_n07_frozen import isolated_smoke_paths
        root = Path(__file__).resolve().parents[2]
        exe = root / "build/n07-isolated/dist/MCPApp/MCPApp.exe"
        report = root / "build/n07-frozen-smoke.json"
        self.assertEqual(isolated_smoke_paths(exe, report), (exe, report))
        with self.assertRaises(ValueError):
            isolated_smoke_paths(root / "dist/MCPApp/MCPApp.exe", report)
        with self.assertRaises(ValueError):
            isolated_smoke_paths(exe, root / "../token.json")

    def test_history_is_bounded_redacted_and_refresh_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            redactor = SecretRedactor(["secret-canary-123456"])
            history = ConnectionHistory(path, redactor=redactor, max_events=3)
            for i in range(8):
                history.record("ngrok", "degraded", "error", "secret-canary-123456 https://user:pw@example.com/?token=canary", now=100 + i)
            before = path.read_bytes()
            self.assertEqual(len(history.rows(now=109)), 3)
            self.assertEqual(path.read_bytes(), before)
            self.assertNotIn(b"canary", before)
            self.assertNotIn(b"user:pw", before)
            self.assertEqual(len(json.loads(before)), 3)
            self.assertEqual(history.rows(now=1000000), [])

    def test_missing_creation_time_never_proves_process_ownership(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "routes.json"
            path.write_text(json.dumps({"processes": {"ngrok": {"pid": 123, "create_time": 0}}, "routes": {}}))
            ownership = RouteOwnershipStore(path)
            with patch.object(ownership._platform, "capture_process_identity") as capture:
                self.assertFalse(ownership.verify_owned_process("ngrok", 123))
                capture.assert_not_called()


if __name__ == "__main__":
    unittest.main()
