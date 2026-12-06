"""Unit & security tests for extracted monitoring, audit, Admin API, and backup modules."""
from __future__ import annotations

import io
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

from starlette.testclient import TestClient

from app.core.redaction import SecretRedactor
from backend.admin_api import build_admin_app
from backend.backup import BackupManager
from backend.monitoring import (
    MetricsRegistry,
    export_redacted_diagnostics,
    filter_audit_entries,
    prune_audit_file,
)


class AdminApiAndMonitoringTests(unittest.TestCase):
    def test_admin_api_negative_auth_loopback_and_tunnel_headers(self) -> None:
        metrics = MetricsRegistry()
        metrics.record_call("server_info", 12.5, error=False)
        app = build_admin_app(
            admin_tokens={
                "rw-secret-token": frozenset({"admin:read", "admin:write"}),
                "ro-secret-token": frozenset({"admin:read"}),
            },
            telemetry_snapshot_fn=lambda: {"mcp": metrics.snapshot()},
            server_list_provider=lambda: [{"name": "srv1"}],
        )

        client = TestClient(app, base_url="http://127.0.0.1:8001", client=("127.0.0.1", 51000))
        self.assertEqual(client.get("/api/v1/telemetry/snapshot").status_code, 401)
        self.assertEqual(
            client.get("/api/v1/telemetry/snapshot", headers={"Authorization": "Bearer wrong"}).status_code,
            401,
        )
        # Read-only token cannot hit write routes (retired or active)
        self.assertEqual(
            client.post(
                "/api/v1/schedules/job1/run",
                headers={"Authorization": "Bearer ro-secret-token"},
            ).status_code,
            403,
        )
        # Foreign Host & tunnel forwarding headers rejected before retired 410
        self.assertEqual(
            client.get(
                "/api/v1/monitoring",
                headers={"Authorization": "Bearer rw-secret-token", "Host": "evil.example.com"},
            ).status_code,
            403,
        )
        for hdr in ("Cf-Ray", "X-Forwarded-For", "X-Forwarded-Host", "Ngrok-Trace-Id", "Tailscale-User-Login"):
            self.assertEqual(
                client.get(
                    "/api/v1/telemetry/snapshot",
                    headers={"Authorization": "Bearer rw-secret-token", hdr: "1"},
                ).status_code,
                403,
            )

        # Non-loopback client address rejected
        remote_client = TestClient(app, base_url="http://127.0.0.1:8001", client=("203.0.113.10", 51000))
        self.assertEqual(
            remote_client.get(
                "/api/v1/telemetry/snapshot",
                headers={"Authorization": "Bearer rw-secret-token"},
            ).status_code,
            403,
        )

        # Valid loopback scoped access succeeds for telemetry & returns 410 for retired automation routes
        ok_tel = client.get("/api/v1/telemetry/snapshot", headers={"Authorization": "Bearer ro-secret-token"})
        self.assertEqual(ok_tel.status_code, 200)
        self.assertEqual(ok_tel.json()["mcp"]["total_requests"], 1)

        gone_mon = client.get("/api/v1/monitoring", headers={"Authorization": "Bearer ro-secret-token"})
        self.assertEqual(gone_mon.status_code, 410)
        self.assertEqual(gone_mon.json()["code"], "automation_retired")

        gone_run = client.post(
            "/api/v1/schedules/job1/run",
            headers={"X-MCP-Admin-Token": "rw-secret-token"},
        )
        self.assertEqual(gone_run.status_code, 410)
        self.assertEqual(gone_run.json()["code"], "automation_retired")

    def test_redacted_diagnostics_audit_filter_and_prune(self) -> None:
        red = SecretRedactor(["super-secret-value-123"])
        reg = MetricsRegistry()
        reg.record_call("server_info", 10.0)
        reg.record_call("server_info", 30.0, error=True)
        bundle = export_redacted_diagnostics(
            {"metrics": reg.snapshot(), "token": "super-secret-value-123"},
            audit_lines=["[INFO] started", "[ERROR] leak super-secret-value-123"],
            redactor=red,
        )
        self.assertNotIn("super-secret-value-123", bundle)
        filtered = filter_audit_entries(
            ["[INFO] ok", "[ERROR] disk warn", "[ERROR] auth fail"],
            query="auth",
            level="ERROR",
        )
        self.assertEqual(filtered, ["[ERROR] auth fail"])

        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "audit.log"
            log_file.write_text("\n".join(f"line {i}" for i in range(15)) + "\n", encoding="utf-8")
            removed = prune_audit_file(log_file, max_lines=5)
            self.assertEqual(removed, 10)
            self.assertEqual(len(log_file.read_text(encoding="utf-8").splitlines()), 5)


class BackupSecurityTests(unittest.TestCase):
    def test_backup_excludes_secrets_and_rejects_traversal_symlink_and_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cfg"
            root.mkdir()
            (root / "settings.json").write_text('{"theme":"dark"}', encoding="utf-8")
            (root / "token.json").write_text('{"token":"DO-NOT-BACKUP"}', encoding="utf-8")
            (root / "oauth").mkdir()
            (root / "oauth" / "connections.sqlite3").write_bytes(b"secret-db")
            (root / "secrets").mkdir()
            (root / "secrets" / "secrets.vault.enc").write_bytes(b"vault")

            zpath = Path(tmp) / "backup.zip"
            meta = BackupManager.create_backup(root, zpath)
            self.assertEqual(meta["file_count"], 1)
            with zipfile.ZipFile(zpath, "r") as zf:
                names = zf.namelist()
                self.assertIn("config/settings.json", names)
                self.assertFalse(any("token.json" in n or "oauth" in n or "secrets" in n for n in names))

            # Zip-slip traversal
            evil_zip = Path(tmp) / "evil_slip.zip"
            with zipfile.ZipFile(evil_zip, "w") as zf:
                zf.writestr("../escape.txt", "boom")
            with self.assertRaises(ValueError):
                BackupManager.restore_backup(evil_zip, root)

            # Symlink rejection
            sym_zip = Path(tmp) / "sym.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                zi = zipfile.ZipInfo("config/settings.json")
                zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(zi, "/etc/passwd")
            with self.assertRaises(ValueError):
                BackupManager.restore_backup(sym_zip, root)

            # Tampered checksum rejected
            tamper_zip = Path(tmp) / "tamper.zip"
            buf = io.BytesIO()
            with zipfile.ZipFile(zpath, "r") as src, zipfile.ZipFile(buf, "w") as dst:
                for item in src.infolist():
                    data = src.read(item.filename)
                    if item.filename == "config/settings.json":
                        data = b'{"theme":"hacked"}'
                    dst.writestr(item, data)
            tamper_zip.write_bytes(buf.getvalue())
            with self.assertRaises(PermissionError):
                BackupManager.restore_backup(tamper_zip, root)


if __name__ == "__main__":
    unittest.main()
