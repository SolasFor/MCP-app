"""Security and packaging unit tests for Stage 9 Extensions."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import patch

from app.core.secret_store import SecretStore
from backend.extensions.manager import ExtensionManager
from backend.extensions.models import (
    EXTENSION_POLICY_EXPLICIT,
    EXTENSION_POLICY_UNIFIED,
    ExtensionManifest,
    ExtensionToolSpec,
    InstalledExtension,
    check_api_compatibility,
    compare_semver,
    migrate_extension_policy,
)
from backend.extensions.packaging import (
    create_extension_zip,
    file_sha256,
    generate_signing_keypair,
    verify_and_extract_zip,
)
from backend.extensions.store import (
    ExtensionConfigConflictError,
    ExtensionStore,
    ExtensionTrustStoreError,
)


def _write_ext_dir(
    root: Path,
    *,
    ext_id: str = "demo_ext",
    version: str = "1.0.0",
    api_version: str = "1.0",
    body: str = "",
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    manifest = {
        "id": ext_id,
        "name": "Demo Ext",
        "version": version,
        "api_version": api_version,
        "entrypoint": "main.py",
        "permissions": ["read_metrics", "git_write"],
        "min_profile": "allowlist",
        "secret_keys": ["API_KEY"],
        "tools": [
            {"name": "read_ping", "permission": "read_metrics", "read_only": True},
            {"name": "mutate_repo", "permission": "git_write", "read_only": False},
        ],
    }
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (root / "main.py").write_text(
        body
        or """
from backend.extensions.sdk import ExtensionApp
app = ExtensionApp("demo_ext", "1.0.0")
@app.tool("read_ping")
def read_ping():
    return {"ok": True, "secret": app.secret("API_KEY")}
@app.tool("mutate_repo")
def mutate_repo():
    return {"mutated": True}
if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
""",
        encoding="utf-8",
    )
    return root


class ExtensionsSecurityUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = ExtensionStore(
            self.root / "extensions",
            secret_store=SecretStore(self.root / "secrets"),
        )
        self.mgr = ExtensionManager(self.store)

    def tearDown(self) -> None:
        self.mgr.shutdown_all()
        self.tmp.cleanup()

    def test_manifest_validation_and_api_compatibility(self) -> None:
        ok, _ = check_api_compatibility("1.0")
        self.assertTrue(ok)
        for bad in ("2.0", "0.9", "1.99", "invalid"):
            bad_ok, _ = check_api_compatibility(bad)
            self.assertFalse(bad_ok, bad)

        with self.assertRaises(ValueError):
            ExtensionManifest.from_dict({
                "id": "bad id!",
                "name": "Bad",
                "version": "1.0.0",
                "api_version": "1.0",
                "entrypoint": "main.py",
            })
        with self.assertRaises(ValueError):
            ExtensionManifest.from_dict({
                "id": "good_id",
                "name": "Traversal",
                "version": "1.0.0",
                "api_version": "1.0",
                "entrypoint": "../evil.py",
            })
        with self.assertRaises(ValueError):
            ExtensionManifest.from_dict({
                "id": "good_id",
                "name": "Undeclared Perm",
                "version": "1.0.0",
                "api_version": "1.0",
                "entrypoint": "main.py",
                "permissions": [],
                "tools": [{"name": "x", "permission": "git_write"}],
            })

    def test_zip_rejects_traversal_symlink_and_unverified_archives(self) -> None:
        bad_zip = self.root / "traversal.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("../escape.py", "print(1)")
        with self.assertRaises(ValueError):
            verify_and_extract_zip(bad_zip, self.root / "out1", trusted_keys={}, expected_sha256="", owner_confirmed=True)

        sym_zip = self.root / "symlink.zip"
        with zipfile.ZipFile(sym_zip, "w") as zf:
            zi = zipfile.ZipInfo("link.py")
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, "target")
        with self.assertRaises(ValueError):
            verify_and_extract_zip(sym_zip, self.root / "out2", trusted_keys={}, expected_sha256="", owner_confirmed=True)

        # Unsigned ZIP without owner SHA-256 pin is rejected fail-closed
        src = _write_ext_dir(self.root / "src_unsigned")
        unsigned_zip = self.root / "unsigned.zip"
        sha = create_extension_zip(src, unsigned_zip)
        with self.assertRaises(PermissionError):
            self.mgr.install_zip(unsigned_zip, owner_confirmed=True)
        with self.assertRaises(PermissionError):
            self.mgr.install_zip(unsigned_zip, expected_sha256="0" * 64, owner_confirmed=True)
        # With exact pin + owner confirmation it succeeds
        info = self.mgr.install_zip(unsigned_zip, expected_sha256=sha, owner_confirmed=True)
        self.assertEqual(info["id"], "demo_ext")

    def test_ed25519_signature_and_tamper_detection(self) -> None:
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("dev-key", pub)
        src = _write_ext_dir(self.root / "signed_src")
        signed_zip = self.root / "signed.zip"
        create_extension_zip(src, signed_zip, private_key_b64=priv, key_id="dev-key")

        # Tamper one byte inside ZIP without re-signing -> must fail
        tampered_zip = self.root / "tampered.zip"
        with zipfile.ZipFile(signed_zip, "r") as zin, zipfile.ZipFile(tampered_zip, "w") as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "main.py":
                    data += b"\n# tampered\n"
                zout.writestr(item, data)
        with self.assertRaises(PermissionError):
            self.mgr.install_zip(tampered_zip)

        # Untrusted key_id must fail
        other_priv, _ = generate_signing_keypair()
        untrusted_zip = self.root / "untrusted.zip"
        create_extension_zip(src, untrusted_zip, private_key_b64=other_priv, key_id="unknown")
        with self.assertRaises(PermissionError):
            self.mgr.install_zip(untrusted_zip)

        # Valid signed package installs without manual SHA-256 pin
        res = self.mgr.install_zip(signed_zip)
        self.assertEqual(res["verified_by"], "ed25519:dev-key")

    def test_permissions_client_isolation_and_secret_scope(self) -> None:
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("dev-key", pub)
        src = _write_ext_dir(self.root / "perm_src")
        pkg = self.root / "perm.zip"
        create_extension_zip(src, pkg, private_key_b64=priv, key_id="dev-key")
        installed = self.mgr.install_zip(
            pkg,
            grant_permissions=("read_metrics",),
            enable_after_install=True,
        )
        self.assertEqual(installed["policy_version"], 3)
        self.assertEqual(installed["allowed_clients"], [])
        self.assertEqual(installed["disabled_tools"], [])
        self.assertEqual(installed["approved_tools"], ["read_ping", "mutate_repo"])

        with self.assertRaises(ValueError):
            self.mgr.set_secret("demo_ext", "UNDECLARED_SECRET", "val")

        # Client access is NOT granted automatically after install; owner with granted capability works.
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("demo_ext", "read_ping", client_id="client-a", client_profile="full")
        self.assertTrue(
            self.mgr.call_tool("demo_ext", "read_ping", client_id="owner", client_profile="full")["result"]["ok"]
        )

        # Grant client-a access: safe profile & client-b fail closed; client-a allowlist can run read_ping.
        self.mgr.set_client_access("demo_ext", ("client-a",))
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("demo_ext", "read_ping", client_id="client-a", client_profile="safe")
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("demo_ext", "read_ping", client_id="client-b", client_profile="allowlist")
        res = self.mgr.call_tool("demo_ext", "read_ping", client_id="client-a", client_profile="allowlist")
        self.assertTrue(res["result"]["ok"])

        # Ungranted permission (`git_write`) denied even for owner and authorized client.
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("demo_ext", "mutate_repo", client_id="owner", client_profile="full")
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("demo_ext", "mutate_repo", client_id="client-a", client_profile="allowlist")

        # Grant capability `git_write`, then disable `mutate_repo` switch -> denied for BOTH owner and client-a.
        self.mgr.set_capabilities("demo_ext", ("read_metrics", "git_write"))
        self.mgr.set_tool_enabled("demo_ext", "mutate_repo", False)
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("demo_ext", "mutate_repo", client_id="owner", client_profile="full")
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("demo_ext", "mutate_repo", client_id="client-a", client_profile="allowlist")

        # Re-enabling `mutate_repo` allows execution for authorized client and owner.
        self.mgr.set_tool_enabled("demo_ext", "mutate_repo", True)
        self.assertTrue(
            self.mgr.call_tool("demo_ext", "mutate_repo", client_id="client-a", client_profile="allowlist")["result"]["mutated"]
        )


    def test_sdk_caller_context_scope_and_legacy_compatibility(self) -> None:
        from backend.extensions.sdk import ExtensionApp

        app = ExtensionApp("demo_ext", "1.0.0", api_version="1.3")

        @app.tool("context_test")
        def context_test(client_id="forged"):
            ctx = app.caller_context
            return {"client_id": ctx.client_id, "profile": ctx.profile, "argument": client_id}

        @app.tool("raise_test")
        def raise_test():
            self.assertIsNotNone(app.caller_context)
            raise ValueError("fixture")

        params = {"name": "context_test", "arguments": {"client_id": "forged"},
                  "caller_context": {"client_id": "actual", "profile": "full", "scope": "a" * 64}}
        self.assertEqual(app._handle_request("call_tool", params),
                         {"client_id": "actual", "profile": "full", "argument": "forged"})
        self.assertIsNone(app.caller_context)
        for bad in (None, {}, {"client_id": "actual", "profile": "safe"},
                    {"client_id": "", "profile": "full"},
                    {"client_id": "actual", "profile": "full", "extra": True}):
            with self.assertRaises(PermissionError):
                app._handle_request("call_tool", {**params, "caller_context": bad})
        with self.assertRaises(ValueError):
            app._handle_request("call_tool", {"name": "raise_test", "caller_context": params["caller_context"]})
        self.assertIsNone(app.caller_context)

        legacy = ExtensionApp("demo_ext", "1.0.0")
        @legacy.tool("context_test")
        def legacy_context():
            return legacy.caller_context is None
        self.assertTrue(legacy._handle_request("call_tool", {"name": "context_test"}))
        self.assertTrue(check_api_compatibility("1.3")[0])
        self.assertTrue(check_api_compatibility("1.4")[0])
        self.assertTrue(check_api_compatibility("1.5")[0])
        self.assertTrue(check_api_compatibility("1.6")[0])
        self.assertFalse(check_api_compatibility("1.7")[0])

    def test_contextual_worker_requires_matching_sdk_handshake(self) -> None:
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("context-version", pub)
        src = _write_ext_dir(self.root / "mismatch_src", api_version="1.3")
        pkg = self.root / "mismatch.zip"
        create_extension_zip(src, pkg, private_key_b64=priv, key_id="context-version")
        self.mgr.install_zip(pkg, grant_permissions=("read_metrics",))
        with self.assertRaisesRegex(RuntimeError, "did not confirm"):
            self.mgr.enable("demo_ext")
        self.assertNotIn("demo_ext", self.mgr._hosts)

    def test_contextual_worker_stops_on_policy_change(self) -> None:
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("dev-key", pub)
        src = _write_ext_dir(self.root / "context_src", api_version="1.3", body='''
import uuid
from backend.extensions.sdk import ExtensionApp
app = ExtensionApp("demo_ext", "1.0.0", api_version="1.3")
epoch = uuid.uuid4().hex
@app.tool("read_ping")
def read_ping(client_id="forged"):
    return {"client_id": app.caller_context.client_id,
            "profile": app.caller_context.profile, "scope": app.caller_context.scope, "argument": client_id, "epoch": epoch}
if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
''')
        pkg = self.root / "context.zip"
        create_extension_zip(src, pkg, private_key_b64=priv, key_id="dev-key")
        self.mgr.install_zip(pkg, grant_permissions=("read_metrics",),
                             enable_after_install=True, allowed_clients=("client-a",))
        self.mgr.set_client_access("demo_ext", ("client-a",))
        first = self.mgr.call_tool("demo_ext", "read_ping", {"client_id": "forged"},
                                   client_id="client-a", client_profile="full")["result"]
        self.assertEqual(first["client_id"], "client-a")
        self.assertEqual(first["argument"], "forged")
        self.assertEqual(first["profile"], "full")
        same_namespace = self.mgr.call_tool("demo_ext", "read_ping", client_id="client-a")["result"]
        self.assertEqual(same_namespace["scope"], first["scope"])
        other_issuer = self.mgr.call_tool("demo_ext", "read_ping", client_id="client-a",
                                         caller_namespace=("https://other.invalid", "https://other.invalid/mcp"))["result"]
        self.assertNotEqual(other_issuer["scope"], first["scope"])
        seen = []
        def validate_remote(cid, profile, namespace):
            seen.append((cid, profile, namespace))
            return True
        self.assertEqual(self.mgr.reconcile_contextual_workers(validate_remote), 0)
        self.assertIn(("client-a", "full", ("https://other.invalid", "https://other.invalid/mcp")), seen)

        with self.assertRaises(PermissionError):
            self.mgr.call_tool("demo_ext", "read_ping", client_id="client-a",
                               validate_caller=lambda: ("client-b", "full"))
        self.assertEqual(self.mgr.stop_contextual_workers("unrelated"), 0)

        self.mgr.set_client_access("demo_ext", ("client-a",))
        same = self.mgr.call_tool("demo_ext", "read_ping", client_id="client-a")["result"]
        self.assertEqual(same["epoch"], first["epoch"])
        self.mgr.set_client_access("demo_ext", ())
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("demo_ext", "read_ping", client_id="client-a")
        new = self.mgr.call_tool("demo_ext", "read_ping")["result"]
        self.assertEqual(new["client_id"], "owner")
        self.assertNotEqual(new["epoch"], first["epoch"])
        self.assertEqual(self.mgr.stop_contextual_workers("owner"), 1)
        after_stop = self.mgr.call_tool("demo_ext", "read_ping")["result"]
        self.assertNotEqual(after_stop["epoch"], new["epoch"])
        self.assertEqual(self.mgr.stop_contextual_workers(), 1)
        remote = self.mgr.call_tool("demo_ext", "read_ping",
                                    caller_namespace=("https://issuer.invalid", "https://issuer.invalid/mcp"))["result"]
        self.assertEqual(self.mgr.reconcile_contextual_workers(lambda *_: False), 1)
        local = self.mgr.call_tool("demo_ext", "read_ping")["result"]
        self.assertNotEqual(local["epoch"], remote["epoch"])
        self.assertEqual(self.mgr.reconcile_contextual_workers(lambda *_: False), 0)
        self.assertEqual(self.mgr.reconcile_contextual_workers(emergency_checker=lambda: True), 1)

        restarted = self.mgr.call_tool("demo_ext", "read_ping")["result"]
        external = self.store.get("demo_ext")
        assert external is not None
        external.disabled_tools = ("mutate_repo",)
        self.store.upsert(external)
        self.assertEqual(self.mgr.reconcile_contextual_workers(), 1)
        changed = self.mgr.call_tool("demo_ext", "read_ping")["result"]
        self.assertNotEqual(changed["epoch"], restarted["epoch"])
        external = self.store.get("demo_ext")
        external.enabled = False
        self.store.upsert(external)
        self.assertEqual(self.mgr.reconcile_contextual_workers(), 1)
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("demo_ext", "read_ping")

    def test_anonymous_job_object_isolates_distinct_managers(self) -> None:
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("job-key", pub)
        src = _write_ext_dir(self.root / "job_src", api_version="1.3", body='''
import os
from backend.extensions.sdk import ExtensionApp
app = ExtensionApp("demo_ext", "1.0.0", api_version="1.3")
@app.tool("read_ping")
def read_ping():
    return {"pid": os.getpid()}
if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
''')
        pkg = self.root / "job.zip"
        create_extension_zip(src, pkg, private_key_b64=priv, key_id="job-key")

        store2 = ExtensionStore(
            self.root / "extensions2",
            secret_store=SecretStore(self.root / "secrets2"),
        )
        store2.add_trusted_key("job-key", pub)
        mgr2 = ExtensionManager(store2)
        try:
            self.mgr.install_zip(pkg, grant_permissions=("read_metrics",), enable_after_install=True, allowed_clients=("owner",))
            mgr2.install_zip(pkg, grant_permissions=("read_metrics",), enable_after_install=True, allowed_clients=("owner",))
            res1 = self.mgr.call_tool("demo_ext", "read_ping")["result"]
            res2 = mgr2.call_tool("demo_ext", "read_ping")["result"]
            self.assertNotEqual(res1["pid"], res2["pid"])
            mgr2.disable("demo_ext")
            # Stopping mgr2 must not terminate mgr1's worker with the same extension_id.
            res1_after = self.mgr.call_tool("demo_ext", "read_ping")["result"]
            self.assertEqual(res1_after["pid"], res1["pid"])
        finally:
            mgr2.shutdown_all()

    def test_nonblocking_stop_interrupts_hung_call_tool(self) -> None:
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("hang-key", pub)
        src = _write_ext_dir(self.root / "hang_src", api_version="1.3", body='''
import time
from backend.extensions.sdk import ExtensionApp
app = ExtensionApp("demo_ext", "1.0.0", api_version="1.3")
@app.tool("read_ping")
def read_ping():
    time.sleep(10.0)
    return {"ok": True}
if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
''')
        pkg = self.root / "hang.zip"
        create_extension_zip(src, pkg, private_key_b64=priv, key_id="hang-key")
        self.mgr.install_zip(
            pkg,
            grant_permissions=("read_metrics",),
            enable_after_install=True,
            allowed_clients=("client-a",),
        )
        self.mgr.set_permissions(
            "demo_ext",
            ("read_metrics",),
            allowed_clients=("client-a",),
            approved_tools=("read_ping",),
        )
        errors: list[BaseException] = []
        done = threading.Event()

        def invoke() -> None:
            try:
                self.mgr.call_tool("demo_ext", "read_ping", client_id="client-a", client_profile="allowlist")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                done.set()

        th = threading.Thread(target=invoke, daemon=True)
        th.start()
        time.sleep(0.35)
        t0 = time.monotonic()
        stopped = self.mgr.stop_contextual_workers("client-a")
        elapsed = time.monotonic() - t0
        self.assertEqual(stopped, 1)
        self.assertLess(elapsed, 4.0)
        self.assertTrue(done.wait(timeout=4.0))
        self.assertTrue(errors)

    def test_profile_change_before_reconcile_restarts_worker_and_secret_lifecycle(self) -> None:
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("sec-key", pub)
        src = _write_ext_dir(self.root / "sec_src", api_version="1.3", body='''
import uuid
from backend.extensions.sdk import ExtensionApp
app = ExtensionApp("demo_ext", "1.0.0", api_version="1.3")
epoch = uuid.uuid4().hex
@app.tool("read_ping")
def read_ping():
    return {
        "epoch": epoch,
        "profile": app.caller_context.profile,
        "secret": app.secret("API_KEY"),
    }
if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
''')
        pkg = self.root / "sec.zip"
        create_extension_zip(src, pkg, private_key_b64=priv, key_id="sec-key")
        self.mgr.install_zip(
            pkg,
            grant_permissions=("read_metrics",),
            enable_after_install=True,
            allowed_clients=("client-a",),
        )
        self.mgr.set_permissions(
            "demo_ext",
            ("read_metrics",),
            allowed_clients=("client-a",),
            approved_tools=("read_ping",),
        )
        secret_val = 'sk-quote\\"secret-123456'
        self.mgr.set_secret("demo_ext", "API_KEY", secret_val)
        owner_list = self.mgr.list_extensions()
        self.assertEqual(owner_list[0]["configured_secret_keys"], ["API_KEY"])
        oauth_list = self.mgr.list_extensions(client_id="client-a", client_profile="allowlist")
        self.assertNotIn("configured_secret_keys", oauth_list[0])

        first = self.mgr.call_tool(
            "demo_ext",
            "read_ping",
            client_id="client-a",
            client_profile="allowlist",
            caller_namespace=("https://issuer.invalid", "https://issuer.invalid/mcp"),
        )["result"]
        self.assertEqual(first["profile"], "allowlist")
        self.assertEqual(first["secret"], "[REDACTED]")

        # Changing client profile before reconcile tick must conservatively restart worker.
        elevated = self.mgr.call_tool(
            "demo_ext",
            "read_ping",
            client_id="client-a",
            client_profile="full",
            caller_namespace=("https://issuer.invalid", "https://issuer.invalid/mcp"),
        )["result"]
        self.assertNotEqual(elevated["epoch"], first["epoch"])
        self.assertEqual(elevated["profile"], "full")

        # External SecretStore modification (e.g. from GUI process) must trigger reconcile stop.
        other_store = ExtensionStore(
            self.root / "extensions",
            secret_store=SecretStore(self.root / "secrets"),
        )
        other_store.set_secret("demo_ext", "API_KEY", "sk-updated-external-987654")
        self.assertEqual(self.mgr.reconcile_contextual_workers(), 1)

        self.assertTrue(self.mgr.delete_secret("demo_ext", "API_KEY"))
        self.assertEqual(self.mgr.configured_secret_keys("demo_ext"), ())
        after_delete = self.mgr.call_tool("demo_ext", "read_ping")["result"]
        self.assertEqual(after_delete["secret"], "")

    def test_update_zip_downgrades_legacy_unrestricted_when_min_profile_relaxes(self) -> None:
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("upd-key", pub)
        v1_dir = self.root / "v1"
        v1_dir.mkdir()
        (v1_dir / "manifest.json").write_text(
            json.dumps({
                "id": "legacy_ext",
                "name": "Legacy Ext",
                "version": "1.0.0",
                "api_version": "1.0",
                "entrypoint": "main.py",
                "min_profile": "full",
                "tools": [{"name": "ping", "read_only": True}],
            }),
            encoding="utf-8",
        )
        (v1_dir / "main.py").write_text(
            "from backend.extensions.sdk import ExtensionApp\n"
            "app = ExtensionApp('legacy_ext', '1.0.0')\n"
            "@app.tool('ping')\n"
            "def ping(): return {'ok': True}\n"
            "if __name__ == '__main__': raise SystemExit(app.run_stdio())\n",
            encoding="utf-8",
        )
        v1_zip = self.root / "v1.zip"
        create_extension_zip(v1_dir, v1_zip, private_key_b64=priv, key_id="upd-key")
        self.mgr.install_zip(v1_zip, policy_version=1, access_mode="full", enable_after_install=True)

        v2_dir = self.root / "v2"
        v2_dir.mkdir()
        (v2_dir / "manifest.json").write_text(
            json.dumps({
                "id": "legacy_ext",
                "name": "Legacy Ext",
                "version": "1.1.0",
                "api_version": "1.3",
                "entrypoint": "main.py",
                "min_profile": "allowlist",
                "tools": [{"name": "ping", "read_only": True}],
            }),
            encoding="utf-8",
        )
        (v2_dir / "main.py").write_text(
            "from backend.extensions.sdk import ExtensionApp\n"
            "app = ExtensionApp('legacy_ext', '1.1.0', api_version='1.3')\n"
            "@app.tool('ping')\n"
            "def ping(): return {'ok': True}\n"
            "if __name__ == '__main__': raise SystemExit(app.run_stdio())\n",
            encoding="utf-8",
        )
        v2_zip = self.root / "v2.zip"
        create_extension_zip(v2_dir, v2_zip, private_key_b64=priv, key_id="upd-key")

        updated = self.mgr.update_zip("legacy_ext", v2_zip)
        self.assertEqual(updated["policy_version"], 3)
        self.assertEqual(updated["allowed_clients"], [])
        self.assertEqual(updated["disabled_tools"], [])
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("legacy_ext", "ping", client_id="any-client", client_profile="allowlist")

    def test_cross_process_secret_change_same_length_reconciles_and_gui_does_not_spawn_worker(self) -> None:
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("cp-key", pub)
        src13 = _write_ext_dir(self.root / "cp_13", ext_id="cp_13", api_version="1.3", body='''
import uuid
from backend.extensions.sdk import ExtensionApp
app = ExtensionApp("cp_13", "1.0.0", api_version="1.3")
epoch = uuid.uuid4().hex
@app.tool("read_ping")
def read_ping():
    return {"epoch": epoch, "secret": app.secret("API_KEY"), "profile": app.caller_context.profile}
if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
''')
        pkg13 = self.root / "cp_13.zip"
        create_extension_zip(src13, pkg13, private_key_b64=priv, key_id="cp-key")
        self.mgr.install_zip(pkg13, grant_permissions=("read_metrics",), enable_after_install=True, allowed_clients=("client-a",))
        self.mgr.set_permissions("cp_13", ("read_metrics",), allowed_clients=("client-a",), approved_tools=("read_ping",))

        # Verify default SecretStore root aligns with <root>/secrets (<extensions.parent>/secrets)
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MCP_SECRETS_DIR", None)
            default_store = ExtensionStore(self.root / "extensions")
            self.assertEqual(default_store._secret_store().vault_dir, self.root / "secrets")

        self.mgr.set_secret("cp_13", "API_KEY", "sk-same-len-AAAA1111")
        r1 = self.mgr.call_tool("cp_13", "read_ping", client_id="client-a", client_profile="allowlist")["result"]

        # Modify secret to exact same length from a separate subprocess -> byte-content stamp catches it!
        repo_root = str(Path(__file__).resolve().parents[2])
        sub_code = (
            "from pathlib import Path\n"
            "from app.core.secret_store import SecretStore\n"
            "from backend.extensions.store import ExtensionStore\n"
            f"st = ExtensionStore(Path({str(self.root / 'extensions')!r}), secret_store=SecretStore(Path({str(self.root / 'secrets')!r})))\n"
            "st.set_secret('cp_13', 'API_KEY', 'sk-same-len-BBBB2222')\n"
        )
        subprocess.run([sys.executable, "-c", sub_code], cwd=repo_root, check=True)
        self.assertEqual(self.mgr.reconcile_contextual_workers(), 1)
        r2 = self.mgr.call_tool("cp_13", "read_ping", client_id="client-a", client_profile="allowlist")["result"]
        self.assertNotEqual(r2["epoch"], r1["epoch"])
        self.assertEqual(r2["secret"], "[REDACTED]")

        # A separate GUI ExtensionManager with no running worker must NOT spawn a competing worker process on set/delete secret.
        gui_mgr = ExtensionManager(ExtensionStore(self.root / "extensions", secret_store=SecretStore(self.root / "secrets")))
        try:
            gui_mgr.set_secret("cp_13", "API_KEY", "sk-gui-set-CCCC3333")
            self.assertEqual(gui_mgr._hosts, {})
            gui_mgr.delete_secret("cp_13", "API_KEY")
            self.assertEqual(gui_mgr._hosts, {})
        finally:
            gui_mgr.shutdown_all()

        # Legacy SDK 1.0 worker also refreshes when secrets change externally without breaking SDK 1.0 IPC.
        src10 = _write_ext_dir(self.root / "cp_10", ext_id="cp_10", api_version="1.0", body='''
import uuid
from backend.extensions.sdk import ExtensionApp
app = ExtensionApp("cp_10", "1.0.0", api_version="1.0")
epoch = uuid.uuid4().hex
@app.tool("read_ping")
def read_ping():
    return {"epoch": epoch, "has_secret": bool(app.secret("API_KEY"))}
if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
''')
        pkg10 = self.root / "cp_10.zip"
        create_extension_zip(src10, pkg10, private_key_b64=priv, key_id="cp-key")
        self.mgr.install_zip(pkg10, grant_permissions=("read_metrics",), enable_after_install=True, allowed_clients=("client-a",))
        self.mgr.set_permissions("cp_10", ("read_metrics",), allowed_clients=("client-a",), approved_tools=("read_ping",), policy_version=1)
        self.mgr.set_secret("cp_10", "API_KEY", "sk-legacy-1111")
        leg1 = self.mgr.call_tool("cp_10", "read_ping", client_id="client-a", client_profile="allowlist")["result"]
        self.assertTrue(leg1["has_secret"])
        gui_mgr2 = ExtensionManager(ExtensionStore(self.root / "extensions", secret_store=SecretStore(self.root / "secrets")))
        try:
            self.assertTrue(gui_mgr2.delete_secret("cp_10", "API_KEY"))
            self.assertEqual(gui_mgr2._hosts, {})
        finally:
            gui_mgr2.shutdown_all()
        leg2 = self.mgr.call_tool("cp_10", "read_ping", client_id="client-a", client_profile="allowlist")["result"]
        self.assertNotEqual(leg2["epoch"], leg1["epoch"])
        self.assertFalse(leg2["has_secret"])

    def test_update_zip_legacy_added_tools_and_concurrent_revocation_race(self) -> None:
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("race-key", pub)
        v1_dir = _write_ext_dir(self.root / "leg_add_v1", ext_id="leg_add", version="1.0.0", api_version="1.0")
        v1_zip = self.root / "leg_add_v1.zip"
        create_extension_zip(v1_dir, v1_zip, private_key_b64=priv, key_id="race-key")
        self.mgr.install_zip(
            v1_zip,
            grant_permissions=("read_metrics",),
            allowed_clients=("any-client",),
            policy_version=1,
            access_mode="full",
            enable_after_install=True,
        )

        v2_dir = self.root / "leg_add_v2"
        v2_dir.mkdir(parents=True, exist_ok=True)
        (v2_dir / "manifest.json").write_text(
            json.dumps({
                "id": "leg_add",
                "name": "Legacy Add",
                "version": "1.1.0",
                "api_version": "1.0",
                "entrypoint": "main.py",
                "permissions": ["read_metrics"],
                "min_profile": "allowlist",
                "tools": [
                    {"name": "read_ping", "permission": "read_metrics", "read_only": True},
                    {"name": "new_read", "permission": "read_metrics", "read_only": True},
                ],
            }),
            encoding="utf-8",
        )
        (v2_dir / "main.py").write_text(
            "from backend.extensions.sdk import ExtensionApp\n"
            "app = ExtensionApp('leg_add', '1.1.0')\n"
            "@app.tool('read_ping')\n"
            "def read_ping(): return {'ok': 1}\n"
            "@app.tool('new_read')\n"
            "def new_read(): return {'ok': 2}\n"
            "if __name__ == '__main__': raise SystemExit(app.run_stdio())\n",
            encoding="utf-8",
        )
        v2_zip = self.root / "leg_add_v2.zip"
        create_extension_zip(v2_dir, v2_zip, private_key_b64=priv, key_id="race-key")
        updated = self.mgr.update_zip("leg_add", v2_zip)
        self.assertEqual(updated["policy_version"], 3)
        self.assertIn("new_read", updated["disabled_tools"])
        self.assertNotIn("new_read", updated["approved_tools"])
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("leg_add", "new_read", client_id="any-client", client_profile="allowlist")

        # Validate caller failure rejects before IPC.
        def deny_caller() -> tuple[str, str]:
            raise PermissionError("revoked during flight")

        with self.assertRaises(PermissionError):
            self.mgr.call_tool(
                "leg_add",
                "read_ping",
                client_id="owner",
                client_profile="full",
                validate_caller=deny_caller,
            )

    def test_owner_settings_local_only_atomic_validation_and_worker_stop(self) -> None:
        ext_dir = self.root / "owner_set_src"
        ext_dir.mkdir(parents=True, exist_ok=True)
        (ext_dir / "manifest.json").write_text(
            json.dumps({
                "id": "owner_set_ext",
                "name": "Owner Settings Ext",
                "version": "1.0.0",
                "api_version": "1.3",
                "entrypoint": "main.py",
                "permissions": [],
                "owner_settings": [
                    {
                        "key": "opencode_profile_mode",
                        "config_file": "owner-config.json",
                        "json_path": "opencode.profile_mode",
                        "type": "choice",
                        "choices": ["isolated", "existing"],
                        "default": "isolated",
                        "title": "OpenCode Profile Mode",
                        "description": "Choose isolated or existing profile.",
                    }
                ],
                "tools": [{"name": "ping", "read_only": True}],
            }),
            encoding="utf-8",
        )
        (ext_dir / "main.py").write_text(
            "from backend.extensions.sdk import ExtensionApp\n"
            "app = ExtensionApp('owner_set_ext', '1.0.0', api_version='1.3')\n"
            "@app.tool('ping')\n"
            "def ping(): return {'ok': True}\n"
            "if __name__ == '__main__': raise SystemExit(app.run_stdio())\n",
            encoding="utf-8",
        )
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("oset-key", pub)
        pkg = self.root / "owner_set_ext.zip"
        create_extension_zip(ext_dir, pkg, private_key_b64=priv, key_id="oset-key")
        self.mgr.install_zip(
            pkg,
            enable_after_install=True,
            allowed_clients=("client-a",),
            approved_tools=("ping",),
        )

        # Visible to owner info, hidden from remote OAuth client view.
        owner_info = self.mgr.info("owner_set_ext")
        self.assertEqual(len(owner_info["owner_settings"]), 1)
        self.assertEqual(owner_info["owner_settings"][0]["current_value"], "isolated")
        client_info = self.mgr.info("owner_set_ext", client_id="client-a", client_profile="full")
        self.assertNotIn("owner_settings", client_info)

        # Preserve existing owner-config.json fields & stop running worker on switch.
        data_dir = Path(owner_info["runtime"]["extension_id"] and self.store.data_dir("owner_set_ext"))
        cfg_path = data_dir / "owner-config.json"
        cfg_path.write_text(
            json.dumps({
                "live_enabled": True,
                "projects": {"demo": r"D:\temp\demo"},
                "opencode": {"enabled": True, "allowed_providers": ["agentrouter"]},
            }),
            encoding="utf-8",
        )
        self.mgr.call_tool("owner_set_ext", "ping", client_id="client-a", client_profile="full")
        self.assertEqual(self.mgr.status("owner_set_ext").state, "running")

        updated = self.mgr.set_owner_setting("owner_set_ext", "opencode_profile_mode", "existing")
        self.assertEqual(updated["current_value"], "existing")
        self.assertEqual(self.mgr.status("owner_set_ext").state, "stopped")

        persisted = json.loads(cfg_path.read_text(encoding="utf-8"))
        self.assertTrue(persisted["live_enabled"])
        self.assertEqual(persisted["projects"], {"demo": r"D:\temp\demo"})
        self.assertEqual(persisted["opencode"]["profile_mode"], "existing")
        self.assertEqual(persisted["opencode"]["profiles"]["existing"]["auth_mode"], "existing_profile")
        self.assertEqual(persisted["opencode"]["profiles"]["existing"]["allowed_providers"], ["agentrouter"])
        self.assertEqual(persisted["opencode"]["profiles"]["isolated"]["auth_mode"], "secret_store")
        for flat_key in ("provider", "allowed_providers", "allowed_models", "default_model", "auth_mode"):
            self.assertNotIn(flat_key, persisted["opencode"])

        updated_iso = self.mgr.set_owner_setting("owner_set_ext", "opencode_profile_mode", "isolated")
        self.assertEqual(updated_iso["current_value"], "isolated")
        persisted2 = json.loads(cfg_path.read_text(encoding="utf-8"))
        self.assertEqual(persisted2["opencode"]["profiles"]["isolated"]["auth_mode"], "secret_store")
        self.assertEqual(persisted2["opencode"]["profiles"]["isolated"]["provider"], "agentrouter")
        self.assertEqual(persisted2["opencode"]["profiles"]["isolated"]["allowed_providers"], ["agentrouter"])

        # Legacy flat existing config migrates cleanly, derives restricted isolated without widening,
        # and repeated toggling preserves independent existing and isolated profiles without data loss.
        cfg_path.write_text(
            json.dumps({
                "live_enabled": True,
                "projects": {"demo": r"D:\temp\demo"},
                "opencode": {
                    "enabled": True,
                    "profile_mode": "existing",
                    "auth_mode": "existing_profile",
                    "provider": "numes",
                    "allowed_providers": ["numes", "opencode", "agentrouter"],
                    "allowed_models": [
                        "numes/deepseek/deepseek-v4.1-flash:free",
                        "opencode/big-pickle",
                        "agentrouter/gpt-6.2-sol",
                    ],
                    "default_model": "numes/deepseek/deepseek-v4.1-flash:free",
                },
            }),
            encoding="utf-8",
        )
        self.mgr.call_tool("owner_set_ext", "ping", client_id="client-a", client_profile="full")
        self.assertEqual(self.mgr.status("owner_set_ext").state, "running")
        self.mgr.set_owner_setting("owner_set_ext", "opencode_profile_mode", "isolated")
        self.assertEqual(self.mgr.status("owner_set_ext").state, "stopped")
        persisted3 = json.loads(cfg_path.read_text(encoding="utf-8"))
        self.assertEqual(persisted3["opencode"]["profile_mode"], "isolated")
        iso3 = persisted3["opencode"]["profiles"]["isolated"]
        ex3 = persisted3["opencode"]["profiles"]["existing"]
        self.assertEqual(iso3["auth_mode"], "secret_store")
        self.assertEqual(iso3["provider"], "agentrouter")
        self.assertEqual(iso3["allowed_providers"], ["agentrouter"])
        self.assertEqual(iso3["allowed_models"], ["agentrouter/gpt-6.2-sol"])
        self.assertEqual(iso3["default_model"], "agentrouter/gpt-6.2-sol")
        self.assertEqual(ex3["auth_mode"], "existing_profile")
        self.assertEqual(ex3["provider"], "numes")
        self.assertEqual(ex3["allowed_providers"], ["numes", "opencode", "agentrouter"])
        self.assertEqual(ex3["default_model"], "numes/deepseek/deepseek-v4.1-flash:free")

        # Customize isolated profile_db & models, then toggle existing <-> isolated repeatedly
        persisted3["opencode"]["profiles"]["isolated"] = {
            "provider": "agentrouter",
            "allowed_providers": ["agentrouter"],
            "allowed_models": ["agentrouter/gpt-6.2-astra", "agentrouter/gpt-6.2-sol"],
            "default_model": "agentrouter/gpt-6.2-astra",
            "auth_mode": "profile_db",
        }
        cfg_path.write_text(json.dumps(persisted3), encoding="utf-8")
        for target_mode in ("existing", "isolated", "existing", "isolated", "existing"):
            self.mgr.call_tool("owner_set_ext", "ping", client_id="client-a", client_profile="full")
            self.assertEqual(self.mgr.status("owner_set_ext").state, "running")
            self.mgr.set_owner_setting("owner_set_ext", "opencode_profile_mode", target_mode)
            self.assertEqual(self.mgr.status("owner_set_ext").state, "stopped")
            cur = json.loads(cfg_path.read_text(encoding="utf-8"))["opencode"]
            self.assertEqual(cur["profile_mode"], target_mode)
            self.assertEqual(cur["profiles"]["isolated"], persisted3["opencode"]["profiles"]["isolated"])
            self.assertEqual(cur["profiles"]["existing"], ex3)

        # Invalid choice, undeclared key, or unsupported manifest config_file rejected.
        with self.assertRaises(ValueError):
            self.mgr.set_owner_setting("owner_set_ext", "opencode_profile_mode", "unsafe")
        with self.assertRaises(ValueError):
            self.mgr.set_owner_setting("owner_set_ext", "other_key", "isolated")
        from backend.extensions.models import OwnerSettingSpec

        with self.assertRaises(ValueError):
            OwnerSettingSpec(
                key="bad_cfg",
                config_file="../evil.json",
                json_path="a.b",
                choices=("a",),
                default="a",
            )

    def test_non_widening_migration_matrix_matches_legacy_v1_v2_and_unknown_versions(self) -> None:
        manifest = ExtensionManifest.from_dict({
            "id": "matrix_ext",
            "name": "Matrix Ext",
            "version": "1.0.0",
            "api_version": "1.0",
            "entrypoint": "main.py",
            "permissions": ["read_metrics", "git_write"],
            "min_profile": "allowlist",
            "tools": [
                {"name": "read_ping", "permission": "read_metrics", "read_only": True},
                {"name": "mutate_repo", "permission": "git_write", "read_only": False},
            ],
        })

        def _legacy_v12_allows(
            *,
            raw_ver: object,
            raw_mode: object,
            raw_clients: tuple[str, ...],
            raw_approved: tuple[str, ...],
            raw_disabled: tuple[str, ...],
            tool: ExtensionToolSpec,
            caller_client: str,
            caller_profile: str,
        ) -> bool:
            if caller_profile == "safe":
                return False
            if tool.name in raw_disabled:
                return False
            if raw_ver in (3, "3"):
                return caller_client in raw_clients
            if raw_ver is None:
                eff_ver = 1
            elif isinstance(raw_ver, bool):
                eff_ver = EXTENSION_POLICY_EXPLICIT
            elif isinstance(raw_ver, int):
                eff_ver = raw_ver
            elif isinstance(raw_ver, str):
                try:
                    eff_ver = int(raw_ver.strip())
                except ValueError:
                    eff_ver = EXTENSION_POLICY_EXPLICIT
            else:
                eff_ver = EXTENSION_POLICY_EXPLICIT
            mode = str(raw_mode or "").strip().lower()
            if mode not in ("allowlist", "full"):
                mode = "allowlist"
            if eff_ver >= EXTENSION_POLICY_EXPLICIT:
                if caller_client not in raw_clients:
                    return False
                if mode == "allowlist" and tool.name not in raw_approved:
                    return False
                return True
            if raw_clients and caller_client not in raw_clients:
                return False
            if caller_profile != "full" and (not tool.read_only) and tool.name not in raw_approved:
                return False
            return True

        # Exact matrix check: migration MUST never permit a call forbidden under HEAD a91227a.
        for raw_ver in (None, 1, "1", 2, "2", 3, "3", 0, -1, 4, 99, "unknown", True, False):
            for raw_mode in ("allowlist", "full", None, "", "invalid"):
                for raw_clients in ((), ("client-a",), ("client-a", "client-b")):
                    for raw_approved in ((), ("read_ping",), ("mutate_repo",), ("read_ping", "mutate_repo")):
                        for raw_disabled in ((), ("read_ping",), ("absent_tool",)):
                            new_ver, new_clients, new_disabled, migrated = migrate_extension_policy(
                                manifest,
                                raw_policy_version=raw_ver,
                                raw_access_mode=raw_mode,
                                raw_allowed_clients=raw_clients,
                                raw_approved_tools=raw_approved,
                                raw_disabled_tools=raw_disabled,
                            )
                            self.assertEqual(new_ver, EXTENSION_POLICY_UNIFIED)
                            for d_prev in raw_disabled:
                                self.assertIn(d_prev, new_disabled)
                            if raw_ver in (3, "3"):
                                self.assertFalse(migrated)
                            else:
                                self.assertTrue(migrated)
                            migrated_ext = InstalledExtension(
                                manifest=manifest,
                                enabled=True,
                                granted_permissions=("read_metrics", "git_write"),
                                allowed_clients=new_clients,
                                disabled_tools=new_disabled,
                                policy_version=new_ver,
                            )
                            for tool in manifest.tools:
                                for cid in ("client-a", "client-c"):
                                    for prof in ("safe", "allowlist", "full"):
                                        c_ok = ExtensionManager.is_client_allowed(migrated_ext, cid, prof)[0]
                                        t_ok = ExtensionManager.is_tool_allowed(migrated_ext, tool, cid, prof)[0]
                                        new_allowed = c_ok and t_ok
                                        old_allowed = _legacy_v12_allows(
                                            raw_ver=raw_ver,
                                            raw_mode=raw_mode,
                                            raw_clients=raw_clients,
                                            raw_approved=raw_approved,
                                            raw_disabled=raw_disabled,
                                            tool=tool,
                                            caller_client=cid,
                                            caller_profile=prof,
                                        )
                                        if not old_allowed:
                                            self.assertFalse(
                                                new_allowed,
                                                f"Widened access for ver={raw_ver!r} mode={raw_mode!r} "
                                                f"clients={raw_clients!r} approved={raw_approved!r} "
                                                f"disabled={raw_disabled!r} tool={tool.name} cid={cid} prof={prof}",
                                            )

        # Runtime check of the exact v1 + access_mode="full" regression against call_tool().
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("v1full-key", pub)
        src = _write_ext_dir(self.root / "v1full_src", ext_id="v1full_ext", api_version="1.0")
        pkg = self.root / "v1full.zip"
        create_extension_zip(src, pkg, private_key_b64=priv, key_id="v1full-key")
        installed = self.mgr.install_zip(
            pkg,
            grant_permissions=("read_metrics", "git_write"),
            allowed_clients=("client-a",),
            approved_tools=(),
            access_mode="full",
            policy_version=1,
            enable_after_install=True,
        )
        self.assertEqual(installed["policy_version"], EXTENSION_POLICY_UNIFIED)
        self.assertEqual(installed["disabled_tools"], ["mutate_repo"])
        self.assertTrue(
            self.mgr.call_tool("v1full_ext", "read_ping", client_id="client-a", client_profile="allowlist")["result"]["ok"]
        )
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("v1full_ext", "mutate_repo", client_id="client-a", client_profile="allowlist")
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("v1full_ext", "mutate_repo", client_id="client-a", client_profile="full")

    def test_n11_forged_official_zip_malformed_metadata_case_collision_and_revoked_key(self) -> None:
        # Strict manifest metadata validation
        for bad_patch in (
            {"category": "Bad Space!"},
            {"publisher": "x" * 121},
            {"publisher": "bad\x00pub"},
            {"official": "true"},
            {"permissions": "read_metrics"},
            {"tools": ["not_a_dict"]},
        ):
            base = {
                "id": "meta_chk",
                "name": "Meta Check",
                "version": "1.0.0",
                "api_version": "1.0",
                "entrypoint": "main.py",
                "permissions": ["read_metrics"],
                "tools": [{"name": "ping", "permission": "read_metrics", "read_only": True}],
            }
            base.update(bad_patch)
            with self.assertRaises(ValueError, msg=repr(bad_patch)):
                ExtensionManifest.from_dict(base)

        self.assertEqual(compare_semver("1.0.0-rc.1", "1.0.0"), -1)
        self.assertEqual(compare_semver("1.2.0", "1.1.9"), 1)
        self.assertEqual(compare_semver("1.2.0", "1.2.0"), 0)

        # Forged official=true in signed ZIP is never trusted as bundled official
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("forge-key", pub)
        src = _write_ext_dir(self.root / "forged_src", ext_id="forged_zip")
        manifest_path = src / "manifest.json"
        mobj = json.loads(manifest_path.read_text(encoding="utf-8"))
        mobj["official"] = True
        mobj["category"] = "security"
        mobj["publisher"] = "Untrusted Org"
        manifest_path.write_text(json.dumps(mobj), encoding="utf-8")
        pkg = self.root / "forged_zip.zip"
        create_extension_zip(src, pkg, private_key_b64=priv, key_id="forge-key")

        preview = self.mgr.inspect_zip(pkg)
        self.assertTrue(preview.manifest_official_claimed)
        self.assertEqual(preview.source_kind, "signed_zip")
        self.assertTrue(preview.warnings)

        inst = self.mgr.install_zip(pkg, grant_permissions=("read_metrics",))
        self.assertFalse(inst["official"])
        self.assertTrue(inst["manifest_official_claimed"])
        self.assertEqual(inst["source"], "signed_zip")
        self.assertEqual(inst["verification_method"], "ed25519")
        self.assertEqual(inst["signer_key_id"], "forge-key")
        self.assertFalse(inst["publisher_verified"])
        self.assertEqual(inst["category"], "security")
        self.assertEqual(inst["publisher"], "Untrusted Org")

        # Key revocation persists and blocks future verification or re-adding same key_id
        self.store.revoke_trusted_key("forge-key", reason="compromised test key")
        self.assertTrue(self.store.is_key_revoked("forge-key"))
        with self.assertRaises(PermissionError):
            self.store.add_trusted_key("forge-key", pub)
        src2 = _write_ext_dir(self.root / "revoked_src", ext_id="revoked_ext")
        pkg2 = self.root / "revoked.zip"
        create_extension_zip(src2, pkg2, private_key_b64=priv, key_id="forge-key")
        with self.assertRaises(PermissionError):
            self.mgr.install_zip(pkg2)

        # Case-colliding ZIP members & encrypted entries rejected
        case_zip = self.root / "case_dup.zip"
        with zipfile.ZipFile(case_zip, "w") as zf:
            zf.writestr("manifest.json", (src / "manifest.json").read_bytes())
            zf.writestr("main.py", b"print('a')\n")
            zf.writestr("Main.py", b"print('b')\n")
        with self.assertRaises(ValueError):
            verify_and_extract_zip(case_zip, self.root / "x1", trusted_keys={}, expected_sha256=file_sha256(case_zip), owner_confirmed=True)

        enc_zip = self.root / "encrypted.zip"
        with zipfile.ZipFile(enc_zip, "w") as zf:
            zi = zipfile.ZipInfo("main.py")
            zi.flag_bits |= 0x1
            zf.writestr(zi, b"abc")
        with self.assertRaises(ValueError):
            self.mgr.install_zip(enc_zip, owner_confirmed=True)

    def test_n11_update_provenance_isolation_downgrade_corrupt_rollback_and_registry_guards(self) -> None:
        # Install bundled official system_monitor
        off = self.mgr.install_official("system_monitor", enable_after_install=False)
        orig_ver = off["version"]
        self.assertTrue(off["official"])
        self.assertEqual(off["source"], "bundled_official")
        self.assertEqual(off["verification_method"], "bundled_official")
        self.assertTrue(off["publisher_verified"])

        # Downgrade and equal-version updates are rejected without mutating installed files
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("upd-n11", pub)
        downgrade_src = _write_ext_dir(self.root / "sm_down", ext_id="system_monitor", version="0.9.0", api_version="1.0")
        downgrade_zip = self.root / "sm_090.zip"
        create_extension_zip(downgrade_src, downgrade_zip, private_key_b64=priv, key_id="upd-n11")
        with self.assertRaises(ValueError):
            self.mgr.update_zip("system_monitor", downgrade_zip)
        self.assertEqual(self.mgr.info("system_monitor")["version"], orig_ver)

        # Update bundled official -> signed ZIP v2.0.0 MUST clear official trust!
        upd_src = _write_ext_dir(self.root / "sm_v2", ext_id="system_monitor", version="2.0.0", api_version="1.0")
        upd_m = json.loads((upd_src / "manifest.json").read_text(encoding="utf-8"))
        upd_m["official"] = True
        upd_m["tools"] = [{"name": "system_metrics", "permission": "read_metrics", "read_only": True}]
        upd_m["permissions"] = ["read_metrics"]
        (upd_src / "manifest.json").write_text(json.dumps(upd_m), encoding="utf-8")
        upd_zip = self.root / "sm_200.zip"
        create_extension_zip(upd_src, upd_zip, private_key_b64=priv, key_id="upd-n11")

        # Simulated interrupted upsert leaves original version intact and cleans up extracted v2.0.0 dir
        with patch.object(self.store, "upsert", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.mgr.update_zip("system_monitor", upd_zip)
        self.assertEqual(self.mgr.info("system_monitor")["version"], orig_ver)
        self.assertFalse(self.store.version_dir("system_monitor", "2.0.0").exists())

        updated = self.mgr.update_zip("system_monitor", upd_zip)
        self.assertEqual(updated["version"], "2.0.0")
        self.assertFalse(updated["official"])
        self.assertEqual(updated["source"], "signed_zip")
        self.assertFalse(updated["publisher_verified"])
        self.assertEqual(updated["previous_version"], orig_ver)
        self.assertEqual(updated["previous_provenance"]["source"], "bundled_official")

        # Tampering with backup blocks rollback while leaving v2.0.0 active & intact
        backup_main = self.store.backup_dir("system_monitor", orig_ver) / "main.py"
        orig_main_bytes = backup_main.read_bytes()
        backup_main.write_bytes(orig_main_bytes + b"\n# tampered\n")
        with self.assertRaises(RuntimeError):
            self.mgr.rollback("system_monitor")
        self.assertEqual(self.mgr.info("system_monitor")["version"], "2.0.0")

        # Restore untampered backup -> rollback restores original version AND bundled_official provenance!
        backup_main.write_bytes(orig_main_bytes)
        rolled = self.mgr.rollback("system_monitor")
        self.assertEqual(rolled["version"], orig_ver)
        self.assertTrue(rolled["official"])
        self.assertEqual(rolled["source"], "bundled_official")
        self.assertTrue(rolled["publisher_verified"])

        # Optimistic concurrency stamp check rejects stale write
        stamp1 = self.store.registry_stamp()
        self.mgr.set_client_access("system_monitor", ("client-x",), expected_stamp=stamp1)
        with self.assertRaises(RuntimeError):
            self.mgr.set_client_access("system_monitor", ("client-y",), expected_stamp=stamp1)
        self.assertEqual(self.mgr.info("system_monitor")["allowed_clients"], ["client-x"])

        # Corrupt registry.json fails closed on save_all/upsert without clobbering file
        raw_corrupt = b"{not-valid-json"
        self.store.registry_path.write_bytes(raw_corrupt)
        self.assertEqual(self.store.load_all(), {})
        self.assertIsNotNone(self.store.last_load_error)
        with self.assertRaises(RuntimeError):
            self.store.save_all({})
        self.assertEqual(self.store.registry_path.read_bytes(), raw_corrupt)

    def test_n11_cross_instance_and_cross_process_concurrency_conflicts(self) -> None:
        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("conc-k", pub)
        src1 = _write_ext_dir(self.root / "conc_v1", ext_id="conc_ext", version="1.0.0", api_version="1.3")
        pkg1 = self.root / "conc_1.zip"
        create_extension_zip(src1, pkg1, private_key_b64=priv, key_id="conc-k")
        src2 = _write_ext_dir(self.root / "conc_v2", ext_id="conc_ext", version="2.0.0", api_version="1.3")
        pkg2 = self.root / "conc_2.zip"
        create_extension_zip(src2, pkg2, private_key_b64=priv, key_id="conc-k")

        self.mgr.install_zip(
            pkg1,
            grant_permissions=("read_metrics",),
            allowed_clients=("client-a", "client-b"),
            enable_after_install=False,
        )
        user_file = self.store.data_dir("conc_ext") / "state.txt"
        user_file.write_text("user-owned-data", encoding="utf-8")

        # 1. Two independent store/manager instances on disk: stale save_all / mutators fail closed.
        store2 = ExtensionStore(self.root / "extensions", secret_store=SecretStore(self.root / "secrets"))
        mgr2 = ExtensionManager(store2)
        self.addCleanup(mgr2.shutdown_all)

        loaded1 = self.store.load_all()
        stamp_before = self.store.registry_stamp()
        mgr2.set_client_access("conc_ext", ("client-b",))  # revoke client-a in mgr2

        with self.assertRaises(ExtensionConfigConflictError):
            self.store.save_all(loaded1)
        for stale_action in (
            lambda: self.mgr.set_client_access("conc_ext", ("client-a", "client-b"), expected_stamp=stamp_before),
            lambda: self.mgr.set_capabilities("conc_ext", (), expected_stamp=stamp_before),
            lambda: self.mgr.set_tool_enabled("conc_ext", "read_ping", False, expected_stamp=stamp_before),
            lambda: self.mgr.set_all_tools_enabled("conc_ext", False, expected_stamp=stamp_before),
            lambda: self.mgr.enable("conc_ext", expected_stamp=stamp_before),
            lambda: self.mgr.disable("conc_ext", expected_stamp=stamp_before),
            lambda: self.mgr.update_zip("conc_ext", pkg2, expected_stamp=stamp_before),
            lambda: self.mgr.uninstall("conc_ext", expected_stamp=stamp_before),
        ):
            with self.assertRaises(ExtensionConfigConflictError):
                stale_action()
        self.assertEqual(mgr2.info("conc_ext")["allowed_clients"], ["client-b"])
        self.assertEqual(user_file.read_text(encoding="utf-8"), "user-owned-data")

        # 2. Failed update_zip transaction preserves v1.0.0 and user data; valid update creates backup for stale rollback test.
        with patch.object(self.store, "upsert", side_effect=OSError("io fail")):
            with self.assertRaises(OSError):
                self.mgr.update_zip("conc_ext", pkg2)
        self.assertEqual(self.mgr.info("conc_ext")["version"], "1.0.0")
        self.assertEqual(user_file.read_text(encoding="utf-8"), "user-owned-data")

        self.mgr.update_zip("conc_ext", pkg2)
        stamp_v2 = self.store.registry_stamp()
        mgr2.set_client_access("conc_ext", ())  # revoke client-b too
        with self.assertRaises(ExtensionConfigConflictError):
            self.mgr.rollback("conc_ext", expected_stamp=stamp_v2)
        self.assertEqual(mgr2.info("conc_ext")["allowed_clients"], [])
        self.assertEqual(mgr2.info("conc_ext")["version"], "2.0.0")

        # 3. Real OS-level cross-process lock contention via subprocess for both registry and trusted_keys.
        ready_flag = self.root / "lock_ready.flag"
        child_script = (
            "import sys, time\n"
            "from pathlib import Path\n"
            "from backend.extensions.store import ExtensionStore\n"
            "from backend.extensions.manager import ExtensionManager\n"
            "base = Path(sys.argv[1])\n"
            "ready = Path(sys.argv[2])\n"
            "st = ExtensionStore(base)\n"
            "mgr = ExtensionManager(st)\n"
            "with st.lock():\n"
            "    ready.write_text('locked', encoding='utf-8')\n"
            "    time.sleep(0.25)\n"
            "    mgr.set_client_access('conc_ext', ('client-child',))\n"
            "with st.keys_lock():\n"
            "    st.revoke_trusted_key('conc-k', reason='child-revoked')\n"
        )
        pre_child_stamp = self.store.registry_stamp()
        pre_keys_stamp = self.store.trusted_keys_stamp()
        proc = subprocess.Popen(
            [sys.executable, "-c", child_script, str(self.root / "extensions"), str(ready_flag)],
            cwd=str(Path(__file__).resolve().parents[2]),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 10.0
            while not ready_flag.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(ready_flag.exists())
            t0 = time.monotonic()
            with self.assertRaises(ExtensionConfigConflictError):
                self.mgr.set_client_access("conc_ext", ("client-parent-stale",), expected_stamp=pre_child_stamp)
            waited = time.monotonic() - t0
            self.assertGreaterEqual(waited, 0.12)
            out, err = proc.communicate(timeout=10.0)
            self.assertEqual(proc.returncode, 0, msg=f"stderr={err} stdout={out}")
        finally:
            if proc.poll() is None:
                proc.kill()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        self.assertEqual(self.mgr.info("conc_ext")["allowed_clients"], ["client-child"])
        self.assertTrue(self.store.is_key_revoked("conc-k"))
        with self.assertRaises(ExtensionConfigConflictError):
            self.store.add_trusted_key("other-k", pub, expected_stamp=pre_keys_stamp)
        with self.assertRaises(PermissionError):
            self.store.add_trusted_key("conc-k", pub)

        # Corrupt trusted_keys.json blocks key mutation fail closed without clobbering.
        corrupt_keys_bytes = b"{corrupt-trusted-keys"
        self.store.trusted_keys_path.write_bytes(corrupt_keys_bytes)
        with self.assertRaises(RuntimeError):
            self.store.revoke_trusted_key("conc-k")
        self.assertEqual(self.store.trusted_keys_path.read_bytes(), corrupt_keys_bytes)

    def test_n11_revoked_key_lifecycle_no_autodelete_and_rollback_blocked(self) -> None:
        priv_a, pub_a = generate_signing_keypair()
        priv_b, pub_b = generate_signing_keypair()
        self.store.add_trusted_key("key-a", pub_a)
        self.store.add_trusted_key("key-b", pub_b)

        src_v1 = _write_ext_dir(self.root / "rk_v1", ext_id="rev_cycle", version="1.0.0", api_version="1.0")
        zip_v1 = self.root / "rk_v1.zip"
        create_extension_zip(src_v1, zip_v1, private_key_b64=priv_a, key_id="key-a")

        src_v2 = _write_ext_dir(self.root / "rk_v2", ext_id="rev_cycle", version="2.0.0", api_version="1.0")
        zip_v2 = self.root / "rk_v2.zip"
        create_extension_zip(src_v2, zip_v2, private_key_b64=priv_b, key_id="key-b")

        self.mgr.install_zip(
            zip_v1,
            grant_permissions=("read_metrics",),
            allowed_clients=("client-a",),
            enable_after_install=True,
        )
        data_file = self.store.data_dir("rev_cycle") / "user_state.txt"
        data_file.write_text("keep-me", encoding="utf-8")

        # Worker is running and serving calls before revocation.
        self.assertTrue(self.mgr.call_tool("rev_cycle", "read_ping")["result"]["ok"])
        self.assertIn("rev_cycle", self.mgr._hosts)

        # Revoke key-a -> stops running worker immediately, preserves files & data, blocks call/enable/OAuth.
        stopped = self.mgr.revoke_trusted_key("key-a", reason="compromised")
        self.assertEqual(stopped, 1)
        self.assertNotIn("rev_cycle", self.mgr._hosts)
        self.assertTrue(data_file.is_file() and data_file.read_text(encoding="utf-8") == "keep-me")
        self.assertTrue(self.store.version_dir("rev_cycle", "1.0.0").is_dir())

        with self.assertRaises(PermissionError):
            self.mgr.call_tool("rev_cycle", "read_ping")
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("rev_cycle", "read_ping", client_id="client-a", client_profile="full")
        with self.assertRaises(PermissionError):
            self.mgr.get_ui("rev_cycle")
        self.assertEqual(self.mgr.list_extensions(client_id="client-a", client_profile="full"), [])
        with self.assertRaises(PermissionError):
            self.mgr.info("rev_cycle", client_id="client-a", client_profile="full")
        owner_view = self.mgr.info("rev_cycle")
        self.assertTrue(owner_view["signing_key_revoked"])

        self.mgr.disable("rev_cycle")
        with self.assertRaises(PermissionError):
            self.mgr.enable("rev_cycle")

        # Updating to v2 signed by trusted key-b restores usability while preserving user data.
        upd = self.mgr.update_zip("rev_cycle", zip_v2)
        self.assertEqual(upd["version"], "2.0.0")
        self.assertFalse(upd["signing_key_revoked"])
        self.mgr.enable("rev_cycle")
        self.assertTrue(self.mgr.call_tool("rev_cycle", "read_ping")["result"]["ok"])
        self.assertEqual(data_file.read_text(encoding="utf-8"), "keep-me")

        # Rollback back to v1 (signed by revoked key-a) MUST fail closed without stopping v2 or deleting data!
        with self.assertRaises(PermissionError):
            self.mgr.rollback("rev_cycle")
        self.assertEqual(self.mgr.info("rev_cycle")["version"], "2.0.0")
        self.assertTrue(self.mgr.call_tool("rev_cycle", "read_ping")["result"]["ok"])

        # Even if stored previous_provenance.signer_key_id is tampered/cleared, backup SIGNATURE.ed25519 key_id blocks rollback.
        rec = self.store.get("rev_cycle", strict=True)
        assert rec is not None and rec.previous_provenance is not None
        rec.previous_provenance = replace(
            rec.previous_provenance,
            signer_key_id="",
            verified_by="sha256:spoofed",
        )
        self.store.upsert(rec)
        with self.assertRaises(PermissionError):
            self.mgr.rollback("rev_cycle")
        self.assertEqual(self.mgr.info("rev_cycle")["version"], "2.0.0")

        # Contrast case: bundled official v1 -> updated to v2 (key-b), then key-b is revoked -> rollback to official v1 works
        # and NEVER restores client access / tool disables revoked on v2.
        sm_off = self.mgr.install_official("system_monitor", enable_after_install=False)
        sm_v2_src = _write_ext_dir(self.root / "sm_rev_v2", ext_id="system_monitor", version="2.0.0", api_version="1.0")
        sm_v2_zip = self.root / "sm_rev_v2.zip"
        create_extension_zip(sm_v2_src, sm_v2_zip, private_key_b64=priv_b, key_id="key-b")
        self.mgr.set_client_access("system_monitor", ("client-a",))
        self.mgr.update_zip("system_monitor", sm_v2_zip)
        self.mgr.set_client_access("system_monitor", ())  # revoke client access on v2
        self.mgr.set_tool_enabled("system_monitor", "read_ping", False)
        self.store.revoke_trusted_key("key-b", reason="key-b revoked")
        with self.assertRaises(PermissionError):
            self.mgr.enable("system_monitor")
        rolled_off = self.mgr.rollback("system_monitor")
        self.assertEqual(rolled_off["version"], sm_off["version"])
        self.assertTrue(rolled_off["official"])
        self.assertEqual(rolled_off["allowed_clients"], [])
        self.assertFalse(rolled_off["signing_key_revoked"])

    def test_n11_concurrent_inspect_zip_and_list_extensions_no_lock_inversion(self) -> None:
        from contextlib import contextmanager

        priv, pub = generate_signing_keypair()
        self.store.add_trusted_key("lock-order-k", pub)
        src = _write_ext_dir(self.root / "lock_src", ext_id="lock_ext", version="1.0.0", api_version="1.0")
        pkg = self.root / "lock_ext.zip"
        create_extension_zip(src, pkg, private_key_b64=priv, key_id="lock-order-k")
        self.mgr.install_zip(pkg, grant_permissions=("read_metrics",), enable_after_install=False)

        # Deterministic cross-thread barrier reproducing the exact historical AB-BA interleaving:
        # inspect_zip enters keys_lock -> signals -> waits until list_extensions holds store.lock + mgr._lock ->
        # list_extensions then requests keys_lock via revoked_keys().
        inspect_holds_keys_lock = threading.Event()
        list_holds_mgr_lock = threading.Event()
        orig_keys_lock = self.store.keys_lock
        orig_load_all = self.store.load_all
        inspect_tid: list[int] = []

        @contextmanager
        def instrumented_keys_lock(timeout: float = 10.0):
            with orig_keys_lock(timeout=timeout):
                if inspect_tid and threading.get_ident() == inspect_tid[0] and not inspect_holds_keys_lock.is_set():
                    inspect_holds_keys_lock.set()
                    if not list_holds_mgr_lock.wait(timeout=2.0):
                        raise AssertionError("Timed out waiting for list_extensions to acquire manager lock")
                yield

        def instrumented_load_all(*, strict: bool = False):
            res = orig_load_all(strict=strict)
            if not list_holds_mgr_lock.is_set() and inspect_tid and threading.get_ident() != inspect_tid[0]:
                if not inspect_holds_keys_lock.wait(timeout=2.0):
                    raise AssertionError("Timed out waiting for inspect_zip to acquire keys_lock")
                list_holds_mgr_lock.set()
            return res

        results: dict[str, Any] = {}
        errors: list[BaseException] = []

        def run_inspect() -> None:
            inspect_tid.append(threading.get_ident())
            try:
                results["preview"] = self.mgr.inspect_zip(pkg)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def run_list() -> None:
            try:
                results["listed"] = self.mgr.list_extensions()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        t0 = time.monotonic()
        with (
            patch.object(self.store, "keys_lock", side_effect=instrumented_keys_lock),
            patch.object(self.store, "load_all", side_effect=instrumented_load_all),
        ):
            t_insp = threading.Thread(target=run_inspect, daemon=True)
            t_list = threading.Thread(target=run_list, daemon=True)
            t_insp.start()
            while not inspect_holds_keys_lock.is_set() and t_insp.is_alive():
                time.sleep(0.005)
            t_list.start()
            t_insp.join(timeout=5.0)
            t_list.join(timeout=5.0)
        elapsed = time.monotonic() - t0

        self.assertFalse(t_insp.is_alive(), "inspect_zip deadlocked")
        self.assertFalse(t_list.is_alive(), "list_extensions deadlocked")
        self.assertEqual(errors, [])
        self.assertLess(elapsed, 2.0)
        self.assertEqual(results["preview"].signature_status, "trusted")
        self.assertEqual([x["id"] for x in results["listed"]], ["lock_ext"])

        # Stress concurrent inspect_zip + list_extensions + revoke_trusted_key without lock inversion.
        stress_errors: list[BaseException] = []
        stop_stress = threading.Event()

        def stress_inspector() -> None:
            try:
                for _ in range(25):
                    if stop_stress.is_set():
                        break
                    prev = self.mgr.inspect_zip(pkg)
                    if prev.signature_status not in ("trusted", "invalid"):
                        raise AssertionError(f"Unexpected signature status: {prev.signature_status!r}")
            except BaseException as exc:  # noqa: BLE001
                stress_errors.append(exc)

        def stress_lister() -> None:
            try:
                for _ in range(25):
                    if stop_stress.is_set():
                        break
                    rows = self.mgr.list_extensions()
                    if not rows or rows[0]["id"] != "lock_ext":
                        raise AssertionError(f"Unexpected list output: {rows!r}")
            except BaseException as exc:  # noqa: BLE001
                stress_errors.append(exc)

        th1 = threading.Thread(target=stress_inspector, daemon=True)
        th2 = threading.Thread(target=stress_lister, daemon=True)
        th1.start()
        th2.start()
        time.sleep(0.02)
        self.mgr.revoke_trusted_key("lock-order-k", reason="concurrent revocation check")
        th1.join(timeout=10.0)
        th2.join(timeout=10.0)
        stop_stress.set()

        self.assertFalse(th1.is_alive())
        self.assertFalse(th2.is_alive())
        self.assertEqual(stress_errors, [])
        self.assertEqual(self.mgr.inspect_zip(pkg).signature_status, "invalid")
        self.assertTrue(self.mgr.info("lock_ext")["signing_key_revoked"])

    def test_n11_corrupt_unreadable_trusted_keys_fails_closed(self) -> None:
        # Step 1-2: Create Ed25519 keypair and install signed extension + official backup extension for rollback.
        priv_a, pub_a = generate_signing_keypair()
        priv_ok, pub_ok = generate_signing_keypair()
        self.store.add_trusted_key("key-rev", pub_a)
        self.store.add_trusted_key("key-ok", pub_ok)

        rev_v1 = _write_ext_dir(self.root / "tk_rev_v1", ext_id="tk_rev", version="1.0.0", api_version="1.0")
        rev_v1_zip = self.root / "tk_rev_v1.zip"
        create_extension_zip(rev_v1, rev_v1_zip, private_key_b64=priv_a, key_id="key-rev")

        rev_v2 = _write_ext_dir(self.root / "tk_rev_v2", ext_id="tk_rev", version="2.0.0", api_version="1.0")
        rev_v2_zip = self.root / "tk_rev_v2.zip"
        create_extension_zip(rev_v2, rev_v2_zip, private_key_b64=priv_a, key_id="key-rev")

        self.mgr.install_zip(
            rev_v1_zip,
            grant_permissions=("read_metrics",),
            allowed_clients=("client-a",),
            enable_after_install=False,
        )
        # Update so a rollback backup exists.
        self.mgr.update_zip("tk_rev", rev_v2_zip)
        self.mgr.enable("tk_rev")
        data_file = self.store.data_dir("tk_rev") / "user_state.txt"
        data_file.write_text("preserve-me", encoding="utf-8")
        self.assertTrue(self.mgr.call_tool("tk_rev", "read_ping")["result"]["ok"])

        # Step 3-4: Revoke key and verify tool call is blocked.
        self.mgr.revoke_trusted_key("key-rev", reason="compromised")
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("tk_rev", "read_ping")

        # Also install & start a non-revoked legacy 1.0 worker and a contextual 1.3 worker to test reconciliation.
        ctx_body = """
from backend.extensions.sdk import ExtensionApp
app = ExtensionApp("tk_ctx", "1.0.0", api_version="1.3")
@app.tool("read_ping")
def read_ping():
    return {"ok": True, "client": app.caller_context.client_id}
if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
"""
        ctx_src = _write_ext_dir(
            self.root / "tk_ctx",
            ext_id="tk_ctx",
            version="1.0.0",
            api_version="1.3",
            body=ctx_body,
        )
        ctx_zip = self.root / "tk_ctx.zip"
        create_extension_zip(ctx_src, ctx_zip, private_key_b64=priv_ok, key_id="key-ok")
        self.mgr.install_zip(
            ctx_zip,
            grant_permissions=("read_metrics",),
            allowed_clients=("client-a",),
            enable_after_install=True,
        )

        leg_src = _write_ext_dir(self.root / "tk_leg", ext_id="tk_leg", version="1.0.0", api_version="1.0")
        leg_zip = self.root / "tk_leg.zip"
        create_extension_zip(leg_src, leg_zip, private_key_b64=priv_ok, key_id="key-ok")
        self.mgr.install_zip(
            leg_zip,
            grant_permissions=("read_metrics",),
            allowed_clients=("client-a",),
            enable_after_install=True,
        )
        self.assertTrue(self.mgr.call_tool("tk_ctx", "read_ping")["result"]["ok"])
        self.assertTrue(self.mgr.call_tool("tk_leg", "read_ping")["result"]["ok"])
        self.assertIn("tk_ctx", self.mgr._hosts)
        self.assertIn("tk_leg", self.mgr._hosts)

        # Prepare an unsigned ZIP too for inspect_zip & install_zip checks.
        extra_src = _write_ext_dir(self.root / "tk_extra", ext_id="tk_extra", version="1.0.0", api_version="1.0")
        unsigned_zip = self.root / "tk_unsigned.zip"
        unsigned_sha = create_extension_zip(extra_src, unsigned_zip)
        signed_extra_zip = self.root / "tk_signed_extra.zip"
        create_extension_zip(extra_src, signed_extra_zip, private_key_b64=priv_ok, key_id="key-ok")

        # Save valid trusted_keys.json bytes before corrupting it.
        valid_keys_bytes = self.store.trusted_keys_path.read_bytes()

        # Step 5: Corrupt trusted_keys.json on disk.
        corrupt_bytes = b"{corrupt trusted keys"
        self.store.trusted_keys_path.write_bytes(corrupt_bytes)

        # Step 6: Trust-store getters must all fail closed (NEVER return empty dicts!).
        for reader in (
            self.store.key_trust_snapshot,
            self.store.trusted_keys,
            self.store.revoked_keys,
            lambda: self.store.is_key_revoked("key-rev"),
            lambda: self.store.is_key_revoked(""),
        ):
            with self.assertRaises(ExtensionTrustStoreError) as ctx_err:
                reader()
            self.assertIsInstance(ctx_err.exception, PermissionError)
            self.assertIsInstance(ctx_err.exception, RuntimeError)
        self.assertTrue(self.store.last_keys_error)

        # Step 7: Revoked extension AND other operations fail closed; running workers stop cleanly.
        with self.assertRaises(ExtensionTrustStoreError):
            self.mgr.call_tool("tk_rev", "read_ping")
        with self.assertRaises(ExtensionTrustStoreError):
            self.mgr.call_tool("tk_rev", "read_ping", client_id="client-a", client_profile="full")

        # Active workers stop on reconcile_contextual_workers().
        stopped = self.mgr.reconcile_contextual_workers()
        self.assertEqual(stopped, 2)
        self.assertEqual(self.mgr._hosts, {})
        self.assertEqual(self.mgr._contextual_policy, {})

        # get_ui, rollback, install_zip, install_official, update_zip all fail closed.
        with self.assertRaises(ExtensionTrustStoreError):
            self.mgr.get_ui("tk_rev")
        with self.assertRaises(ExtensionTrustStoreError):
            self.mgr.get_ui("tk_leg")
        with self.assertRaises(ExtensionTrustStoreError):
            self.mgr.rollback("tk_rev")
        with self.assertRaises(ExtensionTrustStoreError):
            self.mgr.install_zip(signed_extra_zip, owner_confirmed=True)
        with self.assertRaises(ExtensionTrustStoreError):
            self.mgr.install_zip(unsigned_zip, expected_sha256=unsigned_sha, owner_confirmed=True)
        with self.assertRaises(ExtensionTrustStoreError):
            self.mgr.install_official("system_monitor", enable_after_install=False)

        ctx_v2_src = _write_ext_dir(
            self.root / "tk_ctx_v2",
            ext_id="tk_ctx",
            version="2.0.0",
            api_version="1.3",
            body=ctx_body,
        )
        ctx_v2_zip = self.root / "tk_ctx_v2.zip"
        create_extension_zip(ctx_v2_src, ctx_v2_zip, private_key_b64=priv_ok, key_id="key-ok")
        with self.assertRaises(ExtensionTrustStoreError):
            self.mgr.update_zip("tk_ctx", ctx_v2_zip)

        # inspect_zip fails closed (can_install == False) with diagnostic message and no deadlock.
        prev_signed = self.mgr.inspect_zip(signed_extra_zip)
        prev_unsigned = self.mgr.inspect_zip(unsigned_zip)
        self.assertEqual(prev_signed.signature_status, "invalid")
        self.assertFalse(prev_signed.can_install)
        self.assertIn("trusted_keys.json", prev_signed.signature_error)
        self.assertEqual(prev_unsigned.signature_status, "invalid")
        self.assertFalse(prev_unsigned.can_install)

        # Remote OAuth discovery fails closed while owner diagnostics remain accessible without crashing.
        with self.assertRaises(ExtensionTrustStoreError):
            self.mgr.list_extensions(client_id="client-a", client_profile="full")
        with self.assertRaises(ExtensionTrustStoreError):
            self.mgr.info("tk_rev", client_id="client-a", client_profile="full")

        owner_list = self.mgr.list_extensions()
        self.assertEqual(len(owner_list), 3)
        self.assertTrue(all("trusted_keys.json" in item["trust_store_error"] for item in owner_list))
        self.assertIn("trusted_keys.json", self.mgr.info("tk_rev")["trust_store_error"])

        # Corrupt trusted_keys.json is NEVER auto-overwritten, user data/<id> is preserved, disable & enable checks behave safely.
        self.assertEqual(self.store.trusted_keys_path.read_bytes(), corrupt_bytes)
        self.assertEqual(data_file.read_text(encoding="utf-8"), "preserve-me")
        self.mgr.disable("tk_rev")
        with self.assertRaises(ExtensionTrustStoreError):
            self.mgr.enable("tk_rev")
        with self.assertRaises(ExtensionTrustStoreError):
            self.mgr.call_tool("tk_leg", "read_ping")

        # Concurrent inspect_zip + list_extensions under corrupt trusted_keys.json finishes cleanly without deadlock.
        conc_errs: list[BaseException] = []

        def _t_insp() -> None:
            try:
                for _ in range(10):
                    p = self.mgr.inspect_zip(signed_extra_zip)
                    if p.signature_status != "invalid":
                        raise RuntimeError(f"Unexpected preview signature status: {p.signature_status!r}")
            except BaseException as exc:  # noqa: BLE001
                conc_errs.append(exc)

        def _t_list() -> None:
            try:
                for _ in range(10):
                    rows = self.mgr.list_extensions()
                    if not rows or not rows[0]["trust_store_error"]:
                        raise RuntimeError("Owner list did not report the corrupt trust store")
            except BaseException as exc:  # noqa: BLE001
                conc_errs.append(exc)

        t1 = threading.Thread(target=_t_insp, daemon=True)
        t2 = threading.Thread(target=_t_list, daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        self.assertFalse(t1.is_alive())
        self.assertFalse(t2.is_alive())
        self.assertEqual(conc_errs, [])

        # Additional corrupt/unreadable/unsupported encodings also fail closed without overwriting.
        malformed_payloads = [
            b'{"version": 1, "keys": {}, "revoked_keys": {}, "revoked_keys": {}}',  # duplicate JSON key
            b'{"version": 2, "keys": {}, "revoked_keys": {}}',  # unsupported version
            b'{"keys": {}, "revoked_keys": {}}',  # missing version
            b"{}",  # empty object
            b'{"version": 1, "keys": {}, "revoked_keys": null}',  # null revoked_keys
            b'{"version": 1, "keys": "bad", "revoked_keys": {}}',  # non-object keys
            b"\xff\xfe\xfd",  # invalid UTF-8
        ]
        for payload in malformed_payloads:
            self.store.trusted_keys_path.write_bytes(payload)
            with self.assertRaises(ExtensionTrustStoreError):
                self.store.key_trust_snapshot()
            with self.assertRaises(ExtensionTrustStoreError):
                self.mgr.call_tool("tk_leg", "read_ping")
            self.assertEqual(self.store.trusted_keys_path.read_bytes(), payload)

        # Unreadable/PermissionError during read_text on trusted_keys.json fails closed without touching disk.
        self.store.trusted_keys_path.write_bytes(valid_keys_bytes)
        orig_read_text = Path.read_text

        def _deny_trusted_keys_read(path_self: Path, *args: Any, **kwargs: Any) -> str:
            if path_self == self.store.trusted_keys_path:
                raise PermissionError("access denied")
            return orig_read_text(path_self, *args, **kwargs)

        with patch.object(Path, "read_text", autospec=True, side_effect=_deny_trusted_keys_read):
            with self.assertRaises(ExtensionTrustStoreError):
                self.store.revoked_keys()
            with self.assertRaises(ExtensionTrustStoreError):
                self.mgr.call_tool("tk_leg", "read_ping")

        # Directory at trusted_keys.json path fails closed without touching it.
        self.store.trusted_keys_path.unlink()
        self.store.trusted_keys_path.mkdir()
        try:
            with self.assertRaises(ExtensionTrustStoreError):
                self.store.trusted_keys()
            with self.assertRaises(ExtensionTrustStoreError):
                self.mgr.call_tool("tk_leg", "read_ping")
        finally:
            self.store.trusted_keys_path.rmdir()

        # Restore valid trusted_keys.json -> recovery works: revoked stays revoked, trusted works again.
        self.store.trusted_keys_path.write_bytes(valid_keys_bytes)
        trusted_after, revoked_after = self.store.key_trust_snapshot()
        self.assertIsNone(self.store.last_keys_error)
        self.assertIn("key-ok", trusted_after)
        self.assertIn("key-rev", revoked_after)
        self.assertEqual(self.mgr.info("tk_rev")["trust_store_error"], "")
        self.assertTrue(self.mgr.info("tk_rev")["signing_key_revoked"])
        with self.assertRaises(PermissionError):
            self.mgr.enable("tk_rev")
        self.assertTrue(self.mgr.call_tool("tk_leg", "read_ping")["result"]["ok"])
        self.assertEqual(data_file.read_text(encoding="utf-8"), "preserve-me")

    def test_n11_legacy_baseline_trusted_keys_migration_and_corrupt_new_format_rejection(self) -> None:
        # 1. Exact historical b9cc5ef2 format: {"version": 1, "keys": {"legacy-k": pub}} (no revision/revoked_keys).
        priv_legacy, pub_legacy = generate_signing_keypair()
        priv_second, pub_second = generate_signing_keypair()
        legacy_doc = {"version": 1, "keys": {"legacy-k": pub_legacy}}
        self.store.trusted_keys_path.write_text(json.dumps(legacy_doc, indent=2), encoding="utf-8")

        src = _write_ext_dir(self.root / "tk_legacy", ext_id="tk_legacy", version="1.0.0", api_version="1.0")
        zip_path = self.root / "tk_legacy.zip"
        create_extension_zip(src, zip_path, private_key_b64=priv_legacy, key_id="legacy-k")

        preview = self.mgr.inspect_zip(zip_path)
        self.assertEqual(preview.signature_status, "trusted")
        self.assertEqual(preview.signer_key_id, "legacy-k")

        # Disk file atomically migrated in-place to canonical schema v1 with revision=1 and empty revoked_keys.
        migrated_on_disk = json.loads(self.store.trusted_keys_path.read_text(encoding="utf-8"))
        self.assertEqual(
            migrated_on_disk,
            {
                "version": 1,
                "revision": 1,
                "keys": {"legacy-k": pub_legacy},
                "revoked_keys": {},
            },
        )
        stamp_after_migrate = self.store.trusted_keys_stamp()
        trusted_map, revoked_map = self.store.key_trust_snapshot()
        self.assertEqual(trusted_map, {"legacy-k": pub_legacy})
        self.assertEqual(revoked_map, {})
        self.assertIsNone(self.store.last_keys_error)
        self.assertEqual(self.store.trusted_keys_stamp(), stamp_after_migrate)

        self.mgr.install_zip(
            zip_path,
            grant_permissions=("read_metrics",),
            allowed_clients=("client-a",),
            enable_after_install=True,
        )
        self.assertTrue(self.mgr.call_tool("tk_legacy", "read_ping")["result"]["ok"])

        # Revocation after migration increments revision cleanly, records revoked_keys, and blocks call/enable/ui/re-trust.
        stopped = self.mgr.revoke_trusted_key("legacy-k", reason="retired legacy key")
        self.assertEqual(stopped, 1)
        revoked_doc = json.loads(self.store.trusted_keys_path.read_text(encoding="utf-8"))
        self.assertEqual(revoked_doc["revision"], 2)
        self.assertEqual(revoked_doc["keys"], {})
        self.assertIn("legacy-k", revoked_doc["revoked_keys"])
        with self.assertRaises(PermissionError):
            self.mgr.call_tool("tk_legacy", "read_ping")
        with self.assertRaises(PermissionError):
            self.mgr.enable("tk_legacy")
        with self.assertRaises(PermissionError):
            self.mgr.get_ui("tk_legacy")
        with self.assertRaises(PermissionError):
            self.store.add_trusted_key("legacy-k", pub_legacy)

        # 2. Empty historical b9cc5ef2 doc {"version": 1, "keys": {}} + direct write with expected_stamp + cross-process read migration.
        empty_legacy_store = ExtensionStore(
            self.root / "ext_legacy_empty",
            secret_store=SecretStore(self.root / "sec_legacy_empty"),
        )
        empty_legacy_store.trusted_keys_path.write_text(
            json.dumps({"version": 1, "keys": {}}),
            encoding="utf-8",
        )
        self.assertEqual(empty_legacy_store.trusted_keys(), {})
        self.assertEqual(
            json.loads(empty_legacy_store.trusted_keys_path.read_text(encoding="utf-8")),
            {"version": 1, "revision": 1, "keys": {}, "revoked_keys": {}},
        )

        direct_write_store = ExtensionStore(
            self.root / "ext_legacy_write",
            secret_store=SecretStore(self.root / "sec_legacy_write"),
        )
        direct_write_store.trusted_keys_path.write_text(
            json.dumps({"version": 1, "keys": {"legacy-k": pub_legacy}}),
            encoding="utf-8",
        )
        legacy_stamp = direct_write_store.trusted_keys_stamp()
        direct_write_store.add_trusted_key("second-k", pub_second, expected_stamp=legacy_stamp)
        self.assertEqual(
            json.loads(direct_write_store.trusted_keys_path.read_text(encoding="utf-8")),
            {
                "version": 1,
                "revision": 1,
                "keys": {"legacy-k": pub_legacy, "second-k": pub_second},
                "revoked_keys": {},
            },
        )

        # Cross-process concurrent legacy migration under .trusted_keys.lock converges safely on revision=1.
        conc_store = ExtensionStore(
            self.root / "ext_legacy_conc",
            secret_store=SecretStore(self.root / "sec_legacy_conc"),
        )
        conc_store.trusted_keys_path.write_text(
            json.dumps({"version": 1, "keys": {"legacy-k": pub_legacy, "second-k": pub_second}}),
            encoding="utf-8",
        )
        repo_root = str(Path(__file__).resolve().parents[2])
        child_code = (
            "from pathlib import Path\n"
            "from app.core.secret_store import SecretStore\n"
            "from backend.extensions.store import ExtensionStore\n"
            f"st = ExtensionStore(Path({str(conc_store.base_dir)!r}), secret_store=SecretStore(Path({str(self.root / 'sec_legacy_conc')!r})))\n"
            "keys, revoked = st.key_trust_snapshot()\n"
            "assert len(keys) == 2 and revoked == {}, (keys, revoked)\n"
        )
        procs = [
            subprocess.Popen(
                [sys.executable, "-c", child_code],
                cwd=repo_root,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(3)
        ]
        try:
            k_snap, r_snap = conc_store.key_trust_snapshot()
            self.assertEqual(k_snap, {"legacy-k": pub_legacy, "second-k": pub_second})
            self.assertEqual(r_snap, {})
            for proc in procs:
                out, err = proc.communicate(timeout=15)
                self.assertEqual(proc.returncode, 0, msg=f"stdout={out}\nstderr={err}")
        finally:
            for proc in procs:
                if proc.poll() is None:
                    proc.kill()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
        self.assertEqual(
            json.loads(conc_store.trusted_keys_path.read_text(encoding="utf-8")),
            {
                "version": 1,
                "revision": 1,
                "keys": {"legacy-k": pub_legacy, "second-k": pub_second},
                "revoked_keys": {},
            },
        )

        # 3. Corrupt NEW format or malformed schema variants MUST fail closed and NEVER be treated as legacy.
        corrupt_new_payloads: list[dict[str, Any]] = [
            {"version": 1, "revision": 2, "keys": {"second-k": pub_second}},  # missing revoked_keys
            {"version": 1, "keys": {"second-k": pub_second}, "revoked_keys": {}},  # missing revision
            {"version": 1, "revision": 0, "keys": {"second-k": pub_second}, "revoked_keys": {}},  # revision < 1
            {"version": 1, "revision": -1, "keys": {"second-k": pub_second}, "revoked_keys": {}},  # negative revision
            {"version": 1, "revision": True, "keys": {"second-k": pub_second}, "revoked_keys": {}},  # bool revision
            {"version": 1, "revision": "2", "keys": {"second-k": pub_second}, "revoked_keys": {}},  # str revision
            {"version": 1, "revision": None, "keys": {"second-k": pub_second}, "revoked_keys": {}},  # null revision
            {"version": 1, "revision": 2, "keys": {"second-k": pub_second}, "revoked_keys": None},  # null revoked_keys
            {"version": 1, "revision": 2, "keys": {"second-k": pub_second}, "revoked_keys": []},  # list revoked_keys
            {"version": 1, "revision": 2, "keys": {"second-k": pub_second}, "revoked_keys": {"legacy-k": 123}},
            {"version": 1, "keys": {"second-k": pub_second}, "revoked": {"legacy-k": {}}},  # renamed field
            {"version": 1, "keys": {"second-k": pub_second}, "extra": 1},  # unknown key on legacy shape
            {"version": 1, "revision": 2, "keys": {"second-k": pub_second}, "revoked_keys": {}, "extra": 1},
            {"version": True, "keys": {"second-k": pub_second}},  # bool version on legacy shape
            {"version": 2, "keys": {"second-k": pub_second}},  # unsupported version on legacy shape
            {"version": 1, "keys": {"dup": pub_legacy, " dup ": pub_second}},  # whitespace-trimmed duplicate
        ]
        for payload in corrupt_new_payloads:
            raw_bytes = json.dumps(payload).encode("utf-8")
            self.store.trusted_keys_path.write_bytes(raw_bytes)
            with self.assertRaises(ExtensionTrustStoreError, msg=f"Expected fail-closed for {payload!r}"):
                self.store.key_trust_snapshot()
            with self.assertRaises(ExtensionTrustStoreError, msg=f"Expected fail-closed for {payload!r}"):
                self.store.trusted_keys()
            with self.assertRaises(ExtensionTrustStoreError, msg=f"Expected fail-closed for {payload!r}"):
                self.store.revoked_keys()
            with self.assertRaises(ExtensionTrustStoreError, msg=f"Expected fail-closed for {payload!r}"):
                self.mgr.call_tool("tk_legacy", "read_ping")
            # Never auto-overwrite corrupt document.
            self.assertEqual(self.store.trusted_keys_path.read_bytes(), raw_bytes)


if __name__ == "__main__":
    unittest.main()
