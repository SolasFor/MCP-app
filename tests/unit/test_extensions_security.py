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
from pathlib import Path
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
    migrate_extension_policy,
)
from backend.extensions.packaging import (
    create_extension_zip,
    generate_signing_keypair,
    verify_and_extract_zip,
)
from backend.extensions.store import ExtensionStore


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
        self.assertFalse(check_api_compatibility("1.4")[0])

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


if __name__ == "__main__":
    unittest.main()
