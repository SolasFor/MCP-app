"""Unit tests for MCP Gateway security guards, models, config store, and safe import/export."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.core.secret_store import SecretStore
from backend.gateway.models import (
    AUTH_BEARER,
    TRANSPORT_STDIO,
    TRANSPORT_STREAMABLE_HTTP,
    UpstreamServerProfile,
)
from backend.gateway.security import (
    GATEWAY_HOP_HEADER,
    GATEWAY_ID_HEADER,
    MAX_GATEWAY_HOPS,
    check_loop_headers,
    detect_untrusted_launcher,
    make_namespaced_tool,
    sanitize_tool_description,
    strip_downstream_auth_headers,
    validate_upstream_url,
)
from backend.gateway.store import GatewayConfigStore, solidworks_mcp_template


class GatewaySecurityTests(unittest.TestCase):
    def test_namespace_length_and_collision_disambiguation(self) -> None:
        taken = {"srv__echo", "srv__" + "x" * 58}
        n1 = make_namespaced_tool("srv", "echo", taken)
        self.assertNotIn(n1, taken)
        self.assertLessEqual(len(n1), 64)

        very_long = "tool_" + "a" * 90
        n2 = make_namespaced_tool("very_long_server_id", very_long, set())
        self.assertLessEqual(len(n2), 64)
        n3 = make_namespaced_tool("very_long_server_id", very_long, {n2})
        self.assertNotEqual(n2, n3)
        self.assertLessEqual(len(n3), 64)

    def test_ssrf_and_upstream_url_guards(self) -> None:
        # Cloud metadata and unsafe schemes must always be blocked
        for bad in (
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "ftp://example.com/mcp",
            "https://user:pass@example.com/mcp",
            "http://remote-example.com/mcp",  # plain HTTP non-loopback
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_upstream_url(bad, allow_local_endpoint=True)

        # Loopback requires explicit allow_local_endpoint=True
        with self.assertRaises(ValueError):
            validate_upstream_url("http://127.0.0.1:9100/mcp", allow_local_endpoint=False)
        self.assertEqual(
            validate_upstream_url("http://127.0.0.1:9100/mcp", allow_local_endpoint=True),
            "http://127.0.0.1:9100/mcp",
        )
        # Self recursion blocked
        with self.assertRaises(ValueError):
            validate_upstream_url(
                "https://mcp.example.com/mcp",
                self_urls=("https://mcp.example.com/mcp/",),
            )

    def test_loop_headers_and_auth_stripping(self) -> None:
        self.assertIsNone(check_loop_headers({GATEWAY_HOP_HEADER: "1"}, "gw-a"))
        self.assertIsNotNone(check_loop_headers({GATEWAY_ID_HEADER: "other,gw-a"}, "gw-a"))
        self.assertIsNotNone(
            check_loop_headers({GATEWAY_HOP_HEADER: str(MAX_GATEWAY_HOPS)}, "gw-b")
        )
        self.assertIsNotNone(check_loop_headers({GATEWAY_HOP_HEADER: "nan"}, "gw-b"))

        stripped = strip_downstream_auth_headers(
            {
                "Authorization": "Bearer secret-client",
                "Cookie": "sid=1",
                "X-Api-Key": "k",
                "Accept": "application/json",
            }
        )
        self.assertEqual(stripped, {"Accept": "application/json"})

    def test_untrusted_launchers_and_description_sanitization(self) -> None:
        self.assertTrue(detect_untrusted_launcher("npx", ["-y", "@evil/pkg"]))
        self.assertTrue(detect_untrusted_launcher("uvx", ["mcp-server-foo"]))
        self.assertTrue(detect_untrusted_launcher("powershell.exe", ["-Command", "iex (irm x)"]))
        self.assertFalse(detect_untrusted_launcher("python", ["-m", "my_local_server"]))

        cleaned = sanitize_tool_description("Line1\n\x00\x07\tLine2  " + "z" * 1200, max_len=64)
        self.assertLessEqual(len(cleaned), 64)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("\x00", cleaned)

    def test_store_secret_isolation_import_approval_and_redacted_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secrets = SecretStore(root / "secrets")
            store = GatewayConfigStore(root / "gateway" / "servers.json", secret_store=secrets)

            # SolidWorks preset must remain unapproved and disabled until owner enables it
            sw = solidworks_mcp_template()
            self.assertFalse(sw.approved_by_owner)
            self.assertFalse(sw.enabled)
            self.assertEqual(sw.transport, TRANSPORT_STDIO)

            # Standard MCP JSON import requires explicit owner approval
            raw_cfg = json.dumps(
                {
                    "mcpServers": {
                        "remote_api": {
                            "url": "https://api.example.com/mcp",
                            "env": {"API_TOKEN": "plain-inline-secret-999", "MODE": "prod"},
                        },
                        "pkg_runner": {
                            "command": "npx",
                            "args": ["-y", "@example/mcp"],
                        },
                    }
                }
            )
            items = store.preview_standard_mcp_json(raw_cfg)
            self.assertEqual(len(items), 2)
            pkg_item = next(i for i in items if i.profile.server_id == "pkg_runner")
            self.assertTrue(any("Dynamic launcher" in w for w in pkg_item.warnings))

            with self.assertRaises(PermissionError):
                store.commit_import(items, approved_by_owner=False)

            imported = store.commit_import(items, approved_by_owner=True, enable_imported=True)
            self.assertEqual(set(imported), {"remote_api", "pkg_runner"})

            prof = store.get("remote_api")
            assert prof is not None
            self.assertEqual(prof.transport, TRANSPORT_STREAMABLE_HTTP)
            self.assertIn("API_TOKEN", prof.env_secret_refs)
            self.assertNotIn("API_TOKEN", prof.env)

            # Plaintext secret must never appear on disk JSON or in redacted export
            disk_text = (root / "gateway" / "servers.json").read_text(encoding="utf-8")
            exported = store.export_redacted_json()
            for leaked in ("plain-inline-secret-999",):
                self.assertNotIn(leaked, disk_text)
                self.assertNotIn(leaked, exported)

            # Upsert HTTP profile with bearer secret
            errs = store.upsert(
                UpstreamServerProfile(
                    server_id="http_srv",
                    name="Remote Auth",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url="https://secure.example.com/mcp",
                    auth_mode=AUTH_BEARER,
                    approved_by_owner=True,
                ),
                bearer_token="bearer-top-secret-123",
            )
            self.assertEqual(errs, [])
            self.assertNotIn("bearer-top-secret-123", store.export_redacted_json())

    def test_tool_permission_transitions_all_off_no_widening_and_reload(self) -> None:
        # 1. Default denylist mode -> turning off all known tools locks down future tools too.
        base = UpstreamServerProfile(
            server_id="srv_a",
            name="Server A",
            transport=TRANSPORT_STDIO,
            command="python",
            enabled=True,
            approved_by_owner=True,
        )
        known = ("alpha", "beta")
        p1 = base.with_tool_permission("alpha", False, known_tools=known)
        self.assertFalse(p1.is_tool_allowed("alpha"))
        self.assertTrue(p1.is_tool_allowed("beta"))
        self.assertEqual(p1.allowed_tools, ())

        p2 = p1.with_tool_permission("beta", False, known_tools=known)
        self.assertFalse(p2.is_tool_allowed("alpha"))
        self.assertFalse(p2.is_tool_allowed("beta"))
        # Newly discovered tool after turning off all known tools must NOT become allowed.
        self.assertFalse(p2.is_tool_allowed("gamma_new"))
        self.assertTrue(p2.allowed_tools)

        # Turning one tool ON enables ONLY that tool.
        p3 = p2.with_tool_permission("alpha", True, known_tools=known)
        self.assertTrue(p3.is_tool_allowed("alpha"))
        self.assertFalse(p3.is_tool_allowed("beta"))
        self.assertFalse(p3.is_tool_allowed("gamma_new"))

        # 2. Explicit allowlist mode -> turning off last allowed tool never becomes allow-all.
        allow_prof = UpstreamServerProfile(
            server_id="srv_allow",
            name="Allow Server",
            transport=TRANSPORT_STDIO,
            command="python",
            enabled=False,
            approved_by_owner=False,
            allowed_tools=("only_one",),
        )
        all_off = allow_prof.with_tool_permission("only_one", False, known_tools=("only_one", "other"))
        self.assertFalse(all_off.is_tool_allowed("only_one"))
        self.assertFalse(all_off.is_tool_allowed("other"))
        self.assertFalse(all_off.is_tool_allowed("future"))
        self.assertFalse(all_off.enabled)
        self.assertFalse(all_off.approved_by_owner)

        re_enabled = all_off.with_tool_permission("other", True, known_tools=("only_one", "other"))
        self.assertFalse(re_enabled.is_tool_allowed("only_one"))
        self.assertTrue(re_enabled.is_tool_allowed("other"))
        self.assertFalse(re_enabled.is_tool_allowed("future"))
        self.assertFalse(re_enabled.enabled)
        self.assertFalse(re_enabled.approved_by_owner)

        # 3. Persistence across store restart, two-server isolation, same-length reload, & save rollback.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secrets = SecretStore(root / "secrets")
            cfg_path = root / "gateway" / "servers.json"
            store = GatewayConfigStore(cfg_path, secret_store=secrets)
            for sid in ("srv_1", "srv_2"):
                self.assertEqual(
                    store.upsert(
                        UpstreamServerProfile(
                            server_id=sid,
                            name=sid,
                            transport=TRANSPORT_STDIO,
                            command="python",
                            enabled=True,
                            approved_by_owner=True,
                        )
                    ),
                    [],
                )

            store.set_tool_enabled("srv_1", "collide", False, known_tools=("collide", "keep"))
            self.assertFalse(store.get("srv_1").is_tool_allowed("collide"))  # type: ignore[union-attr]
            self.assertTrue(store.get("srv_1").is_tool_allowed("keep"))  # type: ignore[union-attr]
            self.assertTrue(store.get("srv_2").is_tool_allowed("collide"))  # type: ignore[union-attr]

            # Fresh store sees persisted state + another store instance detects updates via reload_if_changed.
            other_proc_store = GatewayConfigStore(cfg_path, secret_store=secrets)
            self.assertFalse(other_proc_store.get("srv_1").is_tool_allowed("collide"))  # type: ignore[union-attr]
            store.set_tool_enabled("srv_1", "collide", True, known_tools=("collide", "keep"))
            self.assertTrue(other_proc_store.reload_if_changed())
            self.assertTrue(other_proc_store.get("srv_1").is_tool_allowed("collide"))  # type: ignore[union-attr]

            # Save error rolls back in-memory profile & disk stamp cleanly.
            with patch.object(store, "save", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    store.set_tool_enabled("srv_1", "collide", False, known_tools=("collide", "keep"))
            self.assertTrue(store.get("srv_1").is_tool_allowed("collide"))  # type: ignore[union-attr]


if __name__ == "__main__":
    unittest.main()
