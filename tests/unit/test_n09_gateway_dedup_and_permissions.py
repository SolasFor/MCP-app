"""Unit tests for Stage N09 Gateway config validation, canonical dedup, granular permissions, and v1->v2 migration."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp.server.auth.provider import AccessToken
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from backend.gateway.client_configs import (
    detect_ai_client_configs,
    parse_config_file,
    parse_config_text,
)
from backend.gateway.models import (
    AUTH_BEARER,
    AUTH_NONE,
    GATEWAY_POLICY_VERSION,
    TRANSPORT_SSE,
    TRANSPORT_STDIO,
    TRANSPORT_STREAMABLE_HTTP,
    ClientServerToolPolicy,
    UpstreamServerProfile,
    UpstreamToolEntry,
)
from backend.gateway.router import GatewayRouter
from backend.gateway.security import (
    DEDUP_DISTINCT,
    DEDUP_EXACT,
    DEDUP_ID_CONFLICT,
    DEDUP_POTENTIAL,
    allocate_unique_server_id,
    canonicalize_http_endpoint,
    canonicalize_stdio_target,
    classify_server_dedup,
    compute_safe_server_fingerprint,
    make_namespaced_tool,
)
from backend.gateway.store import GatewayConfigConflictError, GatewayConfigStore
from backend.oauth_execution import (
    ExecutionApprovals,
    PROFILE_ALLOWLIST,
    PROFILE_FULL,
    PROFILE_SAFE,
)
from backend.oauth_store import OAuthStore
from backend.security_center import _eval_gateway_for_client, _read_gateway_ro


def _make_store(root: Path) -> GatewayConfigStore:
    cfg = root / "gateway" / "servers.json"
    secrets = SecretStore(root / "secrets")
    return GatewayConfigStore(cfg, secret_store=secrets)


def _register_client(
    oauth_store: OAuthStore,
    execution: ExecutionApprovals,
    client_id: str,
    name: str,
    *,
    profile: str,
) -> AccessToken:
    oauth_store.save_client(
        OAuthClientInformationFull(
            client_id=client_id,
            client_name=name,
            redirect_uris=[AnyUrl("http://localhost/cb")],
            scope="mcp:read",
        )
    )
    oauth_store.mark_approved(client_id)
    execution.set_client_profile(client_id, profile)
    return AccessToken(token=f"dummy-access-{client_id}", client_id=client_id, scopes=["mcp:read"])


class N09GatewayUnitTests(unittest.TestCase):
    # ------------------------------------------------------------------ 1. Parsing & static validation
    def test_valid_and_invalid_json_toml_and_client_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            appdata = root / "appdata"
            work = root / "workspace"
            (home / ".gemini").mkdir(parents=True)
            (home / ".codex").mkdir(parents=True)
            (work / ".gemini").mkdir(parents=True)
            (work / ".codex").mkdir(parents=True)
            (home / ".gemini" / "settings.json").write_text(
                json.dumps({"mcpServers": {"gem_remote": {"httpUrl": "https://Gem.Example/TeamA/MCP"}}}),
                encoding="utf-8",
            )
            (work / ".gemini" / "settings.json").write_text(
                json.dumps({"mcpServers": {}}),
                encoding="utf-8",
            )
            (home / ".codex" / "config.toml").write_text(
                '[mcp_servers.codex_srv]\n'
                'url = "https://Codex.Example/mcp"\n'
                'tool_timeout_sec = 45\n'
                'enabled_tools = ["read_doc"]\n'
                'disabled_tools = ["write_doc"]\n'
                'bearer_token_env_var = "DUMMY_BEARER_VAR"\n'
                '[mcp_servers.codex_srv.env_http_headers]\n'
                'X-Org = "DUMMY_ORG_VAR"\n',
                encoding="utf-8",
            )
            (work / ".codex" / "config.toml").write_text("", encoding="utf-8")

            with patch.dict(
                os.environ,
                {
                    "USERPROFILE": str(home),
                    "HOME": str(home),
                    "APPDATA": str(appdata),
                    "CODEX_HOME": str(home / ".codex"),
                    "DUMMY_BEARER_VAR": "should-never-be-read-secret",
                },
                clear=False,
            ), patch("pathlib.Path.home", return_value=home):
                sources = detect_ai_client_configs(cwd=work)
                keys = {s.client_key: s for s in sources}
                self.assertIn("gemini_cli", keys)
                self.assertTrue(keys["gemini_cli"].exists)
                self.assertIn("gemini_cli_project", keys)
                self.assertTrue(keys["gemini_cli_project"].exists)
                self.assertIn("codex", keys)
                self.assertTrue(keys["codex"].exists)
                self.assertIn("codex_project", keys)
                self.assertTrue(keys["codex_project"].exists)

            # Empty mcpServers map should parse cleanly with [] (not raise)
            self.assertEqual(parse_config_text('{"mcpServers": {}}'), [])

            # Gemini httpUrl + Codex TOML hints & env vars are captured without reading os.environ values
            cands = parse_config_file(home / ".codex" / "config.toml")
            self.assertEqual(len(cands), 1)
            c = cands[0]
            self.assertEqual(c.profile.transport, TRANSPORT_STREAMABLE_HTTP)
            self.assertEqual(c.profile.timeout_seconds, 45.0)
            self.assertEqual(c.profile.allowed_tools, ("read_doc",))
            self.assertEqual(c.profile.denied_tools, ("write_doc",))
            self.assertIsNone(c.bearer_token)
            self.assertTrue(any("DUMMY_BEARER_VAR" in w for w in c.warnings))
            self.assertTrue(any("X-Org" in w for w in c.warnings))
            self.assertFalse(any("should-never-be-read-secret" in w for w in c.warnings))

            gem_cands = parse_config_file(home / ".gemini" / "settings.json")
            self.assertEqual(gem_cands[0].profile.url, "https://Gem.Example/TeamA/MCP")

            # Invalid field types / malformed entries record validation_errors cleanly
            bad_json = json.dumps(
                {
                    "mcpServers": {
                        "bad_srv": {
                            "command": "python",
                            "args": "not-a-list",
                            "env": ["bad"],
                            "cwd": str(home / ".codex" / "config.toml"),  # file, not dir
                        }
                    }
                }
            )
            bad_cands = parse_config_text(bad_json)
            self.assertEqual(len(bad_cands), 1)
            self.assertGreaterEqual(len(bad_cands[0].validation_errors), 2)

            # Profile validate checks NUL / CRLF / file cwd / invalid bounds
            invalid_prof = UpstreamServerProfile(
                server_id="bad_prof",
                name="Bad",
                transport=TRANSPORT_STDIO,
                command="python",
                cwd=str(home / ".codex" / "config.toml"),
                env={"BAD\nNAME": "val"},
                headers_secret_refs={"Bad Header": "ref"},
                timeout_seconds=0,
            )
            errs = invalid_prof.validate()
            self.assertTrue(any("Working directory" in e for e in errs))
            self.assertTrue(any("environment variable" in e.lower() for e in errs))
            self.assertTrue(any("header" in e.lower() for e in errs))
            self.assertTrue(any("timeout_seconds" in e for e in errs))

    # ------------------------------------------------------------------ 2. Canonical deduplication & case sensitivity
    def test_canonical_dedup_four_states_case_sensitive_urls_and_secret_free_fingerprint(self) -> None:
        # Case-insensitive scheme/host and default port normalization, while preserving raw path & raw query
        self.assertEqual(
            canonicalize_http_endpoint("HTTPS://Api.Example.COM:443/TeamA/mcp?A=1&z=2"),
            canonicalize_http_endpoint("https://api.example.com/TeamA/mcp?A=1&z=2"),
        )
        self.assertNotEqual(
            canonicalize_http_endpoint("https://api.example.com/TeamA/mcp"),
            canonicalize_http_endpoint("https://api.example.com/teama/mcp"),
        )
        self.assertNotEqual(
            canonicalize_http_endpoint("https://api.example.com/mcp?org=Alpha"),
            canonicalize_http_endpoint("https://api.example.com/mcp?org=alpha"),
        )

        with tempfile.TemporaryDirectory() as td:
            store = _make_store(Path(td))
            existing_prof = UpstreamServerProfile(
                server_id="team_alpha",
                name="Team Alpha",
                transport=TRANSPORT_STREAMABLE_HTTP,
                url="https://api.example.com/TeamA/mcp?org=Alpha",
                auth_mode=AUTH_BEARER,
                auth_secret_ref="api:gateway_team_alpha_bearer",
                approved_by_owner=True,
            )
            store.upsert(existing_prof, bearer_token="dummy-secret-alpha")

            # Distinct when URL path case differs
            cands_distinct = parse_config_text(
                json.dumps({"mcpServers": {"team_lower": {"url": "https://api.example.com/teama/mcp?org=Alpha"}}}),
                store=store,
            )
            self.assertEqual(cands_distinct[0].dedup_kind, DEDUP_DISTINCT)

            # Same endpoint with another ID and auth difference -> POTENTIAL duplicate
            cand_potential = UpstreamServerProfile(
                server_id="team_alpha_copy",
                name="Copy",
                transport=TRANSPORT_STREAMABLE_HTTP,
                url="HTTPS://API.EXAMPLE.COM:443/TeamA/mcp?org=Alpha",
                auth_mode=AUTH_NONE,
            )
            res_pot = classify_server_dedup(cand_potential, store.list_profiles())
            self.assertEqual(res_pot.kind, DEDUP_POTENTIAL)
            self.assertEqual(res_pot.matched_server_id, "team_alpha")

            # Same endpoint AND isolated bearer secret on different ID -> POTENTIAL duplicate (cannot confirm secret equality)
            res_pot_sec = classify_server_dedup(
                UpstreamServerProfile(
                    server_id="team_alpha_copy2",
                    name="Copy 2",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url="https://api.example.com/TeamA/mcp?org=Alpha",
                    auth_mode=AUTH_BEARER,
                ),
                store.list_profiles(),
                cand_has_bearer=True,
            )
            self.assertEqual(res_pot_sec.kind, DEDUP_POTENTIAL)

            # Same ID with DIFFERENT endpoint -> ID conflict
            cand_id_conf = UpstreamServerProfile(
                server_id="team_alpha",
                name="Other",
                transport=TRANSPORT_SSE,
                url="https://other.example.com/sse",
            )
            res_conf = classify_server_dedup(cand_id_conf, store.list_profiles())
            self.assertEqual(res_conf.kind, DEDUP_ID_CONFLICT)
            self.assertEqual(res_conf.matched_server_id, "team_alpha")

            # Same ID + shared secret_ref -> EXACT duplicate; inline bearer on same ID stays ID_CONFLICT
            stored_existing = store.get("team_alpha")
            assert stored_existing is not None
            res_exact = classify_server_dedup(stored_existing, store.list_profiles())
            self.assertEqual(res_exact.kind, DEDUP_EXACT)

            # Same ID + AUTH_NONE + canonical URL equivalent -> EXACT duplicate
            store.upsert(
                UpstreamServerProfile(
                    server_id="plain_srv",
                    name="Plain",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url="https://plain.example/v1/MCP",
                    auth_mode=AUTH_NONE,
                    approved_by_owner=True,
                )
            )
            res_plain_exact = classify_server_dedup(
                UpstreamServerProfile(
                    server_id="plain_srv",
                    name="Plain",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url="HTTPS://PLAIN.EXAMPLE:443/v1/MCP",
                    auth_mode=AUTH_NONE,
                ),
                store.list_profiles(),
            )
            self.assertEqual(res_plain_exact.kind, DEDUP_EXACT)

            # Fingerprints & redacted export must never contain secret values
            fp = compute_safe_server_fingerprint(existing_prof, cand_has_bearer=True)
            self.assertEqual(len(fp), 16)
            self.assertNotIn("dummy-secret-alpha", store.export_redacted_json())

            # Unique ID allocator skips existing IDs cleanly
            new_id = allocate_unique_server_id("team_alpha", {"team_alpha", "team_alpha_2"})
            self.assertEqual(new_id, "team_alpha_3")

    # ------------------------------------------------------------------ 3. STDIO canonical differences
    def test_stdio_dedup_distinguishes_cwd_args_case_and_env(self) -> None:
        base = UpstreamServerProfile(
            server_id="local_py",
            name="Local Py",
            transport=TRANSPORT_STDIO,
            command="C:/Tools/Python.exe",
            args=("-m", "srv.Main", "--Flag"),
            cwd="D:/Work/RepoA",
            env={"MODE": "ro"},
            env_secret_refs={"API_TOKEN": "api:gateway_local_py_env_API_TOKEN"},
        )
        # Executable case/extension differs, same target -> exact match when refs match
        same_target = UpstreamServerProfile(
            server_id="local_py",
            name="Local Py",
            transport=TRANSPORT_STDIO,
            command="c:\\tools\\python",
            args=("-m", "srv.Main", "--Flag"),
            cwd="d:\\work\\repoa\\",
            env={"MODE": "ro"},
            env_secret_refs={"API_TOKEN": "api:gateway_local_py_env_API_TOKEN"},
        )
        self.assertEqual(
            canonicalize_stdio_target("c:\\tools\\python", ["-m", "srv.Main"], "d:\\work\\repoa\\"),
            canonicalize_stdio_target("C:/Tools/python.exe", ["-m", "srv.Main"], "D:/Work/RepoA"),
        )
        self.assertEqual(classify_server_dedup(same_target, [base]).kind, DEDUP_EXACT)

        # Different arg case -> DISTINCT (if different server_id)
        diff_arg = UpstreamServerProfile(
            server_id="local_py_2",
            name="Local Py 2",
            transport=TRANSPORT_STDIO,
            command="C:/Tools/Python.exe",
            args=("-m", "srv.main", "--Flag"),
            cwd="D:/Work/RepoA",
            env={"MODE": "ro"},
        )
        self.assertEqual(classify_server_dedup(diff_arg, [base]).kind, DEDUP_DISTINCT)

        # Same command & args, different cwd -> DISTINCT (if different ID)
        diff_cwd = UpstreamServerProfile(
            server_id="local_py_b",
            name="Local Py B",
            transport=TRANSPORT_STDIO,
            command="C:/Tools/Python.exe",
            args=("-m", "srv.Main", "--Flag"),
            cwd="D:/Work/RepoB",
            env={"MODE": "ro"},
        )
        self.assertEqual(classify_server_dedup(diff_cwd, [base]).kind, DEDUP_DISTINCT)

        # Same command, args, cwd, different env value -> POTENTIAL duplicate (same target)
        diff_env = UpstreamServerProfile(
            server_id="local_py_rw",
            name="Local Py RW",
            transport=TRANSPORT_STDIO,
            command="C:/Tools/Python.exe",
            args=("-m", "srv.Main", "--Flag"),
            cwd="D:/Work/RepoA",
            env={"MODE": "rw"},
        )
        self.assertEqual(classify_server_dedup(diff_env, [base]).kind, DEDUP_POTENTIAL)

    # ------------------------------------------------------------------ 4 & 5. Granular permissions, deny-all, migration & fail-closed
    def test_granular_permissions_explicit_deny_all_and_d02_cross_namespace_block(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gw_store = _make_store(root)
            oauth_store = OAuthStore(
                root / "oauth.db",
                issuer="http://127.0.0.1:8000",
                resource_url="http://127.0.0.1:8000/mcp",
            )
            execution = ExecutionApprovals(oauth_store)
            p_a = _register_client(oauth_store, execution, "cli-alpha", "Client Alpha", profile=PROFILE_ALLOWLIST)
            _p_b = _register_client(oauth_store, execution, "cli-beta", "Client Beta", profile=PROFILE_FULL)
            p_safe = _register_client(oauth_store, execution, "cli-safe", "Client Safe", profile=PROFILE_SAFE)

            # Server allows safe+, cli-alpha and cli-beta initially, global tools open
            srv = UpstreamServerProfile(
                server_id="srv",
                name="Srv",
                transport=TRANSPORT_STREAMABLE_HTTP,
                url="https://api.example.com/mcp",
                min_profile="safe",
                enabled=True,
                approved_by_owner=True,
                restrict_clients=True,
                allowed_clients=(p_a.client_id, "cli-beta"),
            )
            gw_store.upsert(srv)

            # SecurityCenter honors min_profile="safe" now (D-03 fix), while respecting allowed_clients
            sec_safe = _eval_gateway_for_client(
                gw_store.list_profiles(),
                p_safe.client_id,
                PROFILE_SAFE,
                online=True,
                err="",
            )
            self.assertEqual(sec_safe["accessible"], 0)
            sec_safe_unrestricted = _eval_gateway_for_client(
                [srv.with_client_access(restrict_clients=False, allowed_clients=())],
                p_safe.client_id,
                PROFILE_SAFE,
                online=True,
                err="",
            )
            self.assertEqual(sec_safe_unrestricted["accessible"], 1)

            sec_a = _eval_gateway_for_client(
                gw_store.list_profiles(),
                p_a.client_id,
                PROFILE_ALLOWLIST,
                online=True,
                err="",
            )
            self.assertEqual(sec_a["accessible"], 1)

            # Explicit empty allowlist with restrict_clients=True denies ALL clients (no allow-all conflation)
            locked_srv = srv.with_client_access(restrict_clients=True, allowed_clients=())
            self.assertFalse(locked_srv.is_client_allowed(p_a.client_id))
            self.assertFalse(locked_srv.is_client_allowed("cli-beta"))

            # Per-client deny-all blocks even newly discovered future tools!
            after_deny_all = srv.with_client_all_tools_permission(
                p_a.client_id, False, known_tools=("ping",)
            )
            self.assertFalse(after_deny_all.is_tool_allowed_for_client(p_a.client_id, "ping"))
            self.assertFalse(after_deny_all.is_tool_allowed_for_client(p_a.client_id, "brand_new_future_tool"))
            self.assertTrue(after_deny_all.is_tool_allowed_for_client("cli-beta", "brand_new_future_tool"))

            # Global allowlist + explicit deny priority: explicit deny wins, and restrictive allowlist blocks future tools
            with_allow = after_deny_all.with_all_tools_permission(False, known_tools=("ping", "write"))
            with_allow = with_allow.with_tool_permission("write", True, known_tools=("ping", "write"))
            self.assertFalse(with_allow.is_tool_allowed_for_client("cli-beta", "ping"))
            self.assertTrue(with_allow.is_tool_allowed_for_client("cli-beta", "write"))
            self.assertFalse(with_allow.is_tool_allowed_for_client("cli-beta", "brand_new_future_tool"))
            # Explicit deny always wins even if tool appears in allowed_tools
            both_prof = UpstreamServerProfile.from_dict(
                {
                    **srv.to_dict(),
                    "restrict_tools": True,
                    "allowed_tools": ["ping"],
                    "denied_tools": ["ping"],
                }
            )
            self.assertFalse(both_prof.is_tool_allowed_for_client("cli-beta", "ping"))
            self.assertFalse(both_prof.is_tool_allowed_for_client("cli-beta", "brand_new_future_tool"))

            # D-02 regression: un-namespaced allowed_tools_only=("read_file",) MUST NOT authorize srv__read_file
            execution.set_client_tool_policy(p_a.client_id, allowed_tools_only=("read_file",))
            router = GatewayRouter(gw_store, redactor=SecretRedactor())
            router._catalog["srv__read_file"] = UpstreamToolEntry(
                namespaced_name="srv__read_file",
                server_id="srv",
                raw_name="read_file",
                description="Read file",
                input_schema={"type": "object"},
            )
            listed = router.list_authorized_tools(p_a, execution)
            self.assertEqual(listed, [])
            with self.assertRaises(PermissionError):
                router.authorize_tool_call("srv__read_file", p_a, execution)

            # Adding namespaced tool explicitly authorizes it
            execution.set_client_tool_policy(
                p_a.client_id, allowed_tools_only=("read_file", "srv__read_file")
            )
            listed2 = router.list_authorized_tools(p_a, execution)
            self.assertEqual([t.name for t in listed2], ["srv__read_file"])

    def test_v1_to_v2_migration_and_fail_closed_on_corrupt_storage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = _make_store(root)

            # Legacy v1 config: empty lists remain unrestricted at server level while preserving denied_tools & approved flag
            v1_payload = {
                "version": 1,
                "servers": {
                    "legacy_open": {
                        "name": "Legacy Open",
                        "transport": "streamable_http",
                        "url": "https://legacy-open.example/mcp",
                        "enabled": True,
                        "approved_by_owner": True,
                        "allowed_clients": [],
                        "allowed_tools": [],
                        "denied_tools": ["danger"],
                    },
                    "legacy_restricted": {
                        "name": "Legacy Restricted",
                        "transport": "streamable_http",
                        "url": "https://legacy-rest.example/mcp",
                        "enabled": True,
                        "approved_by_owner": True,
                        "allowed_clients": ["cli_1"],
                        "allowed_tools": ["safe_op"],
                        "denied_tools": [],
                    },
                },
            }
            store.path.parent.mkdir(parents=True, exist_ok=True)
            store.path.write_text(json.dumps(v1_payload), encoding="utf-8")
            store.load()

            p_open = store.get("legacy_open")
            assert p_open is not None
            self.assertEqual(p_open.policy_version, GATEWAY_POLICY_VERSION)
            self.assertFalse(p_open.policy_corrupt)
            self.assertFalse(p_open.restrict_clients)
            self.assertFalse(p_open.restrict_tools)
            self.assertTrue(p_open.is_client_allowed("cli_any"))
            self.assertFalse(p_open.is_tool_allowed("danger"))
            self.assertTrue(p_open.is_tool_allowed("safe_op"))

            p_rest = store.get("legacy_restricted")
            assert p_rest is not None
            self.assertFalse(p_rest.policy_corrupt)
            self.assertTrue(p_rest.restrict_clients)
            self.assertTrue(p_rest.restrict_tools)
            self.assertTrue(p_rest.is_client_allowed("cli_1"))
            self.assertFalse(p_rest.is_client_allowed("cli_other"))
            self.assertTrue(p_rest.is_tool_allowed("safe_op"))
            self.assertFalse(p_rest.is_tool_allowed("other_op"))

            # Fail-closed when storage fields are malformed ("false" string, string client list, invalid per-client policy)
            corrupt_payload = {
                "version": 2,
                "servers": {
                    "bad_bool": {
                        "name": "Corrupt",
                        "transport": "streamable_http",
                        "url": "https://bad.example/mcp",
                        "enabled": "false",
                        "allowed_clients": "cli_1",
                        "client_tool_policies": {"cli_1": "invalid-dict"},
                    }
                },
            }
            store.path.write_text(json.dumps(corrupt_payload), encoding="utf-8")
            store.load()
            bad_prof = store.get("bad_bool")
            assert bad_prof is not None
            self.assertTrue(bad_prof.policy_corrupt)
            self.assertIn("bad_bool", store.corrupt_servers)
            self.assertFalse(bad_prof.is_client_allowed("cli_1"))
            self.assertFalse(bad_prof.is_tool_allowed("anything"))
            self.assertFalse(bad_prof.is_tool_allowed_for_client("cli_1", "anything"))

            # Fail-closed when JSON is unparseable
            store.path.write_text("{not valid json", encoding="utf-8")
            store.load()
            self.assertEqual(store.list_profiles(), [])
            self.assertTrue(bool(store.last_load_error))

            # ClientServerToolPolicy strict corrupt check
            cpol, is_bad = ClientServerToolPolicy.from_dict({"allowed_tools": "str"}, strict_storage=True)
            self.assertTrue(is_bad)
            self.assertFalse(cpol.is_tool_allowed("ping"))

    def test_p1_01_corrupt_entries_and_root_errors_block_all_writes_preserving_bytes_and_secrets(self) -> None:
        new_prof = UpstreamServerProfile(
            server_id="server_new",
            name="Server New",
            transport=TRANSPORT_STREAMABLE_HTTP,
            url="https://new.example/mcp",
            auth_mode=AUTH_BEARER,
            enabled=True,
            approved_by_owner=True,
        )
        scenarios: list[tuple[str, str]] = [
            (
                "corrupt_entry_alongside_valid",
                json.dumps(
                    {
                        "version": 2,
                        "servers": {
                            "server-a": {
                                "server_id": "server-a",
                                "name": "Server A",
                                "transport": "streamable_http",
                                "url": "https://a.example/mcp",
                                "enabled": True,
                                "approved_by_owner": True,
                            },
                            "broken-id": "invalid-entry",
                        },
                    },
                    indent=2,
                ),
            ),
            (
                "corrupt_policy_entry",
                json.dumps(
                    {
                        "version": 2,
                        "servers": {
                            "server-a": {
                                "server_id": "server-a",
                                "name": "Server A",
                                "transport": "streamable_http",
                                "url": "https://a.example/mcp",
                                "enabled": True,
                                "approved_by_owner": True,
                            },
                            "bad-pol": {
                                "server_id": "bad-pol",
                                "name": "Bad Policy",
                                "transport": "streamable_http",
                                "url": "https://bad.example/mcp",
                                "enabled": "false",
                            },
                        },
                    }
                ),
            ),
            ("corrupt_root_list", json.dumps(["not", "an", "object"])),
            ("unsupported_version", json.dumps({"version": 99, "servers": {}})),
        ]

        for label, payload_text in scenarios:
            with self.subTest(scenario=label), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                store = _make_store(root)
                store.secrets.set_secret("api", "existing_key", "existing-secret-value")
                vault_before = store.vault_stamp()

                store.path.parent.mkdir(parents=True, exist_ok=True)
                store.path.write_text(payload_text, encoding="utf-8")
                raw_before = store.path.read_bytes()

                store.load()
                self.assertTrue(bool(store.write_block_reason()))
                if label == "corrupt_entry_alongside_valid":
                    self.assertIn("broken-id", store.corrupt_servers)
                    self.assertEqual(store.last_load_error, "")

                previews = store.preview_standard_mcp_json(
                    json.dumps({"mcpServers": {"imp_srv": {"url": "https://imp.example/mcp", "env": {"API_KEY": "k"}}}})
                )
                ops = [
                    lambda s=store: s.save(),
                    lambda s=store: s.upsert(new_prof, bearer_token="should-not-write"),
                    lambda s=store: s.upsert_batch([(new_prof, {"API_TOKEN": "sec"}, "tok", {"X-Key": "hv"})]),
                    lambda s=store: s.delete("server-a"),
                    lambda s=store, p=previews: s.commit_import(p, approved_by_owner=True, enable_imported=False),
                    lambda s=store: s.set_tool_enabled("server-a", "ping", False, known_tools=("ping",)),
                    lambda s=store: s.set_all_tools_enabled("server-a", False, known_tools=("ping",)),
                    lambda s=store: s.set_client_access("server-a", restrict_clients=True, allowed_clients=("cli-a",)),
                    lambda s=store: s.set_client_tool_enabled("server-a", "cli-a", "ping", False),
                    lambda s=store: s.set_client_all_tools_enabled("server-a", "cli-a", False),
                    lambda s=store: s.reset_client_server_policy("server-a", "cli-a"),
                ]
                for op in ops:
                    with self.assertRaises(ValueError):
                        op()

                self.assertEqual(store.path.read_bytes(), raw_before)
                self.assertEqual(store.vault_stamp(), vault_before)
                self.assertEqual(store.secrets.get_secret("api", "existing_key"), "existing-secret-value")
                self.assertIsNone(store.secrets.get_secret("external_oauth", "gateway_server_new_bearer"))
                self.assertIsNone(store.secrets.get_secret("api", "gateway_imp_srv_env_API_KEY"))

    def test_p1_02_strict_server_id_integrity_mismatch_and_normalization_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = _make_store(root)
            store.secrets.set_secret("external_oauth", "gateway_server-b_bearer", "victim-secret-b")

            # 1) Mismatched outer key ("server-a") vs inner server_id ("server-b") must fail closed
            mismatch_bytes = json.dumps(
                {
                    "version": 2,
                    "servers": {
                        "server-a": {
                            "server_id": "server-b",
                            "name": "Confused Deputy",
                            "transport": "streamable_http",
                            "url": "https://a.example/mcp",
                            "auth_mode": "bearer",
                            "auth_secret_ref": "external_oauth:gateway_server-a_bearer",
                            "enabled": True,
                            "approved_by_owner": True,
                        }
                    },
                }
            ).encode("utf-8")
            store.path.parent.mkdir(parents=True, exist_ok=True)
            store.path.write_bytes(mismatch_bytes)
            store.load()
            self.assertEqual(store.list_profiles(), [])
            self.assertIn("server-a", store.corrupt_servers)
            self.assertIsNone(store.get("server-b"))
            _ro_items, ro_err = _read_gateway_ro(store.path)
            self.assertEqual(_ro_items, [])
            self.assertIn("corrupt", ro_err)
            with self.assertRaises(ValueError):
                store.save()
            self.assertEqual(store.path.read_bytes(), mismatch_bytes)

            # 2) Normalization collisions ("srv" vs "srv_") & invalid uppercase keys ("Server-A") fail closed
            collision_bytes = json.dumps(
                {
                    "version": 2,
                    "servers": {
                        "srv": {
                            "name": "Srv 1",
                            "transport": "streamable_http",
                            "url": "https://srv1.example/mcp",
                            "enabled": True,
                            "approved_by_owner": True,
                        },
                        "srv_": {
                            "name": "Srv 2",
                            "transport": "streamable_http",
                            "url": "https://srv2.example/mcp",
                            "enabled": True,
                            "approved_by_owner": True,
                        },
                        "Server-A": {
                            "name": "Uppercase",
                            "transport": "streamable_http",
                            "url": "https://upper.example/mcp",
                            "enabled": True,
                            "approved_by_owner": True,
                        },
                    },
                }
            ).encode("utf-8")
            store.path.write_bytes(collision_bytes)
            store.load()
            self.assertEqual(store.list_profiles(), [])
            self.assertIn("srv", store.corrupt_servers)
            self.assertIn("srv_", store.corrupt_servers)
            self.assertIn("Server-A", store.corrupt_servers)
            _ro_items2, ro_err2 = _read_gateway_ro(store.path)
            self.assertEqual(_ro_items2, [])
            self.assertIn("corrupt", ro_err2)
            with self.assertRaises(ValueError):
                store.save()
            self.assertEqual(store.path.read_bytes(), collision_bytes)

            # 3) Duplicate keys in raw JSON servers map are rejected (not silently overwritten)
            dup_json = (
                '{"version": 2, "servers": {'
                '"srv_x": {"name": "One", "transport": "streamable_http", "url": "https://one.example/mcp"}, '
                '"srv_x": {"name": "Two", "transport": "streamable_http", "url": "https://two.example/mcp"}'
                "}}"
            )
            store.path.write_text(dup_json, encoding="utf-8")
            store.load()
            self.assertEqual(store.list_profiles(), [])
            self.assertTrue(bool(store.last_load_error))
            _ro_items3, ro_err3 = _read_gateway_ro(store.path)
            self.assertEqual(_ro_items3, [])
            self.assertTrue(bool(ro_err3))

            # 4) Backwards compatibility for valid v1 (no inner server_id) and v2 + tool namespace stability
            compat_json = json.dumps(
                {
                    "version": 1,
                    "servers": {
                        "legacy-srv": {
                            "name": "Legacy",
                            "transport": "streamable_http",
                            "url": "https://legacy.example/mcp",
                            "enabled": True,
                            "approved_by_owner": True,
                        },
                    },
                }
            )
            store.path.write_text(compat_json, encoding="utf-8")
            store.load()
            prof = store.get("legacy-srv")
            assert prof is not None
            self.assertEqual(prof.server_id, "legacy-srv")
            self.assertEqual(store.corrupt_servers, {})
            self.assertEqual(make_namespaced_tool("legacy-srv", "list_items"), "legacy-srv__list_items")

    def test_p2_01_conservative_http_dedup_preserves_slash_query_order_encoding_and_bad_port(self) -> None:
        non_exact_pairs = [
            ("trailing_slash", "https://example.com/mcp", "https://example.com/mcp/"),
            ("query_order_duplicate_key", "https://example.com/mcp?x=1&x=2", "https://example.com/mcp?x=2&x=1"),
            ("percent_vs_plus_encoding", "https://example.com/mcp?q=a+b", "https://example.com/mcp?q=a%20b"),
            ("bare_qmark", "https://example.com/mcp", "https://example.com/mcp?"),
        ]
        for label, u1, u2 in non_exact_pairs:
            with self.subTest(case=label):
                self.assertNotEqual(canonicalize_http_endpoint(u1), canonicalize_http_endpoint(u2))
                base = UpstreamServerProfile(
                    server_id="srv_base",
                    name="Base",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url=u1,
                )
                cand_diff_id = UpstreamServerProfile(
                    server_id="srv_other",
                    name="Other",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url=u2,
                )
                res_diff = classify_server_dedup(cand_diff_id, [base])
                self.assertEqual(res_diff.kind, DEDUP_POTENTIAL)
                self.assertEqual(res_diff.matched_server_id, "srv_base")

                cand_same_id = UpstreamServerProfile(
                    server_id="srv_base",
                    name="Same ID",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url=u2,
                )
                res_same = classify_server_dedup(cand_same_id, [base])
                self.assertEqual(res_same.kind, DEDUP_ID_CONFLICT)

        # Malformed ports must NEVER be coerced to default 443/80 and must never classify as exact/potential
        for bad_url in (
            "https://example.com:abc/mcp",
            "https://example.com:/mcp",
            "https://example.com:0/mcp",
            "https://example.com:99999/mcp",
        ):
            with self.subTest(bad_url=bad_url):
                good = UpstreamServerProfile(
                    server_id="srv_good",
                    name="Good",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url="https://example.com/mcp",
                )
                bad_diff = UpstreamServerProfile(
                    server_id="srv_bad",
                    name="Bad",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url=bad_url,
                )
                self.assertEqual(classify_server_dedup(bad_diff, [good]).kind, DEDUP_DISTINCT)
                bad_same = UpstreamServerProfile(
                    server_id="srv_good",
                    name="Bad Same ID",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url=bad_url,
                )
                self.assertEqual(classify_server_dedup(bad_same, [good]).kind, DEDUP_ID_CONFLICT)

        # Guaranteed-equivalent scheme/host/default-port/empty-root remain EXACT_DUPLICATE
        root_a = UpstreamServerProfile(
            server_id="srv_root",
            name="Root",
            transport=TRANSPORT_STREAMABLE_HTTP,
            url="HTTPS://Example.COM:443",
        )
        root_b = UpstreamServerProfile(
            server_id="srv_root_2",
            name="Root 2",
            transport=TRANSPORT_STREAMABLE_HTTP,
            url="https://example.com/",
        )
        self.assertEqual(classify_server_dedup(root_b, [root_a]).kind, DEDUP_EXACT)

        # Secret values embedded inside URL queries or credentials never leak in fingerprints/reasons
        sec_cand = UpstreamServerProfile(
            server_id="srv_sec_other",
            name="Sec Other",
            transport=TRANSPORT_STREAMABLE_HTTP,
            url="https://example.com/mcp?api_key=dummy-url-secret-777",
        )
        sec_res = classify_server_dedup(sec_cand, [root_a])
        self.assertNotIn("dummy-url-secret-777", sec_res.fingerprint)
        self.assertNotIn("dummy-url-secret-777", sec_res.reason)
        self.assertNotIn("dummy-url-secret-777", compute_safe_server_fingerprint(sec_cand))

    def test_p1_03_stale_store_blocks_external_corrupt_and_valid_edits_across_all_write_paths(self) -> None:
        srv_a = UpstreamServerProfile(
            server_id="server-a",
            name="Server A",
            transport=TRANSPORT_STREAMABLE_HTTP,
            url="https://a.example/mcp",
            enabled=True,
            approved_by_owner=True,
            policy_version=GATEWAY_POLICY_VERSION,
            restrict_clients=False,
            restrict_tools=False,
        )
        srv_b = UpstreamServerProfile(
            server_id="server-b",
            name="Server B",
            transport=TRANSPORT_STREAMABLE_HTTP,
            url="https://b.example/mcp",
            enabled=True,
            approved_by_owner=True,
            auth_mode=AUTH_BEARER,
        )
        srv_new = UpstreamServerProfile(
            server_id="server-new",
            name="New Server",
            transport=TRANSPORT_STREAMABLE_HTTP,
            url="https://new.example/mcp",
            enabled=False,
            approved_by_owner=True,
        )

        def _all_write_ops(st: GatewayConfigStore):
            previews = st.preview_standard_mcp_json(
                json.dumps(
                    {
                        "mcpServers": {
                            "imp_srv": {
                                "url": "https://imp.example/mcp",
                                "env": {"API_KEY": "imp-secret"},
                            }
                        }
                    }
                )
            )
            return [
                ("save", lambda s=st: s.save()),
                ("upsert", lambda s=st: s.upsert(srv_new, bearer_token="tok-new")),
                ("upsert_batch", lambda s=st: s.upsert_batch([(srv_new, {"ENV_K": "sec"}, "tok-new", {"X-K": "hv"})])),
                ("delete", lambda s=st: s.delete("server-a")),
                ("commit_import", lambda s=st, p=previews: s.commit_import(p, approved_by_owner=True)),
                ("set_tool_enabled", lambda s=st: s.set_tool_enabled("server-a", "ping", False, known_tools=("ping",))),
                ("set_all_tools_enabled", lambda s=st: s.set_all_tools_enabled("server-a", False, known_tools=("ping",))),
                (
                    "set_client_access",
                    lambda s=st: s.set_client_access("server-a", restrict_clients=True, allowed_clients=("cli-a",)),
                ),
                (
                    "set_client_tool_enabled",
                    lambda s=st: s.set_client_tool_enabled("server-a", "cli-a", "echo", True, known_tools=("echo",)),
                ),
                (
                    "set_client_all_tools_enabled",
                    lambda s=st: s.set_client_all_tools_enabled("server-a", "cli-a", True, known_tools=("echo",)),
                ),
                ("reset_client_server_policy", lambda s=st: s.reset_client_server_policy("server-a", "cli-b")),
            ]

        # 1) Exact reproduced scenario: corrupt entry added externally after store loaded valid config
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = _make_store(root)
            self.assertEqual(store.upsert(srv_a), [])
            store.secrets.set_secret("api", "keep_existing", "keep-secret-val")
            vault_before = store.vault_stamp()

            ext_bytes = json.dumps(
                {
                    "version": 2,
                    "servers": {
                        "server-a": srv_a.to_dict(),
                        "broken-id": "invalid-entry",
                    },
                },
                indent=2,
            ).encode("utf-8")
            store.path.write_bytes(ext_bytes)

            for op_name, op in _all_write_ops(store):
                with self.subTest(repro_op=op_name), self.assertRaises(GatewayConfigConflictError) as cm:
                    op()
                self.assertIsInstance(cm.exception, ValueError)
            self.assertEqual(store.path.read_bytes(), ext_bytes)
            self.assertEqual(store.vault_stamp(), vault_before)

            # After reload, P1-01 still sees broken-id as corrupt and continues blocking writes
            self.assertTrue(store.reload_if_changed())
            self.assertIn("broken-id", store.corrupt_servers)
            with self.assertRaises(ValueError):
                store.save()
            self.assertEqual(store.path.read_bytes(), ext_bytes)

        # 2, 3, 6, 7) Two stores: concurrent server addition, revocation protection, clean save, and reload + retry
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store1 = _make_store(root)
            self.assertEqual(store1.upsert(srv_a), [])
            store1.set_client_tool_enabled("server-a", "cli-b", "ping", True, known_tools=("ping", "echo"))
            store2 = GatewayConfigStore(store1.path, secret_store=SecretStore(root / "secrets"))

            # Clean non-conflicting operations succeed
            self.assertEqual(store1.upsert(srv_b, bearer_token="tok-b"), [])
            store1.set_tool_enabled("server-a", "ping", False, known_tools=("ping", "echo"))
            store1.set_client_tool_enabled("server-a", "cli-a", "echo", False, known_tools=("ping", "echo"))
            store1.set_client_access(
                "server-a",
                restrict_clients=True,
                allowed_clients=("cli-b",),
                denied_clients=("cli-a",),
            )
            disk_after_revokes = store1.path.read_bytes()
            vault_after_revokes = store1.vault_stamp()

            # Stale store2 attempts to write old config / restore revoked permissions across every write path
            for op_name, op in _all_write_ops(store2):
                with self.subTest(stale_op=op_name), self.assertRaises(GatewayConfigConflictError):
                    op()
            self.assertEqual(store2.path.read_bytes(), disk_after_revokes)
            self.assertEqual(store2.vault_stamp(), vault_after_revokes)

            # Verify revocations & server-b remain intact on disk
            fresh = GatewayConfigStore(store1.path, secret_store=SecretStore(root / "secrets"))
            self.assertIsNotNone(fresh.get("server-b"))
            prof_a_disk = fresh.get("server-a")
            assert prof_a_disk is not None
            self.assertFalse(prof_a_disk.is_tool_allowed("ping"))
            self.assertFalse(prof_a_disk.is_client_allowed("cli-a"))
            self.assertFalse(prof_a_disk.is_tool_allowed_for_client("cli-a", "echo"))
            self.assertEqual(fresh.secrets.get_secret("external_oauth", "gateway_server-b_bearer"), "tok-b")

            # Scenario 7: Reload resolves conflict, preserves store1 changes & revocations, and allows subsequent write
            self.assertTrue(store2.reload_if_changed())
            self.assertFalse(store2.reload_if_changed())
            self.assertEqual(store2.upsert(srv_new, bearer_token="tok-new"), [])
            after_retry = GatewayConfigStore(store1.path, secret_store=SecretStore(root / "secrets"))
            self.assertIsNotNone(after_retry.get("server-b"))
            self.assertIsNotNone(after_retry.get("server-new"))
            prof_a_final = after_retry.get("server-a")
            assert prof_a_final is not None
            self.assertFalse(prof_a_final.is_tool_allowed("ping"))
            self.assertFalse(prof_a_final.is_client_allowed("cli-a"))
            self.assertFalse(prof_a_final.is_tool_allowed_for_client("cli-a", "echo"))

    def test_p1_03_secret_conflict_prevents_partial_writes_and_concurrent_sync_is_race_free(self) -> None:
        srv_a = UpstreamServerProfile(
            server_id="server-a",
            name="Server A",
            transport=TRANSPORT_STREAMABLE_HTTP,
            url="https://a.example/mcp",
            enabled=True,
            approved_by_owner=True,
        )
        srv_b = UpstreamServerProfile(
            server_id="server-b",
            name="Server B",
            transport=TRANSPORT_STREAMABLE_HTTP,
            url="https://b.example/mcp",
            enabled=True,
            approved_by_owner=True,
        )
        srv_c = UpstreamServerProfile(
            server_id="server-c",
            name="Server C",
            transport=TRANSPORT_STREAMABLE_HTTP,
            url="https://c.example/mcp",
            enabled=True,
            approved_by_owner=True,
            auth_mode=AUTH_BEARER,
        )

        # 4a) Pre-secret conflict prevents any SecretStore mutation
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store1 = _make_store(root)
            self.assertEqual(store1.upsert(srv_a), [])
            store1.secrets.set_secret("external_oauth", "gateway_server-c_bearer", "orig-c-secret")
            store2 = GatewayConfigStore(store1.path, secret_store=SecretStore(root / "secrets"))

            self.assertEqual(store1.upsert(srv_b, bearer_token="tok-b"), [])
            disk_before = store1.path.read_bytes()
            vault_before = store1.vault_stamp()

            with self.assertRaises(GatewayConfigConflictError):
                store2.upsert(
                    srv_c,
                    secret_env={"TOKEN_C": "val-c"},
                    bearer_token="overwrite-c-secret",
                    secret_headers={"X-C": "hdr-c"},
                )
            with self.assertRaises(GatewayConfigConflictError):
                store2.upsert_batch([(srv_c, {"TOKEN_C": "val-c"}, "overwrite-c-secret", {"X-C": "hdr-c"})])
            previews = store2.preview_standard_mcp_json(
                json.dumps({"mcpServers": {"imp_c": {"url": "https://imp-c.example/mcp", "env": {"API_KEY": "k"}}}})
            )
            with self.assertRaises(GatewayConfigConflictError):
                store2.commit_import(previews, approved_by_owner=True)

            self.assertEqual(store1.path.read_bytes(), disk_before)
            self.assertEqual(store1.vault_stamp(), vault_before)
            self.assertEqual(store1.secrets.get_secret("external_oauth", "gateway_server-c_bearer"), "orig-c-secret")
            self.assertIsNone(store1.secrets.get_secret("api", "gateway_server-c_env_TOKEN_C"))
            self.assertIsNone(store1.secrets.get_secret("api", "gateway_imp_c_env_API_KEY"))

        # 4b) External file change mid-upsert_batch right before save() rolls back all written secrets
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store1 = _make_store(root)
            self.assertEqual(store1.upsert(srv_a), [])
            store1.secrets.set_secret("external_oauth", "gateway_server-c_bearer", "prior-tok-c")
            store2 = GatewayConfigStore(store1.path, secret_store=SecretStore(root / "secrets"))

            orig_set_secret = store2.secrets.set_secret
            injected = {"done": False}
            ext_bytes_holder: dict[str, bytes] = {}

            def _racy_set_secret(ns: str, key: str, val: str) -> None:
                orig_set_secret(ns, key, val)
                if not injected["done"] and ns == "api" and key == "gateway_server-c_env_TOKEN_C":
                    injected["done"] = True
                    ext_payload = json.dumps(
                        {"version": 2, "servers": {"server-a": srv_a.to_dict(), "server-b": srv_b.to_dict()}},
                        indent=2,
                    ).encode("utf-8")
                    ext_bytes_holder["bytes"] = ext_payload
                    store2.path.write_bytes(ext_payload)

            with patch.object(store2.secrets, "set_secret", side_effect=_racy_set_secret):
                with self.assertRaises(GatewayConfigConflictError):
                    store2.upsert_batch(
                        [(srv_c, {"TOKEN_C": "new-env-secret"}, "new-tok-c", {"X-C": "new-hdr-c"})]
                    )
            self.assertEqual(store2.path.read_bytes(), ext_bytes_holder["bytes"])
            self.assertEqual(store2.secrets.get_secret("external_oauth", "gateway_server-c_bearer"), "prior-tok-c")
            self.assertIsNone(store2.secrets.get_secret("api", "gateway_server-c_env_TOKEN_C"))
            self.assertIsNone(store2.secrets.get_secret("api", "gateway_server-c_hdr_X-C"))
            self.assertIsNone(store2.get("server-c"))

        # 5a) Controlled cross-instance lock synchronization
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store1 = _make_store(root)
            self.assertEqual(store1.upsert(srv_a), [])
            store2 = GatewayConfigStore(store1.path, secret_store=SecretStore(root / "secrets"))

            lock_acquired = threading.Event()
            release_lock = threading.Event()
            thread2_done = threading.Event()
            thread2_errors: list[BaseException] = []

            def _holder() -> None:
                with store1.lock():
                    lock_acquired.set()
                    self.assertTrue(release_lock.wait(timeout=5.0))
                    self.assertEqual(store1.upsert(srv_b, bearer_token="tok-b"), [])

            def _contender() -> None:
                try:
                    store2.upsert(srv_c, bearer_token="tok-c")
                except BaseException as exc:  # noqa: BLE001
                    thread2_errors.append(exc)
                finally:
                    thread2_done.set()

            t1 = threading.Thread(target=_holder)
            t1.start()
            self.assertTrue(lock_acquired.wait(timeout=5.0))
            t2 = threading.Thread(target=_contender)
            t2.start()
            # Contender MUST stay blocked while store1 holds the lock
            self.assertFalse(thread2_done.wait(timeout=0.15))
            release_lock.set()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            self.assertTrue(thread2_done.is_set())
            self.assertEqual(len(thread2_errors), 1)
            self.assertIsInstance(thread2_errors[0], GatewayConfigConflictError)
            self.assertIsNone(store1.secrets.get_secret("external_oauth", "gateway_server-c_bearer"))
            self.assertEqual(store1.secrets.get_secret("external_oauth", "gateway_server-b_bearer"), "tok-b")

        # 5b) Simultaneous barrier race: 6 independent instances -> exactly 1 winner, 5 conflicts
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            seed = _make_store(root)
            self.assertEqual(seed.upsert(srv_a), [])
            workers_n = 6
            stores = [GatewayConfigStore(seed.path, secret_store=SecretStore(root / "secrets")) for _ in range(workers_n)]
            barrier = threading.Barrier(workers_n)
            outcomes: list[tuple[int, str]] = []
            outcomes_lock = threading.Lock()

            def _race(idx: int) -> None:
                st = stores[idx]
                barrier.wait(timeout=5.0)
                try:
                    prof = UpstreamServerProfile(
                        server_id=f"race-{idx}",
                        name=f"Race {idx}",
                        transport=TRANSPORT_STREAMABLE_HTTP,
                        url=f"https://r{idx}.example/mcp",
                        auth_mode=AUTH_BEARER,
                    )
                    errs = st.upsert(prof, bearer_token=f"tok-{idx}")
                    with outcomes_lock:
                        outcomes.append((idx, "ok" if not errs else f"errs:{errs}"))
                except GatewayConfigConflictError:
                    with outcomes_lock:
                        outcomes.append((idx, "conflict"))

            threads = [threading.Thread(target=_race, args=(i,)) for i in range(workers_n)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)

            winners = [idx for idx, res in outcomes if res == "ok"]
            conflicts = [idx for idx, res in outcomes if res == "conflict"]
            self.assertEqual(len(winners), 1, outcomes)
            self.assertEqual(len(conflicts), workers_n - 1, outcomes)

            winner_idx = winners[0]
            final_store = GatewayConfigStore(seed.path, secret_store=SecretStore(root / "secrets"))
            self.assertEqual(sorted(p.server_id for p in final_store.list_profiles()), [f"race-{winner_idx}", "server-a"])
            for i in range(workers_n):
                tok = final_store.secrets.get_secret("external_oauth", f"gateway_race-{i}_bearer")
                if i == winner_idx:
                    self.assertEqual(tok, f"tok-{i}")
                else:
                    self.assertIsNone(tok)


if __name__ == "__main__":
    unittest.main()
