"""Persistent gateway server config store with DPAPI SecretStore isolation and safe import/export."""
from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Iterable
from contextlib import nullcontext
from pathlib import Path
from typing import Any

from app.core.atomic_io import atomic_write_json, cross_process_lock
from app.core.secret_store import SecretStore
from app.platform import get_platform
from backend.gateway.models import (
    AUTH_BEARER,
    AUTH_HEADERS,
    AUTH_NONE,
    GATEWAY_POLICY_VERSION,
    ISOLATION_SHARED,
    SERVER_ID_RE,
    TRANSPORT_SSE,
    TRANSPORT_STDIO,
    TRANSPORT_STREAMABLE_HTTP,
    ImportPreviewItem,
    UpstreamServerProfile,
    loads_json_rejecting_duplicates,
    normalize_server_id,
)
from backend.gateway.security import detect_untrusted_launcher, looks_like_secret_env_name, validate_upstream_url


def solidworks_mcp_template() -> UpstreamServerProfile:
    """Preset for Windows user-session COM SolidWorks MCP server (requires local owner approval)."""
    return UpstreamServerProfile(
        server_id="solidworks",
        name="SolidWorks MCP (User Session COM)",
        transport=TRANSPORT_STDIO,
        enabled=False,
        autostart=False,
        command="python",
        args=("-m", "solidworks_mcp"),
        cwd="",
        session_isolation=ISOLATION_SHARED,
        min_profile="allowlist",
        timeout_seconds=60.0,
        approved_by_owner=False,
        notes=(
            "Runs inside the interactive Windows user session so SolidWorks COM API stays reachable. "
            "Requires a compatible SolidWorks installation, valid license, and explicit owner verification "
            "before enabling."
        ),
    )


_UNSET_STAMP: Any = object()


class GatewayConfigConflictError(ValueError):
    """Raised when servers.json changed on disk since this store instance loaded it."""


class GatewayConfigStore:
    """Stores upstream MCP server profiles (non-secret JSON) + encrypted SecretStore entries."""

    def __init__(self, config_path: Path, secret_store: SecretStore | None = None) -> None:
        from app.core.atomic_io import try_init_private_dir

        self.path = Path(config_path)
        self._platform = get_platform()
        try_init_private_dir(self.path.parent)
        self.secrets = secret_store or SecretStore(self.path.parent.parent / "secrets")
        self._lock = threading.RLock()
        self._lock_path = self.path.with_name(f".{self.path.name}.lock")
        self._profiles: dict[str, UpstreamServerProfile] = {}
        self._disk_stamp: tuple[int, int, str] | None = None
        self.last_load_error: str = ""
        self.corrupt_servers: dict[str, str] = {}
        self.load()

    def lock(self, timeout: float = 10.0):
        """Return a thread-reentrant cross-process lock covering this gateway store."""
        return cross_process_lock(self._lock_path, timeout=timeout)

    def expected_stamp(self) -> tuple[int, int, str] | None:
        """Return the last loaded or saved on-disk revision stamp."""
        with self._lock:
            return self._disk_stamp

    def _strict_disk_stamp(self) -> tuple[int, int, str] | None:
        try:
            st = self.path.stat()
            raw_bytes = self.path.read_bytes()
        except FileNotFoundError:
            return None
        return (st.st_mtime_ns, st.st_size, hashlib.sha256(raw_bytes).hexdigest())

    def disk_stamp(self) -> tuple[int, int, str] | None:
        try:
            return self._strict_disk_stamp()
        except OSError:
            return None

    def vault_stamp(self) -> tuple[int, int, str] | None:
        """Hash encrypted SecretStore vault bytes without decrypting any secret."""
        vault_path = getattr(self.secrets, "_vault_path", None)
        if not isinstance(vault_path, Path):
            return None
        try:
            st = vault_path.stat()
            digest = hashlib.sha256(vault_path.read_bytes()).hexdigest()
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size, digest)

    def _load_unlocked(self) -> None:
        self.last_load_error = ""
        self.corrupt_servers = {}
        try:
            st = self.path.stat()
            raw_bytes = self.path.read_bytes()
        except FileNotFoundError:
            self._profiles = {}
            self._disk_stamp = None
            return
        except OSError as exc:
            self._profiles = {}
            self._disk_stamp = None
            self.last_load_error = f"servers.json: {type(exc).__name__}"
            return
        stamp = (st.st_mtime_ns, st.st_size, hashlib.sha256(raw_bytes).hexdigest())
        try:
            raw = loads_json_rejecting_duplicates(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            self._profiles = {}
            self._disk_stamp = stamp
            self.last_load_error = f"servers.json: invalid JSON ({type(exc).__name__})"
            return
        if not isinstance(raw, dict):
            self._profiles = {}
            self._disk_stamp = stamp
            self.last_load_error = "servers.json: invalid root object"
            return
        raw_ver = raw.get("version")
        if raw_ver is not None and (isinstance(raw_ver, bool) or raw_ver not in (1, 2)):
            self._profiles = {}
            self._disk_stamp = stamp
            self.last_load_error = f"servers.json: unsupported version {raw_ver!r}"
            return
        items = raw.get("servers")
        if items is not None and not isinstance(items, dict):
            self._profiles = {}
            self._disk_stamp = stamp
            self.last_load_error = "servers.json: invalid servers map"
            return
        loaded: dict[str, UpstreamServerProfile] = {}
        if isinstance(items, dict):
            norm_groups: dict[str, list[str]] = {}
            for raw_k in items:
                key_s = str(raw_k)
                norm_k = normalize_server_id(key_s)
                norm_groups.setdefault(norm_k, []).append(key_s)
            for raw_key, entry in items.items():
                if not isinstance(raw_key, str) or not SERVER_ID_RE.fullmatch(raw_key):
                    key_repr = str(raw_key)
                    self.corrupt_servers[key_repr] = (
                        f"Invalid server key {raw_key!r}; must match ^[a-z0-9][a-z0-9_-]{{1,31}}$"
                    )
                    continue
                norm_k = normalize_server_id(raw_key)
                if len(norm_groups.get(norm_k, ())) > 1:
                    self.corrupt_servers[raw_key] = (
                        f"Server ID collision after normalization ({norm_k!r}): "
                        f"{', '.join(sorted(norm_groups[norm_k]))}"
                    )
                    continue
                if not isinstance(entry, dict):
                    self.corrupt_servers[raw_key] = "Invalid server entry object"
                    continue
                inner_id = entry.get("server_id")
                if "server_id" in entry and inner_id is not None:
                    if not isinstance(inner_id, str) or inner_id != raw_key:
                        self.corrupt_servers[raw_key] = (
                            f"Mismatched inner server_id {inner_id!r} for record key {raw_key!r}"
                        )
                        continue
                merged = {**entry, "server_id": raw_key}
                prof = UpstreamServerProfile.from_dict(merged, strict_storage=True)
                if prof.policy_corrupt:
                    self.corrupt_servers[raw_key] = "Corrupt server security policy"
                    loaded[raw_key] = prof
                elif not prof.validate():
                    loaded[raw_key] = prof
                else:
                    self.corrupt_servers[raw_key] = "; ".join(prof.validate())
        self._profiles = loaded
        self._disk_stamp = stamp

    def load(self) -> None:
        try:
            needs_file_lock = self._lock_path.exists() or self.path.exists()
            lock_ctx = self.lock() if needs_file_lock else nullcontext()
            with lock_ctx, self._lock:
                self._load_unlocked()
        except OSError as exc:
            with self._lock:
                self._profiles = {}
                self._disk_stamp = None
                self.corrupt_servers = {}
                self.last_load_error = f"servers.json: {type(exc).__name__}"

    def write_block_reason(self) -> str:
        """Return a non-empty fail-closed reason when modifying disk config would lose corrupt records."""
        if self.last_load_error:
            return f"Cannot modify corrupt gateway config: {self.last_load_error}"
        if self.corrupt_servers:
            details = "; ".join(f"{k}: {v}" for k, v in sorted(self.corrupt_servers.items()))
            return f"Cannot modify gateway config while corrupt server entries exist ({details})"
        return ""

    def _assert_writable(self, *, expected_stamp: Any = _UNSET_STAMP) -> None:
        reason = self.write_block_reason()
        if reason:
            raise ValueError(reason)
        cur_stamp = self._strict_disk_stamp()
        ref_stamp = self._disk_stamp if expected_stamp is _UNSET_STAMP else expected_stamp
        if cur_stamp != ref_stamp or cur_stamp != self._disk_stamp:
            raise GatewayConfigConflictError(
                "Gateway configuration on disk changed since it was loaded; "
                "reload configuration and review external changes before saving."
            )

    def assert_writable(self, *, expected_stamp: Any = _UNSET_STAMP) -> None:
        """Verify config integrity and that disk revision still matches expected/loaded stamp."""
        with self.lock(), self._lock:
            self._assert_writable(expected_stamp=expected_stamp)

    def reload_if_changed(self) -> bool:
        """Reload profiles from disk when servers.json changed (including same-length edits)."""
        with self._lock:
            cur = self.disk_stamp()
            if cur == self._disk_stamp:
                return False
        self.load()
        return True

    def save(self, *, expected_stamp: Any = _UNSET_STAMP) -> None:
        with self.lock(), self._lock:
            self._assert_writable(expected_stamp=expected_stamp)
            payload = {
                "version": GATEWAY_POLICY_VERSION,
                "servers": {sid: prof.to_dict() for sid, prof in sorted(self._profiles.items())},
            }
            atomic_write_json(self.path, payload, indent=2, restrict_acl=True)
            self.last_load_error = ""
            self._disk_stamp = self._strict_disk_stamp()

    def list_profiles(self) -> list[UpstreamServerProfile]:
        return [self._profiles[k] for k in sorted(self._profiles)]

    def get(self, server_id: str) -> UpstreamServerProfile | None:
        return self._profiles.get(server_id)

    def validate_profile(
        self,
        profile: UpstreamServerProfile,
        *,
        self_urls: tuple[str, ...] = (),
    ) -> list[str]:
        errors = profile.validate()
        if profile.transport != TRANSPORT_STDIO and not errors:
            try:
                validate_upstream_url(
                    profile.url,
                    allow_local_endpoint=profile.allow_local_endpoint,
                    self_urls=self_urls,
                )
            except ValueError as exc:
                errors.append(str(exc))
        return errors

    def _prepare_secret_writes(
        self,
        profile: UpstreamServerProfile,
        *,
        secret_env: dict[str, str] | None = None,
        bearer_token: str | None = None,
        secret_headers: dict[str, str] | None = None,
    ) -> tuple[UpstreamServerProfile, list[tuple[str, str, str]]]:
        """Compute updated profile refs and `(namespace, key, value)` writes without mutating stores."""
        writes: list[tuple[str, str, str]] = []
        env_refs = dict(profile.env_secret_refs)
        for key, value in (secret_env or {}).items():
            if not key or "=" in key or any(ch in key for ch in ("\x00", "\r", "\n")):
                raise ValueError(f"Invalid secret environment variable name: {key!r}")
            if "\x00" in value:
                raise ValueError(f"Secret environment variable {key!r} contains NUL byte")
            clean = value.strip()
            if clean:
                sec_key = f"gateway_{profile.server_id}_env_{key}"
                writes.append(("api", sec_key, clean))
                env_refs[key] = SecretStore.secret_ref("api", sec_key)

        auth_ref = profile.auth_secret_ref
        if bearer_token is not None:
            if any(ch in bearer_token for ch in ("\x00", "\r", "\n")):
                raise ValueError("Bearer token must not contain control characters")
            clean_tok = bearer_token.strip()
            if clean_tok:
                sec_key = f"gateway_{profile.server_id}_bearer"
                writes.append(("external_oauth", sec_key, clean_tok))
                auth_ref = SecretStore.secret_ref("external_oauth", sec_key)
            else:
                auth_ref = ""

        hdr_refs = dict(profile.headers_secret_refs)
        for h_name, h_val in (secret_headers or {}).items():
            if not h_name or ":" in h_name or any(ch in h_name for ch in ("\x00", "\r", "\n", " ", "\t")):
                raise ValueError(f"Invalid secret header name: {h_name!r}")
            if any(ch in h_val for ch in ("\x00", "\r", "\n")):
                raise ValueError(f"Secret header {h_name!r} contains invalid control characters")
            clean_hv = h_val.strip()
            if clean_hv:
                sec_key = f"gateway_{profile.server_id}_hdr_{h_name}"
                writes.append(("api", sec_key, clean_hv))
                hdr_refs[h_name] = SecretStore.secret_ref("api", sec_key)

        updated = UpstreamServerProfile.from_dict(
            {
                **profile.to_dict(),
                "env_secret_refs": env_refs,
                "auth_secret_ref": auth_ref,
                "headers_secret_refs": hdr_refs,
            }
        )
        return updated, writes

    def upsert(
        self,
        profile: UpstreamServerProfile,
        *,
        secret_env: dict[str, str] | None = None,
        bearer_token: str | None = None,
        secret_headers: dict[str, str] | None = None,
        self_urls: tuple[str, ...] = (),
        expected_stamp: Any = _UNSET_STAMP,
    ) -> list[str]:
        with self.lock(), self._lock:
            self._assert_writable(expected_stamp=expected_stamp)
            errors = self.validate_profile(profile, self_urls=self_urls)
            if errors:
                return errors
            return self.upsert_batch(
                [(profile, secret_env, bearer_token, secret_headers)],
                require_new=False,
                self_urls=self_urls,
                expected_stamp=expected_stamp,
            )

    def upsert_batch(
        self,
        entries: list[
            tuple[
                UpstreamServerProfile,
                dict[str, str] | None,
                str | None,
                dict[str, str] | None,
            ]
        ],
        *,
        require_new: bool = False,
        self_urls: tuple[str, ...] = (),
        expected_stamp: Any = _UNSET_STAMP,
    ) -> list[str]:
        """Validate all entries up front, write secrets + config atomically, or roll back on error."""
        with self.lock(), self._lock:
            self._assert_writable(expected_stamp=expected_stamp)
            if not entries:
                return []
            errors: list[str] = []
            seen_ids: set[str] = set()
            for profile, _s_env, _bearer, _s_hdr in entries:
                sid = (profile.server_id or "").strip().lower()
                if require_new and sid and self.get(sid) is not None:
                    errors.append(f"Server ID `{sid}` already exists.")
                if sid in seen_ids:
                    errors.append(f"Duplicate server ID `{sid}` in batch.")
                if sid:
                    seen_ids.add(sid)
                for msg in self.validate_profile(profile, self_urls=self_urls):
                    errors.append(f"{profile.name or sid or '<unnamed>'}: {msg}")
            if errors:
                return list(dict.fromkeys(errors))

            prev_profiles = dict(self._profiles)
            prev_stamp = self._disk_stamp
            prepared_profiles: list[UpstreamServerProfile] = []
            pending_writes: list[tuple[str, str, str]] = []
            for profile, secret_env, bearer_token, secret_headers in entries:
                updated, writes = self._prepare_secret_writes(
                    profile,
                    secret_env=secret_env,
                    bearer_token=bearer_token,
                    secret_headers=secret_headers,
                )
                prepared_profiles.append(updated)
                pending_writes.extend(writes)

            self._assert_writable(expected_stamp=expected_stamp)
            written_prev: list[tuple[str, str, str | None]] = []
            try:
                for ns, sec_key, val in pending_writes:
                    prev_val = self.secrets.get_secret(ns, sec_key)
                    self.secrets.set_secret(ns, sec_key, val)
                    written_prev.append((ns, sec_key, prev_val))
                for updated in prepared_profiles:
                    self._profiles[updated.server_id] = updated
                self.save()
            except Exception:
                self._profiles = prev_profiles
                self._disk_stamp = prev_stamp
                for ns, sec_key, prev_val in reversed(written_prev):
                    try:
                        if prev_val is None:
                            self.secrets.delete_secret(ns, sec_key)
                        else:
                            self.secrets.set_secret(ns, sec_key, prev_val)
                    except Exception:  # noqa: BLE001
                        pass
                raise
            return []

    def _save_updated_profile(
        self,
        server_id: str,
        updated: UpstreamServerProfile,
        *,
        expected_stamp: Any = _UNSET_STAMP,
    ) -> UpstreamServerProfile:
        with self.lock(), self._lock:
            self._assert_writable(expected_stamp=expected_stamp)
            errors = self.validate_profile(updated)
            if errors:
                raise ValueError("; ".join(errors))
            prev_profiles = dict(self._profiles)
            prev_stamp = self._disk_stamp
            try:
                self._profiles[server_id] = updated
                self.save()
            except Exception:
                self._profiles = prev_profiles
                self._disk_stamp = prev_stamp
                raise
            return updated

    def set_tool_enabled(
        self,
        server_id: str,
        raw_tool_name: str,
        enabled: bool,
        *,
        known_tools: Iterable[str] = (),
        expected_stamp: Any = _UNSET_STAMP,
    ) -> UpstreamServerProfile:
        """Persist a single tool's global permission atomically, rolling back memory on write error."""
        with self.lock(), self._lock:
            self._assert_writable(expected_stamp=expected_stamp)
            prof = self._profiles.get(server_id)
            if prof is None:
                raise KeyError(f"Unknown gateway server: {server_id!r}")
            return self._save_updated_profile(
                server_id,
                prof.with_tool_permission(raw_tool_name, enabled, known_tools=known_tools),
                expected_stamp=expected_stamp,
            )

    def set_all_tools_enabled(
        self,
        server_id: str,
        enabled: bool,
        *,
        known_tools: Iterable[str] = (),
        expected_stamp: Any = _UNSET_STAMP,
    ) -> UpstreamServerProfile:
        """Persist bulk allow/deny across all tools of a server in a single atomic save."""
        with self.lock(), self._lock:
            self._assert_writable(expected_stamp=expected_stamp)
            prof = self._profiles.get(server_id)
            if prof is None:
                raise KeyError(f"Unknown gateway server: {server_id!r}")
            return self._save_updated_profile(
                server_id,
                prof.with_all_tools_permission(enabled, known_tools=known_tools),
                expected_stamp=expected_stamp,
            )

    def set_client_access(
        self,
        server_id: str,
        *,
        restrict_clients: bool,
        allowed_clients: Iterable[str] = (),
        denied_clients: Iterable[str] = (),
        expected_stamp: Any = _UNSET_STAMP,
    ) -> UpstreamServerProfile:
        """Persist server-level client access rules atomically."""
        with self.lock(), self._lock:
            self._assert_writable(expected_stamp=expected_stamp)
            prof = self._profiles.get(server_id)
            if prof is None:
                raise KeyError(f"Unknown gateway server: {server_id!r}")
            return self._save_updated_profile(
                server_id,
                prof.with_client_access(
                    restrict_clients=restrict_clients,
                    allowed_clients=allowed_clients,
                    denied_clients=denied_clients,
                ),
                expected_stamp=expected_stamp,
            )

    def set_client_tool_enabled(
        self,
        server_id: str,
        client_id: str,
        raw_tool_name: str,
        enabled: bool,
        *,
        known_tools: Iterable[str] = (),
        expected_stamp: Any = _UNSET_STAMP,
    ) -> UpstreamServerProfile:
        """Persist a single tool permission for a specific OAuth client on a server."""
        with self.lock(), self._lock:
            self._assert_writable(expected_stamp=expected_stamp)
            prof = self._profiles.get(server_id)
            if prof is None:
                raise KeyError(f"Unknown gateway server: {server_id!r}")
            return self._save_updated_profile(
                server_id,
                prof.with_client_tool_permission(client_id, raw_tool_name, enabled, known_tools=known_tools),
                expected_stamp=expected_stamp,
            )

    def set_client_all_tools_enabled(
        self,
        server_id: str,
        client_id: str,
        enabled: bool,
        *,
        known_tools: Iterable[str] = (),
        expected_stamp: Any = _UNSET_STAMP,
    ) -> UpstreamServerProfile:
        """Persist bulk per-client tool allow/deny for a specific OAuth client on a server."""
        with self.lock(), self._lock:
            self._assert_writable(expected_stamp=expected_stamp)
            prof = self._profiles.get(server_id)
            if prof is None:
                raise KeyError(f"Unknown gateway server: {server_id!r}")
            return self._save_updated_profile(
                server_id,
                prof.with_client_all_tools_permission(client_id, enabled, known_tools=known_tools),
                expected_stamp=expected_stamp,
            )

    def reset_client_server_policy(
        self,
        server_id: str,
        client_id: str,
        *,
        expected_stamp: Any = _UNSET_STAMP,
    ) -> UpstreamServerProfile:
        """Remove per-client tool overrides for a single server."""
        with self.lock(), self._lock:
            self._assert_writable(expected_stamp=expected_stamp)
            prof = self._profiles.get(server_id)
            if prof is None:
                raise KeyError(f"Unknown gateway server: {server_id!r}")
            return self._save_updated_profile(
                server_id,
                prof.without_client_tool_policy(client_id),
                expected_stamp=expected_stamp,
            )

    def delete(self, server_id: str, *, expected_stamp: Any = _UNSET_STAMP) -> bool:
        with self.lock(), self._lock:
            self._assert_writable(expected_stamp=expected_stamp)
            if server_id not in self._profiles:
                return False
            prev_profiles = dict(self._profiles)
            prev_stamp = self._disk_stamp
            try:
                del self._profiles[server_id]
                self.save()
            except Exception:
                self._profiles = prev_profiles
                self._disk_stamp = prev_stamp
                raise
            return True

    def resolve_runtime_secrets(self, profile: UpstreamServerProfile) -> tuple[dict[str, str], dict[str, str]]:
        """Resolve encrypted env vars and HTTP headers for an authorized upstream connection."""
        env_out = dict(profile.env)
        for key, ref in profile.env_secret_refs.items():
            val = self.secrets.resolve_ref(ref)
            if val:
                env_out[key] = val

        hdrs_out: dict[str, str] = {}
        if profile.auth_mode == "bearer" and profile.auth_secret_ref:
            tok = self.secrets.resolve_ref(profile.auth_secret_ref)
            if tok:
                hdrs_out["Authorization"] = f"Bearer {tok}"
        for h_name, ref in profile.headers_secret_refs.items():
            val = self.secrets.resolve_ref(ref)
            if val:
                hdrs_out[h_name] = val
        return env_out, hdrs_out

    def collect_secret_values(self) -> list[str]:
        vals: list[str] = []
        for prof in self._profiles.values():
            refs = [prof.auth_secret_ref, *prof.env_secret_refs.values(), *prof.headers_secret_refs.values()]
            for ref in refs:
                if not ref:
                    continue
                try:
                    val = self.secrets.resolve_ref(ref)
                except (OSError, ValueError, RuntimeError):
                    val = None
                if val:
                    vals.append(val)
        return vals

    def preview_standard_mcp_json(self, raw_json: str) -> list[ImportPreviewItem]:
        """Parse Claude/Cursor/VS Code/Gemini `mcpServers` JSON without trusting or enabling servers yet."""
        data = json.loads(raw_json)
        if not isinstance(data, dict):
            raise ValueError("JSON root must be an object.")
        servers_map = data.get("mcpServers")
        if servers_map is None:
            servers_map = data.get("servers")
        if not isinstance(servers_map, dict):
            raise ValueError("Expected `mcpServers` or `servers` object in MCP configuration.")

        previews: list[ImportPreviewItem] = []
        for raw_id, entry in servers_map.items():
            if not isinstance(entry, dict):
                continue
            sid = normalize_server_id(str(raw_id))
            warnings: list[str] = []
            inline_secrets: dict[str, str] = {}
            plain_env: dict[str, str] = {}
            inline_headers: dict[str, str] = {}
            bearer_token: str | None = None

            raw_http_url = str(entry.get("httpUrl") or "").strip()
            raw_url = raw_http_url or str(entry.get("serverUrl") or entry.get("url") or "").strip()
            raw_type = str(entry.get("transport") or entry.get("type") or "").strip().lower()
            if raw_url:
                transport = TRANSPORT_SSE if (raw_type == "sse" and not raw_http_url) else TRANSPORT_STREAMABLE_HTTP
                command = ""
                args: tuple[str, ...] = ()
            else:
                transport = TRANSPORT_STDIO
                command = str(entry.get("command") or "").strip()
                raw_args = entry.get("args") or ()
                args = tuple(raw_args.split()) if isinstance(raw_args, str) else tuple(str(x) for x in raw_args)
                if detect_untrusted_launcher(command, args):
                    warnings.append(f"Dynamic launcher `{command}` requires explicit owner review before running.")

            for env_k, env_v in (entry.get("env") or {}).items():
                k_str, v_str = str(env_k), str(env_v)
                if looks_like_secret_env_name(k_str):
                    inline_secrets[k_str] = v_str
                    warnings.append(f"Inline secret env `{k_str}` will move into encrypted SecretStore.")
                else:
                    plain_env[k_str] = v_str

            raw_hdrs = entry.get("headers") or entry.get("http_headers") or {}
            if isinstance(raw_hdrs, dict):
                for hk, hv in raw_hdrs.items():
                    hks, hvs = str(hk), str(hv)
                    if hks.lower() == "authorization" and hvs.lower().startswith("bearer "):
                        tok = hvs[7:].strip()
                        if "${" in tok:
                            warnings.append(f"Header `{hks}` contains unresolved placeholder.")
                        else:
                            bearer_token = tok
                            warnings.append("Authorization Bearer header will move into encrypted SecretStore.")
                    else:
                        inline_headers[hks] = hvs
                        warnings.append(f"Header `{hks}` will move into encrypted SecretStore.")

            auth_mode = AUTH_BEARER if bearer_token else (AUTH_HEADERS if inline_headers else AUTH_NONE)
            profile = UpstreamServerProfile(
                server_id=sid,
                name=str(entry.get("name") or raw_id),
                transport=transport,
                enabled=False,
                autostart=False,
                command=command,
                args=args,
                cwd=str(entry.get("cwd") or ""),
                env=plain_env,
                url=raw_url,
                auth_mode=auth_mode,
                allow_local_endpoint=(
                    raw_url.startswith("http://127.0.0.1")
                    or raw_url.startswith("http://localhost")
                    or raw_url.startswith("http://[::1]")
                ),
                min_profile="allowlist",
                approved_by_owner=False,
            )
            previews.append(
                ImportPreviewItem(
                    profile=profile,
                    inline_secrets=inline_secrets,
                    warnings=tuple(warnings),
                    inline_headers=inline_headers,
                    bearer_token=bearer_token,
                )
            )
        return previews

    def commit_import(
        self,
        items: list[ImportPreviewItem],
        *,
        approved_by_owner: bool,
        enable_imported: bool = False,
        expected_stamp: Any = _UNSET_STAMP,
    ) -> list[str]:
        if not approved_by_owner:
            raise PermissionError("Owner confirmation is required before importing upstream MCP servers.")
        with self.lock(), self._lock:
            self._assert_writable(expected_stamp=expected_stamp)
            entries: list[
                tuple[
                    UpstreamServerProfile,
                    dict[str, str] | None,
                    str | None,
                    dict[str, str] | None,
                ]
            ] = []
            for item in items:
                prof = UpstreamServerProfile.from_dict(
                    {
                        **item.profile.to_dict(),
                        "approved_by_owner": True,
                        "enabled": bool(enable_imported),
                    }
                )
                entries.append(
                    (
                        prof,
                        item.inline_secrets or None,
                        item.bearer_token,
                        item.inline_headers or None,
                    )
                )
            errs = self.upsert_batch(entries, require_new=False, expected_stamp=expected_stamp)
            if errs:
                raise ValueError("; ".join(errs))
            return [prof.server_id for prof, _se, _b, _sh in entries]

    def export_redacted_json(self) -> str:
        """Export profiles without plaintext secrets (preserving only opaque secret:// refs)."""
        exported: dict[str, Any] = {}
        for prof in self.list_profiles():
            d = prof.to_dict()
            d["env"] = dict(prof.env)
            exported[prof.server_id] = d
        return json.dumps({"version": GATEWAY_POLICY_VERSION, "servers": exported}, indent=2, ensure_ascii=False)
