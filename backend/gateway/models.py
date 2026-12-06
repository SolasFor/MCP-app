"""Data models and strict validators for MCP Gateway upstream servers."""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TRANSPORT_STDIO = "stdio"
TRANSPORT_STREAMABLE_HTTP = "streamable_http"
TRANSPORT_SSE = "sse"
VALID_TRANSPORTS = frozenset({TRANSPORT_STDIO, TRANSPORT_STREAMABLE_HTTP, TRANSPORT_SSE})

ISOLATION_PER_CLIENT = "per_client"
ISOLATION_SHARED = "shared_service"
VALID_ISOLATIONS = frozenset({ISOLATION_PER_CLIENT, ISOLATION_SHARED})

AUTH_NONE = "none"
AUTH_BEARER = "bearer"
AUTH_HEADERS = "headers"
VALID_AUTH_MODES = frozenset({AUTH_NONE, AUTH_BEARER, AUTH_HEADERS})

VALID_PROFILES = frozenset({"safe", "allowlist", "full"})
GATEWAY_POLICY_VERSION = 2
SERVER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")


def normalize_server_id(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9_-]+", "_", (raw or "").strip().lower()).strip("_-")
    if len(slug) < 2:
        slug = (slug + "_srv")[:4]
    return slug[:32]


def _dedupe_clean_names(items: Iterable[str]) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in items:
        clean = str(raw or "").strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return tuple(out)


def _strict_bool(raw: Any, default: bool) -> tuple[bool, bool]:
    if raw is None:
        return default, False
    if isinstance(raw, bool):
        return raw, False
    return False, True


def _strict_str_tuple(raw: Any) -> tuple[tuple[str, ...], bool]:
    if raw is None:
        return (), False
    if not isinstance(raw, (list, tuple)):
        return (), True
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            return (), True
        clean = item.strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return tuple(out), False


def _strict_str_dict(raw: Any) -> tuple[dict[str, str], bool]:
    if raw is None:
        return {}, False
    if not isinstance(raw, dict):
        return {}, True
    out: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, str):
            return {}, True
        out[k] = v
    return out, False


@dataclass(frozen=True)
class ClientServerToolPolicy:
    """Per-client tool restriction policy scoped to a single upstream Gateway server."""

    restrict_tools: bool = False
    allowed_tools: tuple[str, ...] = ()
    denied_tools: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        allowed = _dedupe_clean_names(self.allowed_tools)
        denied = _dedupe_clean_names(self.denied_tools)
        object.__setattr__(self, "allowed_tools", allowed)
        object.__setattr__(self, "denied_tools", denied)
        if allowed and not self.restrict_tools:
            object.__setattr__(self, "restrict_tools", True)

    def is_default_unrestricted(self) -> bool:
        return not self.restrict_tools and not self.allowed_tools and not self.denied_tools

    def is_tool_allowed(self, raw_tool_name: str, namespaced_name: str = "") -> bool:
        if not raw_tool_name:
            return False
        if "*" in self.denied_tools or raw_tool_name in self.denied_tools:
            return False
        if namespaced_name and namespaced_name in self.denied_tools:
            return False
        if self.restrict_tools or self.allowed_tools:
            return raw_tool_name in self.allowed_tools
        return True

    def with_tool_permission(
        self,
        raw_tool_name: str,
        allowed: bool,
        *,
        known_tools: Iterable[str] = (),
    ) -> "ClientServerToolPolicy":
        tool = (raw_tool_name or "").strip()
        if not tool:
            raise ValueError("Tool name must be non-empty.")

        allowed_list = list(_dedupe_clean_names(self.allowed_tools))
        denied_list = list(_dedupe_clean_names(self.denied_tools))
        known = _dedupe_clean_names(known_tools)

        if not allowed:
            if tool not in denied_list:
                denied_list.append(tool)
            if self.restrict_tools or allowed_list:
                allowed_list = [t for t in allowed_list if t != tool]
                return ClientServerToolPolicy(
                    restrict_tools=True,
                    allowed_tools=tuple(allowed_list),
                    denied_tools=tuple(denied_list),
                )
            if known and all(k in denied_list for k in known):
                return ClientServerToolPolicy(
                    restrict_tools=True,
                    allowed_tools=(),
                    denied_tools=tuple(denied_list),
                )
            return ClientServerToolPolicy(
                restrict_tools=False,
                allowed_tools=(),
                denied_tools=tuple(denied_list),
            )

        denied_list = [t for t in denied_list if t != tool and t != "*"]
        if self.restrict_tools or allowed_list:
            if tool not in allowed_list:
                allowed_list.append(tool)
            return ClientServerToolPolicy(
                restrict_tools=True,
                allowed_tools=tuple(allowed_list),
                denied_tools=tuple(denied_list),
            )
        return ClientServerToolPolicy(
            restrict_tools=False,
            allowed_tools=(),
            denied_tools=tuple(denied_list),
        )

    def with_all_tools_permission(
        self,
        allowed: bool,
        *,
        known_tools: Iterable[str] = (),
    ) -> "ClientServerToolPolicy":
        if allowed:
            return ClientServerToolPolicy(restrict_tools=False, allowed_tools=(), denied_tools=())
        known = _dedupe_clean_names(known_tools)
        denied = list(_dedupe_clean_names([*self.denied_tools, *known]))
        if not denied:
            denied = ["*"]
        return ClientServerToolPolicy(
            restrict_tools=True,
            allowed_tools=(),
            denied_tools=tuple(denied),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "restrict_tools": bool(self.restrict_tools),
            "allowed_tools": list(self.allowed_tools),
            "denied_tools": list(self.denied_tools),
        }

    @classmethod
    def from_dict(cls, raw: Any, *, strict_storage: bool = False) -> tuple["ClientServerToolPolicy", bool]:
        if not isinstance(raw, dict):
            return cls(restrict_tools=True, allowed_tools=(), denied_tools=("*",)), True
        if strict_storage:
            restrict, bad_r = _strict_bool(raw.get("restrict_tools"), False)
            allowed, bad_a = _strict_str_tuple(raw.get("allowed_tools"))
            denied, bad_d = _strict_str_tuple(raw.get("denied_tools"))
            if bad_r or bad_a or bad_d:
                return cls(restrict_tools=True, allowed_tools=(), denied_tools=("*",)), True
            return cls(restrict_tools=restrict or bool(allowed), allowed_tools=allowed, denied_tools=denied), False
        allowed = _dedupe_clean_names(str(x) for x in (raw.get("allowed_tools") or ()))
        denied = _dedupe_clean_names(str(x) for x in (raw.get("denied_tools") or ()))
        restrict = bool(raw.get("restrict_tools", False)) or bool(allowed)
        return cls(restrict_tools=restrict, allowed_tools=allowed, denied_tools=denied), False


@dataclass
class UpstreamServerProfile:
    server_id: str
    name: str
    transport: str = TRANSPORT_STDIO
    enabled: bool = True
    autostart: bool = False
    command: str = ""
    args: tuple[str, ...] = ()
    cwd: str = ""
    env: dict[str, str] = field(default_factory=dict)
    env_secret_refs: dict[str, str] = field(default_factory=dict)
    url: str = ""
    auth_mode: str = AUTH_NONE
    auth_secret_ref: str = ""
    headers_secret_refs: dict[str, str] = field(default_factory=dict)
    allow_local_endpoint: bool = False
    allow_redirects: bool = False
    session_isolation: str = ISOLATION_PER_CLIENT
    min_profile: str = "allowlist"
    allowed_clients: tuple[str, ...] = ()
    allowed_tools: tuple[str, ...] = ()
    denied_tools: tuple[str, ...] = ()
    timeout_seconds: float = 30.0
    max_response_bytes: int = 2 * 1024 * 1024
    approved_by_owner: bool = False
    notes: str = ""
    policy_version: int = GATEWAY_POLICY_VERSION
    restrict_clients: bool = False
    denied_clients: tuple[str, ...] = ()
    restrict_tools: bool = False
    client_tool_policies: dict[str, ClientServerToolPolicy] = field(default_factory=dict)
    policy_corrupt: bool = False

    def __post_init__(self) -> None:
        self.allowed_clients = _dedupe_clean_names(self.allowed_clients)
        self.denied_clients = _dedupe_clean_names(self.denied_clients)
        self.allowed_tools = _dedupe_clean_names(self.allowed_tools)
        self.denied_tools = _dedupe_clean_names(self.denied_tools)
        if self.allowed_clients and not self.restrict_clients:
            self.restrict_clients = True
        if self.allowed_tools and not self.restrict_tools:
            self.restrict_tools = True

    def validate(self) -> list[str]:
        errors: list[str] = []
        if self.policy_corrupt:
            errors.append("Server security policy is corrupt; reset or remove this entry.")
        if not SERVER_ID_RE.fullmatch(self.server_id):
            errors.append("server_id must match ^[a-z0-9][a-z0-9_-]{1,31}$.")
        if not (self.name or "").strip():
            errors.append("Server name is required.")
        if self.transport not in VALID_TRANSPORTS:
            errors.append(f"Unsupported transport: {self.transport!r}.")
        if self.session_isolation not in VALID_ISOLATIONS:
            errors.append(f"Unsupported session_isolation: {self.session_isolation!r}.")
        if self.min_profile not in VALID_PROFILES:
            errors.append(f"Unsupported min_profile: {self.min_profile!r}.")
        if self.auth_mode not in VALID_AUTH_MODES:
            errors.append(f"Unsupported auth_mode: {self.auth_mode!r}.")
        if self.transport == TRANSPORT_STDIO:
            if not (self.command or "").strip():
                errors.append("stdio server requires command executable.")
        else:
            if not (self.url or "").strip():
                errors.append("Remote HTTP/SSE server requires URL.")
        for field_name, val in (
            ("command", self.command),
            ("cwd", self.cwd),
            ("url", self.url),
            ("notes", self.notes),
        ):
            if "\x00" in (val or ""):
                errors.append(f"{field_name} must not contain NUL bytes.")
        if any("\x00" in str(arg) for arg in self.args):
            errors.append("args must not contain NUL bytes.")
        if self.transport == TRANSPORT_STDIO and (self.cwd or "").strip():
            cwd_path = Path(self.cwd.strip())
            if cwd_path.exists() and not cwd_path.is_dir():
                errors.append("Working directory path must be a directory.")
        for env_k, env_v in self.env.items():
            if not env_k or "=" in env_k or any(ch in env_k for ch in ("\x00", "\r", "\n")):
                errors.append(f"Invalid environment variable name: {env_k!r}.")
            if "\x00" in env_v:
                errors.append(f"Environment variable {env_k!r} contains NUL byte.")
        for env_k in self.env_secret_refs:
            if not env_k or "=" in env_k or any(ch in env_k for ch in ("\x00", "\r", "\n")):
                errors.append(f"Invalid secret environment variable name: {env_k!r}.")
        for hdr_k in self.headers_secret_refs:
            if not hdr_k or ":" in hdr_k or any(ch in hdr_k for ch in ("\x00", "\r", "\n", " ", "\t")):
                errors.append(f"Invalid secret header name: {hdr_k!r}.")
        if self.timeout_seconds <= 0 or self.timeout_seconds > 600:
            errors.append("timeout_seconds must be within (0, 600].")
        if self.max_response_bytes < 1024 or self.max_response_bytes > 16 * 1024 * 1024:
            errors.append("max_response_bytes must be within 1 KiB..16 MiB.")
        return errors

    def is_client_allowed(self, client_id: str) -> bool:
        """Evaluate server-level client access (fail-closed on corrupt policy or explicit empty allowlist)."""
        if self.policy_corrupt or not client_id:
            return False
        if "*" in self.denied_clients or client_id in self.denied_clients:
            return False
        if self.restrict_clients or self.allowed_clients:
            return client_id in self.allowed_clients
        return True

    def is_tool_allowed(self, raw_tool_name: str) -> bool:
        """Evaluate global per-server tool allow/deny filters without altering server trust state."""
        if self.policy_corrupt or not raw_tool_name:
            return False
        if "*" in self.denied_tools or raw_tool_name in self.denied_tools:
            return False
        if self.restrict_tools or self.allowed_tools:
            return raw_tool_name in self.allowed_tools
        return True

    def is_tool_allowed_for_client(
        self,
        client_id: str,
        raw_tool_name: str,
        *,
        namespaced_name: str = "",
    ) -> bool:
        """Intersect server client access, global server tool filters, and per-client server tool policy."""
        if not self.is_client_allowed(client_id):
            return False
        if not self.is_tool_allowed(raw_tool_name):
            return False
        client_pol = self.client_tool_policies.get(client_id)
        if client_pol is not None:
            return client_pol.is_tool_allowed(raw_tool_name, namespaced_name=namespaced_name)
        return True

    def with_client_access(
        self,
        *,
        restrict_clients: bool,
        allowed_clients: Iterable[str] = (),
        denied_clients: Iterable[str] = (),
    ) -> "UpstreamServerProfile":
        """Return a copy with server-level client allow/deny configuration updated."""
        clean_allowed = _dedupe_clean_names(allowed_clients)
        clean_denied = _dedupe_clean_names(denied_clients)
        eff_restrict = bool(restrict_clients) or bool(clean_allowed)
        return UpstreamServerProfile.from_dict(
            {
                **self.to_dict(),
                "policy_version": GATEWAY_POLICY_VERSION,
                "restrict_clients": eff_restrict,
                "allowed_clients": list(clean_allowed),
                "denied_clients": list(clean_denied),
            }
        )

    def with_tool_permission(
        self,
        raw_tool_name: str,
        allowed: bool,
        *,
        known_tools: Iterable[str] = (),
    ) -> "UpstreamServerProfile":
        """Return a copy with a single tool's global permission updated without widening others."""
        tool = (raw_tool_name or "").strip()
        if not tool:
            raise ValueError("Tool name must be non-empty.")

        allowed_list = list(_dedupe_clean_names(self.allowed_tools))
        denied_list = list(_dedupe_clean_names(self.denied_tools))
        known = _dedupe_clean_names(known_tools)
        restrict = bool(self.restrict_tools or allowed_list)

        if not allowed:
            if tool not in denied_list:
                denied_list.append(tool)
            if restrict:
                remaining_active = [t for t in allowed_list if t != tool and t not in denied_list]
                if remaining_active:
                    allowed_list = [t for t in allowed_list if t != tool]
                else:
                    # Keep allowed_tools non-empty with a denied sentinel so turning off the last
                    # allowed tool never falls back to allow-all semantics.
                    allowed_list = [tool]
                restrict = True
            elif known and all(k in denied_list for k in known):
                # Turning off all known tools locks down future rediscovered tools as well.
                allowed_list = [tool]
                restrict = True
        else:
            denied_list = [t for t in denied_list if t != tool and t != "*"]
            if restrict:
                if tool not in allowed_list:
                    allowed_list.append(tool)
                cleaned = [t for t in allowed_list if t not in denied_list]
                if cleaned:
                    allowed_list = cleaned

        return UpstreamServerProfile.from_dict(
            {
                **self.to_dict(),
                "policy_version": GATEWAY_POLICY_VERSION,
                "restrict_tools": restrict,
                "allowed_tools": allowed_list,
                "denied_tools": denied_list,
            }
        )

    def with_all_tools_permission(
        self,
        allowed: bool,
        *,
        known_tools: Iterable[str] = (),
    ) -> "UpstreamServerProfile":
        """Return a copy enabling or disabling all server tools atomically without changing server trust."""
        known = _dedupe_clean_names(known_tools)
        if allowed:
            allowed_list: list[str] = []
            denied_list: list[str] = []
            restrict = False
        else:
            denied_list = list(_dedupe_clean_names([*self.denied_tools, *known]))
            if known:
                allowed_list = [known[0]]
            else:
                if "__none__" not in denied_list:
                    denied_list.append("__none__")
                allowed_list = ["__none__"]
            restrict = True

        return UpstreamServerProfile.from_dict(
            {
                **self.to_dict(),
                "policy_version": GATEWAY_POLICY_VERSION,
                "restrict_tools": restrict,
                "allowed_tools": allowed_list,
                "denied_tools": denied_list,
            }
        )

    def with_client_tool_permission(
        self,
        client_id: str,
        raw_tool_name: str,
        allowed: bool,
        *,
        known_tools: Iterable[str] = (),
    ) -> "UpstreamServerProfile":
        cid = (client_id or "").strip()
        if not cid:
            raise ValueError("client_id must be non-empty.")
        cur = self.client_tool_policies.get(cid, ClientServerToolPolicy())
        nxt = cur.with_tool_permission(raw_tool_name, allowed, known_tools=known_tools)
        policies = dict(self.client_tool_policies)
        if nxt.is_default_unrestricted():
            policies.pop(cid, None)
        else:
            policies[cid] = nxt
        return UpstreamServerProfile.from_dict(
            {
                **self.to_dict(),
                "policy_version": GATEWAY_POLICY_VERSION,
                "client_tool_policies": {k: v.to_dict() for k, v in sorted(policies.items())},
            }
        )

    def with_client_all_tools_permission(
        self,
        client_id: str,
        allowed: bool,
        *,
        known_tools: Iterable[str] = (),
    ) -> "UpstreamServerProfile":
        cid = (client_id or "").strip()
        if not cid:
            raise ValueError("client_id must be non-empty.")
        cur = self.client_tool_policies.get(cid, ClientServerToolPolicy())
        nxt = cur.with_all_tools_permission(allowed, known_tools=known_tools)
        policies = dict(self.client_tool_policies)
        if nxt.is_default_unrestricted():
            policies.pop(cid, None)
        else:
            policies[cid] = nxt
        return UpstreamServerProfile.from_dict(
            {
                **self.to_dict(),
                "policy_version": GATEWAY_POLICY_VERSION,
                "client_tool_policies": {k: v.to_dict() for k, v in sorted(policies.items())},
            }
        )

    def without_client_tool_policy(self, client_id: str) -> "UpstreamServerProfile":
        cid = (client_id or "").strip()
        if cid not in self.client_tool_policies:
            return self
        policies = {k: v.to_dict() for k, v in sorted(self.client_tool_policies.items()) if k != cid}
        return UpstreamServerProfile.from_dict(
            {
                **self.to_dict(),
                "policy_version": GATEWAY_POLICY_VERSION,
                "client_tool_policies": policies,
            }
        )

    def to_dict(self) -> dict[str, Any]:
        raw = asdict(self)
        raw["args"] = list(self.args)
        raw["allowed_clients"] = list(self.allowed_clients)
        raw["denied_clients"] = list(self.denied_clients)
        raw["allowed_tools"] = list(self.allowed_tools)
        raw["denied_tools"] = list(self.denied_tools)
        raw["client_tool_policies"] = {
            cid: pol.to_dict()
            for cid, pol in sorted(self.client_tool_policies.items())
            if not pol.is_default_unrestricted()
        }
        if not self.policy_corrupt:
            raw.pop("policy_corrupt", None)
        return raw

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        strict_storage: bool = False,
    ) -> "UpstreamServerProfile":
        if not strict_storage:
            allowed_clients = _dedupe_clean_names(str(x) for x in (data.get("allowed_clients") or ()))
            denied_clients = _dedupe_clean_names(str(x) for x in (data.get("denied_clients") or ()))
            allowed_tools = _dedupe_clean_names(str(x) for x in (data.get("allowed_tools") or ()))
            denied_tools = _dedupe_clean_names(str(x) for x in (data.get("denied_tools") or ()))
            restrict_clients = bool(data.get("restrict_clients", False)) or bool(allowed_clients)
            restrict_tools = bool(data.get("restrict_tools", False)) or bool(allowed_tools)
            raw_ctp = data.get("client_tool_policies") or {}
            ctp: dict[str, ClientServerToolPolicy] = {}
            if isinstance(raw_ctp, dict):
                for cid, pol_raw in raw_ctp.items():
                    clean_cid = str(cid or "").strip()
                    if not clean_cid:
                        continue
                    pol, bad_pol = ClientServerToolPolicy.from_dict(pol_raw, strict_storage=False)
                    if not bad_pol and not pol.is_default_unrestricted():
                        ctp[clean_cid] = pol
            raw_pv = data.get("policy_version")
            pv = raw_pv if isinstance(raw_pv, int) and not isinstance(raw_pv, bool) else GATEWAY_POLICY_VERSION
            return cls(
                server_id=str(data.get("server_id") or "").strip(),
                name=str(data.get("name") or "").strip(),
                transport=str(data.get("transport") or TRANSPORT_STDIO).strip(),
                enabled=bool(data.get("enabled", True)),
                autostart=bool(data.get("autostart", False)),
                command=str(data.get("command") or "").strip(),
                args=tuple(str(x) for x in (data.get("args") or ())),
                cwd=str(data.get("cwd") or "").strip(),
                env={str(k): str(v) for k, v in (data.get("env") or {}).items()},
                env_secret_refs={str(k): str(v) for k, v in (data.get("env_secret_refs") or {}).items()},
                url=str(data.get("url") or "").strip(),
                auth_mode=str(data.get("auth_mode") or AUTH_NONE).strip(),
                auth_secret_ref=str(data.get("auth_secret_ref") or "").strip(),
                headers_secret_refs={str(k): str(v) for k, v in (data.get("headers_secret_refs") or {}).items()},
                allow_local_endpoint=bool(data.get("allow_local_endpoint", False)),
                allow_redirects=bool(data.get("allow_redirects", False)),
                session_isolation=str(data.get("session_isolation") or ISOLATION_PER_CLIENT).strip(),
                min_profile=str(data.get("min_profile") or "allowlist").strip(),
                allowed_clients=allowed_clients,
                allowed_tools=allowed_tools,
                denied_tools=denied_tools,
                timeout_seconds=float(data.get("timeout_seconds", 30.0)),
                max_response_bytes=int(data.get("max_response_bytes", 2 * 1024 * 1024)),
                approved_by_owner=bool(data.get("approved_by_owner", False)),
                notes=str(data.get("notes") or ""),
                policy_version=pv,
                restrict_clients=restrict_clients,
                denied_clients=denied_clients,
                restrict_tools=restrict_tools,
                client_tool_policies=ctp,
                policy_corrupt=bool(data.get("policy_corrupt", False)),
            )

        # Strict storage load with conservative fail-closed v1 -> v2 migration
        corrupt = False
        raw_pv = data.get("policy_version")
        if raw_pv is None:
            policy_version = GATEWAY_POLICY_VERSION
        elif isinstance(raw_pv, bool) or not isinstance(raw_pv, int) or raw_pv not in (1, GATEWAY_POLICY_VERSION):
            corrupt = True
            policy_version = GATEWAY_POLICY_VERSION
        else:
            policy_version = GATEWAY_POLICY_VERSION

        enabled, bad_en = _strict_bool(data.get("enabled"), True)
        autostart, bad_auto = _strict_bool(data.get("autostart"), False)
        allow_local, bad_al = _strict_bool(data.get("allow_local_endpoint"), False)
        allow_redir, bad_ar = _strict_bool(data.get("allow_redirects"), False)
        approved, bad_app = _strict_bool(data.get("approved_by_owner"), False)
        restrict_clients, bad_rc = _strict_bool(data.get("restrict_clients"), False)
        restrict_tools, bad_rt = _strict_bool(data.get("restrict_tools"), False)
        allowed_clients, bad_ac = _strict_str_tuple(data.get("allowed_clients"))
        denied_clients, bad_dc = _strict_str_tuple(data.get("denied_clients"))
        allowed_tools, bad_at = _strict_str_tuple(data.get("allowed_tools"))
        denied_tools, bad_dt = _strict_str_tuple(data.get("denied_tools"))
        args, bad_args = _strict_str_tuple(data.get("args"))
        env, bad_env = _strict_str_dict(data.get("env"))
        env_refs, bad_er = _strict_str_dict(data.get("env_secret_refs"))
        hdr_refs, bad_hr = _strict_str_dict(data.get("headers_secret_refs"))

        if any((bad_en, bad_auto, bad_al, bad_ar, bad_app, bad_rc, bad_rt, bad_ac, bad_dc, bad_at, bad_dt, bad_args, bad_env, bad_er, bad_hr)):
            corrupt = True

        min_prof_raw = data.get("min_profile", "allowlist")
        if not isinstance(min_prof_raw, str) or min_prof_raw.strip() not in VALID_PROFILES:
            corrupt = True
            min_prof = "full"
        else:
            min_prof = min_prof_raw.strip()

        raw_ctp = data.get("client_tool_policies")
        ctp = {}
        if raw_ctp is not None:
            if not isinstance(raw_ctp, dict):
                corrupt = True
            else:
                for cid, pol_raw in raw_ctp.items():
                    if not isinstance(cid, str) or not cid.strip():
                        corrupt = True
                        continue
                    pol, bad_pol = ClientServerToolPolicy.from_dict(pol_raw, strict_storage=True)
                    if bad_pol:
                        corrupt = True
                    elif not pol.is_default_unrestricted():
                        ctp[cid.strip()] = pol

        try:
            raw_to = data.get("timeout_seconds", 30.0)
            if isinstance(raw_to, bool):
                raise ValueError("bool timeout")
            timeout_s = float(raw_to)
        except (TypeError, ValueError):
            corrupt = True
            timeout_s = 30.0

        try:
            raw_mb = data.get("max_response_bytes", 2 * 1024 * 1024)
            if isinstance(raw_mb, bool):
                raise ValueError("bool max_response_bytes")
            max_bytes = int(raw_mb)
        except (TypeError, ValueError):
            corrupt = True
            max_bytes = 2 * 1024 * 1024

        if corrupt:
            return cls(
                server_id=str(data.get("server_id") or "").strip(),
                name=str(data.get("name") or "").strip() or str(data.get("server_id") or "corrupt"),
                transport=str(data.get("transport") or TRANSPORT_STDIO).strip(),
                enabled=False,
                autostart=False,
                command=str(data.get("command") or "").strip(),
                args=args,
                cwd=str(data.get("cwd") or "").strip(),
                env=env,
                env_secret_refs=env_refs,
                url=str(data.get("url") or "").strip(),
                auth_mode=str(data.get("auth_mode") or AUTH_NONE).strip(),
                auth_secret_ref=str(data.get("auth_secret_ref") or "").strip(),
                headers_secret_refs=hdr_refs,
                allow_local_endpoint=False,
                allow_redirects=False,
                session_isolation=str(data.get("session_isolation") or ISOLATION_PER_CLIENT).strip(),
                min_profile="full",
                allowed_clients=(),
                allowed_tools=(),
                denied_tools=("*",),
                timeout_seconds=timeout_s,
                max_response_bytes=max_bytes,
                approved_by_owner=False,
                notes=str(data.get("notes") or ""),
                policy_version=GATEWAY_POLICY_VERSION,
                restrict_clients=True,
                denied_clients=("*",),
                restrict_tools=True,
                client_tool_policies={},
                policy_corrupt=True,
            )

        return cls(
            server_id=str(data.get("server_id") or "").strip(),
            name=str(data.get("name") or "").strip(),
            transport=str(data.get("transport") or TRANSPORT_STDIO).strip(),
            enabled=enabled,
            autostart=autostart,
            command=str(data.get("command") or "").strip(),
            args=args,
            cwd=str(data.get("cwd") or "").strip(),
            env=env,
            env_secret_refs=env_refs,
            url=str(data.get("url") or "").strip(),
            auth_mode=str(data.get("auth_mode") or AUTH_NONE).strip(),
            auth_secret_ref=str(data.get("auth_secret_ref") or "").strip(),
            headers_secret_refs=hdr_refs,
            allow_local_endpoint=allow_local,
            allow_redirects=allow_redir,
            session_isolation=str(data.get("session_isolation") or ISOLATION_PER_CLIENT).strip(),
            min_profile=min_prof,
            allowed_clients=allowed_clients,
            allowed_tools=allowed_tools,
            denied_tools=denied_tools,
            timeout_seconds=timeout_s,
            max_response_bytes=max_bytes,
            approved_by_owner=approved,
            notes=str(data.get("notes") or ""),
            policy_version=policy_version,
            restrict_clients=restrict_clients or bool(allowed_clients),
            denied_clients=denied_clients,
            restrict_tools=restrict_tools or bool(allowed_tools),
            client_tool_policies=ctp,
            policy_corrupt=False,
        )


@dataclass(frozen=True)
class UpstreamToolEntry:
    namespaced_name: str
    server_id: str
    raw_name: str
    description: str
    input_schema: dict[str, Any]
    descriptions: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class GatewayServerStatus:
    server_id: str
    name: str
    transport: str
    health: str  # stopped | healthy | degraded | error
    tool_count: int
    capabilities: tuple[str, ...] = ()
    last_error: str = ""
    logs: tuple[str, ...] = ()
    protocol_version: str = ""
    server_name: str = ""
    server_version: str = ""
    tools_supported: bool = True
    list_changed_supported: bool = False


@dataclass(frozen=True)
class ImportPreviewItem:
    profile: UpstreamServerProfile
    inline_secrets: dict[str, str]
    warnings: tuple[str, ...]
    inline_headers: dict[str, str] = field(default_factory=dict)
    bearer_token: str | None = None


def loads_json_rejecting_duplicates(raw_text: str) -> Any:
    """Parse JSON while failing closed if any object contains duplicate keys."""

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON key: {k!r}")
            obj[k] = v
        return obj

    return json.loads(raw_text, object_pairs_hook=_no_dups)
