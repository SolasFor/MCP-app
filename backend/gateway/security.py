"""Security guards for MCP Gateway: namespaces, SSRF, loop prevention, header isolation."""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Iterable, Mapping
from urllib.parse import parse_qsl, unquote, urlsplit

if TYPE_CHECKING:
    from backend.gateway.models import UpstreamServerProfile

GATEWAY_HOP_HEADER = "X-MCP-Gateway-Hop"
GATEWAY_ID_HEADER = "X-MCP-Gateway-Id"
MAX_GATEWAY_HOPS = 2

_METADATA_HOSTS = frozenset({
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
})
_UNTRUSTED_LAUNCHERS = frozenset({"npx", "npx.cmd", "uvx", "pipx", "dlx", "pnpx", "bunx"})
_SECRET_NAME_HINTS = ("TOKEN", "SECRET", "KEY", "PASSWORD", "AUTH", "CREDENTIAL", "COOKIE")


def make_namespaced_tool(server_id: str, raw_name: str, taken: set[str] | Iterable[str] = ()) -> str:
    """Create a deterministic, <=64-char collision-free `<server_id>__<slug>` tool name."""
    sid = re.sub(r"[^a-z0-9_-]+", "_", (server_id or "srv").lower()).strip("_-") or "srv"
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", (raw_name or "tool").strip()).strip("_.") or "tool"
    candidate = f"{sid}__{slug}"
    used = set(taken)
    if len(candidate) <= 64 and candidate not in used:
        return candidate
    digest = hashlib.sha256(f"{server_id}:{raw_name}".encode("utf-8")).hexdigest()[:6]
    max_slug = max(4, 64 - len(sid) - 2 - 7)
    trimmed = f"{sid}__{slug[:max_slug]}_{digest}"
    if trimmed not in used:
        return trimmed
    for idx in range(2, 100):
        suffix = f"_{digest}{idx}"
        alt = f"{sid}__{slug[: max(4, 64 - len(sid) - 2 - len(suffix))]}{suffix}"
        if alt not in used:
            return alt
    raise ValueError("Unable to allocate unique namespaced tool name")


def validate_upstream_url(
    raw_url: str,
    *,
    allow_local_endpoint: bool = False,
    self_urls: Iterable[str] = (),
) -> str:
    """Validate an upstream HTTP/SSE endpoint against SSRF, cloud metadata, and self-loop URLs."""
    url = (raw_url or "").strip()
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("Upstream URL must use http:// or https:// with a valid hostname.")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Credentials must not be embedded inside upstream URLs.")
    host = parts.hostname.lower().strip("[]")
    if host in _METADATA_HOSTS:
        raise ValueError(f"Blocked cloud metadata host in upstream URL: {host}")

    # Check IP literals against link-local/metadata and optional local loopback/private policy.
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError(f"Blocked unsafe IP address range: {host}")
        if (ip.is_loopback or ip.is_private) and not allow_local_endpoint:
            raise ValueError(
                f"Private/loopback upstream IP {host} requires explicit allow_local_endpoint=True."
            )
    elif host in ("localhost", "host.docker.internal") and not allow_local_endpoint:
        raise ValueError(
            f"Local upstream host {host} requires explicit allow_local_endpoint=True."
        )

    if parts.scheme == "http" and not _is_loopback_host(host, ip):
        raise ValueError("Remote non-loopback upstream MCP servers must use HTTPS.")

    norm_self = {u.strip().rstrip("/").lower() for u in self_urls if u}
    if url.rstrip("/").lower() in norm_self:
        raise ValueError("Gateway self-recursion blocked: upstream URL points to this MCP-app server.")
    return url


def _is_loopback_host(host: str, ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> bool:
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    return ip is not None and ip.is_loopback


def check_loop_headers(headers: Mapping[str, str], instance_id: str) -> str | None:
    """Inspect inbound HTTP headers for gateway loop ID or excessive hops. Returns error reason or None."""
    lower = {k.lower(): v for k, v in headers.items()}
    seen_ids = [item.strip() for item in lower.get(GATEWAY_ID_HEADER.lower(), "").split(",") if item.strip()]
    if instance_id and instance_id in seen_ids:
        return "Gateway routing loop detected (instance ID already in chain)."
    raw_hop = lower.get(GATEWAY_HOP_HEADER.lower(), "0").strip()
    try:
        hops = int(raw_hop)
    except ValueError:
        return "Invalid X-MCP-Gateway-Hop header."
    if hops >= MAX_GATEWAY_HOPS:
        return f"Gateway hop limit exceeded ({hops} >= {MAX_GATEWAY_HOPS})."
    return None


def strip_downstream_auth_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Never forward downstream client Authorization or cookies upstream."""
    blocked = {"authorization", "cookie", "x-api-key", "proxy-authorization"}
    return {k: v for k, v in headers.items() if k.lower() not in blocked}


def sanitize_tool_description(text: str | None, max_len: int = 1024) -> str:
    """Strip control characters and bound untrusted upstream tool descriptions."""
    raw = (text or "").replace("\r", " ").replace("\n", " ")
    cleaned = "".join(ch for ch in raw if ch >= " ")
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1] + "…"
    return cleaned


def detect_untrusted_launcher(command: str, args: Iterable[str]) -> bool:
    """Detect package-runner or remote-fetch launchers so imports require explicit owner confirmation."""
    exe = Path((command or "").strip()).name.lower()
    if exe in _UNTRUSTED_LAUNCHERS:
        return True
    arg_list = [str(a).lower() for a in args]
    if exe in ("powershell", "powershell.exe", "pwsh", "cmd", "cmd.exe", "bash", "sh"):
        joined = " ".join(arg_list)
        if any(marker in joined for marker in ("iex", "invoke-webrequest", "curl ", "wget ", "-enc", "npx ")):
            return True
    return False


def looks_like_secret_env_name(name: str) -> bool:
    upper = (name or "").upper()
    return any(hint in upper for hint in _SECRET_NAME_HINTS)


DEDUP_DISTINCT = "distinct"
DEDUP_EXACT = "exact_duplicate"
DEDUP_ID_CONFLICT = "id_conflict"
DEDUP_POTENTIAL = "potential_duplicate"


@dataclass(frozen=True)
class DeduplicationResult:
    """Safe, secret-free server identity and conflict classification."""

    kind: str  # distinct | exact_duplicate | id_conflict | potential_duplicate
    matched_server_id: str | None = None
    reason: str = ""
    fingerprint: str = ""


def _parse_http_authority(netloc: str, scheme: str) -> tuple[str, int | str | None, bool]:
    """Parse HTTP/HTTPS authority strictly; never coerce malformed ports to defaults."""
    raw_netloc = (netloc or "").strip()
    if not raw_netloc or "@" in raw_netloc:
        return ("", "invalid_authority", False)
    default_port: int | None = 443 if scheme == "https" else (80 if scheme == "http" else None)
    host = ""
    port: int | str | None = default_port
    if raw_netloc.startswith("["):
        end_idx = raw_netloc.find("]")
        if end_idx <= 1:
            return ("", "invalid_ipv6", False)
        host = raw_netloc[1:end_idx].lower()
        rest = raw_netloc[end_idx + 1 :]
        if rest:
            if not rest.startswith(":"):
                return (host, "invalid_authority", False)
            port_str = rest[1:]
            if not (port_str.isascii() and port_str.isdigit()):
                return (host, f"invalid_port:{port_str[:16]}", False)
            port_num = int(port_str)
            if not (1 <= port_num <= 65535):
                return (host, f"invalid_port:{port_num}", False)
            port = port_num
    else:
        if raw_netloc.count(":") > 1:
            return ("", "invalid_ipv6", False)
        if ":" in raw_netloc:
            host_part, port_str = raw_netloc.split(":", 1)
            host = host_part.lower()
            if not (port_str.isascii() and port_str.isdigit()):
                return (host, f"invalid_port:{port_str[:16]}", False)
            port_num = int(port_str)
            if not (1 <= port_num <= 65535):
                return (host, f"invalid_port:{port_num}", False)
            port = port_num
        else:
            host = raw_netloc.lower()
    valid = bool(host) and scheme in ("http", "https") and isinstance(port, int)
    return (host, port, valid)


def canonicalize_http_endpoint(url: str) -> tuple[str, str, int | str | None, str, str, bool]:
    """Canonicalize guaranteed-equivalent HTTP/SSE parts while keeping raw path & raw query exact."""
    raw = (url or "").strip()
    if not raw:
        return ("", "", None, "", "", False)
    raw_no_frag = raw.split("#", 1)[0]
    parts = urlsplit(raw_no_frag)
    scheme = parts.scheme.lower()
    host, port, valid_origin = _parse_http_authority(parts.netloc, scheme)
    # RFC 9110 section 4.2.3: empty path for http(s) origin-form is equivalent to '/'.
    raw_path = parts.path if parts.path else ("/" if valid_origin else "")
    has_bare_qmark = "?" in raw_no_frag and parts.query == ""
    raw_query = "?" if has_bare_qmark else parts.query
    return (scheme, host, port, raw_path, raw_query, valid_origin)


def _is_ambiguous_http_match(url_a: str, url_b: str) -> bool:
    """Return True when two valid HTTP URLs differ only by ambiguous slash/query-order/encoding."""
    raw_a = (url_a or "").strip().split("#", 1)[0]
    raw_b = (url_b or "").strip().split("#", 1)[0]
    if not raw_a or not raw_b:
        return False
    pa = urlsplit(raw_a)
    pb = urlsplit(raw_b)
    sa, sb = pa.scheme.lower(), pb.scheme.lower()
    ha, port_a, ok_a = _parse_http_authority(pa.netloc, sa)
    hb, port_b, ok_b = _parse_http_authority(pb.netloc, sb)
    if not (ok_a and ok_b):
        return False
    if (sa, ha, port_a) != (sb, hb, port_b):
        return False
    path_a = unquote(pa.path).rstrip("/") or "/"
    path_b = unquote(pb.path).rstrip("/") or "/"
    if path_a != path_b:
        return False
    q_a = tuple(sorted(parse_qsl(pa.query, keep_blank_values=True)))
    q_b = tuple(sorted(parse_qsl(pb.query, keep_blank_values=True)))
    return q_a == q_b


def canonicalize_stdio_executable(command: str) -> str:
    """Normalize STDIO command name/path without stripping meaningful subpaths."""
    cmd = (command or "").strip()
    if not cmd:
        return ""
    if any(sep in cmd for sep in ("/", "\\")) or (len(cmd) >= 2 and cmd[1] == ":"):
        norm = os.path.normcase(os.path.normpath(cmd))
        if os.name == "nt" and norm.endswith(".exe"):
            norm = norm[:-4]
        return norm
    lower = cmd.lower()
    if os.name == "nt" and lower.endswith(".exe"):
        lower = lower[:-4]
    return lower


def canonicalize_stdio_cwd(cwd: str) -> str:
    clean = (cwd or "").strip()
    if not clean:
        return ""
    return os.path.normcase(os.path.normpath(clean))


def canonicalize_stdio_target(
    command: str,
    args: Iterable[str],
    cwd: str = "",
) -> tuple[str, tuple[str, ...], str]:
    """Canonicalize STDIO executable, exact case-sensitive arguments, and working directory."""
    return (
        canonicalize_stdio_executable(command),
        tuple(str(a) for a in args),
        canonicalize_stdio_cwd(cwd),
    )


def _auth_identity_summary(
    profile: "UpstreamServerProfile",
    *,
    has_bearer: bool = False,
    header_keys: Iterable[str] = (),
) -> tuple[str, tuple[str, ...], tuple[str, ...], bool]:
    hdrs = tuple(sorted({str(k).strip().lower() for k in (*profile.headers_secret_refs.keys(), *header_keys) if str(k).strip()}))
    refs: list[str] = []
    if profile.auth_secret_ref:
        refs.append(profile.auth_secret_ref)
    for k in sorted(profile.headers_secret_refs):
        refs.append(f"{k.lower()}={profile.headers_secret_refs[k]}")
    has_inline = bool(has_bearer or header_keys)
    return (profile.auth_mode, hdrs, tuple(refs), has_inline)


def _env_identity_summary(
    profile: "UpstreamServerProfile",
    *,
    extra_secret_keys: Iterable[str] = (),
) -> tuple[tuple[tuple[str, str], ...], tuple[str, ...], tuple[str, ...], bool]:
    plain = tuple(sorted((str(k), str(v)) for k, v in profile.env.items()))
    sec_keys = tuple(sorted({str(k) for k in (*profile.env_secret_refs.keys(), *extra_secret_keys) if str(k)}))
    sec_refs = tuple(sorted(f"{k}={v}" for k, v in profile.env_secret_refs.items()))
    has_inline = bool(tuple(extra_secret_keys))
    return (plain, sec_keys, sec_refs, has_inline)


def compute_safe_server_fingerprint(
    profile: "UpstreamServerProfile",
    *,
    cand_secret_env_keys: Iterable[str] = (),
    cand_has_bearer: bool = False,
    cand_header_keys: Iterable[str] = (),
) -> str:
    """Compute a non-reversible, secret-free canonical fingerprint of server configuration."""
    if profile.transport == "stdio":
        exe, args, cwd = canonicalize_stdio_target(profile.command, profile.args, profile.cwd)
        plain_env, sec_keys, _env_refs, _inl = _env_identity_summary(profile, extra_secret_keys=cand_secret_env_keys)
        material = f"stdio|{exe}|{args!r}|{cwd}|{plain_env!r}|{sec_keys!r}"
    else:
        ep = canonicalize_http_endpoint(profile.url)
        auth_mode, hdrs, _auth_refs, _inl = _auth_identity_summary(
            profile, has_bearer=cand_has_bearer, header_keys=cand_header_keys
        )
        material = f"{profile.transport}|{ep!r}|{auth_mode}|{hdrs!r}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def _credentials_verified_identical(
    cand_refs: tuple[str, ...],
    cand_inline: bool,
    cur_refs: tuple[str, ...],
    cur_inline: bool,
    *,
    cand_tag: str = "",
    cur_tag: str = "",
) -> bool:
    if not cand_refs and not cand_inline and not cur_refs and not cur_inline:
        return True
    if cand_refs and cur_refs and not cand_inline and not cur_inline:
        return cand_refs == cur_refs
    if cand_inline and cur_inline and cand_tag and cur_tag:
        return cand_tag == cur_tag
    return False


def classify_server_dedup(
    candidate: "UpstreamServerProfile",
    existing: Iterable["UpstreamServerProfile"],
    *,
    cand_secret_env_keys: Iterable[str] = (),
    cand_has_bearer: bool = False,
    cand_header_keys: Iterable[str] = (),
    cand_ephemeral_secret_tag: str = "",
    existing_ephemeral_tags: Mapping[str, str] | None = None,
) -> DeduplicationResult:
    """Classify candidate server against existing profiles without reading or exposing SecretStore values."""
    existing_list = list(existing)
    fp = compute_safe_server_fingerprint(
        candidate,
        cand_secret_env_keys=cand_secret_env_keys,
        cand_has_bearer=cand_has_bearer,
        cand_header_keys=cand_header_keys,
    )
    cand_is_stdio = candidate.transport == "stdio"
    cand_http = canonicalize_http_endpoint(candidate.url) if not cand_is_stdio else None
    cand_stdio = canonicalize_stdio_target(candidate.command, candidate.args, candidate.cwd) if cand_is_stdio else None
    cand_plain_env, cand_sec_env_keys, cand_env_refs, cand_inl_env = _env_identity_summary(
        candidate, extra_secret_keys=cand_secret_env_keys
    )
    cand_auth_mode, cand_hdr_keys, cand_auth_refs, cand_inl_auth = _auth_identity_summary(
        candidate, has_bearer=cand_has_bearer, header_keys=cand_header_keys
    )

    def _same_config(cur: "UpstreamServerProfile") -> tuple[bool, bool, str]:
        """Return (exact_match, potential_match, reason)."""
        cur_tag = (existing_ephemeral_tags or {}).get(cur.server_id, "")
        if cand_is_stdio and cur.transport == "stdio":
            cur_stdio = canonicalize_stdio_target(cur.command, cur.args, cur.cwd)
            if cand_stdio != cur_stdio or not cand_stdio or not cand_stdio[0]:
                return False, False, ""
            cur_plain_env, cur_sec_env_keys, cur_env_refs, cur_inl_env = _env_identity_summary(cur)
            if cand_plain_env != cur_plain_env or cand_sec_env_keys != cur_sec_env_keys:
                return False, True, "Same STDIO command, args, and cwd with different environment configuration."
            if _credentials_verified_identical(
                cand_env_refs,
                cand_inl_env,
                cur_env_refs,
                cur_inl_env,
                cand_tag=cand_ephemeral_secret_tag,
                cur_tag=cur_tag,
            ):
                return True, False, "Exact STDIO target and configuration match."
            return False, True, "Same STDIO command, args, cwd, and secret keys (secret values are isolated)."

        if not cand_is_stdio and cur.transport != "stdio":
            cur_http = canonicalize_http_endpoint(cur.url)
            if not cand_http or not cand_http[5] or not cur_http[5]:
                return False, False, ""
            if cand_http != cur_http:
                if _is_ambiguous_http_match(candidate.url, cur.url):
                    return (
                        False,
                        True,
                        "Similar HTTP endpoint differing only by trailing slash, query ordering, or encoding.",
                    )
                return False, False, ""
            if candidate.transport != cur.transport:
                return False, True, "Same HTTP endpoint with different transport."
            cur_auth_mode, cur_hdr_keys, cur_auth_refs, cur_inl_auth = _auth_identity_summary(cur)
            if cand_auth_mode != cur_auth_mode or cand_hdr_keys != cur_hdr_keys:
                return False, True, "Same HTTP endpoint with different authorization context."
            if _credentials_verified_identical(
                cand_auth_refs,
                cand_inl_auth,
                cur_auth_refs,
                cur_inl_auth,
                cand_tag=cand_ephemeral_secret_tag,
                cur_tag=cur_tag,
            ):
                return True, False, "Exact HTTP endpoint and authorization context match."
            return False, True, "Same HTTP endpoint and auth mode (credentials are isolated)."
        return False, False, ""

    # 1. Server ID match has highest priority (exact duplicate vs ID conflict)
    for cur in existing_list:
        if cur.server_id == candidate.server_id:
            exact, potential, reason = _same_config(cur)
            if exact:
                return DeduplicationResult(
                    kind=DEDUP_EXACT,
                    matched_server_id=cur.server_id,
                    reason=reason,
                    fingerprint=fp,
                )
            return DeduplicationResult(
                kind=DEDUP_ID_CONFLICT,
                matched_server_id=cur.server_id,
                reason=reason or f"Server ID `{cur.server_id}` already exists with a different configuration.",
                fingerprint=fp,
            )

    # 2. Target-level exact match under a different ID
    for cur in existing_list:
        exact, _potential, reason = _same_config(cur)
        if exact:
            return DeduplicationResult(
                kind=DEDUP_EXACT,
                matched_server_id=cur.server_id,
                reason=reason,
                fingerprint=fp,
            )

    # 3. Target-level potential match (same endpoint/command, differing transport/auth/env/isolated secrets)
    for cur in existing_list:
        _exact, potential, reason = _same_config(cur)
        if potential:
            return DeduplicationResult(
                kind=DEDUP_POTENTIAL,
                matched_server_id=cur.server_id,
                reason=reason,
                fingerprint=fp,
            )

    return DeduplicationResult(kind=DEDUP_DISTINCT, matched_server_id=None, reason="", fingerprint=fp)


def allocate_unique_server_id(base_id: str, taken_ids: Iterable[str]) -> str:
    """Derive a collision-free valid server_id (<= 32 chars) from `base_id`."""
    from backend.gateway.models import SERVER_ID_RE, normalize_server_id

    taken = {str(s or "").strip().lower() for s in taken_ids if str(s or "").strip()}
    clean = normalize_server_id(base_id)
    if clean not in taken and SERVER_ID_RE.fullmatch(clean):
        return clean
    for idx in range(2, 1000):
        suffix = f"_{idx}"
        stem = clean[: max(1, 32 - len(suffix))].rstrip("_-") or "s"
        cand = f"{stem}{suffix}"
        if cand not in taken and SERVER_ID_RE.fullmatch(cand):
            return cand
    raise ValueError("Unable to allocate unique server_id")
