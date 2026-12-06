"""Unified read-only Security Center evaluator backed by real policy & registry primitives."""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app.core.redaction import SecretRedactor
from backend.desktop.models import (
    DesktopPolicy,
    DesktopPolicyStore,
    desktop_tool_permissions,
    effective_desktop_access,
)
from backend.extensions.manager import ExtensionManager
from backend.extensions.models import InstalledExtension
from backend.gateway.models import (
    SERVER_ID_RE,
    UpstreamServerProfile,
    loads_json_rejecting_duplicates,
    normalize_server_id,
)
from backend.oauth_execution import PROFILE_FULL, PROFILE_SAFE, ExecutionApprovals
from backend.oauth_store import OAuthStore, canonical_oauth_urls
from backend.remote.models import DeviceProfile
from backend.security_audit import SecurityAuditStore, sanitize_audit_text
from backend.servers.models import ServerProfile
from backend.tool_registry import (
    BASIC_TOOLS,
    DEFAULT_REGISTRY,
    DESKTOP_CONTROL_TOOLS,
    DESKTOP_VIEW_TOOLS,
    EXEC_MANAGED,
    EXEC_SSH,
    EXEC_WINDOWS,
    EXTENSION_TOOLS,
    GIT_TOOLS,
    REMOTE_TOOLS,
    SERVER_TOOLS,
    TASK_TOOLS,
    WORKSPACE_TOOLS,
    ToolRegistry,
    ToolSpec,
)
from backend.workspaces.models import WorkspaceProfile

_PROFILE_RANK = {"safe": 0, "allowlist": 1, "full": 2}
_MAX_RESOURCE_IDS = 20


@dataclass(frozen=True)
class _EvalPrincipal:
    client_id: str
    scopes: tuple[str, ...]


class _ReadOnlyDesktopView:
    """Adapter exposing ``load()`` without touching disk during ToolRegistry evaluation."""

    def __init__(self, policy: DesktopPolicy) -> None:
        self._policy = policy

    def load(self) -> DesktopPolicy:
        return self._policy


def _load_json_dict(path: Path | None, *, max_bytes: int = 2 * 1024 * 1024) -> tuple[dict[str, Any] | None, str]:
    if path is None or not path.is_file():
        return None, ""
    try:
        if path.stat().st_size > max_bytes:
            return None, f"{path.name}: file exceeds size limit"
        raw = path.read_text(encoding="utf-8-sig")
        if not raw.strip():
            return None, f"{path.name}: empty configuration file"
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return None, f"{path.name}: invalid JSON root"
        return parsed, ""
    except (OSError, ValueError) as exc:
        return None, f"{path.name}: {type(exc).__name__}"


def _read_workspaces_ro(path: Path | None) -> tuple[list[WorkspaceProfile], str]:
    parsed, err = _load_json_dict(path)
    if err:
        return [], err
    if parsed is None:
        return [], ""
    ws_map = parsed.get("workspaces") if "workspaces" in parsed else parsed
    if not isinstance(ws_map, dict):
        return [], "workspaces.json: invalid workspaces map"
    items: list[WorkspaceProfile] = []
    for wid, entry in ws_map.items():
        if not isinstance(wid, str) or not isinstance(entry, dict):
            return [], "workspaces.json: invalid workspace entry"
        try:
            items.append(WorkspaceProfile.from_dict(wid, entry))
        except ValueError as exc:
            return [], f"workspaces.json: {exc}"
    return items, ""


def _read_servers_ro(path: Path | None) -> tuple[list[ServerProfile], str]:
    parsed, err = _load_json_dict(path)
    if err:
        return [], err
    if parsed is None:
        return [], ""
    srv_map = parsed.get("servers") if "servers" in parsed else parsed
    if not isinstance(srv_map, dict):
        return [], "managed_servers.json: invalid servers map"
    items: list[ServerProfile] = []
    for name, entry in srv_map.items():
        if not isinstance(name, str) or not isinstance(entry, dict):
            return [], "managed_servers.json: invalid server entry"
        try:
            items.append(ServerProfile.from_dict(name, entry))
        except ValueError as exc:
            return [], f"managed_servers.json: {exc}"
    return items, ""


def _read_devices_ro(path: Path | None) -> tuple[list[DeviceProfile], str]:
    parsed, err = _load_json_dict(path)
    if err:
        return [], err
    if parsed is None:
        return [], ""
    devs = parsed.get("devices")
    if devs is None:
        devs = parsed
    items: list[DeviceProfile] = []
    entries = devs.values() if isinstance(devs, dict) else (devs if isinstance(devs, list) else None)
    if entries is None:
        return [], "devices.json: invalid devices container"
    for entry in entries:
        if not isinstance(entry, dict):
            return [], "devices.json: invalid device entry"
        try:
            items.append(DeviceProfile.from_dict(entry))
        except ValueError as exc:
            return [], f"devices.json: {exc}"
    return items, ""


def _read_extensions_ro(ext_dir: Path | None) -> tuple[list[InstalledExtension], str]:
    if ext_dir is None:
        return [], ""
    reg_path = ext_dir / "registry.json"
    parsed, err = _load_json_dict(reg_path)
    if err:
        return [], err
    if parsed is None:
        return [], ""
    exts = parsed.get("extensions")
    if not isinstance(exts, dict):
        return [], "registry.json: invalid extensions map"
    items: list[InstalledExtension] = []
    for rec in exts.values():
        if not isinstance(rec, dict):
            return [], "registry.json: invalid extension entry"
        try:
            items.append(InstalledExtension.from_dict(rec))
        except (ValueError, TypeError) as exc:
            return [], f"registry.json: {exc}"
    return items, ""


def _read_gateway_ro(path: Path | None) -> tuple[list[UpstreamServerProfile], str]:
    if path is None or not path.exists():
        return [], ""
    try:
        parsed = loads_json_rejecting_duplicates(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return [], f"{path.name}: {exc}"
    if not isinstance(parsed, dict):
        return [], f"{path.name}: root object expected"
    raw_ver = parsed.get("version")
    if raw_ver is not None and (isinstance(raw_ver, bool) or raw_ver not in (1, 2)):
        return [], "gateway/servers.json: unsupported version"
    items_raw = parsed.get("servers")
    if items_raw is not None and not isinstance(items_raw, dict):
        return [], "gateway/servers.json: invalid servers map"
    if not isinstance(items_raw, dict):
        return [], ""
    items: list[UpstreamServerProfile] = []
    corrupt_found = False
    norm_groups: dict[str, list[str]] = {}
    for raw_k in items_raw:
        key_s = str(raw_k)
        norm_groups.setdefault(normalize_server_id(key_s), []).append(key_s)
    for sid, entry in items_raw.items():
        if not isinstance(sid, str) or not SERVER_ID_RE.fullmatch(sid):
            corrupt_found = True
            continue
        if len(norm_groups.get(normalize_server_id(sid), ())) > 1:
            corrupt_found = True
            continue
        if not isinstance(entry, dict):
            corrupt_found = True
            continue
        inner_id = entry.get("server_id")
        if "server_id" in entry and inner_id is not None and (not isinstance(inner_id, str) or inner_id != sid):
            corrupt_found = True
            continue
        prof = UpstreamServerProfile.from_dict({**entry, "server_id": sid}, strict_storage=True)
        if prof.policy_corrupt:
            corrupt_found = True
            items.append(prof)
        elif not prof.validate():
            items.append(prof)
        else:
            corrupt_found = True
    if corrupt_found:
        return items, "gateway/servers.json: corrupt server policy"
    return items, ""


def _eval_workspaces_for_client(
    workspaces: list[WorkspaceProfile],
    client_id: str,
    eff_profile: str,
    err: str,
) -> dict[str, Any]:
    accessible: list[str] = []
    deny_default = 0
    for ws in workspaces:
        if not ws.allow_oauth_clients:
            deny_default += 1
            continue
        if (
            eff_profile != PROFILE_SAFE
            and ws.enabled
            and _PROFILE_RANK.get(eff_profile, 0) >= _PROFILE_RANK.get(ws.min_profile, 1)
            and (not ws.allowed_clients or client_id in ws.allowed_clients)
            and ws.permissions_for(client_id).read
        ):
            accessible.append(ws.workspace_id)
    return {
        "total": len(workspaces),
        "accessible": len(accessible),
        "deny_by_default_count": deny_default,
        "accessible_ids": accessible[:_MAX_RESOURCE_IDS],
        "corrupt": bool(err),
        "error": err,
    }


def _ws_allows_linked_server(ws: WorkspaceProfile, client_id: str, eff_profile: str) -> bool:
    return (
        ws.enabled
        and ws.allow_oauth_clients
        and _PROFILE_RANK.get(eff_profile, 0) >= _PROFILE_RANK.get(ws.min_profile, 1)
        and (not ws.allowed_clients or client_id in ws.allowed_clients)
        and ws.permissions_for(client_id).read
    )


def _server_visible_to_client(
    srv: ServerProfile,
    linked: list[WorkspaceProfile],
    client_id: str,
    eff_profile: str,
) -> bool:
    base_ok = (
        eff_profile != PROFILE_SAFE
        and srv.enabled
        and _PROFILE_RANK.get(eff_profile, 0) >= _PROFILE_RANK.get(srv.min_profile, 2)
        and (not srv.allowed_clients or client_id in srv.allowed_clients)
    )
    if not base_ok:
        return False
    return not linked or any(_ws_allows_linked_server(ws, client_id, eff_profile) for ws in linked)


def _eval_servers_for_client(
    servers: list[ServerProfile],
    workspaces: list[WorkspaceProfile],
    client_id: str,
    eff_profile: str,
    err: str,
) -> dict[str, Any]:
    ws_by_server: dict[str, list[WorkspaceProfile]] = {}
    for ws in workspaces:
        for sname in ws.linked_servers:
            ws_by_server.setdefault(sname, []).append(ws)
    accessible: list[str] = []
    scoped_blocked = 0
    for srv in servers:
        linked = ws_by_server.get(srv.name, [])
        if srv.workspace_scoped and not linked:
            scoped_blocked += 1
        elif _server_visible_to_client(srv, linked, client_id, eff_profile):
            accessible.append(srv.name)
    return {
        "total": len(servers),
        "accessible": len(accessible),
        "workspace_scoped_unlinked": scoped_blocked,
        "accessible_ids": accessible[:_MAX_RESOURCE_IDS],
        "corrupt": bool(err),
        "error": err,
    }


def _eval_devices_for_client(
    devices: list[DeviceProfile],
    client_id: str,
    eff_profile: str,
    err: str,
) -> dict[str, Any]:
    accessible: list[str] = []
    deny_default = 0
    for dev in devices:
        if not dev.allow_oauth_clients:
            deny_default += 1
            continue
        if (
            eff_profile != PROFILE_SAFE
            and dev.enabled
            and _PROFILE_RANK.get(eff_profile, 0) >= _PROFILE_RANK.get(dev.min_profile, 1)
            and (not dev.allowed_clients or client_id in dev.allowed_clients)
        ):
            accessible.append(dev.device_id)
    return {
        "total": len(devices),
        "accessible": len(accessible),
        "deny_by_default_count": deny_default,
        "accessible_ids": accessible[:_MAX_RESOURCE_IDS],
        "corrupt": bool(err),
        "error": err,
    }


def _eval_extensions_for_client(
    extensions: list[InstalledExtension],
    client_id: str,
    eff_profile: str,
    err: str,
) -> dict[str, Any]:
    accessible: list[str] = []
    for ext in extensions:
        allowed, _reason = ExtensionManager.is_client_allowed(
            ext, client_id, eff_profile, require_enabled=True
        )
        if not allowed:
            continue
        if ext.manifest.tools and not any(
            ExtensionManager.is_tool_allowed(ext, t, client_id, eff_profile)[0]
            for t in ext.manifest.tools
        ):
            continue
        accessible.append(ext.manifest.id)
    return {
        "total": len(extensions),
        "accessible": len(accessible),
        "accessible_ids": accessible[:_MAX_RESOURCE_IDS],
        "corrupt": bool(err),
        "error": err,
    }


def _eval_gateway_for_client(
    profiles: list[UpstreamServerProfile],
    client_id: str,
    eff_profile: str,
    *,
    online: bool,
    err: str,
) -> dict[str, Any]:
    accessible: list[str] = []
    for prof in profiles:
        if (
            not prof.policy_corrupt
            and prof.enabled
            and prof.approved_by_owner
            and _PROFILE_RANK.get(eff_profile, 0) >= _PROFILE_RANK.get(prof.min_profile, 1)
            and prof.is_client_allowed(client_id)
        ):
            global_locked_all = bool(
                prof.restrict_tools
                and (not prof.allowed_tools or all(t in prof.denied_tools for t in prof.allowed_tools))
            )
            cpol = prof.client_tool_policies.get(client_id)
            client_locked_all = bool(
                cpol is not None
                and cpol.restrict_tools
                and (not cpol.allowed_tools or all(t in cpol.denied_tools for t in cpol.allowed_tools))
            )
            if not global_locked_all and not client_locked_all:
                accessible.append(prof.server_id)
    return {
        "total": len(profiles),
        "accessible": len(accessible),
        "accessible_ids": accessible[:_MAX_RESOURCE_IDS],
        "catalog_online": bool(online),
        "corrupt": bool(err),
        "error": err,
    }


def _desktop_denial_reasons(
    spec: ToolSpec,
    desktop_policy: DesktopPolicy,
    desktop_view: bool,
    desktop_control: bool,
) -> list[str]:
    if spec.category != "desktop":
        return []
    if not desktop_policy.enabled:
        return ["desktop_disabled"]
    if spec.name in DESKTOP_VIEW_TOOLS and not desktop_view:
        return ["desktop_view_denied"]
    if spec.name in DESKTOP_CONTROL_TOOLS and not desktop_control:
        return ["desktop_control_denied"]
    return []


def _policy_denial_reasons(spec: ToolSpec, tool_policy: dict[str, tuple[str, ...]]) -> list[str]:
    denied = set(tool_policy.get("denied_tools", ()))
    only = set(tool_policy.get("allowed_tools_only", ()))
    if "*" in denied:
        return ["tool_policy_wildcard_deny"]
    if spec.name in denied:
        return ["client_denied_tool"]
    if only and spec.name not in only:
        return ["not_in_allowed_tools_only"]
    return []


def _tool_denial_reasons(
    spec: ToolSpec,
    *,
    emergency_stopped: bool,
    approved: bool,
    has_active_token: bool,
    has_mcp_read: bool,
    resource_mismatch: bool,
    eff_profile: str,
    tool_policy: dict[str, tuple[str, ...]],
    desktop_policy: DesktopPolicy,
    desktop_view: bool,
    desktop_control: bool,
) -> list[str]:
    if spec.name in BASIC_TOOLS:
        return []
    reasons: list[str] = []
    checks = (
        (emergency_stopped, "emergency_stop_active"),
        (not approved, "client_unapproved"),
        (resource_mismatch, "oauth_resource_mismatch"),
        (has_active_token and not has_mcp_read, "missing_mcp_read_scope"),
        (_PROFILE_RANK.get(eff_profile, 0) < _PROFILE_RANK.get(spec.min_profile, 99), f"requires_profile:{spec.min_profile}"),
    )
    reasons.extend(msg for flag, msg in checks if flag)
    reasons.extend(_desktop_denial_reasons(spec, desktop_policy, desktop_view, desktop_control))
    reasons.extend(_policy_denial_reasons(spec, tool_policy))
    return reasons


def _ssh_condition_reason(
    eff_profile: str,
    eff_policy: dict[str, Any],
    temp_grants: list[dict[str, Any]],
) -> str:
    if eff_profile == PROFILE_FULL:
        return "requires_trusted_host_key"
    has_hosts = bool(eff_policy.get("hosts")) or any(g.get("ssh_hosts") for g in temp_grants)
    if not has_hosts or not eff_policy.get("ssh_commands"):
        return "ssh_allowlist_incomplete"
    return "allowlist_exact_rules"


def _win_condition_reason(
    eff_profile: str,
    eff_policy: dict[str, Any],
    temp_grants: list[dict[str, Any]],
) -> str | None:
    if eff_profile == PROFILE_FULL:
        return None
    has_win = bool(eff_policy.get("windows")) or any(g.get("windows_commands") for g in temp_grants)
    return "allowlist_exact_rules" if has_win else "windows_allowlist_empty"


def _resource_tool_condition_reason(spec: ToolSpec, resource_access: dict[str, dict[str, Any]]) -> str | None:
    if spec.name in (WORKSPACE_TOOLS | GIT_TOOLS):
        ws = resource_access["workspaces"]
        return "no_accessible_workspaces" if ws["accessible"] == 0 else "per_workspace_acl"
    for tool_set, key, empty_msg, ok_msg in (
        (SERVER_TOOLS, "servers", "no_accessible_servers", "per_server_acl"),
        (REMOTE_TOOLS, "devices", "no_accessible_devices", "per_device_acl"),
        (EXTENSION_TOOLS, "extensions", "no_accessible_extensions", "per_extension_acl"),
    ):
        if spec.name in tool_set:
            return empty_msg if resource_access[key]["accessible"] == 0 else ok_msg
    return None


def _extra_tool_condition_reason(
    spec: ToolSpec,
    *,
    eff_profile: str,
    eff_policy: dict[str, Any],
    temp_grants: list[dict[str, Any]],
    desktop_policy: DesktopPolicy,
    resource_access: dict[str, dict[str, Any]],
) -> str | None:
    handlers: dict[str, str] = {EXEC_MANAGED: "per_resource_acl"}
    if spec.name in handlers:
        return handlers[spec.name]
    if spec.name == EXEC_WINDOWS:
        return _win_condition_reason(eff_profile, eff_policy, temp_grants)
    if spec.name == EXEC_SSH:
        return _ssh_condition_reason(eff_profile, eff_policy, temp_grants)
    if spec.name in TASK_TOOLS:
        return "rechecked_before_dispatch"
    if spec.category == "desktop" and desktop_policy.allowed_apps:
        return "desktop_app_allowlist"
    return _resource_tool_condition_reason(spec, resource_access)


def _tool_condition_reasons(
    spec: ToolSpec,
    *,
    has_active_token: bool,
    eff_profile: str,
    eff_policy: dict[str, Any],
    temp_grants: list[dict[str, Any]],
    desktop_policy: DesktopPolicy,
    resource_access: dict[str, dict[str, Any]],
) -> list[str]:
    if spec.name in BASIC_TOOLS:
        return []
    conds: list[str] = []
    if not has_active_token:
        conds.append("no_active_access_token")
    if eff_policy.get("corrupt"):
        conds.append("client_allowlist_corrupt")
    extra = _extra_tool_condition_reason(
        spec,
        eff_profile=eff_profile,
        eff_policy=eff_policy,
        temp_grants=temp_grants,
        desktop_policy=desktop_policy,
        resource_access=resource_access,
    )
    if extra:
        conds.append(extra)
    return conds


class SecurityCenterService:
    """Assembles read-only snapshots of OAuth clients, effective tools, resources, and risks."""

    def __init__(
        self,
        *,
        oauth_store_path: Path,
        oauth_url: str,
        default_profile: str = "allowlist",
        desktop_policy_path: Path,
        workspaces_path: Path | None = None,
        servers_path: Path | None = None,
        devices_path: Path | None = None,
        extensions_dir: Path | None = None,
        gateway_path: Path | None = None,
        gateway_router: Any = None,
        session_tracker: Any = None,
        audit_store: SecurityAuditStore | None = None,
        registry: ToolRegistry = DEFAULT_REGISTRY,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self.oauth_store_path = Path(oauth_store_path)
        self.oauth_url = (oauth_url or "").strip()
        self.default_profile = default_profile if default_profile in ("safe", "allowlist", "full") else "safe"
        self.desktop_policy_path = Path(desktop_policy_path)
        self.workspaces_path = Path(workspaces_path) if workspaces_path is not None else None
        self.servers_path = Path(servers_path) if servers_path is not None else None
        self.devices_path = Path(devices_path) if devices_path is not None else None
        self.extensions_dir = Path(extensions_dir) if extensions_dir is not None else None
        self.gateway_path = Path(gateway_path) if gateway_path is not None else None
        self.gateway_router = gateway_router
        self.session_tracker = session_tracker
        self.audit_store = audit_store
        self.registry = registry
        self.redactor = redactor or SecretRedactor()

    def _open_oauth_ro(self) -> tuple[OAuthStore, ExecutionApprovals, str, str]:
        url = self.oauth_url or OAuthStore.latest_persistent_resource_url(self.oauth_store_path)
        if url:
            issuer, resource_url = canonical_oauth_urls(url)
        else:
            issuer, resource_url = "", ""
        store = OAuthStore(self.oauth_store_path, issuer, resource_url, read_only=True)
        approvals = ExecutionApprovals(store, default_profile=self.default_profile, read_only=True)
        return store, approvals, issuer, resource_url

    def _load_resources_ro(self) -> tuple[dict[str, Any], dict[str, str]]:
        workspaces, ws_err = _read_workspaces_ro(self.workspaces_path)
        servers, srv_err = _read_servers_ro(self.servers_path)
        devices, dev_err = _read_devices_ro(self.devices_path)
        extensions, ext_err = _read_extensions_ro(self.extensions_dir)
        gateway_profs, gw_err = _read_gateway_ro(self.gateway_path)
        errors: dict[str, str] = {}
        for key, err in (
            ("workspaces", ws_err),
            ("servers", srv_err),
            ("devices", dev_err),
            ("extensions", ext_err),
            ("gateway", gw_err),
        ):
            if err:
                errors[key] = err
        return {
            "workspaces": workspaces,
            "servers": servers,
            "devices": devices,
            "extensions": extensions,
            "gateway": gateway_profs,
        }, errors

    def _build_client_tools(
        self,
        *,
        cid: str,
        approved: bool,
        has_active_tok: bool,
        tok_scopes: tuple[str, ...],
        has_mcp_read: bool,
        token_summary: dict[str, Any],
        eff_profile: str,
        eff_policy: dict[str, Any],
        custom_al: dict[str, Any] | None,
        tool_policy: dict[str, tuple[str, ...]],
        temp_grants: list[dict[str, Any]],
        desktop_policy: DesktopPolicy,
        dt_view: bool,
        dt_control: bool,
        live_allowed: frozenset[str],
        potential_allowed: frozenset[str],
        resource_access: dict[str, dict[str, Any]],
        approvals: ExecutionApprovals,
        desktop_reader: _ReadOnlyDesktopView,
        emergency_stopped: bool,
        online: bool,
    ) -> list[dict[str, Any]]:
        tools_out: list[dict[str, Any]] = []
        allowlist_corrupt = bool(custom_al and custom_al.get("corrupt"))
        policy_ctx = {**eff_policy, "corrupt": allowlist_corrupt}
        for tname in sorted(self.registry._specs, key=lambda k: (self.registry._specs[k].category, k)):
            spec = self.registry._specs[tname]
            denied_flag = (has_active_tok and tname not in live_allowed) or (
                not has_active_tok and tname not in potential_allowed
            )
            if denied_flag:
                status = "denied"
                reasons = _tool_denial_reasons(
                    spec,
                    emergency_stopped=emergency_stopped,
                    approved=approved,
                    has_active_token=has_active_tok,
                    has_mcp_read=has_mcp_read,
                    resource_mismatch=bool(token_summary.get("resource_mismatch")),
                    eff_profile=eff_profile,
                    tool_policy=tool_policy,
                    desktop_policy=desktop_policy,
                    desktop_view=dt_view,
                    desktop_control=dt_control,
                )
            else:
                reasons = _tool_condition_reasons(
                    spec,
                    has_active_token=has_active_tok,
                    eff_profile=eff_profile,
                    eff_policy=policy_ctx,
                    temp_grants=temp_grants,
                    desktop_policy=desktop_policy,
                    resource_access=resource_access,
                )
                status = "conditional" if reasons else "allowed"
            tools_out.append({
                "name": tname,
                "description": spec.description,
                "category": spec.category,
                "min_profile": spec.min_profile,
                "status": status,
                "reasons": reasons,
                "is_gateway": False,
            })
        tools_out.extend(
            self._build_gateway_tools(
                cid,
                tok_scopes,
                has_active_tok,
                approvals,
                online,
                desktop_policy_store=desktop_reader,
            )
        )
        return tools_out

    @staticmethod
    def _gateway_tool_entry(
        gw_entry: Any,
        prof: UpstreamServerProfile,
        gw_ok: bool,
        has_active_tok: bool,
        deny_reasons: list[str] | None = None,
    ) -> dict[str, Any]:
        if gw_ok:
            status = "allowed" if has_active_tok else "conditional"
            reasons = [] if has_active_tok else ["no_active_access_token"]
        else:
            status = "denied"
            reasons = list(deny_reasons or ["gateway_policy_denied"])
        return {
            "name": gw_entry.namespaced_name,
            "description": str(getattr(gw_entry, "description", "") or ""),
            "category": "gateway",
            "min_profile": prof.min_profile,
            "status": status,
            "reasons": reasons,
            "is_gateway": True,
        }

    def _build_gateway_tools(
        self,
        cid: str,
        tok_scopes: tuple[str, ...],
        has_active_tok: bool,
        approvals: ExecutionApprovals,
        online: bool,
        *,
        desktop_policy_store: Any = None,
    ) -> list[dict[str, Any]]:
        if not online or self.gateway_router is None:
            return []
        self.gateway_router.store.reload_if_changed()
        out: list[dict[str, Any]] = []
        eval_principal = _EvalPrincipal(cid, tok_scopes if has_active_tok else ("mcp:read",))
        for gw_entry in self.gateway_router.catalog_entries():
            prof = self.gateway_router.store.get(gw_entry.server_id)
            if prof is None:
                continue
            gw_ok = self.gateway_router._is_authorized(
                prof,
                gw_entry.raw_name,
                eval_principal,
                approvals,
                namespaced_name=gw_entry.namespaced_name,
                desktop_policy_store=desktop_policy_store,
            )
            deny_reasons: list[str] = []
            if not gw_ok:
                if prof.policy_corrupt or self.gateway_router.store.last_load_error:
                    deny_reasons.append("gateway_policy_corrupt")
                elif not prof.approved_by_owner:
                    deny_reasons.append("gateway_unapproved")
                elif not prof.enabled:
                    deny_reasons.append("gateway_server_disabled")
                elif not prof.is_client_allowed(cid):
                    deny_reasons.append("gateway_client_denied")
                elif not prof.is_tool_allowed_for_client(
                    cid, gw_entry.raw_name, namespaced_name=gw_entry.namespaced_name
                ):
                    deny_reasons.append("gateway_tool_denied")
                else:
                    deny_reasons.append("gateway_policy_denied")
            out.append(self._gateway_tool_entry(gw_entry, prof, gw_ok, has_active_tok, deny_reasons))
        return out

    def _evaluate_client(
        self,
        entry: dict[str, Any],
        *,
        store: OAuthStore,
        approvals: ExecutionApprovals,
        desktop_policy: DesktopPolicy,
        dt_reader: _ReadOnlyDesktopView,
        token_summary: dict[str, Any],
        activity: dict[str, Any],
        resources: dict[str, Any],
        res_errors: dict[str, str],
        emergency_stopped: bool,
        online: bool,
    ) -> dict[str, Any]:
        cid = str(entry.get("client_id") or "")
        cname = sanitize_audit_text(str(entry.get("client_name") or cid), self.redactor, max_len=128)
        approved = bool(entry.get("approved_at"))
        prof_details = approvals.client_profile_details(cid)
        eff_profile = str(prof_details["effective_profile"])
        eff_policy = approvals.effective_policy_for(cid)
        custom_al = approvals.client_allowlist(cid)
        tool_policy = approvals.client_tool_policy(cid)
        temp_grants = approvals.active_temporary_grants(cid)
        meta = store.get_client_metadata_safe(cid)

        has_active_tok = token_summary.get("active_access_count", 0) > 0 and not token_summary.get(
            "resource_mismatch", False
        )
        tok_scopes = tuple(token_summary.get("scopes") or ())
        has_mcp_read = "mcp:read" in tok_scopes

        live_allowed: frozenset[str] = frozenset(BASIC_TOOLS)
        if has_active_tok:
            live_allowed = self.registry.allowed_tools(
                store, _EvalPrincipal(cid, tok_scopes), approvals, desktop_policy_store=dt_reader  # type: ignore[arg-type]
            )
        potential_allowed = self.registry.allowed_tools(
            store, _EvalPrincipal(cid, ("mcp:read",)), approvals, desktop_policy_store=dt_reader  # type: ignore[arg-type]
        )

        dt_view, dt_control = desktop_tool_permissions(
            desktop_policy, cid, eff_profile, emergency_stopped=emergency_stopped
        )
        dt_effective = effective_desktop_access(
            desktop_policy, cid, eff_profile, emergency_stopped=emergency_stopped
        )
        res_access = {
            "workspaces": _eval_workspaces_for_client(resources["workspaces"], cid, eff_profile, res_errors.get("workspaces", "")),
            "servers": _eval_servers_for_client(resources["servers"], resources["workspaces"], cid, eff_profile, res_errors.get("servers", "")),
            "devices": _eval_devices_for_client(resources["devices"], cid, eff_profile, res_errors.get("devices", "")),
            "extensions": _eval_extensions_for_client(resources["extensions"], cid, eff_profile, res_errors.get("extensions", "")),
            "gateway": _eval_gateway_for_client(resources["gateway"], cid, eff_profile, online=online, err=res_errors.get("gateway", "")),
        }
        tools_out = self._build_client_tools(
            cid=cid, approved=approved, has_active_tok=has_active_tok, tok_scopes=tok_scopes,
            has_mcp_read=has_mcp_read, token_summary=token_summary, eff_profile=eff_profile,
            eff_policy=eff_policy, custom_al=custom_al, tool_policy=tool_policy,
            temp_grants=temp_grants, desktop_policy=desktop_policy, dt_view=dt_view,
            dt_control=dt_control, live_allowed=live_allowed, potential_allowed=potential_allowed,
            resource_access=res_access, approvals=approvals, desktop_reader=dt_reader,
            emergency_stopped=emergency_stopped, online=online,
        )
        live_session = (
            bool(self.session_tracker.has_recent_session(cid))
            if online and self.session_tracker is not None and hasattr(self.session_tracker, "has_recent_session")
            else None
        )
        allowed_cnt = sum(1 for t in tools_out if t["status"] == "allowed")
        cond_cnt = sum(1 for t in tools_out if t["status"] == "conditional")
        denied_cnt = sum(1 for t in tools_out if t["status"] == "denied")

        return {
            "client_id": cid,
            "client_name": cname,
            "corrupt": bool(entry.get("corrupt") or meta.get("corrupt")),
            "approved": approved,
            "registered_at": entry.get("registered_at"),
            "approved_at": entry.get("approved_at"),
            "redirect_uris": list(meta.get("redirect_uris") or ()),
            "token_endpoint_auth_method": str(meta.get("token_endpoint_auth_method") or ""),
            "default_profile": prof_details["default_profile"],
            "explicit_profile": prof_details["explicit_profile"],
            "effective_profile": eff_profile,
            "profile_source": prof_details["source"],
            "has_custom_allowlist": custom_al is not None,
            "allowlist_corrupt": bool(custom_al and custom_al.get("corrupt")),
            "effective_allowlist_counts": {
                "windows": len(eff_policy.get("windows", ())),
                "hosts": len(eff_policy.get("hosts", ())),
                "ssh_commands": len(eff_policy.get("ssh_commands", ())),
            },
            "tool_policy": {
                "denied_tools": list(tool_policy.get("denied_tools", ())),
                "allowed_tools_only": list(tool_policy.get("allowed_tools_only", ())),
            },
            "computer_use": {
                "effective": dt_effective,
                "override": desktop_policy.client_overrides.get(cid, "inherit"),
            },
            "tokens": {
                "active_access_count": int(token_summary.get("active_access_count", 0)),
                "active_refresh_count": int(token_summary.get("active_refresh_count", 0)),
                "access_expires_at": token_summary.get("access_expires_at"),
                "refresh_expires_at": token_summary.get("refresh_expires_at"),
                "scopes": list(tok_scopes),
                "has_mcp_read": has_mcp_read,
                "resource_mismatch": bool(token_summary.get("resource_mismatch", False)),
                "corrupt_tokens": int(token_summary.get("corrupt_tokens", 0)),
            },
            "activity": {
                "last_token_issued_at": activity.get("last_token_issued_at"),
                "last_authenticated_request_at": activity.get("last_authenticated_request_at"),
                "last_activity_at": activity.get("last_activity_at"),
                "last_activity_event": activity.get("last_activity_event", ""),
                "last_activity_outcome": activity.get("last_activity_outcome", ""),
                "recent_denials_count": int(activity.get("recent_denials_count", 0)),
                "live_session": live_session,
            },
            "temporary_grants": [
                {
                    "grant_id": g["grant_id"],
                    "profile": g.get("profile"),
                    "tool_names": list(g.get("tool_names", ())),
                    "windows_commands": list(g.get("windows_commands", ())),
                    "ssh_hosts": list(g.get("ssh_hosts", ())),
                    "ssh_commands": list(g.get("ssh_commands", ())),
                    "reason": sanitize_audit_text(str(g.get("reason") or ""), self.redactor, max_len=200),
                    "expires_at": g.get("expires_at"),
                }
                for g in temp_grants
            ],
            "resource_access": res_access,
            "tool_counts": {"allowed": allowed_cnt, "conditional": cond_cnt, "denied": denied_cnt},
            "tools": tools_out,
        }

    def _client_warnings(self, clients: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for cli in clients:
            cid = cli["client_id"]
            cname = cli["client_name"]
            if cli["approved"] and cli["effective_profile"] == PROFILE_FULL:
                out.append({"severity": "critical", "code": "client_full_access", "client_id": cid, "client_name": cname})
            if not cli["approved"]:
                out.append({"severity": "info", "code": "unapproved_client", "client_id": cid, "client_name": cname})
            denials = int(cli["activity"]["recent_denials_count"])
            if denials >= 3:
                out.append({"severity": "warning", "code": "repeated_denials", "client_id": cid, "client_name": cname, "count": denials})
        return out

    def _environment_warnings(
        self,
        *,
        desktop_policy: DesktopPolicy,
        active_grants: list[dict[str, Any]],
        issuers: list[str],
        issuer: str,
        active_provider: str,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if desktop_policy.enabled and desktop_policy.allow_secret_typing:
            out.append({"severity": "critical", "code": "desktop_secret_typing_enabled", "client_id": ""})
        elif desktop_policy.enabled and desktop_policy.allow_input_control:
            out.append({"severity": "warning", "code": "desktop_control_enabled", "client_id": ""})
        if active_grants:
            out.append({"severity": "warning", "code": "active_temp_grants", "client_id": "", "count": len(active_grants)})
        host = (urlsplit(issuer).hostname or "").lower()
        if host.endswith(".trycloudflare.com") or active_provider == "cloudflare_quick":
            out.append({"severity": "info", "code": "ephemeral_quick_tunnel", "client_id": ""})
        if len(issuers) > 1:
            out.append({"severity": "info", "code": "multiple_issuers", "client_id": "", "count": len(issuers)})
        return out

    def _build_warnings(
        self,
        *,
        online: bool,
        offline_reason: str,
        emergency_stopped: bool,
        global_profile: str,
        desktop_policy: DesktopPolicy,
        oauth_status: dict[str, Any],
        policy_corrupt: bool,
        desktop_corrupt: bool,
        res_errors: dict[str, str],
        clients: list[dict[str, Any]],
        active_grants: list[dict[str, Any]],
        issuers: list[str],
        issuer: str,
        active_provider: str,
    ) -> list[dict[str, Any]]:
        warnings: list[dict[str, Any]] = []
        if emergency_stopped:
            warnings.append({"severity": "critical", "code": "emergency_stop_active", "client_id": ""})
        if oauth_status.get("corrupt") or policy_corrupt or desktop_corrupt or res_errors:
            warnings.append({"severity": "critical", "code": "storage_corrupt", "client_id": ""})
        if not online:
            warnings.append({
                "severity": "info",
                "code": "offline_readonly",
                "client_id": "",
                "detail": sanitize_audit_text(offline_reason, self.redactor, max_len=160),
            })
        if global_profile == PROFILE_FULL:
            warnings.append({"severity": "critical", "code": "global_full_access", "client_id": ""})
        warnings.extend(self._client_warnings(clients))
        warnings.extend(
            self._environment_warnings(
                desktop_policy=desktop_policy,
                active_grants=active_grants,
                issuers=issuers,
                issuer=issuer,
                active_provider=active_provider,
            )
        )
        return warnings

    @staticmethod
    def _compute_revision(
        *,
        global_policy: dict[str, Any],
        emergency_oauth: dict[str, Any],
        desktop_policy: DesktopPolicy,
        clients: list[dict[str, Any]],
        temp_grants: list[dict[str, Any]],
    ) -> str:
        material = {
            "global_profile": global_policy.get("profile"),
            "windows": list(global_policy.get("windows", ())),
            "hosts": list(global_policy.get("hosts", ())),
            "ssh_commands": list(global_policy.get("ssh_commands", ())),
            "emergency_oauth": bool(emergency_oauth.get("active")),
            "desktop": desktop_policy.to_dict(),
            "clients": [
                (c["client_id"], c["approved"], c["explicit_profile"], c["effective_profile"], c["tool_policy"])
                for c in clients
            ],
            "grants": [(g["grant_id"], g["client_id"], g["expires_at"]) for g in temp_grants],
        }
        raw = json.dumps(material, sort_keys=True, ensure_ascii=False).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:24]

    def _build_overview_dict(
        self,
        *,
        online: bool,
        offline_reason: str,
        issuer: str,
        resource_url: str,
        active_provider: str,
        global_policy: dict[str, Any],
        emg_oauth: dict[str, Any],
        desktop_policy: DesktopPolicy,
        desktop_corrupt: bool,
        desktop_err: str,
        policy_corrupt: bool,
        oauth_status: dict[str, Any],
        res_errors: dict[str, str],
        clients_all: list[dict[str, Any]],
        active_grants: list[dict[str, Any]],
        warnings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        any_corrupt = bool(oauth_status.get("corrupt") or policy_corrupt or desktop_corrupt or res_errors)
        mode = "corrupt" if any_corrupt else ("live" if online else "offline_readonly")
        emergency_active = bool(emg_oauth.get("active")) or bool(desktop_policy.emergency_stop)
        full_clients = sum(1 for c in clients_all if c["approved"] and c["effective_profile"] == PROFILE_FULL)
        approved_clients = sum(1 for c in clients_all if c["approved"])
        recent_denials = sum(int(c["activity"]["recent_denials_count"]) for c in clients_all)
        emg_reason = str(emg_oauth.get("reason") or desktop_policy.emergency_reason or "")
        desktop_level = (
            "stopped"
            if desktop_policy.emergency_stop
            else effective_desktop_access(desktop_policy, None, "full", emergency_stopped=False)
        )
        return {
            "mode": mode,
            "online": bool(online),
            "offline_reason": sanitize_audit_text(offline_reason, self.redactor, max_len=160),
            "issuer": issuer,
            "resource_url": resource_url,
            "active_provider": active_provider,
            "default_profile": str(global_policy.get("profile") or PROFILE_SAFE),
            "global_allowlist_counts": {
                "windows": len(global_policy.get("windows", ())),
                "hosts": len(global_policy.get("hosts", ())),
                "ssh_commands": len(global_policy.get("ssh_commands", ())),
            },
            "emergency_stop": {
                "active": emergency_active,
                "oauth_active": bool(emg_oauth.get("active")),
                "desktop_active": bool(desktop_policy.emergency_stop),
                "reason": sanitize_audit_text(emg_reason, self.redactor, max_len=200),
                "updated_at": emg_oauth.get("updated_at"),
            },
            "desktop": {
                "enabled": desktop_policy.enabled,
                "allow_screen_capture": desktop_policy.allow_screen_capture,
                "allow_input_control": desktop_policy.allow_input_control,
                "allow_secret_typing": desktop_policy.allow_secret_typing,
                "effective_level": desktop_level,
                "allowed_clients": list(desktop_policy.allowed_clients),
                "allowed_apps": list(desktop_policy.allowed_apps),
            },
            "counts": {
                "clients_total": len(clients_all),
                "clients_approved": approved_clients,
                "clients_unapproved": len(clients_all) - approved_clients,
                "full_access_clients": full_clients,
                "active_temp_grants": len(active_grants),
                "recent_denials": recent_denials,
                "warnings": len(warnings),
            },
            "storage_health": {
                "oauth_ok": not bool(oauth_status.get("corrupt")),
                "oauth_error": str(oauth_status.get("error") or ""),
                "policy_corrupt": policy_corrupt,
                "desktop_corrupt": desktop_corrupt,
                "desktop_error": desktop_err,
                "resource_errors": res_errors,
            },
        }

    def build_snapshot(
        self,
        *,
        online: bool,
        offline_reason: str = "",
        active_provider: str = "",
        client_id_filter: str = "",
    ) -> dict[str, Any]:
        """Build a complete, secret-free, read-only Security Center snapshot."""
        store, approvals, issuer, resource_url = self._open_oauth_ro()
        oauth_status = store.storage_status()
        global_policy, policy_corrupt = approvals.policy_with_status()
        emg_oauth = store.emergency_stop_state()
        desktop_policy, desktop_corrupt, desktop_err = DesktopPolicyStore(self.desktop_policy_path).load_with_status()
        dt_reader = _ReadOnlyDesktopView(desktop_policy)
        emergency_active = bool(emg_oauth.get("active")) or bool(desktop_policy.emergency_stop)

        raw_clients = store.list_clients()
        token_summaries = store.client_token_summaries()
        all_grants = approvals.list_all_temporary_grants(include_expired=True)
        active_grants = [g for g in all_grants if g["active"]]
        cids = [str(c.get("client_id") or "") for c in raw_clients]
        activities = self.audit_store.summarize_client_activity(cids) if self.audit_store is not None else {}
        resources, res_errors = self._load_resources_ro()

        clients_all = [
            self._evaluate_client(
                entry,
                store=store,
                approvals=approvals,
                desktop_policy=desktop_policy,
                dt_reader=dt_reader,
                token_summary=token_summaries.get(str(entry.get("client_id") or ""), {}),
                activity=activities.get(str(entry.get("client_id") or ""), {}),
                resources=resources,
                res_errors=res_errors,
                emergency_stopped=emergency_active,
                online=online,
            )
            for entry in raw_clients
        ]

        warnings = self._build_warnings(
            online=online,
            offline_reason=offline_reason,
            emergency_stopped=emergency_active,
            global_profile=str(global_policy.get("profile") or PROFILE_SAFE),
            desktop_policy=desktop_policy,
            oauth_status=oauth_status,
            policy_corrupt=policy_corrupt,
            desktop_corrupt=desktop_corrupt,
            res_errors=res_errors,
            clients=clients_all,
            active_grants=active_grants,
            issuers=store.list_issuers(),
            issuer=issuer,
            active_provider=active_provider,
        )
        revision = self._compute_revision(
            global_policy=global_policy,
            emergency_oauth=emg_oauth,
            desktop_policy=desktop_policy,
            clients=clients_all,
            temp_grants=active_grants,
        )
        overview = self._build_overview_dict(
            online=online,
            offline_reason=offline_reason,
            issuer=issuer,
            resource_url=resource_url,
            active_provider=active_provider,
            global_policy=global_policy,
            emg_oauth=emg_oauth,
            desktop_policy=desktop_policy,
            desktop_corrupt=desktop_corrupt,
            desktop_err=desktop_err,
            policy_corrupt=policy_corrupt,
            oauth_status=oauth_status,
            res_errors=res_errors,
            clients_all=clients_all,
            active_grants=active_grants,
            warnings=warnings,
        )
        clients_returned = (
            [c for c in clients_all if c["client_id"] == client_id_filter] if client_id_filter else clients_all
        )
        snapshot: dict[str, Any] = {
            "generated_at": int(time.time()),
            "policy_revision": revision,
            "overview": overview,
            "warnings": warnings,
            "temporary_grants": all_grants,
            "clients": clients_returned,
        }
        return self.redactor.redact_mapping(snapshot)
