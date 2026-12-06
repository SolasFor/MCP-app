"""MCP Gateway Router: namespace catalog, per-client permissions, session isolation, fault isolation."""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
import uuid
from typing import Any

from mcp.types import (
    AudioContent,
    BlobResourceContents,
    CallToolResult,
    EmbeddedResource,
    ImageContent,
    ResourceLink,
    TextContent,
    TextResourceContents,
)
from mcp.types import Tool as MCPTool

from app.core.redaction import SecretRedactor
from backend.gateway.models import (
    ISOLATION_PER_CLIENT,
    GatewayServerStatus,
    UpstreamServerProfile,
    UpstreamToolEntry,
)
from backend.gateway.security import make_namespaced_tool, sanitize_tool_description, validate_upstream_url
from backend.gateway.store import GatewayConfigStore
from backend.gateway.upstream_client import UpstreamSessionHandle, capability_names
from backend.oauth_execution import ExecutionApprovals

_PROFILE_RANK = {"safe": 0, "allowlist": 1, "full": 2}
MAX_TOOL_SCHEMA_BYTES = 131072


def normalize_and_validate_tool_schema(raw_schema: Any, *, max_bytes: int = MAX_TOOL_SCHEMA_BYTES) -> dict[str, Any]:
    """Validate and bound an upstream MCP tool JSON schema before exposing it downstream."""
    if raw_schema is None:
        return {"type": "object", "properties": {}}
    if not isinstance(raw_schema, dict):
        raise ValueError("Upstream tool inputSchema must be a JSON object.")
    if "type" in raw_schema:
        tval = raw_schema["type"]
        if isinstance(tval, str):
            if tval != "object":
                raise ValueError("Upstream tool inputSchema root `type` must be 'object'.")
        elif isinstance(tval, list):
            if "object" not in tval:
                raise ValueError("Upstream tool inputSchema root `type` list must include 'object'.")
        else:
            raise ValueError("Upstream tool inputSchema has invalid `type`.")
    if "properties" in raw_schema and not isinstance(raw_schema["properties"], dict):
        raise ValueError("Upstream tool inputSchema `properties` must be an object.")
    if "required" in raw_schema and (
        not isinstance(raw_schema["required"], list)
        or not all(isinstance(x, str) for x in raw_schema["required"])
    ):
        raise ValueError("Upstream tool inputSchema `required` must be a list of strings.")
    encoded = json.dumps(raw_schema, ensure_ascii=False).encode("utf-8")
    if len(encoded) > max_bytes:
        raise ValueError(f"Upstream tool inputSchema exceeds max size ({max_bytes} bytes).")
    return dict(raw_schema)


def _extract_upstream_tool_descriptions(tool: Any) -> dict[str, str]:
    """Extract optional sanitized RU/EN metadata from an upstream MCP Tool without altering schemas."""
    out: dict[str, str] = {}
    containers: list[Any] = [
        getattr(tool, "descriptions", None),
        getattr(tool, "meta", None),
        getattr(tool, "_meta", None),
        getattr(tool, "annotations", None),
    ]
    model_extra = getattr(tool, "model_extra", None)
    if isinstance(model_extra, dict):
        containers.append(model_extra)

    def _collect_map(raw_map: Any) -> None:
        if not isinstance(raw_map, dict):
            return
        for raw_lang, raw_val in raw_map.items():
            lang = str(raw_lang or "").strip().lower()
            if lang and len(lang) <= 12 and isinstance(raw_val, str) and raw_val.strip():
                cleaned = sanitize_tool_description(raw_val)
                if cleaned and lang not in out:
                    out[lang] = cleaned

    for container in containers:
        if container is None:
            continue
        if isinstance(container, dict):
            if "descriptions" in container:
                _collect_map(container.get("descriptions"))
            elif all(str(k).strip().lower() in ("ru", "en") for k in container if str(k).strip()):
                _collect_map(container)
            for lang in ("ru", "en"):
                val = container.get(f"description_{lang}")
                if isinstance(val, str) and val.strip() and lang not in out:
                    cleaned = sanitize_tool_description(val)
                    if cleaned:
                        out[lang] = cleaned
        else:
            _collect_map(getattr(container, "descriptions", None))
            for lang in ("ru", "en"):
                val = getattr(container, f"description_{lang}", None)
                if isinstance(val, str) and val.strip() and lang not in out:
                    cleaned = sanitize_tool_description(val)
                    if cleaned:
                        out[lang] = cleaned
    return out


class GatewayRouter:
    """Aggregates approved upstream MCP servers with fail-closed client isolation."""

    def __init__(
        self,
        store: GatewayConfigStore,
        *,
        instance_id: str | None = None,
        self_urls: tuple[str, ...] = (),
        redactor: SecretRedactor | None = None,
    ) -> None:
        self.store = store
        self.instance_id = instance_id or f"mcp-gw-{uuid.uuid4().hex[:12]}"
        self._self_urls = self_urls
        self._redactor = redactor or SecretRedactor()
        for sec in self.store.collect_secret_values():
            self._redactor.register(sec)

        # (server_id, session_key) -> UpstreamSessionHandle
        self._handles: dict[tuple[str, str], UpstreamSessionHandle] = {}
        self._locks: dict[tuple[str, str], asyncio.Lock] = {}
        self._catalog: dict[str, UpstreamToolEntry] = {}
        self._server_tools: dict[str, list[UpstreamToolEntry]] = {}
        self._statuses: dict[str, GatewayServerStatus] = {}
        self._dirty_servers: dict[str, str | None] = {}
        self._last_vault_stamp: tuple[int, int, str] | None = self.store.vault_stamp()
        self._initialized = False
        self._init_lock = asyncio.Lock()

    def _mark_dirty(self, server_id: str, client_id: str | None = None) -> None:
        self._dirty_servers[server_id] = client_id

    def has_dirty_servers(self) -> bool:
        return bool(self._dirty_servers)

    def _refresh_redactor_if_vault_changed(self) -> None:
        cur = self.store.vault_stamp()
        if cur == self._last_vault_stamp:
            return
        self._last_vault_stamp = cur
        for sec in self.store.collect_secret_values():
            self._redactor.register(sec)

    async def sync_dirty(self) -> None:
        """Refresh catalogs for servers that emitted notifications/tools/list_changed."""
        if not self._dirty_servers:
            return
        dirty = sorted(self._dirty_servers.items())
        self._dirty_servers.clear()
        for sid, cid in dirty:
            if self.store.get(sid) is not None:
                await self.refresh_server(sid, client_id=cid or "__discovery__")

    async def ensure_initialized(self) -> None:
        """Lazily load and discover enabled approved upstream servers once."""
        if self._initialized:
            return
        async with self._init_lock:
            if self._initialized:
                return
            await self.refresh_all()

    def _session_key(self, profile: UpstreamServerProfile, client_id: str | None) -> str:
        if profile.session_isolation == ISOLATION_PER_CLIENT:
            return f"client:{client_id or 'anonymous'}"
        return "__shared__"

    def _get_lock(self, key: tuple[str, str]) -> asyncio.Lock:
        lock = self._locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[key] = lock
        return lock

    @staticmethod
    def _connection_fingerprint(
        profile: UpstreamServerProfile,
        env: dict[str, str],
        headers: dict[str, str],
    ) -> str:
        payload = {
            "transport": profile.transport,
            "command": profile.command,
            "args": list(profile.args),
            "cwd": profile.cwd,
            "url": profile.url,
            "auth_mode": profile.auth_mode,
            "allow_local_endpoint": profile.allow_local_endpoint,
            "allow_redirects": profile.allow_redirects,
            "session_isolation": profile.session_isolation,
            "timeout_seconds": float(profile.timeout_seconds),
            "env": sorted(env.items()),
            "headers": sorted(headers.items()),
        }
        return hashlib.sha256(json.dumps(payload, ensure_ascii=False).encode("utf-8")).hexdigest()

    def _new_handle(
        self,
        profile: UpstreamServerProfile,
        client_id: str | None = None,
        *,
        env: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        connection_fingerprint: str = "",
        had_persisted_token: bool = False,
    ) -> UpstreamSessionHandle:
        if env is None or headers is None:
            env, headers = self.store.resolve_runtime_secrets(profile)
        for v in (*env.values(), *headers.values()):
            self._redactor.register(v)
        fp = connection_fingerprint or self._connection_fingerprint(profile, env, headers)
        return UpstreamSessionHandle(
            profile,
            env=env,
            headers=headers,
            gateway_instance_id=self.instance_id,
            self_urls=self._self_urls,
            redactor=self._redactor,
            client_id=client_id,
            on_tools_changed=self._mark_dirty,
            connection_fingerprint=fp,
            had_persisted_token=had_persisted_token,
        )

    async def _get_or_connect(
        self,
        profile: UpstreamServerProfile,
        client_id: str | None,
        *,
        had_persisted_token: bool = False,
    ) -> UpstreamSessionHandle:
        if self.store.last_load_error or profile.policy_corrupt:
            raise PermissionError(f"Upstream server {profile.server_id!r} configuration is corrupt.")
        if not profile.approved_by_owner:
            raise PermissionError(f"Upstream server {profile.server_id!r} is not approved by owner.")
        if not profile.enabled:
            raise PermissionError(f"Upstream server {profile.server_id!r} is disabled.")
        if profile.transport != "stdio":
            validate_upstream_url(
                profile.url,
                allow_local_endpoint=profile.allow_local_endpoint,
                self_urls=self._self_urls,
            )

        env, headers = self.store.resolve_runtime_secrets(profile)
        expected_fp = self._connection_fingerprint(profile, env, headers)
        skey = self._session_key(profile, client_id)
        hkey = (profile.server_id, skey)
        async with self._get_lock(hkey):
            handle = self._handles.get(hkey)
            if handle is not None:
                is_closed = getattr(handle, "_closed", False) is True
                fp_ok = (
                    handle.connection_fingerprint == expected_fp
                    if isinstance(handle, UpstreamSessionHandle)
                    else getattr(handle, "connection_fingerprint", expected_fp) == expected_fp
                )
                if not is_closed and handle.session is not None and fp_ok:
                    if (
                        had_persisted_token
                        and hasattr(handle, "had_persisted_token")
                        and not handle.had_persisted_token
                    ):
                        handle.had_persisted_token = True
                    return handle
                self._handles.pop(hkey, None)
                await handle.close()
            handle = self._new_handle(
                profile,
                client_id,
                env=env,
                headers=headers,
                connection_fingerprint=expected_fp,
                had_persisted_token=had_persisted_token,
            )
            await handle.connect()
            self._handles[hkey] = handle
            return handle

    async def refresh_server(self, server_id: str, client_id: str | None = "__discovery__") -> GatewayServerStatus:
        """Connect/query one server with full fault isolation so one outage never affects others."""
        self.store.reload_if_changed()
        self._refresh_redactor_if_vault_changed()
        profile = self.store.get(server_id)
        if profile is None:
            raise KeyError(f"Unknown gateway server: {server_id!r}")
        if self.store.last_load_error or profile.policy_corrupt:
            await self.disconnect_server(server_id)
            status = GatewayServerStatus(
                server_id=profile.server_id,
                name=profile.name,
                transport=profile.transport,
                health="error",
                tool_count=0,
                last_error=self.store.last_load_error or "Corrupt gateway server security policy",
            )
            self._statuses[server_id] = status
            return status
        if not profile.enabled or not profile.approved_by_owner:
            await self.disconnect_server(server_id)
            status = GatewayServerStatus(
                server_id=profile.server_id,
                name=profile.name,
                transport=profile.transport,
                health="stopped",
                tool_count=0,
                last_error="" if profile.approved_by_owner else "Pending owner approval",
            )
            self._statuses[server_id] = status
            return status

        try:
            handle = await self._get_or_connect(profile, client_id)
            caps = capability_names(handle.capabilities)
            if not handle.tools_supported:
                self._server_tools[server_id] = []
                self._rebuild_catalog()
                status = GatewayServerStatus(
                    server_id=profile.server_id,
                    name=profile.name,
                    transport=profile.transport,
                    health="degraded",
                    tool_count=0,
                    capabilities=caps,
                    last_error="Upstream server does not advertise MCP tools capability.",
                    logs=handle.logs(),
                    protocol_version=handle.protocol_version,
                    server_name=handle.server_name,
                    server_version=handle.server_version,
                    tools_supported=False,
                    list_changed_supported=False,
                )
                self._statuses[server_id] = status
                return status

            raw_tools = await handle.list_tools()
            taken = {
                name
                for name, entry in self._catalog.items()
                if entry.server_id != server_id
            }
            entries: list[UpstreamToolEntry] = []
            schema_warnings: list[str] = []
            for tool in raw_tools:
                try:
                    raw_name = str(getattr(tool, "name", "") or "").strip()
                    if not raw_name:
                        raise ValueError("Upstream tool has empty name.")
                    schema = normalize_and_validate_tool_schema(getattr(tool, "input_schema", None))
                    ns_name = make_namespaced_tool(server_id, raw_name, taken)
                    desc = sanitize_tool_description(getattr(tool, "description", ""))
                    # Verify downstream MCPTool instantiation fails fast on malformed metadata.
                    MCPTool(name=ns_name, description=desc, input_schema=schema)
                except Exception as tool_exc:  # noqa: BLE001
                    schema_warnings.append(
                        self._redactor.redact_text(
                            f"Skipped malformed upstream tool `{getattr(tool, 'name', '?')}`: {tool_exc}"
                        )
                    )
                    continue
                taken.add(ns_name)
                entries.append(
                    UpstreamToolEntry(
                        namespaced_name=ns_name,
                        server_id=server_id,
                        raw_name=raw_name,
                        description=desc,
                        input_schema=schema,
                        descriptions=_extract_upstream_tool_descriptions(tool),
                    )
                )
            self._server_tools[server_id] = entries
            self._rebuild_catalog()
            logs = tuple([*handle.logs(), *schema_warnings])
            status = GatewayServerStatus(
                server_id=profile.server_id,
                name=profile.name,
                transport=profile.transport,
                health="degraded" if schema_warnings else "healthy",
                tool_count=len(entries),
                capabilities=caps,
                last_error="; ".join(schema_warnings[:2]) if schema_warnings else "",
                logs=logs,
                protocol_version=handle.protocol_version,
                server_name=handle.server_name,
                server_version=handle.server_version,
                tools_supported=True,
                list_changed_supported=handle.list_changed_supported,
            )
            self._statuses[server_id] = status
            return status
        except Exception as exc:
            msg = self._redactor.redact_text(f"{type(exc).__name__}: {exc}")
            status = GatewayServerStatus(
                server_id=profile.server_id,
                name=profile.name,
                transport=profile.transport,
                health="error",
                tool_count=len(self._server_tools.get(server_id, ())),
                last_error=msg,
            )
            self._statuses[server_id] = status
            return status

    async def refresh_all(self) -> list[GatewayServerStatus]:
        self._initialized = True
        self.store.load()
        profiles = self.store.list_profiles()
        active_ids = {p.server_id for p in profiles}
        for stale in list(self._server_tools):
            if stale not in active_ids:
                del self._server_tools[stale]
                self._statuses.pop(stale, None)
        if not profiles:
            return []
        return list(await asyncio.gather(*(self.refresh_server(prof.server_id) for prof in profiles)))

    def catalog_entries(self, server_id: str | None = None) -> list[UpstreamToolEntry]:
        """Return currently discovered upstream tool entries, optionally filtered by server."""
        entries = list(self._catalog.values())
        if server_id is not None:
            return [entry for entry in entries if entry.server_id == server_id]
        return entries

    async def disconnect_server(self, server_id: str) -> None:
        """Close all cached upstream sessions for a single server and drop its tools."""
        keys = [key for key in self._handles if key[0] == server_id]
        for key in keys:
            handle = self._handles.pop(key)
            await handle.close()
        self._server_tools.pop(server_id, None)
        self._rebuild_catalog()
        prof = self.store.get(server_id)
        if prof is not None:
            self._statuses[server_id] = GatewayServerStatus(
                server_id=prof.server_id,
                name=prof.name,
                transport=prof.transport,
                health="stopped",
                tool_count=0,
            )

    def _rebuild_catalog(self) -> None:
        merged: dict[str, UpstreamToolEntry] = {}
        for sid in sorted(self._server_tools):
            for entry in self._server_tools[sid]:
                merged[entry.namespaced_name] = entry
        self._catalog = merged

    def is_gateway_tool(self, namespaced_name: str) -> bool:
        return namespaced_name in self._catalog

    def _is_authorized(
        self,
        profile: UpstreamServerProfile,
        raw_tool_name: str,
        principal: Any,
        execution: ExecutionApprovals | None,
        *,
        namespaced_name: str = "",
        desktop_policy_store: Any = None,
    ) -> bool:
        if self.store.last_load_error or profile.policy_corrupt:
            return False
        if not profile.enabled or not profile.approved_by_owner:
            return False
        if execution is None or principal is None:
            return False
        if execution.emergency_stopped():
            return False
        if desktop_policy_store is not None:
            try:
                if bool(getattr(desktop_policy_store.load(), "emergency_stop", False)):
                    return False
            except Exception:  # noqa: BLE001
                return False
        client_id = getattr(principal, "client_id", None)
        scopes = getattr(principal, "scopes", None) or []
        if not isinstance(client_id, str) or not client_id or "mcp:read" not in scopes:
            return False
        expires_at = getattr(principal, "expires_at", None)
        if expires_at is not None:
            try:
                if float(expires_at) < time.time():
                    return False
            except (TypeError, ValueError):
                return False
        oauth_store = getattr(execution, "store", None)
        expected_resource = getattr(oauth_store, "resource_url", "") if oauth_store is not None else ""
        tok_resource = getattr(principal, "resource", None)
        if expected_resource and tok_resource and str(tok_resource).rstrip("/") != str(expected_resource).rstrip("/"):
            return False
        raw_token = getattr(principal, "token", None)
        if (
            expires_at is not None
            and isinstance(raw_token, str)
            and raw_token
            and oauth_store is not None
            and hasattr(oauth_store, "get_token")
        ):
            try:
                stored_tok = oauth_store.get_token(raw_token, "access")
                if stored_tok is None or getattr(stored_tok, "client_id", None) != client_id:
                    return False
            except Exception:  # noqa: BLE001
                return False
        if not execution.client_approved(client_id):
            return False
        client_mode = execution.profile_for(client_id)
        if _PROFILE_RANK.get(client_mode, 0) < _PROFILE_RANK.get(profile.min_profile, 99):
            return False
        if not raw_tool_name:
            return False
        if not profile.is_tool_allowed_for_client(
            client_id,
            raw_tool_name,
            namespaced_name=namespaced_name,
        ):
            return False
        tool_pol = execution.client_tool_policy(client_id)
        denied = set(tool_pol.get("denied_tools", ()))
        only = set(tool_pol.get("allowed_tools_only", ()))
        if "*" in denied or raw_tool_name in denied or (namespaced_name and namespaced_name in denied):
            return False
        if only and (not namespaced_name or namespaced_name not in only):
            return False
        return True

    def list_authorized_tools(
        self,
        principal: Any,
        execution: ExecutionApprovals | None,
        *,
        desktop_policy_store: Any = None,
    ) -> list[MCPTool]:
        self.store.reload_if_changed()
        self._refresh_redactor_if_vault_changed()
        if self.store.last_load_error:
            return []
        visible: list[MCPTool] = []
        for entry in self._catalog.values():
            prof = self.store.get(entry.server_id)
            if prof is None:
                continue
            if self._is_authorized(
                prof,
                entry.raw_name,
                principal,
                execution,
                namespaced_name=entry.namespaced_name,
                desktop_policy_store=desktop_policy_store,
            ):
                visible.append(
                    MCPTool(
                        name=entry.namespaced_name,
                        description=entry.description,
                        input_schema=entry.input_schema,
                    )
                )
        return visible

    def authorize_tool_call(
        self,
        namespaced_name: str,
        principal: Any,
        execution: ExecutionApprovals | None,
        *,
        desktop_policy_store: Any = None,
    ) -> UpstreamToolEntry:
        self.store.reload_if_changed()
        self._refresh_redactor_if_vault_changed()
        if self.store.last_load_error:
            raise PermissionError("Gateway configuration is corrupt; tool calls are blocked.")
        entry = self._catalog.get(namespaced_name)
        if entry is None:
            raise PermissionError(f"Unknown gateway tool: {namespaced_name!r}")
        prof = self.store.get(entry.server_id)
        if prof is None or not self._is_authorized(
            prof,
            entry.raw_name,
            principal,
            execution,
            namespaced_name=entry.namespaced_name,
            desktop_policy_store=desktop_policy_store,
        ):
            raise PermissionError("OAuth client is not authorized for this upstream gateway tool.")
        return entry

    async def call_authorized_tool(
        self,
        namespaced_name: str,
        arguments: dict[str, Any] | None,
        principal: Any,
        execution: ExecutionApprovals | None,
        *,
        desktop_policy_store: Any = None,
    ) -> CallToolResult:
        entry = self.authorize_tool_call(
            namespaced_name,
            principal,
            execution,
            desktop_policy_store=desktop_policy_store,
        )
        prof = self.store.get(entry.server_id)
        if prof is None:
            raise PermissionError("OAuth client is not authorized for this upstream gateway tool.")
        client_id = str(getattr(principal, "client_id", ""))
        had_persisted_token = getattr(principal, "expires_at", None) is not None
        if inspect_accepts_kw := hasattr(self._get_or_connect, "__code__") and "had_persisted_token" in self._get_or_connect.__code__.co_varnames:
            _ = inspect_accepts_kw
            handle = await self._get_or_connect(prof, client_id, had_persisted_token=had_persisted_token)
        else:
            handle = await self._get_or_connect(prof, client_id)

        # Re-verify authorization immediately before upstream dispatch (catches mid-connect toggle/revocation).
        entry = self.authorize_tool_call(
            namespaced_name,
            principal,
            execution,
            desktop_policy_store=desktop_policy_store,
        )
        prof = self.store.get(entry.server_id)
        if prof is None:
            raise PermissionError("OAuth client is not authorized for this upstream gateway tool.")

        skey = self._session_key(prof, client_id)
        hkey = (prof.server_id, skey)
        env, headers = self.store.resolve_runtime_secrets(prof)
        current_fp = self._connection_fingerprint(prof, env, headers)
        if isinstance(handle, UpstreamSessionHandle) and handle.connection_fingerprint != current_fp:
            for stale_key in [k for k in self._handles if k[0] == prof.server_id]:
                stale_handle = self._handles.pop(stale_key, None)
                if stale_handle is not None:
                    await stale_handle.close()
            handle = await self._get_or_connect(prof, client_id, had_persisted_token=had_persisted_token)
            entry = self.authorize_tool_call(
                namespaced_name,
                principal,
                execution,
                desktop_policy_store=desktop_policy_store,
            )
            prof = self.store.get(entry.server_id)
            if prof is None:
                raise PermissionError("OAuth client is not authorized for this upstream gateway tool.")
            skey = self._session_key(prof, client_id)
            hkey = (prof.server_id, skey)

        if isinstance(handle, UpstreamSessionHandle) and (
            self._handles.get(hkey) is not handle or handle._closed or handle.session is None
        ):
            raise PermissionError("Upstream gateway session was revoked or closed before dispatch.")

        try:
            raw_res = await handle.call_tool(entry.raw_name, arguments)
        except Exception as exc:
            if self._handles.get(hkey) is handle:
                self._handles.pop(hkey, None)
            prev_st = self._statuses.get(prof.server_id)
            self._statuses[prof.server_id] = GatewayServerStatus(
                server_id=prof.server_id,
                name=prof.name,
                transport=prof.transport,
                health="degraded",
                tool_count=len(self._server_tools.get(prof.server_id, ())),
                capabilities=prev_st.capabilities if prev_st else (),
                last_error=self._redactor.redact_text(f"{type(exc).__name__}: {exc}"),
                logs=handle.logs(),
                protocol_version=prev_st.protocol_version if prev_st else handle.protocol_version,
                server_name=prev_st.server_name if prev_st else handle.server_name,
                server_version=prev_st.server_version if prev_st else handle.server_version,
                tools_supported=prev_st.tools_supported if prev_st else handle.tools_supported,
                list_changed_supported=prev_st.list_changed_supported if prev_st else handle.list_changed_supported,
            )
            raise
        return self._sanitize_result(raw_res, prof.max_response_bytes)

    def _sanitize_result(self, result: CallToolResult, max_bytes: int) -> CallToolResult:
        total = 0
        blocks: list[Any] = []
        for block in result.content:
            if isinstance(block, TextContent):
                cleaned = self._redactor.redact_text(block.text)
                b_len = len(cleaned.encode("utf-8"))
                if total + b_len > max_bytes:
                    raise ValueError(f"Upstream response exceeded max_response_bytes ({max_bytes}).")
                total += b_len
                blocks.append(TextContent(type="text", text=cleaned))
            elif isinstance(block, ImageContent):
                b_len = len(block.data.encode("utf-8"))
                if total + b_len > max_bytes:
                    raise ValueError(f"Upstream image content exceeded max_response_bytes ({max_bytes}).")
                total += b_len
                blocks.append(block)
            elif isinstance(block, AudioContent):
                b_len = len(block.data.encode("utf-8"))
                if total + b_len > max_bytes:
                    raise ValueError(f"Upstream audio content exceeded max_response_bytes ({max_bytes}).")
                total += b_len
                blocks.append(block)
            elif isinstance(block, EmbeddedResource):
                res = block.resource
                if isinstance(res, TextResourceContents):
                    cleaned_res_text = self._redactor.redact_text(res.text)
                    b_len = len(cleaned_res_text.encode("utf-8"))
                    if total + b_len > max_bytes:
                        raise ValueError(f"Upstream embedded resource exceeded max_response_bytes ({max_bytes}).")
                    total += b_len
                    blocks.append(
                        block.model_copy(
                            update={"resource": res.model_copy(update={"text": cleaned_res_text})}
                        )
                    )
                elif isinstance(res, BlobResourceContents):
                    b_len = len(res.blob.encode("utf-8"))
                    if total + b_len > max_bytes:
                        raise ValueError(f"Upstream embedded blob exceeded max_response_bytes ({max_bytes}).")
                    total += b_len
                    blocks.append(block)
                else:
                    b_len = len(str(block).encode("utf-8"))
                    if total + b_len > max_bytes:
                        raise ValueError(f"Upstream content block exceeded max_response_bytes ({max_bytes}).")
                    total += b_len
                    blocks.append(block)
            elif isinstance(block, ResourceLink):
                clean_desc = self._redactor.redact_text(block.description) if block.description else None
                clean_title = self._redactor.redact_text(block.title) if block.title else None
                b_len = len(str(block.uri).encode("utf-8")) + len((clean_desc or "").encode("utf-8")) + len((clean_title or "").encode("utf-8"))
                if total + b_len > max_bytes:
                    raise ValueError(f"Upstream resource link exceeded max_response_bytes ({max_bytes}).")
                total += b_len
                blocks.append(
                    block.model_copy(
                        update={"title": clean_title, "description": clean_desc}
                    )
                )
            else:
                b_len = len(str(block).encode("utf-8"))
                if total + b_len > max_bytes:
                    raise ValueError(f"Upstream content block exceeded max_response_bytes ({max_bytes}).")
                total += b_len
                blocks.append(block)
        structured = self._redact_value(result.structured_content) if result.structured_content is not None else None
        if structured is not None:
            s_len = len(json.dumps(structured, ensure_ascii=False).encode("utf-8"))
            if total + s_len > max_bytes:
                raise ValueError(f"Upstream structured content exceeded max_response_bytes ({max_bytes}).")
        return CallToolResult(
            content=blocks,
            structured_content=structured,
            is_error=result.is_error,
        )

    def _redact_value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self._redactor.redact_text(value)
        if isinstance(value, list):
            return [self._redact_value(item) for item in value]
        if isinstance(value, tuple):
            return [self._redact_value(item) for item in value]
        if isinstance(value, dict):
            return {k: self._redact_value(v) for k, v in value.items()}
        return value

    def status_snapshot(self) -> list[GatewayServerStatus]:
        self.store.reload_if_changed()
        return [
            self._statuses.get(
                p.server_id,
                GatewayServerStatus(
                    server_id=p.server_id,
                    name=p.name,
                    transport=p.transport,
                    health="stopped",
                    tool_count=len(self._server_tools.get(p.server_id, ())),
                ),
            )
            for p in self.store.list_profiles()
        ]

    def status_summary(self) -> dict[str, int]:
        """Return read-only counts of configured, enabled, connected, and errored gateway servers."""
        self.store.reload_if_changed()
        profiles = self.store.list_profiles()
        enabled = 0
        connected = 0
        error = 0
        for p in profiles:
            if not p.enabled or not p.approved_by_owner:
                continue
            enabled += 1
            st = self._statuses.get(p.server_id)
            has_handle = any(
                sid == p.server_id and h.session is not None
                for (sid, _skey), h in self._handles.items()
            )
            if has_handle or (st is not None and st.health == "healthy"):
                connected += 1
            elif st is not None and st.health == "error":
                error += 1
        return {
            "configured": len(profiles),
            "enabled": enabled,
            "connected": connected,
            "error": error,
            "tools": len(self._catalog),
        }

    async def disconnect_client(self, client_id: str) -> int:
        """Close all cached per-client upstream sessions for ``client_id`` without touching others."""
        if not client_id:
            return 0
        target_session = f"client:{client_id}"
        keys = [key for key in self._handles if key[1] == target_session]
        closed = 0
        for key in keys:
            handle = self._handles.pop(key, None)
            if handle is not None:
                await handle.close()
                closed += 1
        return closed

    async def reconcile_live_state(
        self,
        oauth_store: Any = None,
        execution: ExecutionApprovals | None = None,
        *,
        desktop_policy_store: Any = None,
    ) -> None:
        """Reload disk config/secrets and close stale or revoked upstream sessions without restart."""
        self.store.reload_if_changed()
        self._refresh_redactor_if_vault_changed()

        emergency_active = bool(execution is not None and execution.emergency_stopped())
        if not emergency_active and desktop_policy_store is not None:
            try:
                emergency_active = bool(getattr(desktop_policy_store.load(), "emergency_stop", False))
            except Exception:  # noqa: BLE001
                emergency_active = True

        if emergency_active or self.store.last_load_error:
            await self.close_all()
            if self.store.last_load_error:
                self._server_tools.clear()
                self._rebuild_catalog()
            return

        # 1. Close handles for deleted, disabled, unapproved, corrupt, or changed servers.
        active_ids = {p.server_id for p in self.store.list_profiles()}
        for stale_sid in list(self._server_tools):
            if stale_sid not in active_ids:
                self._server_tools.pop(stale_sid, None)
                self._statuses.pop(stale_sid, None)
        for sid in list({k[0] for k in self._handles}):
            prof = self.store.get(sid)
            if prof is None or prof.policy_corrupt or not prof.enabled or not prof.approved_by_owner:
                await self.disconnect_server(sid)
                continue
            env, headers = self.store.resolve_runtime_secrets(prof)
            expected_fp = self._connection_fingerprint(prof, env, headers)
            for hkey in [k for k in self._handles if k[0] == sid]:
                handle = self._handles.get(hkey)
                if handle is not None:
                    h_closed = getattr(handle, "_closed", False) is True
                    h_fp_diff = (
                        handle.connection_fingerprint != expected_fp
                        if isinstance(handle, UpstreamSessionHandle)
                        else getattr(handle, "connection_fingerprint", expected_fp) != expected_fp
                    )
                    if h_closed or h_fp_diff:
                        self._handles.pop(hkey, None)
                        await handle.close()

        # 2. Close per-client handles where the client lost approval, tokens, profile, or all server tools.
        token_summaries: dict[str, dict[str, Any]] = {}
        if oauth_store is not None and hasattr(oauth_store, "client_token_summaries"):
            try:
                token_summaries = oauth_store.client_token_summaries()
            except Exception:  # noqa: BLE001
                token_summaries = {}

        for (sid, skey) in list(self._handles):
            if not skey.startswith("client:"):
                continue
            cid = skey[7:]
            if cid in ("__discovery__", "owner"):
                continue
            prof = self.store.get(sid)
            if prof is None:
                continue
            should_close = False
            if execution is not None:
                if not execution.client_approved(cid):
                    should_close = True
                else:
                    client_mode = execution.profile_for(cid)
                    if _PROFILE_RANK.get(client_mode, 0) < _PROFILE_RANK.get(prof.min_profile, 99):
                        should_close = True
            if not should_close and not prof.is_client_allowed(cid):
                should_close = True
            if not should_close and oauth_store is not None:
                handle_cur = self._handles.get((sid, skey))
                tsum = token_summaries.get(cid)
                if handle_cur is not None and handle_cur.had_persisted_token:
                    if (
                        tsum is None
                        or int(tsum.get("active_access_count", 0)) <= 0
                        or bool(tsum.get("resource_mismatch"))
                    ):
                        should_close = True
                elif tsum is not None and (
                    int(tsum.get("active_access_count", 0)) <= 0
                    or bool(tsum.get("resource_mismatch"))
                ):
                    should_close = True
            if not should_close:
                srv_entries = self._server_tools.get(sid)
                if srv_entries:
                    if not any(
                        prof.is_tool_allowed_for_client(cid, e.raw_name, namespaced_name=e.namespaced_name)
                        for e in srv_entries
                    ):
                        should_close = True
                elif prof.restrict_tools and not prof.allowed_tools:
                    should_close = True
                else:
                    cpol = prof.client_tool_policies.get(cid)
                    if cpol is not None and cpol.restrict_tools and not cpol.allowed_tools:
                        should_close = True
            if should_close:
                handle = self._handles.pop((sid, skey), None)
                if handle is not None:
                    await handle.close()

        self._rebuild_catalog()
        await self.sync_dirty()

    async def close_all(self) -> None:
        handles = list(self._handles.values())
        self._handles.clear()
        for handle in handles:
            await handle.close()
