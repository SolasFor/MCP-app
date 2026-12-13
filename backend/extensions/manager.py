"""Lifecycle, verification, permissions, crash recovery, update/rollback, and catalog for Extensions."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from app.core.atomic_io import atomic_write_json
from app.core.redaction import SecretRedactor
from backend.extensions.models import (
    ALLOWED_EXTENSION_PERMISSIONS,
    EXTENSION_POLICY_EXPLICIT,
    EXTENSION_POLICY_UNIFIED,
    ExtensionManifest,
    ExtensionRuntimeStatus,
    ExtensionToolSpec,
    ExtensionVersionProvenance,
    InstalledExtension,
    check_api_compatibility,
    compare_semver,
    infer_provenance_from_legacy,
    migrate_extension_policy,
    normalize_disabled_tools,
    normalize_extension_access_mode,
    supports_caller_context,
    supports_contributions_v15,
    supports_declarative_ui_v14,
    supports_navigation_v16,
    validate_extension_id,
)
from backend.extensions.contributions import (
    _EMBEDDED_SLOT_TYPES,
    ExtensionContributionRegistry,
    parse_manifest_contributions,
)
from backend.extensions.hooks import ExtensionHookDispatcher, _BucketLimiter
from backend.agent_readiness import LIVE_ADAPTERS, MAX_AGE, AgentFacts, RouteFacts
from backend.extensions.providers import (
    WORKSPACE_PROVIDER,
    default_core_fallback,
    guarded_agent_reads,
    ExtensionServiceProviderRegistry,
    parse_manifest_service_providers,
    validate_diagnostics_supplement,
    validate_workspace_agent_capabilities,
    validate_workspace_agent_sessions,
)
from backend.extensions.ui_schema import (
    UiSchemaError,
    validate_action_payload,
    validate_action_response,
    validate_dashboard_widget_payload,
    validate_extension_island_event,
    validate_island_widget_payload,
    validate_page_activity_payload,
    validate_ui_tree,
    validate_widget_updated_payload,
)
from backend.extensions.packaging import (
    MANIFEST_FILE,
    SIGNATURE_FILE,
    PackagePreviewResult,
    bytes_sha256,
    compute_directory_digests,
    create_extension_zip,
    inspect_extension_zip,
    verify_and_extract_zip,
    verify_directory_digests,
)
from backend.extensions.runtime import ExtensionProcessHost
from backend.extensions.store import (
    ExtensionStore,
    ExtensionTrustStoreError,
    official_extensions_dir,
)


def _provenance_signer_key_id(prov: ExtensionVersionProvenance | None, verified_by: str = "") -> str:
    if prov is not None:
        if prov.signer_key_id:
            return prov.signer_key_id.strip()
        if prov.verified_by.startswith("ed25519:"):
            return prov.verified_by[len("ed25519:"):].strip()
    if verified_by.startswith("ed25519:"):
        return verified_by[len("ed25519:"):].strip()
    return ""


def _backup_signature_key_id(backup_dir: Path) -> str:
    sig_path = backup_dir / SIGNATURE_FILE
    if not sig_path.is_file():
        return ""
    try:
        sig_obj = json.loads(sig_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Corrupt backup signature metadata: {exc}") from exc
    if not isinstance(sig_obj, dict):
        raise RuntimeError("Malformed backup signature metadata")
    return str(sig_obj.get("key_id") or "").strip()

_OPENCODE_PROFILE_KEYS = (
    "provider",
    "allowed_providers",
    "allowed_models",
    "default_model",
    "auth_mode",
)
_OPENCODE_AGENTROUTER_MODEL_RE = re.compile(r"^agentrouter/[a-zA-Z0-9_.-]{1,128}$")
_DEFAULT_OPENCODE_MODEL = "agentrouter/gpt-6.2-sol"


def _normalize_opencode_profile_entry(mode: str, raw: dict[str, Any]) -> dict[str, Any]:
    raw_models = raw.get("allowed_models")
    if mode == "isolated":
        cur_auth = str(raw.get("auth_mode") or "")
        auth_mode = cur_auth if cur_auth in ("secret_store", "profile_db") else "secret_store"
        filtered_models = (
            [
                m
                for m in raw_models
                if isinstance(m, str) and _OPENCODE_AGENTROUTER_MODEL_RE.fullmatch(m) is not None
            ]
            if isinstance(raw_models, list)
            else []
        )
        if not filtered_models:
            filtered_models = [_DEFAULT_OPENCODE_MODEL]
        default_model = raw.get("default_model")
        if not isinstance(default_model, str) or default_model not in filtered_models:
            default_model = filtered_models[0]
        return {
            "provider": "agentrouter",
            "allowed_providers": ["agentrouter"],
            "allowed_models": filtered_models,
            "default_model": default_model,
            "auth_mode": auth_mode,
        }

    raw_provs = raw.get("allowed_providers")
    if isinstance(raw_provs, list):
        allowed_providers = [p for p in raw_provs if isinstance(p, str) and p.strip()]
    else:
        allowed_providers = []
    raw_prov = raw.get("provider")
    if not allowed_providers:
        allowed_providers = (
            [raw_prov] if isinstance(raw_prov, str) and raw_prov.strip() else ["agentrouter"]
        )
    provider = (
        raw_prov
        if isinstance(raw_prov, str) and raw_prov in allowed_providers
        else allowed_providers[0]
    )
    allowed_models = (
        [m for m in raw_models if isinstance(m, str) and m.strip()]
        if isinstance(raw_models, list)
        else []
    )
    if not allowed_models:
        allowed_models = [_DEFAULT_OPENCODE_MODEL]
    default_model = raw.get("default_model")
    if not isinstance(default_model, str) or default_model not in allowed_models:
        default_model = allowed_models[0]
    return {
        "provider": provider,
        "allowed_providers": allowed_providers,
        "allowed_models": allowed_models,
        "default_model": default_model,
        "auth_mode": "existing_profile",
    }


def _switch_opencode_profile_mode(
    oc_node: dict[str, Any], target_mode: str, *, prev_mode: str
) -> None:
    raw_profiles = oc_node.get("profiles")
    if raw_profiles is None:
        profiles: dict[str, dict[str, Any]] = {}
    elif not isinstance(raw_profiles, dict):
        raise ValueError("Invalid container for 'opencode.profiles' in owner-config.json")
    else:
        profiles = {}
        for pk, pv in raw_profiles.items():
            if pk not in ("isolated", "existing") or not isinstance(pv, dict):
                raise ValueError(f"Invalid opencode profile entry {pk!r} in owner-config.json")
            profiles[pk] = dict(pv)

    flat_fields = {k: oc_node[k] for k in _OPENCODE_PROFILE_KEYS if k in oc_node}
    if prev_mode not in profiles:
        profiles[prev_mode] = _normalize_opencode_profile_entry(prev_mode, flat_fields)
    if target_mode not in profiles:
        other_mode = "isolated" if target_mode == "existing" else "existing"
        profiles[target_mode] = _normalize_opencode_profile_entry(
            target_mode, profiles.get(other_mode, {})
        )

    for key in _OPENCODE_PROFILE_KEYS:
        oc_node.pop(key, None)
    oc_node["profile_mode"] = target_mode
    oc_node["profiles"] = profiles


def _redact_json_values(value: Any, redactor: SecretRedactor) -> Any:
    """Recursively redact string values without breaking JSON structure on quotes/backslashes."""
    if isinstance(value, str):
        return redactor.redact_text(value)
    if isinstance(value, list):
        return [_redact_json_values(item, redactor) for item in value]
    if isinstance(value, tuple):
        return [_redact_json_values(item, redactor) for item in value]
    if isinstance(value, dict):
        return {k: _redact_json_values(v, redactor) for k, v in value.items()}
    return value


DEFAULT_HIDDEN_CATALOG_IDS = frozenset({"git_manager"})


class _NoAgentSnapshot(Exception):
    """An embedded read cannot start a worker to discover a missing observation."""


class _AgentControlsRequired(_NoAgentSnapshot):
    """A standalone management page may probe a provider or open its exclusive archive."""


def _no_agent_data(locale: str) -> str:
    return "No agent snapshot" if locale.startswith("en") else "Нет сведений о сеансе"


class ExtensionManager:
    """Orchestrates out-of-process extensions with fail-closed trust, permissions, and rollback."""

    def __init__(
        self,
        store: ExtensionStore | None = None,
        *,
        catalog_dir: Path | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self.store = store or ExtensionStore()
        self.catalog_dir = Path(catalog_dir) if catalog_dir is not None else official_extensions_dir()
        self._redactor = redactor or SecretRedactor()
        self._lock = threading.RLock()
        self._lifecycle_locks_guard = threading.Lock()
        self._lifecycle_locks: dict[str, threading.RLock] = {}
        self._catalog_cache_lock = threading.Lock()
        self._catalog_cache_sig: tuple[Any, ...] | None = None
        self._catalog_cache_manifests: list[ExtensionManifest] = []
        self._owner_record_cache: dict[tuple[str, str, str, int], dict[str, Any]] = {}
        self._nav_pages_cache: tuple[str, str, list[dict[str, Any]]] | None = None
        self._dashboard_widgets_cache: tuple[str, str, list[dict[str, Any]]] | None = None
        self._island_widgets_cache: tuple[str, str, list[dict[str, Any]]] | None = None
        self._last_integrations_stamp: tuple[str, str] | None = None
        self._own_stamp_transitions: dict[str, tuple[str, str]] = {}
        self._hosts: dict[str, ExtensionProcessHost] = {}
        # A capability opt-in is not a grant: bind a confirmed running host to its existing epoch.
        self._snapshot_hosts: dict[str, tuple[ExtensionProcessHost, int, int]] = {}
        self._latest_observation: object | None = None
        self._agent_facts = AgentFacts()
        self._host_secret_fp: dict[str, str] = {}
        self._contextual_clients: dict[str, set[str]] = {}
        self._contextual_policy: dict[str, tuple[Any, ...]] = {}
        self._contextual_profiles: dict[str, dict[str, str]] = {}
        self._contextual_remote: dict[str, set[tuple[str, str, tuple[str, str]]]] = {}
        self._notif_lock = threading.Lock()
        self._notif_specs: dict[str, dict[str, Any]] = {}
        self._island_limiters: dict[str, _BucketLimiter] = {}
        self._activity_limiters: dict[str, _BucketLimiter] = {}
        self._dropped_notif_counts: dict[str, int] = {}
        self._page_activities: dict[str, dict[str, Any]] = {}
        self._island_listeners: list[Callable[[dict[str, Any]], None]] = []
        self._page_activity_listeners: list[Callable[[dict[str, Any]], None]] = []
        self.contributions = ExtensionContributionRegistry()
        self.hooks = ExtensionHookDispatcher(
            invoker=self._invoke_hook_worker,
            redactor=self._redactor,
            error_sink=self._record_hook_error,
        )
        self.providers = ExtensionServiceProviderRegistry()
        self._register_all_secrets()
        self.sync_integrations()

    def _lifecycle_lock_for(self, ext_id: str) -> threading.RLock:
        with self._lifecycle_locks_guard:
            lk = self._lifecycle_locks.get(ext_id)
            if lk is None:
                lk = threading.RLock()
                self._lifecycle_locks[ext_id] = lk
            return lk

    def _invalidate_metadata_caches(self) -> None:
        self._owner_record_cache.clear()
        self._nav_pages_cache = None
        self._dashboard_widgets_cache = None
        self._island_widgets_cache = None
        self._last_integrations_stamp = None

    def _register_all_secrets(self) -> None:
        for secret in self.store.collect_secret_values():
            self._redactor.register(secret)

    # ------------------------------------------------------------------ Catalog
    def _load_cached_catalog_manifests(self) -> list[ExtensionManifest]:
        if not self.catalog_dir.is_dir():
            return []
        sig_entries: list[tuple[str, int, int]] = []
        manifest_paths: list[Path] = []
        try:
            for child in sorted(self.catalog_dir.iterdir()):
                m_path = child / MANIFEST_FILE
                if not child.is_dir():
                    continue
                try:
                    st = m_path.stat()
                except OSError:
                    continue
                sig_entries.append((child.name, st.st_mtime_ns, st.st_size))
                manifest_paths.append(m_path)
        except OSError:
            return []

        sig = (str(self.catalog_dir), tuple(sig_entries))
        with self._catalog_cache_lock:
            if self._catalog_cache_sig == sig:
                return list(self._catalog_cache_manifests)

        parsed: list[ExtensionManifest] = []
        for m_path in manifest_paths:
            try:
                raw = json.loads(m_path.read_text(encoding="utf-8"))
                manifest = ExtensionManifest.from_dict(raw)
            except (OSError, ValueError, json.JSONDecodeError):
                continue
            if manifest.id == "starter_template" or manifest.category == "templates":
                continue
            parsed.append(manifest)

        with self._catalog_cache_lock:
            self._catalog_cache_sig = sig
            self._catalog_cache_manifests = list(parsed)
        return parsed

    def list_catalog(self, query: str = "", *, include_legacy: bool = False) -> list[dict[str, Any]]:
        """List official bundled extensions matching optional text query with mtime-invalidated manifest cache."""
        q = (query or "").strip().lower()
        installed = self.store.load_all()
        items: list[dict[str, Any]] = []
        for manifest in self._load_cached_catalog_manifests():
            if not include_legacy and manifest.id in DEFAULT_HIDDEN_CATALOG_IDS:
                continue
            if (
                q
                and q not in manifest.id.lower()
                and q not in manifest.name.lower()
                and q not in manifest.description.lower()
                and q not in manifest.category.lower()
                and q not in manifest.publisher.lower()
            ):
                continue
            rec = installed.get(manifest.id)
            items.append({
                "id": manifest.id,
                "name": manifest.name,
                "version": manifest.version,
                "api_version": manifest.api_version,
                "category": manifest.category,
                "publisher": manifest.publisher,
                "official": bool(manifest.official),
                "description": manifest.description,
                "descriptions": dict(manifest.descriptions),
                "permissions": list(manifest.permissions),
                "default_permissions": (
                    list(manifest.default_permissions)
                    if manifest.default_permissions is not None
                    else list(manifest.permissions)
                ),
                "tools": [t.name for t in manifest.tools],
                "ui_pages": [p.to_dict() for p in manifest.ui_pages],
                "has_dashboard_widget": manifest.dashboard_widget is not None,
                "has_service_providers": bool(manifest.service_providers),
                "dynamic_island": bool(manifest.dynamic_island),
                "supported_actions": [a.to_dict() for a in manifest.supported_actions],
                "contributions": [dict(c) for c in manifest.contributions],
                "installed": rec is not None,
                "installed_version": rec.manifest.version if rec is not None else "",
                "enabled": rec.enabled if rec is not None else False,
            })
        return items

    @staticmethod
    def is_client_allowed(
        ext: InstalledExtension,
        client_id: str,
        client_profile: str = "full",
        *,
        require_enabled: bool = True,
    ) -> tuple[bool, str]:
        """Return whether a caller (owner or OAuth client) may access an extension."""
        clean = ext.manifest.id
        if client_id != "owner":
            if require_enabled and not ext.enabled:
                return False, f"Extension {clean!r} is disabled"
            if client_profile == "safe":
                return False, "Safe OAuth profile cannot invoke extension tools"
            if ext.manifest.min_profile == "full" and client_profile != "full":
                return False, f"Extension {clean!r} requires full profile"
            if client_id not in ext.allowed_clients:
                return False, f"Client {client_id!r} is not allowed for extension {clean!r}"
        return True, ""

    @staticmethod
    def is_tool_allowed(
        ext: InstalledExtension,
        tool_spec: ExtensionToolSpec,
        client_id: str,
        client_profile: str = "full",
    ) -> tuple[bool, str]:
        """Return whether a caller may execute a specific extension tool."""
        clean = ext.manifest.id
        if tool_spec.name in ext.disabled_tools:
            return (
                False,
                f"Tool {tool_spec.name!r} is globally disabled for extension {clean!r}",
            )
        if tool_spec.permission and tool_spec.permission not in ext.granted_permissions:
            return (
                False,
                f"Extension {clean!r} lacks owner permission {tool_spec.permission!r} for tool {tool_spec.name!r}",
            )
        return True, ""

    @staticmethod
    def _extension_revoked_key_id(
        ext: InstalledExtension,
        *,
        revoked: dict[str, Any],
    ) -> str:
        key_id = _provenance_signer_key_id(ext.provenance, ext.verified_by)
        if key_id and key_id in revoked:
            return key_id
        return ""

    def _assert_extension_not_revoked_locked(
        self,
        ext: InstalledExtension,
        *,
        revoked: dict[str, Any] | None = None,
    ) -> None:
        rev_map = revoked if revoked is not None else self.store.revoked_keys()
        key_id = self._extension_revoked_key_id(ext, revoked=rev_map)
        if key_id:
            raise PermissionError(
                f"Extension {ext.manifest.id!r} was signed by revoked key {key_id!r}; "
                "update to a trusted package or uninstall"
            )

    def revoke_trusted_key(
        self,
        key_id: str,
        *,
        reason: str = "",
        expected_stamp: str | None = None,
    ) -> int:
        """Persistently revoke an Ed25519 key and immediately stop any active workers signed by it.

        Installed extension directories and user `data/<id>` directories are never auto-deleted.
        """
        clean_key = (key_id or "").strip()
        detached: list[ExtensionProcessHost] = []
        with self.store.lock(), self._lock:
            self._invalidate_metadata_caches()
            try:
                self.store.revoke_trusted_key(clean_key, reason=reason, expected_stamp=expected_stamp)
            except ExtensionTrustStoreError:
                for ext_id in tuple(self._hosts):
                    h = self._detach_host_locked(ext_id)
                    if h is not None:
                        detached.append(h)
                self._stop_detached_hosts(detached)
                raise
            installed = self.store.load_all()
            stopped = 0
            for ext_id in tuple(self._hosts):
                ext = installed.get(ext_id)
                if ext is None or _provenance_signer_key_id(ext.provenance, ext.verified_by) == clean_key:
                    h = self._detach_host_locked(ext_id)
                    if h is not None:
                        detached.append(h)
                    stopped += 1
        self._stop_detached_hosts(detached)
        return stopped

    def list_extensions(
        self,
        query: str = "",
        *,
        client_id: str | None = None,
        client_profile: str = "full",
    ) -> list[dict[str, Any]]:
        """List installed extensions with live worker status, optionally scoped to an OAuth client."""
        q = (query or "").strip().lower()
        items: list[dict[str, Any]] = []
        is_non_owner = client_id is not None and client_id != "owner"
        with self.store.lock(), self._lock:
            all_installed = self.store.load_all()
            reg_stamp = self.store.registry_stamp()
            trust_store_error = ""
            try:
                revoked_map = self.store.revoked_keys()
            except ExtensionTrustStoreError as exc:
                if is_non_owner:
                    raise
                trust_store_error = str(exc)
                revoked_map = {}
            for ext in all_installed.values():
                if q and q not in ext.manifest.id.lower() and q not in ext.manifest.name.lower():
                    continue
                key_revoked = bool(self._extension_revoked_key_id(ext, revoked=revoked_map))
                if is_non_owner:
                    assert client_id is not None
                    if key_revoked:
                        continue
                    allowed, _reason = self.is_client_allowed(ext, client_id, client_profile)
                    if not allowed:
                        continue
                    visible_tools = [
                        t
                        for t in ext.manifest.tools
                        if self.is_tool_allowed(ext, t, client_id, client_profile)[0]
                    ]
                    allowed_clients_out = [client_id] if client_id in ext.allowed_clients else []
                    approved_tools_out = [t.name for t in visible_tools]
                else:
                    visible_tools = list(ext.manifest.tools)
                    allowed_clients_out = list(ext.allowed_clients)
                    approved_tools_out = [
                        t.name for t in ext.manifest.tools if t.name not in ext.disabled_tools
                    ]

                st = self._status_locked(ext)
                owner_cfg_mtime = 0
                if not is_non_owner and ext.manifest.owner_settings:
                    cfg_p = Path(ext.data_dir or self.store.data_dir(ext.manifest.id)) / "owner-config.json"
                    try:
                        owner_cfg_mtime = cfg_p.stat().st_mtime_ns
                    except OSError:
                        owner_cfg_mtime = 0
                cache_key = (
                    ext.manifest.id,
                    reg_stamp,
                    f"{int(key_revoked)}:{trust_store_error}",
                    owner_cfg_mtime,
                )
                if not is_non_owner and cache_key in self._owner_record_cache:
                    cached_rec = dict(self._owner_record_cache[cache_key])
                    cached_rec["runtime"] = st.to_dict()
                    items.append(cached_rec)
                    continue

                prov = ext.provenance or infer_provenance_from_legacy(
                    manifest=ext.manifest,
                    raw_source=ext.source,
                    verified_by=ext.verified_by,
                    package_sha256=ext.package_sha256,
                    installed_at=ext.installed_at,
                )
                record: dict[str, Any] = {
                    "id": ext.manifest.id,
                    "name": ext.manifest.name,
                    "version": ext.manifest.version,
                    "api_version": ext.manifest.api_version,
                    "category": ext.manifest.category,
                    "publisher": ext.manifest.publisher,
                    "publisher_verified": prov.publisher_verified,
                    "description": ext.manifest.description,
                    "descriptions": dict(ext.manifest.descriptions),
                    "official": ext.is_trusted_official,
                    "manifest_official_claimed": bool(ext.manifest.official),
                    "signing_key_revoked": key_revoked,
                    "trust_store_error": trust_store_error,
                    "enabled": ext.enabled,
                    "source": ext.source,
                    "verification_method": prov.verification_method,
                    "signer_key_id": prov.signer_key_id,
                    "verified_by": ext.verified_by,
                    "package_sha256": ext.package_sha256,
                    "min_profile": ext.manifest.min_profile,
                    "requested_permissions": list(ext.manifest.permissions),
                    "granted_permissions": list(ext.granted_permissions),
                    "allowed_clients": allowed_clients_out,
                    "approved_tools": approved_tools_out,
                    "policy_version": int(ext.policy_version),
                    "tools": [t.to_dict() for t in visible_tools],
                    "ui_components": [c.to_dict() for c in ext.manifest.ui_components],
                    "secret_keys": list(ext.manifest.secret_keys),
                    "previous_version": ext.previous_version,
                    "provenance": prov.to_dict(),
                    "previous_provenance": ext.previous_provenance.to_dict() if ext.previous_provenance is not None else None,
                    "registry_stamp": reg_stamp,
                    "runtime": st.to_dict(),
                }
                if not is_non_owner:
                    record["disabled_tools"] = list(ext.disabled_tools)
                    record["configured_secret_keys"] = list(
                        self.store.configured_secret_keys(ext.manifest.id, ext.manifest.secret_keys)
                    )
                    if ext.manifest.owner_settings:
                        record["owner_settings"] = self.get_owner_settings(ext.manifest.id)
                    record["ui_pages"] = [p.to_dict() for p in ext.manifest.ui_pages]
                    record["dashboard_widget"] = (
                        ext.manifest.dashboard_widget.to_dict()
                        if ext.manifest.dashboard_widget is not None
                        else None
                    )
                    record["dashboard_widget_enabled"] = bool(
                        ext.dashboard_widget_enabled and ext.manifest.dashboard_widget is not None
                    )
                    record["disabled_contributions"] = list(ext.disabled_contributions)
                    record["approved_service_providers"] = list(ext.approved_service_providers)
                    record["contributions"] = [dict(c) for c in ext.manifest.contributions]
                    record["hooks"] = list(ext.manifest.hooks)
                    record["service_providers"] = [dict(sp) for sp in ext.manifest.service_providers]
                    record["dynamic_island"] = bool(ext.manifest.dynamic_island)
                    record["supported_actions"] = [a.to_dict() for a in ext.manifest.supported_actions]
                    if len(self._owner_record_cache) > 128:
                        self._owner_record_cache.clear()
                    self._owner_record_cache[cache_key] = dict(record)
                items.append(record)
        return items

    def info(
        self,
        ext_id: str,
        *,
        client_id: str | None = None,
        client_profile: str = "full",
    ) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            if client_id is not None and client_id != "owner":
                self._assert_extension_not_revoked_locked(ext)
                allowed, reason = self.is_client_allowed(ext, client_id, client_profile)
                if not allowed:
                    raise PermissionError(reason)
            for item in self.list_extensions(client_id=client_id, client_profile=client_profile):
                if item["id"] == clean:
                    return item
        raise KeyError(f"Extension not installed: {clean}")

    # ------------------------------------------------------------------ Install / Update / Rollback
    def inspect_zip(self, zip_path: Path) -> PackagePreviewResult:
        """Inspect an extension ZIP package without extracting or executing code."""
        clean_zip = Path(zip_path)
        try:
            trusted, revoked = self.store.key_trust_snapshot()
        except ExtensionTrustStoreError as exc:
            base = inspect_extension_zip(
                clean_zip,
                trusted_keys={},
                revoked_keys=frozenset(),
            )
            return PackagePreviewResult(
                zip_path=base.zip_path,
                package_sha256=base.package_sha256,
                structure_valid=base.structure_valid,
                structure_error=base.structure_error,
                manifest=base.manifest,
                signature_status="invalid",
                signature_error=str(exc),
                verified_by="",
                requires_sha_pin=False,
                file_count=base.file_count,
                total_bytes=base.total_bytes,
                source_kind=base.source_kind,
                verification_method=base.verification_method,
                signer_key_id="",
                manifest_official_claimed=base.manifest_official_claimed,
                warnings=(*base.warnings, str(exc)),
            )
        return inspect_extension_zip(
            clean_zip,
            trusted_keys=trusted,
            revoked_keys=set(revoked.keys()),
        )

    def _install_zip_locked(
        self,
        zip_path: Path,
        *,
        expected_sha256: str = "",
        owner_confirmed: bool = False,
        grant_permissions: tuple[str, ...] | None = None,
        allowed_clients: tuple[str, ...] = (),
        approved_tools: tuple[str, ...] = (),
        access_mode: str = "allowlist",
        policy_version: int = EXTENSION_POLICY_UNIFIED,
        disabled_tools: tuple[str, ...] = (),
        bundled_official: bool = False,
    ) -> str:
        self.store.assert_writable()
        locked_stamp = self.store.registry_stamp()
        staging = self.store.base_dir / f".stage_{os.getpid()}_{secrets.token_hex(6)}"
        target_dir: Path | None = None
        target_existed = False
        try:
            trusted, revoked = self.store.key_trust_snapshot()
            ver = verify_and_extract_zip(
                Path(zip_path),
                staging,
                trusted_keys=trusted,
                revoked_keys=set(revoked.keys()),
                expected_sha256=expected_sha256,
                owner_confirmed=owner_confirmed,
            )
            compat_ok, compat_msg = check_api_compatibility(ver.manifest.api_version)
            if not compat_ok:
                raise ValueError(compat_msg)
            existing = self.store.get(ver.manifest.id, strict=True)
            if existing is not None:
                raise ValueError(f"Extension {ver.manifest.id!r} already installed; use update_zip()")

            target_dir = self.store.version_dir(ver.manifest.id, ver.manifest.version)
            target_existed = target_dir.exists()
            self.store.copy_tree_clean(staging, target_dir)
            data_dir = self.store.data_dir(ver.manifest.id)
            granted = self._normalize_granted(ver.manifest, grant_permissions)
            valid_tools = {t.name for t in ver.manifest.tools}
            norm_clients = tuple(
                dict.fromkeys(c.strip() for c in allowed_clients if c and c.strip())
            )
            norm_disabled = normalize_disabled_tools(ver.manifest, disabled_tools)
            norm_mode = normalize_extension_access_mode(access_mode)
            if (
                isinstance(policy_version, bool)
                or policy_version != EXTENSION_POLICY_UNIFIED
                or approved_tools
                or norm_mode == "full"
            ):
                eff_ver = (
                    policy_version
                    if (isinstance(policy_version, bool) or policy_version != EXTENSION_POLICY_UNIFIED)
                    else EXTENSION_POLICY_EXPLICIT
                )
                norm_ver, norm_clients, norm_disabled, _ = migrate_extension_policy(
                    ver.manifest,
                    raw_policy_version=eff_ver,
                    raw_access_mode=access_mode,
                    raw_allowed_clients=norm_clients,
                    raw_approved_tools=tuple(t for t in approved_tools if t in valid_tools),
                    raw_disabled_tools=norm_disabled,
                )
            else:
                norm_ver = EXTENSION_POLICY_UNIFIED
            now = time.time()
            if bundled_official:
                verified_by = f"official:{bytes_sha256(ver.package_sha256.encode('ascii'))[:12]}"
                prov = ExtensionVersionProvenance(
                    version=ver.manifest.version,
                    source="bundled_official",
                    verification_method="bundled_official",
                    package_sha256=ver.package_sha256,
                    verified_by=verified_by,
                    signer_key_id="",
                    publisher=ver.manifest.publisher,
                    publisher_verified=bool(ver.manifest.official),
                    manifest_official_claimed=bool(ver.manifest.official),
                    installed_at=now,
                )
            else:
                verified_by = ver.verified_by
                prov = ExtensionVersionProvenance(
                    version=ver.manifest.version,
                    source=ver.source_kind,
                    verification_method=ver.verification_method,
                    package_sha256=ver.package_sha256,
                    verified_by=verified_by,
                    signer_key_id=ver.signer_key_id,
                    publisher=ver.manifest.publisher,
                    publisher_verified=False,
                    manifest_official_claimed=bool(ver.manifest.official),
                    installed_at=now,
                )
            rec = InstalledExtension(
                manifest=ver.manifest,
                enabled=False,
                source=prov.source,
                package_sha256=ver.package_sha256,
                verified_by=verified_by,
                granted_permissions=granted,
                allowed_clients=norm_clients,
                approved_tools=(),
                disabled_tools=norm_disabled,
                policy_version=norm_ver,
                access_mode="allowlist",
                install_dir=str(target_dir),
                data_dir=str(data_dir),
                previous_version="",
                installed_at=now,
                updated_at=now,
                provenance=prov,
                previous_provenance=None,
            )
            self._upsert_record(rec, locked_stamp)
            self.store.append_log(
                ver.manifest.id,
                f"Installed v{ver.manifest.version} ({prov.source}:{verified_by}, sha256={ver.package_sha256[:12]})",
                redactor=self._redactor,
            )
            return ver.manifest.id
        except BaseException:
            if target_dir is not None and not target_existed and target_dir.exists():
                shutil.rmtree(target_dir, ignore_errors=True)
            raise
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    def install_zip(
        self,
        zip_path: Path,
        *,
        expected_sha256: str = "",
        owner_confirmed: bool = False,
        grant_permissions: tuple[str, ...] | None = None,
        enable_after_install: bool = False,
        allowed_clients: tuple[str, ...] = (),
        approved_tools: tuple[str, ...] = (),
        access_mode: str = "allowlist",
        policy_version: int = EXTENSION_POLICY_UNIFIED,
        disabled_tools: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """Verify, check compatibility, extract, and register a packaged extension ZIP."""
        with self.store.lock(), self._lock:
            ext_id = self._install_zip_locked(
                zip_path,
                expected_sha256=expected_sha256,
                owner_confirmed=owner_confirmed,
                grant_permissions=grant_permissions,
                allowed_clients=allowed_clients,
                approved_tools=approved_tools,
                access_mode=access_mode,
                policy_version=policy_version,
                disabled_tools=disabled_tools,
                bundled_official=False,
            )
            if not enable_after_install:
                result = self.info(ext_id)
        if enable_after_install:
            result = self.enable(ext_id)
        self._dispatch_lifecycle_hook(ext_id, "installed", str(result.get("version") or ""))
        return result

    def _dispatch_lifecycle_hook(self, ext_id: str, lifecycle_event: str, version: str = "") -> None:
        try:
            self.dispatch_hook(
                "extension.lifecycle",
                {"extension_id": ext_id, "event": lifecycle_event, "version": version},
            )
        except Exception:  # noqa: BLE001
            pass

    def install_official(
        self,
        ext_id: str,
        *,
        grant_permissions: tuple[str, ...] | None = None,
        enable_after_install: bool = True,
    ) -> dict[str, Any]:
        """Install an official bundled extension from `extensions_official/` using verified packaging."""
        clean = validate_extension_id(ext_id)
        src_dir = (self.catalog_dir / clean).resolve()
        if not src_dir.is_dir() or not (src_dir / MANIFEST_FILE).is_file():
            raise KeyError(f"Official extension not found in catalog: {clean}")
        manifest_obj = ExtensionManifest.from_dict(
            json.loads((src_dir / MANIFEST_FILE).read_text(encoding="utf-8"))
        )
        effective_perms = (
            grant_permissions
            if grant_permissions is not None
            else (
                manifest_obj.default_permissions
                if manifest_obj.default_permissions is not None
                else tuple(manifest_obj.permissions)
            )
        )
        with self._lifecycle_lock_for(clean):
            with self.store.lock(), self._lock:
                tmp_zip = self.store.base_dir / f".official_{clean}_{os.getpid()}_{secrets.token_hex(6)}.zip"
                try:
                    sha = create_extension_zip(src_dir, tmp_zip)
                    self._install_zip_locked(
                        tmp_zip,
                        expected_sha256=sha,
                        owner_confirmed=True,
                        grant_permissions=effective_perms,
                        bundled_official=True,
                    )
                finally:
                    tmp_zip.unlink(missing_ok=True)
                if not enable_after_install:
                    result = self.info(clean)
            if enable_after_install:
                result = self.enable(clean)
        self._dispatch_lifecycle_hook(clean, "installed", str(result.get("version") or ""))
        return result

    def update_zip(
        self,
        ext_id: str,
        zip_path: Path,
        *,
        expected_sha256: str = "",
        owner_confirmed: bool = False,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        """Update an existing extension while preserving its data directory and creating verified rollback backup."""
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            self.store.assert_writable(expected_stamp=expected_stamp)
            existing = self.store.get(clean, strict=True)
            if existing is None:
                raise KeyError(f"Extension not installed: {clean}")
            locked_stamp = self.store.registry_stamp()
            was_enabled = existing.enabled

            staging = self.store.base_dir / f".stage_upd_{clean}_{os.getpid()}_{secrets.token_hex(6)}"
            new_dir: Path | None = None
            new_dir_existed = False
            try:
                trusted, revoked = self.store.key_trust_snapshot()
                ver = verify_and_extract_zip(
                    Path(zip_path),
                    staging,
                    trusted_keys=trusted,
                    revoked_keys=set(revoked.keys()),
                    expected_sha256=expected_sha256,
                    owner_confirmed=owner_confirmed,
                )
                if ver.manifest.id != clean:
                    raise ValueError(f"Update package id {ver.manifest.id!r} != {clean!r}")
                compat_ok, compat_msg = check_api_compatibility(ver.manifest.api_version)
                if not compat_ok:
                    raise ValueError(compat_msg)
                if compare_semver(ver.manifest.version, existing.manifest.version) <= 0:
                    raise ValueError(
                        f"Downgrade or equal version update rejected ({existing.manifest.version} -> {ver.manifest.version}); use rollback for previous release"
                    )

                old_dir = Path(existing.install_dir)
                backup_digests: dict[str, str] = {}
                if old_dir.is_dir():
                    backup = self.store.backup_dir(clean, existing.manifest.version)
                    self.store.copy_tree_clean(old_dir, backup)
                    backup_digests = compute_directory_digests(backup, exclude_sig_files=False)

                old_prov = existing.provenance or infer_provenance_from_legacy(
                    manifest=existing.manifest,
                    raw_source=existing.source,
                    verified_by=existing.verified_by,
                    package_sha256=existing.package_sha256,
                    installed_at=existing.installed_at,
                )
                prev_prov = ExtensionVersionProvenance(
                    version=existing.manifest.version,
                    source=old_prov.source,
                    verification_method=old_prov.verification_method,
                    package_sha256=old_prov.package_sha256 or existing.package_sha256,
                    verified_by=old_prov.verified_by or existing.verified_by,
                    signer_key_id=old_prov.signer_key_id,
                    publisher=old_prov.publisher or existing.manifest.publisher,
                    publisher_verified=old_prov.publisher_verified,
                    manifest_official_claimed=old_prov.manifest_official_claimed,
                    installed_at=old_prov.installed_at or existing.installed_at,
                    backup_file_digests=backup_digests,
                )

                new_dir = self.store.version_dir(clean, ver.manifest.version)
                new_dir_existed = new_dir.exists()
                self.store.copy_tree_clean(staging, new_dir)

                # Keep only previously granted permissions that still exist in new manifest.
                kept_perms = tuple(p for p in existing.granted_permissions if p in ver.manifest.permissions)
                old_tool_names = {t.name for t in existing.manifest.tools}
                new_tool_names = {t.name for t in ver.manifest.tools}
                added_tools = new_tool_names - old_tool_names
                disabled_set = set(existing.disabled_tools)
                if added_tools and existing.allowed_clients:
                    # Never auto-expose newly introduced tools to authorized remote clients without owner review.
                    newly_blocked = sorted(added_tools - disabled_set)
                    disabled_set.update(added_tools)
                    if newly_blocked:
                        self.store.append_log(
                            clean,
                            f"Update added tools {newly_blocked}; kept disabled until owner review",
                            redactor=self._redactor,
                        )
                next_disabled = normalize_disabled_tools(ver.manifest, disabled_set)
                now = time.time()
                # ZIP updates NEVER inherit prior bundled_official trust.
                new_prov = ExtensionVersionProvenance(
                    version=ver.manifest.version,
                    source=ver.source_kind,
                    verification_method=ver.verification_method,
                    package_sha256=ver.package_sha256,
                    verified_by=ver.verified_by,
                    signer_key_id=ver.signer_key_id,
                    publisher=ver.manifest.publisher,
                    publisher_verified=False,
                    manifest_official_claimed=bool(ver.manifest.official),
                    installed_at=now,
                )
                kept_contrib_ids = {
                    c.id for c in parse_manifest_contributions(ver.manifest)[0]
                }
                kept_disabled_contribs = tuple(
                    cid for cid in existing.disabled_contributions if cid in kept_contrib_ids
                )
                kept_contracts = {
                    sp.contract
                    for sp in parse_manifest_service_providers(
                        ver.manifest.service_providers,
                        declared_permissions=ver.manifest.permissions,
                        extension_id=ver.manifest.id,
                        extension_name=ver.manifest.name,
                    )[0]
                }
                kept_approved_providers = tuple(
                    c for c in existing.approved_service_providers if c in kept_contracts
                )
                rec = InstalledExtension(
                    manifest=ver.manifest,
                    enabled=was_enabled,
                    source=new_prov.source,
                    package_sha256=ver.package_sha256,
                    verified_by=ver.verified_by,
                    granted_permissions=kept_perms,
                    allowed_clients=existing.allowed_clients,
                    approved_tools=(),
                    disabled_tools=next_disabled,
                    policy_version=EXTENSION_POLICY_UNIFIED,
                    access_mode="allowlist",
                    install_dir=str(new_dir),
                    data_dir=existing.data_dir or str(self.store.data_dir(clean)),
                    previous_version=existing.manifest.version,
                    installed_at=existing.installed_at,
                    updated_at=now,
                    provenance=new_prov,
                    previous_provenance=prev_prov,
                    dashboard_widget_enabled=bool(
                        existing.dashboard_widget_enabled and ver.manifest.dashboard_widget is not None
                    ),
                    disabled_contributions=kept_disabled_contribs,
                    approved_service_providers=kept_approved_providers,
                )
                self._stop_host_locked(clean)
                self._upsert_record(rec, locked_stamp)
                self.store.append_log(
                    clean,
                    f"Updated v{existing.manifest.version} -> v{ver.manifest.version} ({new_prov.source})",
                    redactor=self._redactor,
                )
                if was_enabled:
                    self._ensure_host_started_locked(rec)
            except BaseException:
                if new_dir is not None and not new_dir_existed and new_dir.exists():
                    shutil.rmtree(new_dir, ignore_errors=True)
                raise
            finally:
                shutil.rmtree(staging, ignore_errors=True)

            result = self.info(clean)
        self._dispatch_lifecycle_hook(clean, "updated", str(result.get("version") or ""))
        return result

    def rollback(
        self,
        ext_id: str,
        *,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        """Restore the previous installed version after verifying backup integrity, trust, and provenance."""
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            self.store.assert_writable(expected_stamp=expected_stamp)
            existing = self.store.get(clean, strict=True)
            if existing is None:
                raise KeyError(f"Extension not installed: {clean}")
            locked_stamp = self.store.registry_stamp()
            if not existing.previous_version or existing.previous_provenance is None:
                raise RuntimeError("No verified previous version backup available for rollback")
            prev_prov = existing.previous_provenance
            backup = self.store.backup_dir(clean, existing.previous_version)
            if not backup.is_dir() or not (backup / MANIFEST_FILE).is_file():
                raise RuntimeError("Backup directory missing or incomplete")

            revoked_map = self.store.revoked_keys()
            prev_key = _provenance_signer_key_id(prev_prov, prev_prov.verified_by)
            sig_key = _backup_signature_key_id(backup)
            if prev_key and sig_key and prev_key != sig_key:
                raise RuntimeError("Backup signature key ID does not match recorded rollback provenance")
            for candidate_key in (prev_key, sig_key):
                if candidate_key and candidate_key in revoked_map:
                    raise PermissionError(
                        f"Refusing rollback of {clean!r} to v{existing.previous_version}: "
                        f"signing key {candidate_key!r} is revoked"
                    )

            verify_directory_digests(backup, prev_prov.backup_file_digests)

            restored_manifest = ExtensionManifest.from_dict(
                json.loads((backup / MANIFEST_FILE).read_text(encoding="utf-8"))
            )
            if restored_manifest.version != existing.previous_version or restored_manifest.id != clean:
                raise RuntimeError("Backup manifest identity/version does not match recorded rollback metadata")
            was_enabled = existing.enabled

            restored_dir = self.store.version_dir(clean, restored_manifest.version)
            restored_existed = restored_dir.exists()
            try:
                self.store.copy_tree_clean(backup, restored_dir)
                kept_perms = tuple(p for p in existing.granted_permissions if p in restored_manifest.permissions)
                restored_prov = ExtensionVersionProvenance(
                    version=prev_prov.version,
                    source=prev_prov.source,
                    verification_method=prev_prov.verification_method,
                    package_sha256=prev_prov.package_sha256,
                    verified_by=prev_prov.verified_by,
                    signer_key_id=prev_prov.signer_key_id,
                    publisher=prev_prov.publisher or restored_manifest.publisher,
                    publisher_verified=prev_prov.publisher_verified,
                    manifest_official_claimed=prev_prov.manifest_official_claimed,
                    installed_at=prev_prov.installed_at,
                    backup_file_digests={},
                )
                rec = InstalledExtension(
                    manifest=restored_manifest,
                    enabled=was_enabled,
                    source=restored_prov.source,
                    package_sha256=restored_prov.package_sha256,
                    verified_by=restored_prov.verified_by,
                    granted_permissions=kept_perms,
                    allowed_clients=existing.allowed_clients,
                    approved_tools=(),
                    disabled_tools=normalize_disabled_tools(restored_manifest, existing.disabled_tools),
                    policy_version=EXTENSION_POLICY_UNIFIED,
                    access_mode="allowlist",
                    install_dir=str(restored_dir),
                    data_dir=existing.data_dir or str(self.store.data_dir(clean)),
                    previous_version="",
                    installed_at=existing.installed_at,
                    updated_at=time.time(),
                    provenance=restored_prov,
                    previous_provenance=None,
                    dashboard_widget_enabled=bool(
                        existing.dashboard_widget_enabled and restored_manifest.dashboard_widget is not None
                    ),
                )
                self._stop_host_locked(clean)
                self._upsert_record(rec, locked_stamp)
                self.store.append_log(
                    clean,
                    f"Rolled back to v{restored_manifest.version} ({restored_prov.source})",
                    redactor=self._redactor,
                )
                if was_enabled:
                    self._ensure_host_started_locked(rec)
            except BaseException:
                if not restored_existed and restored_dir.exists() and str(restored_dir) != existing.install_dir:
                    shutil.rmtree(restored_dir, ignore_errors=True)
                raise

            result = self.info(clean)
        self._dispatch_lifecycle_hook(clean, "rolled_back", str(result.get("version") or ""))
        return result

    def uninstall(
        self,
        ext_id: str,
        *,
        keep_data: bool = True,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        removed_ver = ""
        with self._lifecycle_lock_for(clean):
            with self.store.lock(), self._lock:
                self.store.assert_writable(expected_stamp=expected_stamp)
                locked_stamp = self.store.registry_stamp()
                removed = self._remove_record(clean, locked_stamp)
                if removed is None:
                    raise KeyError(f"Extension not installed: {clean}")
                removed_ver = str(removed.manifest.version or "")
                detached_host = self._detach_host_locked(clean)
            if detached_host is not None:
                detached_host.stop()
            shutil.rmtree(self.store.installed_root / clean, ignore_errors=True)
            shutil.rmtree(self.store.backups_root / clean, ignore_errors=True)
            if not keep_data:
                shutil.rmtree(self.store.data_root / clean, ignore_errors=True)
            res = {"id": clean, "uninstalled": True, "kept_data": keep_data}
        self._dispatch_lifecycle_hook(clean, "uninstalled", removed_ver)
        return res

    # ------------------------------------------------------------------ Permissions & Secrets
    @staticmethod
    def _normalize_granted(manifest: ExtensionManifest, requested: tuple[str, ...] | None) -> tuple[str, ...]:
        if requested is None:
            return ()
        valid: list[str] = []
        for perm in requested:
            if perm in manifest.permissions and perm in ALLOWED_EXTENSION_PERMISSIONS and perm not in valid:
                valid.append(perm)
        return tuple(valid)

    def _record_own_stamp_transition_locked(
        self, before_stamp: str, after_stamp: str, mutated_ext_id: str
    ) -> None:
        if not before_stamp or not after_stamp or before_stamp == after_stamp:
            return
        if len(self._own_stamp_transitions) >= 32:
            oldest_key = next(iter(self._own_stamp_transitions))
            self._own_stamp_transitions.pop(oldest_key, None)
        self._own_stamp_transitions[before_stamp] = (after_stamp, mutated_ext_id)

    def _resolve_expected_stamp_for_ext_locked(
        self, ext_id: str, expected_stamp: str | None
    ) -> str | None:
        """Advance expected_stamp only across this manager's own concurrent mutations of OTHER extensions."""
        if expected_stamp is None:
            return None
        actual = self.store.registry_stamp()
        cur = expected_stamp
        hops = 0
        while cur != actual and cur in self._own_stamp_transitions and hops < 32:
            nxt, touched_id = self._own_stamp_transitions[cur]
            if touched_id == ext_id:
                return expected_stamp
            cur = nxt
            hops += 1
        return cur

    def _upsert_record(self, ext: InstalledExtension, expected_stamp: str | None = None) -> None:
        self._invalidate_metadata_caches()
        before_stamp = self.store.registry_stamp()
        if expected_stamp is not None and getattr(self.store.upsert, "__func__", None) is ExtensionStore.upsert:
            self.store.upsert(ext, expected_stamp=expected_stamp)
        else:
            self.store.upsert(ext)
        after_stamp = self.store.registry_stamp()
        self._record_own_stamp_transition_locked(before_stamp, after_stamp, ext.manifest.id)
        self._sync_integrations_locked()

    def _remove_record(
        self, ext_id: str, expected_stamp: str | None = None
    ) -> InstalledExtension | None:
        self._invalidate_metadata_caches()
        before_stamp = self.store.registry_stamp()
        if expected_stamp is not None and getattr(self.store.remove, "__func__", None) is ExtensionStore.remove:
            removed = self.store.remove(ext_id, expected_stamp=expected_stamp)
        else:
            removed = self.store.remove(ext_id)
        after_stamp = self.store.registry_stamp()
        self._record_own_stamp_transition_locked(before_stamp, after_stamp, ext_id)
        self._sync_integrations_locked()
        return removed

    def set_client_access(
        self,
        ext_id: str,
        allowed_clients: Iterable[str],
        *,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        """Atomically update which OAuth clients may invoke an extension without altering tools/capabilities."""
        clean = validate_extension_id(ext_id)
        detached_host: ExtensionProcessHost | None = None
        with self.store.lock(), self._lock:
            self.store.assert_writable(expected_stamp=expected_stamp)
            ext = self.store.get(clean, strict=True)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            locked_stamp = self.store.registry_stamp()
            old_policy = self._worker_policy(ext)
            ext.allowed_clients = tuple(
                dict.fromkeys(str(c).strip() for c in allowed_clients if str(c).strip())
            )
            ext.policy_version = EXTENSION_POLICY_UNIFIED
            ext.access_mode = "allowlist"
            ext.approved_tools = ()
            ext.updated_at = time.time()
            self._upsert_record(ext, locked_stamp)
            if (
                (supports_caller_context(ext.manifest.api_version) and old_policy != self._worker_policy(ext))
                or self.store.last_keys_error is not None
            ):
                detached_host = self._detach_host_locked(clean)
            self.store.append_log(
                clean,
                f"Updated client access: clients={len(ext.allowed_clients)}",
                redactor=self._redactor,
            )
            res = self.info(clean)
        if detached_host is not None:
            detached_host.stop()
        return res

    def set_capabilities(
        self,
        ext_id: str,
        granted_permissions: Iterable[str],
        *,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        """Atomically update manifest capability grants for an extension."""
        clean = validate_extension_id(ext_id)
        detached_host: ExtensionProcessHost | None = None
        with self.store.lock(), self._lock:
            self.store.assert_writable(expected_stamp=expected_stamp)
            ext = self.store.get(clean, strict=True)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            locked_stamp = self.store.registry_stamp()
            old_policy = self._worker_policy(ext)
            ext.granted_permissions = self._normalize_granted(ext.manifest, tuple(granted_permissions))
            ext.policy_version = EXTENSION_POLICY_UNIFIED
            ext.updated_at = time.time()
            self._upsert_record(ext, locked_stamp)
            if (
                (supports_caller_context(ext.manifest.api_version) and old_policy != self._worker_policy(ext))
                or self.store.last_keys_error is not None
            ):
                detached_host = self._detach_host_locked(clean)
            self.store.append_log(
                clean,
                f"Updated capabilities: permissions={list(ext.granted_permissions)}",
                redactor=self._redactor,
            )
            res = self.info(clean)
        if detached_host is not None:
            detached_host.stop()
        return res

    def set_permissions(
        self,
        ext_id: str,
        granted_permissions: tuple[str, ...],
        *,
        allowed_clients: tuple[str, ...] | None = None,
        approved_tools: tuple[str, ...] | None = None,
        access_mode: str | None = None,
        policy_version: int | None = None,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            self.store.assert_writable(expected_stamp=expected_stamp)
            ext = self.store.get(clean, strict=True)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            locked_stamp = self.store.registry_stamp()
            old_policy = self._worker_policy(ext)
            ext.granted_permissions = self._normalize_granted(ext.manifest, granted_permissions)
            next_clients = (
                tuple(dict.fromkeys(c.strip() for c in allowed_clients if c and c.strip()))
                if allowed_clients is not None
                else ext.allowed_clients
            )
            if (
                approved_tools is not None
                or access_mode is not None
                or isinstance(policy_version, bool)
                or (policy_version is not None and policy_version != EXTENSION_POLICY_UNIFIED)
            ):
                eff_ver = (
                    policy_version
                    if (
                        policy_version is not None
                        and (isinstance(policy_version, bool) or policy_version != EXTENSION_POLICY_UNIFIED)
                    )
                    else EXTENSION_POLICY_EXPLICIT
                )
                norm_ver, norm_clients, norm_disabled, _ = migrate_extension_policy(
                    ext.manifest,
                    raw_policy_version=eff_ver,
                    raw_access_mode=access_mode or "allowlist",
                    raw_allowed_clients=next_clients,
                    raw_approved_tools=tuple(approved_tools or ()),
                    raw_disabled_tools=ext.disabled_tools,
                )
                ext.policy_version = norm_ver
                ext.allowed_clients = norm_clients
                ext.disabled_tools = norm_disabled
            else:
                ext.allowed_clients = next_clients
                ext.policy_version = EXTENSION_POLICY_UNIFIED
            ext.approved_tools = ()
            ext.access_mode = "allowlist"
            ext.updated_at = time.time()
            self._upsert_record(ext, locked_stamp)
            if (
                (supports_caller_context(ext.manifest.api_version) and old_policy != self._worker_policy(ext))
                or self.store.last_keys_error is not None
            ):
                # Conservative restart: an opt-in worker may own long-lived work.
                self._stop_host_locked(clean)
            self.store.append_log(
                clean,
                f"Updated policy v{ext.policy_version} clients={len(ext.allowed_clients)} "
                f"disabled_tools={len(ext.disabled_tools)} permissions={list(ext.granted_permissions)}",
                redactor=self._redactor,
            )
            return self.info(clean)

    def _apply_disabled_tools_locked(
        self,
        clean: str,
        ext: InstalledExtension,
        next_disabled: tuple[str, ...],
        log_action: str,
        *,
        expected_stamp: str | None = None,
    ) -> None:
        old_disabled = ext.disabled_tools
        ext.disabled_tools = next_disabled
        ext.updated_at = time.time()
        self._upsert_record(ext, expected_stamp)
        if supports_caller_context(ext.manifest.api_version) and old_disabled != next_disabled:
            self._stop_host_locked(clean)
        self.store.append_log(clean, log_action, redactor=self._redactor)

    def set_tool_enabled(
        self,
        ext_id: str,
        tool_name: str,
        enabled: bool,
        *,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        """Atomically enable or disable a single extension tool globally without changing client grants."""
        clean = validate_extension_id(ext_id)
        t_clean = (tool_name or "").strip()
        with self.store.lock(), self._lock:
            self.store.assert_writable(expected_stamp=expected_stamp)
            ext = self.store.get(clean, strict=True)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            locked_stamp = self.store.registry_stamp()
            manifest_names = [t.name for t in ext.manifest.tools]
            if t_clean not in manifest_names:
                raise KeyError(f"Tool {t_clean!r} is not declared by extension {clean!r}")
            disabled_set = set(ext.disabled_tools)
            if enabled:
                disabled_set.discard(t_clean)
            else:
                disabled_set.add(t_clean)
            # Preserve disabled state of tools temporarily absent from the current manifest.
            next_disabled = normalize_disabled_tools(ext.manifest, disabled_set)
            self._apply_disabled_tools_locked(
                clean,
                ext,
                next_disabled,
                f"Global tool availability updated: {t_clean}={'enabled' if enabled else 'disabled'}",
                expected_stamp=locked_stamp,
            )
            return self.info(clean)

    def set_all_tools_enabled(
        self,
        ext_id: str,
        enabled: bool,
        *,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        """Atomically enable or disable all declared tools of an extension globally."""
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            self.store.assert_writable(expected_stamp=expected_stamp)
            ext = self.store.get(clean, strict=True)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            locked_stamp = self.store.registry_stamp()
            declared_names = [t.name for t in ext.manifest.tools]
            declared_set = set(declared_names)
            # Off-manifest disabled tools survive bulk Enable All / Disable All across versions.
            kept_off_manifest = [t for t in ext.disabled_tools if t not in declared_set]
            next_disabled = normalize_disabled_tools(
                ext.manifest,
                kept_off_manifest if enabled else [*kept_off_manifest, *declared_names],
            )
            self._apply_disabled_tools_locked(
                clean,
                ext,
                next_disabled,
                f"Global tool availability bulk updated: all={'enabled' if enabled else 'disabled'} "
                f"({len(ext.manifest.tools)} tools)",
                expected_stamp=locked_stamp,
            )
            return self.info(clean)

    def configured_secret_keys(self, ext_id: str) -> tuple[str, ...]:
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            return self.store.configured_secret_keys(clean, ext.manifest.secret_keys)

    def _restart_running_host_on_secret_change_locked(self, ext: InstalledExtension, clean: str) -> None:
        was_running = clean in self._hosts and self._hosts[clean].is_alive()
        if clean in self._hosts:
            self._stop_host_locked(clean)
        if was_running and ext.enabled:
            self._ensure_host_started_locked(ext)

    def set_secret(self, ext_id: str, key: str, value: str) -> str:
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            if key not in ext.manifest.secret_keys:
                raise ValueError(f"Undeclared secret key {key!r} for extension {clean!r}")
            ref = self.store.set_secret(clean, key, value)
            self._invalidate_metadata_caches()
            self._redactor.register(value)
            self._restart_running_host_on_secret_change_locked(ext, clean)
            return ref

    def delete_secret(self, ext_id: str, key: str) -> bool:
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            if key not in ext.manifest.secret_keys:
                raise ValueError(f"Undeclared secret key {key!r} for extension {clean!r}")
            removed = self.store.delete_secret(clean, key)
            self._invalidate_metadata_caches()
            self._restart_running_host_on_secret_change_locked(ext, clean)
            return removed

    @staticmethod
    def _ensure_not_reparse(path: Path) -> None:
        if not path.exists() and not path.is_symlink():
            return
        info = path.lstat()
        reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if stat.S_ISLNK(info.st_mode) or (getattr(info, "st_file_attributes", 0) & reparse):
            raise PermissionError(f"Refusing symlink/reparse path: {path}")

    @classmethod
    def _read_owner_config_file(cls, cfg_path: Path) -> dict[str, Any]:
        cls._ensure_not_reparse(cfg_path.parent)
        cls._ensure_not_reparse(cfg_path)
        if not cfg_path.exists():
            return {}
        if not cfg_path.is_file():
            raise ValueError("owner-config.json must be a regular file")
        if cfg_path.stat().st_size > 32768:
            raise ValueError("owner-config.json exceeds 32768 bytes")
        raw = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
        if not isinstance(raw, dict):
            raise ValueError("owner-config.json must contain a JSON object")
        return raw

    def get_owner_settings(self, ext_id: str) -> list[dict[str, Any]]:
        """Read declared owner-local settings and their current owner-config.json values."""
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            if not ext.manifest.owner_settings:
                return []
            data_dir = Path(ext.data_dir or self.store.data_dir(clean))
            cfg_path = data_dir / "owner-config.json"
            try:
                cfg = self._read_owner_config_file(cfg_path)
            except (OSError, PermissionError, ValueError):
                cfg = {}
            out: list[dict[str, Any]] = []
            for spec in ext.manifest.owner_settings:
                cur: Any = cfg
                for part in spec.json_path.split("."):
                    cur = cur.get(part) if isinstance(cur, dict) else None
                val: Any = spec.default
                if spec.type == "choice":
                    if isinstance(cur, str) and cur in spec.choices:
                        val = cur
                elif spec.type == "boolean":
                    if isinstance(cur, bool):
                        val = cur
                elif spec.type == "integer":
                    if isinstance(cur, int) and not isinstance(cur, bool):
                        if (spec.min_value is None or cur >= spec.min_value) and (
                            spec.max_value is None or cur <= spec.max_value
                        ):
                            val = cur
                elif spec.type == "string":
                    if isinstance(cur, str) and len(cur) <= spec.max_length:
                        val = cur
                elif spec.type == "string_list":
                    if isinstance(cur, list) and all(isinstance(x, str) for x in cur) and len(cur) <= spec.max_items:
                        val = list(cur)
                out.append({**spec.to_dict(), "current_value": val})
            return out

    @staticmethod
    def _coerce_owner_setting_value(spec: Any, value: Any) -> Any:
        if spec.type == "choice":
            if not isinstance(value, str) or value not in spec.choices:
                raise ValueError(f"Invalid value {value!r} for owner setting {spec.key!r}")
            return value
        if spec.type == "boolean":
            if not isinstance(value, bool):
                raise ValueError(f"Boolean value required for owner setting {spec.key!r}")
            return value
        if spec.type == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"Integer value required for owner setting {spec.key!r}")
            if spec.min_value is not None and value < spec.min_value:
                raise ValueError(f"Value below minimum ({spec.min_value}) for {spec.key!r}")
            if spec.max_value is not None and value > spec.max_value:
                raise ValueError(f"Value above maximum ({spec.max_value}) for {spec.key!r}")
            return value
        if spec.type == "string":
            if not isinstance(value, str) or len(value) > spec.max_length:
                raise ValueError(f"Invalid string for owner setting {spec.key!r}")
            if any(ord(ch) < 32 and ch not in ("\n", "\t") for ch in value):
                raise ValueError(f"Control characters disallowed in owner setting {spec.key!r}")
            return value
        if spec.type == "string_list":
            if not isinstance(value, (list, tuple)) or len(value) > spec.max_items:
                raise ValueError(f"Invalid string list for owner setting {spec.key!r}")
            clean_items: list[str] = []
            for item in value:
                if not isinstance(item, str) or len(item) > spec.max_length:
                    raise ValueError(f"Invalid list item in owner setting {spec.key!r}")
                clean_items.append(item)
            return clean_items
        raise ValueError(f"Unsupported owner setting type: {spec.type!r}")

    def set_owner_setting(self, ext_id: str, key: str, value: Any) -> dict[str, Any]:
        """Atomically persist one owner-local extension setting and stop active workers."""
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            spec = next((s for s in ext.manifest.owner_settings if s.key == key), None)
            if spec is None:
                raise ValueError(f"Undeclared owner setting {key!r} for extension {clean!r}")
            coerced = self._coerce_owner_setting_value(spec, value)
            data_dir = Path(ext.data_dir or self.store.data_dir(clean))
            data_dir.mkdir(parents=True, exist_ok=True)
            cfg_path = data_dir / spec.config_file
            cfg = self._read_owner_config_file(cfg_path)
            parts = spec.json_path.split(".")
            target: dict[str, Any] = cfg
            for part in parts[:-1]:
                existing_node = target.get(part)
                if existing_node is None:
                    existing_node = {}
                    target[part] = existing_node
                elif not isinstance(existing_node, dict):
                    raise ValueError(f"Invalid container for {spec.json_path!r} in owner-config.json")
                target = existing_node
            prev_raw = target.get(parts[-1])
            target[parts[-1]] = coerced
            if spec.json_path == "opencode.profile_mode" and isinstance(coerced, str):
                oc_node = cfg.get("opencode")
                if isinstance(oc_node, dict):
                    prev_mode = prev_raw if prev_raw in ("isolated", "existing") else "isolated"
                    _switch_opencode_profile_mode(oc_node, coerced, prev_mode=prev_mode)
            atomic_write_json(cfg_path, cfg, indent=2, restrict_acl=True)
            self._invalidate_metadata_caches()
            # Stop any active worker immediately so active sessions do not cross profile modes.
            detached_host = self._detach_host_locked(clean)
            self.store.append_log(
                clean,
                f"Owner setting updated locally: {spec.key}",
                redactor=self._redactor,
            )
            res = {**spec.to_dict(), "current_value": coerced}
        if detached_host is not None:
            detached_host.stop()
        return res

    # ------------------------------------------------------------------ Lifecycle & Execution
    def _host_for_locked(self, ext: InstalledExtension) -> ExtensionProcessHost:
        cid = ext.manifest.id
        entry = (Path(ext.install_dir) / ext.manifest.entrypoint).resolve()
        if not entry.is_file():
            raise FileNotFoundError(f"Missing extension entrypoint: {entry}")
        secrets = self.store.get_declared_secrets(cid, ext.manifest.secret_keys)
        for v in secrets.values():
            self._redactor.register(v)
        existing = self._hosts.get(cid)
        if existing is None or existing.entrypoint != entry:
            if existing is not None:
                existing.stop()

            def _emit_log(line: str, eid: str = cid) -> None:
                self.store.append_log(eid, line, redactor=self._redactor)

            def _emit_notification(method: str, params: dict[str, Any], eid: str = cid) -> None:
                self._handle_worker_notification(eid, method, params)

            existing = ExtensionProcessHost(
                extension_id=cid,
                entrypoint=entry,
                data_dir=Path(ext.data_dir or self.store.data_dir(cid)),
                declared_secrets=secrets,
                on_log=_emit_log,
                on_notification=_emit_notification,
                redactor=self._redactor,
            )
            self._hosts[cid] = existing
        else:
            existing.declared_secrets = secrets
        return existing

    def _worker_policy(
        self,
        ext: InstalledExtension,
        *,
        revoked: dict[str, Any] | None = None,
    ) -> tuple[Any, ...]:
        # Only lifecycle-relevant fields; not timestamps or log updates.
        revoked_state: Any
        try:
            rev_map = revoked if revoked is not None else self.store.revoked_keys()
        except ExtensionTrustStoreError:
            revoked_state = "__trust_store_error__"
        else:
            revoked_state = bool(self._extension_revoked_key_id(ext, revoked=rev_map))
        return (
            ext.enabled, ext.manifest.version, ext.manifest.api_version,
            ext.install_dir, ext.manifest.entrypoint, ext.manifest.min_profile,
            ext.granted_permissions, ext.allowed_clients,
            ext.disabled_tools, ext.policy_version,
            revoked_state,
            self.store.declared_secrets_fingerprint(ext.manifest.id, ext.manifest.secret_keys),
        )

    def _remember_snapshot_host(
        self, ext: InstalledExtension, host: ExtensionProcessHost, response: dict[str, Any], epoch: int | None,
    ) -> None:
        manifest = ext.manifest
        if (
            epoch is not None and epoch == self.providers.snapshot_epoch(ext)
            and response.get("extension_id") == manifest.id
            and response.get("version") == manifest.version
            and response.get("api_version") == manifest.api_version
            and self._hosts.get(manifest.id) is host and host.is_alive()
        ):
            self._snapshot_hosts[manifest.id] = (host, epoch, host.restarts)

    def _snapshot_host_locked(self, ext: InstalledExtension) -> ExtensionProcessHost | None:
        cid = ext.manifest.id
        binding = self._snapshot_hosts.get(cid)
        if not binding or self.store.last_load_error or self.store.last_keys_error:
            return None
        host, epoch, restarts = binding
        if (
            self._hosts.get(cid) is not host or host.restarts != restarts or not host.is_alive()
            or self.providers.snapshot_epoch(ext) != epoch
        ):
            return None
        return host

    def observe_agent_hooks(self, rows: list[dict[str, Any]]) -> None:
        self._agent_facts.observe_hooks(rows, generation=self.providers.approval_generation(WORKSPACE_PROVIDER))

    def passive_agent_facts(self) -> dict[str, RouteFacts]:
        """Local projection only: no store access, launch, probe, CLI, or IPC."""
        return self._agent_facts.read(generation=self.providers.approval_generation(WORKSPACE_PROVIDER))

    def _ensure_host_started_locked(self, ext: InstalledExtension) -> ExtensionProcessHost:
        cid = ext.manifest.id
        try:
            self._assert_extension_not_revoked_locked(ext)
        except PermissionError:
            self._stop_host_locked(cid)
            raise
        tracked = self._contextual_policy.get(cid)
        contextual = supports_caller_context(ext.manifest.api_version)
        secret_fp = self.store.declared_secrets_fingerprint(cid, ext.manifest.secret_keys)
        if (
            (tracked is not None and tracked != self._worker_policy(ext))
            or (contextual and tracked is None and cid in self._hosts)
            or (cid in self._hosts and self._host_secret_fp.get(cid) != secret_fp)
        ):
            self._stop_host_locked(cid)
        host = self._host_for_locked(ext)
        self._refresh_notif_spec_for_ext(ext)
        if not host.is_alive():
            self._contextual_clients.pop(cid, None)
            self._contextual_profiles.pop(cid, None)
            self._contextual_remote.pop(cid, None)
            epoch = self.providers.snapshot_epoch(ext)
            initialized = host.start()
            self._remember_snapshot_host(ext, host, initialized, epoch)
            if contextual and initialized.get("api_version") != ext.manifest.api_version:
                self._stop_host_locked(cid)
                raise RuntimeError("Extension did not confirm its declared contextual API version")
        self._host_secret_fp[cid] = secret_fp
        if contextual:
            self._contextual_policy[cid] = self._worker_policy(ext)
        return host

    def _detach_host_locked(self, ext_id: str) -> ExtensionProcessHost | None:
        """Atomically detach worker host from active map under manager lock without waiting on process stop."""
        self._clear_extension_live_ui_state(ext_id)
        host = self._hosts.pop(ext_id, None)
        if self._snapshot_hosts.pop(ext_id, None) is not None:
            self._agent_facts = AgentFacts()
        self._host_secret_fp.pop(ext_id, None)
        self._contextual_clients.pop(ext_id, None)
        self._contextual_policy.pop(ext_id, None)
        self._contextual_profiles.pop(ext_id, None)
        self._contextual_remote.pop(ext_id, None)
        self.hooks.unregister(ext_id)
        return host

    @staticmethod
    def _stop_detached_hosts(hosts: Iterable[ExtensionProcessHost]) -> None:
        for h in hosts:
            try:
                h.stop()
            except Exception:  # noqa: BLE001
                pass

    def _stop_host_locked(self, ext_id: str) -> None:
        host = self._detach_host_locked(ext_id)
        if host is not None:
            host.stop()

    def _prepare_host_launch_locked(
        self, ext: InstalledExtension
    ) -> tuple[ExtensionProcessHost, list[ExtensionProcessHost], str, bool]:
        """Prepare worker host instance under store+manager locks without starting the subprocess yet."""
        cid = ext.manifest.id
        try:
            self._assert_extension_not_revoked_locked(ext)
        except PermissionError:
            stale = self._detach_host_locked(cid)
            if stale is not None:
                stale.stop()
            raise
        detached: list[ExtensionProcessHost] = []
        tracked = self._contextual_policy.get(cid)
        contextual = supports_caller_context(ext.manifest.api_version)
        secret_fp = self.store.declared_secrets_fingerprint(cid, ext.manifest.secret_keys)
        if (
            (tracked is not None and tracked != self._worker_policy(ext))
            or (contextual and tracked is None and cid in self._hosts)
            or (cid in self._hosts and self._host_secret_fp.get(cid) != secret_fp)
        ):
            old_h = self._detach_host_locked(cid)
            if old_h is not None:
                detached.append(old_h)

        entry = (Path(ext.install_dir) / ext.manifest.entrypoint).resolve()
        if not entry.is_file():
            self._stop_detached_hosts(detached)
            raise FileNotFoundError(f"Missing extension entrypoint: {entry}")
        secrets = self.store.get_declared_secrets(cid, ext.manifest.secret_keys)
        for v in secrets.values():
            self._redactor.register(v)
        existing = self._hosts.get(cid)
        if existing is None or existing.entrypoint != entry:
            if existing is not None:
                detached.append(existing)

            def _emit_log(line: str, eid: str = cid) -> None:
                self.store.append_log(eid, line, redactor=self._redactor)

            def _emit_notification(method: str, params: dict[str, Any], eid: str = cid) -> None:
                self._handle_worker_notification(eid, method, params)

            existing = ExtensionProcessHost(
                extension_id=cid,
                entrypoint=entry,
                data_dir=Path(ext.data_dir or self.store.data_dir(cid)),
                declared_secrets=secrets,
                on_log=_emit_log,
                on_notification=_emit_notification,
                redactor=self._redactor,
            )
            self._hosts[cid] = existing
        else:
            existing.declared_secrets = secrets
        self._refresh_notif_spec_for_ext(ext)
        if not existing.is_alive():
            self._contextual_clients.pop(cid, None)
            self._contextual_profiles.pop(cid, None)
            self._contextual_remote.pop(cid, None)
        return existing, detached, secret_fp, contextual

    def _start_prepared_host_unlocked(
        self,
        ext_id: str,
        host: ExtensionProcessHost,
        detached: list[ExtensionProcessHost],
        *,
        secret_fp: str,
        contextual: bool,
        expected_api_version: str,
    ) -> ExtensionProcessHost:
        """Spawn/initialize worker subprocess outside store & manager locks, then re-verify TOCTOU state."""
        self._stop_detached_hosts(detached)
        epoch = self.providers.approval_generation(WORKSPACE_PROVIDER)
        initialized: dict[str, Any] = {}
        if not host.is_alive():
            initialized = host.start()
            if contextual and initialized.get("api_version") != expected_api_version:
                with self._lock:
                    if self._hosts.get(ext_id) is host:
                        self._detach_host_locked(ext_id)
                host.stop()
                raise RuntimeError("Extension did not confirm its declared contextual API version")

        abort_exc: BaseException | None = None
        should_stop = False
        with self.store.lock(), self._lock:
            fresh = self.store.get(ext_id, strict=True)
            if fresh is None:
                if self._hosts.get(ext_id) is host:
                    self._detach_host_locked(ext_id)
                should_stop = True
                abort_exc = KeyError(f"Extension not installed: {ext_id}")
            else:
                try:
                    self._assert_extension_not_revoked_locked(fresh)
                except PermissionError as exc:
                    if self._hosts.get(ext_id) is host:
                        self._detach_host_locked(ext_id)
                    should_stop = True
                    abort_exc = exc
                else:
                    if not fresh.enabled or self._hosts.get(ext_id) is not host:
                        if self._hosts.get(ext_id) is host:
                            self._detach_host_locked(ext_id)
                        should_stop = True
                        abort_exc = PermissionError(f"Extension {ext_id!r} is disabled")
                    else:
                        if initialized:
                            self._remember_snapshot_host(fresh, host, initialized, epoch)
                        self._host_secret_fp[ext_id] = secret_fp
                        if contextual:
                            self._contextual_policy[ext_id] = self._worker_policy(fresh)
        if should_stop:
            host.stop()
        if abort_exc is not None:
            raise abort_exc
        return host

    def _enable_locked(self, clean: str, *, expected_stamp: str | None = None) -> None:
        self.store.assert_writable(expected_stamp=expected_stamp)
        ext = self.store.get(clean, strict=True)
        if ext is None:
            raise KeyError(f"Extension not installed: {clean}")
        try:
            self._assert_extension_not_revoked_locked(ext)
        except PermissionError:
            self._stop_host_locked(clean)
            raise
        locked_stamp = self.store.registry_stamp()
        ext.enabled = True
        ext.updated_at = time.time()
        self._upsert_record(ext, locked_stamp)
        self._ensure_host_started_locked(ext)
        self.store.append_log(clean, "Extension enabled", redactor=self._redactor)

    def enable(self, ext_id: str, *, expected_stamp: str | None = None) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        with self._lifecycle_lock_for(clean):
            revoked_host: ExtensionProcessHost | None = None
            with self.store.lock(), self._lock:
                eff_stamp = self._resolve_expected_stamp_for_ext_locked(clean, expected_stamp)
                self.store.assert_writable(expected_stamp=eff_stamp)
                ext = self.store.get(clean, strict=True)
                if ext is None:
                    raise KeyError(f"Extension not installed: {clean}")
                try:
                    self._assert_extension_not_revoked_locked(ext)
                except PermissionError:
                    revoked_host = self._detach_host_locked(clean)
                    if revoked_host is not None:
                        revoked_host.stop()
                    raise
                locked_stamp = self.store.registry_stamp()
                ext.enabled = True
                ext.updated_at = time.time()
                self._upsert_record(ext, locked_stamp)
                host, detached, secret_fp, contextual = self._prepare_host_launch_locked(ext)
                api_ver = ext.manifest.api_version
                self.store.append_log(clean, "Extension enabled", redactor=self._redactor)

            self._start_prepared_host_unlocked(
                clean,
                host,
                detached,
                secret_fp=secret_fp,
                contextual=contextual,
                expected_api_version=api_ver,
            )
            result = self.info(clean)
        self._dispatch_lifecycle_hook(clean, "enabled", str(result.get("version") or ""))
        return result

    def disable(self, ext_id: str, *, expected_stamp: str | None = None) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        with self._lifecycle_lock_for(clean):
            with self.store.lock(), self._lock:
                eff_stamp = self._resolve_expected_stamp_for_ext_locked(clean, expected_stamp)
                self.store.assert_writable(expected_stamp=eff_stamp)
                ext = self.store.get(clean, strict=True)
                if ext is None:
                    raise KeyError(f"Extension not installed: {clean}")
                locked_stamp = self.store.registry_stamp()
                ext.enabled = False
                ext.updated_at = time.time()
                self._upsert_record(ext, locked_stamp)
                detached_host = self._detach_host_locked(clean)
                self.store.append_log(clean, "Extension disabled", redactor=self._redactor)
                result = self.info(clean)
            if detached_host is not None:
                detached_host.stop()
        self._dispatch_lifecycle_hook(clean, "disabled", str(result.get("version") or ""))
        return result

    def _status_locked(self, ext: InstalledExtension | None, ext_id: str = "") -> ExtensionRuntimeStatus:
        clean = ext.manifest.id if ext is not None else ext_id
        if ext is None:
            raise KeyError(f"Extension not installed: {clean}")
        host = self._hosts.get(clean)
        if not ext.enabled:
            return ExtensionRuntimeStatus(extension_id=clean, state="disabled")
        if host is None:
            return ExtensionRuntimeStatus(extension_id=clean, state="stopped")
        if host.is_alive():
            return ExtensionRuntimeStatus(
                extension_id=clean,
                state="running",
                pid=host.pid,
                restarts=host.restarts,
                last_error=host.last_error,
            )
        if host.has_crashed():
            return ExtensionRuntimeStatus(
                extension_id=clean,
                state="crashed",
                restarts=host.restarts,
                last_error=host.last_error or "Worker exited unexpectedly",
            )
        return ExtensionRuntimeStatus(
            extension_id=clean,
            state="stopped",
            restarts=host.restarts,
            last_error=host.last_error,
        )

    def status(self, ext_id: str) -> ExtensionRuntimeStatus:
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            ext = self.store.get(clean)
            return self._status_locked(ext, clean)

    def set_dashboard_widget_enabled(
        self,
        ext_id: str,
        enabled: bool,
        *,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        """Opt-in/out toggle for an extension's optional Home dashboard widget (owner-local only)."""
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            self.store.assert_writable(expected_stamp=expected_stamp)
            ext = self.store.get(clean, strict=True)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            self._assert_extension_not_revoked_locked(ext)
            if bool(enabled) and ext.manifest.dashboard_widget is None:
                raise ValueError(f"Extension {clean!r} does not declare a dashboard_widget")
            locked_stamp = self.store.registry_stamp()
            ext.dashboard_widget_enabled = bool(enabled)
            ext.updated_at = time.time()
            self._upsert_record(ext, locked_stamp)
            self.store.append_log(
                clean,
                f"Home dashboard widget {'enabled' if enabled else 'disabled'} by owner",
                redactor=self._redactor,
            )
            return self.info(clean)

    def list_navigable_ui_pages(self) -> list[dict[str, Any]]:
        """Return active, trust-verified SDK 1.4–1.6 declarative UI pages for Sidebar/MainWindow navigation."""
        pages: list[dict[str, Any]] = []
        with self.store.lock(), self._lock:
            reg_stamp = self.store._registry_stamp_unlocked()
            keys_stamp = self.store._trusted_keys_stamp_unlocked()
            with self._notif_lock:
                activities_snap = {k: dict(v) for k, v in self._page_activities.items()}
            cached = self._nav_pages_cache
            if (
                cached is not None
                and cached[0] == reg_stamp
                and cached[1] == keys_stamp
                and not self.store.last_load_error
                and not self.store.last_keys_error
            ):
                return [
                    {**p, "activity": activities_snap.get(str(p["nav_page_id"]))}
                    for p in cached[2]
                ]
            try:
                revoked_map = self.store.revoked_keys()
            except ExtensionTrustStoreError:
                self._nav_pages_cache = None
                return []
            if self.store.last_load_error:
                self._nav_pages_cache = None
                return []
            all_installed = self.store.load_all()
            if self.store.last_load_error:
                self._nav_pages_cache = None
                return []
            for ext_id in sorted(all_installed):
                ext = all_installed[ext_id]
                if not ext.enabled or not supports_declarative_ui_v14(ext.manifest.api_version):
                    continue
                if not ext.manifest.ui_pages:
                    continue
                if self._extension_revoked_key_id(ext, revoked=revoked_map):
                    continue
                contribs, _unsup = parse_manifest_contributions(ext.manifest)
                disabled_c = set(ext.disabled_contributions)
                standalone_contribs = {
                    c.page_id: c
                    for c in contribs
                    if c.type in ("standalone_page", "navigation_page") and c.page_id
                }
                embedded_only_pages = {
                    c.page_id for c in contribs if c.type in _EMBEDDED_SLOT_TYPES and c.page_id
                } - set(standalone_contribs)
                actions_by_page: dict[str, list[dict[str, Any]]] = {}
                for act in ext.manifest.supported_actions:
                    if set(act.required_permissions).issubset(ext.granted_permissions):
                        actions_by_page.setdefault(act.page_id, []).append(act.to_dict())
                for spec in ext.manifest.ui_pages:
                    if not spec.show_in_navigation or spec.id in embedded_only_pages:
                        continue
                    page_contrib = standalone_contribs.get(spec.id)
                    if page_contrib is not None and page_contrib.id in disabled_c:
                        continue
                    req_perms = tuple(
                        dict.fromkeys([*spec.required_permissions, *(page_contrib.required_permissions if page_contrib else ())])
                    )
                    missing = [p for p in req_perms if p not in ext.granted_permissions]
                    if missing:
                        continue
                    pinnable = bool(spec.pinnable and (page_contrib.pinnable if page_contrib is not None else True))
                    nav_id = f"ext:{ext.manifest.id}:{spec.id}"
                    order_val = page_contrib.order if page_contrib is not None else 100
                    pages.append({
                        "nav_page_id": nav_id,
                        "extension_id": ext.manifest.id,
                        "extension_name": ext.manifest.name,
                        "extension_titles": dict(ext.manifest.titles),
                        "extension_version": ext.manifest.version,
                        "api_version": ext.manifest.api_version,
                        "page_id": spec.id,
                        "title": (page_contrib.title if page_contrib and page_contrib.title else spec.title),
                        "title_ru": (page_contrib.title_ru if page_contrib and page_contrib.title_ru else spec.title_ru) or spec.title,
                        "title_en": (page_contrib.title_en if page_contrib and page_contrib.title_en else spec.title_en) or spec.title,
                        "icon": (page_contrib.icon if page_contrib and page_contrib.icon else spec.icon),
                        "description": spec.description,
                        "description_ru": spec.description_ru or spec.description,
                        "description_en": spec.description_en or spec.description,
                        "refresh_interval_ms": spec.refresh_interval_ms,
                        "required_permissions": list(req_perms),
                        "missing_permissions": missing,
                        "pinnable": pinnable,
                        "order": order_val,
                        "supported_actions": actions_by_page.get(spec.id, []),
                        "activity": activities_snap.get(nav_id),
                    })
            pages.sort(key=lambda item: (int(item.get("order", 100)), str(item["extension_id"]), str(item["page_id"])))
            self._nav_pages_cache = (
                self.store._registry_stamp_unlocked(),
                self.store._trusted_keys_stamp_unlocked(),
                [dict(p) for p in pages],
            )
        return pages

    def list_enabled_dashboard_widgets(self) -> list[dict[str, Any]]:
        """Return owner-opted-in SDK 1.4 dashboard widgets for enabled, healthy extensions."""
        widgets: list[dict[str, Any]] = []
        with self.store.lock(), self._lock:
            reg_stamp = self.store._registry_stamp_unlocked()
            keys_stamp = self.store._trusted_keys_stamp_unlocked()
            cached = self._dashboard_widgets_cache
            if (
                cached is not None
                and cached[0] == reg_stamp
                and cached[1] == keys_stamp
                and not self.store.last_load_error
                and not self.store.last_keys_error
            ):
                return [dict(w) for w in cached[2]]
            try:
                revoked_map = self.store.revoked_keys()
            except ExtensionTrustStoreError:
                self._dashboard_widgets_cache = None
                return []
            all_installed = self.store.load_all()
            if self.store.last_load_error:
                self._dashboard_widgets_cache = None
                return []
            for ext_id in sorted(all_installed):
                ext = all_installed[ext_id]
                w = ext.manifest.dashboard_widget
                if (
                    w is None
                    or not ext.enabled
                    or not ext.dashboard_widget_enabled
                    or not supports_declarative_ui_v14(ext.manifest.api_version)
                    or self._extension_revoked_key_id(ext, revoked=revoked_map)
                ):
                    continue
                if any(p not in ext.granted_permissions for p in w.required_permissions):
                    continue
                widgets.append({
                    "extension_id": ext.manifest.id,
                    "extension_name": ext.manifest.name,
                    "widget_id": w.id,
                    "default_nav_page_id": (
                        f"ext:{ext.manifest.id}:{ext.manifest.ui_pages[0].id}"
                        if ext.manifest.ui_pages
                        else "extensions"
                    ),
                    "title": w.title,
                    "title_ru": w.title_ru or w.title,
                    "title_en": w.title_en or w.title,
                    "max_metrics": w.max_metrics,
                    "refresh_interval_ms": w.refresh_interval_ms,
                })
            self._dashboard_widgets_cache = (
                self.store._registry_stamp_unlocked(),
                self.store._trusted_keys_stamp_unlocked(),
                [dict(w) for w in widgets],
            )
        return widgets

    def list_island_widgets(self) -> list[dict[str, Any]]:
        """Return validated SDK 1.6 declarative ``island_widget`` descriptors for enabled, healthy extensions."""
        widgets: list[dict[str, Any]] = []
        with self.store.lock(), self._lock:
            reg_stamp = self.store._registry_stamp_unlocked()
            keys_stamp = self.store._trusted_keys_stamp_unlocked()
            cached = self._island_widgets_cache
            if (
                cached is not None
                and cached[0] == reg_stamp
                and cached[1] == keys_stamp
                and not self.store.last_load_error
                and not self.store.last_keys_error
            ):
                return [dict(w) for w in cached[2]]
            try:
                revoked_map = self.store.revoked_keys()
            except ExtensionTrustStoreError:
                self._island_widgets_cache = None
                return []
            all_installed = self.store.load_all()
            if self.store.last_load_error:
                self._island_widgets_cache = None
                return []
            for ext_id in sorted(all_installed):
                ext = all_installed[ext_id]
                if (
                    not ext.enabled
                    or not supports_navigation_v16(ext.manifest.api_version)
                    or self._extension_revoked_key_id(ext, revoked=revoked_map)
                ):
                    continue
                specs, _unsup = parse_manifest_contributions(ext.manifest)
                disabled_c = set(ext.disabled_contributions)
                for spec in specs:
                    if spec.type != "island_widget" or spec.id in disabled_c:
                        continue
                    if any(p not in ext.granted_permissions for p in spec.required_permissions):
                        continue
                    wid = spec.widget_id or spec.id
                    nav_page = (
                        f"ext:{ext.manifest.id}:{spec.page_id}"
                        if spec.page_id
                        else (
                            f"ext:{ext.manifest.id}:{ext.manifest.ui_pages[0].id}"
                            if ext.manifest.ui_pages
                            else "extensions"
                        )
                    )
                    widgets.append({
                        "extension_id": ext.manifest.id,
                        "extension_name": ext.manifest.name,
                        "contribution_id": spec.id,
                        "widget_id": wid,
                        "full_widget_id": f"ext:{ext.manifest.id}:{wid}",
                        "nav_page_id": nav_page,
                        "title": spec.title,
                        "title_ru": spec.title_ru or spec.title,
                        "title_en": spec.title_en or spec.title,
                        "description": spec.description,
                        "description_ru": spec.description_ru or spec.description,
                        "description_en": spec.description_en or spec.description,
                        "icon": spec.icon,
                        "order": spec.order,
                        "pinnable": spec.pinnable,
                    })
            widgets.sort(key=lambda item: (int(item["order"]), str(item["full_widget_id"])))
            self._island_widgets_cache = (
                self.store._registry_stamp_unlocked(),
                self.store._trusted_keys_stamp_unlocked(),
                [dict(w) for w in widgets],
            )
        return widgets

    def _prepare_ui_dispatch_locked(
        self,
        ext_id: str,
        *,
        page_id: str | None = None,
        widget_id: str | None = None,
        rendering: bool = False,
    ) -> tuple[InstalledExtension, ExtensionProcessHost, str]:
        clean = validate_extension_id(ext_id)
        ext = self.store.get(clean, strict=True)
        if ext is None:
            raise KeyError(f"Extension not installed: {clean}")
        try:
            self._assert_extension_not_revoked_locked(ext)
        except PermissionError:
            self._stop_host_locked(clean)
            raise
        if not ext.enabled:
            raise PermissionError(f"Extension {clean!r} is disabled")
        if not supports_declarative_ui_v14(ext.manifest.api_version):
            raise ValueError(f"Extension {clean!r} does not use SDK 1.4 declarative UI")

        if page_id is not None:
            page_spec = next((p for p in ext.manifest.ui_pages if p.id == page_id), None)
            if page_spec is None:
                raise KeyError(f"Undeclared UI page {page_id!r} for extension {clean!r}")
            missing = [p for p in page_spec.required_permissions if p not in ext.granted_permissions]
            if missing:
                raise PermissionError(
                    f"Extension {clean!r} lacks required permissions {missing} for UI page {page_id!r}"
                )
        if widget_id is not None:
            w_spec = ext.manifest.dashboard_widget
            if w_spec is None or w_spec.id != widget_id:
                raise KeyError(f"Undeclared dashboard widget {widget_id!r} for extension {clean!r}")
            if not ext.dashboard_widget_enabled:
                raise PermissionError(f"Dashboard widget {widget_id!r} is disabled by owner")
            missing_w = [p for p in w_spec.required_permissions if p not in ext.granted_permissions]
            if missing_w:
                raise PermissionError(
                    f"Extension {clean!r} lacks permissions {missing_w} for widget {widget_id!r}"
                )

        passive = rendering and guarded_agent_reads(ext)
        if passive:
            embedded = widget_id is not None or any(
                c.get("type") in ("workspace_section", "task_view") and c.get("page_id") == page_id
                for c in ext.manifest.contributions
            )
            if not embedded:
                raise _AgentControlsRequired
            running = self._snapshot_host_locked(ext)
            if running is None:
                raise _NoAgentSnapshot
            host = running
        else:
            host = self._ensure_host_started_locked(ext)
        # Re-check freshness immediately after start before RPC dispatch
        fresh = self.store.get(clean, strict=True)
        if fresh is None:
            self._stop_host_locked(clean)
            raise KeyError(f"Extension not installed: {clean}")
        try:
            self._assert_extension_not_revoked_locked(fresh)
        except PermissionError:
            self._stop_host_locked(clean)
            raise
        if not fresh.enabled:
            self._stop_host_locked(clean)
            raise PermissionError(f"Extension {clean!r} is disabled")
        if passive and self._snapshot_host_locked(fresh) is not host:
            raise _NoAgentSnapshot
        if page_id is not None:
            p2 = next((p for p in fresh.manifest.ui_pages if p.id == page_id), None)
            if p2 is None or any(p not in fresh.granted_permissions for p in p2.required_permissions):
                raise PermissionError(f"Permissions changed for UI page {page_id!r}")
        if widget_id is not None:
            w2 = fresh.manifest.dashboard_widget
            if (
                w2 is None
                or w2.id != widget_id
                or not fresh.dashboard_widget_enabled
                or any(p not in fresh.granted_permissions for p in w2.required_permissions)
            ):
                raise PermissionError(f"Permissions or opt-in changed for widget {widget_id!r}")
        owner_scope = hashlib.sha256(f"owner_local:{clean}".encode("utf-8")).hexdigest()
        return fresh, host, owner_scope

    def render_ui_page(
        self,
        ext_id: str,
        page_id: str,
        *,
        locale: str = "ru",
        theme_mode: str = "dark",
        params: dict[str, Any] | None = None,
        timeout_seconds: float = 10.0,
    ) -> dict[str, Any]:
        """Fetch an owner-local page without activating an exclusive agent worker."""
        return self._render_page(ext_id, page_id, locale=locale, theme_mode=theme_mode,
                                 params=params, timeout_seconds=timeout_seconds, manage=False)

    def _open_agent_controls(self, ext_id: str, page_id: str, **kwargs: Any) -> dict[str, Any]:
        """Only called from the native management button or the follow-up to an owner action."""
        return self._render_page(ext_id, page_id, manage=True, **kwargs)

    def _render_page(
        self, ext_id: str, page_id: str, *, locale: str, theme_mode: str,
        params: dict[str, Any] | None, timeout_seconds: float, manage: bool,
    ) -> dict[str, Any]:
        clean_params = validate_action_payload(params)
        with self.store.lock(), self._lock:
            try:
                _ext, host, owner_scope = self._prepare_ui_dispatch_locked(ext_id, page_id=page_id, rendering=not manage)
            except _AgentControlsRequired:
                en = locale.startswith("en")
                notice = (
                    "Opening controls may reserve the session archive. If the server owns it, use the server."
                    if en else "Управление может занять архив сеансов. Если он уже занят сервером, работайте через сервер."
                )
                tree = validate_ui_tree({
                    "type": "page", "ui_schema_version": "1.6", "title": _no_agent_data(locale),
                    "subtitle": notice, "children": [],
                })
                tree["_host_controls"] = "closed"
                return tree
            except _NoAgentSnapshot:
                return validate_ui_tree({
                    "type": "page", "ui_schema_version": "1.6", "title": _no_agent_data(locale),
                    "children": [],
                })
        raw = host.request(
            "ui.render",
            {
                "page_id": page_id,
                "params": clean_params,
                "ui_context": {
                    "origin": "owner_local",
                    "locale": locale,
                    "theme": theme_mode,
                    "page_id": page_id,
                    "owner_scope": owner_scope,
                },
            },
            timeout_seconds=timeout_seconds,
        )
        tree = validate_ui_tree(raw, redactor=self._redactor)
        tree.pop("_host_controls", None)  # never accept this host-only signal from extension content
        if manage and guarded_agent_reads(_ext):
            tree["_host_controls"] = "open"
            tree["refresh_interval_ms"] = 0
        page_act = tree.get("page_activity")
        if isinstance(page_act, dict):
            clean_ext = validate_extension_id(ext_id)
            self._apply_validated_page_activity({
                "extension_id": clean_ext,
                "page_id": page_id,
                "nav_page_id": f"ext:{clean_ext}:{page_id}",
                "state": str(page_act.get("state") or "none"),
                "count": int(page_act.get("count") or 0),
                "tooltip": str(page_act.get("tooltip") or ""),
                "tooltip_ru": "",
                "tooltip_en": "",
            })
        return tree

    def invoke_ui_action(
        self,
        ext_id: str,
        page_id: str,
        action_id: str,
        payload: dict[str, Any] | None = None,
        *,
        locale: str = "ru",
        theme_mode: str = "dark",
        confirmed: bool = False,
        timeout_seconds: float = 20.0,
    ) -> dict[str, Any]:
        """Validate payload, verify live owner trust/permissions, invoke ui.action, and validate reply."""
        clean_payload = validate_action_payload(payload)
        with self.store.lock(), self._lock:
            _ext, host, owner_scope = self._prepare_ui_dispatch_locked(ext_id, page_id=page_id)
        try:
            raw = host.request(
                "ui.action",
                {
                    "page_id": page_id,
                    "action_id": action_id,
                    "payload": clean_payload,
                    "confirmed": confirmed is True,
                    "ui_context": {
                        "origin": "owner_local",
                        "locale": locale,
                        "theme": theme_mode,
                        "page_id": page_id,
                        "owner_scope": owner_scope,
                    },
                },
                timeout_seconds=timeout_seconds,
            )
        except Exception as exc:
            detail = host.last_error or str(exc) or type(exc).__name__
            with self.store.lock():
                self.store.append_log(
                    validate_extension_id(ext_id),
                    f"UI action error in {page_id}/{action_id}: {detail}",
                    redactor=self._redactor,
                )
            raise
        return validate_action_response(raw, redactor=self._redactor)

    def invoke_supported_action(
        self,
        ext_id: str,
        action_id: str,
        payload: dict[str, Any] | None = None,
        *,
        locale: str = "ru",
        theme_mode: str = "dark",
        confirmed: bool = False,
        timeout_seconds: float = 20.0,
    ) -> dict[str, Any]:
        """Safely route a declaratively registered SDK 1.6 `supported_actions` entry through Core checks."""
        clean_ext = validate_extension_id(ext_id)
        clean_aid = (action_id or "").strip()
        if not clean_aid:
            raise ValueError("action_id is required")
        with self.store.lock(), self._lock:
            ext = self.store.get(clean_ext, strict=True)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean_ext}")
            self._assert_extension_not_revoked_locked(ext)
            if not ext.enabled:
                raise PermissionError(f"Extension {clean_ext!r} is disabled")
            if not supports_navigation_v16(ext.manifest.api_version):
                raise PermissionError(f"Extension {clean_ext!r} does not declare SDK 1.6 supported_actions")
            spec = next((a for a in ext.manifest.supported_actions if a.id == clean_aid), None)
            if spec is None:
                raise PermissionError(f"Action {clean_aid!r} is not declared in supported_actions for {clean_ext!r}")
            missing = [p for p in spec.required_permissions if p not in ext.granted_permissions]
            if missing:
                raise PermissionError(f"Extension {clean_ext!r} lacks permissions {missing} for action {clean_aid!r}")
            if spec.dangerous and confirmed is not True:
                raise PermissionError(f"Supported action {clean_aid!r} requires explicit owner confirmation")
            target_page = spec.page_id
            kind = spec.kind
        if kind == "open_page":
            return {
                "ok": True,
                "message": "",
                "tone": "ok",
                "refresh": False,
                "clear_drafts": False,
                "navigate_tab": "",
                "navigate_page": f"ext:{clean_ext}:{target_page}",
                "copy_text": "",
                "close_dialog": False,
                "dialog": None,
            }
        return self.invoke_ui_action(
            clean_ext,
            target_page,
            clean_aid,
            payload,
            locale=locale,
            theme_mode=theme_mode,
            confirmed=confirmed,
            timeout_seconds=timeout_seconds,
        )

    # ------------------------------------------------------------------ SDK 1.6 Real-Time Notifications
    def add_island_listener(self, listener: Callable[[dict[str, Any]], None]) -> None:
        with self._notif_lock:
            if listener not in self._island_listeners:
                self._island_listeners.append(listener)

    def remove_island_listener(self, listener: Callable[[dict[str, Any]], None]) -> None:
        with self._notif_lock:
            if listener in self._island_listeners:
                self._island_listeners.remove(listener)

    def add_page_activity_listener(self, listener: Callable[[dict[str, Any]], None]) -> None:
        with self._notif_lock:
            if listener not in self._page_activity_listeners:
                self._page_activity_listeners.append(listener)

    def remove_page_activity_listener(self, listener: Callable[[dict[str, Any]], None]) -> None:
        with self._notif_lock:
            if listener in self._page_activity_listeners:
                self._page_activity_listeners.remove(listener)

    def get_page_activities(self) -> dict[str, dict[str, Any]]:
        with self._notif_lock:
            return {k: dict(v) for k, v in self._page_activities.items()}

    def dropped_notification_count(self, ext_id: str) -> int:
        with self._notif_lock:
            return int(self._dropped_notif_counts.get(ext_id, 0))

    def _refresh_notif_spec_for_ext(self, ext: InstalledExtension) -> None:
        eid = ext.manifest.id
        spec = {
            "api_version": ext.manifest.api_version,
            "dynamic_island": bool(ext.manifest.dynamic_island),
            "name": ext.manifest.name,
            "declared_pages": {p.id for p in ext.manifest.ui_pages},
            "declared_actions": {a.id: a for a in ext.manifest.supported_actions},
            "granted_permissions": set(ext.granted_permissions),
        }
        with self._notif_lock:
            self._notif_specs[eid] = spec

    def _clear_extension_live_ui_state(self, ext_id: str) -> None:
        prefix = f"ext:{ext_id}:"
        cleared_pages: list[dict[str, Any]] = []
        with self._notif_lock:
            self._notif_specs.pop(ext_id, None)
            self._island_limiters.pop(ext_id, None)
            self._activity_limiters.pop(ext_id, None)
            for nav_id in [k for k in self._page_activities if k.startswith(prefix)]:
                old = self._page_activities.pop(nav_id, None)
                if old is not None:
                    cleared_pages.append({
                        "extension_id": ext_id,
                        "page_id": str(old.get("page_id") or ""),
                        "nav_page_id": nav_id,
                        "state": "none",
                        "count": 0,
                        "tooltip": "",
                        "tooltip_ru": "",
                        "tooltip_en": "",
                    })
            island_cbs = tuple(self._island_listeners)
            page_cbs = tuple(self._page_activity_listeners)

        clear_ev = {
            "event_id": f"ext:{ext_id}:__all__",
            "source": "extension",
            "category": "extensions",
            "extension_id": ext_id,
            "state": "extension_cleared",
        }
        for cb in island_cbs:
            try:
                cb(clear_ev)
            except Exception:  # noqa: BLE001
                pass
        for item in cleared_pages:
            for cb in page_cbs:
                try:
                    cb(item)
                except Exception:  # noqa: BLE001
                    pass

    def _apply_validated_page_activity(self, validated: dict[str, Any]) -> None:
        nav_id = str(validated["nav_page_id"])
        with self._notif_lock:
            if validated["state"] == "none" and int(validated["count"]) == 0:
                self._page_activities.pop(nav_id, None)
            else:
                self._page_activities[nav_id] = dict(validated)
            listeners = tuple(self._page_activity_listeners)
        for cb in listeners:
            try:
                cb(dict(validated))
            except Exception:  # noqa: BLE001
                pass

    def _handle_worker_notification(self, ext_id: str, method: str, params: dict[str, Any]) -> None:
        if method not in ("ui.island_event", "ui.page_activity", "ui.widget_updated"):
            return
        now = time.monotonic()
        with self._notif_lock:
            spec = self._notif_specs.get(ext_id)
            if spec is None or not supports_navigation_v16(str(spec["api_version"])):
                self._dropped_notif_counts[ext_id] = self._dropped_notif_counts.get(ext_id, 0) + 1
                return
            if method in ("ui.island_event", "ui.widget_updated"):
                if method == "ui.island_event" and not spec["dynamic_island"]:
                    self._dropped_notif_counts[ext_id] = self._dropped_notif_counts.get(ext_id, 0) + 1
                    return
                lim = self._island_limiters.setdefault(
                    ext_id, _BucketLimiter(tokens=10.0, rate_per_sec=4.0, capacity=10.0)
                )
            else:
                lim = self._activity_limiters.setdefault(
                    ext_id, _BucketLimiter(tokens=10.0, rate_per_sec=4.0, capacity=10.0)
                )
            if not lim.allow(now):
                self._dropped_notif_counts[ext_id] = self._dropped_notif_counts.get(ext_id, 0) + 1
                return
            ext_name = str(spec["name"])
            declared_pages = set(spec["declared_pages"])
            declared_actions = dict(spec["declared_actions"])
            granted_perms = set(spec["granted_permissions"])
            island_cbs = tuple(self._island_listeners)

        try:
            if method == "ui.island_event":
                validated_ev = validate_extension_island_event(
                    ext_id,
                    ext_name,
                    params,
                    declared_pages=declared_pages,
                    declared_actions=declared_actions,
                    granted_permissions=granted_perms,
                    redactor=self._redactor,
                )
                for cb in island_cbs:
                    try:
                        cb(dict(validated_ev))
                    except Exception:  # noqa: BLE001
                        pass
            elif method == "ui.widget_updated":
                validated_w = validate_widget_updated_payload(ext_id, params)
                for cb in island_cbs:
                    try:
                        cb(dict(validated_w))
                    except Exception:  # noqa: BLE001
                        pass
            else:
                validated_act = validate_page_activity_payload(
                    ext_id,
                    params,
                    declared_pages=declared_pages,
                    redactor=self._redactor,
                )
                self._apply_validated_page_activity(validated_act)
        except (UiSchemaError, ValueError, TypeError):
            with self._notif_lock:
                self._dropped_notif_counts[ext_id] = self._dropped_notif_counts.get(ext_id, 0) + 1

    def render_island_widget(
        self,
        ext_id: str,
        widget_id: str,
        *,
        locale: str = "ru",
        theme_mode: str = "dark",
        timeout_seconds: float = 4.0,
    ) -> dict[str, Any]:
        """Fetch and validate an SDK 1.6 Live Hub / Dynamic Island widget without holding global lock across RPC."""
        clean = validate_extension_id(ext_id)
        clean_wid = str(widget_id or "").strip()
        if not clean_wid:
            raise ValueError("widget_id is required")
        prepared_launch: tuple[ExtensionProcessHost, list[ExtensionProcessHost], str, bool, str] | None = None
        with self.store.lock(), self._lock:
            ext = self.store.get(clean, strict=True)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            self._assert_extension_not_revoked_locked(ext)
            if not ext.enabled:
                raise PermissionError(f"Extension {clean!r} is disabled")
            if not supports_navigation_v16(ext.manifest.api_version):
                raise ValueError(f"Extension {clean!r} requires SDK 1.6 for island_widget")
            specs, _unsup = parse_manifest_contributions(ext.manifest)
            w_spec = next(
                (s for s in specs if s.type == "island_widget" and (s.widget_id or s.id) == clean_wid),
                None,
            )
            if w_spec is None:
                raise KeyError(f"Undeclared island_widget {clean_wid!r} for extension {clean!r}")
            if w_spec.id in ext.disabled_contributions:
                raise PermissionError(f"Island widget {clean_wid!r} is disabled by owner")
            missing = [p for p in w_spec.required_permissions if p not in ext.granted_permissions]
            if missing:
                raise PermissionError(f"Extension {clean!r} lacks permissions {missing} for island_widget {clean_wid!r}")
            declared_pages = {p.id for p in ext.manifest.ui_pages}
            declared_actions = {a.id: a for a in ext.manifest.supported_actions}
            granted_perms = set(ext.granted_permissions)
            passive = guarded_agent_reads(ext)
            host = self._snapshot_host_locked(ext) if passive else self._hosts.get(clean)
            if passive and host is None:
                return validate_island_widget_payload(
                    clean, clean_wid, {"title": _no_agent_data(locale), "availability": "unavailable"},
                    declared_pages=declared_pages, declared_actions=declared_actions,
                    granted_permissions=granted_perms, redactor=self._redactor,
                )
            if host is None or not host.is_alive():
                if passive:
                    raise RuntimeError("Agent observation unavailable")
                h_prep, detached, sec_fp, ctx_flag = self._prepare_host_launch_locked(ext)
                prepared_launch = (h_prep, detached, sec_fp, ctx_flag, ext.manifest.api_version)
                host = h_prep
            owner_scope = hashlib.sha256(f"owner_local:{clean}".encode("utf-8")).hexdigest()

        if prepared_launch is not None:
            h_prep, detached, sec_fp, ctx_flag, api_ver = prepared_launch
            host = self._start_prepared_host_unlocked(
                clean,
                h_prep,
                detached,
                secret_fp=sec_fp,
                contextual=ctx_flag,
                expected_api_version=api_ver,
            )

        with self.store.lock(), self._lock:
            fresh = self.store.get(clean, strict=True)
            if fresh is None or not fresh.enabled:
                raise PermissionError(f"Extension {clean!r} is no longer enabled")
            self._assert_extension_not_revoked_locked(fresh)
            fresh_specs, _ = parse_manifest_contributions(fresh.manifest)
            f_spec = next(
                (s for s in fresh_specs if s.type == "island_widget" and (s.widget_id or s.id) == clean_wid),
                None,
            )
            if (
                f_spec is None
                or f_spec.id in fresh.disabled_contributions
                or any(p not in fresh.granted_permissions for p in f_spec.required_permissions)
            ):
                raise PermissionError(f"Permissions changed for island_widget {clean_wid!r}")
            if passive and self._snapshot_host_locked(fresh) is not host:
                raise PermissionError("Agent observation source changed")
            declared_pages = {p.id for p in fresh.manifest.ui_pages}
            declared_actions = {a.id: a for a in fresh.manifest.supported_actions}
            granted_perms = set(fresh.granted_permissions)

        raw = host.request(
            "ui.widget",
            {
                "widget_id": clean_wid,
                "ui_context": {
                    "origin": "owner_local",
                    "locale": locale,
                    "theme": theme_mode,
                    "page_id": clean_wid,
                    "owner_scope": owner_scope,
                },
            },
            timeout_seconds=timeout_seconds,
        )
        return validate_island_widget_payload(
            clean,
            clean_wid,
            raw,
            declared_pages=declared_pages,
            declared_actions=declared_actions,
            granted_permissions=granted_perms,
            redactor=self._redactor,
        )

    def render_dashboard_widget(
        self,
        ext_id: str,
        widget_id: str,
        *,
        locale: str = "ru",
        theme_mode: str = "dark",
        timeout_seconds: float = 5.0,
    ) -> dict[str, Any]:
        """Fetch and validate an opted-in Home dashboard widget payload."""
        with self.store.lock(), self._lock:
            try:
                ext, host, owner_scope = self._prepare_ui_dispatch_locked(ext_id, widget_id=widget_id, rendering=True)
            except _NoAgentSnapshot:
                return validate_dashboard_widget_payload({
                    "ui_schema_version": "1.6", "title": _no_agent_data(locale), "tone": "neutral", "metrics": [],
                }, max_metrics=1, redactor=self._redactor)
            max_metrics = ext.manifest.dashboard_widget.max_metrics if ext.manifest.dashboard_widget else 2
        raw = host.request(
            "ui.widget",
            {
                "widget_id": widget_id,
                "ui_context": {
                    "origin": "owner_local",
                    "locale": locale,
                    "theme": theme_mode,
                    "page_id": widget_id,
                    "owner_scope": owner_scope,
                },
            },
            timeout_seconds=timeout_seconds,
        )
        return validate_dashboard_widget_payload(raw, max_metrics=max_metrics, redactor=self._redactor)

    def get_ui(self, ext_id: str) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            try:
                self._assert_extension_not_revoked_locked(ext)
            except PermissionError:
                self._stop_host_locked(clean)
                raise
            dynamic: dict[str, Any] = {}
            if ext.enabled:
                host = self._ensure_host_started_locked(ext)
                dynamic = host.request("ui.describe", {}, timeout_seconds=5.0) or {}
            return {
                "extension_id": clean,
                "components": [c.to_dict() for c in ext.manifest.ui_components],
                "live": dynamic,
            }

    def get_logs(self, ext_id: str, *, tail: int = 100) -> list[str]:
        return self.store.read_logs(ext_id, tail=tail)

    def call_tool(
        self,
        ext_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        client_id: str = "owner",
        client_profile: str = "full",
        caller_namespace: tuple[str, str] | None = None,
        validate_caller: Callable[[], tuple[str, str]] | None = None,
    ) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            if validate_caller is not None:
                verified_id, client_profile = validate_caller()
                if verified_id != client_id:
                    raise PermissionError('Caller identity changed')
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            try:
                self._assert_extension_not_revoked_locked(ext)
            except PermissionError:
                self._stop_host_locked(clean)
                raise
            if not ext.enabled:
                raise PermissionError(f"Extension {clean!r} is disabled")
            allowed_client, client_reason = self.is_client_allowed(
                ext, client_id, client_profile, require_enabled=True
            )
            if not allowed_client:
                raise PermissionError(client_reason)

            tool_spec = next((t for t in ext.manifest.tools if t.name == tool_name), None)
            if tool_spec is None:
                raise KeyError(f"Tool {tool_name!r} is not declared by extension {clean!r}")
            allowed_tool, tool_reason = self.is_tool_allowed(ext, tool_spec, client_id, client_profile)
            if not allowed_tool:
                raise PermissionError(tool_reason)

            if supports_caller_context(ext.manifest.api_version):
                prev_profile = self._contextual_profiles.get(clean, {}).get(client_id)
                remote_changed = caller_namespace is not None and any(
                    cid == client_id and ns == caller_namespace and prof != client_profile
                    for cid, prof, ns in self._contextual_remote.get(clean, set())
                )
                if (prev_profile is not None and prev_profile != client_profile) or remote_changed:
                    self._stop_host_locked(clean)
            host = self._ensure_host_started_locked(ext)

            # Re-verify caller identity, key revocation, and fresh persisted policy immediately before dispatch
            # (covers live disk edits, revocation, or global tool disable happening concurrently with startup).
            if validate_caller is not None:
                verified_id, client_profile = validate_caller()
                if verified_id != client_id:
                    raise PermissionError("Caller identity changed")
            fresh_ext = self.store.get(clean)
            if fresh_ext is None:
                self._stop_host_locked(clean)
                raise KeyError(f"Extension not installed: {clean}")
            try:
                self._assert_extension_not_revoked_locked(fresh_ext)
            except PermissionError:
                self._stop_host_locked(clean)
                raise
            if not fresh_ext.enabled:
                if supports_caller_context(fresh_ext.manifest.api_version):
                    self._stop_host_locked(clean)
                raise PermissionError(f"Extension {clean!r} is disabled")
            allowed_client, client_reason = self.is_client_allowed(
                fresh_ext, client_id, client_profile, require_enabled=True
            )
            if not allowed_client:
                raise PermissionError(client_reason)
            fresh_spec = next((t for t in fresh_ext.manifest.tools if t.name == tool_name), None)
            if fresh_spec is None:
                raise KeyError(f"Tool {tool_name!r} is not declared by extension {clean!r}")
            allowed_tool, tool_reason = self.is_tool_allowed(
                fresh_ext, fresh_spec, client_id, client_profile
            )
            if not allowed_tool:
                if supports_caller_context(fresh_ext.manifest.api_version):
                    self._stop_host_locked(clean)
                raise PermissionError(tool_reason)
            ext = fresh_ext

            params = {"name": tool_name, "arguments": dict(arguments or {})}
            if supports_caller_context(ext.manifest.api_version):
                namespace = ["oauth", *caller_namespace] if caller_namespace is not None else ["local"]
                scope = hashlib.sha256(json.dumps(
                    [*namespace, client_id], ensure_ascii=False, separators=(",", ":")
                ).encode("utf-8")).hexdigest()
                params["caller_context"] = {"client_id": client_id, "profile": client_profile, "scope": scope}
                self._contextual_clients.setdefault(clean, set()).add(client_id)
                self._contextual_profiles.setdefault(clean, {})[client_id] = client_profile
                if caller_namespace is not None:
                    self._contextual_remote.setdefault(clean, set()).add(
                        (client_id, client_profile, caller_namespace)
                    )
        try:
            raw = host.request(
                "call_tool",
                params,
                timeout_seconds=15.0,
            )
        except Exception:
            self.store.append_log(clean, f"Tool error in {tool_name}: {host.last_error}", redactor=self._redactor)
            raise
        return {
            "extension_id": clean,
            "tool": tool_name,
            "result": _redact_json_values(raw, self._redactor),
        }

    def reconcile_contextual_workers(
        self,
        validate_remote: Callable[[str, str, tuple[str, str]], bool] | None = None,
        emergency_checker: Callable[[], bool] | None = None,
    ) -> int:
        """Stop opt-in workers (or any active worker on key revocation) after policy/OAuth changes.

        The optional checker can only stop workers. It never authorizes new calls
        or receives credentials. Recheck on a timer to detect grant expiry.
        """
        with self.store.lock(), self._lock:
            if not self._contextual_policy and not self._hosts:
                return 0
            current = self.store.load_all()
            trust_store_corrupt = False
            try:
                revoked_map = self.store.revoked_keys()
            except ExtensionTrustStoreError:
                trust_store_corrupt = True
                revoked_map = {}
            try:
                emergency = emergency_checker is not None and emergency_checker()
            except Exception:  # noqa: BLE001
                emergency = True
            count = 0
            stopped_ids: set[str] = set()
            for ext_id, previous in tuple(self._contextual_policy.items()):
                ext = current.get(ext_id)
                if trust_store_corrupt:
                    policy_changed = True
                else:
                    try:
                        policy_changed = (
                            ext is None
                            or not ext.enabled
                            or self._worker_policy(ext, revoked=revoked_map) != previous
                        )
                    except Exception:  # noqa: BLE001
                        policy_changed = True
                invalid = emergency or trust_store_corrupt or policy_changed
                if not invalid and validate_remote is not None:
                    try:
                        invalid = any(
                            not validate_remote(cid, profile, namespace)
                            for cid, profile, namespace in self._contextual_remote.get(ext_id, set())
                        )
                    except Exception:  # noqa: BLE001
                        invalid = True
                if invalid:
                    self._stop_host_locked(ext_id)
                    stopped_ids.add(ext_id)
                    count += 1
            # Also immediately stop any legacy active worker whose signing key was revoked, corrupt trust store, or uninstalled.
            for ext_id in tuple(self._hosts):
                if ext_id in stopped_ids:
                    continue
                ext = current.get(ext_id)
                if (
                    trust_store_corrupt
                    or ext is None
                    or not ext.enabled
                    or bool(self._extension_revoked_key_id(ext, revoked=revoked_map))
                ):
                    self._stop_host_locked(ext_id)
                    count += 1
            if count > 0 or trust_store_corrupt:
                self._sync_integrations_locked()
            return count

    # ------------------------------------------------------------------ SDK 1.5 Contributions, Hooks, Providers & Status
    def sync_integrations(self) -> None:
        """Synchronize contribution, hook, and service-provider registries with store/trust state."""
        with self.store.lock(), self._lock:
            self._sync_integrations_locked()

    def _sync_integrations_locked(self) -> None:
        cur_stamps = (
            self.store._registry_stamp_unlocked(),
            self.store._trusted_keys_stamp_unlocked(),
        )
        if (
            self._last_integrations_stamp == cur_stamps
            and not self.store.last_load_error
            and not self.store.last_keys_error
        ):
            return
        try:
            all_ext = list(self.store.load_all().values())
        except Exception:  # noqa: BLE001
            self._last_integrations_stamp = None
            self.contributions.clear()
            self.hooks.clear()
            self.providers.sync([])
            return
        trust_err = bool(self.store.last_load_error)
        try:
            revoked_map = self.store.revoked_keys()
        except ExtensionTrustStoreError:
            revoked_map = {}
            trust_err = True

        def _is_revoked(ext: InstalledExtension) -> bool:
            return bool(self._extension_revoked_key_id(ext, revoked=revoked_map))

        def _has_trust_err(_ext: InstalledExtension) -> bool:
            return trust_err

        self.contributions.sync(
            all_ext,
            revoked_checker=_is_revoked,
            trust_error_checker=_has_trust_err,
        )
        self.providers.sync(
            all_ext,
            revoked_checker=_is_revoked,
            trust_error_checker=_has_trust_err,
        )
        seen_ids: set[str] = set()
        active_notif_ids: set[str] = set()
        for ext in all_ext:
            eid = ext.manifest.id
            seen_ids.add(eid)
            if ext.enabled and not trust_err and not _is_revoked(ext):
                active_notif_ids.add(eid)
                self._refresh_notif_spec_for_ext(ext)
            if (
                ext.enabled
                and not trust_err
                and not _is_revoked(ext)
                and supports_contributions_v15(ext.manifest.api_version)
                and ext.manifest.hooks
            ):
                self.hooks.set_subscriptions(eid, ext.manifest.hooks)
            else:
                self.hooks.unregister(eid)
        with self._notif_lock:
            stale_notif_ids = [eid for eid in self._notif_specs if eid not in active_notif_ids]
        for stale_id in stale_notif_ids:
            self._clear_extension_live_ui_state(stale_id)
        self._last_integrations_stamp = (
            None
            if trust_err
            else (
                self.store._registry_stamp_unlocked(),
                self.store._trusted_keys_stamp_unlocked(),
            )
        )

    def _record_hook_error(self, ext_id: str, message: str) -> None:
        try:
            self.store.append_log(ext_id, message, redactor=self._redactor)
        except Exception:  # noqa: BLE001
            pass

    def _invoke_hook_worker(
        self,
        ext_id: str,
        event: str,
        payload: dict[str, Any],
        timeout_s: float,
    ) -> Any:
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            ext = self.store.get(clean, strict=True)
            if ext is None or not ext.enabled or not supports_contributions_v15(ext.manifest.api_version):
                return {"handled": False}
            self._assert_extension_not_revoked_locked(ext)
            if event not in ext.manifest.hooks:
                return {"handled": False}
            if guarded_agent_reads(ext):
                host = self._snapshot_host_locked(ext)
                if host is None:
                    return {"handled": False}
            else:
                host = self._ensure_host_started_locked(ext)
            owner_scope = hashlib.sha256(f"owner_local:{clean}".encode("utf-8")).hexdigest()
        return host.request(
            "hook.notify",
            {
                "event": event,
                "payload": payload,
                "ui_context": {
                    "origin": "owner_local",
                    "locale": "ru",
                    "theme": "dark",
                    "page_id": "",
                    "owner_scope": owner_scope,
                },
            },
            timeout_seconds=timeout_s,
        )

    def dispatch_hook(
        self,
        event: str,
        payload: dict[str, Any] | None = None,
        *,
        sync: bool = False,
    ) -> int:
        """Dispatch a sanitized event to enabled SDK 1.5 extensions subscribed to `event`."""
        return self.hooks.dispatch(event, payload, sync=sync)

    def set_contribution_enabled(
        self,
        ext_id: str,
        contribution_id: str,
        enabled: bool,
        *,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        """Toggle an SDK 1.5 contribution (or legacy dashboard_widget) for an extension."""
        clean = validate_extension_id(ext_id)
        cid = (contribution_id or "").strip()
        if not cid:
            raise ValueError("contribution_id is required")
        with self.store.lock(), self._lock:
            self.store.assert_writable(expected_stamp=expected_stamp)
            ext = self.store.get(clean, strict=True)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            self._assert_extension_not_revoked_locked(ext)
            specs, _unsup = parse_manifest_contributions(ext.manifest)
            spec = next((s for s in specs if s.id == cid), None)
            if spec is None:
                raise KeyError(f"Unknown contribution {cid!r} for extension {clean!r}")
            locked_stamp = self.store.registry_stamp()
            disabled_list = [x for x in ext.disabled_contributions if x != cid]
            if not enabled:
                disabled_list.append(cid)
            ext.disabled_contributions = tuple(disabled_list)
            if spec.type == "home_widget":
                ext.dashboard_widget_enabled = bool(enabled)
            ext.updated_at = time.time()
            self._upsert_record(ext, locked_stamp)
            self.store.append_log(
                clean,
                f"Contribution {cid!r} {'enabled' if enabled else 'disabled'} by owner",
                redactor=self._redactor,
            )
            return self.info(clean)

    def set_service_provider_approved(
        self,
        ext_id: str,
        contract: str,
        approved: bool,
        *,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        """Approve or revoke an extension as active owner-selected Service Provider for `contract`."""
        clean = validate_extension_id(ext_id)
        clean_contract = (contract or "").strip().lower()
        with self.store.lock(), self._lock:
            self.store.assert_writable(expected_stamp=expected_stamp)
            ext = self.store.get(clean, strict=True)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            self._assert_extension_not_revoked_locked(ext)
            specs, _unsup = parse_manifest_service_providers(
                ext.manifest.service_providers,
                declared_permissions=ext.manifest.permissions,
                extension_id=clean,
                extension_name=ext.manifest.name,
            )
            spec = next((s for s in specs if s.contract == clean_contract), None)
            if spec is None:
                raise KeyError(f"Undeclared service provider contract {clean_contract!r} for {clean!r}")
            if approved:
                missing = [p for p in spec.required_permissions if p not in ext.granted_permissions]
                if missing:
                    raise PermissionError(
                        f"Extension {clean!r} lacks required permissions {missing} for {clean_contract!r}"
                    )
            locked_stamp = self.store.registry_stamp()
            if approved:
                for other_id, other in list(self.store.load_all().items()):
                    if other_id != clean and clean_contract in other.approved_service_providers:
                        other.approved_service_providers = tuple(
                            c for c in other.approved_service_providers if c != clean_contract
                        )
                        other.updated_at = time.time()
                        self.store.upsert(other)
                        locked_stamp = self.store.registry_stamp()
                cur = list(ext.approved_service_providers)
                if clean_contract not in cur:
                    cur.append(clean_contract)
                ext.approved_service_providers = tuple(cur)
            else:
                ext.approved_service_providers = tuple(
                    c for c in ext.approved_service_providers if c != clean_contract
                )
            ext.updated_at = time.time()
            self._upsert_record(ext, locked_stamp)
            self.store.append_log(
                clean,
                f"Service provider {clean_contract!r} {'approved' if approved else 'revoked'} by owner",
                redactor=self._redactor,
            )
            return self.info(clean)

    def call_service_provider(
        self,
        contract: str,
        operation: str,
        params: dict[str, Any] | None = None,
        *,
        locale: str = "ru",
        theme_mode: str = "dark",
        fallback: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None,
        timeout_seconds: float = 8.0,
        expected_provider_id: str | None = None,
        expected_provider_generation: int | None = None,
    ) -> dict[str, Any]:
        """Execute an owner-approved service provider contract with automatic Core fallback."""
        ticket: object | None = None

        def unavailable() -> dict[str, Any]:
            return {**default_core_fallback(contract, operation, {}), "snapshot_unavailable": True}

        def _invoke(ext_id: str, c_name: str, op_name: str, p: dict[str, Any]) -> dict[str, Any]:
            nonlocal ticket
            if expected_provider_id is not None and ext_id != expected_provider_id:
                raise PermissionError("The selected service provider changed")
            clean = validate_extension_id(ext_id)

            def check_grant() -> None:
                if expected_provider_generation is not None and (
                    self.providers.approval_generation(c_name) != expected_provider_generation
                    or self.providers.active_provider_id(c_name) != clean
                ):
                    raise PermissionError("The selected owner grant changed")

            prepared_launch: tuple[ExtensionProcessHost, list[ExtensionProcessHost], str, bool, str] | None = None
            with self.store.lock(), self._lock:
                check_grant()
                ext = self.store.get(clean, strict=True)
                if ext is None:
                    raise KeyError(f"Extension not installed: {clean}")
                passive = (
                    c_name == WORKSPACE_PROVIDER and op_name in ("describe_capabilities", "list_sessions")
                    and expected_provider_generation is not None and guarded_agent_reads(ext)
                )
                if passive:
                    if expected_provider_id != clean or type(expected_provider_generation) is not int:
                        return unavailable()
                    # Order by request start, not completion. Never hold this lock over the RPC.
                    self._latest_observation = ticket = object()
                self._assert_extension_not_revoked_locked(ext)
                if not ext.enabled:
                    raise PermissionError(f"Extension {clean!r} is disabled")
                if not supports_contributions_v15(ext.manifest.api_version):
                    raise ValueError(f"Extension {clean!r} requires SDK 1.5 for service providers")
                specs, _ = parse_manifest_service_providers(
                    ext.manifest.service_providers,
                    declared_permissions=ext.manifest.permissions,
                    extension_id=clean,
                    extension_name=ext.manifest.name,
                )
                spec = next((s for s in specs if s.contract == c_name), None)
                if spec is None or c_name not in ext.approved_service_providers:
                    raise PermissionError(f"Service provider {c_name!r} is not approved for {clean!r}")
                missing = [perm for perm in spec.required_permissions if perm not in ext.granted_permissions]
                if missing:
                    raise PermissionError(f"Extension {clean!r} lacks permissions {missing}")
                host = self._hosts.get(clean)
                if passive:
                    host = self._snapshot_host_locked(ext)
                    if host is None:
                        return unavailable()
                    p = {"passive_snapshot": 1}
                elif host is None or not host.is_alive():
                    h_prep, detached, sec_fp, ctx_flag = self._prepare_host_launch_locked(ext)
                    prepared_launch = (h_prep, detached, sec_fp, ctx_flag, ext.manifest.api_version)
                    host = h_prep
                owner_scope = hashlib.sha256(f"owner_local:{clean}".encode("utf-8")).hexdigest()
            if prepared_launch is not None:
                h_prep, detached, sec_fp, ctx_flag, api_ver = prepared_launch
                host = self._start_prepared_host_unlocked(
                    clean,
                    h_prep,
                    detached,
                    secret_fp=sec_fp,
                    contextual=ctx_flag,
                    expected_api_version=api_ver,
                )
            # A host launch may block across an owner revoke/reapprove. Never repurpose the old request.
            check_grant()
            observed_at = time.monotonic()
            try:
                raw = host.request(
                    "provider.call",
                    {
                        "contract": c_name,
                        "operation": op_name,
                        "params": p,
                        "ui_context": {
                            "origin": "owner_local",
                            "locale": locale,
                            "theme": theme_mode,
                            "page_id": "",
                            "owner_scope": owner_scope,
                        },
                    },
                    timeout_seconds=timeout_seconds,
                )
            except RuntimeError as exc:
                # Worker exit/broken IPC is unlike a policy or provider-declared RPC error.
                if c_name == "workspace_agent_provider" and (
                    not host.is_alive() or isinstance(exc.__cause__, ConnectionError)
                ):
                    raise ConnectionError("Service provider transport closed") from exc
                raise
            redacted = _redact_json_values(raw, self._redactor)
            out = redacted if isinstance(redacted, dict) else {"value": redacted}
            if c_name == "diagnostics_provider" and op_name == "connection_supplement":
                return validate_diagnostics_supplement(out)
            if c_name == WORKSPACE_PROVIDER:
                if passive:
                    check_grant()
                    with self.store.lock(), self._lock:
                        if ticket is not self._latest_observation:
                            return unavailable()
                        current = self.store.get(clean, strict=True)
                        if current is None or not current.enabled or c_name not in current.approved_service_providers:
                            raise PermissionError("Passive observation source changed")
                        self._assert_extension_not_revoked_locked(current)
                        if self._snapshot_host_locked(current) is not host:
                            return unavailable()
                        marker = out.get("passive_snapshot")
                        if (
                            type(marker) is not int or marker != 1 or out.get("source") != clean
                            or out.get("available") is not True or type(expected_provider_generation) is not int
                            or not 0 <= time.monotonic() - observed_at < MAX_AGE
                        ):
                            return unavailable()
                        if op_name == "describe_capabilities":
                            raw_agents = out.get("agents")
                            if not isinstance(raw_agents, list):
                                return unavailable()
                            result = validate_workspace_agent_capabilities(out)
                            names = [item["id"] for item in result["agents"]]
                            if (
                                len(raw_agents) != len(names) or len(set(names)) != len(names)
                                or set(names) - LIVE_ADAPTERS - {"mock"}
                            ):
                                return unavailable()
                            if not self._agent_facts.replace(
                                out.get("observations"), generation=expected_provider_generation, now=observed_at,
                            ):
                                return unavailable()
                            facts = self._agent_facts.read(generation=expected_provider_generation)
                            for item in result["agents"]:
                                if item["id"] != "mock" and facts[item["id"]].states[-1] != "yes":
                                    item["readiness"] = "unavailable"
                            return result
                        if not isinstance(out.get("sessions"), list):
                            return unavailable()
                if op_name == "describe_capabilities":
                    return validate_workspace_agent_capabilities(out)
                if op_name == "list_sessions":
                    return validate_workspace_agent_sessions(out)
            return out

        reply = self.providers.call_with_fallback(
            contract,
            operation,
            params,
            invoker=_invoke,
            fallback=fallback, private_errors=expected_provider_generation is not None,
        )
        if ticket is not None and type(expected_provider_generation) is int:
            # Exceptions, validation failures and disconnects also arrive through Core fallback.
            # Invalidate only this owner's snapshot; hook timestamps and newer results stay intact.
            with self._lock:
                if (
                    ticket is not self._latest_observation
                    or self.providers.approval_generation(contract) != expected_provider_generation
                ):
                    return {**unavailable(), "snapshot_superseded": True}
                if reply.get("available") is not True or reply.get("source") != expected_provider_id:
                    self._agent_facts.replace([], generation=expected_provider_generation)
                    if reply.get("fallback_reason") not in ("PermissionError", "ExtensionTrustStoreError"):
                        return {**unavailable(), "transport_unavailable": reply.get("transport_unavailable") is True}
        return reply

    def describe_extension_status(
        self,
        ext_id: str,
        *,
        locale: str = "ru",
        theme_mode: str = "dark",
        timeout_seconds: float = 4.0,
    ) -> dict[str, Any]:
        """Collect structured runtime, permission, dependency, and integration status without holding global lock across RPC."""
        clean = validate_extension_id(ext_id)
        prepared_launch: tuple[ExtensionProcessHost, list[ExtensionProcessHost], str, bool, str] | None = None
        with self.store.lock(), self._lock:
            ext = self.store.get(clean, strict=True)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            runtime_st = self._status_locked(ext)
            revoked = False
            try:
                revoked_map = self.store.revoked_keys()
                revoked = bool(self._extension_revoked_key_id(ext, revoked=revoked_map))
            except ExtensionTrustStoreError:
                revoked = True
            trust_err = bool(self.store.last_load_error or self.store.last_keys_error)
            manifest_desc = ext.manifest.description
            passive_status = guarded_agent_reads(ext)
            can_probe = (
                ext.enabled and not passive_status
                and not revoked
                and not trust_err
                and (supports_contributions_v15(ext.manifest.api_version) or ext.manifest.ui_components)
            )
            host: ExtensionProcessHost | None = self._hosts.get(clean) if can_probe else None
            if can_probe and (host is None or not host.is_alive()):
                try:
                    h_prep, detached, sec_fp, ctx_flag = self._prepare_host_launch_locked(ext)
                    prepared_launch = (h_prep, detached, sec_fp, ctx_flag, ext.manifest.api_version)
                    host = h_prep
                except Exception as exc:  # noqa: BLE001
                    host = None
                    runtime_st = ExtensionRuntimeStatus(
                        extension_id=clean,
                        state="crashed",
                        last_error=f"{type(exc).__name__}: {exc}",
                    )
            is_v15 = supports_contributions_v15(ext.manifest.api_version)
            owner_scope = hashlib.sha256(f"owner_local:{clean}".encode("utf-8")).hexdigest()

        if prepared_launch is not None:
            h_prep, detached, sec_fp, ctx_flag, api_ver = prepared_launch
            try:
                host = self._start_prepared_host_unlocked(
                    clean,
                    h_prep,
                    detached,
                    secret_fp=sec_fp,
                    contextual=ctx_flag,
                    expected_api_version=api_ver,
                )
                with self.store.lock(), self._lock:
                    cur_ext = self.store.get(clean)
                    if cur_ext is not None:
                        runtime_st = self._status_locked(cur_ext)
            except Exception as exc:  # noqa: BLE001
                host = None
                runtime_st = ExtensionRuntimeStatus(
                    extension_id=clean,
                    state="crashed",
                    last_error=f"{type(exc).__name__}: {exc}",
                )

        probe: dict[str, Any] = {}
        probe_error = ""
        if host is not None:
            try:
                if is_v15:
                    raw = host.request(
                        "status.describe",
                        {
                            "ui_context": {
                                "origin": "owner_local",
                                "locale": locale,
                                "theme": theme_mode,
                                "page_id": "",
                                "owner_scope": owner_scope,
                            }
                        },
                        timeout_seconds=timeout_seconds,
                    )
                else:
                    raw = host.request("ui.describe", {}, timeout_seconds=timeout_seconds)
                cleaned = _redact_json_values(raw, self._redactor)
                if isinstance(cleaned, dict):
                    probe = cleaned
            except Exception as exc:  # noqa: BLE001
                probe_error = f"{type(exc).__name__}: {exc}"

        contribs, unsup_contribs = parse_manifest_contributions(ext.manifest)
        prov_specs, unsup_provs = parse_manifest_service_providers(
            ext.manifest.service_providers,
            declared_permissions=ext.manifest.permissions,
            extension_id=clean,
            extension_name=ext.manifest.name,
        )
        missing_perms = [p for p in ext.manifest.permissions if p not in ext.granted_permissions]
        granted_set = set(ext.granted_permissions)

        if revoked or trust_err:
            readiness = "blocked"
        elif not ext.enabled:
            readiness = "disabled"
        elif passive_status:
            readiness = "unknown"
            probe["summary"] = ("No automatic agent check." if locale.startswith("en")
                                else "Автоматическая проверка агента не запускалась.")
        elif probe.get("state") in ("ready", "degraded", "missing_dependency", "blocked", "disabled"):
            readiness = str(probe["state"])
        elif runtime_st.state == "crashed" or probe_error:
            readiness = "degraded"
        elif runtime_st.state == "running":
            readiness = "ready"
        else:
            readiness = "degraded" if missing_perms else "disabled"

        return {
            "extension_id": clean,
            "name": ext.manifest.name,
            "version": ext.manifest.version,
            "api_version": ext.manifest.api_version,
            "enabled": ext.enabled,
            "readiness": readiness,
            "runtime": runtime_st.to_dict(),
            "revoked": revoked,
            "trust_error": trust_err,
            "requested_permissions": list(ext.manifest.permissions),
            "granted_permissions": list(ext.granted_permissions),
            "missing_permissions": missing_perms,
            "summary": str(probe.get("summary") or manifest_desc or ""),
            "mode": str(probe.get("mode") or ""),
            "dependencies": list(probe.get("dependencies") or []) if isinstance(probe.get("dependencies"), list) else [],
            "metrics": list(probe.get("metrics") or []) if isinstance(probe.get("metrics"), list) else [],
            "callout": dict(probe.get("callout") or {}) if isinstance(probe.get("callout"), dict) else None,
            "action": dict(probe.get("action") or {}) if isinstance(probe.get("action"), dict) else None,
            "probe_error": probe_error,
            "contributions": [
                {
                    "id": c.id,
                    "type": c.type,
                    "target": c.target,
                    "title": c.title,
                    "title_ru": c.title_ru or c.title,
                    "title_en": c.title_en or c.title,
                    "enabled": (
                        bool(ext.dashboard_widget_enabled)
                        if c.type == "home_widget"
                        else (c.id not in ext.disabled_contributions)
                    )
                    and set(c.required_permissions).issubset(granted_set),
                    "has_permissions": set(c.required_permissions).issubset(granted_set),
                    "missing_permissions": [p for p in c.required_permissions if p not in granted_set],
                }
                for c in contribs
            ],
            "service_providers": [
                {
                    "contract": sp.contract,
                    "title": sp.title,
                    "title_ru": sp.title_ru or sp.title,
                    "title_en": sp.title_en or sp.title,
                    "approved": sp.contract in ext.approved_service_providers,
                    "active": self.providers.active_provider_id(sp.contract) == clean,
                    "has_permissions": set(sp.required_permissions).issubset(granted_set),
                    "missing_permissions": [p for p in sp.required_permissions if p not in granted_set],
                    "last_error": self.providers.last_error(sp.contract),
                }
                for sp in prov_specs
            ],
            "unsupported": [*unsup_contribs, *unsup_provs],
        }

    def stop_contextual_workers(self, client_id: str | None = None) -> int:
        """Stop opt-in workers associated with a revoked client, or all on emergency stop.

        A worker can serve several clients: stopping it interrupts all its work.
        Legacy extensions retain their previous lifecycle contract.
        """
        with self._lock:
            count = 0
            for ext_id in tuple(self._contextual_policy):
                if client_id is not None and client_id not in self._contextual_clients.get(ext_id, set()):
                    continue
                self._stop_host_locked(ext_id)
                count += 1
            return count

    def shutdown_all(self) -> None:
        with self._lock:
            hosts_to_stop = list(self._hosts.values())
            self._hosts.clear()
            self._snapshot_hosts.clear()
            self._agent_facts = AgentFacts()
            self._host_secret_fp.clear()
            self._contextual_clients.clear()
            self._contextual_policy.clear()
            self._contextual_profiles.clear()
            self._contextual_remote.clear()
            self.contributions.clear()
            self.providers.sync([])
            self.hooks.shutdown(wait=False)
        self._stop_detached_hosts(hosts_to_stop)
        with self._notif_lock:
            self._notif_specs.clear()
            self._island_limiters.clear()
            self._activity_limiters.clear()
            self._page_activities.clear()
