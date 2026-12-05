"""Lifecycle, verification, permissions, crash recovery, update/rollback, and catalog for Extensions."""
from __future__ import annotations

import hashlib
import json
import os
import re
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
    InstalledExtension,
    check_api_compatibility,
    migrate_extension_policy,
    normalize_disabled_tools,
    normalize_extension_access_mode,
    supports_caller_context,
    validate_extension_id,
)
from backend.extensions.packaging import (
    MANIFEST_FILE,
    PackagePreviewResult,
    bytes_sha256,
    create_extension_zip,
    inspect_extension_zip,
    verify_and_extract_zip,
)
from backend.extensions.runtime import ExtensionProcessHost
from backend.extensions.store import ExtensionStore, official_extensions_dir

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
        self._hosts: dict[str, ExtensionProcessHost] = {}
        self._host_secret_fp: dict[str, str] = {}
        self._contextual_clients: dict[str, set[str]] = {}
        self._contextual_policy: dict[str, tuple[Any, ...]] = {}
        self._contextual_profiles: dict[str, dict[str, str]] = {}
        self._contextual_remote: dict[str, set[tuple[str, str, tuple[str, str]]]] = {}
        self._register_all_secrets()

    def _register_all_secrets(self) -> None:
        for secret in self.store.collect_secret_values():
            self._redactor.register(secret)

    # ------------------------------------------------------------------ Catalog
    def list_catalog(self, query: str = "") -> list[dict[str, Any]]:
        """List official bundled extensions matching optional text query."""
        q = (query or "").strip().lower()
        installed = self.store.load_all()
        items: list[dict[str, Any]] = []
        if not self.catalog_dir.is_dir():
            return items
        for child in sorted(self.catalog_dir.iterdir()):
            manifest_path = child / MANIFEST_FILE
            if not child.is_dir() or not manifest_path.is_file():
                continue
            try:
                raw = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifest = ExtensionManifest.from_dict(raw)
            except (OSError, ValueError, json.JSONDecodeError):
                continue
            if manifest.id == "starter_template":
                continue
            if q and q not in manifest.id.lower() and q not in manifest.name.lower() and q not in manifest.description.lower():
                continue
            rec = installed.get(manifest.id)
            items.append({
                "id": manifest.id,
                "name": manifest.name,
                "version": manifest.version,
                "api_version": manifest.api_version,
                "description": manifest.description,
                "descriptions": dict(manifest.descriptions),
                "permissions": list(manifest.permissions),
                "tools": [t.name for t in manifest.tools],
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
        for ext in self.store.load_all().values():
            if q and q not in ext.manifest.id.lower() and q not in ext.manifest.name.lower():
                continue
            if is_non_owner:
                assert client_id is not None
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

            st = self.status(ext.manifest.id)
            record: dict[str, Any] = {
                "id": ext.manifest.id,
                "name": ext.manifest.name,
                "version": ext.manifest.version,
                "api_version": ext.manifest.api_version,
                "description": ext.manifest.description,
                "descriptions": dict(ext.manifest.descriptions),
                "official": ext.manifest.official,
                "enabled": ext.enabled,
                "source": ext.source,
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
                "runtime": st.to_dict(),
            }
            if not is_non_owner:
                record["disabled_tools"] = list(ext.disabled_tools)
                record["configured_secret_keys"] = list(
                    self.store.configured_secret_keys(ext.manifest.id, ext.manifest.secret_keys)
                )
                if ext.manifest.owner_settings:
                    record["owner_settings"] = self.get_owner_settings(ext.manifest.id)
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
        ext = self.store.get(clean)
        if ext is None:
            raise KeyError(f"Extension not installed: {clean}")
        if client_id is not None and client_id != "owner":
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
        return inspect_extension_zip(Path(zip_path), trusted_keys=self.store.trusted_keys())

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
        with self._lock:
            staging = self.store.base_dir / f".stage_{os.getpid()}_{int(time.time() * 1000)}"
            try:
                ver = verify_and_extract_zip(
                    Path(zip_path),
                    staging,
                    trusted_keys=self.store.trusted_keys(),
                    expected_sha256=expected_sha256,
                    owner_confirmed=owner_confirmed,
                )
                compat_ok, compat_msg = check_api_compatibility(ver.manifest.api_version)
                if not compat_ok:
                    raise ValueError(compat_msg)
                existing = self.store.get(ver.manifest.id)
                if existing is not None:
                    raise ValueError(f"Extension {ver.manifest.id!r} already installed; use update_zip()")

                target_dir = self.store.version_dir(ver.manifest.id, ver.manifest.version)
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
                rec = InstalledExtension(
                    manifest=ver.manifest,
                    enabled=False,
                    source="zip",
                    package_sha256=ver.package_sha256,
                    verified_by=ver.verified_by,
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
                )
                self.store.upsert(rec)
                self.store.append_log(
                    ver.manifest.id,
                    f"Installed v{ver.manifest.version} ({ver.verified_by}, sha256={ver.package_sha256[:12]})",
                    redactor=self._redactor,
                )
            finally:
                shutil.rmtree(staging, ignore_errors=True)

        if enable_after_install:
            self.enable(ver.manifest.id)
        return self.info(ver.manifest.id)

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
        tmp_zip = self.store.base_dir / f".official_{clean}_{os.getpid()}.zip"
        try:
            sha = create_extension_zip(src_dir, tmp_zip)
            self.install_zip(
                tmp_zip,
                expected_sha256=sha,
                owner_confirmed=True,
                grant_permissions=grant_permissions if grant_permissions is not None else (),
                enable_after_install=False,
            )
            with self._lock:
                rec = self.store.get(clean)
                assert rec is not None
                rec.source = "official"
                rec.verified_by = f"official:{bytes_sha256(sha.encode('ascii'))[:12]}"
                if grant_permissions is None:
                    rec.granted_permissions = tuple(rec.manifest.permissions)
                self.store.upsert(rec)
        finally:
            tmp_zip.unlink(missing_ok=True)
        if enable_after_install:
            self.enable(clean)
        return self.info(clean)

    def update_zip(
        self,
        ext_id: str,
        zip_path: Path,
        *,
        expected_sha256: str = "",
        owner_confirmed: bool = False,
    ) -> dict[str, Any]:
        """Update an existing extension while preserving its data directory and creating rollback backup."""
        clean = validate_extension_id(ext_id)
        with self._lock:
            existing = self.store.get(clean)
            if existing is None:
                raise KeyError(f"Extension not installed: {clean}")
            was_enabled = existing.enabled
            self._stop_host_locked(clean)

            staging = self.store.base_dir / f".stage_upd_{clean}_{os.getpid()}"
            try:
                ver = verify_and_extract_zip(
                    Path(zip_path),
                    staging,
                    trusted_keys=self.store.trusted_keys(),
                    expected_sha256=expected_sha256,
                    owner_confirmed=owner_confirmed,
                )
                if ver.manifest.id != clean:
                    raise ValueError(f"Update package id {ver.manifest.id!r} != {clean!r}")
                compat_ok, compat_msg = check_api_compatibility(ver.manifest.api_version)
                if not compat_ok:
                    raise ValueError(compat_msg)

                old_dir = Path(existing.install_dir)
                if old_dir.is_dir():
                    backup = self.store.backup_dir(clean, existing.manifest.version)
                    self.store.copy_tree_clean(old_dir, backup)

                new_dir = self.store.version_dir(clean, ver.manifest.version)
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
                rec = InstalledExtension(
                    manifest=ver.manifest,
                    enabled=was_enabled,
                    source=existing.source,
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
                    updated_at=time.time(),
                )
                self.store.upsert(rec)
                self.store.append_log(
                    clean,
                    f"Updated v{existing.manifest.version} -> v{ver.manifest.version}",
                    redactor=self._redactor,
                )
            finally:
                shutil.rmtree(staging, ignore_errors=True)

        if was_enabled:
            self.enable(clean)
        return self.info(clean)

    def rollback(self, ext_id: str) -> dict[str, Any]:
        """Restore the previous installed version from backup without losing `data/<id>`."""
        clean = validate_extension_id(ext_id)
        with self._lock:
            existing = self.store.get(clean)
            if existing is None:
                raise KeyError(f"Extension not installed: {clean}")
            if not existing.previous_version:
                raise RuntimeError("No previous version backup available for rollback")
            backup = self.store.backup_dir(clean, existing.previous_version)
            if not backup.is_dir() or not (backup / MANIFEST_FILE).is_file():
                raise RuntimeError("Backup directory missing or incomplete")
            was_enabled = existing.enabled
            self._stop_host_locked(clean)

            restored_manifest = ExtensionManifest.from_dict(
                json.loads((backup / MANIFEST_FILE).read_text(encoding="utf-8"))
            )
            restored_dir = self.store.version_dir(clean, restored_manifest.version)
            self.store.copy_tree_clean(backup, restored_dir)
            kept_perms = tuple(p for p in existing.granted_permissions if p in restored_manifest.permissions)
            rec = InstalledExtension(
                manifest=restored_manifest,
                enabled=was_enabled,
                source=existing.source,
                package_sha256=existing.package_sha256,
                verified_by=existing.verified_by,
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
            )
            self.store.upsert(rec)
            self.store.append_log(clean, f"Rolled back to v{restored_manifest.version}", redactor=self._redactor)

        if was_enabled:
            self.enable(clean)
        return self.info(clean)

    def uninstall(self, ext_id: str, *, keep_data: bool = True) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        with self._lock:
            self._stop_host_locked(clean)
            removed = self.store.remove(clean)
            if removed is None:
                raise KeyError(f"Extension not installed: {clean}")
            shutil.rmtree(self.store.installed_root / clean, ignore_errors=True)
            shutil.rmtree(self.store.backups_root / clean, ignore_errors=True)
            if not keep_data:
                shutil.rmtree(self.store.data_root / clean, ignore_errors=True)
            return {"id": clean, "uninstalled": True, "kept_data": keep_data}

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

    def set_client_access(self, ext_id: str, allowed_clients: Iterable[str]) -> dict[str, Any]:
        """Atomically update which OAuth clients may invoke an extension without altering tools/capabilities."""
        clean = validate_extension_id(ext_id)
        with self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            old_policy = self._worker_policy(ext)
            ext.allowed_clients = tuple(
                dict.fromkeys(str(c).strip() for c in allowed_clients if str(c).strip())
            )
            ext.policy_version = EXTENSION_POLICY_UNIFIED
            ext.access_mode = "allowlist"
            ext.approved_tools = ()
            ext.updated_at = time.time()
            self.store.upsert(ext)
            if supports_caller_context(ext.manifest.api_version) and old_policy != self._worker_policy(ext):
                self._stop_host_locked(clean)
            self.store.append_log(
                clean,
                f"Updated client access: clients={len(ext.allowed_clients)}",
                redactor=self._redactor,
            )
        return self.info(clean)

    def set_capabilities(self, ext_id: str, granted_permissions: Iterable[str]) -> dict[str, Any]:
        """Atomically update manifest capability grants for an extension."""
        clean = validate_extension_id(ext_id)
        with self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            old_policy = self._worker_policy(ext)
            ext.granted_permissions = self._normalize_granted(ext.manifest, tuple(granted_permissions))
            ext.policy_version = EXTENSION_POLICY_UNIFIED
            ext.updated_at = time.time()
            self.store.upsert(ext)
            if supports_caller_context(ext.manifest.api_version) and old_policy != self._worker_policy(ext):
                self._stop_host_locked(clean)
            self.store.append_log(
                clean,
                f"Updated capabilities: permissions={list(ext.granted_permissions)}",
                redactor=self._redactor,
            )
        return self.info(clean)

    def set_permissions(
        self,
        ext_id: str,
        granted_permissions: tuple[str, ...],
        *,
        allowed_clients: tuple[str, ...] | None = None,
        approved_tools: tuple[str, ...] | None = None,
        access_mode: str | None = None,
        policy_version: int | None = None,
    ) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        with self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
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
            self.store.upsert(ext)
            if supports_caller_context(ext.manifest.api_version) and old_policy != self._worker_policy(ext):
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
    ) -> None:
        old_disabled = ext.disabled_tools
        ext.disabled_tools = next_disabled
        ext.updated_at = time.time()
        self.store.upsert(ext)
        if supports_caller_context(ext.manifest.api_version) and old_disabled != next_disabled:
            self._stop_host_locked(clean)
        self.store.append_log(clean, log_action, redactor=self._redactor)

    def set_tool_enabled(self, ext_id: str, tool_name: str, enabled: bool) -> dict[str, Any]:
        """Atomically enable or disable a single extension tool globally without changing client grants."""
        clean = validate_extension_id(ext_id)
        t_clean = (tool_name or "").strip()
        with self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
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
            )
        return self.info(clean)

    def set_all_tools_enabled(self, ext_id: str, enabled: bool) -> dict[str, Any]:
        """Atomically enable or disable all declared tools of an extension globally."""
        clean = validate_extension_id(ext_id)
        with self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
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
            )
        return self.info(clean)

    def configured_secret_keys(self, ext_id: str) -> tuple[str, ...]:
        clean = validate_extension_id(ext_id)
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
        with self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            if key not in ext.manifest.secret_keys:
                raise ValueError(f"Undeclared secret key {key!r} for extension {clean!r}")
            ref = self.store.set_secret(clean, key, value)
            self._redactor.register(value)
            self._restart_running_host_on_secret_change_locked(ext, clean)
            return ref

    def delete_secret(self, ext_id: str, key: str) -> bool:
        clean = validate_extension_id(ext_id)
        with self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            if key not in ext.manifest.secret_keys:
                raise ValueError(f"Undeclared secret key {key!r} for extension {clean!r}")
            removed = self.store.delete_secret(clean, key)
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
            val = cur if isinstance(cur, str) and cur in spec.choices else spec.default
            out.append({**spec.to_dict(), "current_value": val})
        return out

    def set_owner_setting(self, ext_id: str, key: str, value: str) -> dict[str, Any]:
        """Atomically persist one owner-local extension setting and stop active workers."""
        clean = validate_extension_id(ext_id)
        with self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            spec = next((s for s in ext.manifest.owner_settings if s.key == key), None)
            if spec is None:
                raise ValueError(f"Undeclared owner setting {key!r} for extension {clean!r}")
            if value not in spec.choices:
                raise ValueError(f"Invalid value {value!r} for owner setting {key!r}")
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
            target[parts[-1]] = value
            if spec.json_path == "opencode.profile_mode":
                oc_node = cfg.get("opencode")
                if isinstance(oc_node, dict):
                    prev_mode = prev_raw if prev_raw in ("isolated", "existing") else "isolated"
                    _switch_opencode_profile_mode(oc_node, value, prev_mode=prev_mode)
            atomic_write_json(cfg_path, cfg, indent=2, restrict_acl=True)
            # Stop any active worker immediately so active sessions do not cross profile modes.
            self._stop_host_locked(clean)
            self.store.append_log(
                clean,
                f"Owner setting updated locally: {spec.key}={value}",
                redactor=self._redactor,
            )
            return {**spec.to_dict(), "current_value": value}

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

            existing = ExtensionProcessHost(
                extension_id=cid,
                entrypoint=entry,
                data_dir=Path(ext.data_dir or self.store.data_dir(cid)),
                declared_secrets=secrets,
                on_log=_emit_log,
                redactor=self._redactor,
            )
            self._hosts[cid] = existing
        else:
            existing.declared_secrets = secrets
        return existing

    def _worker_policy(self, ext: InstalledExtension) -> tuple[Any, ...]:
        # Only lifecycle-relevant fields; not timestamps or log updates.
        return (
            ext.enabled, ext.manifest.version, ext.manifest.api_version,
            ext.install_dir, ext.manifest.entrypoint, ext.manifest.min_profile,
            ext.granted_permissions, ext.allowed_clients,
            ext.disabled_tools, ext.policy_version,
            self.store.declared_secrets_fingerprint(ext.manifest.id, ext.manifest.secret_keys),
        )

    def _ensure_host_started_locked(self, ext: InstalledExtension) -> ExtensionProcessHost:
        cid = ext.manifest.id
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
        if not host.is_alive():
            self._contextual_clients.pop(cid, None)
            self._contextual_profiles.pop(cid, None)
            self._contextual_remote.pop(cid, None)
            initialized = host.start()
            if contextual and initialized.get("api_version") != ext.manifest.api_version:
                self._stop_host_locked(cid)
                raise RuntimeError("Extension did not confirm its declared contextual API version")
        self._host_secret_fp[cid] = secret_fp
        if contextual:
            self._contextual_policy[cid] = self._worker_policy(ext)
        return host

    def _stop_host_locked(self, ext_id: str) -> None:
        host = self._hosts.get(ext_id)
        if host is not None:
            host.stop()
            self._hosts.pop(ext_id, None)
        self._host_secret_fp.pop(ext_id, None)
        self._contextual_clients.pop(ext_id, None)
        self._contextual_policy.pop(ext_id, None)
        self._contextual_profiles.pop(ext_id, None)
        self._contextual_remote.pop(ext_id, None)

    def enable(self, ext_id: str) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        with self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            ext.enabled = True
            ext.updated_at = time.time()
            self.store.upsert(ext)
            self._ensure_host_started_locked(ext)
            self.store.append_log(clean, "Extension enabled", redactor=self._redactor)
        return self.info(clean)

    def disable(self, ext_id: str) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        with self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            ext.enabled = False
            ext.updated_at = time.time()
            self.store.upsert(ext)
            self._stop_host_locked(clean)
            self.store.append_log(clean, "Extension disabled", redactor=self._redactor)
        return self.info(clean)

    def status(self, ext_id: str) -> ExtensionRuntimeStatus:
        clean = validate_extension_id(ext_id)
        with self._lock:
            ext = self.store.get(clean)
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

    def get_ui(self, ext_id: str) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        with self._lock:
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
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
        with self._lock:
            if validate_caller is not None:
                verified_id, client_profile = validate_caller()
                if verified_id != client_id:
                    raise PermissionError('Caller identity changed')
            ext = self.store.get(clean)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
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

            # Re-verify caller identity and fresh persisted policy immediately before dispatch
            # (covers live disk edits, revocation, or global tool disable happening concurrently with startup).
            if validate_caller is not None:
                verified_id, client_profile = validate_caller()
                if verified_id != client_id:
                    raise PermissionError("Caller identity changed")
            fresh_ext = self.store.get(clean)
            if fresh_ext is None:
                self._stop_host_locked(clean)
                raise KeyError(f"Extension not installed: {clean}")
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
        """Stop opt-in workers after persisted policy or effective OAuth changes.

        The optional checker can only stop workers. It never authorizes new calls
        or receives credentials. Recheck on a timer to detect grant expiry.
        """
        with self._lock:
            if not self._contextual_policy:
                return 0
            current = self.store.load_all()
            try:
                emergency = emergency_checker is not None and emergency_checker()
            except Exception:  # noqa: BLE001
                emergency = True
            count = 0
            for ext_id, previous in tuple(self._contextual_policy.items()):
                ext = current.get(ext_id)
                try:
                    policy_changed = ext is None or not ext.enabled or self._worker_policy(ext) != previous
                except Exception:  # noqa: BLE001
                    policy_changed = True
                invalid = emergency or policy_changed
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
                    count += 1
            return count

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
            for host in list(self._hosts.values()):
                try:
                    host.stop()
                except Exception:  # noqa: BLE001
                    pass
            self._hosts.clear()
            self._host_secret_fp.clear()
            self._contextual_clients.clear()
            self._contextual_policy.clear()
            self._contextual_profiles.clear()
            self._contextual_remote.clear()
