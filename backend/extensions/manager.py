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
    validate_extension_id,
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
        with self.store.lock(), self._lock:
            try:
                self.store.revoke_trusted_key(clean_key, reason=reason, expected_stamp=expected_stamp)
            except ExtensionTrustStoreError:
                for ext_id in tuple(self._hosts):
                    self._stop_host_locked(ext_id)
                raise
            installed = self.store.load_all()
            stopped = 0
            for ext_id in tuple(self._hosts):
                ext = installed.get(ext_id)
                if ext is None or _provenance_signer_key_id(ext.provenance, ext.verified_by) == clean_key:
                    self._stop_host_locked(ext_id)
                    stopped += 1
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
            if enable_after_install:
                self._enable_locked(ext_id)
            return self.info(ext_id)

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
        effective_perms = grant_permissions if grant_permissions is not None else tuple(manifest_obj.permissions)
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
            if enable_after_install:
                self._enable_locked(clean)
            return self.info(clean)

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

            return self.info(clean)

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

            return self.info(clean)

    def uninstall(
        self,
        ext_id: str,
        *,
        keep_data: bool = True,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            self.store.assert_writable(expected_stamp=expected_stamp)
            locked_stamp = self.store.registry_stamp()
            removed = self._remove_record(clean, locked_stamp)
            if removed is None:
                raise KeyError(f"Extension not installed: {clean}")
            self._stop_host_locked(clean)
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

    def _upsert_record(self, ext: InstalledExtension, expected_stamp: str | None = None) -> None:
        if expected_stamp is not None and getattr(self.store.upsert, "__func__", None) is ExtensionStore.upsert:
            self.store.upsert(ext, expected_stamp=expected_stamp)
        else:
            self.store.upsert(ext)

    def _remove_record(
        self, ext_id: str, expected_stamp: str | None = None
    ) -> InstalledExtension | None:
        if expected_stamp is not None and getattr(self.store.remove, "__func__", None) is ExtensionStore.remove:
            return self.store.remove(ext_id, expected_stamp=expected_stamp)
        return self.store.remove(ext_id)

    def set_client_access(
        self,
        ext_id: str,
        allowed_clients: Iterable[str],
        *,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        """Atomically update which OAuth clients may invoke an extension without altering tools/capabilities."""
        clean = validate_extension_id(ext_id)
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
                self._stop_host_locked(clean)
            self.store.append_log(
                clean,
                f"Updated client access: clients={len(ext.allowed_clients)}",
                redactor=self._redactor,
            )
            return self.info(clean)

    def set_capabilities(
        self,
        ext_id: str,
        granted_permissions: Iterable[str],
        *,
        expected_stamp: str | None = None,
    ) -> dict[str, Any]:
        """Atomically update manifest capability grants for an extension."""
        clean = validate_extension_id(ext_id)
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
                val = cur if isinstance(cur, str) and cur in spec.choices else spec.default
                out.append({**spec.to_dict(), "current_value": val})
            return out

    def set_owner_setting(self, ext_id: str, key: str, value: str) -> dict[str, Any]:
        """Atomically persist one owner-local extension setting and stop active workers."""
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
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
        with self.store.lock(), self._lock:
            self._enable_locked(clean, expected_stamp=expected_stamp)
            return self.info(clean)

    def disable(self, ext_id: str, *, expected_stamp: str | None = None) -> dict[str, Any]:
        clean = validate_extension_id(ext_id)
        with self.store.lock(), self._lock:
            self.store.assert_writable(expected_stamp=expected_stamp)
            ext = self.store.get(clean, strict=True)
            if ext is None:
                raise KeyError(f"Extension not installed: {clean}")
            locked_stamp = self.store.registry_stamp()
            ext.enabled = False
            ext.updated_at = time.time()
            self._upsert_record(ext, locked_stamp)
            self._stop_host_locked(clean)
            self.store.append_log(clean, "Extension disabled", redactor=self._redactor)
            return self.info(clean)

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
