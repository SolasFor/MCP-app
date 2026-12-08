"""Versioned Extension Service Provider contracts (SDK 1.5) with fail-safe Core fallback."""
from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from backend.extensions.models import InstalledExtension

ALLOWED_SERVICE_CONTRACTS: dict[str, str] = {
    "diagnostics_provider": "1.0",
    "metrics_provider": "1.0",
    "workspace_agent_provider": "1.0",
    "task_handler": "1.0",
}

FORBIDDEN_PROVIDER_DOMAINS = frozenset({
    "oauth",
    "auth",
    "permissions",
    "trust",
    "signatures",
    "revocation",
    "updater",
    "secrets",
    "acl",
    "isolation",
    "security_center",
})


@dataclass(frozen=True)
class ServiceProviderSpec:
    """Validated service provider declaration from an extension manifest."""

    contract: str
    contract_version: str = "1.0"
    required_permissions: tuple[str, ...] = ()
    extension_id: str = ""
    extension_name: str = ""
    title: str = ""
    title_ru: str = ""
    title_en: str = ""


def validate_diagnostics_supplement(payload: Any) -> dict[str, Any]:
    """Validate and normalize SDK 1.5 `diagnostics_provider:connection_supplement` output."""
    if not isinstance(payload, dict):
        raise ValueError("diagnostics_provider supplement must be a JSON object")
    raw_title = payload.get("provider_title")
    if not isinstance(raw_title, str) or not raw_title.strip():
        raise ValueError("diagnostics_provider supplement missing 'provider_title'")
    title = raw_title.strip()
    if len(title) > 80:
        raise ValueError("diagnostics_provider 'provider_title' exceeds 80 characters")

    raw_summary = payload.get("summary", "")
    if not isinstance(raw_summary, str):
        raise ValueError("diagnostics_provider 'summary' must be a string")
    summary = raw_summary.strip()
    if len(summary) > 240:
        raise ValueError("diagnostics_provider 'summary' exceeds 240 characters")

    raw_checks = payload.get("checks")
    if not isinstance(raw_checks, (list, tuple)) or not (1 <= len(raw_checks) <= 6):
        raise ValueError("diagnostics_provider 'checks' must contain 1..6 items")

    clean_checks: list[dict[str, Any]] = []
    for item in raw_checks:
        if not isinstance(item, dict):
            raise ValueError("diagnostics_provider check item must be a JSON object")
        raw_name = item.get("name")
        raw_ok = item.get("ok")
        raw_detail = item.get("detail", "")
        if not isinstance(raw_name, str) or not raw_name.strip() or len(raw_name.strip()) > 80:
            raise ValueError("diagnostics_provider check 'name' must be a non-empty string (<=80 chars)")
        if not isinstance(raw_ok, bool):
            raise ValueError("diagnostics_provider check 'ok' must be a boolean")
        if not isinstance(raw_detail, str) or len(raw_detail.strip()) > 240:
            raise ValueError("diagnostics_provider check 'detail' must be a string (<=240 chars)")
        clean_checks.append({
            "name": raw_name.strip(),
            "ok": raw_ok,
            "detail": raw_detail.strip(),
        })

    return {
        "provider_title": title,
        "summary": summary,
        "checks": clean_checks,
    }


def parse_manifest_service_providers(
    raw_list: Any,
    *,
    declared_permissions: tuple[str, ...],
    extension_id: str,
    extension_name: str,
) -> tuple[tuple[ServiceProviderSpec, ...], tuple[dict[str, str], ...]]:
    """Validate provider contracts; hard-reject security domains, gracefully degrade unknown versions."""
    from backend.extensions.models import ALLOWED_EXTENSION_PERMISSIONS

    if not raw_list:
        return (), ()
    if not isinstance(raw_list, (list, tuple)):
        raise ValueError("Manifest 'service_providers' must be a JSON array")

    valid: list[ServiceProviderSpec] = []
    unsupported: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in raw_list:
        if not isinstance(item, dict):
            raise ValueError("Service provider entry must be a JSON object")
        contract = str(item.get("contract") or "").strip().lower()
        cver = str(item.get("contract_version") or "1.0").strip()
        if not contract:
            raise ValueError("Service provider 'contract' is required")
        if contract in FORBIDDEN_PROVIDER_DOMAINS:
            raise ValueError(
                f"Security policy forbids extension service provider for domain {contract!r}"
            )
        if contract in seen:
            raise ValueError(f"Duplicate service provider contract: {contract!r}")
        seen.add(contract)

        raw_perms = item.get("required_permissions") or []
        if not isinstance(raw_perms, list) or any(not isinstance(p, str) for p in raw_perms):
            raise ValueError(f"Service provider {contract!r} required_permissions must be strings")
        req_perms = tuple(p.strip() for p in raw_perms if p.strip())
        for perm in req_perms:
            if perm not in ALLOWED_EXTENSION_PERMISSIONS or perm not in declared_permissions:
                raise ValueError(
                    f"Service provider {contract!r} requires undeclared permission {perm!r}"
                )

        expected_ver = ALLOWED_SERVICE_CONTRACTS.get(contract)
        if expected_ver is None or cver != expected_ver:
            unsupported.append({
                "contract": contract,
                "contract_version": cver,
                "reason": f"Unsupported service provider contract {contract}@{cver}",
            })
            continue
        valid.append(
            ServiceProviderSpec(
                contract=contract,
                contract_version=cver,
                required_permissions=req_perms,
                extension_id=extension_id,
                extension_name=extension_name,
                title=str(item.get("title") or contract).strip()[:120],
                title_ru=str(item.get("title_ru") or "").strip()[:120],
                title_en=str(item.get("title_en") or "").strip()[:120],
            )
        )
    return tuple(valid), tuple(unsupported)


def default_core_fallback(contract: str, operation: str, _params: dict[str, Any]) -> dict[str, Any]:
    """Built-in fail-safe Core fallback when no provider is approved or an extension fails."""
    if contract == "diagnostics_provider":
        return {"source": "core", "checks": [], "summary": ""}
    if contract == "metrics_provider":
        return {"source": "core", "items": []}
    if contract == "workspace_agent_provider":
        return {"source": "core", "available": False, "operation": operation}
    if contract == "task_handler":
        return {"source": "core", "tasks": [], "operation": operation}
    return {"source": "core"}


class ExtensionServiceProviderRegistry:
    """Manages explicit owner-approved extension Service Providers with automatic Core fallback."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._available: dict[str, list[ServiceProviderSpec]] = {}
        self._approved: dict[str, str] = {}
        self._last_errors: dict[str, str] = {}

    def clear(self) -> None:
        with self._lock:
            self._available.clear()
            self._approved.clear()
            self._last_errors.clear()

    def sync(
        self,
        extensions: list[InstalledExtension],
        *,
        revoked_checker: Any = None,
        trust_error_checker: Any = None,
    ) -> None:
        with self._lock:
            avail: dict[str, list[ServiceProviderSpec]] = {}
            approved: dict[str, str] = {}
            for ext in sorted(extensions, key=lambda e: e.manifest.id):
                if not ext.enabled:
                    continue
                if callable(trust_error_checker) and trust_error_checker(ext):
                    continue
                if callable(revoked_checker) and revoked_checker(ext):
                    continue
                specs, _unsup = parse_manifest_service_providers(
                    getattr(ext.manifest, "service_providers", ()),
                    declared_permissions=ext.manifest.permissions,
                    extension_id=ext.manifest.id,
                    extension_name=ext.manifest.name,
                )
                granted = set(ext.granted_permissions)
                owner_approved = set(getattr(ext, "approved_service_providers", ()) or ())
                for spec in specs:
                    if not set(spec.required_permissions).issubset(granted):
                        continue
                    avail.setdefault(spec.contract, []).append(spec)
                    if spec.contract in owner_approved and spec.contract not in approved:
                        approved[spec.contract] = spec.extension_id
            self._available = avail
            self._approved = approved

    def candidates(self, contract: str) -> list[ServiceProviderSpec]:
        with self._lock:
            return list(self._available.get(contract, ()))

    def active_provider_id(self, contract: str) -> str | None:
        with self._lock:
            return self._approved.get(contract)

    def last_error(self, contract: str) -> str:
        with self._lock:
            return self._last_errors.get(contract, "")

    def call_with_fallback(
        self,
        contract: str,
        operation: str,
        params: dict[str, Any] | None,
        *,
        invoker: Callable[[str, str, str, dict[str, Any]], dict[str, Any]],
        fallback: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Invoke the owner-approved provider for `contract`, falling back to Core on error."""
        clean_params = dict(params or {})
        fb = fallback or default_core_fallback
        ext_id = self.active_provider_id(contract)
        if not ext_id:
            return fb(contract, operation, clean_params)
        try:
            res = invoker(ext_id, contract, operation, clean_params)
            if not isinstance(res, dict):
                raise ValueError(f"Service provider {ext_id}:{contract} returned non-object payload")
            with self._lock:
                self._last_errors.pop(contract, None)
            out = dict(res)
            out.setdefault("source", ext_id)
            return out
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._last_errors[contract] = f"{ext_id}: {type(exc).__name__}: {exc}"
            res_fb = fb(contract, operation, clean_params)
            if isinstance(res_fb, dict):
                res_fb = dict(res_fb)
                res_fb["fallback_reason"] = str(exc) or type(exc).__name__
            return res_fb
