"""Versioned Extension Service Provider contracts (SDK 1.5) with fail-safe Core fallback."""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable

from backend.activity_bus import acp_cancel_pair
from backend.agent_compatibility import requires_task_bound_cancel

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


def validate_workspace_agent_capabilities(payload: Any) -> dict[str, Any]:
    """Validate ``workspace_agent_provider:describe_capabilities`` output."""
    if not isinstance(payload, dict):
        raise ValueError("workspace_agent_provider capabilities must be a JSON object")
    raw_agents = payload.get("agents") or []
    if not isinstance(raw_agents, list) or len(raw_agents) > 16:
        raise ValueError("workspace_agent_provider 'agents' must contain 0..16 items")
    agents: list[dict[str, Any]] = []
    for item in raw_agents:
        if not isinstance(item, dict):
            continue
        aid = str(item.get("id") or "").strip().lower()[:48]
        if not aid:
            continue
        models_raw = item.get("models") or []
        models = [str(m).strip()[:128] for m in models_raw if isinstance(m, str) and str(m).strip()][:32] if isinstance(models_raw, list) else []
        modes_raw = item.get("supported_modes") or ["plan_only"]
        modes = [str(m).strip()[:48] for m in modes_raw if isinstance(m, str) and str(m).strip()][:6] if isinstance(modes_raw, list) else ["plan_only"]
        agents.append({
            "id": aid,
            "name": str(item.get("name") or aid).strip()[:80],
            "readiness": str(item.get("readiness") or "unavailable").strip().lower()[:32],
            "models": models,
            "default_model": str(item.get("default_model") or "").strip()[:128],
            "supported_modes": modes,
            "supports_images": bool(item.get("supports_images", False)),
            "requires_workspace": bool(item.get("requires_workspace", aid != "mock")),
        })

    raw_ws = payload.get("workspaces") or []
    workspaces: list[dict[str, str]] = []
    if isinstance(raw_ws, list):
        for w in raw_ws[:64]:
            if isinstance(w, dict) and str(w.get("id") or "").strip():
                workspaces.append({
                    "id": str(w.get("id")).strip()[:128],
                    "path": str(w.get("path") or "").strip()[:320],
                    "mode_ceiling": str(w.get("mode_ceiling") or "plan_only").strip()[:48],
                })

    raw_modes = payload.get("allowed_modes") or ["plan_only"]
    allowed_modes = (
        [str(m).strip()[:48] for m in raw_modes if isinstance(m, str) and str(m).strip()][:6]
        if isinstance(raw_modes, list)
        else ["plan_only"]
    )
    return {
        "source": str(payload.get("source") or "provider")[:64],
        "available": payload.get("available", True) is True,
        "provider_title": str(payload.get("provider_title") or "Agent Provider")[:80],
        "nav_page_id": str(payload.get("nav_page_id") or "")[:96],
        "default_agent": str(payload.get("default_agent") or "auto")[:48],
        "default_mode": str(payload.get("default_mode") or "plan_only")[:48],
        "max_mode": str(payload.get("max_mode") or "plan_only")[:48],
        "allowed_modes": allowed_modes or ["plan_only"],
        "agents": agents,
        "workspaces": workspaces,
        "supports_cancel": payload.get("supports_cancel") is True,
        "supports_resume": payload.get("supports_resume") is True,
        "supports_image_attachments": bool(payload.get("supports_image_attachments", False)),
        "policy_summary": str(payload.get("policy_summary") or "")[:240],
    }


def acp_session_task(row: dict[str, Any]) -> str:
    """An older connector's session-wide cancel must not be offered for a new turn."""
    pair = acp_cancel_pair(row.get("cancel_payload"))
    if (row.get("cancellable") is True and row.get("state") == "ready" and row.get("task_state") == "running"
            and pair and pair == (row.get("session_id"), row.get("task_id"))):
        return pair[1]
    return ""


def validate_workspace_agent_sessions(payload: Any) -> dict[str, Any]:
    """Validate ``workspace_agent_provider:list_sessions`` output."""
    if not isinstance(payload, dict):
        raise ValueError("workspace_agent_provider sessions must be a JSON object")
    raw_list = payload.get("sessions") or []
    if not isinstance(raw_list, list):
        raise ValueError("workspace_agent_provider 'sessions' must be a list")
    sessions: list[dict[str, Any]] = []
    for item in raw_list[:32]:
        if not isinstance(item, dict):
            continue
        sid = item.get("session_id")
        if not isinstance(sid, str) or not sid or len(sid) > 128 or not sid.isprintable() or sid != sid.strip():
            continue
        sessions.append({
            "session_id": sid,
            "title": str(item.get("title") or sid[:10]).strip()[:100],
            "agent": str(item.get("agent") or "").strip()[:48],
            "model": str(item.get("model") or "").strip()[:128],
            "project_id": str(item.get("project_id") or "").strip()[:128],
            "execution_mode": str(item.get("execution_mode") or "plan_only").strip()[:48],
            "state": str(item.get("state") or "unknown").strip().lower()[:32],
            "task_state": str(item.get("task_state") or "").strip().lower()[:32],
            "result_preview": str(item.get("result_preview") or "").strip()[:240],
            "cancellable": item.get("cancellable") is True,
            "resumable": item.get("resumable") is True,
            "updated_at": float(item.get("updated_at") or 0.0) if isinstance(item.get("updated_at"), (int, float)) else 0.0,
            "nav_page_id": str(item.get("nav_page_id") or "")[:96],
        })
        if requires_task_bound_cancel(payload.get("source")):
            task = acp_session_task(item)
            sessions[-1]["cancellable"] = bool(task)
            if task:
                sessions[-1].update(task_id=task, cancel_payload={"session_id": sid, "task_id": task})
    return {
        "source": str(payload.get("source") or "provider")[:64],
        "available": payload.get("available", True) is True,
        "nav_page_id": str(payload.get("nav_page_id") or "")[:96],
        "sessions": sessions,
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
        if operation == "describe_capabilities":
            return {
                "source": "core",
                "available": False,
                "operation": operation,
                "provider_title": "",
                "nav_page_id": "",
                "default_agent": "",
                "default_mode": "plan_only",
                "max_mode": "plan_only",
                "allowed_modes": ["plan_only"],
                "agents": [],
                "workspaces": [],
                "supports_cancel": False,
                "supports_resume": False,
                "supports_image_attachments": False,
                "policy_summary": "",
            }
        if operation == "list_sessions":
            return {"source": "core", "available": False, "operation": operation, "nav_page_id": "", "sessions": []}
        return {"source": "core", "available": False, "operation": operation}
    if contract == "task_handler":
        return {"source": "core", "tasks": [], "operation": operation}
    return {"source": "core"}


WORKSPACE_PROVIDER = "workspace_agent_provider"


def guarded_agent_reads(ext: InstalledExtension) -> bool:
    """Legacy ACP can take an exclusive archive on a read. Leave unrelated providers alone."""
    return any(
        spec.get("contract") == WORKSPACE_PROVIDER and "passive_snapshot" in spec
        for spec in ext.manifest.service_providers
    ) or {"acp_create_session", "acp_list_agents"}.issubset(t.name for t in ext.manifest.tools)


class ExtensionServiceProviderRegistry:
    """Manages explicit owner-approved extension Service Providers with automatic Core fallback."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._available: dict[str, list[ServiceProviderSpec]] = {}
        self._approved: dict[str, str] = {}
        self._last_errors: dict[str, str] = {}
        self._grant_identity: dict[str, tuple[str, str, str]] = {}
        self._grant_generation: dict[str, int] = {}

    def _install_grants(self, current: dict[str, tuple[str, str, str]]) -> None:
        for contract in set(self._grant_identity) | set(current):
            if self._grant_identity.get(contract) != current.get(contract):
                self._grant_generation[contract] = self._grant_generation.get(contract, 0) + 1
        self._grant_identity = current

    def approval_generation(self, contract: str) -> int:
        """Process-local owner-grant epoch; unchanged syncs do not revoke a painted selection."""
        with self._lock:
            return self._grant_generation.get(contract, 0)

    def snapshot_epoch(self, ext: InstalledExtension) -> int | None:
        """Optional v1 read contract; never installs or changes an owner grant."""
        manifest = ext.manifest
        declaration = next(
            (s for s in manifest.service_providers if s.get("contract") == WORKSPACE_PROVIDER), {}
        )
        flag = declaration.get("passive_snapshot")
        if (
            type(flag) is not int or flag != 1 or manifest.api_version != "1.6"
            or declaration.get("contract_version", "1.0") != "1.0"
            or not ext.enabled or WORKSPACE_PROVIDER not in ext.approved_service_providers
            or not set(declaration.get("required_permissions") or ()).issubset(ext.granted_permissions)
            or not isinstance(ext.package_sha256, str) or re.fullmatch(r"[0-9a-fA-F]{64}", ext.package_sha256) is None
        ):
            return None
        with self._lock:
            identity = (manifest.id, ext.package_sha256, manifest.version)
            if self._grant_identity.get(WORKSPACE_PROVIDER) != identity:
                return None
            return self._grant_generation.get(WORKSPACE_PROVIDER)

    def clear(self) -> None:
        with self._lock:
            self._install_grants({})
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
            identity: dict[str, tuple[str, str, str]] = {}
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
                        identity[spec.contract] = (spec.extension_id, ext.package_sha256, ext.manifest.version)
            self._install_grants(identity)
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
        private_errors: bool = False,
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
            # Provider error messages may echo owner prompts. Pinned Island calls expose only a class.
            detail = type(exc).__name__ if private_errors else str(exc) or type(exc).__name__
            with self._lock:
                self._last_errors[contract] = f"{ext_id}: {detail}" if private_errors else f"{ext_id}: {type(exc).__name__}: {exc}"
            res_fb = fb(contract, operation, clean_params)
            if isinstance(res_fb, dict):
                res_fb = dict(res_fb)
                res_fb["fallback_reason"] = detail
                if contract == "workspace_agent_provider":
                    res_fb["transport_unavailable"] = isinstance(exc, (TimeoutError, ConnectionError))
            return res_fb
