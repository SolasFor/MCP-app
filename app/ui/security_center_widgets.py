"""Read-only background worker and pure formatting helpers for the N06 Security Center UI."""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QThread, pyqtSignal

from app.core.admin_client import LocalAdminClient
from app.ui.i18n import tr
from backend.security_audit import SecurityAuditStore
from backend.security_center import SecurityCenterService


class SecuritySnapshotWorker(QThread):
    """Fetch Security Center snapshot + paginated events off the GUI thread."""

    loaded = pyqtSignal(int, dict, dict)
    failed = pyqtSignal(int, str)

    def __init__(
        self,
        *,
        seq: int,
        snapshot_loader: Callable[[], dict[str, Any]],
        events_loader: Callable[[], dict[str, Any]],
        parent=None,  # noqa: ANN001
    ) -> None:
        super().__init__(parent)
        self._seq = seq
        self._snapshot_loader = snapshot_loader
        self._events_loader = events_loader

    def run(self) -> None:
        try:
            snapshot = self._snapshot_loader()
            events = self._events_loader()
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(self._seq, f"{type(exc).__name__}: {exc}")
            return
        self.loaded.emit(self._seq, snapshot, events)


def _fetch_live_security_state(
    adm: LocalAdminClient, event_filters: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    snap = adm.security_snapshot(timeout=3.5)
    evs = adm.security_events(
        category=str(event_filters.get("category") or ""),
        outcome=str(event_filters.get("outcome") or ""),
        client_id=str(event_filters.get("client_id") or ""),
        query=str(event_filters.get("query") or ""),
        offset=int(event_filters.get("offset") or 0),
        limit=int(event_filters.get("limit") or 50),
        timeout=3.5,
    )
    return snap, evs


def fetch_security_state(
    *,
    admin_client_provider: Callable[[], LocalAdminClient | None] | None,
    desktop_policy_path: Path,
    oauth_store_path: Path,
    oauth_url_provider: Callable[[], str] | None,
    default_profile_provider: Callable[[], str] | None,
    active_provider_fn: Callable[[], str] | None,
    workspaces_path: Path | None,
    servers_path: Path | None,
    devices_path: Path | None,
    extensions_dir: Path | None,
    gateway_path: Path | None,
    security_audit_path: Path,
    execution_audit_path: Path,
    event_filters: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load snapshot & events cleanly from live Admin API or strictly read-only local stores."""
    adm = admin_client_provider() if admin_client_provider is not None else None
    offline_reason = "Local backend stopped"
    if adm is not None:
        try:
            return _fetch_live_security_state(adm, event_filters)
        except Exception as exc:  # noqa: BLE001
            offline_reason = f"Admin API unavailable ({type(exc).__name__})"

    audit = SecurityAuditStore(
        security_audit_path,
        execution_audit_path=execution_audit_path,
        desktop_audit_path=desktop_policy_path.with_name("desktop_policy_audit.jsonl"),
    )
    svc = SecurityCenterService(
        oauth_store_path=oauth_store_path,
        oauth_url=(oauth_url_provider() if oauth_url_provider is not None else ""),
        default_profile=(default_profile_provider() if default_profile_provider is not None else "allowlist"),
        desktop_policy_path=desktop_policy_path,
        workspaces_path=workspaces_path,
        servers_path=servers_path,
        devices_path=devices_path,
        extensions_dir=extensions_dir,
        gateway_path=gateway_path,
        audit_store=audit,
    )
    active_prov = active_provider_fn() if active_provider_fn is not None else ""
    snap = svc.build_snapshot(online=False, offline_reason=offline_reason, active_provider=active_prov)
    evs = audit.query_events(
        category=str(event_filters.get("category") or ""),
        outcome=str(event_filters.get("outcome") or ""),
        client_id=str(event_filters.get("client_id") or ""),
        query=str(event_filters.get("query") or ""),
        offset=int(event_filters.get("offset") or 0),
        limit=int(event_filters.get("limit") or 50),
    )
    return snap, evs


def format_timestamp(value: Any) -> str:
    """Format UNIX int/float or ISO-8601 timestamp into concise local string."""
    if value is None or value == "":
        return "—"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value)).strftime("%d.%m.%Y %H:%M")
        except (OSError, OverflowError, ValueError):
            return "—"
    raw = str(value).strip()
    if not raw:
        return "—"
    try:
        parsed = datetime.fromisoformat(raw[:-1] + "+00:00" if raw.endswith("Z") else raw)
        return parsed.astimezone().strftime("%d.%m.%Y %H:%M")
    except ValueError:
        return raw[:24]


def format_warning(warn: dict[str, Any]) -> tuple[str, str]:
    """Return ``(badge_variant, localized_message)`` for a snapshot risk warning."""
    sev = str(warn.get("severity") or "info")
    variant = {"critical": "err", "warning": "warn"}.get(sev, "neutral")
    code = str(warn.get("code") or "")
    client_label = str(warn.get("client_name") or warn.get("client_id") or "")
    count = int(warn.get("count") or 0)
    detail = str(warn.get("detail") or "")
    key = f"security.warn.{code}"
    text = tr(key, client=client_label, count=count, detail=detail)
    if text == key:
        return variant, f"{code}: {client_label or detail}".strip(": ")
    return variant, text


def format_single_reason(code: str) -> str:
    """Translate a single structured condition or denial reason code."""
    if code.startswith("requires_profile:"):
        prof = code.split(":", 1)[1]
        return tr("security.reason.requires_profile", profile=tr(f"clients.role.{prof}"))
    key = f"security.reason.{code}"
    translated = tr(key)
    return translated if translated != key else code


def format_tool_reasons(reasons: list[str] | tuple[str, ...]) -> str:
    """Format tool condition/denial reasons concisely."""
    if not reasons:
        return "—"
    return "; ".join(format_single_reason(str(r)) for r in reasons if str(r).strip())


def format_resource_summary(res_access: dict[str, Any]) -> str:
    """Summarize accessible vs total N03/N04/N05 resources for a client."""
    labels = (
        ("workspaces", tr("nav.workspaces")),
        ("servers", tr("nav.servers")),
        ("devices", tr("nav.devices")),
        ("extensions", tr("nav.extensions")),
        ("gateway", tr("nav.gateway")),
    )
    parts: list[str] = []
    for key, label in labels:
        item = res_access.get(key) or {}
        if item.get("corrupt"):
            parts.append(f"{label}: ⚠")
            continue
        acc = int(item.get("accessible") or 0)
        tot = int(item.get("total") or 0)
        if tot <= 0 and acc <= 0:
            continue
        parts.append(f"{label}: {acc}/{tot}")
    return " · ".join(parts) or "—"


def format_client_activity(activity: dict[str, Any], *, approved: bool) -> str:
    """Return honest auth/confirmed-activity label (never fabricated)."""
    last_req = activity.get("last_authenticated_request_at")
    last_ev = activity.get("last_activity_at")
    last_tok = activity.get("last_token_issued_at")
    if last_req:
        return format_timestamp(last_req)
    if last_ev:
        return format_timestamp(last_ev)
    if last_tok:
        return f"{tr('security.activity.token_only')}: {format_timestamp(last_tok)}"
    return tr("security.activity.none") if approved else tr("clients.status.registered")
