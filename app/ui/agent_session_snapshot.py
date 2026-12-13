"""Bounded, in-memory view of authorized provider sessions. Never store prompt or log payloads."""
from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, Any

from backend.extensions.providers import acp_session_task
from backend.agent_compatibility import requires_task_bound_cancel

if TYPE_CHECKING:
    from app.ui.live_hub_model import LiveHubFeedItem

_HOOK_FRESHNESS_S = 120  # A hook is an observation, not a heartbeat or live transport.
_LIMIT = 32  # workspace_agent_provider:list_sessions contract
_STATES = frozenset({
    "unknown", "idle", "ready", "running", "starting", "queued", "awaiting_confirmation",
    "completed", "failed", "cancelled", "suspended", "disconnected",
})
_ALIASES = {
    "busy": "running", "agent_working": "running", "in_progress": "running",
    "awaiting_permission": "awaiting_confirmation", "waiting_for_approval": "awaiting_confirmation",
    "error": "failed", "canceled": "cancelled", "succeeded": "completed",
    "offline": "disconnected", "connection_lost": "disconnected",
}
_ACTIVE = {"running", "starting"}
_ATTENTION = {"awaiting_confirmation", "failed", "disconnected"}
_HOOK_NAMES = {"codex": "Codex", "claude_code": "Claude Code", "antigravity": "Antigravity"}


def _state(value: object) -> str:
    raw = value.lower().strip() if isinstance(value, str) else ""
    state = _ALIASES.get(raw, raw)
    return state if state in _STATES else "unknown"


def _display(value: object, redact: Callable[[str], str], limit: int) -> str:
    return " ".join(redact(value).split())[:limit] if isinstance(value, str) and value else ""


class AgentSessionSnapshot:
    def __init__(self) -> None:
        self.provider = ""
        self.rows: list[dict[str, Any]] = []

    def replace(
        self, provider: str, rows: list[Any], nav: str, redact: Callable[[str], str], *,
        supports_cancel: bool = True, supports_resume: bool = True, allowed_nav: set[str] | None = None,
        ready_agents: frozenset[str] = frozenset(),
    ) -> list[dict[str, Any]]:
        self.provider = provider
        self.rows = []
        seen: set[str] = set()
        candidates = rows[:_LIMIT] if provider else []
        ids = Counter(r["session_id"] for r in candidates if isinstance(r, dict) and isinstance(r.get("session_id"), str))
        for raw in candidates:
            if not isinstance(raw, dict):
                continue
            sid = raw.get("session_id")
            if not isinstance(sid, str) or not sid or len(sid) > 128 or not sid.isprintable() or sid != sid.strip() or sid in seen:
                continue
            seen.add(sid)
            unique = ids[sid] == 1
            state = _state(raw.get("state") or raw.get("status"))
            raw_task = raw.get("task_state")
            task = _state(raw_task)
            agent_id = raw.get("agent")
            can_send = (unique and state in {"idle", "ready"} and isinstance(agent_id, str) and agent_id.casefold() in ready_agents
                        and (raw_task in (None, "") or task in {"idle", "ready", "completed", "failed", "cancelled"}))
            # A live task may occupy a ready session. Finishing a turn does not end the session.
            if state in {"ready", "idle", "unknown"} and task in _ACTIVE | {"queued", "awaiting_confirmation"}:
                state = task
            preview = _display(raw.get("result_preview") or raw.get("last_preview"), redact, 180)
            project = _display(raw.get("project_id") or raw.get("workspace_id"), redact, 128)
            own_nav = raw.get("nav_page_id")
            route = own_nav if isinstance(own_nav, str) and allowed_nav and own_nav in allowed_nav else nav
            cancellable = (unique and supports_cancel and raw.get("cancellable") is True
                           and state in _ACTIVE | {"queued", "awaiting_confirmation"})
            task_id = acp_session_task(raw) if requires_task_bound_cancel(provider) and cancellable else ""
            self.rows.append({
                "session_id": sid, "agent_name": _display(raw.get("agent"), redact, 48),
                "title": _display(raw.get("title") or sid, redact, 100),
                "project": project, "workspace": project, "status": state,
                "result_preview": preview, "can_send": can_send, "task_status": task,
                "last_event": _display(raw.get("last_event"), redact, 180) or preview or (task if task != "unknown" else ""),
                "nav_page_id": route if state != "disconnected" else "",
                "cancellable": cancellable and (not requires_task_bound_cancel(provider) or bool(task_id)),
                **({"cancel_task_id": task_id} if task_id else {}),
                "resumable": unique and supports_resume and raw.get("resumable") is True and state in {
                    "idle", "ready", "completed", "cancelled", "failed", "suspended",
                },
            })
        return self.rows

    def on_failure(self, provider: str) -> list[dict[str, Any]]:
        self.rows = [
            dict(row, status="disconnected", cancellable=False, resumable=False, can_send=False, nav_page_id="")
            for row in self.rows
        ] if provider and provider == self.provider else []
        for row in self.rows:
            row.pop("cancel_task_id", None)
        self.provider = provider
        return self.rows

    def action_row(self, provider: str, sid: str, key: str) -> dict[str, Any] | None:
        if not provider or provider != self.provider or key not in {"cancellable", "resumable", "nav_page_id", "can_send"}:
            return None
        return next((row for row in self.rows if row["session_id"] == sid and row[key]), None)


def agent_session_counts(rows: Iterable[dict[str, Any]]) -> tuple[int, int]:
    active = attention = 0
    for row in rows:
        state = row.get("status", "unknown")
        active += state in _ACTIVE
        attention += state in _ATTENTION
    return active, attention


def external_session_rows(events: Iterable[LiveHubFeedItem], lang: str) -> list[dict[str, Any]]:
    """Only authenticated native hook IDs, not extension events or anonymous default IDs."""
    rows: list[dict[str, Any]] = []
    now = time.time()
    for ev in events:
        source = ev.source
        prefix = f"agent:{source}:"
        if ev.category != "agents" or source not in _HOOK_NAMES or not ev.event_id.startswith(prefix):
            continue
        sid = ev.event_id[len(prefix):]
        if sid == "default" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,35}", sid):
            continue
        # A completed tool or turn is an observation, not a completed external session.
        state = "observed"
        if 0 <= now - ev.timestamp < _HOOK_FRESHNESS_S:
            state = {"agent_working": "running", "awaiting_confirmation": "awaiting_confirmation"}.get(ev.state, "observed")
        rows.append({
            "session_id": ev.event_id, "title": sid, "agent_name": _HOOK_NAMES[source],
            "workspace": "", "project": "", "status": state,
            "last_event": ev.localized_summary(lang)[:180] or ev.localized_title(lang)[:120],
            "result_preview": "", "nav_page_id": "", "resumable": False, "cancellable": False, "can_send": False,
            "observed_at": ev.timestamp,
        })
        if len(rows) == _LIMIT:
            break
    return rows
