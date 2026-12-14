"""Scoped Island UI handles and observed status history. No prompts, results, or raw events in history."""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from itertools import count
import secrets
import threading
import time
from typing import Any

from backend.agent_compatibility import requires_task_bound_cancel


ACTION_FLAGS = {"send_prompt": "can_send", "cancel_session": "cancellable", "resume_session": "resumable"}
_SOURCES = {
    "codex": "Codex", "claude code": "Claude Code", "claude_code": "Claude Code", "opencode": "OpenCode",
    "antigravity": "Antigravity", "mock": "Mock",
}
_TERMINAL = {"completed", "failed", "cancelled"}


def history_source_label(value: object) -> str:
    """Only journal-generated source captions may reach Island history and scope filters."""
    if isinstance(value, str) and (value in _SOURCES.values() or value == "Provider"):
        return value
    return "Agent"


def configured_agents(caps: dict[str, Any]) -> frozenset[str]:
    """SDK 1.6 sends to an existing session; installation alone is not an operational agent."""
    agents = caps.get("agents")
    if not isinstance(agents, list):
        return frozenset()
    return frozenset(
        a["id"].casefold() for a in agents
        if isinstance(a, dict) and isinstance(a.get("id"), str) and a.get("readiness") in ("ready", "configured")
    )


def reply_state(action: str, sid: str, reply: dict[str, Any], *, bound_cancel: bool = False) -> str:
    """An RPC receipt is not successful execution. Ambiguous/transport loss must not cause a retry."""
    if reply.get("source") == "core" or reply.get("available") is False:
        return "unknown" if reply.get("transport_unavailable") or reply.get("fallback_reason") else "unavailable"
    if reply.get("ok") is False:
        return "failed"
    if reply.get("session_id") != sid:
        return "unknown"
    if action == "send_prompt":
        return "accepted" if isinstance(reply.get("task_id"), str) and reply["task_id"].strip() else "unknown"
    if bound_cancel:
        pending, cancelled = reply.get("pending"), reply.get("cancelled")
        if reply.get("ok") is True and (
            (pending is True and cancelled is False and reply.get("state") == "cancelling")
            or (pending is False and cancelled is True and reply.get("state") == "cancelled")
        ):
            return "accepted"
        return "unknown"
    if action == "cancel_session" and "cancelled" in reply:
        if reply["cancelled"] is False:
            # The provider accepted a stop request; the session itself has not stopped yet.
            if reply.get("ok") is True and reply.get("accepted") is True and reply.get("state") == "cancelling":
                return "accepted"
            return "unavailable"
        if reply["cancelled"] is not True:
            return "unknown"
    return "accepted" if reply.get("ok") is True else "unknown"


@dataclass
class SessionHandle:
    sid: str
    provider: str
    generation: int
    identity: tuple[str, str]  # agent/project continuity check, never recorded in history
    source: str
    label: str
    key: str = field(default_factory=lambda: secrets.token_urlsafe(18))
    retired: threading.Event = field(default_factory=threading.Event)
    pending: str = ""
    state: str = ""
    task: str = ""
    observed_at: float = 0.0
    flags: frozenset[str] = frozenset()
    cancel_task_id: str = field(default="", repr=False)
    cancel_key: str = field(default="", repr=False)

    def action_key(self, action: str) -> str:
        return self.cancel_key if action == "cancel_session" and requires_task_bound_cancel(self.provider) else self.key


class IslandSessionJournal:
    """GUI-thread-only except the one retirement event checked immediately before dispatch."""

    LIMIT = 96

    def __init__(self) -> None:
        self._rows: dict[tuple[bool, str, str], SessionHandle] = {}
        self._events: deque[tuple[bool, dict[str, Any]]] = deque(maxlen=self.LIMIT)
        self._numbers = count(1)
        self._events_ids = count(1)
        self._authority = ("", 0)
        self.feedback: dict[str, str] = {}

    def _note(self, h: SessionHandle, state: str, at: float = 0.0) -> None:
        self._events.appendleft((bool(h.provider), {
            "event_id": str(next(self._events_ids)), "session_key": h.key, "session_label": h.label,
            "source_label": h.source, "status": state, "occurred_at": at or time.time(),
        }))

    def history(self) -> list[dict[str, Any]]:
        return [item.copy() for _, item in self._events]

    def clear(self) -> None:
        for handle in self._rows.values():
            handle.retired.set()
        self._rows.clear()
        self._events.clear()
        self.feedback.clear()
        self._authority = ("", 0)

    def clear_provider(self) -> None:
        for k in list(self._rows):
            if k[0]:
                self._rows.pop(k).retired.set()
        self._events = deque((x for x in self._events if not x[0]), maxlen=self.LIMIT)
        self.feedback.clear()

    def project(self, provider: str, generation: int, provider_rows: list[dict[str, Any]],
                external: list[dict[str, Any]]) -> list[dict[str, Any]]:
        authority = (provider, generation)
        if authority != self._authority:
            self.clear_provider()
            self._authority = authority
        seen: set[tuple[bool, str, str]] = set()
        out = []
        for is_provider, group in ((True, provider_rows if provider else []), (False, external)):
            # Fail closed for ambiguous duplicate IDs within a source. Different sources can freely collide.
            counts = Counter(r["session_id"] for r in group)
            for row in group:
                sid = row["session_id"]
                if counts[sid] != 1:
                    continue
                slot = (is_provider, provider if is_provider else "", sid)
                seen.add(slot)
                identity = (row.get("agent_name", ""), row.get("project", ""))
                h = self._rows.get(slot)
                state = row["status"]  # normalized by AgentSessionSnapshot or the native hook projection
                if h is None or h.identity != identity or (h.state == "disconnected" and state != h.state):
                    if h:
                        h.retired.set()
                    h = SessionHandle(sid, slot[1], generation if is_provider else 0, identity,
                                      _SOURCES.get(identity[0].casefold(), "Provider" if is_provider else "Agent"),
                                      str(next(self._numbers)))
                    self._rows[slot] = h
                task = row.get("task_status", "")
                stamp = row.get("observed_at", 0.0) if not is_provider else 0.0
                changed_observation = not is_provider and stamp != h.observed_at
                if (is_provider and state != h.state) or changed_observation:
                    self._note(h, state, stamp if changed_observation else 0.0)
                if is_provider and task in _TERMINAL and task != h.task and state != task and state != "disconnected":
                    self._note(h, "turn_" + task)
                if state == "disconnected":
                    h.retired.set()  # a preflight/late reply cannot survive loss of live authority
                    h.pending = ""
                    if self.feedback.get("session_key") == h.key:
                        self.feedback.clear()
                h.state, h.task, h.observed_at = state, task, stamp
                h.flags = frozenset(flag for flag in ACTION_FLAGS.values() if is_provider and not h.retired.is_set() and row.get(flag) is True)
                # Rotate only the transient stop handle, never the session (and its draft).
                # A -> B -> A also invalidates a press made during the first A.
                task_id = row.get("cancel_task_id", "") if requires_task_bound_cancel(h.provider) and "cancellable" in h.flags else ""
                if h.cancel_task_id != task_id:
                    h.cancel_task_id = task_id
                    h.cancel_key = secrets.token_urlsafe(18) if task_id else ""
                # A read-only source never inherits capabilities even when a remote ID collides with a provider's.
                out.append(dict(row, source_kind="provider" if is_provider else "hook", session_key=h.key,
                                session_label=h.label, action_pending=bool(h.pending),
                                **{flag: flag in h.flags and not h.pending for flag in ACTION_FLAGS.values()}))
                out[-1].pop("cancel_task_id", None)
                if requires_task_bound_cancel(h.provider):
                    out[-1]["cancel_key"] = h.cancel_key
                    out[-1]["cancellable"] = bool(h.cancel_key) and not h.pending
        for slot in set(self._rows) - seen:
            self._rows.pop(slot).retired.set()
        if self.feedback and not any(h.key == self.feedback["session_key"] for h in self._rows.values()):
            self.feedback.clear()
        return out

    def begin(self, key: str, action: str, provider: str, generation: int) -> SessionHandle | None:
        if not provider or not key or action not in ACTION_FLAGS:
            return None
        h = next((x for x in self._rows.values() if x.action_key(action) == key), None)
        if (not h or h.provider != provider or h.generation != generation or h.retired.is_set()
                or ACTION_FLAGS[action] not in h.flags or h.pending):
            return None
        h.pending = action
        self.feedback = {"session_key": key, "action": action, "state": "pending"}
        return h

    def finish(self, h: SessionHandle, action: str, state: str) -> None:
        if h.retired.is_set() or h.pending != action:
            return
        h.pending = ""
        self.feedback = {"session_key": h.key, "action": action, "state": state}
        if state == "accepted":
            self._note(h, {"send_prompt": "send_accepted", "cancel_session": "cancel_accepted",
                           "resume_session": "resume_accepted"}[action])
        elif state in ("unknown", "failed"):
            self._note(h, "outcome_unknown" if state == "unknown" else "action_failed")
