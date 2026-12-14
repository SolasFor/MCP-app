"""Unified event-driven activity bus for Dynamic Island and loopback Admin SSE."""
from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass, field
import math
import re
import secrets
import threading
import time
from typing import Any, Callable

from app.core.redaction import SecretRedactor
from backend.agent_compatibility import (
    is_bound_cancel_action, is_bound_cancel_event_id, is_bound_cancel_source, requires_task_bound_cancel,
)

ACTIVITY_CATEGORIES: frozenset[str] = frozenset(
    {
        "mcp_tools",
        "tasks",
        "clients",
        "connections",
        "devices",
        "agents",
        "extensions",
        "notifications",
    }
)

DEFAULT_ENABLED_CATEGORIES: tuple[str, ...] = (
    "mcp_tools",
    "tasks",
    "clients",
    "connections",
    "devices",
    "agents",
    "extensions",
    "notifications",
)

ACTIVITY_STATES: frozenset[str] = frozenset(
    {
        "idle",
        "client_connecting",
        "tool_running",
        "background_task",
        "agent_working",
        "parallel_tasks",
        "awaiting_confirmation",
        "completed",
        "error",
        "connection_lost",
        "expanded",
        "clear",
    }
)

ACTIVE_ITEM_STATES: frozenset[str] = frozenset(
    {
        "client_connecting",
        "tool_running",
        "background_task",
        "agent_working",
        "awaiting_confirmation",
        "connection_lost",
    }
)

TERMINAL_ITEM_STATES: frozenset[str] = frozenset({"completed", "error"})

_EVENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SAFE_KEY_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_.-]{0,47}$")
_NAV_ID_RE = re.compile(
    r"^(?:home|overview|connections|connect|clients|gateway|workspaces|servers|devices|tasks|extensions|security|logs|settings"
    r"|ext:[a-z][a-z0-9_-]{1,47}:[a-z0-9][a-z0-9_-]{0,63})$"
)

MAX_ACTIVE_ITEMS = 64
MAX_RECENT_EVENTS = 64
MAX_SUBSCRIBERS = 16
SUBSCRIBER_QUEUE_MAX = 128


def _wire_time(value: float) -> float:
    """Never round a local event into the future: the island rejects postdated results."""
    millis = value * 1_000.0
    if not math.isfinite(millis):
        return value
    return min(value, math.floor(millis) / 1_000.0)


def _clean_text(value: Any, *, max_len: int, redactor: SecretRedactor | None = None) -> str:
    if value is None or isinstance(value, bool):
        return ""
    raw = " ".join(str(value).replace("\r", " ").replace("\n", " ").split())
    if redactor is not None and raw:
        raw = redactor.redact_text(raw)
    if len(raw) > max_len:
        return raw[: max_len - 1] + "…"
    return raw


def _clean_lang_map(
    raw: Any,
    *,
    max_len: int,
    redactor: SecretRedactor | None = None,
) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for lang in ("ru", "en"):
        val = raw.get(lang)
        if isinstance(val, str) and val.strip():
            cleaned = _clean_text(val, max_len=max_len, redactor=redactor)
            if cleaned:
                out[lang] = cleaned
    return out


def _clean_small_dict(
    raw: Any,
    *,
    max_items: int = 8,
    max_val_len: int = 128,
    redactor: SecretRedactor | None = None,
) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for idx, (k, v) in enumerate(raw.items()):
        if idx >= max_items:
            break
        key = str(k or "").strip()
        if not _SAFE_KEY_RE.fullmatch(key):
            continue
        if isinstance(v, (str, int, float)) and not isinstance(v, bool):
            out[key] = _clean_text(v, max_len=max_val_len, redactor=redactor)
    return out


def acp_cancel_pair(payload: object) -> tuple[str, str] | None:
    """Only the connector's exact opaque IDs; never coerce, normalize or shorten a target."""
    if not isinstance(payload, dict) or set(payload) != {"session_id", "task_id"}:
        return None
    sid, tid = payload["session_id"], payload["task_id"]
    if (not isinstance(sid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", sid)
            or not isinstance(tid, str) or not re.fullmatch(r"[0-9a-f]{32}", tid)):
        return None
    return sid, tid


def acp_event_cancel_payload(source: str, event_id: str, target: dict[str, str]) -> dict[str, str]:
    if (not is_bound_cancel_source(source) or not is_bound_cancel_event_id(event_id)
            or not requires_task_bound_cancel(target.get("ext_id")) or not is_bound_cancel_action(target.get("action_id"))
            or target.get("event_id") != event_id):
        return {}
    payload = {"session_id": target.get("session_id", ""), "task_id": target.get("task_id", "")}
    return payload if acp_cancel_pair(payload) else {}


def extension_cancel_target(event: dict[str, Any], state: str) -> dict[str, str]:
    """One projection for direct GUI notifications and the admin activity stream."""
    action = str(event.get("cancel_action_id") or "").strip()
    if not (event.get("cancellable") and action and state in ACTIVE_ITEM_STATES):
        return {}
    ext_id = str(event.get("extension_id") or "").strip()
    event_id = str(event.get("event_id") or "").strip()
    target = {"ext_id": ext_id, "action_id": action, "page_id": str(event.get("page_id") or "").strip(),
              "event_id": event_id}
    if requires_task_bound_cancel(ext_id):
        pair = acp_cancel_pair(event.get("cancel_payload"))
        if (event.get("cancellable") is not True or not is_bound_cancel_action(action)
                or not is_bound_cancel_event_id(event_id) or not pair):
            return {}
        target["session_id"], target["task_id"] = pair
    return target


@dataclass(frozen=True)
class ActivityEvent:
    """Factual, secret-redacted activity event emitted by Core subsystems or SDK 1.6."""

    seq: int
    event_id: str
    category: str
    state: str
    source: str
    title: str
    titles: dict[str, str] = field(default_factory=dict)
    detail: str = ""
    details: dict[str, str] = field(default_factory=dict)
    result_preview: str = ""
    icon: str = "activity"
    started_at: float = 0.0
    updated_at: float = 0.0
    duration_ms: int | None = None
    cancellable: bool = False
    cancel_kind: str = ""
    cancel_target: dict[str, str] = field(default_factory=dict)
    confirmation_supported: bool = False
    confirmation_note: str = ""
    nav_page_id: str = ""
    open_params: dict[str, str] = field(default_factory=dict)

    def localized_title(self, lang: str) -> str:
        code = "en" if str(lang).lower().startswith("en") else "ru"
        return self.titles.get(code) or self.title

    def localized_detail(self, lang: str) -> str:
        code = "en" if str(lang).lower().startswith("en") else "ru"
        return self.details.get(code) or self.detail

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "seq": self.seq,
            "event_id": self.event_id,
            "category": self.category,
            "state": self.state,
            "source": self.source,
            "title": self.title,
            "detail": self.detail,
            "result_preview": self.result_preview,
            "icon": self.icon,
            "started_at": _wire_time(self.started_at) if self.started_at > 0 else 0.0,
            "updated_at": _wire_time(self.updated_at),
            "duration_ms": self.duration_ms,
            "cancellable": self.cancellable,
            "cancel_kind": self.cancel_kind,
            "cancel_target": dict(self.cancel_target),
            "confirmation_supported": self.confirmation_supported,
            "confirmation_note": self.confirmation_note,
            "nav_page_id": self.nav_page_id,
            "open_params": dict(self.open_params),
        }
        if self.titles:
            payload["titles"] = dict(self.titles)
        if self.details:
            payload["details"] = dict(self.details)
        return payload

    @classmethod
    def from_dict(
        cls,
        raw: dict[str, Any],
        *,
        seq_override: int | None = None,
        redactor: SecretRedactor | None = None,
    ) -> "ActivityEvent":
        if not isinstance(raw, dict):
            raise ValueError("ActivityEvent payload must be a JSON object")
        raw_id = str(raw.get("event_id") or "").strip()
        if not _EVENT_ID_RE.fullmatch(raw_id):
            raise ValueError(f"Invalid activity event_id: {raw_id!r}")
        cat = str(raw.get("category") or "notifications").strip().lower()
        if cat not in ACTIVITY_CATEGORIES:
            cat = "notifications"
        state = str(raw.get("state") or "idle").strip().lower()
        if state not in ACTIVITY_STATES:
            raise ValueError(f"Invalid activity state: {state!r}")
        source = _clean_text(raw.get("source") or "mcp_core", max_len=64, redactor=redactor) or "mcp_core"
        titles = _clean_lang_map(raw.get("titles"), max_len=140, redactor=redactor)
        title = _clean_text(raw.get("title"), max_len=140, redactor=redactor)
        if not title and titles:
            title = titles.get("en") or titles.get("ru") or ""
        if not title and state != "clear":
            title = source
        details = _clean_lang_map(raw.get("details"), max_len=240, redactor=redactor)
        detail = _clean_text(raw.get("detail"), max_len=240, redactor=redactor)
        if not detail and details:
            detail = details.get("en") or details.get("ru") or ""
        preview = _clean_text(raw.get("result_preview"), max_len=280, redactor=redactor)
        icon = _clean_text(raw.get("icon") or "activity", max_len=32) or "activity"

        now = time.time()
        raw_started = raw.get("started_at", 0.0)
        started_at = (
            float(raw_started)
            if isinstance(raw_started, (int, float))
            and not isinstance(raw_started, bool)
            and 0.0 < float(raw_started) <= now + 60.0
            else 0.0
        )
        raw_updated = raw.get("updated_at", now)
        updated_at = (
            float(raw_updated)
            if isinstance(raw_updated, (int, float))
            and not isinstance(raw_updated, bool)
            and float(raw_updated) > 0.0
            else now
        )
        raw_dur = raw.get("duration_ms")
        duration_ms: int | None = None
        if isinstance(raw_dur, (int, float)) and not isinstance(raw_dur, bool) and raw_dur >= 0:
            duration_ms = min(int(raw_dur), 7 * 86400 * 1000)

        cancellable = bool(raw.get("cancellable", False)) if state in ACTIVE_ITEM_STATES else False
        cancel_kind = str(raw.get("cancel_kind") or "").strip() if cancellable else ""
        if cancel_kind not in ("", "backend_task", "extension_action", "local_callback"):
            cancel_kind = ""
        cancel_target = (
            _clean_small_dict(raw.get("cancel_target"), max_items=6, max_val_len=128, redactor=redactor)
            if cancellable and cancel_kind
            else {}
        )
        if is_bound_cancel_source(source) or requires_task_bound_cancel(cancel_target.get("ext_id")):
            if (cancel_kind != "extension_action" or raw.get("cancellable") is not True
                    or cancel_target != raw.get("cancel_target")
                    or not acp_event_cancel_payload(source, raw_id, cancel_target)):
                cancel_kind, cancel_target = "", {}
        if not cancel_kind:
            cancellable = False

        # Never trust wire payloads to enable confirmation callbacks; only local bound handlers can.
        confirmation_note = _clean_text(raw.get("confirmation_note"), max_len=120, redactor=redactor)
        nav_raw = str(raw.get("nav_page_id") or "").strip()
        nav_page_id = nav_raw if _NAV_ID_RE.fullmatch(nav_raw) else ""
        open_params = _clean_small_dict(raw.get("open_params"), max_items=8, max_val_len=128, redactor=redactor)
        if is_bound_cancel_source(source):
            open_params.pop("task_id", None)  # Navigation and persisted activity never need a cancellation target.
        seq_val = (
            seq_override
            if seq_override is not None
            else (int(raw["seq"]) if isinstance(raw.get("seq"), int) and not isinstance(raw.get("seq"), bool) else 0)
        )

        return cls(
            seq=max(0, seq_val),
            event_id=raw_id,
            category=cat,
            state=state,
            source=source,
            title=title,
            titles=titles,
            detail=detail,
            details=details,
            result_preview=preview,
            icon=icon,
            started_at=started_at,
            updated_at=updated_at,
            duration_ms=duration_ms,
            cancellable=cancellable,
            cancel_kind=cancel_kind,
            cancel_target=cancel_target,
            confirmation_supported=False,
            confirmation_note=confirmation_note,
            nav_page_id=nav_page_id,
            open_params=open_params,
        )


@dataclass
class ActivitySubscriber:
    """Per-SSE-client bounded queue handle with atomic overflow tracking."""

    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[dict[str, Any]]
    overflowed: bool = False
    dropped_count: int = 0

    def consume_overflow(self) -> bool:
        if not self.overflowed:
            return False
        self.overflowed = False
        return True


def _enqueue_drop_oldest(sub: ActivitySubscriber, item: dict[str, Any]) -> None:
    if sub.queue.full():
        sub.overflowed = True
        sub.dropped_count += 1
        try:
            sub.queue.get_nowait()
        except asyncio.QueueEmpty:
            pass
    try:
        sub.queue.put_nowait(item)
    except asyncio.QueueFull:
        sub.overflowed = True
        sub.dropped_count += 1


class ActivityEventBus:
    """Thread-safe, bounded, zero-polling event bus backing loopback SSE and in-process listeners."""

    def __init__(self, *, redactor: SecretRedactor | None = None, subscriber_queue_max: int = SUBSCRIBER_QUEUE_MAX) -> None:
        self._redactor = redactor
        self._queue_max = max(4, int(subscriber_queue_max))
        self._lock = threading.Lock()
        self.instance_id: str = secrets.token_hex(8)
        self._seq = 0
        self._active: dict[str, ActivityEvent] = {}
        self._recent: deque[ActivityEvent] = deque(maxlen=MAX_RECENT_EVENTS)
        self._subscribers: list[ActivitySubscriber] = []
        self._sync_listeners: list[Callable[[ActivityEvent], None]] = []

    def add_listener(self, listener: Callable[[ActivityEvent], None]) -> None:
        with self._lock:
            if listener not in self._sync_listeners:
                self._sync_listeners.append(listener)

    def remove_listener(self, listener: Callable[[ActivityEvent], None]) -> None:
        with self._lock:
            if listener in self._sync_listeners:
                self._sync_listeners.remove(listener)

    def publish(
        self,
        *,
        event_id: str,
        category: str,
        state: str,
        source: str,
        title: str = "",
        titles: dict[str, str] | None = None,
        detail: str = "",
        details: dict[str, str] | None = None,
        result_preview: str = "",
        icon: str = "activity",
        started_at: float | None = None,
        duration_ms: int | None = None,
        cancellable: bool = False,
        cancel_kind: str = "",
        cancel_target: dict[str, str] | None = None,
        confirmation_note: str = "",
        nav_page_id: str = "",
        open_params: dict[str, str] | None = None,
    ) -> ActivityEvent:
        now = time.time()
        with self._lock:
            prev = self._active.get(event_id)
            eff_started = (
                started_at
                if started_at is not None
                else (prev.started_at if prev is not None and prev.started_at > 0 else (now if state in ACTIVE_ITEM_STATES else 0.0))
            )
            eff_duration = duration_ms
            if eff_duration is None and state in TERMINAL_ITEM_STATES and eff_started > 0:
                eff_duration = max(0, int((now - eff_started) * 1000))

            self._seq += 1
            ev = ActivityEvent.from_dict(
                {
                    "event_id": event_id,
                    "category": category,
                    "state": state,
                    "source": source,
                    "title": title or (prev.title if prev is not None else source),
                    "titles": titles if titles is not None else (prev.titles if prev is not None else {}),
                    "detail": detail,
                    "details": details or {},
                    "result_preview": result_preview,
                    "icon": icon or (prev.icon if prev is not None else "activity"),
                    "started_at": eff_started,
                    "updated_at": now,
                    "duration_ms": eff_duration,
                    "cancellable": cancellable,
                    "cancel_kind": cancel_kind,
                    "cancel_target": cancel_target or {},
                    "confirmation_note": confirmation_note,
                    "nav_page_id": nav_page_id or (prev.nav_page_id if prev is not None else ""),
                    "open_params": open_params if open_params is not None else (prev.open_params if prev is not None else {}),
                },
                seq_override=self._seq,
                redactor=self._redactor,
            )

            if ev.state in ACTIVE_ITEM_STATES:
                if ev.event_id not in self._active and len(self._active) >= MAX_ACTIVE_ITEMS:
                    oldest_key = next(iter(self._active))
                    self._active.pop(oldest_key, None)
                self._active[ev.event_id] = ev
            else:
                self._active.pop(ev.event_id, None)

            if ev.state != "clear":
                self._recent.append(ev)

            subscribers = list(self._subscribers)
            listeners = list(self._sync_listeners)

        payload = ev.to_dict()
        for sub in subscribers:
            if not sub.loop.is_closed():
                try:
                    sub.loop.call_soon_threadsafe(_enqueue_drop_oldest, sub, payload)
                except RuntimeError:
                    pass
        for cb in listeners:
            try:
                cb(ev)
            except Exception:  # noqa: BLE001
                pass
        return ev

    def publish_extension_event(self, ext_event: dict[str, Any]) -> ActivityEvent | None:
        """Bridge a validated SDK 1.6 extension island notification into the unified ActivityEventBus."""
        if not isinstance(ext_event, dict):
            return None
        ext_id = str(ext_event.get("extension_id") or "").strip()
        event_id = str(ext_event.get("event_id") or "").strip()
        if not ext_id or not event_id:
            return None
        state = str(ext_event.get("state") or "").strip().lower()
        if state == "extension_cleared":
            self.clear_source(f"ext:{ext_id}")
            return None
        if state == "running":
            state = "background_task"
        if state not in ("background_task", "agent_working", "tool_running", "completed", "error", "clear"):
            return None
        page_id = str(ext_event.get("page_id") or "").strip()
        nav_page_id = f"ext:{ext_id}:{page_id}" if page_id else "extensions"
        cancel_target = extension_cancel_target(ext_event, state)
        cancellable = bool(cancel_target)
        raw_cat = str(ext_event.get("category") or "").strip().lower()
        with self._lock:
            prev_ev = self._active.get(event_id)
        prev_cat = prev_ev.category if prev_ev is not None else ""
        category = "agents" if raw_cat == "agents" or state == "agent_working" or prev_cat == "agents" else "extensions"
        open_params: dict[str, str] = {}
        raw_params = ext_event.get("open_params")
        if isinstance(raw_params, dict):
            open_params = _clean_small_dict(raw_params, max_items=6, max_val_len=128, redactor=self._redactor)
        session_id = str(ext_event.get("session_id") or "").strip()
        if session_id and "session_id" not in open_params:
            open_params["session_id"] = session_id[:96]
        return self.publish(
            event_id=event_id,
            category=category,
            state=state,
            source=f"ext:{ext_id}",
            title=str(ext_event.get("title") or ext_id),
            titles=ext_event.get("titles") if isinstance(ext_event.get("titles"), dict) else None,
            detail=str(ext_event.get("detail") or ""),
            details=ext_event.get("details") if isinstance(ext_event.get("details"), dict) else None,
            result_preview=str(ext_event.get("result_preview") or ""),
            icon=str(ext_event.get("icon") or ("bot" if category == "agents" else "extensions")),
            started_at=ext_event.get("started_at") if isinstance(ext_event.get("started_at"), (int, float)) else None,
            duration_ms=ext_event.get("duration_ms") if isinstance(ext_event.get("duration_ms"), int) else None,
            cancellable=cancellable,
            cancel_kind="extension_action" if cancellable else "",
            cancel_target=cancel_target,
            nav_page_id=nav_page_id,
            open_params=open_params,
        )

    def clear_source(self, source_prefix: str) -> list[ActivityEvent]:
        """Clear all active items emitted by ``source_prefix`` (e.g. disabled extension)."""
        clean_prefix = str(source_prefix or "").strip()
        if not clean_prefix:
            return []
        colon_prefix = f"{clean_prefix}:"
        with self._lock:
            matching = [
                (eid, ev.category)
                for eid, ev in self._active.items()
                if ev.source == clean_prefix or ev.source.startswith(colon_prefix)
            ]
        cleared: list[ActivityEvent] = []
        for eid, cat in matching:
            cleared.append(
                self.publish(
                    event_id=eid,
                    category=cat,
                    state="clear",
                    source=clean_prefix,
                )
            )
        return cleared

    def _snapshot_unlocked(self) -> dict[str, Any]:
        active_list = [ev.to_dict() for ev in self._active.values()]
        recent_list = [ev.to_dict() for ev in self._recent]
        return {
            "schema_version": 1,
            "instance_id": self.instance_id,
            "seq": self._seq,
            "collected_at": round(time.time(), 3),
            "active": active_list,
            "recent": recent_list[-20:],
            "subscriber_count": len(self._subscribers),
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._snapshot_unlocked()

    def subscribe_with_snapshot(self) -> tuple[ActivitySubscriber, dict[str, Any], Callable[[], None]]:
        """Atomically register an SSE subscriber and capture the exact initial snapshot under lock."""
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self._queue_max)
        entry = ActivitySubscriber(loop=loop, queue=queue)
        with self._lock:
            if len(self._subscribers) >= MAX_SUBSCRIBERS:
                raise RuntimeError("Too many concurrent activity stream subscribers")
            self._subscribers.append(entry)
            initial_snap = self._snapshot_unlocked()

        def _unsubscribe() -> None:
            with self._lock:
                if entry in self._subscribers:
                    self._subscribers.remove(entry)

        return entry, initial_snap, _unsubscribe

    def resync_subscriber(self, entry: ActivitySubscriber) -> dict[str, Any]:
        """Atomically capture a fresh snapshot after queue overflow and prune older queued items."""
        with self._lock:
            entry.overflowed = False
            snap = self._snapshot_unlocked()
        snap_seq = int(snap["seq"])
        retained: list[dict[str, Any]] = []
        while True:
            try:
                queued = entry.queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            if int(queued.get("seq", 0) or 0) > snap_seq:
                retained.append(queued)
        for item in retained:
            try:
                entry.queue.put_nowait(item)
            except asyncio.QueueFull:
                entry.overflowed = True
                break
        return snap

    def subscribe(self) -> tuple[asyncio.Queue[dict[str, Any]], Callable[[], None]]:
        entry, _snap, unsub = self.subscribe_with_snapshot()
        return entry.queue, unsub
