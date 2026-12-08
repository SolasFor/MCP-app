"""Bounded, rate-limited, redacted Extension Hook dispatcher (SDK 1.5)."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Callable

from app.core.redaction import SecretRedactor

ALLOWED_HOOK_EVENTS = frozenset({
    "workspace.opened",
    "workspace.closed",
    "task.created",
    "task.finished",
    "connection.state_changed",
    "device.state_changed",
    "extension.lifecycle",
})

UNSUPPORTED_HOOK_EVENTS = frozenset({"telemetry.aggregated"})

_EVENT_ALLOWED_KEYS: dict[str, frozenset[str]] = {
    "workspace.opened": frozenset({"workspace_id", "name", "root_path", "language", "has_git", "owner_scope"}),
    "workspace.closed": frozenset({"workspace_id", "owner_scope"}),
    "task.created": frozenset({"task_id", "title", "status", "workspace_id", "owner_scope"}),
    "task.finished": frozenset({"task_id", "title", "status", "exit_code", "workspace_id", "owner_scope"}),
    "connection.state_changed": frozenset({"provider", "state", "reason"}),
    "device.state_changed": frozenset({"device_id", "name", "os_type", "state"}),
    "extension.lifecycle": frozenset({"extension_id", "event", "version"}),
}

_HOOK_TIMEOUT_SECONDS = 2.5
_MAX_RECURSION_DEPTH = 1
_hook_depth: ContextVar[int] = ContextVar("mcp_ext_hook_depth", default=0)


def _redact_obj(val: Any, redactor: SecretRedactor) -> Any:
    if isinstance(val, str):
        return redactor.redact_text(val)[:512]
    if isinstance(val, dict):
        return {str(k)[:64]: _redact_obj(v, redactor) for k, v in list(val.items())[:32]}
    if isinstance(val, (list, tuple)):
        return [_redact_obj(x, redactor) for x in list(val)[:32]]
    if isinstance(val, (int, float, bool)) or val is None:
        return val
    return redactor.redact_text(str(val))[:256]


def sanitize_hook_payload(
    event: str,
    payload: dict[str, Any] | None,
    redactor: SecretRedactor,
) -> dict[str, Any] | None:
    """Validate hook event & strip unauthorized keys/secrets; block foreign OAuth client tasks."""
    if event not in ALLOWED_HOOK_EVENTS:
        return None
    raw = dict(payload or {})
    if event in ("task.created", "task.finished"):
        owner_cid = str(raw.get("client_id") or "").strip()
        if owner_cid not in ("owner", "mcp-app-user"):
            # Missing or remote OAuth client tasks fail closed and never leak to extension hooks
            return None
    allowed_keys = _EVENT_ALLOWED_KEYS.get(event, frozenset())
    clean: dict[str, Any] = {}
    for key in allowed_keys:
        if key in raw:
            clean[key] = _redact_obj(raw[key], redactor)
    return clean


@dataclass
class _BucketLimiter:
    tokens: float = 5.0
    last_ts: float = 0.0
    rate_per_sec: float = 1.0
    capacity: float = 5.0

    def allow(self, now: float, *, min_interval_s: float = 0.0) -> bool:
        if min_interval_s > 0.0 and self.last_ts > 0.0 and (now - self.last_ts) < min_interval_s:
            return False
        if self.last_ts <= 0.0:
            self.last_ts = now
        else:
            self.tokens = min(self.capacity, self.tokens + (now - self.last_ts) * self.rate_per_sec)
            self.last_ts = now
        if self.tokens < 1.0:
            return False
        self.tokens -= 1.0
        return True


class ExtensionHookDispatcher:
    """Async, error-isolated hook dispatcher with per-extension subscriptions and rate limits."""

    def __init__(
        self,
        *,
        invoker: Callable[[str, str, dict[str, Any], float], Any] | None = None,
        redactor: SecretRedactor | None = None,
        error_sink: Callable[[str, str], None] | None = None,
    ) -> None:
        self._invoker = invoker
        self._redactor = redactor or SecretRedactor()
        self._error_sink = error_sink
        self._lock = threading.RLock()
        self._subscriptions: dict[str, set[str]] = {}
        self._limiters: dict[tuple[str, str], _BucketLimiter] = {}
        self._error_counts: dict[str, int] = {}
        self._executor: ThreadPoolExecutor | None = ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="ext-hook"
        )
        self._closed = False

    def set_invoker(self, invoker: Callable[[str, str, dict[str, Any], float], Any]) -> None:
        self._invoker = invoker

    def set_subscriptions(self, ext_id: str, events: tuple[str, ...] | list[str]) -> None:
        clean_id = (ext_id or "").strip()
        if not clean_id:
            return
        valid = {str(e).strip() for e in events if str(e).strip() in ALLOWED_HOOK_EVENTS}
        with self._lock:
            if valid:
                self._subscriptions[clean_id] = valid
                self._error_counts.setdefault(clean_id, 0)
            else:
                self.unregister(clean_id)

    def unregister(self, ext_id: str) -> None:
        clean_id = (ext_id or "").strip()
        with self._lock:
            self._subscriptions.pop(clean_id, None)
            self._error_counts.pop(clean_id, None)
            for key in [k for k in self._limiters if k[0] == clean_id]:
                self._limiters.pop(key, None)

    def subscriptions_for(self, ext_id: str) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._subscriptions.get(ext_id, set())))

    def clear(self) -> None:
        with self._lock:
            self._subscriptions.clear()
            self._limiters.clear()
            self._error_counts.clear()

    def dispatch(
        self,
        event: str,
        payload: dict[str, Any] | None = None,
        *,
        sync: bool = False,
    ) -> int:
        """Queue sanitized event delivery to subscribed extensions. Returns count scheduled."""
        if _hook_depth.get() >= _MAX_RECURSION_DEPTH:
            return 0
        if event not in ALLOWED_HOOK_EVENTS:
            return 0
        clean_payload = sanitize_hook_payload(event, payload, self._redactor)
        if clean_payload is None:
            return 0

        now = time.monotonic()
        min_int = 0.0
        targets: list[str] = []
        with self._lock:
            if self._closed or self._invoker is None:
                return 0
            for ext_id, evs in list(self._subscriptions.items()):
                if event not in evs:
                    continue
                if self._error_counts.get(ext_id, 0) >= 8:
                    continue
                lim = self._limiters.setdefault((ext_id, event), _BucketLimiter())
                if lim.allow(now, min_interval_s=min_int):
                    targets.append(ext_id)

        if not targets:
            return 0

        def _deliver(eid: str) -> None:
            token = _hook_depth.set(_hook_depth.get() + 1)
            try:
                inv = self._invoker
                if inv is None or self._closed:
                    return
                with self._lock:
                    if eid not in self._subscriptions:
                        return
                inv(eid, event, dict(clean_payload), _HOOK_TIMEOUT_SECONDS)
                with self._lock:
                    if eid in self._error_counts:
                        self._error_counts[eid] = 0
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    if eid in self._subscriptions:
                        self._error_counts[eid] = self._error_counts.get(eid, 0) + 1
                if self._error_sink is not None:
                    try:
                        self._error_sink(eid, self._redactor.redact_text(str(exc) or type(exc).__name__))
                    except Exception:  # noqa: BLE001
                        pass
            finally:
                _hook_depth.reset(token)

        scheduled = 0
        for eid in targets:
            if sync or self._executor is None:
                _deliver(eid)
                scheduled += 1
            else:
                try:
                    self._executor.submit(_deliver, eid)
                    scheduled += 1
                except RuntimeError:
                    break
        return scheduled

    def shutdown(self, *, wait: bool = True) -> None:
        with self._lock:
            self._closed = True
            self.clear()
            ex = self._executor
            self._executor = None
        if ex is not None:
            ex.shutdown(wait=wait, cancel_futures=True)
