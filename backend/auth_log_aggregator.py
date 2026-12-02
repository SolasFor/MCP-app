"""Bounded-memory, bounded-window aggregation for repeated HTTP 401/403 auth rejections."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class AggregatedAuthEvent:
    """Single immediate or batched auth-rejection log record."""

    category: str
    status: int
    method: str
    path: str
    peer: str
    count: int
    is_summary: bool
    message: str


@dataclass
class _AuthBucket:
    category: str
    status: int
    method: str
    path: str
    peer: str
    window_start: float
    last_seen: float
    suppressed_count: int = 0


def _format_auth_message(
    *,
    category: str,
    status: int,
    method: str,
    path: str,
    count: int,
    is_summary: bool,
) -> str:
    if category == "missing_bearer":
        if is_summary:
            return f"Повторные отклонённые запросы (401, без авторизации, {method} {path}): {count}"
        return f"MCP: запрос без авторизации отклонён ({status}) [{method} {path}]"
    if is_summary:
        return f"Повторные отклонённые запросы Bearer ({status}, {method} {path}): {count}"
    return f"MCP: авторизация Bearer отклонена ({status}) [{method} {path}]"


class AuthRejectionAggregator:
    """Aggregate repeated identical auth rejections without leaking credentials or growing unbounded."""

    def __init__(
        self,
        *,
        window_seconds: float = 60.0,
        max_keys: int = 128,
        summary_threshold: int = 30,
    ) -> None:
        self.window_seconds = max(1.0, float(window_seconds))
        self.max_keys = max(4, int(max_keys))
        self.summary_threshold = max(2, int(summary_threshold))
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, int, str, str, str], _AuthBucket] = {}

    def _evict_if_full(self, now: float) -> None:
        if len(self._buckets) < self.max_keys:
            return
        expired = [
            k
            for k, b in self._buckets.items()
            if (now - b.window_start) >= self.window_seconds and b.suppressed_count == 0
        ]
        for k in expired:
            self._buckets.pop(k, None)
        if len(self._buckets) >= self.max_keys:
            # Prefer evicting zero-suppression oldest entries first, then overall oldest.
            candidates = [k for k, b in self._buckets.items() if b.suppressed_count == 0] or list(self._buckets.keys())
            oldest = min(candidates, key=lambda k: self._buckets[k].last_seen)
            self._buckets.pop(oldest, None)

    def record(
        self,
        *,
        category: str,
        status: int,
        method: str,
        path: str,
        peer: str,
        now: float | None = None,
    ) -> list[AggregatedAuthEvent]:
        ts = time.monotonic() if now is None else float(now)
        clean_method = (method or "GET").upper()[:12]
        clean_path = (path or "/mcp")[:96]
        clean_peer = (peer or "?")[:64]
        key = (category, int(status), clean_method, clean_path, clean_peer)

        events: list[AggregatedAuthEvent] = []
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None and len(self._buckets) >= self.max_keys:
                self._evict_if_full(ts)
                if len(self._buckets) >= self.max_keys:
                    clean_peer = "other"
                    key = (category, int(status), clean_method, clean_path, clean_peer)
                    bucket = self._buckets.get(key)

            if bucket is None:
                self._buckets[key] = _AuthBucket(
                    category=category,
                    status=int(status),
                    method=clean_method,
                    path=clean_path,
                    peer=clean_peer,
                    window_start=ts,
                    last_seen=ts,
                    suppressed_count=0,
                )
                events.append(
                    AggregatedAuthEvent(
                        category=category,
                        status=int(status),
                        method=clean_method,
                        path=clean_path,
                        peer=clean_peer,
                        count=1,
                        is_summary=False,
                        message=_format_auth_message(
                            category=category,
                            status=int(status),
                            method=clean_method,
                            path=clean_path,
                            count=1,
                            is_summary=False,
                        ),
                    )
                )
                return events

            if (ts - bucket.window_start) >= self.window_seconds:
                if bucket.suppressed_count > 0:
                    events.append(
                        AggregatedAuthEvent(
                            category=bucket.category,
                            status=bucket.status,
                            method=bucket.method,
                            path=bucket.path,
                            peer=bucket.peer,
                            count=bucket.suppressed_count,
                            is_summary=True,
                            message=_format_auth_message(
                                category=bucket.category,
                                status=bucket.status,
                                method=bucket.method,
                                path=bucket.path,
                                count=bucket.suppressed_count,
                                is_summary=True,
                            ),
                        )
                    )
                bucket.window_start = ts
                bucket.last_seen = ts
                bucket.suppressed_count = 0
                events.append(
                    AggregatedAuthEvent(
                        category=bucket.category,
                        status=bucket.status,
                        method=bucket.method,
                        path=bucket.path,
                        peer=bucket.peer,
                        count=1,
                        is_summary=False,
                        message=_format_auth_message(
                            category=bucket.category,
                            status=bucket.status,
                            method=bucket.method,
                            path=bucket.path,
                            count=1,
                            is_summary=False,
                        ),
                    )
                )
                return events

            bucket.last_seen = ts
            bucket.suppressed_count += 1
            if bucket.suppressed_count >= self.summary_threshold:
                count = bucket.suppressed_count
                bucket.suppressed_count = 0
                bucket.window_start = ts
                events.append(
                    AggregatedAuthEvent(
                        category=bucket.category,
                        status=bucket.status,
                        method=bucket.method,
                        path=bucket.path,
                        peer=bucket.peer,
                        count=count,
                        is_summary=True,
                        message=_format_auth_message(
                            category=bucket.category,
                            status=bucket.status,
                            method=bucket.method,
                            path=bucket.path,
                            count=count,
                            is_summary=True,
                        ),
                    )
                )
            return events

    def flush_due(self, now: float | None = None) -> list[AggregatedAuthEvent]:
        ts = time.monotonic() if now is None else float(now)
        events: list[AggregatedAuthEvent] = []
        with self._lock:
            stale_keys: list[tuple[str, int, str, str, str]] = []
            for key, bucket in self._buckets.items():
                if (ts - bucket.window_start) < self.window_seconds:
                    continue
                if bucket.suppressed_count > 0:
                    events.append(
                        AggregatedAuthEvent(
                            category=bucket.category,
                            status=bucket.status,
                            method=bucket.method,
                            path=bucket.path,
                            peer=bucket.peer,
                            count=bucket.suppressed_count,
                            is_summary=True,
                            message=_format_auth_message(
                                category=bucket.category,
                                status=bucket.status,
                                method=bucket.method,
                                path=bucket.path,
                                count=bucket.suppressed_count,
                                is_summary=True,
                            ),
                        )
                    )
                    bucket.suppressed_count = 0
                    bucket.window_start = ts
                elif (ts - bucket.last_seen) >= self.window_seconds * 2:
                    stale_keys.append(key)
            for key in stale_keys:
                self._buckets.pop(key, None)
        return events

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()
