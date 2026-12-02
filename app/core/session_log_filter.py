"""Bounded display-only suppression for routine unauthenticated MCP requests.

Persistent backend logs, auth aggregation, audit, and HTTP responses are unchanged.
Unknown formats and non-INFO events pass through.
"""
from __future__ import annotations

import re
import time
from collections import OrderedDict

_LEGACY_PREFIX = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:[,.]\d+)? \[(DEBUG|INFO|WARNING|ERROR|CRITICAL)\] (.*)$"
)
_FIRST = re.compile(
    r"^MCP: запрос без авторизации отклонён \(401\) \[([A-Z]+) (/mcp/?)\] (?:← |peer=)(\S+)$"
)
_SUMMARY = re.compile(
    r"^Повторные отклонённые запросы \(401, без авторизации, ([A-Z]+) (/mcp/?)\): (\d+) (?:← |peer=)(\S+)$"
)


def split_legacy_prefix(line: str) -> tuple[str, str, str] | None:
    match = _LEGACY_PREFIX.fullmatch(line)
    if match is None:
        return None
    timestamp, level, message = match.groups()
    return timestamp[11:19], level, message


class SessionAuthNoiseFilter:
    """Emit the first routine 401 and one high-rate alert per active episode.

    Re-arm after 30 minutes without the same event. Bounded LRU storage;
    never suppress invalid-Bearer warnings or unfamiliar messages.
    """

    def __init__(self, *, max_keys: int = 128, quiet_seconds: float = 1800.0) -> None:
        self.max_keys = max(1, max_keys)
        self.quiet_seconds = quiet_seconds
        self._seen: OrderedDict[tuple[str, str, str], tuple[float, bool]] = OrderedDict()

    def clear(self) -> None:
        self._seen.clear()

    def decide(self, message: str, level: str, *, now: float | None = None) -> tuple[bool, str]:
        if level != "INFO":
            return True, level
        first = _FIRST.fullmatch(message)
        summary = _SUMMARY.fullmatch(message)
        if first is not None:
            method, path, peer = first.groups()
            count = 1
        elif summary is not None:
            method, path, count_text, peer = summary.groups()
            count = int(count_text) if len(count_text) <= 9 else 1000000000
        else:
            return True, level
        key = (method, path, peer)
        ts = time.monotonic() if now is None else now
        previous = self._seen.pop(key, None)
        active = previous is not None and ts - previous[0] < self.quiet_seconds
        alerted = bool(active and previous is not None and previous[1])
        high_rate = count >= 30
        self._seen[key] = (ts, alerted or high_rate)
        while len(self._seen) > self.max_keys:
            self._seen.popitem(last=False)
        if high_rate and not alerted:
            return True, "WARNING"
        return not active, level
