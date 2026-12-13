"""Small, owner-local observation model. No RPC, identity strings, disk I/O or action grants."""
from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Any, cast

AGENT_NAMES = {
    "codex": "Codex",
    "claude_code": "Claude Code",
    "opencode": "OpenCode",
    "antigravity": "Antigravity",
}
HOOK_NAMES = {v: k for k, v in AGENT_NAMES.items() if k != "opencode"}
LIVE_ADAPTERS = frozenset({"opencode", "antigravity"})
MAX_AGE = 15.0  # three normal observation intervals
_UNKNOWN = ("unknown",) * 5


@dataclass(frozen=True, slots=True)
class RouteFacts:
    # detected, connected, authorized, ACP support, verified real session
    states: tuple[str, ...]
    source: str = "none"
    age: int | None = None


def _flag(value: Any) -> str:
    return "yes" if value is True else "no" if value is False else "unknown"


class AgentFacts:
    """Replace the whole owner snapshot. Never join facts across sessions, clients or epochs."""

    def __init__(self) -> None:
        self._hooks: tuple[int, dict[str, float]] | None = None
        self._snapshot: tuple[int, float, dict[str, tuple[str, ...]]] | None = None

    def observe_hooks(
        self, rows: list[dict[str, Any]], *, generation: int,
        wall: float | None = None, now: float | None = None,
    ) -> None:
        """Use the original timestamp of a pre-filtered native hook, never the UI refresh time."""
        wall = time.time() if wall is None else wall
        now = time.monotonic() if now is None else now
        seen: dict[str, float] = {}
        for row in rows[:32] if isinstance(rows, list) else ():
            if not isinstance(row, dict) or not isinstance(row.get("agent_name"), str):
                continue
            name = HOOK_NAMES.get(row["agent_name"])
            stamp = row.get("observed_at")
            if not name or type(stamp) not in (int, float):
                continue
            stamp = cast(float, stamp)
            if not 0 < stamp <= wall:
                continue
            when = now - (wall - stamp)
            if math.isfinite(when) and (name not in seen or seen[name] < when):
                seen[name] = when
        self._hooks = generation, seen

    def replace(self, rows: Any, *, generation: int, now: float | None = None) -> bool:
        when = time.monotonic() if now is None else now
        self._snapshot = None
        if type(generation) is not int or generation < 0 or not math.isfinite(when):
            return False
        if not isinstance(rows, list) or len(rows) > len(LIVE_ADAPTERS):
            return False
        facts: dict[str, tuple[str, ...]] = {}
        for item in rows:
            if not isinstance(item, dict):
                return False
            name = item.get("agent")
            if not isinstance(name, str) or name not in LIVE_ADAPTERS or name in facts:
                return False
            if item.get("mock") is not False:
                return False
            detected, connected, supported = (
                _flag(item.get(key)) for key in ("detected", "connected", "supported")
            )
            verified = _flag(item.get("verified"))
            if (detected, connected, supported) != ("yes", "yes", "yes"):
                verified = "unknown"
            # A provider cannot assert client authority.
            facts[name] = detected, connected, "unknown", supported, verified
        self._snapshot = generation, when, facts
        return True

    def read(self, *, generation: int, now: float | None = None) -> dict[str, RouteFacts]:
        rows = {
            key: RouteFacts(_UNKNOWN) if key in LIVE_ADAPTERS
            else RouteFacts(("unknown", "unknown", "unknown", "no", "unknown"), "adapter")
            for key in AGENT_NAMES
        }
        now = time.monotonic() if now is None else now
        hooks = self._hooks
        if hooks and type(generation) is int and hooks[0] == generation:
            for agent, when in hooks[1].items():
                age = now - when
                if math.isfinite(age) and age >= 0:
                    detected = "yes" if age < MAX_AGE else "stale"
                    rows[agent] = RouteFacts((detected, *rows[agent].states[1:]), "hook", int(age))
        snapshot = self._snapshot
        if not snapshot or type(generation) is not int or snapshot[0] != generation:
            return rows
        age = now - snapshot[1]
        if not math.isfinite(age) or age < 0:
            return rows
        for agent, values in snapshot[2].items():
            if age >= MAX_AGE:
                values = tuple("stale" if v != "unknown" else v for v in values)
            rows[agent] = RouteFacts(values, "owner_snapshot", int(age))
        return rows
