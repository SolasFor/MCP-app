"""Small bounded connection event ledger; read/refresh never writes settings or history."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from app.core.atomic_io import atomic_write_json
from app.core.redaction import SecretRedactor

MAX_HISTORY_BYTES = 256 * 1024
_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://\S+")


class ConnectionHistory:
    def __init__(self, path: Path, *, redactor: SecretRedactor, max_events: int = 200,
                 retention_seconds: float = 7 * 86400) -> None:
        self.path = path
        self.redactor = redactor
        self.max_events = max(1, min(200, max_events))
        self.retention_seconds = retention_seconds
        self._events: list[dict] = []
        self.error = ""
        try:
            if path.is_file() and path.stat().st_size <= MAX_HISTORY_BYTES:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    self._events = [self._clean(row) for row in raw[-self.max_events:] if isinstance(row, dict)]
        except (OSError, ValueError):
            self.error = "history_unavailable"

    def _text(self, value: object, limit: int = 160) -> str:
        safe = self.redactor.redact_text(str(value or ""))
        # History has no need for URLs, including query strings and credentials.
        safe = _URL.sub("[URL]", safe)
        return " ".join(safe.split())[:limit]

    def _clean(self, row: dict) -> dict:
        ts = row.get("ts")
        return {"ts": float(ts) if isinstance(ts, (int, float)) else 0.0,
                **{key: self._text(row.get(key)) for key in ("provider", "event", "result", "reason")}}

    def rows(self, *, now: float | None = None) -> list[dict]:
        current = time.time() if now is None else now
        return [dict(row) for row in self._events if current - row["ts"] <= self.retention_seconds][-self.max_events:]

    def record(self, provider: str, event: str, result: str, reason: str = "", *, now: float | None = None) -> None:
        current = time.time() if now is None else now
        self._events = self.rows(now=current)
        self._events.append(self._clean({"ts": current, "provider": provider, "event": event,
                                         "result": result, "reason": reason}))
        self._events = self._events[-self.max_events:]
        try:
            atomic_write_json(self.path, self._events, indent=2, restrict_acl=True)
            self.error = ""
        except OSError:
            self.error = "history_unavailable"
