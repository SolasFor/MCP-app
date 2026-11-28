"""Bounded, privacy-safe structured security event audit store for MCP-app."""
from __future__ import annotations

import json
import os
import re
import threading
import time
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.atomic_io import cross_process_lock
from app.core.redaction import SecretRedactor
from app.paths import user_data_dir
from app.platform import get_platform

SECURITY_AUDIT_FILENAME = "security_events.jsonl"
VALID_CATEGORIES = frozenset({
    "auth",
    "access",
    "policy",
    "revoke",
    "emergency",
    "desktop",
    "execution",
})
VALID_OUTCOMES = frozenset({"ok", "denied", "warn", "error"})
ALLOWED_DETAIL_KEYS = frozenset({
    "profile",
    "previous_profile",
    "tool_name",
    "grant_id",
    "expires_at",
    "http_status",
    "scopes",
    "fields_changed",
    "mode",
    "active",
    "resource_kind",
    "exit_code",
    "duration_ms",
    "cancelled_tasks",
    "stopped_services",
    "kind",
})

MAX_EVENT_BYTES = 2048
MAX_FILE_BYTES = 1_048_576
MAX_BACKUPS = 3
DEFAULT_READ_MAX_BYTES = 256 * 1024
DEFAULT_MAX_SCAN_LINES = 2000
DEFAULT_READ_DEADLINE_S = 1.5

_EXTRA_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^:/@\s]+:[^@\s]+@"), "https://[REDACTED]@"),
    (re.compile(r"\btskey-[A-Za-z0-9_-]{8,}\b"), "[REDACTED]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/=]{6,}"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)\b(?:token|password|passwd|secret)\s*[:=]\s*[A-Za-z0-9\-._~+/=]{4,}"), "[REDACTED]"),
)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def default_security_audit_path(data_dir: Path | None = None) -> Path:
    root = Path(data_dir).expanduser() if data_dir is not None else user_data_dir()
    return root / "logs" / SECURITY_AUDIT_FILENAME


def sanitize_audit_text(
    text: str,
    redactor: SecretRedactor | None = None,
    *,
    max_len: int = 240,
) -> str:
    """Redact credentials, strip PEM/URL/token patterns, and remove CRLF/control chars."""
    raw = str(text or "")
    red = redactor or SecretRedactor()
    cleaned = red.redact_text(raw)
    for pattern, repl in _EXTRA_REDACT_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    cleaned = _CTRL_CHARS_RE.sub(" ", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max(0, max_len - 1)] + "…"
    return cleaned


def _sanitize_detail_value(value: Any, redactor: SecretRedactor) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return sanitize_audit_text(value, redactor, max_len=120)
    if isinstance(value, (list, tuple)):
        return [_sanitize_detail_value(item, redactor) for item in list(value)[:16]]
    return sanitize_audit_text(str(value), redactor, max_len=120)


def _sanitize_details(
    details: Mapping[str, Any] | None,
    redactor: SecretRedactor,
) -> dict[str, Any]:
    if not isinstance(details, Mapping):
        return {}
    out: dict[str, Any] = {}
    for key, val in details.items():
        clean_key = str(key).strip()
        if clean_key in ALLOWED_DETAIL_KEYS:
            out[clean_key] = _sanitize_detail_value(val, redactor)
    return out


def _parse_iso_timestamp(value: str) -> float:
    raw = str(value or "").strip()
    if not raw:
        return 0.0
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        return datetime.fromisoformat(raw).timestamp()
    except ValueError:
        return 0.0


def _read_tail_lines(
    path: Path,
    *,
    max_bytes: int,
    max_lines: int,
) -> tuple[list[str], bool, str]:
    """Read up to ``max_bytes`` from file tail and return ``(lines, truncated, error)``."""
    if not path.is_file():
        return [], False, ""
    try:
        size = path.stat().st_size
    except OSError as exc:
        return [], False, f"{type(exc).__name__}: {exc}"
    if size <= 0:
        return [], False, ""
    cap_bytes = max(1024, int(max_bytes))
    start_pos = max(0, size - cap_bytes)
    try:
        with open(path, "rb") as fh:
            fh.seek(start_pos)
            chunk = fh.read(size - start_pos)
    except OSError as exc:
        return [], False, f"{type(exc).__name__}: {exc}"
    lines = chunk.decode("utf-8", errors="replace").splitlines()
    truncated = start_pos > 0
    if truncated and lines:
        lines = lines[1:]
    if len(lines) > max_lines:
        lines = lines[-max_lines:]
        truncated = True
    return lines, truncated, ""


def _normalize_security_row(raw: dict[str, Any], redactor: SecretRedactor) -> dict[str, Any] | None:
    cat = str(raw.get("category") or "").strip()
    ev = str(raw.get("event") or "").strip()
    out = str(raw.get("outcome") or "").strip()
    if cat not in VALID_CATEGORIES or not ev or out not in VALID_OUTCOMES:
        return None
    ts = raw.get("ts")
    if not isinstance(ts, (int, float)) or isinstance(ts, bool):
        ts = _parse_iso_timestamp(str(raw.get("at") or ""))
    return {
        "at": sanitize_audit_text(str(raw.get("at") or ""), redactor, max_len=40),
        "ts": float(ts),
        "category": cat,
        "event": sanitize_audit_text(ev, redactor, max_len=64),
        "outcome": out,
        "client_id": sanitize_audit_text(str(raw.get("client_id") or ""), redactor, max_len=128),
        "actor": sanitize_audit_text(str(raw.get("actor") or "system"), redactor, max_len=32),
        "reason": sanitize_audit_text(str(raw.get("reason") or ""), redactor, max_len=240),
        "details": _sanitize_details(raw.get("details"), redactor),
        "source": "security",
    }


def _normalize_exec_row(raw: dict[str, Any], redactor: SecretRedactor) -> dict[str, Any] | None:
    event = str(raw.get("event") or "").strip()
    if not event:
        return None
    outcome_map = {"completed": "ok", "started": "ok", "denied": "denied", "failed": "error"}
    outcome = outcome_map.get(event, "warn")
    details: dict[str, Any] = {}
    for k in ("kind", "profile", "exit_code", "duration_ms"):
        if k in raw:
            details[k] = _sanitize_detail_value(raw[k], redactor)
    at = sanitize_audit_text(str(raw.get("at") or ""), redactor, max_len=40)
    return {
        "at": at,
        "ts": _parse_iso_timestamp(at),
        "category": "execution",
        "event": f"execution_{sanitize_audit_text(event, redactor, max_len=32)}",
        "outcome": outcome,
        "client_id": sanitize_audit_text(str(raw.get("client_id") or ""), redactor, max_len=128),
        "actor": "client",
        "reason": f"{details.get('kind', 'cmd')} ({details.get('profile', 'safe')})",
        "details": details,
        "source": "execution_audit",
    }


def _normalize_desktop_row(raw: dict[str, Any], redactor: SecretRedactor) -> dict[str, Any] | None:
    changes = raw.get("changes")
    if not isinstance(changes, dict):
        return None
    at = sanitize_audit_text(str(raw.get("at") or ""), redactor, max_len=40)
    fields = sorted(sanitize_audit_text(str(k), redactor, max_len=40) for k in changes)
    emg_new = changes.get("emergency_stop", {}).get("new") if isinstance(changes.get("emergency_stop"), dict) else None
    outcome = "warn" if emg_new else "ok"
    return {
        "at": at,
        "ts": _parse_iso_timestamp(at),
        "category": "desktop",
        "event": "desktop_policy_updated",
        "outcome": outcome,
        "client_id": "",
        "actor": sanitize_audit_text(str(raw.get("actor") or "owner"), redactor, max_len=32),
        "reason": ", ".join(fields[:6]),
        "details": {"fields_changed": fields[:12]},
        "source": "desktop_audit",
    }


def _matches_event_filters(
    ev: dict[str, Any],
    *,
    category: str,
    client_id: str,
    outcome: str,
    query: str,
) -> bool:
    if category and ev["category"] != category:
        return False
    if client_id and ev["client_id"] != client_id:
        return False
    if outcome and ev["outcome"] != outcome:
        return False
    if query:
        hay = " ".join((ev["event"], ev["client_id"], ev["reason"], ev["actor"], str(ev["details"]))).casefold()
        if query not in hay:
            return False
    return True


class SecurityAuditStore:
    """Thread- and cross-process-safe rotating JSONL audit store with strict redaction."""

    def __init__(
        self,
        path: str | Path,
        *,
        redactor: SecretRedactor | None = None,
        max_file_bytes: int = MAX_FILE_BYTES,
        max_backups: int = MAX_BACKUPS,
        execution_audit_path: str | Path | None = None,
        desktop_audit_path: str | Path | None = None,
    ) -> None:
        self.path = Path(path).expanduser()
        self.redactor = redactor or SecretRedactor()
        self.max_file_bytes = max(512, int(max_file_bytes))
        self.max_backups = max(1, min(int(max_backups), 10))
        self.execution_audit_path = Path(execution_audit_path).expanduser() if execution_audit_path else None
        self.desktop_audit_path = Path(desktop_audit_path).expanduser() if desktop_audit_path else None
        self._lock_path = self.path.with_name(".security_events.lock")
        self._thread_lock = threading.RLock()
        self._activity_throttle: dict[str, float] = {}
        self._platform = get_platform()

    def _fit_event_bytes(self, payload: dict[str, Any]) -> bytes:
        line = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        raw = (line + "\n").encode("utf-8")
        if len(raw) <= MAX_EVENT_BYTES:
            return raw
        trimmed = dict(payload)
        trimmed["reason"] = str(trimmed.get("reason") or "")[:64]
        raw = (json.dumps(trimmed, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        if len(raw) <= MAX_EVENT_BYTES:
            return raw
        trimmed["details"] = {}
        trimmed["reason"] = str(trimmed.get("reason") or "")[:24]
        return (json.dumps(trimmed, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")

    def _rotate_locked(self) -> None:
        if not self.path.is_file():
            return
        try:
            if self.path.stat().st_size < self.max_file_bytes:
                return
        except OSError:
            return
        for idx in range(self.max_backups, 0, -1):
            src = self.path if idx == 1 else self.path.with_name(f"{self.path.name}.{idx - 1}")
            dst = self.path.with_name(f"{self.path.name}.{idx}")
            if not src.exists():
                continue
            try:
                if dst.exists():
                    dst.unlink(missing_ok=True)
                os.replace(src, dst)
                self._platform.restrict_path_acl(dst, is_dir=False)
            except OSError:
                pass

    def record_event(
        self,
        *,
        category: str,
        event: str,
        outcome: str,
        client_id: str = "",
        actor: str = "system",
        reason: str = "",
        details: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if category not in VALID_CATEGORIES:
            raise ValueError(f"Unsupported security audit category: {category!r}")
        if outcome not in VALID_OUTCOMES:
            raise ValueError(f"Unsupported security audit outcome: {outcome!r}")
        clean_event = sanitize_audit_text(event, self.redactor, max_len=64)
        if not clean_event:
            raise ValueError("Security audit event name is required")
        now_dt = datetime.now(timezone.utc)
        payload: dict[str, Any] = {
            "at": now_dt.isoformat(timespec="seconds"),
            "ts": round(now_dt.timestamp(), 3),
            "category": category,
            "event": clean_event,
            "outcome": outcome,
            "client_id": sanitize_audit_text(client_id, self.redactor, max_len=128),
            "actor": sanitize_audit_text(actor or "system", self.redactor, max_len=32),
            "reason": sanitize_audit_text(reason, self.redactor, max_len=240),
            "details": _sanitize_details(details, self.redactor),
        }
        encoded = self._fit_event_bytes(payload)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._platform.restrict_path_acl(self.path.parent, is_dir=True)
        except OSError:
            pass
        with self._thread_lock, cross_process_lock(self._lock_path, timeout=5.0):
            self._rotate_locked()
            with open(self.path, "ab") as fh:
                fh.write(encoded)
                fh.flush()
            try:
                self._platform.restrict_path_acl(self.path, is_dir=False)
            except OSError:
                pass
        return payload

    def record_authenticated_activity(
        self,
        client_id: str,
        tool_name: str = "",
        *,
        min_interval_s: float = 15.0,
    ) -> bool:
        """Persist real authenticated client activity with per-client write throttling."""
        clean_cid = str(client_id or "").strip()
        if not clean_cid or clean_cid == "mcp-app-user":
            return False
        now = time.monotonic()
        with self._thread_lock:
            last = self._activity_throttle.get(clean_cid, 0.0)
            if last and (now - last) < max(0.0, float(min_interval_s)):
                return False
            self._activity_throttle[clean_cid] = now
        details = {"tool_name": tool_name} if tool_name else {}
        self.record_event(
            category="auth",
            event="mcp_authenticated_request",
            outcome="ok",
            client_id=clean_cid,
            actor="client",
            reason="Authenticated MCP request",
            details=details,
        )
        return True

    def _scan_source(
        self,
        path: Path,
        normalizer,  # noqa: ANN001
        *,
        max_bytes: int,
        max_lines: int,
        deadline: float,
    ) -> tuple[list[dict[str, Any]], int, bool, str]:
        if time.monotonic() > deadline:
            return [], 0, True, ""
        lines, truncated, err = _read_tail_lines(path, max_bytes=max_bytes, max_lines=max_lines)
        if err:
            return [], 0, truncated, f"{path.name}: {err}"
        events: list[dict[str, Any]] = []
        malformed = 0
        for line in lines:
            if time.monotonic() > deadline:
                truncated = True
                break
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                malformed += 1
                continue
            if not isinstance(parsed, dict):
                malformed += 1
                continue
            norm = normalizer(parsed, self.redactor)
            if norm is None:
                malformed += 1
                continue
            events.append(norm)
        return events, malformed, truncated, ""

    def _collect_sources(self, include_rotated: bool) -> list[tuple[Path, Any]]:
        sources: list[tuple[Path, Any]] = [(self.path, _normalize_security_row)]
        if include_rotated:
            for idx in range(1, self.max_backups + 1):
                rot = self.path.with_name(f"{self.path.name}.{idx}")
                if rot.is_file():
                    sources.append((rot, _normalize_security_row))
        if self.execution_audit_path is not None:
            sources.append((self.execution_audit_path, _normalize_exec_row))
        if self.desktop_audit_path is not None:
            sources.append((self.desktop_audit_path, _normalize_desktop_row))
        return sources

    def _scan_sources_bounded(
        self,
        sources: list[tuple[Path, Any]],
        *,
        max_read_bytes: int,
        max_scan_lines: int,
        deadline: float,
    ) -> tuple[list[dict[str, Any]], int, bool, list[str]]:
        per_source_bytes = max(8192, int(max_read_bytes) // max(1, len(sources)))
        per_source_lines = max(100, int(max_scan_lines) // max(1, len(sources)))
        all_events: list[dict[str, Any]] = []
        malformed_total = 0
        any_truncated = False
        read_errors: list[str] = []
        for src_path, norm_fn in sources:
            evs, bad_cnt, trunc, err = self._scan_source(
                src_path, norm_fn, max_bytes=per_source_bytes, max_lines=per_source_lines, deadline=deadline
            )
            all_events.extend(evs)
            malformed_total += bad_cnt
            any_truncated = any_truncated or trunc
            if err:
                read_errors.append(err)
        return all_events, malformed_total, any_truncated, read_errors

    def query_events(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        category: str = "",
        client_id: str = "",
        outcome: str = "",
        query: str = "",
        include_rotated: bool = True,
        max_read_bytes: int = DEFAULT_READ_MAX_BYTES,
        max_scan_lines: int = DEFAULT_MAX_SCAN_LINES,
        deadline_s: float = DEFAULT_READ_DEADLINE_S,
    ) -> dict[str, Any]:
        """Read bounded newest security events across protected JSONL trails."""
        safe_limit = max(1, min(int(limit), 200))
        safe_offset = max(0, int(offset))
        deadline = time.monotonic() + max(0.1, float(deadline_s))
        sources = self._collect_sources(include_rotated)
        all_events, malformed_total, any_truncated, read_errors = self._scan_sources_bounded(
            sources, max_read_bytes=max_read_bytes, max_scan_lines=max_scan_lines, deadline=deadline
        )
        clean_cat = (category or "").strip()
        clean_cid = (client_id or "").strip()
        clean_out = (outcome or "").strip()
        clean_q = (query or "").strip().casefold()
        filtered = [
            ev
            for ev in all_events
            if _matches_event_filters(
                ev, category=clean_cat, client_id=clean_cid, outcome=clean_out, query=clean_q
            )
        ]
        filtered.sort(key=lambda e: (float(e.get("ts") or 0.0), str(e.get("at") or "")), reverse=True)
        total = len(filtered)
        page = filtered[safe_offset : safe_offset + safe_limit]
        return {
            "events": page,
            "total_matched": total,
            "limit": safe_limit,
            "offset": safe_offset,
            "has_more": (safe_offset + safe_limit) < total,
            "malformed_count": malformed_total,
            "truncated": any_truncated,
            "read_errors": read_errors,
        }

    @staticmethod
    def _update_client_activity_item(item: dict[str, Any], ev: dict[str, Any]) -> None:
        ts_val = ev.get("at") or None
        ev_name = str(ev.get("event") or "")
        ev_outcome = str(ev.get("outcome") or "")
        if not item["last_activity_at"] and ts_val:
            item["last_activity_at"] = ts_val
            item["last_activity_event"] = ev_name
            item["last_activity_outcome"] = ev_outcome
        if ev_name in ("oauth_token_issued", "oauth_token_refreshed") and not item["last_token_issued_at"]:
            item["last_token_issued_at"] = ts_val
        if ev_name == "mcp_authenticated_request" and not item["last_authenticated_request_at"]:
            item["last_authenticated_request_at"] = ts_val
        if ev_outcome == "denied":
            item["recent_denials_count"] += 1

    def summarize_client_activity(self, client_ids: Iterable[str]) -> dict[str, dict[str, Any]]:
        """Derive real authorization & confirmed activity timestamps strictly from recorded events."""
        targets = [str(cid) for cid in client_ids if str(cid).strip()]
        summary: dict[str, dict[str, Any]] = {
            cid: {
                "last_token_issued_at": None,
                "last_authenticated_request_at": None,
                "last_activity_at": None,
                "last_activity_event": "",
                "last_activity_outcome": "",
                "recent_denials_count": 0,
            }
            for cid in targets
        }
        if not targets:
            return summary
        res = self.query_events(limit=200, offset=0, max_scan_lines=1000)
        for ev in res["events"]:
            cid = str(ev.get("client_id") or "")
            if cid in summary:
                self._update_client_activity_item(summary[cid], ev)
        return summary
