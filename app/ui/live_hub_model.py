"""Unified presentation & read-model for MCP Live Hub, Activity Center, and Notification Center.

Lifecycle & privacy guarantees (LH-01, LH-05, LH-09):
- Decoupled from ``DynamicIslandController``'s floating window, timers, and SSE worker:
  disabling Dynamic Island keeps ``DynamicIslandController`` at 0 timers and 0 workers.
- Single bounded source of truth for GUI activity feed and notifications without duplicating
  ``TaskManager`` SQLite storage or ``LoggingManager`` log files.
- Strict privacy: every string passes through ``SecretRedactor``; tool arguments, prompt texts,
  full command outputs, and screenshots are never stored. Truncated previews carry an explicit
  ``preview_truncated`` flag.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field, replace
import json
from pathlib import Path
import threading
import time
from typing import Any

from PyQt6.QtCore import QObject, pyqtSignal

from app.config import ISLAND_EVENT_CATEGORIES
from app.core.atomic_io import atomic_write_json
from app.core.redaction import SecretRedactor
from backend.activity_bus import ACTIVE_ITEM_STATES, TERMINAL_ITEM_STATES, ActivityEvent

MAX_ACTIVITY_FEED_ITEMS = 200
MAX_NOTIFICATION_ITEMS = 150
MAX_PERSISTED_NOTIFICATIONS = 100
NOTIFICATION_RETENTION_SECONDS = 14 * 86400
MAX_SUMMARY_CHARS = 180
NOTIFICATIONS_FILENAME = "activity_notifications.json"
DEDUP_COALESCE_WINDOW_S = 2.0


def sanitize_and_truncate(
    raw: Any,
    *,
    max_len: int = MAX_SUMMARY_CHARS,
    redactor: SecretRedactor | None = None,
) -> tuple[str, bool]:
    """Return ``(sanitized_text, was_truncated)`` after collapsing whitespace and redacting secrets."""
    if raw is None or isinstance(raw, bool):
        return "", False
    cleaned = " ".join(str(raw).replace("\r", " ").replace("\n", " ").split())
    if redactor is not None and cleaned:
        cleaned = redactor.redact_text(cleaned)
    if len(cleaned) > max_len:
        return cleaned[: max(1, max_len - 1)].rstrip() + "…", True
    return cleaned, False


@dataclass(frozen=True)
class LiveHubFeedItem:
    """Unified, secret-redacted activity or notification record."""

    item_id: str
    event_id: str
    category: str
    severity: str  # "info" | "ok" | "warn" | "error"
    state: str
    source: str
    title: str
    titles: dict[str, str] = field(default_factory=dict)
    summary: str = ""
    summaries: dict[str, str] = field(default_factory=dict)
    result_preview: str = ""
    preview_truncated: bool = False
    timestamp: float = 0.0
    duration_ms: int | None = None
    nav_page_id: str = ""
    open_params: dict[str, str] = field(default_factory=dict)
    read: bool = True
    is_notification: bool = False

    def localized_title(self, lang: str) -> str:
        code = "en" if str(lang).lower().startswith("en") else "ru"
        return self.titles.get(code) or self.title

    def localized_summary(self, lang: str) -> str:
        code = "en" if str(lang).lower().startswith("en") else "ru"
        return self.summaries.get(code) or self.summary

    def to_persist_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "item_id": self.item_id,
            "event_id": self.event_id,
            "category": self.category,
            "severity": self.severity,
            "state": self.state,
            "source": self.source,
            "title": self.title,
            "summary": self.summary,
            "result_preview": self.result_preview,
            "preview_truncated": self.preview_truncated,
            "timestamp": round(self.timestamp, 3),
            "duration_ms": self.duration_ms,
            "nav_page_id": self.nav_page_id,
            "open_params": dict(self.open_params),
            "read": self.read,
        }
        if self.titles:
            payload["titles"] = dict(self.titles)
        if self.summaries:
            payload["summaries"] = dict(self.summaries)
        return payload

    @classmethod
    def from_persist_dict(
        cls,
        raw: dict[str, Any],
        *,
        redactor: SecretRedactor | None = None,
    ) -> "LiveHubFeedItem":
        if not isinstance(raw, dict):
            raise ValueError("Notification record must be an object")
        item_id, _ = sanitize_and_truncate(raw.get("item_id") or raw.get("event_id"), max_len=128, redactor=redactor)
        if not item_id:
            raise ValueError("Missing item_id")
        ev_id, _ = sanitize_and_truncate(raw.get("event_id") or item_id, max_len=128, redactor=redactor)
        cat = str(raw.get("category") or "notifications").strip().lower()
        if cat not in ISLAND_EVENT_CATEGORIES and cat != "security":
            cat = "notifications"
        sev = str(raw.get("severity") or "info").strip().lower()
        if sev not in ("info", "ok", "warn", "error"):
            sev = "info"
        st = str(raw.get("state") or "completed").strip().lower()[:32]
        src, _ = sanitize_and_truncate(raw.get("source") or "mcp_app", max_len=64, redactor=redactor)
        title, _ = sanitize_and_truncate(raw.get("title") or src, max_len=120, redactor=redactor)
        summary, s_trunc = sanitize_and_truncate(raw.get("summary") or "", max_len=MAX_SUMMARY_CHARS, redactor=redactor)
        preview, p_trunc = sanitize_and_truncate(raw.get("result_preview") or "", max_len=MAX_SUMMARY_CHARS, redactor=redactor)
        trunc = bool(raw.get("preview_truncated", False)) or s_trunc or p_trunc
        ts_raw = raw.get("timestamp", 0.0)
        ts = float(ts_raw) if isinstance(ts_raw, (int, float)) and not isinstance(ts_raw, bool) else 0.0
        dur_raw = raw.get("duration_ms")
        dur = int(dur_raw) if isinstance(dur_raw, int) and not isinstance(dur_raw, bool) and dur_raw >= 0 else None
        nav_id, _ = sanitize_and_truncate(raw.get("nav_page_id") or "", max_len=96)
        raw_params = raw.get("open_params")
        open_params: dict[str, str] = {}
        if isinstance(raw_params, dict):
            for idx, (k, v) in enumerate(raw_params.items()):
                if idx >= 6 or not isinstance(k, str) or not isinstance(v, (str, int)):
                    continue
                val_txt, _ = sanitize_and_truncate(v, max_len=96, redactor=redactor)
                open_params[k[:48]] = val_txt
        titles_out: dict[str, str] = {}
        if isinstance(raw.get("titles"), dict):
            for lc in ("ru", "en"):
                t_val, _ = sanitize_and_truncate(raw["titles"].get(lc), max_len=120, redactor=redactor)
                if t_val:
                    titles_out[lc] = t_val
        summaries_out: dict[str, str] = {}
        if isinstance(raw.get("summaries"), dict):
            for lc in ("ru", "en"):
                s_val, _ = sanitize_and_truncate(raw["summaries"].get(lc), max_len=MAX_SUMMARY_CHARS, redactor=redactor)
                if s_val:
                    summaries_out[lc] = s_val
        return cls(
            item_id=item_id,
            event_id=ev_id,
            category=cat,
            severity=sev,
            state=st,
            source=src or "mcp_app",
            title=title or "MCP App",
            titles=titles_out,
            summary=summary,
            summaries=summaries_out,
            result_preview=preview,
            preview_truncated=trunc,
            timestamp=ts,
            duration_ms=dur,
            nav_page_id=nav_id,
            open_params=open_params,
            read=bool(raw.get("read", True)),
            is_notification=True,
        )


class LiveHubStore(QObject):
    """Centralized, thread-safe read-model for Activity Center, Notification Center, and Idle summaries."""

    feed_changed = pyqtSignal()
    unread_changed = pyqtSignal(int)

    def __init__(
        self,
        *,
        config_root: Path | None = None,
        redactor: SecretRedactor | None = None,
        enabled_categories: list[str] | tuple[str, ...] = ISLAND_EVENT_CATEGORIES,
        quiet_mode: bool = False,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._config_root = config_root
        self._redactor = redactor or SecretRedactor()
        self._lock = threading.RLock()
        self._enabled_categories: set[str] = set(enabled_categories)
        self._quiet_mode: bool = bool(quiet_mode)
        self._activity: deque[LiveHubFeedItem] = deque(maxlen=MAX_ACTIVITY_FEED_ITEMS)
        self._notifications: deque[LiveHubFeedItem] = deque(maxlen=MAX_NOTIFICATION_ITEMS)
        self._last_notif_fingerprint: dict[str, float] = {}
        self._load_persisted_notifications()

    @property
    def quiet_mode(self) -> bool:
        return self._quiet_mode

    def configure_preferences(
        self,
        *,
        enabled_categories: list[str] | tuple[str, ...],
        quiet_mode: bool,
    ) -> None:
        with self._lock:
            self._enabled_categories = set(enabled_categories)
            self._quiet_mode = bool(quiet_mode)

    def _storage_path(self) -> Path | None:
        if self._config_root is None:
            return None
        return self._config_root / NOTIFICATIONS_FILENAME

    def _load_persisted_notifications(self) -> None:
        path = self._storage_path()
        if path is None or not path.is_file():
            return
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        items = raw.get("notifications") if isinstance(raw, dict) else None
        if not isinstance(items, list):
            return
        cutoff = time.time() - NOTIFICATION_RETENTION_SECONDS
        seen: set[str] = set()
        loaded: list[LiveHubFeedItem] = []
        for entry in items:
            if not isinstance(entry, dict):
                continue
            try:
                rec = LiveHubFeedItem.from_persist_dict(entry, redactor=self._redactor)
            except ValueError:
                continue
            if rec.timestamp > 0 and rec.timestamp < cutoff:
                continue
            if rec.item_id in seen:
                continue
            seen.add(rec.item_id)
            loaded.append(rec)
            if len(loaded) >= MAX_PERSISTED_NOTIFICATIONS:
                break
        with self._lock:
            self._notifications = deque(loaded, maxlen=MAX_NOTIFICATION_ITEMS)

    def _persist_notifications_locked(self) -> None:
        path = self._storage_path()
        if path is None:
            return
        cutoff = time.time() - NOTIFICATION_RETENTION_SECONDS
        out = [
            item.to_persist_dict()
            for item in list(self._notifications)[:MAX_PERSISTED_NOTIFICATIONS]
            if item.timestamp <= 0 or item.timestamp >= cutoff
        ]
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_json(
                path,
                {"version": 1, "notifications": out},
                indent=2,
                restrict_acl=False,
            )
        except OSError:
            pass

    def should_suppress_popup(self, *, severity: str, category: str) -> bool:
        """Return True when non-critical popup/sound spam should be suppressed by quiet mode or category filter."""
        with self._lock:
            if category not in self._enabled_categories and category != "security":
                return True
            if self._quiet_mode and severity not in ("error",):
                return True
            return False

    def ingest_activity_event(self, ev: ActivityEvent, *, promote_notification: bool = False) -> None:
        """Record an ``ActivityEvent`` into the bounded session activity feed (and Notifications when actionable)."""
        if ev.state == "clear":
            return
        title, _ = sanitize_and_truncate(ev.title, max_len=120, redactor=self._redactor)
        summary, s_trunc = sanitize_and_truncate(ev.detail, max_len=MAX_SUMMARY_CHARS, redactor=self._redactor)
        preview, p_trunc = sanitize_and_truncate(ev.result_preview, max_len=MAX_SUMMARY_CHARS, redactor=self._redactor)
        was_already_elided = ev.result_preview.endswith("…") or ev.detail.endswith("…")
        sev = (
            "error"
            if ev.state in ("error", "connection_lost", "blocked")
            else ("warn" if ev.state in ("awaiting_confirmation", "degraded", "reconnecting") else ("ok" if ev.state == "completed" else "info"))
        )
        titles_clean = {
            lc: sanitize_and_truncate(txt, max_len=120, redactor=self._redactor)[0]
            for lc, txt in ev.titles.items()
            if txt
        }
        summaries_clean = {
            lc: sanitize_and_truncate(txt, max_len=MAX_SUMMARY_CHARS, redactor=self._redactor)[0]
            for lc, txt in ev.details.items()
            if txt
        }
        now = ev.updated_at if ev.updated_at > 0 else time.time()
        item = LiveHubFeedItem(
            item_id=f"act:{ev.event_id}",
            event_id=ev.event_id,
            category=ev.category,
            severity=sev,
            state=ev.state,
            source=ev.source,
            title=title or ev.source,
            titles=titles_clean,
            summary=summary,
            summaries=summaries_clean,
            result_preview=preview,
            preview_truncated=bool(s_trunc or p_trunc or (bool(preview) and was_already_elided)),
            timestamp=now,
            duration_ms=ev.duration_ms,
            nav_page_id=ev.nav_page_id,
            open_params=dict(ev.open_params),
            read=True,
            is_notification=False,
        )
        unread_delta = False
        with self._lock:
            # Deduplicate in-place by event_id so active -> terminal updates cleanly without duplicate rows
            filtered = [x for x in self._activity if x.event_id != ev.event_id]
            self._activity = deque([item, *filtered][:MAX_ACTIVITY_FEED_ITEMS], maxlen=MAX_ACTIVITY_FEED_ITEMS)

            is_actionable_notif = promote_notification or (
                ev.state in ("error", "connection_lost", "awaiting_confirmation")
                or (ev.category == "notifications")
                or (ev.category == "agents" and ev.state in TERMINAL_ITEM_STATES and bool(preview))
            )
            if is_actionable_notif and (ev.category in self._enabled_categories or sev == "error"):
                unread_delta = self._upsert_notification_locked(
                    replace(
                        item,
                        item_id=f"ntf:{ev.event_id}:{ev.state}",
                        read=False,
                        is_notification=True,
                    )
                )
        self.feed_changed.emit()
        if unread_delta:
            self.unread_changed.emit(self.unread_count())

    def record_notification(
        self,
        *,
        event_id: str,
        title: str,
        summary: str = "",
        category: str = "notifications",
        severity: str = "info",
        source: str = "mcp_app",
        nav_page_id: str = "",
        open_params: dict[str, str] | None = None,
    ) -> bool:
        """Record a deduplicated notification without duplicating existing Activity rows."""
        clean_title, _ = sanitize_and_truncate(title, max_len=120, redactor=self._redactor)
        if not clean_title:
            return False
        clean_sum, s_trunc = sanitize_and_truncate(summary, max_len=MAX_SUMMARY_CHARS, redactor=self._redactor)
        clean_id, _ = sanitize_and_truncate(event_id, max_len=112, redactor=self._redactor)
        sev = severity if severity in ("info", "ok", "warn", "error") else "info"
        cat = category if category in ISLAND_EVENT_CATEGORIES or category == "security" else "notifications"
        now = time.time()
        rec = LiveHubFeedItem(
            item_id=f"ntf:{clean_id or int(now * 1000)}",
            event_id=clean_id or f"ntf_{int(now * 1000)}",
            category=cat,
            severity=sev,
            state="error" if sev == "error" else "completed",
            source=sanitize_and_truncate(source, max_len=64, redactor=self._redactor)[0] or "mcp_app",
            title=clean_title,
            summary=clean_sum,
            preview_truncated=s_trunc,
            timestamp=now,
            nav_page_id=nav_page_id,
            open_params=dict(open_params or {}),
            read=False,
            is_notification=True,
        )
        with self._lock:
            if cat not in self._enabled_categories and sev != "error" and cat != "security":
                return False
            changed = self._upsert_notification_locked(rec)
        if changed:
            self.feed_changed.emit()
            self.unread_changed.emit(self.unread_count())
        return changed

    def _upsert_notification_locked(self, rec: LiveHubFeedItem) -> bool:
        fp = f"{rec.category}|{rec.severity}|{rec.source}|{rec.title}|{rec.summary}"
        prev_ts = self._last_notif_fingerprint.get(fp, 0.0)
        if rec.timestamp - prev_ts < DEDUP_COALESCE_WINDOW_S:
            return False
        self._last_notif_fingerprint[fp] = rec.timestamp
        if len(self._last_notif_fingerprint) > 256:
            oldest = sorted(self._last_notif_fingerprint.items(), key=lambda kv: kv[1])[:64]
            for k, _ in oldest:
                self._last_notif_fingerprint.pop(k, None)

        existing = next((x for x in self._notifications if x.item_id == rec.item_id), None)
        was_read = existing.read if existing is not None and existing.summary == rec.summary else False
        updated = replace(rec, read=was_read)
        rest = [x for x in self._notifications if x.item_id != rec.item_id]
        self._notifications = deque([updated, *rest][:MAX_NOTIFICATION_ITEMS], maxlen=MAX_NOTIFICATION_ITEMS)
        self._persist_notifications_locked()
        return True

    def clear_extension_records(self, ext_id: str) -> None:
        """Remove active/session records owned by a disabled or uninstalled extension."""
        prefix = f"ext:{ext_id}"
        changed = False
        with self._lock:
            before_a = len(self._activity)
            self._activity = deque(
                [x for x in self._activity if not (x.source == prefix and x.state in ACTIVE_ITEM_STATES)],
                maxlen=MAX_ACTIVITY_FEED_ITEMS,
            )
            changed = len(self._activity) != before_a
        if changed:
            self.feed_changed.emit()

    def unread_count(self) -> int:
        with self._lock:
            return sum(1 for item in self._notifications if not item.read)

    def mark_read(self, item_id: str) -> None:
        changed = False
        with self._lock:
            new_items: list[LiveHubFeedItem] = []
            for item in self._notifications:
                if item.item_id == item_id and not item.read:
                    new_items.append(replace(item, read=True))
                    changed = True
                else:
                    new_items.append(item)
            if changed:
                self._notifications = deque(new_items, maxlen=MAX_NOTIFICATION_ITEMS)
                self._persist_notifications_locked()
        if changed:
            self.feed_changed.emit()
            self.unread_changed.emit(self.unread_count())

    def mark_all_read(self) -> None:
        changed = False
        with self._lock:
            new_items: list[LiveHubFeedItem] = []
            for item in self._notifications:
                if not item.read:
                    new_items.append(replace(item, read=True))
                    changed = True
                else:
                    new_items.append(item)
            if changed:
                self._notifications = deque(new_items, maxlen=MAX_NOTIFICATION_ITEMS)
                self._persist_notifications_locked()
        if changed:
            self.feed_changed.emit()
            self.unread_changed.emit(0)

    def clear_notifications(self) -> None:
        with self._lock:
            if not self._notifications:
                return
            self._notifications.clear()
            self._last_notif_fingerprint.clear()
            self._persist_notifications_locked()
        self.feed_changed.emit()
        self.unread_changed.emit(0)

    def clear_activity(self) -> None:
        with self._lock:
            if not self._activity:
                return
            self._activity.clear()
        self.feed_changed.emit()

    def last_completed_item(self) -> LiveHubFeedItem | None:
        with self._lock:
            for item in self._activity:
                if item.state in TERMINAL_ITEM_STATES:
                    return item
        return None

    def query_activity(
        self,
        *,
        external_tasks: list[LiveHubFeedItem] | None = None,
        category: str = "",
        source: str = "",
        state_filter: str = "",
        since_seconds: float = 0.0,
        search: str = "",
        lang: str = "ru",
    ) -> list[LiveHubFeedItem]:
        """Return deduplicated, filtered Activity items combining session events & read-only TaskStore items."""
        with self._lock:
            merged: dict[str, LiveHubFeedItem] = {it.event_id: it for it in self._activity}
        for ext_it in external_tasks or ():
            if ext_it.event_id not in merged:
                merged[ext_it.event_id] = ext_it
        items = sorted(merged.values(), key=lambda x: x.timestamp, reverse=True)
        return self._apply_filters(
            items,
            category=category,
            source=source,
            state_filter=state_filter,
            unread_only=False,
            since_seconds=since_seconds,
            search=search,
            lang=lang,
        )

    def query_notifications(
        self,
        *,
        category: str = "",
        source: str = "",
        severity: str = "",
        unread_only: bool = False,
        since_seconds: float = 0.0,
        search: str = "",
        lang: str = "ru",
    ) -> list[LiveHubFeedItem]:
        with self._lock:
            items = list(self._notifications)
        return self._apply_filters(
            items,
            category=category,
            source=source,
            state_filter=severity,
            unread_only=unread_only,
            since_seconds=since_seconds,
            search=search,
            lang=lang,
        )

    @staticmethod
    def _apply_filters(
        items: list[LiveHubFeedItem],
        *,
        category: str,
        source: str,
        state_filter: str,
        unread_only: bool,
        since_seconds: float,
        search: str,
        lang: str,
    ) -> list[LiveHubFeedItem]:
        cutoff = (time.time() - since_seconds) if since_seconds > 0 else 0.0
        needle = search.strip().lower()
        cat_clean = category.strip().lower()
        src_clean = source.strip().lower()
        st_clean = state_filter.strip().lower()
        out: list[LiveHubFeedItem] = []
        for it in items:
            if unread_only and it.read:
                continue
            if cutoff > 0 and it.timestamp > 0 and it.timestamp < cutoff:
                continue
            if cat_clean and cat_clean != "all" and it.category != cat_clean:
                continue
            if src_clean and src_clean != "all" and src_clean not in it.source.lower():
                continue
            if st_clean and st_clean != "all":
                if st_clean == "active" and it.state not in ACTIVE_ITEM_STATES:
                    continue
                elif st_clean == "completed" and it.state != "completed":
                    continue
                elif st_clean == "error" and it.severity != "error" and it.state != "error":
                    continue
                elif st_clean in ("info", "ok", "warn") and it.severity != st_clean:
                    continue
            if needle:
                hay = f"{it.localized_title(lang)} {it.localized_summary(lang)} {it.result_preview} {it.source} {it.category}".lower()
                if needle not in hay:
                    continue
            out.append(it)
        return out
