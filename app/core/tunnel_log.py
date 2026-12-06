"""Interpret tunnel log lines, distinguishing canceled SSE/HTTP requests from outages.

The original cloudflared ERROR lines are always retained. `classify_tunnel_error`
is preserved for existing callers; `classify_tunnel_event` provides richer
classification (SSE cancel, origin unreachable, network error, rate limit).
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any

_SECURITY_OR_HARD_MARKERS = (
    "tls",
    "x509",
    "certificate",
    "unauthorized",
    "invalid tunnel secret",
    "token is invalid",
    "token has expired",
    "authentication",
)


# cloudflared emits one ingress diagnostic followed by a wrapper for the same EOF.
# Match only this specific pair; do not aggregate origin errors by category.
_ORIGIN_EOF_INGRESS = re.compile(
    r'^(\S+) ERR error="(Unable to reach the origin service\.[^"]*: EOF)" '
    r'connIndex=\d+ event=\d+ ingressRule=\d+ originService=\S+$'
)
_ORIGIN_EOF_WRAPPER = re.compile(
    r'^(\S+) ERR failed to serve incoming request error="failed to proxy HTTP: '
    r'(Unable to reach the origin service\.[^"]*: EOF)"$'
)


@dataclass(frozen=True)
class TunnelLogEvent:
    """Structured classification of a tunnel log line."""

    category: str  # sse_canceled | origin_unreachable | network_error | rate_limited | provision_failed | dns_resolver_timeout | client_disconnected | edge_connection_closed | deadline_exceeded
    severity: str  # info | warning | error
    is_transient: bool
    detail: str


@dataclass(frozen=True)
class DisplayDecision:
    """Display-level filtering decision; original line always persists to tunnel.log."""

    persist_level: str
    display_line: str | None
    suppress_raw: bool


def _has_hard_security_marker(text: str) -> bool:
    return any(marker in text for marker in _SECURITY_OR_HARD_MARKERS)


def classify_tunnel_error(line: str) -> str | None:
    text = line.lower()
    if "context canceled" in text and ("error=" in text or "failed to serve incoming request" in text):
        return "request_canceled"
    if any(
        fragment in text
        for fragment in (
            "unable to reach the origin service",
            "failed to connect to origin",
            "connection refused",
            "no route to host",
        )
    ) and any(
        origin in text
        for origin in (
            "originservice=",
            "127.0.0.1",
            "localhost",
            "origin service",
            "failed to proxy",
        )
    ):
        return "origin_unreachable"
    return None


def classify_tunnel_event(line: str) -> TunnelLogEvent | None:
    legacy = classify_tunnel_error(line)
    # A mixed diagnostic with a hard security marker is not routine cancellation noise.
    if legacy == "request_canceled" and _has_hard_security_marker(line.lower()):
        return None
    if legacy == "request_canceled":
        return TunnelLogEvent(
            category="sse_canceled",
            severity="info",
            is_transient=True,
            detail="Отменён отдельный HTTP/SSE-запрос клиента",
        )
    if legacy == "origin_unreachable":
        return TunnelLogEvent(
            category="origin_unreachable",
            severity="error",
            is_transient=False,
            detail="Локальный MCP-сервер недоступен для туннеля",
        )

    text = line.lower()
    if "429" in text and ("too many requests" in text or "rate limit" in text):
        return TunnelLogEvent(
            category="rate_limited",
            severity="warning",
            is_transient=True,
            detail="Ограничение частоты запросов провайдера туннеля",
        )
    if any(
        marker in text
        for marker in (
            "failed to request quick tunnel",
            "quick tunnel provisioning failed",
            "failed to unmarshal quick tunnel",
            "failed to read quick-tunnel response",
        )
    ):
        return TunnelLogEvent(
            category="provision_failed",
            severity="error",
            is_transient=False,
            detail="Не удалось получить временный адрес туннеля",
        )
    if not _has_hard_security_marker(text):
        if (
            "failed to initialize dns local resolver" in text
            or "failed to refresh dns local resolver" in text
            or ("lookup " in text and "argotunnel.com" in text and "i/o timeout" in text)
        ):
            return TunnelLogEvent(
                category="dns_resolver_timeout",
                severity="info",
                is_transient=True,
                detail="Временный таймаут локального DNS-резолвера cloudflared",
            )
        if "client disconnected" in text:
            return TunnelLogEvent(
                category="client_disconnected",
                severity="info",
                is_transient=True,
                detail="Клиент закрыл соединение",
            )
        if "connection with edge closed" in text:
            return TunnelLogEvent(
                category="edge_connection_closed",
                severity="warning",
                is_transient=True,
                detail="Закрыто одно соединение с Cloudflare Edge (cloudflared переподключается)",
            )
        if "context deadline exceeded" in text:
            return TunnelLogEvent(
                category="deadline_exceeded",
                severity="warning",
                is_transient=True,
                detail="Превышен таймаут запроса через туннель (context deadline exceeded)",
            )
    if any(
        marker in text
        for marker in (
            "failed to dial to edge",
            "unregistering tunnel",
            "tls handshake timeout",
            "no such host",
            "network is unreachable",
            "connection reset by peer",
            "served tunnel error",
        )
    ):
        return TunnelLogEvent(
            category="network_error",
            severity="error",
            is_transient=True,
            detail="Сетевая ошибка связи туннеля с внешним edge",
        )
    return None


class TunnelLogDisplayFilter:
    """Rate-limit noisy transient cloudflared messages in the main GUI terminal without hiding real errors."""

    def __init__(self, *, window_seconds: float = 60.0, max_categories: int = 32) -> None:
        self.window_seconds = max(5.0, float(window_seconds))
        self.max_categories = max(4, int(max_categories))
        # category -> [window_start_monotonic, suppressed_count, emitted_in_window]
        self._buckets: dict[str, list[Any]] = {}
        self._healthy_dns_seen = False
        self._health: bool | None = None
        self._pending_origin_eof: tuple[str, str, float] | None = None

    def reset(self) -> None:
        self._buckets.clear()
        self._healthy_dns_seen = False
        self._health = None
        self._pending_origin_eof = None

    def observe_health(self, healthy: bool) -> None:
        # Rearm only on an actual state transition, not each polling tick.
        if self._health != healthy:
            self._health = healthy
            self._healthy_dns_seen = False
            self._pending_origin_eof = None
            self._buckets.pop("dns:down", None)

    def _evict_if_full(self, now: float) -> None:
        if len(self._buckets) < self.max_categories:
            return
        expired = [k for k, v in self._buckets.items() if now - float(v[0]) >= self.window_seconds]
        for k in expired:
            self._buckets.pop(k, None)
        if len(self._buckets) >= self.max_categories:
            oldest = min(self._buckets, key=lambda k: float(self._buckets[k][0]))
            self._buckets.pop(oldest, None)

    def _record_window(self, key: str, now: float) -> tuple[bool, int]:
        """Return (should_emit_now, count_since_last_emit)."""
        bucket = self._buckets.get(key)
        if bucket is None:
            self._evict_if_full(now)
            self._buckets[key] = [now, 0, True]
            return True, 1
        start, suppressed, _ = bucket
        if now - start >= self.window_seconds:
            total = suppressed + 1
            self._buckets[key] = [now, 0, True]
            return True, total
        bucket[1] = suppressed + 1
        return False, 0

    def process(
        self,
        line: str,
        *,
        tunnel_healthy: bool,
        now: float | None = None,
    ) -> DisplayDecision:
        from app.core.logging_manager import infer_level

        ts = time.monotonic() if now is None else float(now)
        self.observe_health(tunnel_healthy)
        event = classify_tunnel_event(line)
        previous_eof = self._pending_origin_eof
        self._pending_origin_eof = None
        if event is not None and event.category == "origin_unreachable" and not _has_hard_security_marker(line.lower()):
            ingress = _ORIGIN_EOF_INGRESS.fullmatch(line)
            wrapper = _ORIGIN_EOF_WRAPPER.fullmatch(line)
            if ingress is not None:
                self._pending_origin_eof = (ingress.group(1), ingress.group(2), ts)
            elif wrapper is not None and previous_eof is not None:
                stamp, detail, seen_at = previous_eof
                if wrapper.groups() == (stamp, detail) and 0 <= ts - seen_at <= 1.0:
                    return DisplayDecision(persist_level="ERROR", display_line=None, suppress_raw=True)
        if event is None or event.category in ("origin_unreachable", "provision_failed", "rate_limited", "network_error"):
            return DisplayDecision(
                persist_level=infer_level(line),
                display_line=line,
                suppress_raw=False,
            )

        if event.category == "dns_resolver_timeout":
            if tunnel_healthy:
                should_emit = not self._healthy_dns_seen
                self._healthy_dns_seen = True
                msg = "ℹ cloudflared: локальный DNS-таймаут (туннель работает штатно)"
                return DisplayDecision(persist_level="INFO", display_line=msg if should_emit else None, suppress_raw=True)
            should_emit, count = self._record_window("dns:down", ts)
            msg = (
                f"⚠ cloudflared: DNS-таймаут при нестабильном туннеле (повторы: {count})"
                if count > 1
                else "⚠ cloudflared: таймаут локального DNS-резолвера"
            )
            return DisplayDecision(persist_level="WARNING", display_line=msg if should_emit else None, suppress_raw=True)

        if event.category in ("sse_canceled", "client_disconnected"):
            should_emit, count = self._record_window(event.category, ts)
            suffix = f" (×{count})" if count > 1 else ""
            return DisplayDecision(
                persist_level="INFO",
                display_line=f"ℹ cloudflared: {event.detail}{suffix}" if should_emit else None,
                suppress_raw=True,
            )

        if event.category == "edge_connection_closed":
            should_emit, count = self._record_window(event.category, ts)
            suffix = f" (повторы: {count})" if count > 1 else ""
            return DisplayDecision(
                persist_level="WARNING",
                display_line=f"⚠ cloudflared: {event.detail}{suffix}" if should_emit else None,
                suppress_raw=True,
            )

        if event.category == "deadline_exceeded":
            key = f"deadline:{'ok' if tunnel_healthy else 'down'}"
            should_emit, count = self._record_window(key, ts)
            state_note = "туннель активен" if tunnel_healthy else "возможна потеря связи"
            suffix = f" (×{count})" if count > 1 else ""
            return DisplayDecision(
                persist_level="WARNING",
                display_line=f"⚠ cloudflared: {event.detail} ({state_note}){suffix}" if should_emit else None,
                suppress_raw=True,
            )

        return DisplayDecision(persist_level=infer_level(line), display_line=line, suppress_raw=False)
