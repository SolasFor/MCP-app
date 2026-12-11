"""Factual AI-provider usage & quota telemetry with strict usage-vs-quota separation (LH-07).

Invariants:
- Reports token/cost ``usage`` or ``quota`` ONLY when an official API or verified turn response
  provides actual numbers.
- Strictly separates ``usage`` (consumed tokens / requests / cost) from ``quota`` (remaining limit).
- Never estimates consumer subscription limits from CLI binaries, local caches, or heuristics;
  unsupported sources are explicitly reported as ``unavailable`` with source & freshness metadata.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import ssl
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from app.core.redaction import SecretRedactor


def format_freshness(updated_at: float, *, now: float | None = None, lang: str = "ru") -> str:
    is_en = str(lang).lower().startswith("en")
    if updated_at <= 0:
        return "not queried" if is_en else "не запрашивалось"
    cur = now if now is not None else time.time()
    age_s = max(0, int(cur - updated_at))
    if age_s < 5:
        return "just now" if is_en else "только что"
    if age_s < 60:
        return f"{age_s}s ago" if is_en else f"{age_s} с назад"
    mins = age_s // 60
    if mins < 60:
        return f"{mins}m ago" if is_en else f"{mins} мин назад"
    hrs = mins // 60
    return f"{hrs}h ago" if is_en else f"{hrs} ч назад"


@dataclass(frozen=True)
class ProviderTelemetryEntry:
    provider_id: str
    display_name: str
    usage_status: str  # "available" | "unavailable"
    usage_summary: str
    quota_status: str  # "available" | "unavailable"
    quota_summary: str
    source: str
    updated_at: float = 0.0
    note: str = ""

    def to_dict(self, *, lang: str = "ru", now: float | None = None) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "display_name": self.display_name,
            "usage_status": self.usage_status,
            "usage_summary": self.usage_summary,
            "quota_status": self.quota_status,
            "quota_summary": self.quota_summary,
            "source": self.source,
            "updated_at": round(self.updated_at, 3) if self.updated_at > 0 else 0.0,
            "freshness": format_freshness(self.updated_at, now=now, lang=lang),
            "note": self.note,
        }


class ProviderTelemetryService:
    """Thread-safe aggregator for verified MCP Core, ACP turn usage, and opt-in Org Usage APIs."""

    def __init__(self, *, redactor: SecretRedactor | None = None) -> None:
        self._redactor = redactor or SecretRedactor()
        self._lock = threading.Lock()
        self._acp_usage_by_agent: dict[str, dict[str, Any]] = {}
        self._openai_org_cache: tuple[float, ProviderTelemetryEntry] | None = None

    def record_acp_turn_usage(
        self,
        agent_id: str,
        *,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        total_tokens: int | None = None,
        cost_usd: float | None = None,
    ) -> bool:
        """Record factual token/cost usage ONLY when an ACP provider turn explicitly returned numeric values."""
        clean_agent = str(agent_id or "").strip().lower()
        if not clean_agent:
            return False
        in_tok = int(input_tokens) if isinstance(input_tokens, int) and not isinstance(input_tokens, bool) and input_tokens >= 0 else None
        out_tok = int(output_tokens) if isinstance(output_tokens, int) and not isinstance(output_tokens, bool) and output_tokens >= 0 else None
        tot_tok = int(total_tokens) if isinstance(total_tokens, int) and not isinstance(total_tokens, bool) and total_tokens >= 0 else None
        if tot_tok is None and (in_tok is not None or out_tok is not None):
            tot_tok = (in_tok or 0) + (out_tok or 0)
        cost = float(cost_usd) if isinstance(cost_usd, (int, float)) and not isinstance(cost_usd, bool) and cost_usd >= 0 else None
        if tot_tok is None and cost is None:
            return False

        with self._lock:
            cur = self._acp_usage_by_agent.setdefault(
                clean_agent,
                {"turns": 0, "input_tokens": 0, "output_tokens": 0, "total_tokens": 0, "cost_usd": 0.0, "has_cost": False, "updated_at": 0.0},
            )
            cur["turns"] += 1
            if in_tok is not None:
                cur["input_tokens"] += in_tok
            if out_tok is not None:
                cur["output_tokens"] += out_tok
            if tot_tok is not None:
                cur["total_tokens"] += tot_tok
            if cost is not None:
                cur["cost_usd"] = round(float(cur["cost_usd"]) + cost, 6)
                cur["has_cost"] = True
            cur["updated_at"] = time.time()
        return True

    def probe_openai_org_usage(
        self,
        admin_api_key: str,
        *,
        opener: Any = None,
        timeout_s: float = 5.0,
    ) -> ProviderTelemetryEntry:
        """Opt-in read-only OpenAI Organization Completions Usage probe (requires explicit Org Admin Usage key)."""
        clean_key = (admin_api_key or "").strip()
        if not clean_key:
            return ProviderTelemetryEntry(
                provider_id="openai_api",
                display_name="OpenAI API (Org Usage)",
                usage_status="unavailable",
                usage_summary="unavailable",
                quota_status="unavailable",
                quota_summary="unavailable",
                source="OpenAI /v1/organization/usage/completions",
                note="Admin usage key not configured in SecretStore",
            )
        self._redactor.register(clean_key)
        now = time.time()
        with self._lock:
            if self._openai_org_cache is not None and (now - self._openai_org_cache[0]) < 120.0:
                return self._openai_org_cache[1]

        start_day = int(now) - 86400
        url = f"https://api.openai.com/v1/organization/usage/completions?start_time={start_day}&limit=1"
        req = Request(
            url,
            headers={
                "Authorization": f"Bearer {clean_key}",
                "Accept": "application/json",
                "User-Agent": "MCPApp-LiveHub/1.4.0 (Read-Only)",
            },
            method="GET",
        )
        try:
            if opener is not None:
                ctx_mgr = opener(req, timeout=timeout_s)
            else:
                try:
                    import truststore

                    ssl_ctx: ssl.SSLContext = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                except Exception:  # noqa: BLE001
                    ssl_ctx = ssl.create_default_context()
                ctx_mgr = urlopen(req, timeout=timeout_s, context=ssl_ctx)  # noqa: S310
            with ctx_mgr as resp:
                raw = json.loads(resp.read(65_536).decode("utf-8", errors="replace"))
            buckets = raw.get("data") if isinstance(raw, dict) else None
            in_sum = 0
            out_sum = 0
            if isinstance(buckets, list):
                for b in buckets:
                    for r in (b.get("results") or []) if isinstance(b, dict) else ():
                        if isinstance(r, dict):
                            in_sum += int(r.get("input_tokens") or 0)
                            out_sum += int(r.get("output_tokens") or 0)
            entry = ProviderTelemetryEntry(
                provider_id="openai_api",
                display_name="OpenAI API (24h Org)",
                usage_status="available",
                usage_summary=f"{in_sum + out_sum:,} tok (in {in_sum:,} / out {out_sum:,})",
                quota_status="unavailable",
                quota_summary="unavailable (billing tier quota not exposed by usage endpoint)",
                source="OpenAI /v1/organization/usage/completions",
                updated_at=now,
            )
        except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
            err = self._redactor.redact_text(str(exc) or type(exc).__name__)[:100]
            entry = ProviderTelemetryEntry(
                provider_id="openai_api",
                display_name="OpenAI API (24h Org)",
                usage_status="unavailable",
                usage_summary="unavailable",
                quota_status="unavailable",
                quota_summary="unavailable",
                source="OpenAI /v1/organization/usage/completions",
                updated_at=now,
                note=err,
            )
        with self._lock:
            self._openai_org_cache = (now, entry)
        return entry

    def collect_snapshot(
        self,
        *,
        mcp_requests_total: int | None = None,
        mcp_errors_total: int | None = None,
        mcp_updated_at: float = 0.0,
        lang: str = "ru",
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """Build truthful telemetry list across MCP Core and AI providers without guessing subscriptions."""
        is_en = str(lang).lower().startswith("en")
        unavail_lbl = "unavailable" if is_en else "недоступно"
        no_api_note = (
            "Consumer CLI / IDE session does not expose an official local usage or quota API"
            if is_en
            else "Локальная CLI/IDE-сессия не предоставляет официальный API расхода и квот подписки"
        )
        entries: list[ProviderTelemetryEntry] = []

        if mcp_requests_total is not None and mcp_requests_total >= 0:
            err_part = f" · err: {mcp_errors_total or 0}"
            usage_txt = (
                f"{mcp_requests_total} MCP calls{err_part}"
                if is_en
                else f"{mcp_requests_total} вызовов MCP{err_part}"
            )
            entries.append(
                ProviderTelemetryEntry(
                    provider_id="mcp_core",
                    display_name="MCP Core (Tool Calls)",
                    usage_status="available",
                    usage_summary=usage_txt,
                    quota_status="available",
                    quota_summary="local (unmetered)" if is_en else "локально (без лимита)",
                    source="MCP Core MetricsRegistry",
                    updated_at=mcp_updated_at or time.time(),
                )
            )
        else:
            entries.append(
                ProviderTelemetryEntry(
                    provider_id="mcp_core",
                    display_name="MCP Core (Tool Calls)",
                    usage_status="unavailable",
                    usage_summary=unavail_lbl,
                    quota_status="unavailable",
                    quota_summary=unavail_lbl,
                    source="MCP Core MetricsRegistry",
                    updated_at=0.0,
                    note="Server stopped" if is_en else "Сервер остановлен",
                )
            )

        with self._lock:
            acp_copy = {k: dict(v) for k, v in self._acp_usage_by_agent.items()}

        for pid, name in (
            ("opencode", "OpenCode / Codex"),
            ("antigravity", "Google Antigravity"),
            ("claude_code", "Claude Code"),
        ):
            rec = acp_copy.get(pid)
            if rec is not None and (int(rec.get("total_tokens") or 0) > 0 or bool(rec.get("has_cost"))):
                tok_txt = f"{int(rec['total_tokens']):,} tok"
                cost_txt = f" · ${float(rec['cost_usd']):.4f}" if rec.get("has_cost") else ""
                entries.append(
                    ProviderTelemetryEntry(
                        provider_id=pid,
                        display_name=name,
                        usage_status="available",
                        usage_summary=f"{tok_txt}{cost_txt} ({rec['turns']} turns)",
                        quota_status="unavailable",
                        quota_summary=unavail_lbl,
                        source="ACP turn metadata",
                        updated_at=float(rec.get("updated_at") or 0.0),
                        note=no_api_note,
                    )
                )
            else:
                entries.append(
                    ProviderTelemetryEntry(
                        provider_id=pid,
                        display_name=name,
                        usage_status="unavailable",
                        usage_summary=unavail_lbl,
                        quota_status="unavailable",
                        quota_summary=unavail_lbl,
                        source="Official CLI / ACP inspection",
                        updated_at=0.0,
                        note=no_api_note,
                    )
                )

        return [e.to_dict(lang=lang, now=now) for e in entries]
