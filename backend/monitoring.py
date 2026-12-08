"""Runtime metrics registry, system telemetry snapshot, and redacted diagnostics export."""
from __future__ import annotations

import json
import math
import os
import re
import secrets
import sys
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import psutil

from app.core.redaction import SecretRedactor

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,80}$")
_SAFE_CLIENT_RE = re.compile(r"^[\x21-\x7E]{1,128}$")
_IGNORED_CLIENT_IDS = frozenset({"mcp-app-user", "owner"})

CHART_RANGES: dict[str, tuple[int, int, int]] = {
    # range_key -> (window_seconds, step_seconds, bucket_count)
    "3m": (180, 5, 36),
    "15m": (900, 15, 60),
    "1h": (3600, 60, 60),
    "6h": (21600, 300, 72),
}
_LATENCY_BIN_EDGES_MS: tuple[float, ...] = (
    1.0, 2.0, 4.0, 8.0, 12.0, 16.0, 24.0, 32.0,
    48.0, 64.0, 96.0, 128.0, 192.0, 256.0, 384.0, 512.0,
    768.0, 1024.0, 1536.0, 2048.0, 3072.0, 4096.0, 6144.0, 8192.0,
    12288.0, 16384.0, 24576.0, 32768.0, 45000.0, 60000.0, 120000.0,
)


def _hist_bin_index(ms: float) -> int:
    for idx, edge in enumerate(_LATENCY_BIN_EDGES_MS):
        if ms <= edge:
            return idx
    return len(_LATENCY_BIN_EDGES_MS)


def _percentile_95_from_hist(hist: list[int]) -> float:
    total = sum(hist)
    if total <= 0:
        return 0.0
    target = max(1, math.ceil(0.95 * total))
    cum = 0
    for idx, cnt in enumerate(hist):
        cum += cnt
        if cum >= target:
            if idx < len(_LATENCY_BIN_EDGES_MS):
                return round(_LATENCY_BIN_EDGES_MS[idx], 2)
            return round(_LATENCY_BIN_EDGES_MS[-1], 2)
    return 0.0


def _clamp_ms(value: object) -> float:
    try:
        num = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(num) or num < 0.0:
        return 0.0
    return num


def _percentile_95(sorted_vals: list[float]) -> float:
    if not sorted_vals:
        return 0.0
    idx = max(0, math.ceil(0.95 * len(sorted_vals)) - 1)
    return round(sorted_vals[idx], 2)


@dataclass
class _ToolStat:
    calls: int = 0
    errors: int = 0
    latencies_ms: deque[float] = field(default_factory=lambda: deque(maxlen=200))

    def to_dict(self) -> dict[str, Any]:
        vals = sorted(self.latencies_ms)
        avg = round(sum(vals) / len(vals), 2) if vals else 0.0
        p95 = _percentile_95(vals)
        return {
            "calls": self.calls,
            "errors": self.errors,
            "avg_ms": avg,
            "p95_ms": p95,
        }


@dataclass
class _TimeBucket:
    requests: int = 0
    errors: int = 0
    latency_sum_ms: float = 0.0
    hist: list[int] = field(default_factory=lambda: [0] * (len(_LATENCY_BIN_EDGES_MS) + 1))

    def record(self, ms: float, *, error: bool) -> None:
        self.requests += 1
        if error:
            self.errors += 1
        self.latency_sum_ms += ms
        self.hist[_hist_bin_index(ms)] += 1


@dataclass
class _ClientActivity:
    last_mono: float
    last_wall: float
    requests: int = 0
    errors: int = 0


class MetricsRegistry:
    """Thread-safe bounded MCP call counts, latency percentiles, time buckets, and client activity."""

    def __init__(
        self,
        *,
        max_tools: int = 128,
        max_methods: int = 32,
        max_clients: int = 128,
        max_latency_samples: int = 512,
        bucket_seconds: int = 5,
        max_buckets: int = 185,
        active_client_window_s: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self._lock = threading.Lock()
        self._clock = clock
        self._wall_clock = wall_clock
        self._max_tools = max(1, int(max_tools))
        self._max_methods = max(1, int(max_methods))
        self._max_clients = max(1, int(max_clients))
        self._bucket_seconds = max(1, int(bucket_seconds))
        self._max_buckets = max(1, int(max_buckets))
        self._minute_seconds = 60
        self._max_minute_buckets = 365
        self._active_client_window_s = max(1.0, float(active_client_window_s))

        self.instance_id = secrets.token_hex(6)
        self._pid = os.getpid()
        self._started_mono = float(clock())
        self._started_wall = float(wall_clock())
        self._total = 0
        self._tool_calls = 0
        self._errors = 0
        self._latencies_ms: deque[float] = deque(maxlen=max(16, int(max_latency_samples)))
        self._timed_latencies: deque[tuple[float, float]] = deque(maxlen=4096)
        self._by_tool: dict[str, _ToolStat] = {}
        self._by_method: dict[str, _ToolStat] = {}
        self._buckets: OrderedDict[int, _TimeBucket] = OrderedDict()
        self._minute_buckets: OrderedDict[int, _TimeBucket] = OrderedDict()
        self._by_client: OrderedDict[str, _ClientActivity] = OrderedDict()

    def _prune_buckets_locked(self, current_idx: int, current_min_idx: int | None = None) -> None:
        min_idx = current_idx - self._max_buckets + 1
        stale = [k for k in self._buckets if k < min_idx]
        for k in stale:
            self._buckets.pop(k, None)
        if current_min_idx is not None:
            min_m = current_min_idx - self._max_minute_buckets + 1
            stale_m = [k for k in self._minute_buckets if k < min_m]
            for k in stale_m:
                self._minute_buckets.pop(k, None)

    def _record_bucket_locked(self, mono_now: float, ms: float, *, error: bool) -> int:
        idx = int(mono_now // self._bucket_seconds)
        m_idx = int(mono_now // self._minute_seconds)
        self._prune_buckets_locked(idx, m_idx)
        bucket = self._buckets.get(idx)
        if bucket is None:
            bucket = _TimeBucket()
            self._buckets[idx] = bucket
        else:
            self._buckets.move_to_end(idx)
        bucket.record(ms, error=error)

        mbucket = self._minute_buckets.get(m_idx)
        if mbucket is None:
            mbucket = _TimeBucket()
            self._minute_buckets[m_idx] = mbucket
        else:
            self._minute_buckets.move_to_end(m_idx)
        mbucket.record(ms, error=error)
        self._timed_latencies.append((mono_now, ms))
        return idx

    def _record_client_locked(
        self, client_id: str, mono_now: float, wall_now: float, *, error: bool
    ) -> None:
        clean_cid = (client_id or "").strip()
        if (
            not clean_cid
            or clean_cid in _IGNORED_CLIENT_IDS
            or clean_cid.startswith("playground-ephemeral")
            or _SAFE_CLIENT_RE.fullmatch(clean_cid) is None
        ):
            return
        entry = self._by_client.get(clean_cid)
        if entry is None:
            entry = _ClientActivity(last_mono=mono_now, last_wall=wall_now)
            self._by_client[clean_cid] = entry
        else:
            self._by_client.move_to_end(clean_cid)
        entry.last_mono = mono_now
        entry.last_wall = wall_now
        entry.requests += 1
        if error:
            entry.errors += 1
        while len(self._by_client) > self._max_clients:
            self._by_client.popitem(last=False)

    def _record_method_locked(self, method: str, ms: float, *, error: bool) -> None:
        clean = (method or "unknown").strip()
        if _SAFE_IDENT_RE.fullmatch(clean) is None:
            mkey = "__invalid__"
        elif clean not in self._by_method and len(self._by_method) >= self._max_methods:
            mkey = "__other__"
        else:
            mkey = clean
        mst = self._by_method.setdefault(mkey, _ToolStat())
        mst.calls += 1
        if error:
            mst.errors += 1
        mst.latencies_ms.append(ms)

    def record_call(
        self,
        tool_name: str,
        duration_ms: float,
        *,
        error: bool = False,
        client_id: str = "",
        known_tool: bool | None = None,
    ) -> None:
        clean = (tool_name or "unknown").strip()
        if known_tool is False or _SAFE_IDENT_RE.fullmatch(clean) is None:
            tkey = "__unknown__"
        elif clean not in self._by_tool and len(self._by_tool) >= self._max_tools:
            tkey = "__overflow__"
        else:
            tkey = clean
        ms = _clamp_ms(duration_ms)
        with self._lock:
            mono_now = float(self._clock())
            wall_now = float(self._wall_clock())
            self._total += 1
            self._tool_calls += 1
            if error:
                self._errors += 1
            self._latencies_ms.append(ms)
            if tkey not in self._by_tool and len(self._by_tool) >= self._max_tools + 2:
                tkey = "__overflow__"
            st = self._by_tool.setdefault(tkey, _ToolStat())
            st.calls += 1
            if error:
                st.errors += 1
            st.latencies_ms.append(ms)
            self._record_method_locked("tools/call", ms, error=error)
            self._record_bucket_locked(mono_now, ms, error=error)
            if client_id:
                self._record_client_locked(client_id, mono_now, wall_now, error=error)

    def record_request(
        self,
        method: str,
        duration_ms: float,
        *,
        error: bool = False,
        client_id: str = "",
    ) -> None:
        ms = _clamp_ms(duration_ms)
        with self._lock:
            mono_now = float(self._clock())
            wall_now = float(self._wall_clock())
            self._total += 1
            if error:
                self._errors += 1
            self._latencies_ms.append(ms)
            self._record_method_locked(method, ms, error=error)
            self._record_bucket_locked(mono_now, ms, error=error)
            if client_id:
                self._record_client_locked(client_id, mono_now, wall_now, error=error)

    def evict_client(self, client_id: str) -> None:
        clean = (client_id or "").strip()
        if not clean:
            return
        with self._lock:
            self._by_client.pop(clean, None)

    def clear_clients(self) -> None:
        with self._lock:
            self._by_client.clear()

    def active_clients_info(
        self, *, valid_client_ids: set[str] | None = None
    ) -> tuple[set[str], float | None]:
        with self._lock:
            mono_now = float(self._clock())
            cutoff = mono_now - self._active_client_window_s
            active: set[str] = set()
            latest_wall: float | None = None
            for cid, stat in self._by_client.items():
                if valid_client_ids is not None and cid not in valid_client_ids:
                    continue
                if latest_wall is None or stat.last_wall > latest_wall:
                    latest_wall = stat.last_wall
                if stat.last_mono >= cutoff:
                    active.add(cid)
            return active, latest_wall

    def snapshot(
        self,
        *,
        series_buckets: int | None = None,
        range_key: str = "3m",
        include_tools: bool = True,
    ) -> dict[str, Any]:
        clean_range = str(range_key or "3m").strip().lower()
        if clean_range not in CHART_RANGES:
            clean_range = "3m"

        with self._lock:
            mono_now = float(self._clock())
            wall_now = float(self._wall_clock())
            current_idx = int(mono_now // self._bucket_seconds)
            current_min_idx = int(mono_now // self._minute_seconds)
            self._prune_buckets_locked(current_idx, current_min_idx)

            vals = sorted(self._latencies_ms)
            avg_ms = round(sum(vals) / len(vals), 2) if vals else 0.0
            p95_ms = _percentile_95(vals)

            window_buckets = max(1, 60 // self._bucket_seconds)
            win_start = current_idx - window_buckets + 1
            req_60 = 0
            err_60 = 0
            for idx in range(win_start, current_idx + 1):
                b = self._buckets.get(idx)
                if b is not None:
                    req_60 += b.requests
                    err_60 += b.errors
            window_secs = window_buckets * self._bucket_seconds
            rpm = round(req_60 * (60.0 / float(window_secs)), 2)

            if series_buckets is not None and clean_range == "3m":
                step_secs = self._bucket_seconds
                count = max(1, min(int(series_buckets), self._max_buckets))
                range_window_secs = step_secs * count
            else:
                range_window_secs, step_secs, count = CHART_RANGES[clean_range]

            series: list[dict[str, Any]] = []
            merged_hist = [0] * (len(_LATENCY_BIN_EDGES_MS) + 1)
            win_reqs = 0
            win_errs = 0
            win_lat_sum = 0.0

            cur_step_idx = int(mono_now // step_secs)
            start_step_idx = cur_step_idx - count + 1
            # Earliest timestamp still covered by raw _timed_latencies buffer
            win_start_mono = float(start_step_idx * step_secs)
            raw_samples = [ms for tm, ms in self._timed_latencies if tm >= win_start_mono]
            earliest_raw_mono = self._timed_latencies[0][0] if self._timed_latencies else float("inf")
            maxlen = self._timed_latencies.maxlen
            raw_covers_window = (maxlen is None or len(self._timed_latencies) < maxlen) or (earliest_raw_mono <= win_start_mono)

            for step_i in range(start_step_idx, cur_step_idx + 1):
                b_start_mono = float(step_i * step_secs)
                b_end_mono = float((step_i + 1) * step_secs)
                ts = int(wall_now - max(0.0, mono_now - b_start_mono))
                collected = b_end_mono > self._started_mono

                b_reqs = 0
                b_errs = 0
                b_lat_sum = 0.0
                if step_secs % self._minute_seconds == 0:
                    factor = step_secs // self._minute_seconds
                    for sub in range(step_i * factor, (step_i + 1) * factor):
                        sb = self._minute_buckets.get(sub)
                        if sb is not None:
                            b_reqs += sb.requests
                            b_errs += sb.errors
                            b_lat_sum += sb.latency_sum_ms
                            for h_i, h_c in enumerate(sb.hist):
                                merged_hist[h_i] += h_c
                else:
                    factor = max(1, step_secs // self._bucket_seconds)
                    for sub in range(step_i * factor, (step_i + 1) * factor):
                        sb = self._buckets.get(sub)
                        if sb is not None:
                            b_reqs += sb.requests
                            b_errs += sb.errors
                            b_lat_sum += sb.latency_sum_ms
                            for h_i, h_c in enumerate(sb.hist):
                                merged_hist[h_i] += h_c

                win_reqs += b_reqs
                win_errs += b_errs
                win_lat_sum += b_lat_sum
                b_avg = round(b_lat_sum / b_reqs, 2) if b_reqs else 0.0
                series.append(
                    {
                        "ts": ts,
                        "requests": b_reqs,
                        "errors": b_errs,
                        "avg_ms": b_avg,
                        "collected": collected,
                    }
                )

            if win_reqs <= 0:
                win_p95 = 0.0
            elif raw_covers_window and len(raw_samples) >= win_reqs:
                win_p95 = _percentile_95(sorted(raw_samples))
            else:
                win_p95 = _percentile_95_from_hist(merged_hist)

            uptime_s = max(0, int(mono_now - self._started_mono))
            collected_buckets = sum(1 for item in series if item["collected"])
            coverage_ratio = round(collected_buckets / float(len(series)), 3) if series else 0.0

            clients_list = [
                {
                    "client_id": cid,
                    "requests": st.requests,
                    "errors": st.errors,
                    "last_seen_at": st.last_wall,
                }
                for cid, st in reversed(self._by_client.items())
            ]

            out: dict[str, Any] = {
                "instance_id": self.instance_id,
                "pid": self._pid,
                "started_at": self._started_wall,
                "uptime_seconds": uptime_s,
                "total_requests": self._total,
                "tool_calls": self._tool_calls,
                "error_requests": self._errors,
                "requests_last_60s": req_60,
                "errors_last_60s": err_60,
                "requests_per_minute": rpm,
                "avg_latency_ms": avg_ms,
                "p95_latency_ms": p95_ms,
                "range": clean_range,
                "window_seconds": range_window_secs,
                "bucket_seconds": step_secs,
                "window_requests": win_reqs,
                "window_errors": win_errs,
                "window_p95_latency_ms": win_p95,
                "coverage_ratio": coverage_ratio,
                "series": series,
                "clients": clients_list,
            }
            if include_tools:
                out["tools"] = {k: v.to_dict() for k, v in sorted(self._by_tool.items())}
            return out


class SystemMetricsSampler:
    """Thread-safe, rate-limited host and current-process resource sampler."""

    def __init__(
        self,
        *,
        min_interval_s: float = 1.0,
        psutil_mod: Any = psutil,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self._lock = threading.Lock()
        self._min_interval_s = max(0.0, float(min_interval_s))
        self._psutil = psutil_mod
        self._clock = clock
        self._wall_clock = wall_clock
        self._last_mono = float("-inf")
        self._last_sample: dict[str, Any] | None = None
        self._proc: Any = None
        try:
            self._psutil.cpu_percent(interval=None)
        except Exception:  # noqa: BLE001
            pass
        try:
            self._proc = self._psutil.Process(os.getpid())
            self._proc.cpu_percent(interval=None)
        except Exception:  # noqa: BLE001
            self._proc = None

    def sample(self, *, disk_path: Path | str | None = None) -> dict[str, Any]:
        with self._lock:
            mono_now = float(self._clock())
            if self._last_sample is not None and (mono_now - self._last_mono) < self._min_interval_s:
                cached = dict(self._last_sample)
                cached["available"] = dict(self._last_sample["available"])
                return cached

            cpu_percent: float | None = None
            avail_cpu = False
            try:
                raw_cpu = float(self._psutil.cpu_percent(interval=None))
                if math.isfinite(raw_cpu):
                    cpu_percent = round(max(0.0, raw_cpu), 1)
                    avail_cpu = True
            except Exception:  # noqa: BLE001
                cpu_percent = None
                avail_cpu = False

            ram_total_mb: float | None = None
            ram_used_mb: float | None = None
            ram_percent: float | None = None
            avail_ram = False
            try:
                vm = self._psutil.virtual_memory()
                ram_total_mb = round(float(vm.total) / (1024 * 1024), 1)
                ram_used_mb = round(float(vm.used) / (1024 * 1024), 1)
                ram_percent = round(float(vm.percent), 1)
                avail_ram = True
            except Exception:  # noqa: BLE001
                ram_total_mb = ram_used_mb = ram_percent = None
                avail_ram = False

            disk_free_gb: float | None = None
            disk_total_gb: float | None = None
            disk_percent: float | None = None
            avail_disk = False
            default_anchor = Path.home().anchor or ("C:\\" if sys.platform == "win32" else "/")
            target = str(disk_path) if disk_path else default_anchor
            try:
                anchor = Path(target).resolve().anchor or target
            except OSError:
                anchor = target
            try:
                disk = self._psutil.disk_usage(anchor)
                disk_free_gb = round(float(disk.free) / (1024**3), 2)
                disk_total_gb = round(float(disk.total) / (1024**3), 2)
                disk_percent = round(float(disk.percent), 1)
                avail_disk = True
            except Exception:  # noqa: BLE001
                disk_free_gb = disk_total_gb = disk_percent = None
                avail_disk = False

            proc_cpu_percent: float | None = None
            proc_ram_mb: float | None = None
            avail_proc = False
            try:
                if self._proc is None:
                    self._proc = self._psutil.Process(os.getpid())
                    self._proc.cpu_percent(interval=None)
                mem = self._proc.memory_info()
                proc_ram_mb = round(float(mem.rss) / (1024 * 1024), 1)
                raw_pcpu = float(self._proc.cpu_percent(interval=None))
                cpu_cnt = max(1, int(self._psutil.cpu_count() or 1))
                if math.isfinite(raw_pcpu):
                    proc_cpu_percent = round(min(100.0, max(0.0, raw_pcpu / cpu_cnt)), 1)
                avail_proc = True
            except Exception:  # noqa: BLE001
                proc_cpu_percent = proc_ram_mb = None
                avail_proc = False

            result: dict[str, Any] = {
                "cpu_percent": cpu_percent,
                "ram_total_mb": ram_total_mb,
                "ram_used_mb": ram_used_mb,
                "ram_percent": ram_percent,
                "disk_free_gb": disk_free_gb,
                "disk_total_gb": disk_total_gb,
                "disk_percent": disk_percent,
                "process_cpu_percent": proc_cpu_percent,
                "process_ram_mb": proc_ram_mb,
                "pid": os.getpid(),
                "timestamp": float(self._wall_clock()),
                "available": {
                    "cpu": avail_cpu,
                    "ram": avail_ram,
                    "disk": avail_disk,
                    "process": avail_proc,
                },
            }
            self._last_mono = mono_now
            self._last_sample = {**result, "available": dict(result["available"])}
            return result


_DEFAULT_SAMPLER = SystemMetricsSampler(min_interval_s=0.5)


def collect_system_snapshot(
    metrics: MetricsRegistry,
    *,
    clients: list[dict[str, Any]] | None = None,
    tunnel_status: dict[str, Any] | None = None,
    gateway_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble live host CPU/RAM/disk, MCP request telemetry, clients, tunnel & gateway health."""
    sys_sample = _DEFAULT_SAMPLER.sample()
    return {
        "timestamp": sys_sample["timestamp"],
        "system": {
            "cpu_percent": sys_sample["cpu_percent"],
            "ram_total_mb": sys_sample["ram_total_mb"],
            "ram_used_mb": sys_sample["ram_used_mb"],
            "ram_percent": sys_sample["ram_percent"],
            "disk_free_gb": sys_sample["disk_free_gb"],
            "disk_percent": sys_sample["disk_percent"],
            "available": sys_sample["available"],
        },
        "mcp_metrics": metrics.snapshot(),
        "clients": list(clients or []),
        "tunnel": dict(tunnel_status or {}),
        "gateway": dict(gateway_status or {}),
    }


def export_redacted_diagnostics(
    snapshot: dict[str, Any],
    *,
    audit_lines: list[str] | None = None,
    redactor: SecretRedactor | None = None,
) -> str:
    """Serialize monitoring + audit diagnostic bundle with all registered secrets redacted."""
    red = redactor or SecretRedactor()
    payload = {
        "schema_version": 1,
        "exported_at": time.time(),
        "snapshot": snapshot,
        "recent_audit": [red.redact_text(line) for line in (audit_lines or [])[-200:]],
    }
    return red.redact_text(json.dumps(payload, indent=2, ensure_ascii=False))


def filter_audit_entries(
    entries: list[str],
    *,
    query: str = "",
    level: str = "",
    limit: int = 200,
) -> list[str]:
    """Filter audit log lines case-insensitively by query and level, returning the newest tail."""
    q = (query or "").strip().lower()
    lvl = (level or "").strip().lower()
    cap = max(1, int(limit))
    matched: list[str] = []
    for line in entries:
        low = line.lower()
        if lvl and f"[{lvl}]" not in low and lvl not in low:
            continue
        if q and q not in low:
            continue
        matched.append(line)
    return matched[-cap:]


def prune_audit_file(path: Path, *, max_lines: int = 5000) -> int:
    """Atomically trim an audit file to at most `max_lines` newest lines; returns removed count."""
    from app.core.atomic_io import atomic_write_text

    target = Path(path)
    if not target.is_file():
        return 0
    keep = max(1, int(max_lines))
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    if len(lines) <= keep:
        return 0
    removed = len(lines) - keep
    trimmed = "\n".join(lines[-keep:]) + "\n"
    atomic_write_text(target, trimmed, restrict_acl=True)
    return removed
