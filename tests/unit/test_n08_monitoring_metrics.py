"""Unit regressions for N08 bounded MetricsRegistry and SystemMetricsSampler."""
from __future__ import annotations

import asyncio
import math
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

from backend.automation.monitoring import MetricsRegistry, SystemMetricsSampler
from backend.tool_permissions import make_metrics_middleware


class _FakeClock:
    def __init__(self, initial_mono: float = 1000.0, initial_wall: float = 1_700_000_000.0) -> None:
        self.mono = initial_mono
        self.wall = initial_wall

    def monotonic(self) -> float:
        return self.mono

    def time(self) -> float:
        return self.wall

    def advance(self, seconds: float) -> None:
        self.mono += seconds
        self.wall += seconds


class N08MonitoringMetricsUnitTests(unittest.TestCase):
    def test_counters_latency_avg_p95_rate_and_bucket_series(self) -> None:
        clk = _FakeClock(initial_mono=100.0, initial_wall=1_700_000_100.0)
        reg = MetricsRegistry(
            bucket_seconds=5,
            max_buckets=36,
            clock=clk.monotonic,
            wall_clock=clk.time,
        )

        # 20 samples in current 5s bucket: 1..19ms ok + 200ms error
        for i in range(1, 20):
            reg.record_call("server_info", float(i), error=False, client_id="client-1", known_tool=True)
        reg.record_call("server_info", 200.0, error=True, client_id="client-1", known_tool=True)
        # Non-tool MCP request
        reg.record_request("tools/list", 10.0, error=False, client_id="client-1")
        # Invalid/negative/non-finite durations clamp to 0.0 safely
        reg.record_request("ping", -5.0, error=False)
        reg.record_request("ping", math.nan, error=False)

        snap = reg.snapshot(series_buckets=12, include_tools=True)
        self.assertEqual(snap["total_requests"], 23)
        self.assertEqual(snap["tool_calls"], 20)
        self.assertEqual(snap["error_requests"], 1)
        self.assertEqual(snap["requests_last_60s"], 23)
        self.assertEqual(snap["errors_last_60s"], 1)
        self.assertEqual(snap["requests_per_minute"], 23.0)
        # Sorted 23 values: [0.0, 0.0, 1..19, 10.0, 200.0] -> sum=400.0
        self.assertEqual(snap["avg_latency_ms"], round(400.0 / 23.0, 2))
        # Nearest rank 0.95 * 23 = 21.85 -> ceil = 22 -> index 21 (19.0)
        self.assertEqual(snap["p95_latency_ms"], 19.0)
        self.assertEqual(len(snap["series"]), 12)
        self.assertEqual(snap["series"][-1]["requests"], 23)
        self.assertEqual(snap["series"][-1]["errors"], 1)

        # Advance 15 seconds (3 buckets) with no calls -> gap buckets zero-filled
        clk.advance(15.0)
        snap2 = reg.snapshot(series_buckets=12, include_tools=False)
        self.assertNotIn("tools", snap2)
        self.assertEqual(snap2["uptime_seconds"], 15)
        self.assertEqual([b["requests"] for b in snap2["series"][-4:]], [23, 0, 0, 0])
        self.assertEqual(snap2["requests_last_60s"], 23)

        # Advance another 60 seconds -> 60s sliding window clears cleanly
        clk.advance(60.0)
        snap3 = reg.snapshot(series_buckets=12, include_tools=False)
        self.assertEqual(snap3["requests_last_60s"], 0)
        self.assertEqual(snap3["requests_per_minute"], 0.0)
        self.assertEqual(snap3["total_requests"], 23)

    def test_bounds_under_cardinality_and_bucket_flood(self) -> None:
        clk = _FakeClock()
        reg = MetricsRegistry(
            max_tools=16,
            max_methods=8,
            max_clients=10,
            max_latency_samples=50,
            bucket_seconds=5,
            max_buckets=12,
            clock=clk.monotonic,
            wall_clock=clk.time,
        )

        for i in range(5000):
            reg.record_call(f"tool_{i}", float(i % 20), client_id=f"client_{i % 2000}", known_tool=True)
            reg.record_request(f"method/{i}", 1.0, client_id=f"client_{i % 2000}")
            if i % 10 == 0:
                clk.advance(5.0)

        snap = reg.snapshot(series_buckets=12, include_tools=True)
        self.assertEqual(snap["total_requests"], 10000)
        self.assertEqual(snap["tool_calls"], 5000)
        self.assertLessEqual(len(snap["tools"]), 18)  # max_tools + __overflow__/__unknown__
        self.assertIn("__overflow__", snap["tools"])
        self.assertLessEqual(len(reg._by_method), 10)  # max_methods + __other__/__invalid__
        self.assertLessEqual(len(reg._by_client), 10)
        self.assertLessEqual(len(reg._latencies_ms), 50)
        self.assertLessEqual(len(reg._buckets), 12)

    def test_secret_prompt_sanitization_and_client_eviction(self) -> None:
        clk = _FakeClock()
        reg = MetricsRegistry(active_client_window_s=60.0, clock=clk.monotonic, wall_clock=clk.time)

        reg.record_call(
            "SELECT * FROM secret_prompt token=super-secret-val",
            5.0,
            client_id="client alpha whitespace",
            known_tool=False,
        )
        reg.record_call("unlisted_weird_tool", 7.0, client_id="owner", known_tool=False)
        reg.record_call("server_info", 4.0, client_id="playground-ephemeral-abc1", known_tool=True)
        reg.record_call("server_info", 4.0, client_id="mcp-app-user", known_tool=True)
        reg.record_call("server_info", 4.0, client_id="real-oauth-client", known_tool=True)

        snap = reg.snapshot(include_tools=True)
        self.assertNotIn("SELECT * FROM secret_prompt", snap["tools"])
        self.assertNotIn("unlisted_weird_tool", snap["tools"])
        self.assertIn("__unknown__", snap["tools"])
        self.assertEqual(snap["tools"]["__unknown__"]["calls"], 2)

        active, last_ts = reg.active_clients_info()
        self.assertEqual(active, {"real-oauth-client"})
        self.assertIsNotNone(last_ts)

        # Filtering by authorized token client IDs & explicit eviction
        active_filtered, _ = reg.active_clients_info(valid_client_ids={"other-client"})
        self.assertEqual(active_filtered, set())
        reg.evict_client("real-oauth-client")
        active_after, _ = reg.active_clients_info()
        self.assertEqual(active_after, set())

        # Re-record and let window expire
        reg.record_call("server_info", 3.0, client_id="real-oauth-client", known_tool=True)
        clk.advance(61.0)
        active_expired, _ = reg.active_clients_info()
        self.assertEqual(active_expired, set())

    def test_concurrent_recording_and_snapshotting_thread_safety(self) -> None:
        reg = MetricsRegistry(max_tools=32, max_clients=32)
        errors: list[BaseException] = []

        def worker(tid: int) -> None:
            try:
                for i in range(150):
                    reg.record_call(
                        f"tool_{i % 6}",
                        float((i % 10) + 1),
                        error=(i % 15 == 0),
                        client_id=f"c-{tid}-{i % 4}",
                        known_tool=True,
                    )
                    if i % 20 == 0:
                        _ = reg.snapshot(series_buckets=12, include_tools=False)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(idx,)) for idx in range(6)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        self.assertEqual(errors, [])
        snap = reg.snapshot(series_buckets=12, include_tools=True)
        self.assertEqual(snap["total_requests"], 900)
        self.assertEqual(snap["error_requests"], 60)

    def test_system_sampler_rate_limiting_and_partial_unavailable_sources(self) -> None:
        clk = _FakeClock(initial_mono=50.0, initial_wall=1_700_000_050.0)
        calls = {"cpu": 0, "vm": 0, "disk": 0, "proc": 0}

        class _Proc:
            def memory_info(self):
                calls["proc"] += 1
                return SimpleNamespace(rss=128 * 1024 * 1024)

            def cpu_percent(self, interval=None):  # noqa: ANN001, ARG002
                return 8.0

        fake_ok = SimpleNamespace(
            cpu_percent=lambda interval=None: (calls.__setitem__("cpu", calls["cpu"] + 1) or 23.4),
            virtual_memory=lambda: (
                calls.__setitem__("vm", calls["vm"] + 1)
                or SimpleNamespace(
                    total=16 * 1024 * 1024 * 1024,
                    used=8 * 1024 * 1024 * 1024,
                    percent=50.0,
                )
            ),
            disk_usage=lambda _p: (
                calls.__setitem__("disk", calls["disk"] + 1)
                or SimpleNamespace(
                    free=100 * 1024**3,
                    total=500 * 1024**3,
                    percent=80.0,
                )
            ),
            cpu_count=lambda: 4,
            Process=lambda _pid: _Proc(),
        )

        sampler = SystemMetricsSampler(
            min_interval_s=1.0,
            psutil_mod=fake_ok,
            clock=clk.monotonic,
            wall_clock=clk.time,
        )
        # Constructor primes cpu_percent once; reset counter before sampling.
        calls["cpu"] = 0
        s1 = sampler.sample(disk_path=Path("C:\\"))
        s2 = sampler.sample(disk_path=Path("C:\\"))
        self.assertEqual(calls["cpu"], 1)
        self.assertEqual(s1["cpu_percent"], 23.4)
        self.assertEqual(s1["process_cpu_percent"], 2.0)  # 8.0 / 4 cores
        self.assertEqual(s1["process_ram_mb"], 128.0)
        self.assertTrue(all(s2["available"].values()))

        # Advance past min_interval_s and inject failures on cpu & disk only
        clk.advance(2.0)

        def _fail(*_a, **_kw):
            raise OSError("counter unavailable")

        fake_ok.cpu_percent = _fail
        fake_ok.disk_usage = _fail
        s3 = sampler.sample()
        self.assertIsNone(s3["cpu_percent"])
        self.assertIsNone(s3["disk_free_gb"])
        self.assertFalse(s3["available"]["cpu"])
        self.assertFalse(s3["available"]["disk"])
        self.assertTrue(s3["available"]["ram"])
        self.assertEqual(s3["ram_percent"], 50.0)

    def test_make_metrics_middleware_aggregates_valid_format_unregistered_tools(self) -> None:
        reg = MetricsRegistry()
        mw = make_metrics_middleware(reg)

        async def _run() -> None:
            async def _next_ok(_ctx):
                return {"isError": False}

            await mw(
                SimpleNamespace(method="tools/call", params={"name": "server_info"}),
                _next_ok,
            )
            await mw(
                SimpleNamespace(
                    method="tools/call",
                    params={"name": "synthetic.probe/v1:custom_tool"},
                ),
                _next_ok,
            )
            await mw(SimpleNamespace(method="tools/list", params={}), _next_ok)

        asyncio.run(_run())
        snap = reg.snapshot(include_tools=True)
        self.assertEqual(snap["total_requests"], 3)
        self.assertEqual(snap["tool_calls"], 2)
        self.assertEqual(snap["error_requests"], 1)
        self.assertNotIn("synthetic.probe/v1:custom_tool", snap["tools"])
        self.assertEqual(snap["tools"]["__unknown__"]["calls"], 1)
        self.assertEqual(snap["tools"]["__unknown__"]["errors"], 1)
        self.assertEqual(snap["tools"]["server_info"]["calls"], 1)
        self.assertEqual(snap["tools"]["server_info"]["errors"], 0)


if __name__ == "__main__":
    unittest.main()
