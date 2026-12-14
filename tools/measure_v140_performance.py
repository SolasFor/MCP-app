"""Empirical v1.4.0 performance, 60s live-SSE idle, toggle-cycle, burst, backend-stop, and shutdown benchmark."""
from __future__ import annotations

import asyncio
import gc
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from typing import Any
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import psutil  # noqa: E402
from PyQt6.QtCore import QObject, QTimer  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402
import uvicorn  # noqa: E402

from app.config import Settings  # noqa: E402
from app.core.admin_client import LocalAdminClient  # noqa: E402
from app.core.logging_manager import LogConfig, configure_logging  # noqa: E402
from app.core.service_manager import ServiceManager  # noqa: E402
from app.ui.dynamic_island import global_active_stream_worker_count  # noqa: E402
from app.ui.main_window import MainWindow  # noqa: E402
from backend.activity_bus import ActivityEventBus  # noqa: E402
from backend.admin_api import build_admin_app  # noqa: E402
from backend.agent_adapters import describe_agent_integrations, parse_agent_hook_payload  # noqa: E402


class _LiveLoopbackSseServer:
    """Real Uvicorn/Starlette loopback Admin SSE server running in a dedicated thread."""

    def __init__(self, bus: ActivityEventBus, token: str, hook_token: str) -> None:
        app = build_admin_app(
            admin_tokens={
                token: frozenset({"admin:read", "admin:write"}),
                hook_token: frozenset({"activity:hook"}),
            },
            activity_snapshot_fn=bus.snapshot,
            activity_subscribe_fn=bus.subscribe,
            activity_subscribe_with_snapshot_fn=bus.subscribe_with_snapshot,
            activity_resync_fn=bus.resync_subscriber,
            activity_agents_fn=describe_agent_integrations,
            activity_agent_hook_fn=lambda b: {
                "accepted": True,
                "event": bus.publish(**{k: v for k, v in parse_agent_hook_payload(b).items() if k != "updated_at"}).to_dict(),
            },
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        self._sock = sock
        self.port = int(sock.getsockname()[1])
        cfg = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error", lifespan="off")
        self.server = uvicorn.Server(cfg)
        self.server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        self._thread = threading.Thread(target=self._run, name="bench-uvicorn-sse", daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 5.0
        while not self.server.started and time.monotonic() < deadline:
            time.sleep(0.02)

    def _run(self) -> None:
        asyncio.run(self.server.serve(sockets=[self._sock]))

    def stop(self) -> None:
        self.server.should_exit = True
        self._thread.join(timeout=4.0)
        try:
            self._sock.close()
        except OSError:
            pass


def _pump(app: QApplication, duration_s: float, *, sleep_s: float = 0.025) -> tuple[int, float, float]:
    latencies_ms: list[float] = []
    end = time.perf_counter() + duration_s
    while time.perf_counter() < end:
        t0 = time.perf_counter()
        app.processEvents()
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        time.sleep(sleep_s)
    latencies_ms.sort()
    mean_ms = sum(latencies_ms) / max(1, len(latencies_ms))
    p95_ms = latencies_ms[min(len(latencies_ms) - 1, int(len(latencies_ms) * 0.95))] if latencies_ms else 0.0
    return len(latencies_ms), round(mean_ms, 3), round(p95_ms, 3)


def _describe_active_qtimers(root_obj: QObject) -> list[dict[str, Any]]:
    details: list[dict[str, Any]] = []
    for t in root_obj.findChildren(QTimer):
        if t.isActive():
            chain: list[str] = []
            cur = t.parent()
            while cur is not None:
                name = cur.objectName()
                chain.append(f"{type(cur).__name__}({name})" if name else type(cur).__name__)
                cur = cur.parent()
            details.append(
                {
                    "interval_ms": t.interval(),
                    "single_shot": t.isSingleShot(),
                    "belongs_to_dynamic_island": any("DynamicIsland" in c for c in chain),
                    "owner_chain": " -> ".join(chain),
                }
            )
    return details


def main() -> int:
    proc = psutil.Process(os.getpid())
    ncpu = max(1, psutil.cpu_count(logical=True) or 1)
    app = QApplication([])

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        with patch.dict(
            os.environ,
            {
                "APPDATA": str(base / "appdata"),
                "LOCALAPPDATA": str(base / "localappdata"),
            },
            clear=False,
        ):
            configure_logging(base_dir=base / "logs", config=LogConfig(enabled=False, level="WARNING"))

            bus = ActivityEventBus()
            live_sse = _LiveLoopbackSseServer(bus, token="bench-admin-tok", hook_token="bench-hook-tok")
            live_client = LocalAdminClient(
                port=live_sse.port,
                token="bench-admin-tok",
                hook_token="bench-hook-tok",
            )
            backend_live = True

            try:
                # 1. Baseline with Dynamic Island disabled
                settings = Settings(
                    island_enabled=False,
                    island_style="notch",
                    island_neon_level="soft",
                    island_animations_enabled=True,
                )
                settings.save()
                mgr = ServiceManager(settings)
                win = MainWindow(mgr, settings, tray_available=True)
                # Point Dynamic Island at the real live loopback Uvicorn SSE server
                win.dynamic_island._admin_client_provider = lambda: live_client if backend_live else None
                win.dynamic_island._backend_running_checker = lambda: backend_live
                win.show()
                _pump(app, 0.5)
                gc.collect()

                cpu_t0 = proc.cpu_times()
                wall_t0 = time.perf_counter()
                _pump(app, 2.0, sleep_s=0.05)
                cpu_t1 = proc.cpu_times()
                wall_disabled = time.perf_counter() - wall_t0
                cpu_disabled_single_core_pct = round(
                    (((cpu_t1.user - cpu_t0.user) + (cpu_t1.system - cpu_t0.system)) / wall_disabled) * 100.0,
                    2,
                )
                rss_before_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
                island_timers_disabled = win.dynamic_island.active_timer_count()
                children_before = len(proc.children(recursive=True))

                # 2. Enable Dynamic Island with REAL live loopback SSE stream & measure >= 60s idle
                settings.island_enabled = True
                settings.island_display_mode = "always"
                win.dynamic_island.set_backend_state(running=True)
                win.dynamic_island.apply_settings(settings)

                # Wait until live SSE subscriber is registered on backend bus
                deadline_sub = time.monotonic() + 5.0
                while bus.snapshot()["subscriber_count"] < 1 and time.monotonic() < deadline_sub:
                    _pump(app, 0.05, sleep_s=0.01)
                assert bus.snapshot()["subscriber_count"] == 1, "Live SSE subscriber failed to connect"

                gc.collect()
                rss_after_enable_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
                workers_during_live_sse = win.dynamic_island.active_stream_worker_count()
                island_timers_idle_live_sse = win.dynamic_island.active_timer_count()

                # Sustained >= 60-second idle measurement over real SSE (includes server `: keepalive` frames at 20s)
                idle_target_s = 61.0
                idle_cpu_0 = proc.cpu_times()
                idle_wall_0 = time.perf_counter()
                _pump(app, idle_target_s, sleep_s=0.05)
                idle_wall_elapsed = round(time.perf_counter() - idle_wall_0, 2)
                idle_cpu_1 = proc.cpu_times()
                idle_cpu_seconds = round(
                    (idle_cpu_1.user - idle_cpu_0.user) + (idle_cpu_1.system - idle_cpu_0.system),
                    4,
                )
                cpu_idle_60s_single_core_pct = round((idle_cpu_seconds / idle_wall_elapsed) * 100.0, 3)
                cpu_idle_60s_system_normalized_pct = round(cpu_idle_60s_single_core_pct / ncpu, 3)
                gc.collect()
                rss_after_60s_idle_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
                sse_subscribers_after_60s = bus.snapshot()["subscriber_count"]

                # 3. Repeated enable / disable cycles (12 cycles against live SSE)
                max_observed_workers = 0
                for _cycle in range(12):
                    settings.island_enabled = False
                    win.dynamic_island.apply_settings(settings)
                    assert win.dynamic_island.active_stream_worker_count() == 0
                    assert global_active_stream_worker_count() == 0
                    assert win.dynamic_island.active_timer_count() == 0

                    settings.island_enabled = True
                    win.dynamic_island.apply_settings(settings)
                    _pump(app, 0.08, sleep_s=0.01)
                    max_observed_workers = max(
                        max_observed_workers,
                        win.dynamic_island.active_stream_worker_count(),
                        global_active_stream_worker_count(),
                    )
                deadline_re = time.monotonic() + 5.0
                while bus.snapshot()["subscriber_count"] < 1 and time.monotonic() < deadline_re:
                    _pump(app, 0.05, sleep_s=0.01)
                gc.collect()
                rss_after_12_toggles_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

                top_widgets_before_burst = len(app.topLevelWidgets())
                qobjects_before_burst = len(win.dynamic_island.findChildren(QObject))

                # 4. High-intensity live SSE event burst (500 events published on backend ActivityEventBus)
                burst_cpu_0 = proc.cpu_times()
                burst_t0 = time.perf_counter()
                latencies: list[float] = []
                for idx in range(500):
                    t_step = time.perf_counter()
                    ev_id = f"burst:{idx % 12}"
                    st = "tool_running" if idx % 3 != 2 else "completed"
                    bus.publish(
                        event_id=ev_id,
                        category="mcp_tools" if idx % 2 == 0 else "agents",
                        state=st,
                        source="codex" if idx % 2 else "mcp_core",
                        title=f"Tool execution #{idx}",
                        detail="Live SSE burst event benchmark",
                        duration_ms=18 if st == "completed" else None,
                        nav_page_id="home",
                    )
                    if idx % 25 == 0:
                        win.dynamic_island.window.set_expanded(idx % 50 == 0, animate=False)
                    app.processEvents()
                    latencies.append((time.perf_counter() - t_step) * 1000.0)

                for slot in range(12):
                    bus.publish(
                        event_id=f"burst:{slot}",
                        category="mcp_tools",
                        state="clear",
                        source="mcp_core",
                    )

                deadline_drain = time.monotonic() + 5.0
                while len(win.dynamic_island.active_items()) > 0 and time.monotonic() < deadline_drain:
                    t_step = time.perf_counter()
                    app.processEvents()
                    latencies.append((time.perf_counter() - t_step) * 1000.0)
                    time.sleep(0.005)

                burst_elapsed_s = round(time.perf_counter() - burst_t0, 4)
                burst_cpu_1 = proc.cpu_times()
                burst_cpu_pct = round(
                    (((burst_cpu_1.user - burst_cpu_0.user) + (burst_cpu_1.system - burst_cpu_0.system)) / max(0.001, burst_elapsed_s))
                    * 100.0,
                    2,
                )

                win.dynamic_island.window.set_expanded(False, animate=False)
                win.dynamic_island._clear_transient_event()
                _pump(app, 0.25, sleep_s=0.01)
                gc.collect()

                latencies.sort()
                burst_mean_ms = round(sum(latencies) / len(latencies), 3)
                burst_p95_ms = round(latencies[int(len(latencies) * 0.95)], 3)
                burst_max_ms = round(latencies[-1], 3)

                rss_after_burst_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
                top_widgets_after_burst = len(app.topLevelWidgets())
                qobjects_after_burst = len(win.dynamic_island.findChildren(QObject))
                island_timers_post_burst = win.dynamic_island.active_timer_count()

                # 5. Backend shutdown while Dynamic Island remains enabled
                backend_live = False
                win.dynamic_island.set_backend_state(running=False)
                live_sse.stop()
                _pump(app, 0.3, sleep_s=0.02)
                workers_after_backend_stop = win.dynamic_island.active_stream_worker_count()
                global_workers_after_backend_stop = global_active_stream_worker_count()
                rss_after_backend_stop_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

                # 6. Disable Dynamic Island & full application shutdown
                settings.island_enabled = False
                win.dynamic_island.apply_settings(settings)
                island_timers_after_re_disable = win.dynamic_island.active_timer_count()

                win.shutdown_subsystems()
                mgr.stop_all()
                island_timers_after_shutdown = win.dynamic_island.active_timer_count()
                island_workers_after_shutdown = global_active_stream_worker_count()
                immediate_mainwindow_timers = _describe_active_qtimers(win)

                # Allow pre-existing 80ms single-shot LogView flush timer on LogsPage to complete
                _pump(app, 0.15, sleep_s=0.02)
                drained_mainwindow_timers = _describe_active_qtimers(win)

                children_after = len(proc.children(recursive=True))
                win.allow_close()
                win.close()
                _pump(app, 0.2, sleep_s=0.02)
                gc.collect()
                visible_top_widgets_after_close = len([w for w in app.topLevelWidgets() if w.isVisible()])
                final_global_workers = global_active_stream_worker_count()
            finally:
                live_sse.stop()

    report = {
        "rss_before_island_mb": rss_before_mb,
        "rss_after_island_enable_live_sse_mb": rss_after_enable_mb,
        "rss_delta_enable_mb": round(rss_after_enable_mb - rss_before_mb, 2),
        "idle_live_sse_duration_s": idle_wall_elapsed,
        "idle_live_sse_cpu_seconds": idle_cpu_seconds,
        "cpu_disabled_idle_single_core_pct": cpu_disabled_single_core_pct,
        "cpu_live_sse_idle_60s_single_core_pct": cpu_idle_60s_single_core_pct,
        "cpu_live_sse_idle_60s_system_pct": cpu_idle_60s_system_normalized_pct,
        "rss_after_60s_live_sse_idle_mb": rss_after_60s_idle_mb,
        "rss_delta_during_60s_idle_mb": round(rss_after_60s_idle_mb - rss_after_enable_mb, 2),
        "sse_subscribers_during_60s_idle": sse_subscribers_after_60s,
        "toggle_12_cycles_max_concurrent_workers": max_observed_workers,
        "rss_after_12_toggle_cycles_mb": rss_after_12_toggles_mb,
        "burst_500_live_sse_events_total_s": burst_elapsed_s,
        "cpu_500_live_sse_burst_single_core_pct": burst_cpu_pct,
        "rss_after_500_live_sse_burst_mb": rss_after_burst_mb,
        "gui_step_latency_mean_ms": burst_mean_ms,
        "gui_step_latency_p95_ms": burst_p95_ms,
        "gui_step_latency_max_ms": burst_max_ms,
        "rss_after_backend_stop_mb": rss_after_backend_stop_mb,
        "stream_workers_during_live_sse": workers_during_live_sse,
        "stream_workers_after_backend_stop": workers_after_backend_stop,
        "global_stream_workers_after_backend_stop": global_workers_after_backend_stop,
        "island_active_timers_when_disabled": island_timers_disabled,
        "island_active_timers_when_idle_live_sse": island_timers_idle_live_sse,
        "island_active_timers_post_burst": island_timers_post_burst,
        "island_active_timers_after_re_disable": island_timers_after_re_disable,
        "island_active_timers_after_shutdown": island_timers_after_shutdown,
        "global_stream_workers_after_shutdown": island_workers_after_shutdown,
        "global_stream_workers_after_app_close": final_global_workers,
        "mainwindow_timers_immediate_after_shutdown_count": len(immediate_mainwindow_timers),
        "mainwindow_timers_immediate_after_shutdown": immediate_mainwindow_timers,
        "mainwindow_timers_after_150ms_drain_count": len(drained_mainwindow_timers),
        "visible_top_widgets_after_close": visible_top_widgets_after_close,
        "top_level_widgets_before_burst": top_widgets_before_burst,
        "top_level_widgets_after_burst": top_widgets_after_burst,
        "island_qobjects_before_burst": qobjects_before_burst,
        "island_qobjects_after_burst": qobjects_after_burst,
        "persistent_helper_processes_idle": children_after - children_before,
    }

    out_path = ROOT / "build" / "v140_performance.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
