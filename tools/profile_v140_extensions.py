"""Stage 2.1 / Stage 7 empirical profiler for ExtensionsPage, ExtensionManager, Sidebar & Dynamic Island.

Measures all 12 required operations plus real Qt event-loop heartbeat latency (mean / p95 / max)
in an isolated temporary profile seeded with ACP Connector 0.3.0-dev, SDK 1.6 Demo, System Monitor,
Docker Manager, and Browser Automation. Never touches production %APPDATA%\\MCPApp.

Usage:
  python tools/profile_v140_extensions.py --phase before
  python tools/profile_v140_extensions.py --phase after
"""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import sys
import tempfile
import time
from typing import Any
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ACP_ZIP = Path(r"D:\Coding\ACP Connector\dist\acp_connector-0.3.0-dev.zip")
OUT_JSON = ROOT / "build" / "v140_extensions_profile.json"


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


class _QtHeartbeatSampler:
    """5 ms zero-work QTimer measuring actual GUI event-loop stall durations."""

    def __init__(self, interval_ms: int = 5) -> None:
        from PyQt6.QtCore import Qt, QTimer

        self._interval_s = interval_ms / 1000.0
        self._timer = QTimer()
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.setInterval(interval_ms)
        self._timer.timeout.connect(self._tick)
        self._last = 0.0
        self.gaps_ms: list[float] = []

    def start(self) -> None:
        self.gaps_ms.clear()
        self._last = time.perf_counter()
        self._timer.start()

    def record_manual_block(self, elapsed_s: float) -> None:
        """If a synchronous call blocked the event loop without returning to Qt, capture its stall."""
        stall_ms = max(0.0, (elapsed_s - self._interval_s) * 1000.0)
        if stall_ms > 0.0:
            self.gaps_ms.append(stall_ms)

    def _tick(self) -> None:
        now = time.perf_counter()
        if self._last > 0.0:
            # Excess delay beyond nominal interval is actual GUI thread stall
            delay_ms = max(0.0, (now - self._last - self._interval_s) * 1000.0)
            self.gaps_ms.append(delay_ms)
        self._last = now

    def stop_summary(self) -> dict[str, float]:
        self._timer.stop()
        vals = sorted(self.gaps_ms)
        if not vals:
            return {"samples": 0, "mean_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0}
        return {
            "samples": len(vals),
            "mean_ms": round(sum(vals) / len(vals), 3),
            "p95_ms": round(_percentile(vals, 95.0), 3),
            "max_ms": round(vals[-1], 3),
        }


def _pump_until(app: Any, predicate: Any, timeout_s: float = 15.0) -> float:
    from PyQt6.QtCore import QEventLoop, Qt, QTimer

    t0 = time.perf_counter()
    if predicate():
        app.processEvents()
        return (time.perf_counter() - t0) * 1000.0
    deadline = t0 + timeout_s
    loop = QEventLoop()
    poller = QTimer()
    poller.setTimerType(Qt.TimerType.PreciseTimer)
    poller.setInterval(2)

    def _check() -> None:
        if predicate() or time.perf_counter() >= deadline:
            loop.quit()

    poller.timeout.connect(_check)
    poller.start()
    try:
        loop.exec()
    finally:
        poller.stop()
    app.processEvents()
    return (time.perf_counter() - t0) * 1000.0


def run_profile(phase: str) -> dict[str, Any]:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

    with tempfile.TemporaryDirectory(prefix="mcp_v140_ext_prof_") as tmp:
        tmp_path = Path(tmp)
        appdata = tmp_path / "appdata"
        localappdata = tmp_path / "localappdata"
        appdata.mkdir(parents=True, exist_ok=True)
        localappdata.mkdir(parents=True, exist_ok=True)

        env_patch = {
            "APPDATA": str(appdata),
            "LOCALAPPDATA": str(localappdata),
        }
        with patch.dict(os.environ, env_patch):
            from PyQt6.QtWidgets import QApplication

            from app.config import PROVIDER_LOCAL, Settings
            from app.core import autostart
            from app.core.service_manager import ServiceManager
            from app.ui import theme
            from app.ui.main_window import MainWindow
            from backend.extensions.manager import ExtensionManager
            from backend.extensions.packaging import file_sha256
            from backend.extensions.store import ExtensionStore

            app = QApplication.instance() or QApplication([])
            theme.manager().set_mode("dark", app)

            # Pre-seed extensions on disk and shut down seed workers so MainWindow starts cold
            # exactly like launch_v140_preview.py!
            ext_dir = appdata / "MCPApp" / "extensions"
            seed_mgr = ExtensionManager(ExtensionStore(ext_dir))
            for official_id in ("sdk16_demo", "system_monitor", "docker_manager", "browser_automation"):
                seed_mgr.install_official(
                    official_id,
                    enable_after_install=(official_id in ("sdk16_demo", "system_monitor")),
                )
            if ACP_ZIP.is_file():
                acp_sha = file_sha256(ACP_ZIP)
                seed_mgr.install_zip(
                    ACP_ZIP,
                    expected_sha256=acp_sha,
                    owner_confirmed=True,
                    enable_after_install=True,
                )
            seed_mgr.shutdown_all()

            with (
                patch.object(autostart, "is_enabled", return_value=False),
                patch.object(autostart, "set_enabled", return_value=None),
                patch.object(autostart, "refresh_if_moved", return_value=None),
            ):
                settings = Settings(
                    active_provider=PROVIDER_LOCAL,
                    server_port=18965,
                    metrics_port=28965,
                    island_enabled=True,
                    pinned_extension_pages=["ext:sdk16_demo:overview", "ext:acp_connector:acp_hub"],
                )
                t_boot0 = time.perf_counter()
                svc_mgr = ServiceManager(settings)
                win = MainWindow(svc_mgr, settings, tray_available=False)
                win.resize(1180, 760)
                win.show()
                boot_ms = (time.perf_counter() - t_boot0) * 1000.0
                app.processEvents()

                ext_page = win.extensions_page
                mgr = ext_page.manager
                # Ensure workers start cold right before user opens Extensions tab for the first time
                mgr.shutdown_all()
                win.show_page("home")
                app.processEvents()
                if hasattr(ext_page, "has_pending_async_work"):
                    _pump_until(app, lambda: not ext_page.has_pending_async_work(), timeout_s=10.0)
                    mgr.shutdown_all()

                hb = _QtHeartbeatSampler(interval_ms=5)
                metrics: dict[str, Any] = {"main_window_boot_ms": round(boot_ms, 3)}

                # 1. Cold Open Extensions tab + select row 0 (acp_connector)
                hb.start()
                t0 = time.perf_counter()
                win.show_page("extensions")
                if ext_page.installed_table.rowCount() > 0 and ext_page.installed_table.currentRow() < 0:
                    ext_page.installed_table.selectRow(0)
                first_visual_ms = (time.perf_counter() - t0) * 1000.0
                hb.record_manual_block(first_visual_ms / 1000.0)
                app.processEvents()
                cached_ready_ms = _pump_until(
                    app,
                    lambda: ext_page.installed_table.rowCount() >= 4,
                    timeout_s=15.0,
                )
                if ext_page.installed_table.rowCount() > 0 and ext_page.installed_table.currentRow() < 0:
                    t_sel0 = time.perf_counter()
                    ext_page.installed_table.selectRow(0)
                    hb.record_manual_block(time.perf_counter() - t_sel0)
                total_list_ms = first_visual_ms + cached_ready_ms
                if hasattr(ext_page, "has_pending_async_work"):
                    _pump_until(app, lambda: not ext_page.has_pending_async_work(), timeout_s=15.0)
                open_hb = hb.stop_summary()
                metrics["open_extensions_first_visual_ms"] = round(first_visual_ms, 3)
                metrics["open_extensions_cached_list_ms"] = round(total_list_ms, 3)
                metrics["open_extensions_heartbeat"] = open_hb

                # Second open (warm cache)
                win.show_page("home")
                app.processEvents()
                hb.start()
                t0 = time.perf_counter()
                win.show_page("extensions")
                warm_visual_ms = (time.perf_counter() - t0) * 1000.0
                hb.record_manual_block(warm_visual_ms / 1000.0)
                app.processEvents()
                warm_list_ms = warm_visual_ms + _pump_until(
                    app,
                    lambda: ext_page.installed_table.rowCount() >= 4,
                    timeout_s=10.0,
                )
                if hasattr(ext_page, "has_pending_async_work"):
                    _pump_until(app, lambda: not ext_page.has_pending_async_work(), timeout_s=10.0)
                metrics["open_extensions_warm_visual_ms"] = round(warm_visual_ms, 3)
                metrics["open_extensions_warm_cached_list_ms"] = round(warm_list_ms, 3)
                metrics["open_extensions_warm_heartbeat"] = hb.stop_summary()

                # 2. Direct manager.list_extensions()
                t0 = time.perf_counter()
                inst_rows = mgr.list_extensions()
                metrics["list_extensions_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
                metrics["installed_count"] = len(inst_rows)

                # 3. Direct manager.list_catalog()
                t0 = time.perf_counter()
                cat_rows = mgr.list_catalog()
                metrics["list_catalog_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
                metrics["catalog_count"] = len(cat_rows)

                # 4. Select extension & load details (select acp_connector or sdk16_demo)
                target_id = "acp_connector" if any(r["id"] == "acp_connector" for r in inst_rows) else "sdk16_demo"
                ext_page.select_extension("browser_automation")
                app.processEvents()
                if hasattr(ext_page, "has_pending_async_work"):
                    _pump_until(app, lambda: not ext_page.has_pending_async_work(), timeout_s=10.0)

                hb.start()
                t0 = time.perf_counter()
                ext_page.select_extension(target_id)
                sel_visual_ms = (time.perf_counter() - t0) * 1000.0
                hb.record_manual_block(sel_visual_ms / 1000.0)
                if hasattr(ext_page, "has_pending_async_work"):
                    _pump_until(app, lambda: not ext_page.has_pending_async_work(), timeout_s=10.0)
                metrics["select_extension_visual_ms"] = round(sel_visual_ms, 3)
                metrics["select_extension_heartbeat"] = hb.stop_summary()

                # 5. Permissions tab render
                ext_page.select_extension("browser_automation")
                app.processEvents()
                item_ba = ext_page._selected_installed()
                t0 = time.perf_counter()
                ext_page._render_extension_permissions(item_ba)
                metrics["render_permissions_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)

                # 6. Tools tab render (18 tools on ACP Connector)
                ext_page.select_extension(target_id)
                app.processEvents()
                item_tgt = ext_page._selected_installed()
                t0 = time.perf_counter()
                ext_page._render_extension_tools(item_tgt)
                metrics["render_tools_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)

                # 7. Logs read
                t0 = time.perf_counter()
                _ = mgr.get_logs(target_id, tail=100)
                metrics["load_logs_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)

                # 8. Worker runtime status (describe_extension_status)
                t0 = time.perf_counter()
                _ = mgr.describe_extension_status(target_id)
                metrics["worker_status_rpc_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)

                # 9. Disable extension from UI (measure immediate visual response + background completion + heartbeat)
                ext_page.select_extension(target_id)
                app.processEvents()
                if hasattr(ext_page, "has_pending_async_work"):
                    _pump_until(app, lambda: not ext_page.has_pending_async_work(), timeout_s=10.0)

                hb.start()
                t0 = time.perf_counter()
                ext_page.toggle_selected()
                disable_visual_ms = (time.perf_counter() - t0) * 1000.0
                hb.record_manual_block(disable_visual_ms / 1000.0)
                disable_done_ms = disable_visual_ms + _pump_until(
                    app,
                    lambda: (not mgr.status(target_id).state == "running")
                    and (not getattr(ext_page, "is_extension_busy", lambda _id: False)(target_id)),
                    timeout_s=15.0,
                )
                if hasattr(ext_page, "has_pending_async_work"):
                    _pump_until(app, lambda: not ext_page.has_pending_async_work(), timeout_s=10.0)
                metrics["disable_visual_response_ms"] = round(disable_visual_ms, 3)
                metrics["disable_total_completion_ms"] = round(disable_done_ms, 3)
                metrics["disable_heartbeat"] = hb.stop_summary()

                # 10. Enable extension from UI (measure immediate visual response + background completion + heartbeat)
                hb.start()
                t0 = time.perf_counter()
                ext_page.toggle_selected()
                enable_visual_ms = (time.perf_counter() - t0) * 1000.0
                hb.record_manual_block(enable_visual_ms / 1000.0)
                enable_done_ms = enable_visual_ms + _pump_until(
                    app,
                    lambda: mgr.status(target_id).state == "running"
                    and (not getattr(ext_page, "is_extension_busy", lambda _id: False)(target_id)),
                    timeout_s=15.0,
                )
                if hasattr(ext_page, "has_pending_async_work"):
                    _pump_until(app, lambda: not ext_page.has_pending_async_work(), timeout_s=10.0)
                metrics["enable_visual_response_ms"] = round(enable_visual_ms, 3)
                metrics["enable_total_completion_ms"] = round(enable_done_ms, 3)
                metrics["enable_heartbeat"] = hb.stop_summary()

                # 11. Navigation sync (MainWindow.sync_extension_pages)
                hb.start()
                t0 = time.perf_counter()
                win.sync_extension_pages()
                nav_sync_ms = (time.perf_counter() - t0) * 1000.0
                hb.record_manual_block(nav_sync_ms / 1000.0)
                app.processEvents()
                metrics["navigation_sync_ms"] = round(nav_sync_ms, 3)
                metrics["navigation_sync_heartbeat"] = hb.stop_summary()

                # 12. Dynamic Island sync
                t0 = time.perf_counter()
                win.dynamic_island.ingest_extension_notification(
                    {
                        "extension_id": "sdk16_demo",
                        "event_id": "ext:sdk16_demo:prof_ping",
                        "state": "running",
                        "title": "SDK 1.6 Demo — profile event",
                        "page_id": "overview",
                    }
                )
                win.dynamic_island._refresh_ui_now()
                metrics["dynamic_island_sync_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)

                win.allow_close()
                win.close()
                svc_mgr.shutdown()
                svc_mgr.deleteLater()
                app.processEvents()

        return metrics


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=("before", "after"), required=True)
    args = parser.parse_args()

    result = run_profile(args.phase)
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    existing: dict[str, Any] = {}
    if OUT_JSON.is_file():
        try:
            existing = json.loads(OUT_JSON.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            existing = {}
    existing[args.phase] = {
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "metrics": result,
    }
    OUT_JSON.write_text(json.dumps(existing, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(existing[args.phase], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
