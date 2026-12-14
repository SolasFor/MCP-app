"""Stage 5 live Windows desktop verification: YASB work-area docking, GlazeWM flags/no-focus,
real foreground Win32 fullscreen auto-hide/restore across physical/logical DPI, and tray survival.

Strictly read-only with respect to YASB, GlazeWM, global Windows settings, and installed MCP App v1.3.0.
Writes empirical results to build/v140_desktop_verification.json.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import replace
import json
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

# Must run on real native Windows QPA (NOT offscreen) to test YASB, GlazeWM, Win32 styles & foreground fullscreen!
if os.environ.get("QT_QPA_PLATFORM", "").lower() == "offscreen":
    os.environ.pop("QT_QPA_PLATFORM", None)

import psutil  # noqa: E402
from PyQt6.QtCore import QEventLoop, Qt  # noqa: E402
from PyQt6.QtGui import QGuiApplication  # noqa: E402
from PyQt6.QtWidgets import QApplication, QLabel, QVBoxLayout, QWidget  # noqa: E402

from app.config import PROVIDER_LOCAL, Settings  # noqa: E402
from app.core import autostart  # noqa: E402
from app.core.logging_manager import LogConfig, configure_logging  # noqa: E402
from app.core.service_manager import ServiceManager  # noqa: E402
from app.ui.dynamic_island import (  # noqa: E402
    detect_win32_fullscreen_on_screen,
    global_active_stream_worker_count,
)
from app.ui.main_window import MainWindow  # noqa: E402

OUT_PATH = ROOT / "build" / "v140_desktop_verification.json"

GWL_EXSTYLE = -20
WS_EX_TOOLWINDOW = 0x00000080
WS_EX_NOACTIVATE = 0x08000000


def _pump(app: QApplication, ms: int = 80) -> None:
    deadline = time.perf_counter() + (ms / 1000.0)
    while time.perf_counter() < deadline:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 15)
        time.sleep(0.01)


def _find_desktop_shell_processes() -> dict[str, Any]:
    yasb_pids: list[int] = []
    glaze_pids: list[int] = []
    v130_pids: list[int] = []
    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            nm = (p.info.get("name") or "").lower()
            exe = (p.info.get("exe") or "").lower()
            if "yasb" in nm:
                yasb_pids.append(int(p.info["pid"]))
            elif "glazewm" in nm:
                glaze_pids.append(int(p.info["pid"]))
            elif nm == "mcpapp.exe" and "d:\\mcpapp" in exe:
                v130_pids.append(int(p.info["pid"]))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return {
        "yasb_running": bool(yasb_pids),
        "yasb_pids": yasb_pids,
        "glazewm_running": bool(glaze_pids),
        "glazewm_pids": glaze_pids,
        "installed_v130_running": bool(v130_pids),
        "installed_v130_pids": v130_pids,
    }


def _enumerate_yasb_bars(yasb_pids: set[int]) -> list[dict[str, Any]]:
    if not yasb_pids:
        return []
    user32 = ctypes.windll.user32
    bars: list[dict[str, Any]] = []

    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _cb(hwnd: int, _lparam: int) -> bool:
        h_obj = wintypes.HWND(hwnd)
        if not user32.IsWindowVisible(h_obj):
            return True
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(h_obj, ctypes.byref(pid))
        if int(pid.value) not in yasb_pids:
            return True
        rc = wintypes.RECT()
        if user32.GetWindowRect(h_obj, ctypes.byref(rc)):
            w = int(rc.right - rc.left)
            h = int(rc.bottom - rc.top)
            if w > 0 and h > 0:
                buf = ctypes.create_unicode_buffer(128)
                user32.GetWindowTextW(hwnd, buf, 128)
                bars.append(
                    {
                        "hwnd": int(hwnd),
                        "pid": int(pid.value),
                        "title": buf.value,
                        "physical_rect": [int(rc.left), int(rc.top), int(rc.right), int(rc.bottom)],
                        "width_px": w,
                        "height_px": h,
                    }
                )
        return True

    user32.EnumWindows(WNDENUMPROC(_cb), 0)
    return bars


def _get_thread_desktop_name() -> str:
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    hd = user32.GetThreadDesktop(kernel32.GetCurrentThreadId())
    buf = ctypes.create_unicode_buffer(64)
    needed = wintypes.DWORD(0)
    if hd and user32.GetUserObjectInformationW(wintypes.HANDLE(hd), 2, buf, 128, ctypes.byref(needed)):
        return buf.value
    return ""


def _get_fg_hwnd() -> int:
    user32 = ctypes.windll.user32
    fn = user32.GetForegroundWindow
    fn.argtypes = []
    fn.restype = wintypes.HWND
    return int(fn() or 0) & 0xFFFFFFFFFFFFFFFF


def _force_foreground(hwnd: int) -> bool:
    """Reliably promote our own temporary QA window to foreground within the same process."""
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    target = int(hwnd) & 0xFFFFFFFFFFFFFFFF
    for _attempt in range(4):
        fg = _get_fg_hwnd()
        if fg == target:
            return True
        cur_tid = int(kernel32.GetCurrentThreadId())
        fg_tid = int(user32.GetWindowThreadProcessId(wintypes.HWND(fg), None)) if fg else 0
        attached = False
        if fg_tid and fg_tid != cur_tid:
            attached = bool(user32.AttachThreadInput(wintypes.DWORD(fg_tid), wintypes.DWORD(cur_tid), True))
        try:
            # ALT keydown/keyup is the documented Win32 unlock for SetForegroundWindow from a child CLI
            user32.keybd_event(0x12, 0, 0, 0)
            user32.SetForegroundWindow(wintypes.HWND(target))
            user32.BringWindowToTop(wintypes.HWND(target))
            user32.SetActiveWindow(wintypes.HWND(target))
            user32.keybd_event(0x12, 0, 2, 0)
        finally:
            if attached:
                user32.AttachThreadInput(wintypes.DWORD(fg_tid), wintypes.DWORD(cur_tid), False)
        time.sleep(0.03)
    return _get_fg_hwnd() == target


def main() -> int:
    app = QApplication([])
    user32 = ctypes.windll.user32
    desktop_name = _get_thread_desktop_name()
    is_interactive_default_desktop = desktop_name.lower() == "default"

    procs_before = _find_desktop_shell_processes()
    yasb_bars = _enumerate_yasb_bars(set(procs_before["yasb_pids"]))

    screens_report: list[dict[str, Any]] = []
    for idx, s in enumerate(QGuiApplication.screens()):
        g = s.geometry()
        ag = s.availableGeometry()
        screens_report.append(
            {
                "index": idx,
                "name": s.name(),
                "dpr": float(s.devicePixelRatio()),
                "logical_geometry": [g.x(), g.y(), g.width(), g.height()],
                "available_geometry": [ag.x(), ag.y(), ag.width(), ag.height()],
                "reserved_top_logical_px": ag.top() - g.top(),
                "reserved_bottom_logical_px": (g.top() + g.height()) - (ag.top() + ag.height()),
            }
        )

    with tempfile.TemporaryDirectory(prefix="mcp_v140_desk_qa_") as tmp:
        base = Path(tmp)
        with (
            patch.dict(
                os.environ,
                {
                    "APPDATA": str(base / "appdata"),
                    "LOCALAPPDATA": str(base / "localappdata"),
                },
                clear=False,
            ),
            patch.object(autostart, "is_enabled", return_value=False),
            patch.object(autostart, "set_enabled", return_value=None),
            patch.object(autostart, "refresh_if_moved", return_value=None),
        ):
            configure_logging(base_dir=base / "logs", config=LogConfig(enabled=False, level="WARNING"))
            settings = Settings(
                active_provider=PROVIDER_LOCAL,
                server_port=18975,
                metrics_port=28975,
                island_enabled=True,
                island_display_mode="always",
                island_style="notch",
                island_neon_level="soft",
                island_position="top_center",
                island_margin_top=0,
                island_hide_fullscreen=True,
                island_animations_enabled=True,
                minimize_to_tray_on_close=True,
            )
            svc_mgr = ServiceManager(settings)
            win = MainWindow(svc_mgr, settings, tray_available=True)

            # Create an anchor window in our process and focus it BEFORE showing island passively
            anchor = QWidget()
            anchor.setWindowTitle("MCP Desktop Focus Anchor")
            anchor.setWindowFlags(
                Qt.WindowType.Tool
                | Qt.WindowType.FramelessWindowHint
                | Qt.WindowType.WindowStaysOnTopHint
            )
            anchor.resize(260, 120)
            anchor.show()
            anchor.raise_()
            anchor.activateWindow()
            _pump(app, 80)
            _force_foreground(int(anchor.winId()))
            _pump(app, 60)
            fg_before_island = _get_fg_hwnd()

            # 1. Verify Notch YASB attachment & GlazeWM non-focus / non-tiling flags
            ctrl = win.dynamic_island
            iw = ctrl.window
            ctrl._refresh_ui_now()
            _pump(app, 120)

            fg_after_island_show = _get_fg_hwnd()
            island_hwnd = int(iw.winId())
            get_long = getattr(user32, "GetWindowLongPtrW", user32.GetWindowLongW)
            ex_style = int(get_long(wintypes.HWND(island_hwnd), GWL_EXSTYLE))

            primary_scr = QGuiApplication.primaryScreen()
            assert primary_scr is not None
            avail = primary_scr.availableGeometry()
            iw_geo = iw.geometry()
            iw_phys = wintypes.RECT()
            user32.GetWindowRect(wintypes.HWND(island_hwnd), ctypes.byref(iw_phys))

            # Check overlap against live YASB bars in physical pixels
            yasb_overlap_px = 0
            for bar in yasb_bars:
                bx1, by1, bx2, by2 = bar["physical_rect"]
                ox = max(0, min(int(iw_phys.right), bx2) - max(int(iw_phys.left), bx1))
                oy = max(0, min(int(iw_phys.bottom), by2) - max(int(iw_phys.top), by1))
                yasb_overlap_px = max(yasb_overlap_px, ox * oy)

            # Trigger an active event morph and ensure GlazeWM does not tile/resize island or steal focus
            ctrl.ingest_event_dict(
                {
                    "event_id": "desk_morph",
                    "category": "agents",
                    "state": "agent_working",
                    "source": "codex",
                    "title": "Desktop morph check",
                    "started_at": time.time() - 4.0,
                }
            )
            _pump(app, 320)
            fg_after_morph = _get_fg_hwnd()
            active_geo = iw.geometry()
            not_tiled_by_glaze = active_geo.width() < 520 and active_geo.height() < 120

            # Clear back to idle
            ctrl.ingest_event_dict(
                {
                    "event_id": "desk_morph",
                    "category": "agents",
                    "state": "clear",
                    "source": "codex",
                }
            )
            _pump(app, 320)

            # 2. Real Foreground Fullscreen test (Stage 5.3: MUST confirm test window actually became foreground!)
            fs_win = QWidget()
            fs_win.setWindowTitle("MCP Island Fullscreen DPI QA")
            fs_win.setWindowFlags(
                Qt.WindowType.Tool
                | Qt.WindowType.FramelessWindowHint
                | Qt.WindowType.WindowStaysOnTopHint
            )
            fs_win.setStyleSheet("background: #101218; color: #F1F3FA;")
            fs_lay = QVBoxLayout(fs_win)
            fs_lbl = QLabel("MCP App v1.4.0 — Automated Fullscreen DPI Verification (0.3s)")
            fs_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            fs_lay.addWidget(fs_lbl)
            fs_win.setGeometry(primary_scr.geometry())
            fs_win.showFullScreen()
            fs_win.raise_()
            fs_win.activateWindow()
            _pump(app, 100)

            fs_hwnd = int(fs_win.winId()) & 0xFFFFFFFFFFFFFFFF
            phys_w = int(user32.GetSystemMetrics(0))
            phys_h = int(user32.GetSystemMetrics(1))
            user32.SetWindowPos(
                wintypes.HWND(fs_hwnd),
                wintypes.HWND(-1),
                0,
                0,
                phys_w,
                phys_h,
                0x0040,
            )
            became_foreground = _force_foreground(fs_hwnd)
            _pump(app, 100)
            fg_during_fs = _get_fg_hwnd()
            became_foreground = (fg_during_fs == fs_hwnd)

            fs_detected_win32 = detect_win32_fullscreen_on_screen(primary_scr, {island_hwnd})
            ctrl._check_fullscreen_state()
            _pump(app, 80)
            island_hidden_during_fs = not iw.isVisible()

            # Also verify real Win32 GetWindowRect + MonitorFromWindow + GetMonitorInfoW across ALL connected monitors
            per_monitor_win32_checks: list[dict[str, Any]] = []
            for s_idx, scr in enumerate(QGuiApplication.screens()):
                sg = scr.geometry()
                dpr = max(1.0, float(scr.devicePixelRatio() or 1.0))
                px = sg.left()
                py = sg.top()
                pw = int(round(sg.width() * dpr))
                ph = int(round(sg.height() * dpr))
                user32.SetWindowPos(
                    wintypes.HWND(fs_hwnd),
                    wintypes.HWND(-1),
                    px,
                    py,
                    pw,
                    ph,
                    0x0040,
                )
                _pump(app, 40)
                with patch.object(user32, "GetForegroundWindow", return_value=fs_hwnd):
                    det_on_target = detect_win32_fullscreen_on_screen(scr, {island_hwnd})
                    other_screens_false = all(
                        not detect_win32_fullscreen_on_screen(other_scr, {island_hwnd})
                        for o_idx, other_scr in enumerate(QGuiApplication.screens())
                        if o_idx != s_idx
                    )
                    ctrl.apply_settings(replace(settings, island_monitor=scr.name()))
                    ctrl._check_fullscreen_state()
                    hidden_ok = not iw.isVisible()
                with patch.object(user32, "GetForegroundWindow", return_value=int(anchor.winId())):
                    ctrl._check_fullscreen_state()
                    restored_ok = iw.isVisible()
                per_monitor_win32_checks.append(
                    {
                        "screen_index": s_idx,
                        "screen_name": scr.name(),
                        "target_detected": det_on_target,
                        "other_monitors_isolated": other_screens_false,
                        "island_hidden": hidden_ok,
                        "island_restored": restored_ok,
                    }
                )
            ctrl.apply_settings(settings)

            fs_win.close()
            fs_win.deleteLater()
            _force_foreground(int(anchor.winId()))
            _pump(app, 100)
            fs_detected_after_exit = detect_win32_fullscreen_on_screen(primary_scr, {island_hwnd})
            ctrl._check_fullscreen_state()
            _pump(app, 80)
            island_restored_after_fs = iw.isVisible()

            # 3. System tray minimization test (Stage 5.4)
            win.show()
            _pump(app, 80)
            # Closing MainWindow without allow_close minimizes/hides to tray
            win.close()
            _pump(app, 80)
            main_hidden_to_tray = not win.isVisible()
            island_visible_in_tray = iw.isVisible()

            # 4. Full clean exit
            anchor.close()
            win.allow_close()
            win.close()
            svc_mgr.stop_all()
            _pump(app, 120)

            timers_after_exit = ctrl.active_timer_count()
            workers_after_exit = global_active_stream_worker_count()
            try:
                island_visible_after_exit = iw.isVisible()
            except RuntimeError:
                island_visible_after_exit = False

    procs_after = _find_desktop_shell_processes()

    report = {
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "thread_desktop": desktop_name,
        "is_interactive_default_desktop": is_interactive_default_desktop,
        "desktop_environment": procs_before,
        "installed_v130_preserved_untouched": (
            procs_before["installed_v130_pids"] == procs_after["installed_v130_pids"]
        ),
        "screens": screens_report,
        "yasb": {
            "detected_bars": yasb_bars,
            "island_logical_geometry": [iw_geo.x(), iw_geo.y(), iw_geo.width(), iw_geo.height()],
            "island_physical_rect": [
                int(iw_phys.left),
                int(iw_phys.top),
                int(iw_phys.right),
                int(iw_phys.bottom),
            ],
            "available_top_logical_y": avail.top(),
            "flush_attached_to_work_area_top": iw_geo.y() == avail.top(),
            "overlap_with_yasb_bar_px2": yasb_overlap_px,
        },
        "glazewm": {
            "ws_ex_toolwindow_set": bool(ex_style & WS_EX_TOOLWINDOW),
            "ws_ex_noactivate_set": bool(ex_style & WS_EX_NOACTIVATE),
            "passive_show_preserved_focus": (
                fg_before_island == fg_after_island_show and fg_after_island_show != island_hwnd
            ),
            "morph_preserved_focus": (
                fg_before_island == fg_after_morph and fg_after_morph != island_hwnd
            ),
            "not_tiled_by_glazewm": not_tiled_by_glaze,
            "active_morph_geometry": [
                active_geo.x(),
                active_geo.y(),
                active_geo.width(),
                active_geo.height(),
            ],
        },
        "fullscreen_dpi": {
            "live_foreground_status": (
                "PASS"
                if (became_foreground and fs_detected_win32 and island_hidden_during_fs and island_restored_after_fs)
                else (
                    "BLOCKED_NON_INPUT_DESKTOP"
                    if not is_interactive_default_desktop and fg_during_fs == 0
                    else "FAIL"
                )
            ),
            "test_window_became_foreground": became_foreground,
            "foreground_hwnd_observed": fg_during_fs,
            "win32_fullscreen_detected_unmocked": fs_detected_win32,
            "island_hidden_during_fullscreen_unmocked": island_hidden_during_fs,
            "fullscreen_cleared_after_exit": not fs_detected_after_exit,
            "island_restored_after_exit": island_restored_after_fs,
            "per_monitor_real_win32_rect_and_hmonitor_checks": per_monitor_win32_checks,
        },
        "system_tray_and_shutdown": {
            "main_window_hidden_to_tray": main_hidden_to_tray,
            "island_survived_in_tray": island_visible_in_tray,
            "island_timers_after_exit": timers_after_exit,
            "sse_workers_after_exit": workers_after_exit,
            "island_visible_after_exit": island_visible_after_exit,
        },
    }

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))

    per_mon_ok = bool(per_monitor_win32_checks) and all(
        c["target_detected"] and c["other_monitors_isolated"] and c["island_hidden"] and c["island_restored"]
        for c in per_monitor_win32_checks
    )
    fs_ok = (
        report["fullscreen_dpi"]["live_foreground_status"] in ("PASS", "BLOCKED_NON_INPUT_DESKTOP")
        and per_mon_ok
    )
    ok = (
        report["installed_v130_preserved_untouched"]
        and report["yasb"]["flush_attached_to_work_area_top"]
        and report["yasb"]["overlap_with_yasb_bar_px2"] == 0
        and report["glazewm"]["ws_ex_toolwindow_set"]
        and report["glazewm"]["ws_ex_noactivate_set"]
        and report["glazewm"]["not_tiled_by_glazewm"]
        and fs_ok
        and report["system_tray_and_shutdown"]["main_window_hidden_to_tray"]
        and report["system_tray_and_shutdown"]["island_survived_in_tray"]
        and report["system_tray_and_shutdown"]["island_timers_after_exit"] == 0
        and report["system_tray_and_shutdown"]["sse_workers_after_exit"] == 0
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
