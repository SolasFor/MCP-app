"""Capture all 15 required native Windows PyQt6 visual views for MCP App v1.4.0
(Notch & Capsule Dynamic Island states, YASB top work-area docking, Settings live preview,
Extensions loading & async enable/disable transitional states, and Pinned ACP + SDK 1.6 Demo pages
across Dark RU and Light EN themes) plus a short animated GIF of Notch morphing if Pillow is present.
"""
from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ACP_ZIP = Path(r"D:\Coding\ACP Connector\dist\acp_connector-0.3.0-dev.zip")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

if os.environ.get("QT_QPA_PLATFORM", "").lower() == "offscreen":
    os.environ.pop("QT_QPA_PLATFORM", None)

from PyQt6.QtCore import QEventLoop, QPoint, QRect, Qt  # noqa: E402
from PyQt6.QtGui import QColor, QFont, QGuiApplication, QImage, QLinearGradient, QPainter, QPen, QPixmap  # noqa: E402
from PyQt6.QtWidgets import QApplication, QWidget  # noqa: E402

from app.config import PROVIDER_CF_QUICK, PROVIDER_LOCAL, Settings  # noqa: E402
from app.core import autostart  # noqa: E402
from app.core.logging_manager import LogConfig, configure_logging  # noqa: E402
from app.core.service_manager import ServiceManager  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.activity_center_dialog import ActivityCenterDialog  # noqa: E402
from app.ui.components.command_palette import CommandPaletteDialog  # noqa: E402
from app.ui.i18n import LANG_EN, LANG_RU, i18n  # noqa: E402
from app.ui.main_window import MainWindow  # noqa: E402
from app.ui.quick_ai_capture import QuickAiPromptDialog, capture_safe_screen_region  # noqa: E402
from backend.extensions.packaging import file_sha256  # noqa: E402

OUT_DIR = ROOT / "docs" / "screenshots" / "v1_4_0"


def _pump(app: QApplication, ms: int = 120) -> None:
    deadline = time.monotonic() + (ms / 1000.0)
    while time.monotonic() < deadline:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 20)
        time.sleep(0.012)


def _zip_dir(src_dir: Path, dst_zip: Path) -> Path:
    with zipfile.ZipFile(dst_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(src_dir.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                zf.write(p, p.relative_to(src_dir).as_posix())
    return dst_zip


def _dismiss_toasts(win: MainWindow, app: QApplication) -> None:
    tm = getattr(win, "toasts", None)
    if tm is not None and hasattr(tm, "clear_all"):
        tm.clear_all()
    elif tm is not None and hasattr(tm, "_container"):
        tm._container.hide()
    _pump(app, 35)


def _grab_island_snapshot(island_win: QWidget) -> QPixmap:
    sz = island_win.size()
    pm = QPixmap(sz)
    pm.fill(Qt.GlobalColor.transparent)
    island_win.render(pm, QPoint(0, 0))
    return pm


def _render_island_states_board(
    win: MainWindow,
    app: QApplication,
    *,
    is_dark: bool,
    out_path: Path,
) -> dict[str, QPixmap]:
    """Capture Notch Idle, Connecting, Active, Parallel, Confirm, Completed, Error, Expanded & Capsule."""
    ctrl = win.dynamic_island
    iw = ctrl.window
    iw.set_expanded(False, animate=False)
    is_ru = i18n.language == LANG_RU

    base_settings = replace(
        win.settings,
        island_enabled=True,
        island_display_mode="always",
        island_style="notch",
        island_neon_level="soft",
        island_margin_top=0,
        island_animations_enabled=False,
        island_hide_fullscreen=False,
    )
    ctrl.apply_settings(base_settings)

    def _reset_items() -> None:
        ctrl._active_items.clear()
        ctrl._confirm_handlers.clear()
        ctrl._local_cancel_handlers.clear()
        ctrl._transient_event = None
        ctrl._recent_history.clear()
        ctrl._connection_lost_reason = ""
        ctrl.apply_settings(base_settings)
        ctrl.update_connection_snapshot(
            want_running=True,
            overall="running",
            recovery_phase="healthy",
            provider=PROVIDER_LOCAL,
            backend_running=True,
            server_proc_state="running",
        )

    captures: list[tuple[str, str, QPixmap]] = []
    named: dict[str, QPixmap] = {}

    # 1. Notch Idle (minimalist glyph + dot)
    _reset_items()
    ctrl._refresh_ui_now()
    _pump(app, 50)
    pm_idle = _grab_island_snapshot(iw)
    named["notch_idle"] = pm_idle
    captures.append(("notch_idle", "1. Notch · Ожидание (Idle)" if is_ru else "1. Notch · Idle", pm_idle))

    # 2. Notch Connecting ("Подключение…", calm cyan-blue, no red)
    _reset_items()
    ctrl.update_connection_snapshot(
        want_running=True,
        overall="starting",
        recovery_phase="starting",
        provider=PROVIDER_CF_QUICK,
        backend_running=True,
        server_proc_state="running",
        tunnel_proc_state="starting",
    )
    ctrl._refresh_ui_now()
    _pump(app, 50)
    pm_conn = _grab_island_snapshot(iw)
    named["notch_connecting"] = pm_conn
    captures.append(("notch_connecting", "2. Notch · Подключение" if is_ru else "2. Notch · Connecting", pm_conn))

    # 3. Notch Active (AI-agent / MCP tool with Cyan->Blue->Violet neon & factual elapsed duration)
    _reset_items()
    ctrl.ingest_event_dict(
        {
            "event_id": "s_active",
            "category": "agents",
            "state": "agent_working",
            "source": "ext:acp_connector",
            "title": "ACP · Анализ архитектуры SDK 1.6" if is_ru else "ACP · SDK 1.6 Architecture Review",
            "detail": "Claude Code · Controlled",
            "started_at": time.time() - 14.0,
            "nav_page_id": "ext:acp_connector:acp_hub",
        }
    )
    ctrl._refresh_ui_now()
    _pump(app, 50)
    pm_active = _grab_island_snapshot(iw)
    named["notch_active"] = pm_active
    captures.append(("notch_active", "3. Notch · Активность агента" if is_ru else "3. Notch · Active Agent", pm_active))

    # 4. Parallel Tasks (3 active in single Notch window)
    ctrl.register_local_cancellable_task(
        event_id="s_bg",
        title="pytest -q tests/unit",
        detail="Фоновая проверка" if is_ru else "Background test run",
        on_cancel=lambda: None,
    )
    ctrl.ingest_event_dict(
        {
            "event_id": "s_tool",
            "category": "mcp_tools",
            "state": "tool_running",
            "source": "mcp_core",
            "title": "workspace_search",
            "started_at": time.time() - 5.0,
            "nav_page_id": "workspaces",
        }
    )
    ctrl._refresh_ui_now()
    _pump(app, 50)
    pm_parallel = _grab_island_snapshot(iw)
    named["parallel_tasks"] = pm_parallel
    captures.append(("parallel_tasks", "4. Параллельные задачи (1/3)" if is_ru else "4. Parallel Tasks (1/3)", pm_parallel))

    # 5. Awaiting Confirmation (real owner callback)
    _reset_items()
    ctrl.request_local_confirmation(
        event_id="s_conf",
        title="Доверие SSH-ключу prod-node-01" if is_ru else "Approve SSH host key prod-node-01",
        detail="SHA256:4f9a…c81e",
        on_approve=lambda: None,
        on_reject=lambda: None,
    )
    ctrl._refresh_ui_now()
    _pump(app, 50)
    pm_conf = _grab_island_snapshot(iw)
    named["awaiting_confirmation"] = pm_conf
    captures.append(("awaiting_confirmation", "5. Ожидание подтверждения" if is_ru else "5. Awaiting Confirmation", pm_conf))

    # 6. Completed
    _reset_items()
    ctrl.ingest_event_dict(
        {
            "event_id": "s_done",
            "category": "agents",
            "state": "completed",
            "source": "codex",
            "title": "Codex · План готов" if is_ru else "Codex · Plan ready",
            "result_preview": "Проверено 14 модулей; 0 нарушений политик." if is_ru else "Reviewed 14 modules; 0 policy issues.",
            "duration_ms": 4200,
            "nav_page_id": "clients",
        }
    )
    ctrl._refresh_ui_now()
    _pump(app, 50)
    pm_done = _grab_island_snapshot(iw)
    named["completed"] = pm_done
    captures.append(("completed", "6. Успешное завершение" if is_ru else "6. Completed", pm_done))

    # 7. Error (confirmed failure)
    _reset_items()
    ctrl.update_connection_snapshot(
        want_running=True,
        overall="error",
        recovery_phase="exhausted",
        provider=PROVIDER_LOCAL,
        backend_running=False,
        last_error="Порт 18765 занят" if is_ru else "Port 18765 already in use",
    )
    ctrl._refresh_ui_now()
    _pump(app, 50)
    pm_err = _grab_island_snapshot(iw)
    named["error"] = pm_err
    captures.append(("error", "7. Ошибка" if is_ru else "7. Error", pm_err))

    # 8. Capsule alternative floating mode (expressive neon)
    _reset_items()
    ctrl.apply_settings(replace(base_settings, island_style="capsule", island_neon_level="expressive", island_margin_top=8))
    ctrl.ingest_event_dict(
        {
            "event_id": "s_cap",
            "category": "mcp_tools",
            "state": "tool_running",
            "source": "mcp_core",
            "title": "system_metrics · Capsule",
            "started_at": time.time() - 6.0,
            "nav_page_id": "home",
        }
    )
    ctrl._refresh_ui_now()
    _pump(app, 50)
    pm_capsule = _grab_island_snapshot(iw)
    named["capsule"] = pm_capsule
    captures.append(("capsule", "8. Capsule · Плавающий режим" if is_ru else "8. Capsule · Floating Style", pm_capsule))

    # 9. Expanded interactive Notch panel (with switcher 1/2, preview, recent results history & actions)
    _reset_items()
    for r_idx, (r_src, r_title, r_dur) in enumerate(
        [
            ("codex", "Codex · Ревизия миграций" if is_ru else "Codex · Migration check", 3100),
            ("mcp_core", "workspace_git_status", 420),
        ]
    ):
        ctrl.ingest_event_dict(
            {
                "event_id": f"s_hist_{r_idx}",
                "category": "agents" if r_idx == 0 else "mcp_tools",
                "state": "completed",
                "source": r_src,
                "title": r_title,
                "duration_ms": r_dur,
                "nav_page_id": "workspaces",
            }
        )
    ctrl._clear_transient_event()
    ctrl.register_local_cancellable_task(
        event_id="s_exp_1",
        title="ACP (opencode) · Аудит SDK 1.6" if is_ru else "ACP (opencode) · SDK 1.6 Audit",
        detail="Controlled Workspace · plan_only",
        category="agents",
        state="agent_working",
        nav_page_id="ext:acp_connector:acp_hub",
        on_cancel=lambda: None,
    )
    ctrl._active_items["s_exp_1"] = replace(
        ctrl._active_items["s_exp_1"],
        started_at=time.time() - 19.0,
        result_preview="ui_schema.py: OK · rate_limiter: 4/s · policy: enforced",
    )
    ctrl.ingest_event_dict(
        {
            "event_id": "s_exp_2",
            "category": "mcp_tools",
            "state": "tool_running",
            "source": "mcp_core",
            "title": "workspace_tree",
            "started_at": time.time() - 3.0,
            "nav_page_id": "workspaces",
        }
    )
    iw.set_expanded(True, animate=False)
    ctrl._refresh_ui_now()
    _pump(app, 80)
    expanded_pm = _grab_island_snapshot(iw)
    named["expanded"] = expanded_pm
    iw.set_expanded(False, animate=False)
    _reset_items()
    ctrl._refresh_ui_now()

    # Compose 2-column showcase board
    canvas_w = 1220
    canvas_h = max(510, 82 + expanded_pm.height() + 26)
    board = QPixmap(canvas_w, canvas_h)
    board.fill(QColor("#111318" if is_dark else "#EDF0F6"))
    painter = QPainter(board)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    hdr_font = QFont("Segoe UI", 11)
    hdr_font.setWeight(QFont.Weight.DemiBold)
    cap_font = QFont("Segoe UI", 9)
    label_color = QColor("#A2A8BA" if is_dark else "#4E5565")
    title_color = QColor("#F1F3FA" if is_dark else "#151821")

    painter.setFont(hdr_font)
    painter.setPen(title_color)
    heading = (
        "MCP App v1.4.0 — Dynamic Island Notch & Neon (Тёмный фон рабочего стола)"
        if is_dark
        else "MCP App v1.4.0 — Dynamic Island Notch & Neon (Light Desktop Contrast)"
    )
    painter.drawText(24, 30, heading)

    y = 50
    for _key, label, pm in captures:
        painter.setFont(cap_font)
        painter.setPen(label_color)
        painter.drawText(24, y + 24, label)
        # Draw thin top screen-edge guide line for Notch states so top Bezier ears are clearly visible
        if _key != "capsule":
            painter.setPen(QPen(QColor("#262B3D" if is_dark else "#CBD2E1"), 1))
            painter.drawLine(235, y, 235 + pm.width() + 20, y)
        painter.drawPixmap(245, y, pm)
        y += max(52, pm.height() + 10)

    painter.setFont(cap_font)
    painter.setPen(label_color)
    exp_caption = (
        "9. Развёрнутая панель Notch (1/2 задачи, результат, недавние события, действия)"
        if is_ru
        else "9. Expanded Notch Panel (1/2 switcher, result preview, recent history, actions)"
    )
    painter.drawText(650, 64, exp_caption)
    painter.setPen(QPen(QColor("#262B3D" if is_dark else "#CBD2E1"), 1))
    painter.drawLine(640, 78, 640 + expanded_pm.width() + 20, 78)
    painter.drawPixmap(650, 78, expanded_pm)
    painter.end()

    out_path.parent.mkdir(parents=True, exist_ok=True)
    board.save(str(out_path), "PNG")
    return named


def _render_live_hub_board(
    win: MainWindow,
    app: QApplication,
    *,
    is_dark: bool,
    out_path: Path,
) -> None:
    """Capture all 5 Informative Idle modes + 4 expanded Live Hub sections (Activity, Agents, Server, History)."""
    ctrl = win.dynamic_island
    iw = ctrl.window
    is_ru = i18n.language == LANG_RU

    base_settings = replace(
        win.settings,
        island_enabled=True,
        island_display_mode="always",
        island_style="notch",
        island_neon_level="soft",
        island_density="comfortable",
        island_margin_top=0,
        island_animations_enabled=False,
        island_hide_fullscreen=False,
        pinned_island_widgets=["sdk16_demo", "github_actions"],
    )
    ctrl.apply_settings(base_settings)
    ctrl._active_items.clear()
    ctrl._transient_event = None
    ctrl._recent_history.clear()
    ctrl.update_connection_snapshot(
        want_running=True,
        overall="running",
        recovery_phase="healthy",
        provider=PROVIDER_LOCAL,
        backend_running=True,
        server_proc_state="running",
    )
    win._refresh_live_hub_widgets_async()
    win._refresh_live_hub_agents_async()
    _pump(app, 280)

    def _apply_rich_demo_metrics(active_tasks_val: int = 0) -> None:
        ctrl.update_idle_metrics(
            authorized_clients=3,
            active_tasks=active_tasks_val,
            last_result="✓ Codex · Аудит политик SDK 1.6 (4.2с)" if is_ru else "✓ Codex · SDK 1.6 Policy Audit (4.2s)",
            widget_summary="Демо SDK 1.6 · активно" if is_ru else "SDK 1.6 Demo · active",
            unread_notifications=2,
            uptime_text="18м 42с" if is_ru else "18m 42s",
            mcp_calls_text="24",
            telemetry_text=(
                "Вызовы MCP: 24 · Квота CLI-подписок: недоступно (нет публичного API)"
                if is_ru
                else "MCP calls: 24 · CLI subscription quota: unavailable (no public API)"
            ),
        )

    _apply_rich_demo_metrics(0)
    _pump(app, 40)

    # Seed one sanitized completed item for `last_result` idle mode & `history` tab
    ctrl.ingest_event_dict(
        {
            "event_id": "lh_hist_1",
            "category": "agents",
            "state": "completed",
            "source": "codex",
            "title": "Codex · Аудит политик SDK 1.6" if is_ru else "Codex · SDK 1.6 Policy Audit",
            "result_preview": (
                "Проверено 18 маршрутов, токены скрыты " + ("x" * 170)
                if is_ru
                else "Verified 18 routes, tokens redacted " + ("x" * 170)
            ),
            "duration_ms": 4200,
            "nav_page_id": "clients",
        }
    )
    ctrl._clear_transient_event()

    idle_modes: list[tuple[str, bool, str, QPixmap]] = []
    mode_specs = [
        ("minimal", False, "1. Idle · Минимальный (без «Готов»)" if is_ru else "1. Idle · Minimal (no 'Ready')"),
        ("server_clients", True, "2. Idle · Сервер + одобренные клиенты (📌)" if is_ru else "2. Idle · Server + Approved Clients (📌)"),
        ("last_result", False, "3. Idle · Последний результат + время" if is_ru else "3. Idle · Last Outcome + Time"),
        ("extension_widget", True, "4. Idle · Виджет SDK 1.6 Demo (📌)" if is_ru else "4. Idle · SDK 1.6 Demo Widget (📌)"),
    ]
    iw.set_expanded(False, animate=False)
    for m_key, pinned, label in mode_specs:
        ctrl.apply_settings(
            replace(
                base_settings,
                island_idle_mode=m_key,
                island_idle_pinned=pinned,
                island_idle_widget_id="sdk16_demo",
            )
        )
        ctrl._refresh_ui_now()
        _pump(app, 45)
        idle_modes.append((m_key, pinned, label, _grab_island_snapshot(iw)))

    # Active tasks pill with 3-bar vector wave + parallel segmented dots (LH-09)
    ctrl.register_local_cancellable_task(
        event_id="lh_act_1",
        title="ACP · Анализ безопасности Live Hub" if is_ru else "ACP · Live Hub Security Review",
        detail="Controlled · plan_only",
        category="agents",
        state="agent_working",
        nav_page_id="ext:acp_connector:acp_hub",
        on_cancel=lambda: None,
    )
    ctrl.ingest_event_dict(
        {
            "event_id": "lh_act_2",
            "category": "mcp_tools",
            "state": "tool_running",
            "source": "ext:sdk16_demo",
            "title": "sdk16_demo_echo",
            "started_at": time.time() - 5.0,
            "nav_page_id": "ext:sdk16_demo:overview",
        }
    )
    ctrl._refresh_ui_now()
    _pump(app, 45)
    idle_modes.append(
        (
            "active_wave_dots",
            False,
            "5. Active · Векторная волна + индикатор задач" if is_ru else "5. Active · Vector Wave + Parallel Dots",
            _grab_island_snapshot(iw),
        )
    )

    # Capture all 4 expanded Live Hub sections
    win._refresh_live_hub_widgets_async()
    win._refresh_live_hub_agents_async()
    _pump(app, 280)
    _apply_rich_demo_metrics(2)
    iw.set_expanded(True, animate=False)
    tab_snaps: dict[str, QPixmap] = {}
    for sec in ("activity", "agents", "server", "history"):
        iw.set_hub_section(sec)
        ctrl._refresh_ui_now()
        _pump(app, 65)
        tab_snaps[sec] = _grab_island_snapshot(iw)

    iw.set_hub_section("activity")
    iw.set_expanded(False, animate=False)
    ctrl._active_items.clear()
    ctrl._local_cancel_handlers.clear()
    ctrl.apply_settings(replace(base_settings, island_density="compact", island_idle_mode="minimal", island_idle_pinned=False))
    ctrl._refresh_ui_now()

    col2_x = 420
    col3_x = col2_x + max(tab_snaps["activity"].width(), tab_snaps["server"].width()) + 34
    canvas_w = col3_x + max(tab_snaps["agents"].width(), tab_snaps["history"].width()) + 34
    row2_y = 84 + max(tab_snaps["activity"].height(), tab_snaps["agents"].height()) + 40
    canvas_h = max(620, row2_y + max(tab_snaps["server"].height(), tab_snaps["history"].height()) + 28)

    board = QPixmap(canvas_w, canvas_h)
    board.fill(QColor("#111318" if is_dark else "#EDF0F6"))
    painter = QPainter(board)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    hdr_font = QFont("Segoe UI", 11)
    hdr_font.setWeight(QFont.Weight.DemiBold)
    cap_font = QFont("Segoe UI", 9)
    label_color = QColor("#A2A8BA" if is_dark else "#4E5565")
    title_color = QColor("#F1F3FA" if is_dark else "#151821")
    guide_pen = QPen(QColor("#262B3D" if is_dark else "#CBD2E1"), 1)

    painter.setFont(hdr_font)
    painter.setPen(title_color)
    painter.drawText(
        24,
        30,
        "MCP App v1.4.0 — MCP Live Hub (Информативные режимы Idle и 4 вкладки)"
        if is_ru
        else "MCP App v1.4.0 — MCP Live Hub (Informative Idle Modes & 4 Sections)",
    )

    iy = 62
    for _mk, _pin, lbl, pm in idle_modes:
        painter.setFont(cap_font)
        painter.setPen(label_color)
        painter.drawText(24, iy, lbl)
        painter.setPen(guide_pen)
        painter.drawLine(24, iy + 10, 24 + pm.width() + 16, iy + 10)
        painter.drawPixmap(32, iy + 10, pm)
        iy += pm.height() + 42

    tab_Specs = [
        ("activity", col2_x, 62, "Вкладка «Активность» + Виджеты SDK 1.6" if is_ru else "Tab: Activity + SDK 1.6 Island Widgets"),
        ("agents", col3_x, 62, "Вкладка «Агенты» (ACP + готовность CLI)" if is_ru else "Tab: Agents (ACP + External CLI Readiness)"),
        ("server", col2_x, row2_y - 22, "Вкладка «Сервер» (4 грани + телеметрия)" if is_ru else "Tab: Server (4 Facets + Provider Telemetry)"),
        ("history", col3_x, row2_y - 22, "Вкладка «История» (обрезка + Центр)" if is_ru else "Tab: History (Redacted + Activity Center)"),
    ]
    for sec_id, tx, ty, caption in tab_Specs:
        spm = tab_snaps[sec_id]
        painter.setFont(cap_font)
        painter.setPen(label_color)
        painter.drawText(tx, ty, caption)
        painter.setPen(guide_pen)
        painter.drawLine(tx - 6, ty + 10, tx + spm.width() + 10, ty + 10)
        painter.drawPixmap(tx, ty + 10, spm)

    painter.end()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    board.save(str(out_path), "PNG")


def _render_yasb_docking_diagram(
    idle_pm: QPixmap,
    active_pm: QPixmap,
    out_path: Path,
) -> None:
    """Render accurate 1:1 top desktop strip showing YASB 32 px reserved bar and flush Notch attachment at y=32."""
    scr = QGuiApplication.primaryScreen()
    avail_top = scr.availableGeometry().top() if scr is not None else 32
    bar_h = max(28, avail_top or 32)
    w = 1280
    h = 230
    canvas = QPixmap(w, h)
    canvas.fill(QColor("#141824"))
    p = QPainter(canvas)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    # Desktop wallpaper subtle gradient below YASB (y >= bar_h)
    desk_grad = QLinearGradient(0, bar_h, 0, h)
    desk_grad.setColorAt(0.0, QColor("#181E2E"))
    desk_grad.setColorAt(1.0, QColor("#111520"))
    p.fillRect(QRect(0, bar_h, w, h - bar_h), desk_grad)

    # Simulated YASB 32 px top reserved work-area bar (y = 0..32) — never overlapped!
    p.fillRect(QRect(0, 0, w, bar_h), QColor("#0D0F16"))
    p.setPen(QPen(QColor("#222739"), 1))
    p.drawLine(0, bar_h - 1, w, bar_h - 1)

    bar_font = QFont("Segoe UI", 9)
    bar_font.setWeight(QFont.Weight.DemiBold)
    p.setFont(bar_font)
    # Left YASB GlazeWM workspaces
    for idx, ws in enumerate(("1", "2", "3", "4")):
        rx = 14 + idx * 28
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#283149" if idx == 0 else "#171B26"))
        p.drawRoundedRect(QRect(rx, 5, 22, bar_h - 10), 5, 5)
        p.setPen(QColor("#F1F3FA" if idx == 0 else "#8E96AC"))
        p.drawText(QRect(rx, 5, 22, bar_h - 10), Qt.AlignmentFlag.AlignCenter, ws)

    p.setPen(QColor("#969DB2"))
    p.drawText(142, 20, "YASB Top Bar (work-area reserved: y = 0..32 px · 0 px overlap)")
    p.drawText(w - 210, 20, "CPU 4%  ·  RU  ·  22:58")

    # Flush-docked Notch at exact y = bar_h (32 px): Idle on left-center, Active on right-center
    idle_x = 340 - idle_pm.width() // 2
    active_x = 880 - active_pm.width() // 2
    p.drawPixmap(idle_x, bar_h, idle_pm)
    p.drawPixmap(active_x, bar_h, active_pm)

    note_font = QFont("Segoe UI", 9)
    p.setFont(note_font)
    p.setPen(QColor("#A2A8BA"))
    p.drawText(
        idle_x - 30,
        bar_h + idle_pm.height() + 26,
        f"Idle Notch: y = {bar_h} px (availableGeometry.top), {idle_pm.width()}×{idle_pm.height()} px",
    )
    p.drawText(
        active_x - 30,
        bar_h + active_pm.height() + 26,
        f"Active Notch: y = {bar_h} px (center-anchored morph), {active_pm.width()}×{active_pm.height()} px",
    )
    p.setPen(QColor("#45DFFF"))
    p.drawText(
        24,
        h - 22,
        "GlazeWM: WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE — не захватывается тайлингом и не перехватывает фокус",
    )
    p.end()
    canvas.save(str(out_path), "PNG")


def _try_save_morph_gif(win: MainWindow, app: QApplication, out_path: Path) -> bool:
    """Capture actual real-time frames of DynamicIslandWindow 240 ms Notch morphing into an animated GIF."""
    import shutil
    import subprocess

    ffmpeg_bin = shutil.which("ffmpeg")
    has_pil = False
    try:
        from PIL import Image  # noqa: F401
        has_pil = True
    except ImportError:
        has_pil = False
    if not has_pil and not ffmpeg_bin:
        return False

    ctrl = win.dynamic_island
    iw = ctrl.window
    s = replace(
        win.settings,
        island_enabled=True,
        island_display_mode="always",
        island_style="notch",
        island_neon_level="soft",
        island_margin_top=0,
        island_animations_enabled=True,
        island_hide_fullscreen=False,
    )
    ctrl._active_items.clear()
    ctrl._transient_event = None
    ctrl.apply_settings(s)
    iw.set_expanded(False, animate=False)
    ctrl._refresh_ui_now()
    _pump(app, 60)

    stage_w, stage_h = 520, 260
    qimages: list[QImage] = []

    def _capture_stage_frame() -> None:
        canvas = QImage(stage_w, stage_h, QImage.Format.Format_RGBA8888)
        canvas.fill(QColor("#141824"))
        p = QPainter(canvas)
        p.fillRect(QRect(0, 0, stage_w, 28), QColor("#0D0F16"))
        p.setPen(QColor("#23293B"))
        p.drawLine(0, 27, stage_w, 27)
        snap = _grab_island_snapshot(iw)
        x = (stage_w - snap.width()) // 2
        p.drawPixmap(x, 28, snap)
        p.end()
        qimages.append(canvas)

    for _ in range(4):
        _capture_stage_frame()

    # Morph Idle -> Active
    ctrl.ingest_event_dict(
        {
            "event_id": "gif_act",
            "category": "agents",
            "state": "agent_working",
            "source": "ext:acp_connector",
            "title": "ACP · Выполнение задачи SDK 1.6",
            "started_at": time.time() - 7.0,
            "nav_page_id": "ext:acp_connector:acp_hub",
        }
    )
    ctrl._refresh_ui_now()
    for _ in range(8):
        _pump(app, 32)
        _capture_stage_frame()

    # Morph Active -> Expanded
    iw.set_expanded(True, animate=True)
    for _ in range(8):
        _pump(app, 32)
        _capture_stage_frame()
    for _ in range(6):
        _capture_stage_frame()

    # Morph Expanded -> Idle
    iw.set_expanded(False, animate=True)
    ctrl.ingest_event_dict({"event_id": "gif_act", "category": "agents", "state": "clear", "source": "ext:acp_connector"})
    ctrl._refresh_ui_now()
    for _ in range(8):
        _pump(app, 32)
        _capture_stage_frame()

    if has_pil and qimages:
        from PIL import Image

        pil_frames = []
        for qim in qimages:
            ptr = qim.bits()
            ptr.setsize(qim.sizeInBytes())
            pil_frames.append(
                Image.frombytes("RGBA", (stage_w, stage_h), bytes(ptr), "raw", "RGBA").convert(
                    "P", palette=Image.Palette.ADAPTIVE
                )
            )
        pil_frames[0].save(
            str(out_path),
            save_all=True,
            append_images=pil_frames[1:],
            duration=45,
            loop=0,
        )
        return True

    if ffmpeg_bin and qimages:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as ftmp:
            fdir = Path(ftmp)
            for idx, qim in enumerate(qimages):
                qim.save(str(fdir / f"f_{idx:03d}.png"), "PNG")
            res = subprocess.run(
                [
                    ffmpeg_bin,
                    "-y",
                    "-framerate",
                    "22",
                    "-i",
                    str(fdir / "f_%03d.png"),
                    "-vf",
                    "split[s0][s1];[s0]palettegen[p];[s1][p]paletteuse",
                    str(out_path),
                ],
                capture_output=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
                check=False,
            )
            return res.returncode == 0 and out_path.is_file()
    return False


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    app = QApplication([])

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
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
            i18n.set_language(LANG_RU)
            settings = Settings(
                active_provider=PROVIDER_LOCAL,
                theme_mode="dark",
                language="ru",
                island_enabled=True,
                island_display_mode="always",
                island_style="notch",
                island_neon_level="soft",
                island_animations_enabled=False,
                island_hide_fullscreen=False,
            )
            settings.save()
            mgr = ServiceManager(settings)
            win = MainWindow(mgr, settings, tray_available=True)
            win.resize(1160, 750)
            win.show()
            _pump(app, 180)

            # Capture Extensions minimal loading state BEFORE installing extensions
            win.set_theme_mode(theme.THEME_DARK)
            win.set_language(LANG_RU)
            win.show_page("extensions")
            ext_page = win.extensions_page
            ext_page.wait_for_pending_async(5.0)
            ext_page._list_loading = True
            ext_page.installed_table.setVisible(False)
            ext_page.empty_state.set_content("Загрузка списка расширений…", "")
            ext_page.empty_state.setVisible(True)
            _dismiss_toasts(win, app)
            _pump(app, 60)
            win.grab().save(str(OUT_DIR / "09_extensions_loading_dark.png"), "PNG")
            ext_page._list_loading = False

            # Install official extensions & ACP Connector 0.3.0-dev
            ext_mgr = ext_page.manager
            for off_id in ("system_monitor", "sdk16_demo", "browser_automation", "github_actions"):
                ext_mgr.install_official(
                    off_id,
                    enable_after_install=(off_id in ("system_monitor", "sdk16_demo", "github_actions")),
                )

            has_acp = ACP_ZIP.is_file()
            if has_acp:
                ext_mgr.install_zip(
                    ACP_ZIP,
                    expected_sha256=file_sha256(ACP_ZIP),
                    owner_confirmed=True,
                )
                ext_mgr.enable("acp_connector")
                ext_mgr.set_service_provider_approved("acp_connector", "workspace_agent_provider", True)

            ext_page.refresh_all()
            win.sync_extension_pages()
            _pump(app, 120)

            if has_acp:
                win.pin_extension_page("ext:acp_connector:acp_hub", notify=False)
                ext_mgr.invoke_ui_action(
                    "acp_connector",
                    "acp_hub",
                    "dispatch_owner_task",
                    {
                        "agent": "mock",
                        "model": "__default__",
                        "project_id": "__none__",
                        "execution_mode": "plan_only",
                        "prompt": "Проверка интеграции Dynamic Island Notch и SDK 1.6",
                    },
                    locale="ru",
                    theme_mode="dark",
                    confirmed=True,
                )
            win.pin_extension_page("ext:system_monitor:monitor", notify=False)
            win.pin_extension_page("ext:sdk16_demo:overview", notify=False)
            win.pin_extension_page("ext:github_actions:workflows", notify=False)
            ext_mgr.invoke_supported_action("sdk16_demo", "start_demo_task", {})
            _pump(app, 250)

            # ---- DARK THEME (RU) ----
            win.set_theme_mode(theme.THEME_DARK)
            win.set_language(LANG_RU)
            _pump(app, 150)
            _dismiss_toasts(win, app)

            dark_snaps = _render_island_states_board(
                win, app, is_dark=True, out_path=OUT_DIR / "01_island_states_dark.png"
            )
            # Save individual key Notch & Capsule state PNGs for direct inspection
            for k_name, f_name in (
                ("notch_idle", "14_notch_idle.png"),
                ("notch_connecting", "15_notch_connecting.png"),
                ("notch_active", "16_notch_active.png"),
                ("parallel_tasks", "17_notch_parallel.png"),
                ("awaiting_confirmation", "18_notch_confirm.png"),
                ("completed", "19_notch_completed.png"),
                ("error", "20_notch_error.png"),
                ("expanded", "21_notch_expanded.png"),
                ("capsule", "22_island_capsule.png"),
            ):
                dark_snaps[k_name].save(str(OUT_DIR / f_name), "PNG")

            _render_yasb_docking_diagram(
                dark_snaps["notch_idle"],
                dark_snaps["notch_active"],
                OUT_DIR / "12_yasb_docked_notch_layout.png",
            )

            target_ext_page = "ext:acp_connector:acp_hub" if has_acp else "ext:sdk16_demo:overview"
            win.show_page(target_ext_page)
            _pump(app, 350)
            _dismiss_toasts(win, app)
            win.grab().save(str(OUT_DIR / "03_main_pinned_acp_dark.png"), "PNG")

            win.show_page("ext:sdk16_demo:overview")
            win.sidebar.set_collapsed(True, emit=False)
            _pump(app, 300)
            _dismiss_toasts(win, app)
            win.grab().save(str(OUT_DIR / "05_sidebar_collapsed_sdk16_dark.png"), "PNG")
            win.sidebar.set_collapsed(False, emit=False)

            win.show_page("settings")
            win.settings_page.show_category("dynamic_island")
            _pump(app, 180)
            _dismiss_toasts(win, app)
            win.grab().save(str(OUT_DIR / "07_settings_dynamic_island_dark.png"), "PNG")

            # Extensions transitional enable/disable state ("Включение…") in Dark RU
            win.show_page("extensions")
            ext_page.wait_for_pending_async(5.0)
            ext_page.select_extension("browser_automation")
            ext_page._inflight_toggles["browser_automation"] = "enabling"
            ext_page._apply_inflight_visual_state("browser_automation")
            _dismiss_toasts(win, app)
            _pump(app, 60)
            win.grab().save(str(OUT_DIR / "10_extensions_enable_disable_dark.png"), "PNG")
            ext_page._inflight_toggles.pop("browser_automation", None)
            ext_page._apply_inflight_visual_state("browser_automation")

            # ---- LIVE HUB DARK SURFACES (23, 25, 27, 28, 29) ----
            _render_live_hub_board(
                win, app, is_dark=True, out_path=OUT_DIR / "23_live_hub_tabs_board_dark.png"
            )

            # Populate LiveHubStore for Activity & Notification Center screenshot
            win.dynamic_island.ingest_event_dict(
                {
                    "event_id": "ac_1",
                    "category": "agents",
                    "state": "completed",
                    "source": "ext:acp_connector",
                    "title": "ACP · Проверка архитектуры MCP Live Hub",
                    "result_preview": "Проверены контракты LH-01..LH-09; секреты скрыты " + ("z" * 165),
                    "duration_ms": 3850,
                    "nav_page_id": "ext:acp_connector:acp_hub",
                }
            )
            win.live_hub_store.record_notification(
                event_id="ac_ntf_1",
                title="GitHub Actions: токен не настроен",
                summary="Укажите github_pat в Хранилище секретов для read-only статуса workflow и PR.",
                severity="warn",
                category="extensions",
                source="ext:github_actions",
                nav_page_id="ext:github_actions:workflows",
            )
            win.live_hub_store.record_notification(
                event_id="ac_ntf_2",
                title="Публичный туннель остановлен",
                summary="Локальный MCP Core продолжает штатную работу на loopback.",
                severity="error",
                category="connections",
                source="connections",
                nav_page_id="connections",
            )
            ac_dark = ActivityCenterDialog(
                win.live_hub_store,
                initial_tab="activity",
                parent=win,
            )
            ac_dark.resize(740, 540)
            ac_dark.show()
            _pump(app, 80)
            ac_dark.grab().save(str(OUT_DIR / "25_activity_notification_center_dark.png"), "PNG")
            ac_dark.close()

            # Command Palette with Favorites (★), Quick Actions (⚡), and unavailable reason
            win.settings.favorite_quick_actions = ["ai.quick_prompt", "hub.activity_center"]
            palette_actions = win.build_palette_actions()
            pal_dlg = CommandPaletteDialog(
                palette_actions,
                win,
                favorite_ids=win.settings.favorite_quick_actions,
            )
            pal_dlg.resize(620, 440)
            pal_dlg.show()
            _pump(app, 80)
            pal_dlg.grab().save(str(OUT_DIR / "27_command_palette_quick_actions_dark.png"), "PNG")
            pal_dlg.close()

            # Quick AI Prompt + Screen Capture with masked PROTECTED window & explicit consent checkbox
            synth_screen = QImage(640, 320, QImage.Format.Format_ARGB32_Premultiplied)
            synth_screen.fill(QColor("#161B29"))
            sp = QPainter(synth_screen)
            sp.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            sp.setPen(QColor("#969DB2"))
            sp.setFont(QFont("Consolas", 10))
            sp.drawText(22, 36, "Workspace: D:/Coding/MCP App  ·  branch: dev")
            sp.setPen(QColor("#45DFFF"))
            sp.drawText(22, 66, "GET /api/v1/activity/stream -> 200 text/event-stream (seq=42)")
            sp.end()
            safe_cap = capture_safe_screen_region(
                QRect(0, 0, 640, 320),
                protected_rects=[QRect(360, 80, 250, 180)],
                source_image_override=synth_screen,
            )
            real_caps = (
                win._call_workspace_agent_provider("describe_capabilities", {})
                if has_acp
                else {
                    "available": True,
                    "provider_name": "ACP Connector",
                    "supports_new_session": True,
                    "supports_resume": True,
                    "supports_cancel": True,
                    "supports_image_attachments": False,
                    "agents": [{"id": "opencode", "name": "OpenCode", "readiness": "installed", "models": ["default"]}],
                    "execution_modes": ["plan_only"],
                    "workspaces": [{"id": "mcp-app", "mode_ceiling": "plan_only"}],
                }
            )
            qai_dlg = QuickAiPromptDialog(
                capabilities=real_caps,
                sessions=[],
                provider_caller=lambda _m, _p: {"ok": True},
                initial_capture=safe_cap,
                parent=win,
            )
            qai_dlg.prompt_edit.setPlainText("Проверь маскирование защищённого окна и политику plan_only.")
            qai_dlg.resize(640, 610)
            qai_dlg.show()
            _pump(app, 80)
            qai_dlg.grab().save(str(OUT_DIR / "28_quick_ai_screen_capture_consent_dark.png"), "PNG")
            safe_cap.wipe()
            qai_dlg.close()

            # Pinned GitHub Actions official SDK 1.6 page
            win.show_page("ext:github_actions:workflows")
            _pump(app, 280)
            _dismiss_toasts(win, app)
            win.grab().save(str(OUT_DIR / "29_github_actions_page_dark.png"), "PNG")

            # ---- LIGHT THEME (EN) ----
            win.set_theme_mode(theme.THEME_LIGHT)
            win.set_language(LANG_EN)
            _pump(app, 200)
            _dismiss_toasts(win, app)

            _render_island_states_board(
                win, app, is_dark=False, out_path=OUT_DIR / "02_island_states_light.png"
            )

            win.show_page(target_ext_page)
            _pump(app, 350)
            _dismiss_toasts(win, app)
            win.grab().save(str(OUT_DIR / "04_main_pinned_acp_light.png"), "PNG")

            win.show_page("ext:sdk16_demo:overview")
            win.sidebar.set_collapsed(True, emit=False)
            _pump(app, 300)
            _dismiss_toasts(win, app)
            win.grab().save(str(OUT_DIR / "06_sidebar_collapsed_sdk16_light.png"), "PNG")
            win.sidebar.set_collapsed(False, emit=False)

            win.show_page("settings")
            win.settings_page.show_category("dynamic_island")
            _pump(app, 180)
            _dismiss_toasts(win, app)
            win.grab().save(str(OUT_DIR / "08_settings_dynamic_island_light.png"), "PNG")

            # Extensions transitional enable/disable state ("Disabling…") in Light EN
            win.show_page("extensions")
            ext_page.wait_for_pending_async(5.0)
            ext_page.select_extension("sdk16_demo")
            ext_page._inflight_toggles["sdk16_demo"] = "disabling"
            ext_page._apply_inflight_visual_state("sdk16_demo")
            _dismiss_toasts(win, app)
            _pump(app, 60)
            win.grab().save(str(OUT_DIR / "11_extensions_enable_disable_light.png"), "PNG")
            ext_page._inflight_toggles.pop("sdk16_demo", None)
            ext_page._apply_inflight_visual_state("sdk16_demo")

            # ---- LIVE HUB LIGHT SURFACES (24, 26) ----
            _render_live_hub_board(
                win, app, is_dark=False, out_path=OUT_DIR / "24_live_hub_tabs_board_light.png"
            )
            ac_light = ActivityCenterDialog(
                win.live_hub_store,
                initial_tab="notifications",
                parent=win,
            )
            ac_light.resize(740, 540)
            ac_light.show()
            _pump(app, 80)
            ac_light.grab().save(str(OUT_DIR / "26_activity_notification_center_light.png"), "PNG")
            ac_light.close()

            # Optional animated GIF of real 240 ms Notch morphing
            win.set_theme_mode(theme.THEME_DARK)
            win.set_language(LANG_RU)
            gif_saved = _try_save_morph_gif(win, app, OUT_DIR / "13_notch_morph_animation.gif")

            win.shutdown_subsystems()
            mgr.stop_all()
            win.allow_close()
            win.close()
            _pump(app, 100)

    print(f"Saved screenshots to {OUT_DIR} (gif_saved={gif_saved})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
