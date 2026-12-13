"""Unit & component regression tests for v1.4.0 manual acceptance fixes:
- 9-state multi-source ConnectionStateTracker & all 11 connection scenarios (Stage 1.2 / 1.3)
- Quick Tunnel immediate public/auth probe trigger on server start (ServiceManager + HealthMonitor)
- Notch & Capsule painter geometry, neon tokens, motion interruption & idle zero-timer discipline (Stage 3)
- Bounded in-memory recent results history & 6-state external AI-agent readiness (Stage 4)
- Win32 physical vs Qt logical DPI 100-200% multi-monitor fullscreen matching & STARTF_FORCEOFFFEEDBACK (Stage 5)
- Settings migration & IslandLivePreviewWidget non-spoofing preview (Stage 6)
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from PyQt6.QtCore import QRect, QRectF  # noqa: E402
from PyQt6.QtGui import QColor, QImage, QPainter  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from app.config import (  # noqa: E402
    ISLAND_NEON_LEVELS,
    ISLAND_STYLES,
    PROVIDER_CF_QUICK,
    PROVIDER_LOCAL,
    Settings,
)
from app.core.process import ProcState  # noqa: E402
from app.core.service_manager import ServiceManager  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.tokens import contrast_ratio  # noqa: E402
from app.ui.dynamic_island import (  # noqa: E402
    ISLAND_CONNECTION_STATES,
    ISLAND_PALETTE,
    ConnectionStateTracker,
    DynamicIslandController,
    _screen_matches_win32_monitor,
    build_notch_painter_path,
    detect_win32_fullscreen_on_screen,
    paint_island_chrome,
)
from app.ui.i18n import LANG_EN, LANG_RU, i18n  # noqa: E402
from app.ui.pages.settings_page import IslandLivePreviewWidget, SettingsPage  # noqa: E402
from backend.agent_adapters import AGENT_READINESS_STATES, describe_agent_integrations  # noqa: E402
from backend.extensions.runtime import STARTF_FORCEOFFFEEDBACK  # noqa: E402


class ConnectionModelAndNotchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        i18n.set_language(LANG_RU)
        theme.manager().set_mode(theme.THEME_DARK, self.app)

    def test_nine_connection_states_and_all_eleven_scenarios(self) -> None:
        self.assertEqual(
            ISLAND_CONNECTION_STATES,
            (
                "stopped",
                "starting",
                "connecting",
                "connected",
                "reconnecting",
                "degraded",
                "disconnected",
                "blocked",
                "error",
            ),
        )
        now = [1000.0]
        tracker = ConnectionStateTracker(monotonic_fn=lambda: now[0])

        # 1. Cold start with Quick Tunnel initial public/auth probe timeout during 30s startup grace:
        # MUST show starting -> connecting (never "disconnected" / "Потеря подключения")!
        st = tracker.update(
            want_running=True,
            overall="starting",
            recovery_phase="starting",
            provider=PROVIDER_CF_QUICK,
            backend_running=False,
            server_proc_state="starting",
            tunnel_proc_state="starting",
        )
        self.assertEqual(st, "starting")

        now[0] += 1.0
        st = tracker.update(
            want_running=True,
            overall="degraded",
            recovery_phase="degraded",
            provider=PROVIDER_CF_QUICK,
            backend_running=True,
            server_proc_state="running",
            tunnel_proc_state="running",
            public_observation="unhealthy",
            auth_observation="unhealthy",
            last_error="timeout",
        )
        self.assertEqual(st, "connecting")
        self.assertNotEqual(st, "disconnected")

        # At t=+14.4s (exact owner log reproduction!), still inside startup grace -> connecting, NOT disconnected!
        now[0] += 13.4
        st = tracker.update(
            want_running=True,
            overall="degraded",
            recovery_phase="degraded",
            provider=PROVIDER_CF_QUICK,
            backend_running=True,
            server_proc_state="running",
            tunnel_proc_state="running",
            public_observation="unhealthy",
            auth_observation="unhealthy",
            last_error="timeout",
        )
        self.assertEqual(st, "connecting")
        self.assertGreater(tracker.pending_deadline, now[0])

        # Tunnel probe succeeds -> connected
        now[0] += 2.0
        tracker.set_sse_state("connected")
        st = tracker.update(
            want_running=True,
            overall="running",
            recovery_phase="healthy",
            provider=PROVIDER_CF_QUICK,
            backend_running=True,
            server_proc_state="running",
            tunnel_proc_state="running",
            public_observation="healthy",
            auth_observation="healthy",
        )
        self.assertEqual(st, "connected")

        # 2 & 3. Manual stop and repeat start -> clean "stopped" -> "starting" -> "connected"
        now[0] += 5.0
        st = tracker.update(
            want_running=False,
            overall="stopped",
            recovery_phase="idle",
            provider=PROVIDER_CF_QUICK,
            backend_running=False,
            server_proc_state="stopped",
            tunnel_proc_state="stopped",
        )
        self.assertEqual(st, "stopped")

        now[0] += 1.0
        st = tracker.update(
            want_running=True,
            overall="running",
            recovery_phase="healthy",
            provider=PROVIDER_LOCAL,
            backend_running=True,
            server_proc_state="running",
        )
        self.assertEqual(st, "connected")

        # 4. Backend restart -> transitions cleanly through reconnecting without false disconnected
        now[0] += 2.0
        st = tracker.update(
            want_running=True,
            overall="starting",
            recovery_phase="recovering",
            provider=PROVIDER_CF_QUICK,
            backend_running=False,
            server_restarting=True,
        )
        self.assertIn(st, ("connecting", "reconnecting"))
        self.assertNotEqual(st, "disconnected")

        # 5. Tunnel recovery -> reconnecting -> connected
        now[0] += 2.0
        st = tracker.update(
            want_running=True,
            overall="degraded",
            recovery_phase="backoff",
            provider=PROVIDER_CF_QUICK,
            backend_running=True,
            server_proc_state="running",
            tunnel_proc_state="starting",
            last_error="retrying tunnel",
        )
        self.assertEqual(st, "reconnecting")

        now[0] += 3.0
        st = tracker.update(
            want_running=True,
            overall="running",
            recovery_phase="healthy",
            provider=PROVIDER_CF_QUICK,
            backend_running=True,
            server_proc_state="running",
            tunnel_proc_state="running",
            public_observation="healthy",
            auth_observation="healthy",
        )
        self.assertEqual(st, "connected")

        # 6. Short transient network blip (< 6s) -> calm reconnecting (never red disconnected!), recovers cleanly
        now[0] += 10.0
        st = tracker.update(
            want_running=True,
            overall="degraded",
            recovery_phase="degraded",
            provider=PROVIDER_CF_QUICK,
            backend_running=True,
            server_proc_state="running",
            tunnel_proc_state="running",
            public_observation="unhealthy",
            auth_observation="healthy",
            last_error="single probe blip",
        )
        self.assertEqual(st, "reconnecting")
        self.assertNotEqual(st, "disconnected")
        self.assertGreater(tracker.pending_deadline, now[0])

        now[0] += 2.5
        st = tracker.update(
            want_running=True,
            overall="running",
            recovery_phase="healthy",
            provider=PROVIDER_CF_QUICK,
            backend_running=True,
            server_proc_state="running",
            tunnel_proc_state="running",
            public_observation="healthy",
            auth_observation="healthy",
        )
        self.assertEqual(st, "connected")
        self.assertEqual(tracker.pending_deadline, 0.0)

        # 7a. Sustained public degradation while local backend stays up -> degraded (after 6s debounce)
        now[0] += 5.0
        tracker.update(
            want_running=True,
            overall="degraded",
            recovery_phase="degraded",
            provider=PROVIDER_CF_QUICK,
            backend_running=True,
            server_proc_state="running",
            tunnel_proc_state="running",
            public_observation="unhealthy",
            last_error="tunnel unreachable",
        )
        now[0] += 6.5
        self.assertTrue(tracker.evaluate_deadline())
        self.assertEqual(tracker.state, "degraded")

        # 7b. Permanent local backend loss while want_running=True -> disconnected ("Потеря подключения")
        tracker.update(
            want_running=True,
            overall="running",
            recovery_phase="healthy",
            provider=PROVIDER_LOCAL,
            backend_running=True,
            server_proc_state="running",
        )
        now[0] += 1.0
        tracker.update(
            want_running=True,
            overall="degraded",
            recovery_phase="offline",
            provider=PROVIDER_LOCAL,
            backend_running=False,
            server_proc_state="stopped",
            last_error="uvicorn exited",
        )
        now[0] += 6.5
        self.assertTrue(tracker.evaluate_deadline())
        self.assertEqual(tracker.state, "disconnected")

        # Immediate (0 ms debounce!) reporting of security block & fatal error
        st_blocked = tracker.update(
            want_running=True,
            overall="error",
            recovery_phase="blocked",
            provider=PROVIDER_CF_QUICK,
            backend_running=False,
            blocked_reason="OAuth storage blocked",
        )
        self.assertEqual(st_blocked, "blocked")

        st_err = tracker.update(
            want_running=True,
            overall="error",
            recovery_phase="exhausted",
            provider=PROVIDER_LOCAL,
            backend_running=False,
            last_error="Port 18765 bind failed",
        )
        self.assertEqual(st_err, "error")

        # 8 & 9. SSE stream drop while local backend is healthy -> stays connected, SSE facet tracks reconnecting -> connected
        now[0] += 5.0
        tracker.set_sse_state("reconnecting")
        st = tracker.update(
            want_running=True,
            overall="running",
            recovery_phase="healthy",
            provider=PROVIDER_LOCAL,
            backend_running=True,
            server_proc_state="running",
        )
        self.assertEqual(st, "connected")
        self.assertEqual(tracker.source_matrix()["sse_stream"], "reconnecting")
        tracker.set_sse_state("connected")
        self.assertEqual(tracker.source_matrix()["sse_stream"], "connected")

        # 10. Single AI-agent or extension disconnect never marks whole system disconnected!
        tracker.set_agent_state("codex", "unavailable")
        tracker.set_extension_state("acp_connector", "error")
        self.assertEqual(tracker.state, "connected")
        matrix = tracker.source_matrix()
        self.assertEqual(matrix["agents"]["codex"], "unavailable")
        self.assertEqual(matrix["extensions"]["acp_connector"], "error")

        # 11. Transport provider switch resets startup grace cleanly
        now[0] += 60.0
        st = tracker.update(
            want_running=True,
            overall="degraded",
            recovery_phase="degraded",
            provider=PROVIDER_CF_QUICK,
            backend_running=True,
            server_proc_state="running",
            tunnel_proc_state="starting",
            provider_switching=False,
        )
        self.assertEqual(st, "connecting")

    def test_service_manager_triggers_immediate_public_probe_when_server_becomes_healthy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with (
                patch("app.paths.user_data_dir", return_value=root),
                patch("app.core.service_manager.user_data_dir", return_value=root),
                patch("app.core.domain_state.user_data_dir", return_value=root),
            ):
                settings = Settings(active_provider=PROVIDER_CF_QUICK)
                mgr = ServiceManager(settings)
                mgr._want_running = True
                mgr._quick_url = "https://demo-quick.trycloudflare.com"
                mgr.server._state = ProcState.STARTING
                with (
                    patch.object(ServiceManager, "public_url", new="https://demo-quick.trycloudflare.com"),
                    patch.object(mgr.server, "is_alive", return_value=True),
                    patch.object(mgr.health, "probe_public_now") as probe_now,
                ):
                    mgr._on_server_health(True)
                    probe_now.assert_called_once()
                mgr.shutdown()

    def test_notch_geometry_palette_neon_levels_and_idle_compactness(self) -> None:
        self.assertEqual(ISLAND_STYLES, ("notch", "capsule"))
        self.assertEqual(ISLAND_NEON_LEVELS, ("off", "soft", "expressive"))
        # Reference Obsidian with the existing semantic accents. Both panel
        # surfaces support legible text, independent of decorative neon intensity.
        required = {
            "bg": "#08080A", "elevated": "#1D1D1F", "text_primary": "#FFFFFF",
            "text_secondary": "#9B9BA5", "cyan": "#4CC9F0", "electric_blue": "#8CA7A8",
            "violet": "#A6B4AF", "success": "#8BC6A7", "attention": "#FFC46B", "error": "#EE9096",
        }
        for role, expected in required.items():
            self.assertEqual(getattr(ISLAND_PALETTE, role), expected, role)
        for background in (ISLAND_PALETTE.bg, ISLAND_PALETTE.elevated):
            for role in ("text_primary", "text_secondary", "cyan", "electric_blue", "violet", "success", "attention", "error"):
                self.assertGreaterEqual(contrast_ratio(getattr(ISLAND_PALETTE, role), background), 4.5, role)

        body = QRectF(18.0, 0.0, 128.0, 30.0)
        notch_path = build_notch_painter_path(body, ear_radius=11.0, bottom_radius=15.0)
        bounds = notch_path.boundingRect()
        # Top concave Bezier ears extend wider than body width at y=0
        self.assertLess(bounds.left(), body.left())
        self.assertGreater(bounds.right(), body.right())
        self.assertAlmostEqual(bounds.top(), 0.0, places=2)

        # Render both Notch & Capsule across all 3 neon intensities without error
        for style_mode in ISLAND_STYLES:
            rim_levels = {}
            for neon_lvl in ISLAND_NEON_LEVELS:
                img = QImage(280, 64, QImage.Format.Format_ARGB32_Premultiplied)
                img.fill(0)
                p = QPainter(img)
                paint_island_chrome(
                    p,
                    body_rect=QRectF(18.0, 0.0, 244.0, 42.0),
                    style=style_mode,
                    neon_level=neon_lvl,
                    underlying_state="agent_working",
                    expanded=False,
                    docked_top=(style_mode == "notch"),
                    pulse_phase=0.5,
                )
                p.end()
                middle = img.pixelColor(140, 17)
                bg = QColor(ISLAND_PALETTE.bg)
                # At y=17 the reference top-centred 7.5% accent bloom has
                # fallen to ~4.7%; check its measured colour, not a flat fill.
                self.assertGreaterEqual(middle.alpha(), 245)
                expected_rgb = [round(c + (a - c) * 0.046) for c, a in zip(
                    bg.getRgb()[:3], QColor(ISLAND_PALETTE.cyan).getRgb()[:3], strict=True)]
                self.assertLessEqual(max(abs(x - y) for x, y in zip(middle.getRgb()[:3], expected_rgb, strict=True)), 2)
                self.assertEqual(img.pixelColor(0, 63).alpha(), 0)  # Outside the shape remains transparent.
                self.assertEqual(img.pixelColor(10, 1).alpha() > 0, style_mode == "notch")  # Attached ear vs capsule.
                rim_levels[neon_lvl] = img.pixelColor(140, 41).lightness()
            self.assertEqual(len(set(rim_levels.values())), 3)
            self.assertGreater(rim_levels["expressive"], rim_levels["soft"])

        # A stale notch is rendered as the status capsule without verbose labels or idle animation.
        settings = Settings(
            island_enabled=True,
            island_display_mode="always",
            island_style="notch",
            island_neon_level="soft",
            island_animations_enabled=True,
            island_hide_fullscreen=False,
        )
        ctrl = DynamicIslandController(
            settings=settings,
            admin_client_provider=lambda: None,
            backend_running_checker=lambda: False,
        )
        try:
            ctrl._refresh_ui_now()
            self.app.processEvents()
            iw = ctrl.window
            self.assertTrue(iw.compact_label.isVisible())
            self.assertTrue(iw.compact_divider.isVisible())
            self.assertEqual(iw.style_mode, "capsule")
            self.assertNotIn("не запущен", iw.compact_label.text().lower())
            self.assertGreaterEqual(iw._current_body_size.width(), 170)
            # Preserve the compact cap unless the translated status itself needs more room.
            status_width = iw.compact_label.fontMetrics().horizontalAdvance(iw.compact_label.text())
            self.assertLessEqual(status_width, iw.compact_label.width())
            self.assertLessEqual(iw._current_body_size.width(), max(280, 2 * status_width + 60))
            iw.stop_timers_and_animations()
            ctrl._refresh_ui_now()
            self.assertEqual(ctrl.active_timer_count(), 0)

            # Mid-flight animation interruption safety + bounded recent results history (maxlen=6)
            for idx in range(9):
                ctrl.ingest_event_dict(
                    {
                        "event_id": f"hist:{idx}",
                        "category": "agents",
                        "state": "agent_working",
                        "source": "codex",
                        "title": f"Task #{idx}",
                        "started_at": 1000.0 + idx,
                    }
                )
                ctrl._refresh_ui_now()
                ctrl.ingest_event_dict(
                    {
                        "event_id": f"hist:{idx}",
                        "category": "agents",
                        "state": "completed",
                        "source": "codex",
                        "title": f"Task #{idx}",
                        "result_preview": f"Result #{idx}",
                        "duration_ms": 1200,
                    }
                )
            self.assertEqual(len(ctrl.recent_items()), 6)
            self.assertEqual(ctrl.recent_items()[0].event_id, "hist:8")

            # Disable animations setting snaps immediately without starting QVariantAnimation
            settings.island_animations_enabled = False
            ctrl.apply_settings(settings)
            iw.set_expanded(True, animate=True)
            self.assertEqual(iw.active_timer_count(), 0)
        finally:
            ctrl.shutdown()

    def test_six_state_external_agent_readiness_and_no_false_activity(self) -> None:
        self.assertEqual(
            AGENT_READINESS_STATES,
            ("installed", "configured", "connected", "active", "unavailable", "unsupported"),
        )
        def _fake_which(binary: str) -> str | None:
            return f"C:\\bin\\{binary}.exe" if binary in ("claude", "codex") else None

        with (
            patch("shutil.which", side_effect=_fake_which),
            patch("backend.agent_adapters.probe_antigravity_conversation_env", return_value=False),
        ):
            items_idle = describe_agent_integrations(
                configured_agents={"claude_code"},
                connected_agents=set(),
                active_agents=set(),
            )
            self.assertEqual(items_idle["claude_code"]["readiness_state"], "configured")
            self.assertEqual(items_idle["codex"]["readiness_state"], "installed")
            self.assertEqual(items_idle["antigravity"]["readiness_state"], "unavailable")
            self.assertFalse(any(r["readiness_state"] == "active" for r in items_idle.values()))
            self.assertEqual(items_idle["antigravity"]["feature_states"]["passive_process_scraping"], "unsupported")
            self.assertEqual(items_idle["antigravity"]["capabilities"]["passive_process_scraping"], "unavailable")

            items_live = describe_agent_integrations(
                configured_agents={"claude_code"},
                connected_agents={"codex"},
                active_agents={"claude_code"},
            )
            self.assertEqual(items_live["claude_code"]["readiness_state"], "active")
            self.assertEqual(items_live["codex"]["readiness_state"], "connected")

    def test_win32_fullscreen_dpi_100_to_200_and_negative_offset_multimonitor(self) -> None:
        cases = [
            ("Mi Monitor", 1.0, QRect(0, 0, 1920, 1080), (0, 0, 1920, 1080)),
            ("Scale 125", 1.25, QRect(0, 0, 1536, 864), (0, 0, 1920, 1080)),
            ("Scale 150", 1.5, QRect(0, 0, 1707, 960), (0, 0, 2560, 1440)),
            ("Scale 175", 1.75, QRect(0, 0, 1463, 823), (0, 0, 2560, 1440)),
            ("Scale 200", 2.0, QRect(0, 0, 1920, 1080), (0, 0, 3840, 2160)),
            ("LG FULL HD", 1.25, QRect(2560, -127, 1536, 864), (2560, -127, 4480, 953)),
        ]
        for friendly_name, dpr, qt_logical_rect, win32_phys_rect in cases:
            fake_scr = MagicMock()
            fake_scr.name.return_value = friendly_name
            fake_scr.devicePixelRatio.return_value = dpr
            fake_scr.geometry.return_value = qt_logical_rect
            self.assertTrue(
                _screen_matches_win32_monitor(fake_scr, r"\\.\DISPLAY2", win32_phys_rect),
                msg=f"Failed matching {friendly_name} @ {dpr}x",
            )
            self.assertFalse(
                _screen_matches_win32_monitor(fake_scr, r"\\.\DISPLAY1", (-1920, 0, 0, 1080)),
            )

        fake_primary = QApplication.primaryScreen()
        if sys.platform == "win32" and fake_primary is not None:
            with patch("ctypes.windll.user32.GetForegroundWindow", return_value=777888):
                self.assertFalse(detect_win32_fullscreen_on_screen(fake_primary, {777888}))

        self.assertEqual(STARTF_FORCEOFFFEEDBACK, 0x00000080)

    def test_settings_migration_and_live_preview_non_spoofing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_file = root / "settings.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "theme_mode": "dark",
                        "language": "ru",
                        "island_enabled": True,
                        "island_position": "top_right",
                        "island_margin_top": 6,
                        "pinned_extension_pages": ["ext:acp_connector:acp_hub"],
                    }
                ),
                encoding="utf-8",
            )
            with patch.object(Settings, "path", return_value=cfg_file):
                loaded = Settings.load()
                self.assertEqual(loaded.island_style, "capsule")
                self.assertEqual(loaded.island_neon_level, "soft")
                self.assertEqual(loaded.island_position, "top_right")
                self.assertEqual(loaded.island_margin_top, 6)
                self.assertEqual(loaded.pinned_extension_pages, ["ext:acp_connector:acp_hub"])

            sp = SettingsPage(
                loaded,
                str(root / "cloudflared.exe"),
                tray_available=False,
                config_root=root,
                automation_dir=root / "auto",
            )
            try:
                self.assertIsInstance(sp.island_preview, IslandLivePreviewWidget)
                sp.show_category("dynamic_island")
                loaded.island_style, loaded.island_idle_mode = "notch", "minimal"
                loaded.island_neon_level, loaded.island_idle_pinned = "expressive", True
                sp.sync_island_settings(loaded)
                sp.populate_island_widgets_combo([("ext:example:one", "One")], "ext:example:one")
                for name in ("style_combo", "idle_mode_combo", "idle_pin_toggle", "idle_widget_combo",
                             "density_combo", "neon_combo"):
                    self.assertFalse(hasattr(sp, "island_" + name), name)
                updates: list[dict[str, object]] = []
                sp.island_settings_changed.connect(updates.append)
                sp._emit_island_settings()
                self.assertEqual(len(updates), 1)
                self.assertEqual(updates[0]["island_margin_top"], 6)
                for key in ("style", "neon_level", "density", "idle_mode", "idle_pinned", "idle_widget_id"):
                    self.assertNotIn("island_" + key, updates[0])
                self.assertTrue(sp.island_preview.state_buttons["idle"].isChecked())
                for lang in (LANG_RU, LANG_EN):
                    i18n.set_language(lang)
                    sp.retranslate()
                    for state in ("active", "connecting", "idle"):
                        sp.island_preview.set_preview_state(state)
                        with patch("app.ui.pages.settings_page.paint_island_chrome", wraps=paint_island_chrome) as paint:
                            pm = sp.island_preview.grab()
                        self.assertGreater(pm.width(), 100)
                        args = paint.call_args.kwargs
                        self.assertEqual((args["style"], args["neon_level"]), ("capsule", "soft"))
                        self.assertFalse(args["docked_top"])
                        self.assertFalse(args.get("minimal_idle", False))
                        if state == "idle":
                            self.assertEqual(args["body_rect"].height(), 36)
            finally:
                sp.shutdown()


if __name__ == "__main__":
    unittest.main()
