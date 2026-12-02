"""Integration tests for Stage A2 Blocks A & F: tunnel stability and honest UI status synchronization."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from app.config import PROVIDER_CF_NAMED, PROVIDER_LOCAL, Settings
from app.core.health import HealthObservation
from app.core.process import ProcState
from app.core.service_manager import SERVER, TUNNEL, TUNNEL_STARTUP_GRACE_MS, Overall, ServiceManager
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from app.ui.main_window import MainWindow


class _FakeProcess:
    def __init__(self, alive: bool = True) -> None:
        self.alive = alive
        self.state = ProcState.RUNNING if alive else ProcState.STOPPED
        self.pid: int | None = 1234 if alive else None
        self.starts = 0
        self.stops = 0

    def is_alive(self) -> bool:
        return self.alive

    def mark_health(self, ok: bool) -> None:
        self.state = ProcState.RUNNING if (ok and self.alive) else ProcState.STARTING

    def stop(self) -> None:
        self.stops += 1
        self.alive = False
        self.state = ProcState.STOPPED

    stop_blocking = stop

    def start(self, *args, **kwargs) -> None:  # noqa: ANN002, ANN003
        self.starts += 1
        self.alive = True
        self.state = ProcState.STARTING


class StageA2TransportAndStatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._patches = [
            patch(name, return_value=self.root)
            for name in (
                "app.paths.user_data_dir",
                "app.config.user_data_dir",
                "app.core.service_manager.user_data_dir",
                "app.core.domain_state.user_data_dir",
            )
        ]
        for p in self._patches:
            p.start()
        self._mono_val = 100.0
        self._mono_patch = patch("app.core.service_manager.time.monotonic", side_effect=lambda: self._mono_val)
        self._mono_patch.start()
        self.settings = Settings(
            active_provider=PROVIDER_CF_NAMED,
            public_url="https://mcp.example.com",
            language=LANG_RU,
        )
        self.manager = ServiceManager(self.settings)
        self.manager.server = _FakeProcess(True)  # type: ignore[assignment]
        self.manager.tunnel = _FakeProcess(True)  # type: ignore[assignment]
        self.manager._procs = {SERVER: self.manager.server, TUNNEL: self.manager.tunnel}
        self.manager._want_running = True
        self.manager._backoff.jitter_ratio = 0.0
        self.manager._public_url = "https://mcp.example.com"

    def tearDown(self) -> None:
        self.manager._halt()
        self.manager.deleteLater()
        self.app.processEvents()
        self._mono_patch.stop()
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    def _obs(self, target: str, outcome: str = "healthy", code: int | None = 200) -> None:
        self.manager._on_health_observation(
            HealthObservation(target, outcome, code, 12, self._mono_val, self.manager.health.generation)
        )

    def test_named_tunnel_grace_prevents_premature_restart_during_startup(self) -> None:
        m = self.manager
        m.tunnel.state = ProcState.STARTING
        m._tunnel_grace.start(TUNNEL_STARTUP_GRACE_MS)
        for _ in range(5):
            m._on_tunnel_health(False)
        self.assertEqual(m.tunnel.stops, 0)
        self.assertFalse(m._retry_timer.isActive())

        # Once grace expires and tunnel becomes healthy, Named public endpoint is restored.
        m._tunnel_grace.stop()
        m._on_tunnel_health(True)
        self.assertEqual(m.tunnel.state, ProcState.RUNNING)
        self.assertEqual(m.component_states["tunnel"], "connected")

    def test_single_blip_does_not_restart_or_flicker_reconnecting(self) -> None:
        m = self.manager
        for target in ("local", "public", "auth"):
            self._obs(target, "healthy", 200)
        m._on_server_health(True)
        m._on_tunnel_health(True)
        self.assertEqual(m.overall, Overall.RUNNING)
        self.assertEqual(m.recovery_phase, "healthy")

        # Single transient tunnel readiness miss or single public DNS timeout does not trigger restart/reconnecting.
        self._mono_val += 2.0
        m._on_tunnel_health(False)
        self._obs("public", "dns_error", None)
        self.assertEqual(m.tunnel.stops, 0)
        self.assertFalse(m._retry_timer.isActive())
        self.assertEqual(m.overall, Overall.RUNNING)
        self.assertEqual(m.recovery_phase, "healthy")

        # Second consecutive public failure degrades public reachability without killing healthy backend.
        self._mono_val += 2.0
        self._obs("public", "dns_error", None)
        self.assertEqual(m.component_states["backend"], "running")
        self.assertEqual(m.recovery_phase, "degraded")

    def test_self_recovery_cancels_pending_retry_and_aborts_kill(self) -> None:
        m = self.manager
        m._schedule_restart(TUNNEL, "test transient")
        self.assertTrue(m._retry_timer.isActive())

        # Tunnel recovers on its own before timer fires.
        self._mono_val += 2.0
        self._obs("local", "healthy", 200)
        self._obs("public", "healthy", 200)
        self._obs("auth", "healthy", 200)
        m._on_tunnel_health(True)

        self.assertFalse(m._retry_timer.isActive())
        m._restart(TUNNEL)
        self.assertEqual(m.tunnel.stops, 0)

    def test_isolated_tunnel_failure_keeps_backend_alive_and_manual_stop_wins(self) -> None:
        m = self.manager
        for target in ("local", "public", "auth"):
            self._obs(target, "healthy", 200)
        m._on_server_health(True)
        m._on_tunnel_health(True)

        # Simulate tunnel exit without crashing backend.
        m.tunnel.alive = False
        m.tunnel.state = ProcState.FAILED
        m._on_exited(TUNNEL, 1, False)
        self.assertEqual(m.component_states["backend"], "running")
        self.assertEqual(m.component_states["tunnel"], "error")
        self.assertTrue(m._retry_timer.isActive())

        # Manual stop immediately cancels retry and dominates recovery timers.
        m.stop_all()
        self.assertFalse(m._want_running)
        self.assertFalse(m._retry_timer.isActive())
        self.assertEqual(m.overall, Overall.STOPPED)
        self.assertEqual(m.recovery_phase, "stopped")

    def test_main_window_sidebar_reflects_truthful_phases_and_resyncs_on_restore(self) -> None:
        i18n.set_language(LANG_RU)
        m = self.manager
        self.settings.active_provider = PROVIDER_LOCAL
        m._public_url = ""
        m.tunnel = _FakeProcess(False)  # type: ignore[assignment]
        m._procs[TUNNEL] = m.tunnel

        win = MainWindow(m, self.settings)
        try:
            # Initial unknown/checking phase when active but no fresh probe yet.
            m._on_server_health(True)
            self.app.processEvents()
            self.assertEqual(m.recovery_phase, "unknown")
            self.assertEqual(win.sidebar._chip_text.text(), tr("sidebar.phase.unknown"))
            self.assertNotEqual(win.sidebar._chip_text.text(), tr("sidebar.phase.backoff"))

            # Healthy local endpoint -> Connected.
            self._obs("local", "healthy", 200)
            m._on_server_health(True)
            self.app.processEvents()
            self.assertEqual(m.recovery_phase, "healthy")
            self.assertEqual(win.sidebar._chip_text.text(), tr("sidebar.phase.healthy"))

            # Simulated reconnecting (server exit -> backoff) -> English retranslate + tray restore keeps sync.
            m.server.alive = False
            m.server.state = ProcState.FAILED
            m._on_exited(SERVER, 1, False)
            self.app.processEvents()
            self.assertEqual(win.sidebar._chip_text.text(), tr("sidebar.phase.backoff"))

            i18n.set_language(LANG_EN)
            self._mono_val += 2.0
            m.server.alive = True
            m.server.state = ProcState.RUNNING
            self._obs("local", "healthy", 200)
            m._on_server_health(True)
            win.show_and_raise()
            self.app.processEvents()
            self.assertEqual(win.sidebar._chip_text.text(), tr("sidebar.phase.healthy"))
            self.assertEqual(win.sidebar._chip_text.text(), "Connected")
        finally:
            win.close()
            win.deleteLater()
            self.app.processEvents()


if __name__ == "__main__":
    unittest.main()
