"""N07 lifecycle integration, deterministic fake processes and real bounded loopback probes."""
from __future__ import annotations

import http.server
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QEventLoop, QTimer, QUrl
from PyQt6.QtWidgets import QApplication

from app.config import PROVIDER_CF_NAMED, PROVIDER_CF_QUICK, PROVIDER_LOCAL, PROVIDER_NGROK, Settings
from app.core.health import HealthMonitor, HealthObservation
from app.core.process import ProcState
from app.core.service_manager import SERVER, TUNNEL, ServiceManager
from app.ui.i18n import LANG_EN, LANG_RU, i18n
from app.ui.pages.connections_page import ConnectionsPage


class _Process:
    def __init__(self, alive=True):
        self.alive = alive
        self.state = ProcState.RUNNING if alive else ProcState.STOPPED
        self.pid = None
        self.starts = 0
        self.stops = 0

    def is_alive(self):
        return self.alive

    def mark_health(self, ok):
        self.state = ProcState.RUNNING if ok and self.alive else ProcState.STARTING

    def stop(self):
        self.stops += 1
        self.alive = False
        self.state = ProcState.STOPPED

    stop_blocking = stop

    def start(self, *args, **kwargs):
        self.starts += 1
        self.alive = True
        self.state = ProcState.STARTING


class N07LifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.patches = [patch(name, return_value=self.root) for name in (
            "app.paths.user_data_dir", "app.config.user_data_dir", "app.core.service_manager.user_data_dir",
            "app.core.domain_state.user_data_dir")]
        for p in self.patches:
            p.start()
        self.manager = ServiceManager(Settings(active_provider=PROVIDER_LOCAL))
        m = self.manager
        m.server, m.tunnel = _Process(), _Process(False)
        m._procs = {SERVER: m.server, TUNNEL: m.tunnel}
        m._want_running = True
        m._backoff.jitter_ratio = 0
        self.clock = patch("app.core.service_manager.time.monotonic", return_value=100.0)
        self.now = self.clock.start()

    def tearDown(self):
        self.manager._halt()
        self.clock.stop()
        self.manager.deleteLater()
        self.app.processEvents()
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def observe(self, target="local", outcome="healthy"):
        self.manager._on_health_observation(HealthObservation(target, outcome, 200, 12, self.now.return_value, 1))

    def due(self):
        m = self.manager
        self.now.return_value = (m._budget.deadline or self.now.return_value) + .01
        m._retry_timer.stop()
        m._retry_due()

    def test_live_pid_but_unhealthy_backend_restarts_only_backend(self):
        m = self.manager
        for _ in range(3):
            self.observe(outcome="timeout")
            m._on_server_health(False)
        self.assertEqual(m.recovery_snapshot["state"], "backoff")
        self.assertEqual(m._budget.attempt, 1)
        self.due()
        self.assertEqual(m.server.stops, 1)
        self.assertEqual(m.tunnel.stops, 0)
        with patch.object(m, "_start_server") as start:
            m._on_exited(SERVER, 0, True)
            start.assert_called_once()

    def test_provider_failure_leaves_healthy_backend_untouched(self):
        m = self.manager
        m.settings.active_provider = PROVIDER_CF_NAMED
        m.tunnel = _Process()
        m._procs[TUNNEL] = m.tunnel
        self.observe()
        for _ in range(3):
            m._on_tunnel_health(False)
        self.due()
        self.assertEqual(m.tunnel.stops, 1)
        self.assertEqual(m.server.stops, 0)

    def test_network_flaps_clock_hints_do_not_reset_budget_or_deadline(self):
        m = self.manager
        m._schedule_restart(SERVER, 1)
        deadline = m._budget.deadline
        for _ in range(20):
            m._on_system_resumed(120)
            m._on_network_changed("online")
        self.assertEqual(m._budget.attempt, 1)
        self.assertEqual(m._budget.deadline, deadline)

    def test_stop_during_backoff_wins_over_queued_retry(self):
        m = self.manager
        m._schedule_restart(SERVER, 1)
        generation = m._run_id
        m.stop_all()
        self.assertGreater(m._run_id, generation)
        with patch.object(m, "_start_server") as start:
            m._retry_due()
            m._on_exited(SERVER, 0, True)
            m._on_quick_url("https://late.trycloudflare.com")
            start.assert_not_called()
        self.assertFalse(m.is_active)
        self.assertFalse(m._retry_timer.isActive())

    def test_exhaustion_manual_retry_and_stable_health_reset(self):
        m = self.manager
        for _ in range(5):
            m._schedule_restart(SERVER, 1)
            m._retry_timer.stop()
        m._schedule_restart(SERVER, 1)
        self.assertEqual(m.recovery_snapshot["state"], "exhausted")
        m._on_network_changed("online")
        self.assertTrue(m._budget.exhausted)
        m.retry_connection()
        self.assertFalse(m._budget.exhausted)
        self.assertEqual(m._budget.attempt, 1)
        m._retry_timer.stop()
        m.server.mark_health(True)
        self.observe()
        self.now.return_value += 61
        self.observe()
        self.assertEqual(m._budget.attempt, 0)

    def test_unknown_public_probe_does_not_restart_or_fake_healthy(self):
        m = self.manager
        m.settings.active_provider = PROVIDER_CF_NAMED
        m.tunnel = _Process()
        self.observe()
        self.observe("public", "dns_error")
        self.assertNotEqual(m.recovery_snapshot["state"], "healthy")
        self.assertEqual(m._budget.attempt, 0)
        self.assertEqual(m.server.stops, 0)
        self.assertEqual(m.tunnel.stops, 0)

    def test_tls_auth_redirect_are_blocked_no_fallback(self):
        m = self.manager
        for outcome in ("tls_error", "auth_error", "redirect_refused"):
            m._blocked_reason = ""
            self.observe("public", outcome)
            self.assertEqual(m.recovery_snapshot["state"], "blocked")
            self.assertEqual(m.active_provider, PROVIDER_LOCAL)
            self.assertFalse(m._retry_timer.isActive())

    def test_quick_changed_origin_warning_and_stale_url_removed(self):
        m = self.manager
        m.settings.active_provider = PROVIDER_CF_QUICK
        m.server.alive = False
        with patch.object(m, "_start_server"):
            m._on_quick_url("https://old.trycloudflare.com")
            self.assertEqual(m.public_url, "https://old.trycloudflare.com/mcp")
            m._on_exited(TUNNEL, 1, False)
            self.assertEqual(m.public_url, "")
            m._on_quick_url("https://new.trycloudflare.com")
            self.assertEqual(m.public_url, "https://new.trycloudflare.com/mcp")
            self.assertTrue(m.recovery_snapshot["url_changed"])

    def test_provider_switch_and_stop_cancel_pending_full_restart(self):
        m = self.manager
        m._schedule_restart(SERVER, 1)
        m.set_active_provider(PROVIDER_NGROK)
        m.stop_all()
        with patch.object(m, "start_all") as start:
            self.app.processEvents()
            m._retry_due()
            start.assert_not_called()
        self.assertEqual(m.active_provider, PROVIDER_NGROK)

    def test_enabling_recovery_does_not_start_stopped_profile(self):
        m = self.manager
        m.stop_all()
        with patch.object(m, "_start_server") as start:
            m.set_recovery_enabled(True)
            start.assert_not_called()
        self.assertFalse(m.is_active)

    def test_connections_refresh_theme_retranslate_are_read_only(self):
        m = self.manager
        m.settings.save()
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        page = ConnectionsPage()
        calls = []
        page.retry_requested.connect(lambda: calls.append("retry"))
        page.stop_requested.connect(lambda: calls.append("stop"))
        page.provider_selected.connect(calls.append)
        for lang in (LANG_EN, LANG_RU):
            i18n.set_language(lang)
            page.refresh_recovery(m.recovery_snapshot)
            page.retranslate()
            page.apply_theme()
        self.assertEqual(calls, [])
        self.assertEqual(before, {p: p.read_bytes() for p in before})
        self.assertTrue(page.endpoint.isReadOnly())
        page.deleteLater()


    def test_manual_retry_remains_available_with_auto_recovery_disabled(self):
        m = self.manager
        m.settings.auto_restart = False
        m.retry_connection()
        with patch.object(m, "_restart") as restart:
            self.due()
            restart.assert_called_once_with(SERVER)
        self.assertFalse(m.settings.auto_restart)

    def test_stale_ngrok_prepare_after_stop_cannot_spawn(self):
        from app.core.tunnels.base import LaunchSpec
        m = self.manager
        m.settings.active_provider = PROVIDER_NGROK
        generation = m._run_id
        m.stop_all()
        m._on_provider_result(generation, "prepare", (LaunchSpec(program="never-run"), ""))
        self.assertEqual(m.tunnel.starts, 0)
        self.assertFalse(m.is_active)

    def test_shutdown_and_emergency_cancel_backoff(self):
        m = self.manager
        m._schedule_restart(SERVER, 1)
        with patch.object(m, "_set_oauth_emergency_stop", return_value=True):
            m.emergency_stop()
        self.assertFalse(m._retry_timer.isActive())
        self.assertFalse(m.is_active)
        self.assertTrue(m._provider_cancel.is_set())
        m._retry_due()
        self.assertEqual(m.server.starts, 0)


class N07LiveBackendRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def wait_for(self, predicate, timeout_ms=15000):
        loop = QEventLoop()
        timer = QTimer()
        timer.setInterval(20)
        timer.timeout.connect(lambda: loop.quit() if predicate() else None)
        timer.start()
        QTimer.singleShot(timeout_ms, loop.quit)
        loop.exec()
        timer.stop()
        self.assertTrue(predicate(), "Live ServiceManager did not reach expected state")

    def test_real_owned_backend_crash_recovers_same_origin_and_stop_wins(self):
        import socket
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            with patch.dict(os.environ, {"APPDATA": tmp, "LOCALAPPDATA": tmp}), patch(
                "app.core.service_manager.user_data_dir", return_value=root / "MCPApp"
            ), patch("app.core.service_manager.px.load") as proxy:
                from app.core.proxy import ProxySettings
                proxy.return_value = ProxySettings()
                settings = Settings(active_provider=PROVIDER_LOCAL, server_port=port, backend_workdir=str(root / "backend"))
                manager = ServiceManager(settings)
                manager._backoff.base_seconds = .1
                manager._backoff.jitter_ratio = 0
                try:
                    manager.start_all()
                    self.wait_for(lambda: manager.recovery_snapshot["state"] == "healthy")
                    old_pid = manager.server.pid
                    token_bytes = (root / "MCPApp" / "token.json").read_bytes()
                    self.assertTrue(manager.server.identity is not None)
                    manager.server._proc.kill()  # only the exact QProcess handle started by this fixture
                    self.wait_for(lambda: manager.server.pid not in (None, old_pid) and manager.recovery_snapshot["state"] == "healthy")
                    self.assertEqual((root / "MCPApp" / "token.json").read_bytes(), token_bytes)
                    self.assertEqual(manager._budget.attempt, 1)
                    self.assertFalse(manager.health._public_origin)
                    manager.stop_all()
                    self.wait_for(lambda: manager.recovery_snapshot["state"] == "stopped")
                    manager._retry_due()
                    self.assertFalse(manager.server.is_alive())
                finally:
                    manager.shutdown()
                    manager.deleteLater()
                    self.app.processEvents()


class _Handler(http.server.BaseHTTPRequestHandler):
    status = 200
    body = b"{}"
    redirect = ""
    seen: list[dict] = []

    def do_GET(self):
        type(self).seen.append(dict(self.headers))
        self.send_response(self.status)
        self.send_header("Content-Length", str(len(self.body)))
        if self.redirect:
            self.send_header("Location", self.redirect)
        self.end_headers()
        try:
            self.wfile.write(self.body)
        except (ConnectionError, OSError):
            pass

    def log_message(self, *args):
        pass


class N07LoopbackHealthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.handler = type("Handler", (_Handler,), {"seen": []})
        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self.handler)
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.http.server_port
        self.monitor = HealthMonitor("127.0.0.1", self.port, self.port)
        self.monitor.start()
        self.monitor._timer.stop()

    def tearDown(self):
        self.monitor.stop()
        self.monitor.deleteLater()
        self.app.processEvents()
        self.http.shutdown()
        self.http.server_close()
        self.thread.join(2)

    def probe(self, *, protected=False):
        loop = QEventLoop()
        observations = []
        def done(value):
            observations.append(value)
            loop.quit()
        self.monitor.observed.connect(done)
        self.monitor._probe("public" if protected else "local", QUrl(f"http://127.0.0.1:{self.port}/mcp"),
                            1000, protected=protected)
        QTimer.singleShot(1500, loop.quit)
        loop.exec()
        self.monitor.observed.disconnect(done)
        self.assertEqual(len(observations), 1)
        return observations[0]

    def test_local_health_is_measured_without_credentials(self):
        result = self.probe()
        self.assertTrue(result.ok)
        self.assertIsNotNone(result.latency_ms)
        self.assertNotIn("Authorization", self.handler.seen[0])
        self.assertNotIn("Cookie", self.handler.seen[0])

    def test_protected_401_is_readiness_not_backend_failure(self):
        self.handler.status = 401
        self.assertTrue(self.probe(protected=True).ok)
        self.assertEqual(self.probe().outcome, "auth_error")

    def test_cross_origin_redirect_never_followed(self):
        self.handler.status = 302
        self.handler.redirect = "http://127.0.0.1:1/private?token=canary"
        self.assertEqual(self.probe().outcome, "redirect_refused")
        self.assertEqual(len(self.handler.seen), 1)

    def test_response_size_is_bounded(self):
        self.handler.body = b"x" * (70 * 1024)
        self.assertEqual(self.probe().outcome, "response_too_large")

    def test_cancel_then_restart_discards_old_callbacks(self):
        results = []
        self.monitor.observed.connect(results.append)
        self.monitor.probe_now()
        self.monitor.stop()
        self.monitor.start()
        self.monitor._timer.stop()
        self.app.processEvents()
        self.assertEqual(results, [])

    def test_tls_untrusted_certificate_is_never_ignored(self):
        import datetime
        import ssl
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        with tempfile.TemporaryDirectory() as tmp:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
            now = datetime.datetime.now(datetime.timezone.utc)
            certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
            cert_path, key_path = Path(tmp) / "test-cert.pem", Path(tmp) / "test-key.pem"
            cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self.handler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert_path, key_path)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            loop, results = QEventLoop(), []
            def done(result):
                results.append(result)
                loop.quit()
            self.monitor.observed.connect(done)
            try:
                self.monitor._probe("tls", QUrl(f"https://127.0.0.1:{server.server_port}/health"), 1000)
                QTimer.singleShot(1500, loop.quit)
                loop.exec()
                self.assertEqual(len(results), 1)
                self.assertEqual(results[0].outcome, "tls_error")
                self.assertEqual(self.handler.seen, [])
            finally:
                self.monitor.observed.disconnect(done)
                server.shutdown()
                server.server_close()
                worker.join(2)

    def test_local_only_has_no_external_probe(self):
        with patch.object(self.monitor, "_probe") as probe:
            self.monitor.probe_now()
            self.assertEqual([c.args[0] for c in probe.call_args_list], ["local"])


if __name__ == "__main__":
    unittest.main()
