"""Stage A2.4 display-only noise and adaptive terminal regressions."""
from __future__ import annotations

import unittest

from PyQt6.QtWidgets import QApplication, QPlainTextEdit

from app.core.session_log_filter import SessionAuthNoiseFilter
from app.core.tunnel_log import TunnelLogDisplayFilter
from app.ui.components.log_viewer import LogViewerWidget
from backend.auth_log_aggregator import _format_auth_message


def auth_message(*, summary: bool = False, count: int = 1, method: str = "GET", peer: str = "192.0.2.10") -> str:
    message = _format_auth_message(
        category="missing_bearer", status=401, method=method, path="/mcp",
        count=count, is_summary=summary,
    )
    return f"{message} ← {peer}"


class StageA24NoiseTests(unittest.TestCase):
    def test_auth_episode_rate_escalation_new_peer_and_bounded_cache(self) -> None:
        filt = SessionAuthNoiseFilter(max_keys=2, quiet_seconds=1800)
        self.assertEqual(filt.decide(auth_message(), "INFO", now=0), (True, "INFO"))
        for sec in range(60, 7200, 60):
            self.assertEqual(filt.decide(auth_message(summary=True), "INFO", now=sec), (False, "INFO"))
        self.assertEqual(filt.decide(auth_message(summary=True, count=30), "INFO", now=7200), (True, "WARNING"))
        self.assertEqual(filt.decide(auth_message(summary=True, count=30), "INFO", now=7260), (False, "INFO"))
        self.assertEqual(filt.decide(auth_message(peer="192.0.2.11"), "INFO", now=7261), (True, "INFO"))
        self.assertEqual(filt.decide(auth_message(method="POST"), "INFO", now=7262), (True, "INFO"))
        self.assertLessEqual(len(filt._seen), 2)
        self.assertEqual(filt.decide(auth_message(method="POST"), "INFO", now=9100), (True, "INFO"))
        self.assertEqual(filt.decide(auth_message(), "ERROR"), (True, "ERROR"))
        self.assertEqual(filt.decide("TLS error", "WARNING"), (True, "WARNING"))

    def test_healthy_dns_no_periodic_report_and_state_rearms(self) -> None:
        filt = TunnelLogDisplayFilter()
        dns = "2026-12-02T10:00:00Z ERR Failed to refresh DNS local resolver error=lookup region1.v2.argotunnel.com: i/o timeout"
        self.assertIsNotNone(filt.process(dns, tunnel_healthy=True, now=0).display_line)
        for sec in range(60, 1800, 60):
            filt.observe_health(True)
            result = filt.process(dns, tunnel_healthy=True, now=sec)
            self.assertIsNone(result.display_line)
            self.assertEqual(result.persist_level, "INFO")
            self.assertTrue(result.suppress_raw)
        result = filt.process(dns, tunnel_healthy=False, now=1800)
        self.assertIsNotNone(result.display_line)
        self.assertEqual(result.persist_level, "WARNING")
        filt.observe_health(True)
        self.assertIsNotNone(filt.process(dns, tunnel_healthy=True, now=1801).display_line)
        tls = "ERR Failed to dial to edge error=x509: certificate signed by unknown authority"
        self.assertEqual(filt.process(tls, tunnel_healthy=True).display_line, tls)
        mixed = tls + " context canceled"
        self.assertEqual(filt.process(mixed, tunnel_healthy=True).display_line, mixed)
        filt.reset()
        self.assertIsNotNone(filt.process(dns, tunnel_healthy=True).display_line)


class StageA24GuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self.viewer = LogViewerWidget()
        self.viewer.resize(900, 400)
        self.viewer.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        self.viewer.close()
        self.viewer.deleteLater()
        self.app.processEvents()

    def test_terminal_expands_wraps_and_preserves_scroll_on_append(self) -> None:
        lv = self.viewer.log_view
        self.assertEqual(lv.lineWrapMode(), QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.assertLess(self.viewer.table_panel.height(), 400)
        small_height = lv.height()
        self.viewer.resize(1300, 850)
        self.app.processEvents()
        self.assertGreater(lv.height(), small_height + 300)
        self.assertGreater(lv.height(), 420)
        self.assertLessEqual(self.viewer.height() - self.viewer.table_panel.geometry().bottom(), 3)
        for i in range(200):
            lv.append_line("backend", f"line {i}: " + "long terminal text " * 20)
        lv.flush_now()
        self.app.processEvents()
        bar = lv.verticalScrollBar()
        self.assertGreater(bar.maximum(), 20)
        self.assertEqual(bar.value(), bar.maximum())
        bar.setValue(10)
        lv.append_line("backend", "new event")
        lv.flush_now()
        self.app.processEvents()
        self.assertEqual(bar.value(), 10)
        lv.re_render()
        self.app.processEvents()
        self.assertEqual(bar.value(), 10)
        self.viewer.resize(900, 400)
        self.app.processEvents()
        self.assertLess(bar.value(), bar.maximum())
        self.assertEqual(lv.horizontalScrollBar().maximum(), 0)

    def test_legacy_timestamp_and_auth_summary_filtered_without_hiding_errors(self) -> None:
        lv = self.viewer.log_view
        prefix = "2026-12-02 22:38:30,341 [INFO] "
        lv.append_line("backend", prefix + auth_message())
        for _ in range(12):
            lv.append_line("backend", prefix + auth_message(summary=True))
        lv.append_line("backend", prefix + auth_message(peer="192.0.2.11"))
        lv.append_line("backend", prefix + auth_message(summary=True, count=30))
        lv.append_line("backend", prefix + auth_message(summary=True, count=30))
        lv.append_line("backend", "2026-12-02 22:39:00,000 [WARNING] invalid Bearer")
        lv.append_line("backend", "2026-12-02 22:39:01,000 [ERROR] TLS error")
        lv.flush_now()
        self.assertEqual(lv.records_count(), (5, 5))
        self.assertEqual(lv.error_count(), 1)
        self.assertNotIn("2026-12-02", lv.plain_text())
        self.assertNotIn("[INFO]", lv.plain_text())
        self.assertIn("22:38:30", lv.plain_text())
        lv.set_filters(level="WARN")
        self.assertEqual(lv.records_count(), (3, 5))
        lv.clear_log()
        lv.set_filters(level="ALL")
        lv.append_line("backend", prefix + auth_message())
        lv.flush_now()
        self.assertEqual(lv.records_count(), (1, 1))
