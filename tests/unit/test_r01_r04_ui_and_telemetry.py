"""Unit & widget tests for R01-R04 (TabWheelGuard, modal redesign, Clients Inspector, Connections, Multi-range telemetry)."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QPoint, QPointF, Qt
from PyQt6.QtGui import QWheelEvent
from PyQt6.QtWidgets import QApplication, QScrollArea, QTabWidget, QVBoxLayout, QWidget

from app.config import Settings
from app.ui.components.management_layout import ManagementTabs
from app.ui.components.modal_shell import ModalSegmentBar, StructuredInfoDialog
from app.ui.components.wheel_guard import install_tab_wheel_guard
from app.ui.oauth_execution_dialogs import ClientPermissionsDialog
from app.ui.pages.clients_page import ClientsPage
from app.ui.pages.connections_page import (
    ConnectionsPage,
    format_connection_history_entry,
    friendly_connection_summary,
)
from app.ui.pages.home_page import HomePage
from backend.monitoring import MetricsRegistry
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_store import OAuthClientInformationFull, OAuthStore


def _ensure_qapp() -> QApplication:
    inst = QApplication.instance()
    if isinstance(inst, QApplication):
        return inst
    return QApplication([])


class R01ToR04Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _ensure_qapp()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_tab_wheel_guard_blocks_tab_switch_and_forwards_scroll(self) -> None:
        scroll = QScrollArea()
        inner = QWidget()
        lay = QVBoxLayout(inner)
        tabs = ManagementTabs(inner)
        for idx in range(3):
            tabs.addTab(QWidget(), f"Tab {idx}")
        lay.addWidget(tabs)
        filler = QWidget()
        filler.setMinimumSize(400, 900)
        lay.addWidget(filler)
        scroll.setWidget(inner)
        scroll.resize(400, 300)
        scroll.show()
        install_tab_wheel_guard(scroll)
        self.app.processEvents()

        bar = tabs.tabBar()
        self.assertEqual(tabs.currentIndex(), 0)
        ev = QWheelEvent(
            QPointF(10, 10),
            QPointF(10, 10),
            QPoint(0, -120),
            QPoint(0, -120),
            Qt.MouseButton.NoButton,
            Qt.KeyboardModifier.NoModifier,
            Qt.ScrollPhase.ScrollUpdate,
            False,
        )
        QApplication.sendEvent(bar, ev)
        self.app.processEvents()
        self.assertEqual(tabs.currentIndex(), 0)

        seg = ModalSegmentBar((("a", "A"), ("b", "B"), ("c", "C")), inner)
        seg.set_current("a", emit=False)
        QApplication.sendEvent(seg, ev)
        self.app.processEvents()
        self.assertEqual(seg.current_key(), "a")

        qtab = QTabWidget(inner)
        qtab.addTab(QWidget(), "One")
        qtab.addTab(QWidget(), "Two")
        install_tab_wheel_guard(qtab)
        QApplication.sendEvent(qtab.tabBar(), ev)
        self.app.processEvents()
        self.assertEqual(qtab.currentIndex(), 0)
        scroll.close()

    def test_client_permissions_dialog_preserves_unknown_tools_and_allowlist(self) -> None:
        store = OAuthStore(self.root / "oauth.sqlite3", issuer="http://127.0.0.1:8000", resource_url="http://127.0.0.1:8000/mcp")
        approvals = ExecutionApprovals(store, default_profile="allowlist")
        store.save_client(
            OAuthClientInformationFull(
                client_id="cid-r01",
                client_name="Claude Test",
                redirect_uris=["http://127.0.0.1:19991/cb"],
                token_endpoint_auth_method="none",
            )
        )
        store.mark_approved("cid-r01")
        approvals.set_client_allowlist("cid-r01", windows="whoami\nhostname", hosts="srv.local", ssh_commands="uptime")
        approvals.set_client_tool_policy("cid-r01", denied_tools=["git_commit", "future_unknown_tool_v9"])

        dlg = ClientPermissionsDialog(
            approvals,
            "cid-r01",
            "Claude Test",
        )
        dlg.show()
        self.app.processEvents()
        # Switching scenario radio to safe and back to allowlist keeps custom allowlist non-destructively
        dlg._scenario_cards["safe"].radio.setChecked(True)
        self.app.processEvents()
        self.assertTrue(dlg.custom_body.isHidden())
        self.assertFalse(dlg.custom_inactive_note.isHidden())
        dlg._scenario_cards["allowlist"].radio.setChecked(True)
        self.app.processEvents()
        self.assertFalse(dlg.custom_body.isHidden())
        self.assertIn("whoami", dlg.windows_edit.toPlainText())
        self.assertIn("srv.local", dlg.hosts_edit.toPlainText())

        # Blocked tools search preserves unchecked & unknown denied tools when saving
        dlg.tool_search_edit.setText("git")
        self.app.processEvents()
        dlg.save()
        self.assertEqual(dlg.result(), ClientPermissionsDialog.DialogCode.Accepted)
        pol = approvals.client_tool_policy("cid-r01")
        self.assertIn("git_commit", pol["denied_tools"])
        self.assertIn("future_unknown_tool_v9", pol["denied_tools"])
        dlg.close()

    def test_clients_page_unified_inspector_and_structured_details(self) -> None:
        store_path = self.root / "clients.sqlite3"
        store = OAuthStore(store_path, issuer="http://127.0.0.1:8000", resource_url="http://127.0.0.1:8000/mcp")
        store.save_client(
            OAuthClientInformationFull(
                client_id="cid-r02",
                client_name="Cursor Client",
                redirect_uris=["http://127.0.0.1:19992/cb"],
                token_endpoint_auth_method="none",
            )
        )
        store.mark_approved("cid-r02")
        page = ClientsPage(store_path_fn=lambda: store_path, default_profile_fn=lambda: "allowlist")
        page.set_public_url("http://127.0.0.1:8000")
        self.app.processEvents()
        self.assertFalse(hasattr(page, "detail_tabs"))
        page.table.selectRow(0)
        self.app.processEvents()
        self.assertIn("Cursor Client", page.selection_summary.title.text())
        info_dlg = StructuredInfoDialog(
            title="Client Details",
            header_title="Cursor Client",
            header_subtitle="OAuth",
            rows=[("Name", "Cursor Client", False), ("ID", "cid-r02", True)],
            parent=page,
        )
        self.assertIsNotNone(info_dlg)
        info_dlg.close()
        page.close()

    def test_connections_honest_idle_and_history_formatting(self) -> None:
        summary = friendly_connection_summary("degraded", "timeout")
        self.assertTrue(summary)
        line, raw_tag = format_connection_history_entry(
            {"ts": 1700000000.0, "provider": "cloudflare_quick", "event": "reconnect", "result": "failed", "reason": "timeout"}
        )
        self.assertTrue(line)
        self.assertIn("reconnect", raw_tag)

        conn = ConnectionsPage()
        self.assertFalse(hasattr(conn, "history_collapsible"))
        self.assertFalse(hasattr(conn, "recovery_section"))
        conn.refresh_recovery(
            {
                "enabled": False,
                "state": "stopped",
                "attempt": 0,
                "max_attempts": 5,
                "next_delay": None,
                "reason": "",
                "provider": "",
                "wanted": False,
            }
        )
        self.app.processEvents()
        # Calm idle state hides inline recovery details; active error/backoff reveals concise inline line
        self.assertTrue(conn.recovery_inline_lbl.isHidden())
        conn.refresh_recovery(
            {
                "enabled": True,
                "state": "backoff",
                "attempt": 2,
                "max_attempts": 5,
                "next_delay": 4.0,
                "reason": "timeout",
                "provider": "cf_quick",
                "wanted": True,
            }
        )
        self.app.processEvents()
        self.assertFalse(conn.recovery_inline_lbl.isHidden())
        conn.close()

    def test_monitoring_multi_range_true_p95_and_uncollected_markers(self) -> None:
        reg = MetricsRegistry()
        for i in range(25):
            reg.record_request("tools/call", 10.0 + i * 5.0, error=(i == 24))
        for rk in ("3m", "15m", "1h", "6h"):
            snap = reg.snapshot(range_key=rk)
            self.assertEqual(snap["range"], rk)
            self.assertEqual(snap["window_requests"], 25)
            self.assertEqual(snap["window_errors"], 1)
            self.assertGreater(snap["window_p95_latency_ms"], 100.0)
            pts = snap["series"]
            self.assertTrue(any(p.get("collected") for p in pts))
            self.assertTrue(any(not p.get("collected") for p in pts))

        home = HomePage()
        home.set_chart_range("6h", emit=False)
        self.assertTrue(home.range_buttons["6h"].isChecked())
        s = Settings(activity_chart_range="1h")
        self.assertEqual(s.activity_chart_range, "1h")
        home.close()


if __name__ == "__main__":
    unittest.main()
