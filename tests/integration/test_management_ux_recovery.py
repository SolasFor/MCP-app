"""Local-only Qt regression tests for narrow policy rows, inspectors and snapshot search."""
# ruff: noqa: E402 -- Qt must use the offscreen platform before importing GUI modules.
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QLabel, QTableWidgetItem, QVBoxLayout, QWidget

from app.core.secret_store import SecretStore
from app.ui.components.management_layout import SelectionSummary, management_split, selection_inspector
from app.ui.components.table import DataTable
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from app.ui.pages.devices_page import DevicesPage
from app.ui.pages.extensions_page import ExtensionsPage
from app.ui.pages.security_page import SecurityPage
from backend.extensions.manager import ExtensionManager


class ManagementUxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.addCleanup(i18n.set_language, i18n.language)

    def visible(self, widget, width=800, height=540):
        widget.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        widget.resize(width, height)
        widget.show()
        self.addCleanup(widget.close)
        self.tick()
        return widget

    def tick(self):
        for _ in range(4):
            self.app.processEvents()

    def test_inspector_uses_no_space_when_empty_filtered_or_in_error_and_restores_selection(self):
        primary = QWidget()
        layout = QVBoxLayout(primary)
        table = DataTable(["Name", "State"])
        layout.addWidget(table)
        error = QLabel("Fetch failed; retry", primary)
        error.hide()
        layout.addWidget(error)
        summary = SelectionSummary(table, 0, (1,), (0, 1))
        detail = QLabel("real detail")
        pane = self.visible(management_split(primary, selection_inspector(summary, detail)))
        side = pane.widget(1)
        self.assertTrue(side.isHidden())
        self.assertEqual(pane.sizes()[1], 0)
        table.setRowCount(2)
        for row, text in enumerate(("Mint", "Copper")):
            table.setItem(row, 0, QTableWidgetItem(text))
        self.tick()
        self.assertTrue(side.isHidden())
        hint = primary.findChild(QLabel, "ManagementListHint")
        self.assertIsNotNone(hint)
        self.assertTrue(hint.isVisible())
        self.assertEqual(hint.text(), tr("management.select_item_hint"))
        table.selectRow(1)
        self.tick()
        self.assertTrue(side.isVisible())
        self.assertFalse(hint.isVisible())
        self.assertTrue(detail.isVisible())
        self.assertEqual(summary.title.text(), "Copper")
        self.assertGreater(pane.sizes()[1], 100)
        table.filter_rows("absent")
        self.tick()
        self.assertTrue(side.isHidden())
        self.assertEqual(hint.text(), tr("management.filtered_empty"))
        table.filter_rows("")
        table.selectRow(0)
        self.tick()
        self.assertTrue(side.isVisible())
        self.assertEqual(summary.title.text(), "Mint")
        table.hide()
        error.show()
        table.clearSelection()
        self.tick()
        self.assertTrue(side.isHidden())
        self.assertFalse(hint.isVisible())
        self.assertTrue(error.isVisible())

    def test_compact_security_status_fits_with_header_action_and_larger_fonts(self):
        p = self.visible(SecurityPage(desktop_policy_path=self.root / "desktop/policy.json"))
        for lang in (LANG_RU, LANG_EN):
            i18n.set_language(lang)
            p.retranslate()
            key, value = p.policy_summary["emergency"]
            for width in (800, 1366):
                p.resize(width, 540 if width == 800 else 768)
                for point_size in (10, 15):
                    font = QFont(value.font())
                    font.setPointSize(point_size)
                    key.setFont(font)
                    value.setFont(font)
                    for active in (False, True):
                        p._snapshot = {"overview": {"emergency_stop": {"active": active}}}
                        p._refresh_policy_summary()
                        # A constrained row reproduces the side-by-side width independently of Qt platform metrics.
                        label_size = key.fontMetrics().horizontalAdvance(key.text())
                        status_size = value.fontMetrics().horizontalAdvance(value.text())
                        key.parentWidget().setFixedWidth(label_size + status_size - 7)
                        self.tick()
                        self.assertGreaterEqual(value.contentsRect().width(), status_size, (lang, width, point_size, active))
                        self.assertTrue(p.stop_access_btn.isVisible())

    def test_device_states_do_not_invite_first_setup_after_a_filter_or_read_error(self):
        page = self.visible(DevicesPage(config_path=self.root / "devices.json", secrets_dir=self.root / "secrets"))
        self.assertEqual(page.empty_state.title_label.text(), tr("devices.empty.title"))
        row = {"device_id": "demo", "name": "Demo", "group": "local", "host": "192.0.2.11"}
        with patch.object(page.manager, "list_devices", return_value={"devices": [row]}):
            page.search_input.setText("zz-not-here")
            self.tick()
            self.assertEqual(page.empty_state.title_label.text(), tr("management.filtered_empty"))
        with patch.object(page.manager, "list_devices", side_effect=ValueError("synthetic unreadable config")):
            page.refresh_all()
            self.tick()
            self.assertTrue(page.corrupt_banner.isVisible())
            self.assertFalse(page.empty_state.isVisible())
            self.assertFalse(page.selection_summary.isVisible())

    def test_search_filters_snapshot_without_store_reads_and_refresh_replaces_it(self):
        records = [
            {"id": name, "name": name, "version": "1", "runtime": {"state": "stopped"}}
            for name in ("atlas", "demo")
        ]
        cats = [dict(rec, installed=False, permissions=[], publisher="Studio", description="Calendar") for rec in records]
        with patch.object(ExtensionManager, "list_extensions", return_value=records) as installed, patch.object(
            ExtensionManager, "list_catalog", return_value=cats
        ) as catalog:
            page = self.visible(ExtensionsPage(extensions_dir=self.root / "ext", catalog_dir=self.root / "catalog", secret_store=MagicMock(spec=SecretStore)))
            self.addCleanup(page.shutdown)
            installed.reset_mock()
            catalog.reset_mock()
            for text in ("d", "de", "demo"):
                page.search_input.setText(text)
            QTest.qWait(200)
            self.assertEqual([x["id"] for x in page._installed_cache], ["demo"])
            self.assertEqual([x["id"] for x in page._catalog_cache], ["demo"])
            page.search_input.setText("Studio")
            QTest.qWait(200)
            self.assertEqual(page.installed_table.rowCount(), 0)
            self.assertEqual(page.catalog_table.rowCount(), 2)
            self.assertEqual(page.empty_state.title_label.text(), tr("management.filtered_empty"))
            page.search_input.clear()
            QTest.qWait(200)
            self.assertEqual(page.installed_table.rowCount(), 2)
            installed.assert_not_called()
            catalog.assert_not_called()
            installed.return_value = records[:1]
            catalog.return_value = cats[:1]
            page.refresh_all()
            self.assertEqual(page.installed_table.rowCount(), 1)
            self.assertEqual(page.catalog_table.rowCount(), 1)
            installed.assert_called_once()
            catalog.assert_called_once()
            fresh = dict(records[0], version="2")
            page._sync_cached_extension_record(fresh)
            page.search_input.setText("absent")
            QTest.qWait(150)
            page.search_input.clear()
            QTest.qWait(150)
            self.assertEqual(page._installed_cache[0]["version"], "2")
            self.assertEqual(page.installed_table.rowCount(), 1)
            self.assertEqual((installed.call_count, catalog.call_count), (1, 1))
            page._on_async_list_ready(page._list_gen - 1, "", records, cats)
            self.assertEqual(page.installed_table.rowCount(), 1)
