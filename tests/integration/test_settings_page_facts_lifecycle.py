"""The passive-facts timer may outlive a closed Settings form in a shared Qt event loop."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QCoreApplication, QEvent
from PyQt6.QtWidgets import QApplication

from app.config import Settings
from app.ui.pages.settings_page import SettingsPage


class SettingsFactsLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_timer_updates_visible_facts_but_stops_at_shutdown(self) -> None:
        with (
            tempfile.TemporaryDirectory() as root,
            patch("app.ui.pages.settings_page.autostart.is_enabled", return_value=False),
        ):
            page = SettingsPage(Settings(), None, False, config_root=Path(root))
            timer = page._facts_timer
            try:
                page.show_category("dynamic_island")
                page.show()
                self.app.processEvents()
                self.assertTrue(page.island_agents_summary.isVisible())
                self.assertTrue(timer.isActive())
                with patch.object(page, "_refresh_agent_adapters_summary") as refresh:
                    timer.timeout.emit()
                    refresh.assert_called_once_with()
                    refresh.reset_mock()
                    page.show_category("general")
                    timer.timeout.emit()
                    refresh.assert_not_called()
                    page.show_category("dynamic_island")
                    self.assertTrue(page.island_agents_summary.isVisible())
                    page.shutdown()
                    self.assertFalse(timer.isActive())
                    # A callback already scheduled before shutdown must be harmless.
                    timer.timeout.emit()
                    refresh.assert_not_called()
            finally:
                page.shutdown()
                page.close()
                page.deleteLater()
                QCoreApplication.sendPostedEvents(page, QEvent.Type.DeferredDelete)
