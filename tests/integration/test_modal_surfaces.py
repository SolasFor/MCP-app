"""Regression checks for app-managed dialogs on the real Qt widget tree."""
# ruff: noqa: E402 -- select the Qt platform before importing Qt.
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QPoint, Qt
from PyQt6.QtGui import QFontDatabase, QImage
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QDialogButtonBox, QPlainTextEdit, QPushButton, QScrollArea, QWidget,
)

from app.core.diagnostics import ProbeResult
from app.core.secret_store import SecretStore
from app.ui import theme
from app.ui.activity_center_dialog import ActivityCenterDialog
from app.ui.components.command_palette import CommandPaletteDialog, PaletteAction
from app.ui.components.modal_shell import StructuredInfoDialog
from app.ui.components.silent_dialog import SilentMessageBox, StandardButton
from app.ui.connection_diagnostics_dialog import ConnectionDiagnosticsDialog
from app.ui.gateway_add_wizard import AddMcpServerWizard
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from app.ui.live_hub_model import LiveHubStore
from app.ui.oauth_execution_dialogs import ClientPermissionsDialog
from app.ui.pages.devices_page import DeviceProfileDialog
from app.ui.pages.extensions_page import ExtensionOwnerSettingsDialog, ExtensionSecretsDialog
from app.ui.pages.gateway_page import GatewayServerDialog
from app.ui.pages.workspaces_page import WorkspaceProfileDialog
from app.ui.provider_wizards import ProviderConfigDialog
from app.ui.quick_ai_capture import QuickAiPromptDialog, capture_safe_screen_region
from app.ui.ssh_device_dialogs import GenerateSSHKeyDialog, HostKeyRotationDialog
from app.ui.ssh_device_wizard import SSHDeviceWizardDialog
from backend.gateway.store import GatewayConfigStore
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_store import OAuthStore
from backend.remote.models import DeviceProfile
from backend.remote.store import DeviceStore
from backend.workspaces.store import WorkspaceStore


class ModalSurfaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        # Qt’s Windows offscreen plugin can expose no fonts (square glyphs at 1 em each).
        if not QFontDatabase.families() and os.name == "nt":
            font_id = QFontDatabase.addApplicationFont(str(Path(os.environ["WINDIR"]) / "Fonts" / "segoeui.ttf"))
            if font_id >= 0:
                cls.addClassCleanup(QFontDatabase.removeApplicationFont, font_id)

    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="mcp-dialogs-")))
        self.enterContext(patch.dict(os.environ, {"APPDATA": str(self.base), "LOCALAPPDATA": str(self.base)}))
        self.secrets = SecretStore(self.base / "secrets")
        old = theme.manager().typography_spec()
        self.addCleanup(theme.manager().set_typography, old[0], old[2], old[4], self.app,
                        ui_font_style=old[1], mono_font_style=old[3])
        self.addCleanup(theme.apply, self.app, theme.manager().mode)
        self.addCleanup(i18n.set_language, i18n.language)
        self.use("dark", LANG_RU, 18)
        self.owner = QWidget()
        self.owner.resize(800, 540)
        self.show(self.owner)

    def use(self, mode, lang, size):
        i18n.set_language(lang)
        theme.apply(self.app, mode)
        theme.manager().set_typography("", "", size, self.app)

    def tick(self):
        for _ in range(4):
            self.app.processEvents()

    def show(self, dialog):
        dialog.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        dialog.show()
        self.tick()
        self.addCleanup(dialog.close)
        return dialog

    @staticmethod
    def color(image, x, y):
        dpr = image.devicePixelRatio()
        return image.pixelColor(round(x * dpr), round(y * dpr))

    def assert_fits(self, dialog, button):
        self.assertLessEqual(dialog.height(), dialog.content_bounds().height())
        self.assertLessEqual(dialog.width(), dialog.content_bounds().width())
        self.assertTrue(button.isVisibleTo(dialog))
        self.assertTrue(dialog.rect().contains(button.mapTo(dialog, button.rect().bottomRight())))

    def test_dialog_and_scroll_body_share_window_gradient_and_keep_safe_default(self):
        for mode, lang in (("dark", LANG_RU), ("light", LANG_EN)):
            self.use(mode, lang, 13)
            with self.subTest(mode=mode):
                dlg = self.show(StructuredInfoDialog(
                    title="Demo", rows=[("Client", "Local", False)], danger_primary=True,
                    show_cancel=True, parent=self.owner,
                ))
                image = dlg.grab().toImage()
                scroll = dlg.findChild(QScrollArea)
                edge = scroll.viewport().mapTo(dlg, QPoint(0, scroll.viewport().height() - 8))
                colors = [self.color(image, edge.x() + delta, edge.y()) for delta in (-3, 3)]
                self.assertLessEqual(max(abs(a - b) for a, b in zip(
                    colors[0].getRgb(), colors[1].getRgb(), strict=True)), 2)
                if not theme.manager().tokens.forced_colors:
                    self.assertNotEqual(self.color(image, 3, 3), self.color(image, dlg.width() - 4, dlg.height() - 4))
                self.assertTrue(dlg.footer.cancel_btn.isDefault())
                QTest.keyClick(dlg, Qt.Key.Key_Return)
                self.assertEqual(dlg.result(), dlg.DialogCode.Rejected)
                box = self.show(SilentMessageBox(
                    kind="warning", title="Demo", text="Confirm?", buttons=StandardButton.Yes | StandardButton.No,
                    parent=self.owner,
                ))
                self.assertFalse(box.findChild(QScrollArea).widget().autoFillBackground())
                self.assertTrue(box.button(StandardButton.No).isDefault())
                QTest.keyClick(box, Qt.Key.Key_Escape)
                self.assertEqual(box.result_button(), StandardButton.No)

    def test_diagnostics_keep_plain_text_and_single_flight_and_save_redacted_report(self):
        token = "synthetic-only-test-token"
        release = threading.Event()

        def test_probe(*args):
            release.wait(5)
            return [ProbeResult("HTTP", True, "ok"), ProbeResult("OAuth", False, "HTTP 404")]

        supplement = {"source": "demo", "provider_title": "Synthetic", "checks": [
            {"name": "CPU", "ok": True, "detail": f"<b>12%</b> {token}"},
        ]}
        module = "app.ui.connection_diagnostics_dialog"
        with patch(f"{module}.probe_connection", side_effect=test_probe) as probe:
            dlg = self.show(ConnectionDiagnosticsDialog(
                "https://mcp.example.test/mcp", 19000, "/health", token, self.owner,
                recent_logs=(f"Log {token}",), provider_probe_fn=lambda: supplement,
            ))
            try:
                dlg.start_checks()
                QTest.keyClick(dlg, Qt.Key.Key_Escape)
                self.assertTrue(dlg.isVisible())
                self.assertFalse(dlg.save_report_button.isEnabled())
            finally:
                release.set()
                if dlg._worker is not None:
                    self.assertTrue(dlg._worker.wait(3000))
                self.tick()
            probe.assert_called_once_with("https://mcp.example.test/mcp", 19000, "/health", token)
        result = dlg.details.toPlainText()
        self.assertIn("<b>12%</b>", result)
        self.assertNotIn(token, result)
        self.assertIn("HTTP 404", result)
        self.assertIn(tr("diag.hint_public_fail"), result)
        self.assertEqual(dlg.header_bar.badge.text(), "1/2")
        self.assertTrue(dlg.details.isReadOnly())
        self.assertEqual(dlg.details.verticalScrollBar().value(), 0)
        self.assertTrue(dlg.save_report_button.isEnabled())
        self.assertEqual(dlg._initial_token, "")
        width = dlg.width()
        dlg.recent_section.set_expanded(True)
        self.tick()
        self.assertEqual(dlg.width(), width)
        self.assert_fits(dlg, dlg.close_button)
        recent = dlg.recent_section.findChild(QPlainTextEdit)
        self.assertNotIn(token, recent.toPlainText())
        self.assertTrue(recent.isReadOnly())
        self.assertNotIn(tr("diag.btn_run"), [b.text() for b in dlg.findChildren(QPushButton) if b.isVisibleTo(dlg)])
        dest = self.base / "test-report.json"
        with (
            patch(f"{module}.QFileDialog.getSaveFileName", return_value=(str(dest), "")),
            patch.object(SilentMessageBox, "information"),
        ):
            dlg.save_report_button.click()
        self.assertNotIn(token, dest.read_text(encoding="utf-8"))
        dlg.close_button.click()
        self.assertEqual(dlg.result(), dlg.DialogCode.Accepted)

    def test_provider_results_remain_plain_text(self):
        connections = Mock()
        provider = connections.get.return_value
        provider.export_config.return_value = {}
        provider.detect.return_value = Mock(installed=False, version="", executable="", detail="Offline")
        provider.has_authtoken.return_value = False
        connections.configure_provider.return_value = []
        connections.diagnose_provider.return_value = [Mock(ok=False, label="HTTP", detail="<i>offline</i>")]
        dlg = self.show(ProviderConfigDialog(connections, "ngrok", parent=self.owner))
        dlg.diag_btn.click()
        self.assertIn("<i>offline</i>", dlg.diag_output.toPlainText())

    def test_profile_editors_wrap_permissions_above_fixed_localized_footer(self):
        for cls, store in (
            (WorkspaceProfileDialog, WorkspaceStore(self.base / "projects.json", self.secrets)),
            (DeviceProfileDialog, DeviceStore(self.base / "devices.json", secret_store=self.secrets)),
        ):
            with self.subTest(cls=cls):
                dlg = self.show(cls(store, parent=self.owner))
                box = dlg.findChild(QDialogButtonBox)
                cancel = box.button(QDialogButtonBox.StandardButton.Cancel)
                self.assert_fits(dlg, cancel)
                self.assertEqual(cancel.text(), tr("common.cancel"))
                area = dlg.findChild(QScrollArea)
                self.assertGreater(area.verticalScrollBar().maximum(), 0)
                self.assertEqual(area.horizontalScrollBar().maximum(), 0)
                for cb in dlg.findChildren(QCheckBox):
                    self.assertGreaterEqual(cb.width(), cb.minimumSizeHint().width(), cb.text())
                    area.ensureWidgetVisible(cb)
                    self.tick()
                    self.assertTrue(area.viewport().rect().contains(cb.mapTo(area.viewport(), cb.rect().center())))
                cancel.click()
                self.assertIsNone(dlg.saved_profile)

    def test_long_extension_forms_keep_footer_visible_and_cancel_without_changes(self):
        info = {"name": "Demo", "secret_keys": [f"secret{i}" for i in range(9)],
                "owner_settings": [{"key": f"field{i}", "type": "string"} for i in range(9)]}
        for cls in (ExtensionSecretsDialog, ExtensionOwnerSettingsDialog):
            with self.subTest(cls=cls):
                dlg = self.show(cls(info, parent=self.owner))
                self.assert_fits(dlg, dlg.save_btn)
                area = dlg.findChild(QScrollArea)
                self.assertGreater(area.verticalScrollBar().maximum(), 0)
                first = dlg.cancel_btn.mapTo(dlg, QPoint())
                area.verticalScrollBar().setValue(area.verticalScrollBar().maximum())
                self.tick()
                self.assertEqual(first, dlg.cancel_btn.mapTo(dlg, QPoint()))
                dlg.cancel_btn.click()
                self.assertEqual(dlg.result(), dlg.DialogCode.Rejected)

    def test_gateway_editors_keep_trust_required_in_bounded_dialog(self):
        store = GatewayConfigStore(self.base / "gateway.json", self.secrets)
        for cls in (AddMcpServerWizard, GatewayServerDialog):
            with self.subTest(cls=cls):
                dlg = self.show(cls(store, parent=self.owner))
                self.assert_fits(dlg, dlg.footer.primary_btn)
                self.assertGreaterEqual(dlg.height(), 400)
                form = dlg.manual_form if cls is AddMcpServerWizard else dlg.form
                self.assertFalse(form.approve_chk.isChecked())
                self.assertFalse(dlg.footer.primary_btn.isEnabled())
                dlg.footer.cancel_btn.click()
                self.assertEqual(dlg.result(), dlg.DialogCode.Rejected)

    def test_quick_ai_consent_is_visible_and_bound_to_recipient(self):
        image = QImage(320, 160, QImage.Format.Format_RGB32)
        image.fill(Qt.GlobalColor.blue)
        capture = capture_safe_screen_region(image.rect(), protected_rects=[], source_image_override=image)
        send = Mock()
        dlg = self.show(QuickAiPromptDialog(
            capabilities={
                "available": True, "supports_image_attachments": True,
                "agents": [{"id": agent, "name": "Demo agent", "supports_images": True} for agent in ("a", "b")],
            },
            sessions=[{"session_id": "test-session", "state": "ready"}],
            provider_caller=send, parent=self.owner,
        ))
        dlg.agent_combo.setCurrentIndex(1)
        dlg.prompt_edit.setPlainText("Test only")
        dlg.attach_capture_for_review(capture)
        self.tick()
        self.assert_fits(dlg, dlg.footer.primary_btn)
        check = dlg.consent_chk
        self.assertGreaterEqual(check.height(), check.fontMetrics().height() * 2)
        self.assertGreaterEqual(dlg.preview_img_lbl.height(), 140)
        area = dlg.findChild(QScrollArea)
        self.assertEqual(area.horizontalScrollBar().maximum(), 0)
        self.assertTrue(area.viewport().rect().contains(check.mapTo(area.viewport(), check.rect().bottomRight())))
        QTest.keyClick(check, Qt.Key.Key_Space)
        dlg._sync_dependent_Selectors()
        self.assertTrue(check.isChecked())
        dlg.agent_combo.setCurrentIndex(2)
        self.tick()
        self.assertFalse(check.isChecked())
        dlg.footer.primary_btn.click()
        self.tick()
        self.assertTrue(dlg.error_banner.isVisibleTo(dlg))
        self.assertTrue(area.viewport().rect().contains(check.mapTo(area.viewport(), check.rect().bottomRight())))
        check.click()
        dlg.agent_combo.setCurrentIndex(0)
        self.assertFalse(check.isChecked())
        self.assertFalse(check.isVisibleTo(dlg))
        self.assertTrue(dlg.image_unavail_lbl.isVisibleTo(dlg))
        dlg.footer.primary_btn.click()
        send.assert_not_called()
        QTest.keyClick(dlg, Qt.Key.Key_Escape)
        self.assertEqual(capture.size_bytes, 0)

    def test_permission_descriptions_are_not_cropped_at_large_text(self):
        store = OAuthStore(self.base / "test.db", "https://mcp.example.test", "https://mcp.example.test/mcp")
        dlg = self.show(ClientPermissionsDialog(ExecutionApprovals(store), "demo", "Test", parent=self.owner))
        for area in dlg.findChildren(QScrollArea):
            if area.isVisibleTo(dlg):
                self.assertEqual(area.horizontalScrollBar().maximum(), 0)
        QTest.keyClick(dlg, Qt.Key.Key_Escape)
        self.assertEqual(dlg.result(), dlg.DialogCode.Rejected)

    def test_ssh_errors_and_capture_warning_follow_theme(self):
        devices = DeviceStore(self.base / "demo.json", secret_store=self.secrets)
        dialogs = [
            self.show(GenerateSSHKeyDialog(default_dir=self.base, parent=self.owner)),
            self.show(HostKeyRotationDialog(devices, DeviceProfile("demo", "Demo", "demo.test"), self.owner)),
            self.show(SSHDeviceWizardDialog(devices, parent=self.owner)),
            self.show(QuickAiPromptDialog(capabilities={}, sessions=[], provider_caller=Mock(), parent=self.owner)),
        ]
        for area in dialogs[2].findChildren(QScrollArea):
            self.assertFalse(area.widget().autoFillBackground())
            if area.isVisibleTo(dialogs[2]):
                self.assertEqual(area.horizontalScrollBar().maximum(), 0)
        for mode in ("dark", "light"):
            self.use(mode, LANG_EN, 18)
            self.tick()
            tokens = theme.manager().tokens
            for label, expected in (
                (dialogs[0].error_lbl, tokens.err), (dialogs[1].error_lbl, tokens.err),
                (dialogs[2].step_error_lbl, tokens.err), (dialogs[3].image_unavail_lbl, tokens.warn),
            ):
                label.ensurePolished()
                self.assertEqual(label.palette().windowText().color().name(), expected.lower())
                self.assertGreaterEqual(label.font().pixelSize(), 16)

    def test_notification_filters_and_palette_actions_at_large_text(self):
        center = self.show(ActivityCenterDialog(
            LiveHubStore(config_root=self.base), tasks_db_path=self.base / "test.sqlite",
            initial_tab="notifications", parent=self.owner,
        ))
        self.assert_fits(center, center.clear_btn)
        self.assertGreaterEqual(center.unread_chk.width(), center.unread_chk.minimumSizeHint().width())
        self.assertGreater(center.search_input.width(), 120)
        run = Mock()
        palette = self.show(CommandPaletteDialog([PaletteAction("x", "Test", "Demo", run)], self.owner))
        for button in (palette.up_btn, palette.down_btn, palette.fav_btn, palette.run_btn):
            self.assertTrue(button.accessibleName())
            self.assertGreaterEqual(button.height(), button.fontMetrics().height() + 4)
        QTest.keyClick(palette.search_input, Qt.Key.Key_Escape)
        run.assert_not_called()
