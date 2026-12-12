"""Synthetic Security pilot checks. No real profiles, server, or external connections."""
# ruff: noqa: E402 -- choose offscreen before importing Qt.
from __future__ import annotations

import os
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QPoint, QRect, QSize, Qt
from PyQt6.QtGui import QColor, QFontDatabase
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QHBoxLayout, QPushButton, QScrollArea, QWidget

from app.ui import theme
from app.ui.components.cards import Badge
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from app.ui.pages.security_page import SecurityPage


def sample(mode="offline_readonly"):
    return {
        "overview": {"mode": mode, "default_profile": "allowlist", "emergency_stop": {"active": False},
                     "counts": {"clients_total": 1, "clients_approved": 1, "full_access_clients": 0,
                                "active_temp_grants": 0, "recent_denials": 0}},
        "clients": [{"client_id": "fixture", "client_name": "Fixture", "approved": True,
                     "effective_profile": "safe", "explicit_profile": "safe", "profile_source": "custom_override",
                     "tokens": {"active_access_count": 0}, "computer_use": {"effective": "disabled"},
                     "tools": [{"name": "workspace_read_file", "status": "allowed", "category": "workspaces"},
                               {"name": "workspace_write_file", "status": "conditional", "category": "workspaces"},
                               {"name": "workspace_move_file", "status": "denied", "category": "workspaces"},
                               {"name": "desktop_click", "status": "conditional", "category": "desktop"}]}],
        "warnings": []}


class SecurityPilotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.font_ids = []
        if os.name == "nt" and not QFontDatabase.families():
            # Windows offscreen QPA exposes no font database. Its square glyph fallback
            # is not the application's document font and inflates Cyrillic by ~2x.
            fonts = Path(os.environ["WINDIR"]) / "Fonts"
            cls.font_ids = [QFontDatabase.addApplicationFont(str(fonts / name))
                            for name in ("segoeui.ttf", "seguisb.ttf", "segoeuib.ttf")]

    @classmethod
    def tearDownClass(cls):
        for font_id in cls.font_ids:
            if font_id >= 0:
                QFontDatabase.removeApplicationFont(font_id)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        env = patch.dict(os.environ, {"APPDATA": str(root / "roaming"), "LOCALAPPDATA": str(root / "local")})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(i18n.set_language, i18n.language)
        typ = theme.manager().typography_spec()
        def restore():
            theme.manager().set_typography(typ[0], typ[2], typ[4], self.app,
                                           ui_font_style=typ[1], mono_font_style=typ[3])
            theme.apply(self.app, self.old_theme)
        self.old_theme = theme.manager().mode
        self.addCleanup(restore)
        self.host = QWidget()
        if self.app.platformName() != "offscreen":
            self.host.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        row = QHBoxLayout(self.host)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        # Reserve the shell's rail at 800px; don't instantiate the application or start services.
        self.rail = QWidget()
        self.rail.setFixedWidth(84)
        row.addWidget(self.rail)
        self.page = SecurityPage(desktop_policy_path=root / "desktop" / "policy.json",
                                 oauth_store_path=root / "oauth" / "data.sqlite")
        row.addWidget(self.page, 1)
        self.host.resize(800, 540)
        self.host.show()
        self.host.activateWindow()
        self.addCleanup(self.host.close)
        self.tick()

    def tick(self):
        for _ in range(4):
            self.app.processEvents()

    def test_snapshot_notice_precedes_policy_and_missing_is_not_off_or_zero(self):
        p = self.page
        self.assertTrue(p.source_notice.isVisible())
        self.assertEqual(p.source_notice.text(), tr("security.pilot.source_unknown"))
        self.assertEqual(p.kpi_grants_val.text(), tr("security.pilot.unknown"))
        for mode, label in (("offline_readonly", "offline"), ("corrupt", "corrupt"), ("live", "live")):
            with self.subTest(mode=mode):
                p._apply_snapshot_and_events(sample(mode), {"events": []}, append_events=False)
                self.tick()
                self.assertEqual(p.source_notice.text(), tr("security.pilot.source_" + label))
                self.assertLess(p.source_notice.mapTo(p, QPoint()).y(), p.access_profile.mapTo(p, QPoint()).y())
        p._apply_snapshot_and_events({"overview": {"mode": "corrupt"}}, {}, append_events=False)
        self.assertEqual(p.policy_summary["emergency"][1].text(), tr("security.pilot.unknown"))
        self.assertEqual(p.kpi_full_val.text(), tr("security.pilot.unknown"))
        self.assertEqual(p.stop_access_btn.objectName(), "Danger")
        requested = []
        p.emergency_action_requested.connect(lambda stop, reason: requested.append((stop, reason)))
        p.stop_access_btn.click()
        self.assertEqual(requested, [(True, "")])

    def test_stop_and_resume_stay_visible_and_keyboard_operable_in_compact_header(self):
        p = self.page
        requested = []
        p.emergency_action_requested.connect(lambda stop, reason: requested.append((stop, reason)))
        snapshot = sample("live")
        snapshot["overview"]["emergency_stop"]["active"] = True
        snapshot["warnings"] = [{"code": "emergency_stop_active", "severity": "critical"}]
        theme.manager().set_typography("", "", 18, self.app)
        theme.apply(self.app, theme.THEME_DARK)
        theme.apply_to_widget(self.host)
        for lang in (LANG_RU, LANG_EN):
            with self.subTest(lang=lang):
                i18n.set_language(lang)
                p.retranslate()
                p._apply_snapshot_and_events(snapshot, {"events": []}, append_events=False)
                self.tick()
                self.assertEqual(self.host.width(), 800)
                for button in (p.refresh_btn, p.stop_access_btn, p.resume_access_btn):
                    self.assertTrue(button.isVisible())
                    self.assertGreaterEqual(button.width(), button.sizeHint().width(), button.text())
                    self.assertTrue(p.rect().contains(QRect(button.mapTo(p, QPoint()), button.size())))
                self.assertEqual(p.stop_access_btn.text(), tr("security.btn.emergency_stop"))
                self.assertEqual(p.stop_access_btn.accessibleDescription(), tr("security.btn.emergency_stop_hint"))
                self.assertEqual(p.resume_access_btn.accessibleDescription(), tr("security.btn.emergency_resume_hint"))
                self.assertEqual(p.desktop_clear_stop_btn.accessibleDescription(), tr("security.desktop.clear_stop_hint"))
                self.assertIn(tr("security.severity.err"), [b.text() for b in p.warnings_section.findChildren(Badge)])
                requested.clear()
                for button in (p.stop_access_btn, p.resume_access_btn):
                    button.setFocus()
                    self.tick()
                    QTest.keyClick(button, Qt.Key.Key_Space)
                self.assertEqual(requested, [(True, ""), (False, "")])
                p._apply_snapshot_and_events(sample(), {"events": []}, append_events=False)
                self.tick()
                self.assertFalse(p.resume_access_btn.isVisible())
                self.assertTrue(p.stop_access_btn.isVisible())

    def test_security_accents_use_the_current_palette_and_leave_other_controls_alone(self):
        p = self.page
        p._apply_snapshot_and_events(sample(), {"events": []}, append_events=False)
        contrast = dict(window="#000000", text="#ffffff", control="#171717", control_text="#eeeeee",
                        highlight="#ffff00", highlight_text="#000000", disabled="#a0a0a0", link="#00ffff")
        for style, colors in (("dark", None), ("light", None), ("system", contrast)):
            with self.subTest(style=style), patch.object(theme, "_windows_contrast_colors", return_value=colors):
                theme.apply(self.app, style)
                theme.apply_to_widget(self.host)
                p.apply_theme()
                self.tick()
                stop = p.stop_access_btn
                self.assertEqual(stop.objectName(), "Danger")
                self.assertFalse(stop.icon().isNull())
                self.assertTrue(p.posture_badge.property("securityStatus"))
                self.assertTrue(p.desktop_badge.property("securityStatus"))
                self.assertFalse(p.mode_badge.property("securityStatus"))
                for switch in (p.desktop_enabled_sw, p.desktop_screen_sw, p.desktop_control_sw, p.desktop_secrets_sw):
                    self.assertTrue(switch.property("quietTrack"))
                    self.assertTrue(switch.isCheckable())
                self.assertFalse(ToggleSwitch().property("quietTrack"))
                p.refresh_btn.setFocus()
                self.tick()
                tokens = theme.manager().tokens
                image = stop.grab().toImage()
                pixels = Counter(image.pixel(x, y) for x in range(image.width()) for y in range(image.height()))
                self.assertGreater(pixels[QColor(tokens.control).rgb()], image.width() * image.height() // 2)
                icon = stop.icon().pixmap(stop.iconSize()).toImage()
                self.assertTrue(any(icon.pixelColor(x, y) == QColor(tokens.err)
                                    for x in range(icon.width()) for y in range(icon.height())))

    def test_all_warnings_and_grants_fit_scroll_areas_and_revoke_the_selected_grant(self):
        p = self.page
        theme.apply(self.app, theme.THEME_DARK)
        theme.apply_to_widget(self.host)
        p.apply_theme()
        for count in (6, 64):
            with self.subTest(count=count):
                snapshot = sample("live")
                snapshot["overview"]["counts"]["active_temp_grants"] = count
                snapshot["clients"][0]["temporary_grants"] = [
                    dict(grant_id=f"sample-{i}", profile="allowlist", expires_at=1800000000,
                         reason="X" * 190 if i == 1 else f"Sample {i}") for i in range(count)
                ]
                snapshot["warnings"] = [
                    dict(code="client_full_access", severity="critical", client_name="Y" * 128 if i == 1 else f"Fixture {i}")
                    for i in range(count + 5)
                ]
                p.tabs.setCurrentIndex(0)
                p._apply_snapshot_and_events(snapshot, {"events": []}, append_events=False)
                self.tick()
                self.assertEqual(p.kpi_grants_val.text(), str(count))
                self.assertEqual(p.grants_layout.count(), count)
                self.assertEqual(p.warnings_container.count(), count + 5)
                overview = p.tabs.currentWidget()
                warning = p.warnings_container.itemAt(count + 4).widget()
                overview.ensureWidgetVisible(warning)
                self.tick()
                self.assertTrue(overview.viewport().rect().contains(warning.mapTo(overview.viewport(), warning.rect().center())))
                self.assertEqual(overview.horizontalScrollBar().maximum(), 0)

                p.tabs.setCurrentIndex(1)
                p.client_detail_tabs.setCurrentIndex(2)
                self.tick()
                outer = p.tabs.currentWidget()
                inner = p.client_detail_tabs.currentWidget()
                if count > 6:
                    self.assertGreater(inner.verticalScrollBar().maximum(), 0)
                last = p.grants_layout.itemAt(count - 1).widget().findChild(QPushButton)
                self.assertIsNotNone(last)
                self.assertEqual(last.text(), tr("security.clients.btn.revoke_grant"))
                inner.ensureWidgetVisible(last)
                outer.ensureWidgetVisible(last)
                last.setFocus(Qt.FocusReason.TabFocusReason)
                self.tick()
                for area in (inner, outer):
                    self.assertEqual(area.horizontalScrollBar().maximum(), 0)
                    self.assertTrue(area.viewport().rect().contains(QRect(last.mapTo(area.viewport(), QPoint()), last.size())))
                self.assertEqual(self.host.size(), QSize(800, 540))
                with patch.object(p, "_revoke_temp_grant") as revoke:
                    QTest.keyClick(last, Qt.Key.Key_Space)
                    revoke.assert_called_once_with(f"sample-{count - 1}")

    def test_current_client_matrix_separates_allowed_conditional_denied_and_default(self):
        p = self.page
        p._apply_snapshot_and_events(sample(), {"events": []}, append_events=False)
        self.assertEqual(p.policy_header.title_label.text(), tr("security.pilot.default_title"))
        self.assertEqual(p.access_profile.currentData(), "allowlist")
        self.assertTrue(p.tabs.widget(1).isAncestorOf(p.reference_access_table))
        self.assertEqual(p.reference_client.text(), tr("clients.role.safe"))
        matrix = p.reference_access_table
        self.assertEqual([matrix.item(0, i).text() for i in (1, 2, 3)], ["1", "1", "1"])
        self.assertEqual([matrix.item(3, i).text() for i in (1, 2, 3)], ["0", "1", "0"])
        self.assertFalse(p.summary_toggle.isChecked())
        p.summary_toggle.click()
        self.assertTrue(p.kpi_clients_val.isVisible())
        empty = sample()
        empty["clients"] = []
        p._apply_snapshot_and_events(empty, {"events": []}, append_events=False)
        p.tabs.setCurrentIndex(1)
        self.tick()
        self.assertFalse(matrix.isVisible())
        self.assertEqual(p.clients_state.text(), tr("security.pilot.clients_empty"))

    def test_known_snapshot_sets_default_without_changing_permissions_and_error_retries(self):
        p = self.page
        changed = []
        p.access_profile_changed.connect(changed.append)
        snapshot = sample("live")
        snapshot["overview"]["default_profile"] = "full"
        p._apply_snapshot_and_events(snapshot, {"events": []}, append_events=False)
        self.assertEqual(p.access_profile.currentData(), "full")
        self.assertEqual(p.reference_client.text(), tr("clients.role.safe"))
        self.assertEqual(changed, [])
        with patch.object(p, "_fetch_state", side_effect=OSError("private-fixture-path")):
            p.refresh_snapshot_sync()
        self.assertEqual(p.mode_badge_state(), "unknown")
        self.assertNotIn("private-fixture-path", p.source_notice.text())
        with patch.object(p, "_fetch_state", return_value=(sample(), {"events": []})):
            p.refresh_btn.click()
        self.assertEqual(p.mode_badge_state(), "offline")
        self.assertEqual(changed, [])

    def test_unreliable_client_inventory_and_filter_never_show_authority(self):
        p = self.page
        p._apply_snapshot_and_events(sample(), {"events": []}, append_events=False)
        p.tabs.setCurrentIndex(1)
        p.clients_search_edit.setText("no such fixture")
        self.assertEqual(p.clients_state.text(), tr("management.filtered_empty"))
        self.assertIsNone(p._selected_client())
        self.assertFalse(p.reference_client_btn.isEnabled())
        p.clients_search_edit.clear()
        p._apply_snapshot_and_events(sample("corrupt"), {"events": []}, append_events=False)
        self.assertEqual(p.reference_client.text(), tr("security.pilot.unknown"))
        self.assertFalse(p.reference_access_table.isVisible())
        self.assertNotEqual(p.clients_state.text(), tr("security.pilot.clients_empty"))

    def test_compact_client_inspector_gives_permissions_the_full_row_and_no_empty_scroll(self):
        p = self.page
        p._apply_snapshot_and_events(sample(), {"events": []}, append_events=False)
        p.tabs.setCurrentIndex(1)
        p.client_detail_tabs.setCurrentIndex(1)
        self.tick()
        area = p.tabs.currentWidget()
        self.assertTrue(p.tools_table.isVisible())
        self.assertGreater(p.tools_table.width(), area.viewport().width() * 0.8)
        self.assertEqual(area.horizontalScrollBar().maximum(), 0)
        p.clients_search_edit.setText("no such fixture")
        self.tick()
        self.assertTrue(p.clients_state.isVisible())
        self.assertEqual(area.verticalScrollBar().maximum(), 0)

    def test_full_access_confirmation_localized_default_no_and_no_mutation(self):
        from app.ui.components.silent_dialog import SilentMessageBox
        from app.ui.main_window import MainWindow

        store = Mock()
        store.profile.return_value = "allowlist"
        settings = SimpleNamespace(default_access_profile="allowlist")
        shell = SimpleNamespace(_access_profile=Mock(), _execution_store=lambda: store,
                                settings=settings, _save_settings=Mock(), _refresh_access_profile=Mock())
        shell._access_profile.currentData.return_value = "full"
        for lang in (LANG_RU, LANG_EN):
            i18n.set_language(lang)
            with self.subTest(lang=lang), patch.object(SilentMessageBox, "warning",
                    return_value=SilentMessageBox.StandardButton.No) as warning:
                MainWindow._on_access_profile_changed(shell, 2)
                args = warning.call_args.args
                self.assertEqual(args[1:3], (tr("security.profile.confirm_full_title"),
                                             tr("security.profile.confirm_full_body")))
                self.assertIn("SSH", args[2])
                self.assertIn("Windows", args[2])
                self.assertEqual(args[-1], SilentMessageBox.StandardButton.No)
                self.assertEqual(args[-2], SilentMessageBox.StandardButton.Yes | SilentMessageBox.StandardButton.No)
                self.assertEqual(settings.default_access_profile, "allowlist")
                shell._save_settings.assert_not_called()
                store.set_profile.assert_not_called()

    def test_audit_distinguishes_empty_filter_and_read_error(self):
        p = self.page
        p._apply_snapshot_and_events(sample(), {"events": []}, append_events=False)
        p.tabs.setCurrentIndex(3)
        self.assertEqual(p.events_state.text(), tr("security.pilot.audit_empty"))
        p.events_search_edit.setText("no match")
        p._render_events({"events": []}, append=False)
        self.assertEqual(p.events_state.text(), tr("management.filtered_empty"))
        p._render_events({"events": [], "read_errors": ["fixture"]}, append=False)
        self.assertTrue(p.malformed_banner.isVisible())
        self.assertFalse(p.events_state.isVisible())

    def test_64_rendered_states_and_profile_keyboard_geometry(self):
        p = self.page
        p._apply_snapshot_and_events(sample(), {"events": []}, append_events=False)
        for width, height in ((800, 540), (1366, 768)):
            self.host.resize(width, height)
            for size in (13, 18):
                theme.manager().set_typography("Segoe UI" if "Segoe UI" in QFontDatabase.families() else "", "", size, self.app)
                for lang in (LANG_RU, LANG_EN):
                    i18n.set_language(lang)
                    p.retranslate()
                    for style in (theme.THEME_DARK, theme.THEME_LIGHT):
                        theme.apply(self.app, style)
                        theme.apply_to_widget(self.host)
                        p.apply_theme()
                        for tab in range(4):
                            with self.subTest(width=width, size=size, lang=lang, style=style, tab=tab):
                                p.tabs.setCurrentIndex(tab)
                                self.tick()
                                self.assertFalse(p.grab().isNull())
                                self.assertEqual(self.host.width(), width)
                                control = (p.access_profile, p.clients_search_edit, p.desktop_enabled_sw,
                                           p.events_outcome_combo)[tab]
                                bounds = QRect(control.mapTo(p, QPoint()), control.size())
                                self.assertGreaterEqual(bounds.left(), 0)
                                self.assertLessEqual(bounds.right(), p.width())
                                if tab:
                                    continue
                                self.assertEqual(p.access_profile.currentText(), tr("clients.role.allowlist"))
                                area = p.tabs.widget(0)
                                self.assertIsInstance(area, QScrollArea)
                                p.access_profile.setFocus()
                                self.tick()
                                box = QRect(p.access_profile.mapTo(area.viewport(), QPoint()), p.access_profile.size())
                                self.assertTrue(area.viewport().rect().contains(box), (box, area.viewport().rect()))
                                self.assertEqual(area.horizontalScrollBar().maximum(), 0)
        p.tabs.setCurrentIndex(0)
        bar = p.tabs.tabBar()
        bar.setFocus()
        for expected in (1, 2, 3):
            QTest.keyClick(bar, Qt.Key.Key_Right)
            self.tick()
            self.assertEqual(p.tabs.currentIndex(), expected)
        p.tabs.setCurrentIndex(0)
        p.access_profile.setFocus()
        QTest.keyClick(p.access_profile, Qt.Key.Key_F4)
        self.tick()
        self.assertTrue(p.access_profile.is_popup_open())
        QTest.keyClick(p.access_profile.view(), Qt.Key.Key_Escape)
        self.tick()
        self.assertFalse(p.access_profile.view().isVisible())
        self.assertFalse(p.access_profile.is_popup_open())
        self.host.activateWindow()
        p.access_profile.setFocus()
        self.tick()
        self.assertEqual(p.access_profile.currentData(), "allowlist")
        QTest.keyClick(p.access_profile, Qt.Key.Key_Tab)
        self.assertIs(self.app.focusWidget(), p.allowlist_btn)


