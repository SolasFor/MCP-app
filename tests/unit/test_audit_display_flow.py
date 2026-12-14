"""Native widget regressions for the desktop visual audit. All data are synthetic."""
import os
import unittest
from dataclasses import replace
from unittest.mock import Mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QKeySequence, QShortcut, QShortcutEvent
from PyQt6.QtWidgets import QApplication, QPushButton, QWidget

from app.ui.components.command_palette import CommandPaletteDialog, PaletteAction
from app.ui.dynamic_island import DynamicIslandWindow
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from app.ui.main_window import MainWindow
from app.ui.manifest_reapproval_dialog import ManifestReapprovalDialog
from app.ui.pages.connections_page import ConnectionsPage
from app.ui.pages.home_page import HomePage
from backend.workspaces.discovery import WizardPlanSnapshot
from backend.workspaces.manifest_policy import ManifestChangeItem, ManifestReapprovalPreview


def preview():
    root = r"X:\Demo"
    digests = {"demo.toml": "1" * 64}
    snapshot = WizardPlanSnapshot("registry", root, (1, 2), digests, (), (),
                                  proposal_fingerprint="proposal", plan_fingerprint="plan")
    return ManifestReapprovalPreview(
        workspace_id="sample", workspace_name="Demo", root_path=root,
        manifest_changes=(ManifestChangeItem("demo.toml", "modified", "0" * 64, "1" * 64),),
        new_digests=digests, added_commands={"check": "demo-check --flag"}, changed_commands={},
        proposed_commands={"check": "demo-check --flag"}, unmatched_existing_commands=(),
        runtime_changes={}, proposed_language="", proposed_python_venv="", proposed_node_path="",
        proposed_git_root="", updatable_servers=(), skipped_servers=(), server_param_changes={},
        lifecycle_warnings=(), effective_permissions={"read": True, "write": False}, snapshot=snapshot,
        has_changes=True,
    )


class AuditDisplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.addCleanup(i18n.set_language, i18n.language)
        i18n.set_language(LANG_EN)

    def open_widget(self, widget):
        widget.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
        widget.show()
        self.app.processEvents()
        self.addCleanup(widget.close)
        return widget

    def test_connection_stops_once_and_preserves_observations_and_addresses(self):
        page = self.open_widget(ConnectionsPage())
        snapshots = {"local_url": "http://127.0.0.1:8000/mcp", "provider": "cloudflare_quick"}
        page.refresh_recovery(dict(snapshots, state="stopped", wanted=False))
        stops = [b for b in page.findChildren(QPushButton) if b.text() == tr("home.btn.stop")]
        self.assertFalse(any(b.isVisibleTo(page) for b in stops))
        self.assertNotIn("active", page.active_title.title_label.text().lower())
        self.assertFalse(page.friendly_status_lbl.isVisibleTo(page))
        self.assertFalse(page.connection_fields["public"][1].isVisibleTo(page))
        self.assertEqual(page.connection_fields["local"][1].text(), snapshots["local_url"])
        self.assertFalse(page.copy_endpoint.isVisibleTo(page))
        page.refresh_recovery(dict(snapshots, state="degraded", wanted=True, url="https://t.example/mcp",
                                   observations={"local": "healthy", "auth": "stale"},
                                   reason="probe_failed", latency_ms=12, uptime=None))
        stops = [b for b in page.findChildren(QPushButton)
                 if b.text() == tr("home.btn.stop") and b.isVisibleTo(page)]
        self.assertEqual(len(stops), 1)
        emitted = []
        page.stop_requested.connect(lambda: emitted.append(True))
        stops[0].click()
        self.assertEqual(emitted, [True])
        self.assertTrue(page.recovery_inline_lbl.isVisibleTo(page))
        self.assertTrue(page.connection_fields["auth"][1].isVisibleTo(page))
        self.assertIn("12", page.connection_fields["latency"][1].text())
        self.assertEqual(page.endpoint.text(), "https://t.example/mcp")
        self.assertIn(snapshots["local_url"], page.connection_fields["local"][1].text())

    def test_home_hides_only_unavailable_telemetry_and_restores_live_and_stale(self):
        page = self.open_widget(HomePage())
        page.error_banner.show()
        for state, show_metrics in (("stopped", False), ("starting", False), ("live", True),
                                    ("stale", True), ("stopped", False)):
            page.apply_telemetry_state({"state": state, "snapshot": {} if show_metrics else None,
                                        "fetched_at": 1700000000})
            self.assertEqual(page.metrics_strip.isVisibleTo(page), show_metrics)
            self.assertEqual(page.activity_panel.isVisibleTo(page), show_metrics)
            self.assertTrue(page.error_banner.isVisibleTo(page))
            self.assertTrue(page.component_panel.isVisibleTo(page))
            self.assertTrue(page.metrics_tag.text())

    def test_palette_selects_first_available_and_displays_unavailable_reason_only_on_selection(self):
        ran = []
        reason = "A provider must be connected before this action can run. " * 6
        actions = [PaletteAction("disabled", "Open", "Agents", lambda: ran.append("disabled"),
                                 available=False, unavailable_reason=reason, is_quick_action=True),
                   PaletteAction("enabled", "Inspect project " * 12, "Workspaces", lambda: ran.append("enabled"),
                                 shortcut="Ctrl+Shift+A")]
        dlg = self.open_widget(CommandPaletteDialog(actions))
        self.assertEqual(dlg.current_action().action_id, "enabled")
        self.assertFalse(dlg.results_list.horizontalScrollBar().isVisible())
        self.assertNotIn(reason.strip(), dlg.results_list.item(0).text())
        dlg.results_list.setCurrentRow(0)
        self.assertIn(reason.strip(), dlg.status_hint_label.text())
        self.assertFalse(dlg.run_btn.isEnabled())
        dlg._run_selected(explicit=True)
        self.assertEqual(ran, [])
        dlg.search_input.setText("Open")
        self.assertEqual(dlg.current_action().action_id, "disabled")
        self.assertFalse(dlg.run_btn.isEnabled())

    def test_island_has_one_explicit_exit_and_only_a_targeted_local_sender(self):
        island = self.open_widget(DynamicIslandWindow())
        island.set_expanded(True, animate=False)
        exits, quick_ai, palette, sent = [], [], [], []
        island.open_main_requested.connect(lambda: exits.append(True))
        island.quick_ai_requested.connect(lambda: quick_ai.append(True))
        island.command_palette_requested.connect(lambda: palette.append(True))
        island.inline_prompt_submitted.connect(lambda key, msg: sent.append((key, msg)))
        for view in ("now", "history"):
            island.set_hub_section(view)
            visible = [b for b in island.findChildren(QPushButton) if b.isVisibleTo(island)]
            names = [b.text() for b in visible]
            self.assertNotIn(tr("island.agents.new_task"), names)
            self.assertNotIn(tr("island.hub.quick_ai"), names)
            self.assertNotIn("Ctrl+K", names)
            self.assertFalse([b for b in visible if b.text().endswith("↗")])
            self.assertNotIn(tr("island.workspace.open_app"), names)
            self.assertIn(island.open_app_action, island.build_context_menu().actions())
        island.set_hub_section("now")
        self.assertFalse(island.inline_prompt_row.isVisibleTo(island))
        island.update_live_hub_panels(agent_provider_available=True, agent_sessions=[
            dict(session_key="live-key", session_id="raw-id", agent_name="Fixture", title="Local run",
                 status="ready", can_send=True),
        ])
        island._agent_rows[0].title_btn.click()
        self.assertTrue(island.inline_prompt_row.isVisibleTo(island))
        island.inline_prompt_input.setPlainText("Synthetic message")
        island.inline_prompt_send_btn.click()
        self.assertEqual(sent, [("live-key", "Synthetic message")])
        self.assertTrue(island.is_expanded)
        self.assertEqual((exits, quick_ai, palette), ([], [], []))
        island.open_app_action.trigger()
        self.assertEqual((exits, quick_ai, palette), ([True], [], []))

    def test_ctrl_k_is_the_real_shell_shortcut_not_an_island_alias(self):
        class Shell(QWidget):
            quit_requested = pyqtSignal()

        shell = self.open_widget(Shell())
        shell.open_command_palette, shell.open_activity_center = Mock(), Mock()
        shell.sidebar, shell.show_page = Mock(), Mock()
        MainWindow._install_shortcuts(shell)
        chord = QKeySequence("Ctrl+K")
        matches = [sc for sc in shell.findChildren(QShortcut) if sc.key() == chord]
        self.assertEqual(len(matches), 1)
        self.assertTrue(QApplication.sendEvent(matches[0], QShortcutEvent(chord, matches[0])))
        shell.open_command_palette.assert_called_once_with()
        shell.open_activity_center.assert_not_called()
        shell.show_page.assert_not_called()

    def test_review_localizes_decision_summary_and_opens_full_private_details_only_on_request(self):
        coordinator = Mock()
        coordinator.prepare_manifest_reapproval.return_value = preview()
        dialog = self.open_widget(ManifestReapprovalDialog(coordinator, "sample", allow_defer=True))
        self.assertTrue(dialog.preview_view.isHidden())
        self.assertIn("check", dialog.summary_label.text())
        self.assertNotIn("--flag", dialog.summary_label.text())
        self.assertNotIn("000000000000", dialog.summary_label.text())
        self.assertIn("demo-check --flag", dialog.preview_view.toPlainText())
        initial = dialog.summary_label.text()
        i18n.set_language(LANG_RU)
        dialog.retranslate()
        self.assertNotEqual(dialog.summary_label.text(), initial)
        self.assertIn("команд", dialog.summary_label.text().lower())
        self.assertFalse(dialog.apply_commands_check.isChecked())
        self.assertTrue(dialog.defer_btn.isEnabled())
        dialog.details_toggle.click()
        self.assertTrue(dialog.preview_view.isVisibleTo(dialog))
        dialog.details_toggle.click()
        self.assertFalse(dialog.preview_view.isVisibleTo(dialog))
        coordinator.commit_manifest_reapproval.assert_not_called()
        coordinator.prepare_manifest_reapproval.return_value = replace(preview(), blocking_errors=("blocked fixture",))
        dialog.refresh_preview()
        self.assertFalse(dialog.approve_btn.isEnabled())
        self.assertFalse(dialog.defer_btn.isEnabled())
        self.assertIn("заблок", dialog._notice_lbl.text().lower())
        self.assertFalse(dialog.preview_view.isVisibleTo(dialog))
