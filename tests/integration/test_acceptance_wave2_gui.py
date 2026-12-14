"""Integration tests for Wave 2 GUI Acceptance requirements."""
from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from PyQt6.QtWidgets import QApplication

from app.config import (
    PROVIDER_CF_QUICK,
    PROVIDER_LOCAL,
    PROVIDER_NGROK,
    PROVIDER_NONE,
    PROVIDER_TAILSCALE,
    Settings,
)
from app.core import proxy as px
from app.core.logging_manager import LOG_COMPONENTS, LogConfig, configure_logging
from app.core.service_manager import ServiceManager
from app.ui import theme
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.i18n import LANG_RU, i18n
from app.ui.main_window import MainWindow


class AcceptanceWave2GuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.settings_path = self.root / "settings.json"
        self.oauth_path = self.root / "oauth" / "connections.sqlite3"
        self.policy_path = self.root / "desktop" / "policy.json"
        self.logs_dir = self.root / "logs"

        self.lm = configure_logging(
            base_dir=self.logs_dir,
            config=LogConfig(enabled=True, level="INFO"),
            data_root=self.root,
        )

        self.patches = [
            patch("app.core.service_manager.user_data_dir", return_value=self.root),
            patch("app.paths.user_data_dir", return_value=self.root),
            patch("app.core.token_store.user_data_dir", return_value=self.root),
            patch("app.core.domain_state.user_data_dir", return_value=self.root),
            patch("app.ui.main_window.default_store_path", return_value=self.oauth_path),
            patch.object(Settings, "path", return_value=self.settings_path),
            patch.object(MainWindow, "_oauth_store_path", return_value=self.oauth_path),
        ]
        for p in self.patches:
            p.start()

        i18n.set_language(LANG_RU)
        theme.apply(self.app, theme.THEME_DARK)
        self.settings = Settings(default_access_profile="allowlist")
        self.manager = ServiceManager(self.settings)
        self.window = MainWindow(self.manager, self.settings, tray_available=True)

    def tearDown(self) -> None:
        self.window.allow_close()
        self.window.close()
        self.lm.shutdown(timeout=2.0)
        for p in reversed(self.patches):
            p.stop()
        i18n.set_language(LANG_RU)
        theme.apply(self.app, theme.THEME_DARK)
        self.tmp.cleanup()

    def test_compact_device_and_extension_guides(self) -> None:
        from PyQt6.QtWidgets import QSplitter
        from app.ui.components.management_layout import ManagementGuideDialog, ManagementPanel
        from app.ui.i18n import LANG_EN, tr

        w = self.window
        for lang in (LANG_RU, LANG_EN):
            w.set_language(lang)
            for topic, page, buttons, notice in (
                ("devices", w.devices_page, (w.devices_page.add_btn,
                 w.devices_page.refresh_btn), "devices.security_notice"),
                ("extensions", w.extensions_page, (w.extensions_page.install_zip_btn,
                 w.extensions_page.refresh_btn), "extensions.isolation_notice"),
            ):
                self.assertFalse(page.lead_label.isHidden())
                self.assertEqual(page.lead_label.text(), tr(f"{topic}.lead"))
                self.assertEqual(page.guide_btn.text(), tr("management.guide.open"))
                self.assertTrue(page.search_input.isClearButtonEnabled())
                self.assertEqual(page.search_input.minimumHeight(), 36)
                for btn in (*buttons, page.guide_btn):
                    self.assertEqual(btn.minimumHeight(), 28)
                    self.assertIn(btn.objectName(), ("ManagementAction", "ManagementPrimary"))
                dialog = ManagementGuideDialog(topic, page)
                self.assertIn(tr(notice), dialog.browser.toPlainText())
                self.assertIn(tr(f"{topic}.guide.purpose"), dialog.browser.toPlainText())
                dialog.close()
            self.assertIsInstance(w.devices_page.table.parentWidget(), ManagementPanel)
            self.assertIsInstance(w.devices_page.output_view.parentWidget(), ManagementPanel)
            self.assertTrue(w.devices_page.findChildren(QSplitter))
        w.set_language(LANG_RU)

    def test_stage_a_filter_removal_and_workspace_new_server_action(self) -> None:
        from app.ui.i18n import LANG_EN, tr
        from backend.workspaces.models import WorkspaceProfile

        w = self.window
        pages = (
            w.clients_page,
            w.devices_page,
            w.extensions_page,
            w.gateway_page,
            w.workspaces_page,
        )
        for page in pages:
            self.assertIsNone(page.collection_toolbar.filter_button)

        self.assertEqual(w.clients_page.collection_toolbar._actions, (w.clients_page.refresh_button,))
        self.assertFalse(hasattr(w.clients_page, "allowlist_button"))
        self.assertTrue(hasattr(w.security_page, "allowlist_btn"))
        self.assertEqual(w.devices_page.collection_toolbar._actions, (w.devices_page.refresh_btn,))
        self.assertFalse(hasattr(w.devices_page, "import_btn"))
        self.assertEqual(w.extensions_page.collection_toolbar._actions, (w.extensions_page.refresh_btn,))
        self.assertFalse(hasattr(w.extensions_page, "install_official_btn"))
        with patch.object(w.extensions_page, "_catalog_at", return_value={"id": "catalog-fixture", "installed": False}):
            catalog_actions = w.extensions_page._build_catalog_row_menu(0)
        install_action = next(action for action in catalog_actions if action.key == "install")
        self.assertTrue(install_action.enabled)
        with patch.object(w.extensions_page, "_install_catalog_id") as install_catalog:
            install_action.callback()
        install_catalog.assert_called_once_with("catalog-fixture")
        self.assertEqual(w.gateway_page.collection_toolbar._actions, (w.gateway_page.refresh_btn,))
        self.assertFalse(hasattr(w.gateway_page, "list_menu_btn"))
        self.assertFalse(hasattr(w.gateway_page, "_build_list_menu_specs"))
        self.assertFalse(hasattr(w.gateway_page, "filter_strip"))
        self.assertFalse(hasattr(w.gateway_page, "_set_reference_filter"))

        workspaces = w.workspaces_page
        self.assertEqual(workspaces.header_actions.indexOf(workspaces.add_server_btn), workspaces.header_actions.indexOf(workspaces.add_btn) + 1)
        self.assertEqual(workspaces.collection_toolbar._actions, (workspaces.refresh_btn, workspaces.list_menu_btn))
        self.assertEqual(workspaces.add_server_btn.text(), tr("workspaces.btn.add_server"))

        profile = WorkspaceProfile(
            workspace_id="stage-a-project",
            name="Stage A Project",
            root_path=str(self.root),
        )
        workspaces.store.upsert_workspace(profile)
        workspaces.reload()
        self.assertTrue(workspaces.select_workspace(profile.workspace_id))

        with patch("app.ui.pages.workspaces_page.ServerProfileDialog") as dialog_type:
            dialog = dialog_type.return_value
            dialog.exec.return_value = 0
            workspaces.add_server_btn.click()
            dialog_type.assert_called_once()
            self.assertTrue(dialog_type.call_args.kwargs["is_new"])
            self.assertEqual(dialog_type.call_args.kwargs["default_cwd"], str(self.root))
            self.assertEqual(dialog_type.call_args.kwargs["selected_workspaces"], (profile.workspace_id,))
            dialog.exec.assert_called_once()

        for lang in (LANG_RU, LANG_EN):
            w.set_language(lang)
            self.assertEqual(workspaces.add_server_btn.text(), tr("workspaces.btn.add_server"))
        w.set_language(LANG_RU)

    def test_management_page_inspectors_and_translation(self) -> None:
        from PyQt6.QtWidgets import QSplitter
        from app.ui.i18n import LANG_EN, tr

        w = self.window
        cases = (
            (
                w.extensions_page,
                (
                    (w.extensions_page.reference_tools, "reference.tab.tools"),
                    (w.extensions_page.reference_permissions, "management.reference.permissions"),
                    (w.extensions_page._ui_tab_pane, "extensions.details.ui"),
                    (w.extensions_page.logs_view, "extensions.details.logs"),
                ),
            ),
            (
                w.tasks_page,
                (
                    (w.tasks_page.logs_view, "tasks.details.output_title"),
                    (w.tasks_page.artifact_view, "tasks.details.artifacts_title"),
                ),
            ),
            (
                w.gateway_page,
                (
                    (w.gateway_page.tools_table, "gateway.details.tools_title"),
                    (w.gateway_page.logs_view, "gateway.details.logs_title"),
                ),
            ),
        )
        w.resize(1100, 780)
        w.show()
        for lang in (LANG_RU, LANG_EN):
            w.set_language(lang)
            for page, tab_specs in cases:
                tabs = page.detail_tabs
                self.assertEqual(tabs.count(), len(tab_specs) + 1)
                self.assertIn(tr("management.reference.overview"), [tabs.tabText(i) for i in range(tabs.count())])
                host = tabs.parentWidget()
                self.assertIsNotNone(host)
                self.assertIsInstance(host.parentWidget().parentWidget(), QSplitter)
                self.assertTrue(host.isAncestorOf(page.selection_summary))
                w._stack.setCurrentWidget(page)
                for widget, key in tab_specs:
                    index = next(i for i in range(tabs.count()) if tabs.tabToolTip(i) == tr(key))
                    self.assertEqual(tabs.tabText(index), tabs._tab_label(key))
                    self.assertTrue(tabs.widget(index) is widget or tabs.widget(index).isAncestorOf(widget))
                    if page.selection_summary.has_selection() and tabs.isTabVisible(index):
                        tabs.setCurrentIndex(index)
                        self.app.processEvents()
                        self.assertGreater(tabs.currentWidget().width(), 0)
                        self.assertGreater(tabs.currentWidget().height(), 0)
                    elif not page.selection_summary.has_selection():
                        self.assertTrue(tabs.isHidden())
                search = page.search_input if page is w.extensions_page else page.search_edit
                self.assertTrue(search.isClearButtonEnabled())
            self.assertEqual(w.tasks_page.collection_tabs.count(), 1)
            ws = w.workspaces_page
            self.assertEqual(ws.collection_tabs.count(), 2)
            self.assertEqual(ws.detail_tabs.count(), 6)
            ws_keys = (
                "management.reference.overview",
                "workspaces.details.servers_title",
                "workspaces.details.tree_title",
                "workspaces.details.git_title",
                "workspaces.details.server_logs_title",
                "workspaces.details.server_info_title",
            )
            for idx, key in enumerate(ws_keys):
                self.assertEqual(ws.detail_tabs.tabText(idx), ws.detail_tabs._tab_label(key))
                self.assertEqual(ws.detail_tabs.tabToolTip(idx), tr(key))
            self.assertTrue(ws.search_edit.isClearButtonEnabled())
            self.assertTrue(ws.logs_header.title_label.isHidden())
            self.assertTrue(w.tasks_page.logs_header.title_label.isHidden())
            self.assertTrue(w.tasks_page.art_header.title_label.isHidden())
            self.assertEqual(w.extensions_page.collection_tabs.count(), 2)
            self.assertTrue(w.extensions_page.collection_tabs.widget(0).isAncestorOf(
                w.extensions_page.installed_table
            ))
            self.assertTrue(w.extensions_page.collection_tabs.widget(1).isAncestorOf(
                w.extensions_page.catalog_table
            ))
        w.set_language(LANG_RU)

    def test_unnecessary_notifications_removed_on_theme_and_tray(self) -> None:
        self.assertFalse(hasattr(self.window, "hidden_to_tray"))
        with patch.object(self.window.toasts, "show_toast") as toast_mock:
            t0 = time.perf_counter()
            self.window.set_theme_mode(theme.THEME_LIGHT)
            self.app.processEvents()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.window.set_theme_mode(theme.THEME_DARK)
            self.app.processEvents()
            toast_mock.assert_not_called()
        self.assertLess(elapsed_ms, 200.0)

        # Close when minimize_to_tray_on_close is enabled -> hides window without emitting notifications
        self.window.settings.minimize_to_tray_on_close = True
        self.window.show()
        self.window.close()
        self.assertFalse(self.window.isVisible())

    def test_connections_page_minimal_four_providers_and_paste_token(self) -> None:
        c = self.window.connections_page
        self.assertEqual(
            list(c.provider_rows.keys()),
            [PROVIDER_CF_QUICK, "cloudflare_named", PROVIDER_NGROK, PROVIDER_TAILSCALE],
        )
        self.assertNotIn(PROVIDER_LOCAL, c.provider_rows)
        self.assertNotIn("openai_tunnel", c.provider_rows)

        # Zero detection/version/Loopback badges
        forbidden = ("не найден", "установлен", "доступен", "loopback")
        for pid, (_key, name_lbl, active_badge, _sel, _cfg, _diag) in c.provider_rows.items():
            txt = (name_lbl.text() + " " + active_badge.text()).lower()
            for marker in forbidden:
                self.assertNotIn(marker, txt)
            if pid == PROVIDER_CF_QUICK:
                self.assertFalse(active_badge.isHidden())
            else:
                self.assertTrue(active_badge.isHidden())

        # Legacy local_only migrates to none + banner without auto-enabling tunnel
        c.set_legacy_openai_migration(migrated=True, has_secret=False, migrated_from="local_only")
        self.assertFalse(c.migration_banner.isHidden())
        self.assertIn("Loopback", c.migration_banner.message_label.text())

        # Owner token paste preserves exact spaces and strips only CR/LF newlines
        QApplication.clipboard().setText("  custom-pasted-owner-token-987654  \r\n")
        c.token_paste.click()
        self.assertEqual(c.token_edit.text(), "  custom-pasted-owner-token-987654  ")
        self.assertFalse(c.token_save.isHidden())

    def test_reference_connection_and_log_layout(self) -> None:
        from PyQt6.QtWidgets import QFrame

        page = self.window.connections_page
        self.assertEqual(page.connection_panel.objectName(), "ConnectionPanel")
        self.assertEqual(len(page.connection_panel.findChildren(QFrame, "ProviderRow")), 4)
        self.assertTrue(page.token_header.subtitle_label.isHidden())
        self.assertFalse(page.token_eye.icon().isNull())
        self.assertFalse(page.token_copy.icon().isNull())
        self.assertEqual(page.token_eye.size(), page.token_copy.size())
        page.set_token_visible(True)
        self.assertEqual(page.token_eye.toolTip(), "Скрыть")
        page.set_token_visible(False)
        self.assertEqual(page.token_eye.toolTip(), "Показать")
        viewer = self.window.logs_page.viewer
        for control in (viewer.search_edit, viewer.component_combo, viewer.level_combo):
            self.assertEqual(control.minimumHeight(), 34)
        self.assertEqual(viewer.errors_badge.objectName(), "LogCount")
        self.assertFalse(viewer._search_icon.icon().isNull())

    def test_provider_context_menus_and_guides(self) -> None:
        from app.config import PROVIDER_CF_NAMED
        from app.ui.pages.connections_page import ConnectionsPage

        page = ConnectionsPage()
        selected: list[tuple[str, str]] = []
        page.provider_configure_requested.connect(lambda pid: selected.append(("configure", pid)))
        page.provider_diagnose_requested.connect(lambda pid: selected.append(("diagnose", pid)))
        page.provider_guide_requested.connect(lambda pid: selected.append(("guide", pid)))
        for pid, (_, _, _, _, button, menu) in page.provider_rows.items():
            self.assertIs(button.menu(), menu)
            actions = [action for action in menu.actions() if not action.isSeparator()]
            self.assertEqual([action.text() for action in actions], ["Настроить…", "Проверить", "Инструкция"])
            for action in actions:
                action.trigger()
            self.assertEqual(selected[-3:], [("configure", pid), ("diagnose", pid), ("guide", pid)])
        page.close()

        for pid, marker in (
            (PROVIDER_NGROK, "Authtoken"),
            (PROVIDER_TAILSCALE, "MagicDNS"),
            (PROVIDER_CF_QUICK, "Quick Tunnel"),
            (PROVIDER_CF_NAMED, "config.yml"),
        ):
            self.window.connections_page.provider_rows[pid][-1].actions()[-1].trigger()
            dialog = self.window._domain_guide
            self.assertIsNotNone(dialog)
            assert dialog is not None
            self.assertEqual(dialog._provider_id, pid)
            self.assertIn(marker, dialog._browser.toPlainText())
            self.assertEqual(dialog._copy_template.isHidden(), pid != PROVIDER_CF_NAMED)
            self.assertEqual(dialog._open_folder.isHidden(), pid != PROVIDER_CF_NAMED)
        self.window.show_provider_guide(PROVIDER_NGROK)
        self.assertFalse(hasattr(self.window.connections_page, "guide_btn"))
        self.assertFalse(self.window.connections_page.lead_label.isHidden())
        self.assertTrue(self.window.connections_page.lead_label.text())
        self.assertTrue(self.window.connections_page.providers_header.subtitle_label.isHidden())
        self.window.connections_page.provider_rows[PROVIDER_CF_NAMED][-1].actions()[-1].trigger()
        assert self.window._domain_guide is not None
        self.assertEqual(self.window._domain_guide._provider_id, PROVIDER_CF_NAMED)
        self.window._open_provider_config(PROVIDER_CF_QUICK)
        self.assertEqual(self.window._domain_guide._provider_id, PROVIDER_CF_QUICK)
        self.window._domain_guide.close()

    def test_security_page_toggle_switches_autosave_and_rollback(self) -> None:
        from app.ui.i18n import LANG_EN, tr
        from backend.desktop.models import DesktopPolicyStore
        from backend.oauth_execution import ExecutionApprovals
        from backend.oauth_store import OAuthStore
        from backend.tool_registry import DEFAULT_REGISTRY, DESKTOP_TOOLS
        from mcp.shared.auth import OAuthClientInformationFull

        sec = self.window.security_page
        self.window.show_page("security")
        self.assertFalse(hasattr(sec, "desktop_save_btn"))
        self.assertFalse(hasattr(sec, "desktop_stop_btn"))
        self.assertFalse(hasattr(sec, "stop_computer_use"))
        for attr in ("desktop_enabled_sw", "desktop_screen_sw", "desktop_control_sw", "desktop_secrets_sw"):
            self.assertIsInstance(getattr(sec, attr), ToggleSwitch)

        # Master OFF -> all dependent switches are disabled while unchecked initially
        self.assertFalse(sec.desktop_screen_sw.isEnabled())
        self.assertFalse(sec.desktop_control_sw.isEnabled())
        self.assertFalse(sec.desktop_secrets_sw.isEnabled())

        with patch.object(self.window.toasts, "show_toast") as toast_mock, patch(
            "app.ui.pages.security_page.SilentMessageBox.warning"
        ) as dlg_mock:
            sec.desktop_enabled_sw.click()
            sec.desktop_screen_sw.click()
            sec.desktop_control_sw.click()
            sec.desktop_secrets_sw.click()
            self.app.processEvents()
            toast_mock.assert_not_called()
            dlg_mock.assert_not_called()

        loaded = sec._desktop_store.load()
        self.assertTrue(loaded.enabled)
        self.assertTrue(loaded.allow_screen_capture)
        self.assertTrue(loaded.allow_input_control)
        self.assertTrue(loaded.allow_secret_typing)

        # Register an approved allowlist client and verify Computer Use tools are live-enabled then live-disabled
        oauth_store = OAuthStore(self.oauth_path, "https://cu.example", "https://cu.example/mcp")
        oauth_store.save_client(
            OAuthClientInformationFull(
                client_id="client-a",
                client_name="Client A",
                redirect_uris=["http://127.0.0.1:19991/cb"],
                token_endpoint_auth_method="none",
            )
        )
        oauth_store.mark_approved("client-a")
        exec_app = ExecutionApprovals(oauth_store, default_profile="allowlist")
        principal = type("Principal", (), {"client_id": "client-a", "scopes": ["mcp:read"]})()
        live_store = DesktopPolicyStore(self.policy_path)

        sec.desktop_clients_edit.setText("client-a, client-b, client-a")
        sec.desktop_clients_edit.editingFinished.emit()
        self.assertEqual(sec._desktop_store.load().allowed_clients, ("client-a", "client-b"))

        tools_on = DEFAULT_REGISTRY.allowed_tools(
            oauth_store, principal, exec_app, desktop_policy_store=live_store
        )
        self.assertTrue(DESKTOP_TOOLS.issubset(tools_on))

        # Disable master switch -> tools immediately disappear from ToolRegistry & authorize_call raises,
        # while dependent switches remain greyed out AND keep their stored True choices.
        with patch.object(self.window.toasts, "show_toast") as toast_mock:
            sec.desktop_enabled_sw.click()
            self.app.processEvents()
            toast_mock.assert_not_called()
        self.assertFalse(sec.desktop_screen_sw.isEnabled())
        self.assertFalse(sec.desktop_control_sw.isEnabled())
        self.assertFalse(sec.desktop_secrets_sw.isEnabled())
        self.assertTrue(sec.desktop_screen_sw.isChecked())
        self.assertTrue(sec.desktop_control_sw.isChecked())
        self.assertTrue(sec.desktop_secrets_sw.isChecked())

        tools_off = DEFAULT_REGISTRY.allowed_tools(
            oauth_store, principal, exec_app, desktop_policy_store=live_store
        )
        self.assertFalse(tools_off & DESKTOP_TOOLS)
        with self.assertRaises(PermissionError):
            DEFAULT_REGISTRY.authorize_call(
                "desktop_screenshot", oauth_store, principal, exec_app, desktop_policy_store=live_store
            )

        # Simulate app restart -> master stays OFF, dependent toggles stay disabled with saved checks
        sec2 = self.window.security_page.__class__(desktop_policy_path=self.policy_path)
        self.assertFalse(sec2.desktop_enabled_sw.isChecked())
        self.assertFalse(sec2.desktop_screen_sw.isEnabled())
        self.assertFalse(sec2.desktop_control_sw.isEnabled())
        self.assertFalse(sec2.desktop_secrets_sw.isEnabled())
        self.assertTrue(sec2.desktop_screen_sw.isChecked())
        self.assertTrue(sec2.desktop_control_sw.isChecked())
        self.assertTrue(sec2.desktop_secrets_sw.isChecked())
        sec2.close()

        # Re-enable master -> dependent toggles unlock with preserved settings and tools return
        sec.desktop_enabled_sw.click()
        self.assertTrue(sec.desktop_screen_sw.isEnabled())
        self.assertTrue(sec.desktop_control_sw.isEnabled())
        self.assertTrue(sec.desktop_secrets_sw.isEnabled())
        self.assertTrue(
            DESKTOP_TOOLS.issubset(
                DEFAULT_REGISTRY.allowed_tools(oauth_store, principal, exec_app, desktop_policy_store=live_store)
            )
        )

        # Themes + RU/EN translations on SecurityPage
        for mode in (theme.THEME_LIGHT, theme.THEME_DARK, theme.THEME_SYSTEM):
            self.window.set_theme_mode(mode)
            self.app.processEvents()
        for lang in (LANG_EN, LANG_RU):
            self.window.set_language(lang)
            with self.subTest(language=lang):
                self.assertEqual(sec.policy_header.title_label.text(), tr("security.pilot.default_title"))
                self.assertEqual(sec.access_label.text(), tr("security.pilot.profile_label"))
                self.assertIs(sec.access_label.buddy(), sec.access_profile)
                self.assertEqual(sec.access_profile.accessibleName(), sec.access_label.text())
                self.assertFalse(sec.source_notice.isHidden())

        audit_jsonl = self.policy_path.with_name("desktop_policy_audit.jsonl")
        self.assertTrue(audit_jsonl.is_file())
        self.assertIn('"enabled"', audit_jsonl.read_text(encoding="utf-8"))

        # Rollback + silent warning when atomic save fails
        with patch.object(sec._desktop_store, "update", side_effect=OSError("disk full")), patch(
            "app.ui.pages.security_page.SilentMessageBox.warning"
        ) as warn_mock:
            sec.desktop_control_sw.click()
            self.assertTrue(warn_mock.called)
        self.assertTrue(sec.desktop_control_sw.isChecked())

    def test_settings_and_logs_page_persistent_logs_and_toolbar(self) -> None:
        from app.core.diagnostics_bundle import export_diagnostics_zip
        from app.ui.i18n import LANG_EN, _STRINGS, keys_for, tr

        st = self.window.settings_page
        idx = st.logging_level_combo.findData("DEBUG")
        self.assertGreaterEqual(idx, 0)
        st.logging_level_combo.setCurrentIndex(idx)
        st.logging_max_file_spin.setValue(25)
        self.assertEqual(self.settings.logging_level, "DEBUG")
        self.assertEqual(self.settings.logging_max_file_mb, 25)
        self.assertEqual(self.lm.config.level, "DEBUG")

        # Subtitle "logs.lead" removed from LogsPage and i18n in both RU and EN
        self.assertNotIn("logs.lead", keys_for(LANG_RU))
        self.assertNotIn("logs.lead", keys_for(LANG_EN))
        self.assertNotIn("Экспорт диагностики", _STRINGS[LANG_RU]["logs.export"])
        self.assertNotIn("Export Diagnostics", _STRINGS[LANG_EN]["logs.export"])
        self.assertEqual(self.window.logs_page.lead_label.text(), tr("logs.reference.lead"))
        self.assertFalse(self.window.logs_page.lead_label.isHidden())

        # Protected security audit must survive log clearing
        audit_file = self.logs_dir / "mcp_execution_audit.jsonl"
        audit_file.write_text('{"event":"keep_me"}\n', encoding="utf-8")
        self.lm.error("oauth", "Redacted sample Bearer super-secret-xyz", event_code="test_err", sync=True)

        viewer = self.window.logs_page.viewer
        self.assertEqual(viewer.component_combo.count(), 1 + len(LOG_COMPONENTS))
        viewer.log_view.append_line("oauth", "Redacted sample Bearer another-secret-abc")
        viewer.log_view.flush_now()

        # The Logs toolbar no longer offers export; filtering and copy remain.
        self.assertFalse(hasattr(viewer, "export_btn"))
        self.assertTrue(viewer.search_edit.isClearButtonEnabled())
        self.assertEqual(viewer.component_combo.itemText(0), tr("logs.session.all_sources"))
        self.assertEqual(viewer.level_combo.itemText(0), tr("logs.session.all"))
        self.assertEqual(viewer.level_combo.count(), 3)
        self.assertFalse(hasattr(viewer, "export_redacted_btn"))
        self.assertFalse(hasattr(viewer, "pause_button"))
        viewer.search_edit.setText("Redacted sample")
        self.assertIn("Redacted sample", viewer.log_view.plain_text())

        # Internal diagnostics bundle remains functional for programmatic callers
        zip_out = self.root / "internal_diag.zip"
        export_diagnostics_zip(zip_out, logging_manager=self.lm)
        self.assertTrue(zip_out.is_file())
        with zipfile.ZipFile(zip_out, "r") as zf:
            self.assertNotIn("super-secret-xyz", zf.read("logs/oauth.log").decode("utf-8"))

        viewer.clear_logs()
        self.assertEqual(viewer.log_view.records_count(), (0, 0))
        self.assertIn("Redacted sample", (self.logs_dir / "oauth.log").read_text(encoding="utf-8"))
        self.assertEqual(audit_file.read_text(encoding="utf-8"), '{"event":"keep_me"}\n')

    def test_proxy_page_wave2_modes_and_save(self) -> None:
        pp = self.window.connections_page.proxy_page
        cur = pp.current()
        self.assertEqual(cur.mode, px.PROXY_MODE_NONE)
        self.assertEqual(pp.host_edit.text(), "")

        idx_manual = pp.mode_combo.findData(px.PROXY_MODE_MANUAL)
        pp.mode_combo.setCurrentIndex(idx_manual)
        pp.scheme_combo.setCurrentIndex(pp.scheme_combo.findData("http"))
        pp.host_edit.setText("127.0.0.1")
        pp.port_spin.setValue(8080)
        pp._save()
        loaded = px.load()
        self.assertEqual(loaded.mode, px.PROXY_MODE_MANUAL)
        self.assertEqual(loaded.scheme, "http")
        self.assertEqual(loaded.port, 8080)
        self.assertNotEqual(PROVIDER_NONE, "")


if __name__ == "__main__":
    unittest.main()
