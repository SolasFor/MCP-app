"""Actual main-window pixels: integrated navigation, ordinary surfaces and Windows contrast."""
# ruff: noqa: E402 -- select a display before Qt is imported.
from __future__ import annotations

from collections import Counter
from contextlib import ExitStack
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PyQt6.QtCore import QPoint, QRect, Qt
from PyQt6.QtGui import QColor, QFontDatabase
from PyQt6.QtWidgets import QApplication, QFrame, QWidget

from app.config import Settings
from app.core.service_manager import ServiceManager
from app.ui import theme, tokens
from app.ui.components.extension_ui_renderer import ExtensionUiRenderer
from app.ui.i18n import LANG_EN, LANG_RU, i18n
from app.ui.main_window import MainWindow


class WorkspaceCanvasTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        # Offscreen Windows may have no fonts: square fallback glyphs invalidate width checks.
        if os.name == "nt" and not QFontDatabase.families():
            for name in ("segoeui.ttf", "seguisb.ttf", "segoeuib.ttf"):
                font_id = QFontDatabase.addApplicationFont(str(Path(os.environ["WINDIR"]) / "Fonts" / name))
                if font_id >= 0:
                    cls.addClassCleanup(QFontDatabase.removeApplicationFont, font_id)

    def setUp(self):
        stack = self.enterContext(ExitStack())
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mcp-qt-canvas-")))
        stack.enter_context(patch.dict(os.environ, {
            "APPDATA": str(root), "LOCALAPPDATA": str(root),
            "MCP_TASKS_DB_PATH": str(root / "tasks.sqlite3"), "MCP_AUTOMATION_DIR": str(root / "automation"),
        }))
        for name in ("app.paths.user_data_dir", "app.config.user_data_dir", "app.core.service_manager.user_data_dir",
                     "app.core.domain_state.user_data_dir", "app.ui.main_window.user_data_dir"):
            stack.enter_context(patch(name, return_value=root))
        stack.enter_context(patch.object(Settings, "path", return_value=root / "settings.json"))
        stack.enter_context(patch("app.ui.main_window.default_store_path", return_value=root / "oauth.sqlite3"))
        stack.enter_context(patch("socket.socket.connect", side_effect=OSError("isolated visual test")))
        self.addCleanup(i18n.set_language, i18n.language)
        self.addCleanup(theme.apply, self.app, theme.manager().mode)
        i18n.set_language(LANG_RU)
        theme.apply(self.app, theme.THEME_DARK)
        settings = Settings()
        self.w = MainWindow(ServiceManager(settings), settings, tray_available=False)
        self.w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        self.w.resize(1366, 768)
        self.w.show()
        self.addCleanup(self.dispose)
        self.tick()

    def dispose(self):
        self.w.allow_close()
        self.w.close()
        self.w.deleteLater()
        self.tick()

    def tick(self):
        for _ in range(3):
            self.app.processEvents()

    @staticmethod
    def px(image, x, y):
        scale = image.devicePixelRatio()
        return image.pixelColor(round(x * scale), round(y * scale)).name()

    @staticmethod
    def delta(first, second):
        a, b = QColor(first), QColor(second)
        return max(abs(c-d) for c, d in zip(a.getRgb()[:3], b.getRgb()[:3], strict=True))

    def fill(self, widget, image):
        pos = widget.mapTo(self.w, QPoint())
        x0, x1 = max(0, pos.x() + 10), min(self.w.width(), pos.x() + widget.width() - 10)
        y0, y1 = max(38, pos.y() + 10), min(self.w.height(), pos.y() + widget.height() - 8)
        if x1 <= x0 or y1 <= y0:
            return None
        return Counter(self.px(image, x, y) for x in range(x0, x1, 12) for y in range(y0, y1, 8)).most_common(1)[0][0]

    def test_canvas_continues_through_inner_sidebar_scroll_and_the_workspace_at_both_widths(self):
        for mode, lang in (("dark", LANG_RU), ("light", LANG_EN)):
            self.w.set_theme_mode(mode)
            self.w.set_language(lang)
            for width, height in ((1366, 768), (800, 540)):
                self.w.resize(width, height)
                self.tick()
                image = self.w.grab().toImage()
                rail = self.w.sidebar
                vp = rail._scroll.viewport()
                y = vp.mapTo(self.w, QPoint(0, vp.height() - 6)).y()
                left = vp.mapTo(self.w, QPoint()).x()
                a, b = self.px(image, left-3, y), self.px(image, left+2, y)
                self.assertLessEqual(self.delta(a, b), 2, (mode, width, "inset rectangle", a, b))
                # Across the main divider, content comes from the very same window-space brush.
                self.assertLessEqual(self.delta(self.px(image, rail.width()-3, y), self.px(image, rail.width()+3, y)), 2)
                self.assertGreater(self.delta(self.px(image, 2, 2), self.px(image, rail.width()+3, height-20)), 3)
                self.assertEqual(rail.button("home").accessibleName(), self.w._page_display_title("home"))

    def test_real_pages_use_the_integrated_surface_but_not_for_terminal_or_selected_controls(self):
        manager = theme.manager()
        old = manager.typography_spec()
        self.addCleanup(manager.set_typography, old[0], old[2], old[4], self.app,
                        ui_font_style=old[1], mono_font_style=old[3])
        for mode, expected in (("dark", "#191b21"), ("light", "#fbfcfe")):
            self.w.set_theme_mode(mode)
            for route in ("home", "security"):
                self.w.show_page(route)
                self.tick()
                page = self.w._stack.currentWidget()
                image = self.w.grab().toImage()
                widgets = [w for w in page.findChildren(QWidget) if w.objectName() in ("Card", "ReferenceSection")
                           and w.isVisibleTo(page) and not w.property("flatPanel") and w.height() >= 48]
                fills = [fill for w in widgets if (fill := self.fill(w, image)) is not None]
                self.assertTrue(fills, (mode, route))
                self.assertIn(expected, fills, (mode, route, fills))

            settings = self.w.settings_page
            self.w.show_page("settings")
            settings.category_buttons["appearance"].click()
            self.assertIs(self.w._stack.currentWidget(), settings)
            self.assertEqual(settings.current_category, "appearance")
            preview = settings._font_preview_box
            area = settings._reference_scroll
            self.assertIsNotNone(area)
            for size in (13, 18):
                with self.subTest(mode=mode, route="settings/appearance", font_size=size):
                    manager.set_typography(old[0], old[2], size, self.app,
                                           ui_font_style=old[1], mono_font_style=old[3])
                    self.tick()
                    # At large text sizes the real preview may be below the first viewport.
                    area.ensureWidgetVisible(preview, 0, 0)
                    self.tick()
                    viewport = area.viewport()
                    rect = QRect(preview.mapTo(viewport, QPoint()), preview.size())
                    self.assertTrue(preview.isVisibleTo(settings))
                    self.assertTrue(viewport.rect().contains(rect), (viewport.rect(), rect))
                    self.assertEqual(self.fill(preview, self.w.grab().toImage()), expected)

            self.w.show_page("logs")
            self.tick()
            image = self.w.grab().toImage()
            terminal = self.w.logs_page.findChild(QFrame, "ReferenceLogPanel")
            self.assertIsNotNone(terminal)
            terminal_fill = self.fill(terminal, image)
            self.assertIsNotNone(terminal_fill)
            self.assertNotEqual(terminal_fill, expected)
            self.assertTrue(self.w.sidebar.button("logs").isChecked())

    def test_island_rail_edge_follows_selection_at_both_widths_and_yields_to_windows(self):
        for mode in ("dark", "light"):
            self.w.set_theme_mode(mode)
            for collapsed in (False, True):
                self.w.sidebar.set_collapsed(collapsed)
                self.w.show_page("home")
                self.tick()
                button = self.w.sidebar.button("home")
                center = button.height() // 2
                selected = button.grab().toImage()
                top = self.px(selected, 5, center - 5)
                bottom = self.px(selected, 5, center + 5)
                with self.subTest(mode=mode, collapsed=collapsed):
                    self.assertGreater(self.delta(top, bottom), 12)
                    for color in (top, bottom):
                        self.assertGreaterEqual(tokens.contrast_ratio(color, theme.manager().tokens.active), 3)
                    self.w.show_page("settings")
                    self.tick()
                    plain = button.grab().toImage()
                    self.assertLessEqual(self.delta(self.px(plain, 5, center - 5),
                                                    self.px(plain, 5, center + 5)), 2)
        cols = dict(window="#000000", text="#ffffff", control="#171717", control_text="#eeeeee",
                    highlight="#ffff00", highlight_text="#000000", disabled="#a0a0a0", link="#00ffff")
        with patch.object(theme, "_windows_contrast_colors", return_value=cols):
            self.w.set_theme_mode("system")
            self.w.show_page("home")
            self.tick()
            button = self.w.sidebar.button("home")
            self.assertEqual(self.px(button.grab().toImage(), 5, button.height() // 2), cols["highlight"])

    def test_home_distinguishes_server_action_and_status_from_regular_buttons_and_cards(self):
        page = self.w.home_page
        for mode in ("dark", "light"):
            self.w.set_theme_mode(mode)
            self.tick()
            palette = theme.manager().tokens
            status = page.hero_card.grab().toImage()
            start = page.toggle_btn.grab().toImage()
            fill = self.px(start, 8, page.toggle_btn.height() // 2)
            with self.subTest(mode=mode):
                self.assertGreaterEqual(tokens.contrast_ratio(fill, palette.workspace_panel), 4.5)
                self.assertGreaterEqual(tokens.contrast_ratio(fill, palette.bg), 4.5)
                self.assertGreater(self.delta(self.px(status, 28, 6), palette.workspace_panel), 5)
                self.assertEqual(self.px(page.component_panel.grab().toImage(), 28, 6),
                                 palette.workspace_panel.lower())

    def test_empty_collections_reveal_the_window_and_keep_short_filter_marks_straight(self):
        self.w.show_page("tasks")
        page = self.w.tasks_page
        for mode in ("light", "dark"):
            self.w.set_theme_mode(mode)
            self.tick()
            empty = page.empty_state
            with self.subTest(mode=mode, surface="empty-list"):
                self.assertTrue(empty.isVisibleTo(page))
                shot = self.w.grab().toImage()
                pos = empty.mapTo(self.w, QPoint())
                outside = self.px(shot, pos.x() - 3, pos.y() + 40)
                inside = self.px(shot, pos.x() + 8, pos.y() + 40)
                self.assertLessEqual(self.delta(outside, inside), 2)
                self.assertLess(empty._icon_label.width(), 60)
                self.assertGreaterEqual(empty._icon_label.width(), 36)
            with self.subTest(mode=mode, surface="filter-mark"):
                selected = page.scope_all_btn
                self.assertTrue(selected.isChecked())
                image = selected.grab().toImage()
                for x in (2, selected.width() - 3):
                    mark = self.px(image, x, selected.height() - 1)
                    self.assertGreaterEqual(tokens.contrast_ratio(mark, theme.manager().tokens.workspace_panel), 3)

    def test_normal_hover_selected_focus_and_disabled_pairs_survive_light_dark_and_forced_colors(self):
        for t in (tokens.DARK_TOKENS, tokens.LIGHT_TOKENS):
            for bg in (*t.workspace_stops, t.workspace_panel, t.workspace_inset, t.control_hover):
                for fg in (t.text_strong, t.text, t.text_muted, t.text_faint, t.ok, t.warn, t.err, t.link):
                    self.assertGreaterEqual(tokens.contrast_ratio(fg, bg), 4.5)
                self.assertGreaterEqual(tokens.contrast_ratio(t.focus_ring, bg), 3)
                self.assertGreaterEqual(tokens.contrast_ratio(t.scroll_thumb, bg), 3)
                self.assertGreaterEqual(tokens.contrast_ratio(t.scroll_thumb_hover, bg), 3)
            self.assertGreaterEqual(tokens.contrast_ratio(t.text_strong, t.control_hover), 4.5)
            self.assertGreaterEqual(tokens.contrast_ratio(t.selection_text, t.active), 4.5)
            self.assertGreaterEqual(tokens.contrast_ratio(t.disabled_text, t.surface), 3)
        cols = dict(window="#000000", text="#ffffff", control="#171717", control_text="#eeeeee",
                    highlight="#ffff00", highlight_text="#000000", disabled="#a0a0a0", link="#00ffff")
        with patch.object(theme, "_windows_contrast_colors", return_value=cols):
            self.w.set_theme_mode("system")
            self.tick()
            image = self.w.grab().toImage()
            rail = self.w.sidebar
            # A native scrollbar can occupy the window's right edge at larger font sizes.
            viewport = self.w.home_page._reference_scroll.viewport()
            canvas_edge = viewport.mapTo(self.w, QPoint(viewport.width()-3, viewport.height()-38))
            for x, y in ((2,2), (3,680), (12,680), (rail.width()-3,680), (rail.width()+3,680),
                         (canvas_edge.x(), canvas_edge.y())):
                self.assertEqual(self.px(image, x, y), cols["window"])
            self.assertEqual(self.fill(self.w.home_page.findChild(QFrame, "Card"), image), cols["window"])
            self.assertEqual(theme.manager().tokens.selection_text, cols["highlight_text"])

    def test_light_gradient_has_a_visible_span_and_system_repaints_without_reopening(self):
        manager = theme.manager()
        self.w.show_page("settings")
        self.w.settings_page.show_category("appearance")
        with patch.object(theme, "detect_system_theme", return_value="light") as scheme:
            self.w.settings_page.theme_buttons["system"].click()
            self.tick()
            light = self.w.grab().toImage()
            self.assertEqual(manager.resolved, "light")
            self.assertGreaterEqual(self.delta(self.px(light, 3, 3), self.px(light, 1363, 765)), 22)
            for expected in ("dark", "light"):
                scheme.return_value = expected
                manager._on_system_changed()
                self.tick()
                self.assertEqual(manager.mode, "system")
                self.assertEqual(manager.resolved, expected)
                self.assertEqual(self.app.palette().window().color().name(), manager.tokens.bg.lower())
                self.assertLessEqual(self.delta(self.px(self.w.grab().toImage(), 3, 3), manager.tokens.workspace_stops[0]), 1)

    def test_security_nested_scroll_areas_never_repaint_the_legacy_window_color(self):
        self.w.show_page("security")
        page = self.w.security_page
        for mode in ("dark", "light"):
            self.w.set_theme_mode(mode)
            for index in range(page.tabs.count()):
                page.tabs.setCurrentIndex(index)
                self.tick()
                image = self.w.grab().toImage()
                legacy = theme.manager().tokens.bg.lower()
                # Sample throughout the actual tab, not just the outer workspace margins.
                origin = page.tabs.mapTo(self.w, QPoint())
                colors = [self.px(image, x, y) for x in range(origin.x()+4, origin.x()+page.tabs.width()-4, 11)
                          for y in range(origin.y()+4, origin.y()+page.tabs.height()-4, 11)]
                self.assertLess(colors.count(legacy), len(colors) * 0.01, (mode, index))

    def test_large_type_labels_reflow_and_path_values_stay_selectable(self):
        manager = theme.manager()
        old = manager.typography_spec()
        self.addCleanup(manager.set_typography, old[0], old[2], old[4], self.app,
                        ui_font_style=old[1], mono_font_style=old[3])
        self.w.resize(800, 540)
        self.w.show_page("settings")
        page = self.w.settings_page
        for lang in (LANG_RU, LANG_EN):
            i18n.set_language(lang)
            for size in (13, 18):
                manager.set_typography("", "", size, self.app)
                page.show_category("components")
                self.tick()
                if page.category_nav.isVisible():
                    for button in page.category_buttons.values():
                        self.assertGreaterEqual(button.width(), button.sizeHint().width(), button.text())
                else:
                    self.assertTrue(page.category_combo.isVisible())
                    self.assertEqual(page.category_combo.currentData(), page.current_category)
                if size == 18:
                    self.assertTrue(page.category_combo.isVisible())
                    page.show_category("dynamic_island")
                    self.tick()
                    self.assertFalse(page._reference_scroll.isAncestorOf(page.category_combo))
                    self.assertFalse(hasattr(page, "island_idle_mode_combo"))
                    for combo in (page.island_monitor_combo, page.island_position_combo,
                                  page.island_display_combo, page.island_expand_combo):
                        self.assertGreaterEqual(combo.width(), min(combo.sizeHint().width(), combo.maximumWidth()))
                self.assertTrue(page._cf_val.wordWrap())
                self.assertTrue(page._cf_val.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse)
                self.assertEqual(page._reference_scroll.horizontalScrollBar().maximum(), 0)
        self.w.show_page("connections")
        self.tick()
        for _, label, *_rest in self.w.connections_page.provider_rows.values():
            self.assertTrue(label.wordWrap())
            self.assertGreaterEqual(label.height(), label.heightForWidth(label.width()) - 1)

    def test_wrapped_inspector_actions_are_reachable_in_short_tabs(self):
        from PyQt6.QtWidgets import QScrollArea

        gateway, workspaces = self.w.gateway_page, self.w.workspaces_page
        cases = (
            (gateway, (gateway.client_access_btn, gateway.rediscover_tools_btn, gateway.schema_toggle_btn)),
            (workspaces, (workspaces.ws_add_server_btn, workspaces.ws_tpl_server_btn, workspaces.ws_link_server_btn)),
        )
        for page, buttons in cases:
            # Render the actual tab body in isolation: no network, task or workspace activation.
            area = page.detail_tabs.widget(1)
            self.assertIsInstance(area, QScrollArea)
            area.setParent(self.w)
            area.setGeometry(0, 0, 360, 155)
            area.show()
            self.tick()
            self.assertEqual(area.horizontalScrollBar().maximum(), 0)
            for button in buttons:
                area.ensureWidgetVisible(button, 0, 4)
                self.tick()
                self.assertGreaterEqual(button.width(), button.sizeHint().width(), button.text())
                bounds = QRect(button.mapTo(area.viewport(), QPoint()), button.size())
                self.assertTrue(area.viewport().rect().contains(bounds), (button.text(), bounds))

    def test_catalog_permission_list_scrolls_without_moving_the_selection_title(self):
        self.w.resize(800, 540)
        self.w.show_page("extensions")
        page = self.w.extensions_page
        page.collection_tabs.setCurrentIndex(1)
        self.tick()
        table = page.catalog_table
        if not table.rowCount():
            table.setRowCount(1)
        summary = page.catalog_summary
        summary.set_reference_fields(lambda _row: [("Capabilities", "permission, " * 24)] * 5)
        table.selectRow(0)
        self.tick()
        area = page.catalog_overview
        self.assertTrue(area.isVisible())
        self.assertEqual(area.horizontalScrollBar().maximum(), 0)
        self.assertGreater(area.verticalScrollBar().maximum(), 0)
        before = summary.title.mapTo(self.w, QPoint())
        area.verticalScrollBar().setValue(area.verticalScrollBar().maximum())
        self.tick()
        self.assertEqual(summary.title.mapTo(self.w, QPoint()), before)
        value = summary.value_rows[-1][-1]
        self.assertGreaterEqual(value.height(), value.heightForWidth(value.width()) - 1)
        bottom = value.mapTo(area.viewport(), value.rect().bottomRight()).y()
        self.assertTrue(0 <= bottom < area.viewport().height(), bottom)
        page.collection_tabs.setCurrentIndex(0)
        self.assertFalse(area.isVisible())

    def test_extension_cards_use_shared_hover_and_selected_states_without_invoking_the_action(self):
        section = ExtensionUiRenderer(extension_name="Demo")
        section.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        section.render_tree({"children":[{"type":"list", "variant":"cards", "items":[
            {"title":"Inspect", "action_id":"inspect"}, {"title":"Selected", "selected":True, "action_id":"open"}]}]})
        section.resize(400, 200)
        section.show()
        self.addCleanup(section.close)
        calls = []
        section.action_triggered.connect(lambda *args: calls.append(args))
        first, active = section.findChildren(QFrame, "ExtUiCardRow")
        for mode in ("dark", "light"):
            self.w.set_theme_mode(mode)
            theme.apply_to_widget(section)
            t = theme.manager().tokens
            for hot, want in ((False, t.workspace_panel), (True, t.control_hover)):
                # Set Qt's actual hover state without moving the user's mouse.
                first.setAttribute(Qt.WidgetAttribute.WA_UnderMouse, hot)
                self.tick()
                image = first.grab().toImage()
                self.assertEqual(self.px(image, first.width()-12, first.height()//2), want.lower())
            image = active.grab().toImage()
            self.assertEqual(self.px(image, active.width()-12, active.height()//2), t.active.lower())
        self.assertEqual(calls, [])
