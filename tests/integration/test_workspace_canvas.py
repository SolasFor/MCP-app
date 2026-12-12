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
from PyQt6.QtGui import QColor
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
        for mode, expected in (("dark", "#232b34"), ("light", "#fbfcfd")):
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

    def test_normal_hover_selected_focus_and_disabled_pairs_survive_light_dark_and_forced_colors(self):
        for t, stops, panel in (
            (tokens.DARK_TOKENS, ("#1e2830", "#1a1f27", "#231f28"), "#232b34"),
            (tokens.LIGHT_TOKENS, ("#edf2f5", "#f4f4f6", "#f3eff4"), "#fbfcfd"),
        ):
            for bg in (*stops, panel):
                for fg in (t.text_strong, t.text_muted, t.text_faint):
                    self.assertGreaterEqual(tokens.contrast_ratio(fg, bg), 4.5)
                self.assertGreaterEqual(tokens.contrast_ratio(t.focus_ring, bg), 3)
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
