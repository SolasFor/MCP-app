"""Regression: a slow extension must never hold the Qt navigation or modal event loop."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QEvent, QTimer
from PyQt6.QtWidgets import QApplication, QLabel

from app.config import Settings
from app.ui.components.extension_ui_renderer import ExtensionDeclarativeDialog
from app.ui.pages.settings_page import SettingsPage
from app.ui.pages.tasks_page import TasksPage


def _tree(message: str) -> dict:
    return {"children": [{"type": "notice", "message": message}]}


class ExtensionPaneResponsivenessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.entered = threading.Event()
        self.release = threading.Event()
        self.calls = []
        self.args = []
        self.spec = SimpleNamespace(
            extension_id="fixture", extension_name="Fixture", id="options", page_id="options",
            title="Options", title_en="", title_ru="", description="", icon="settings",
            meta={"inline_render": True},
        )
        self.specs = [self.spec]
        self.key = "ext:fixture:options"
        self.manager = SimpleNamespace(
            contributions=SimpleNamespace(for_slot=lambda *_: self.specs),
            render_ui_page=self.slow,
            describe_extension_status=self.slow,
            invoke_ui_action=self.slow,
        )
        self.addCleanup(self.release.set)

    def slow(self, *args, **kwargs):
        self.args.append((args, kwargs))
        self.calls.append(threading.current_thread())
        self.entered.set()
        self.release.wait(1.5)  # also bounds a failing test on the old synchronous implementation
        return {**_tree("LOADED"), "summary": "LOADED"}

    def pump(self, predicate):
        deadline = time.monotonic() + 3
        while not predicate() and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.003)
        self.assertTrue(predicate())

    def check_responsive(self):
        ticks = []
        QTimer.singleShot(0, lambda: ticks.append(True))
        self.pump(lambda: self.entered.is_set() and ticks)
        self.assertIsNot(self.calls[0], threading.current_thread())
        self.assertEqual(len(self.calls), 1)

    def settings(self):
        with (
            patch("app.ui.pages.settings_page.autostart.is_enabled", return_value=False),
            patch.object(SettingsPage, "_refresh_agent_adapters_summary"),
        ):
            page = SettingsPage(Settings(), None, False, config_root=self.root)
            page.sync_extension_integrations(self.manager)
        self.addCleanup(page.close)
        self.addCleanup(page.shutdown)
        page.show()
        self.app.processEvents()
        return page

    def loaded(self, owner):
        return any(w.text() == "LOADED" and w.isVisible() for w in owner.findChildren(QLabel))

    def test_settings_button_and_legacy_summary_are_nonblocking(self):
        for inline in (True, False):
            with self.subTest(inline=inline):
                self.release.clear()
                self.entered.clear()
                self.calls.clear()
                self.spec.meta["inline_render"] = inline
                page = self.settings()
                self.assertFalse(self.calls)
                page.category_buttons[self.key].click()
                self.check_responsive()
                self.release.set()
                self.pump(lambda p=page: self.loaded(p))
                page.hide()

    def test_navigation_and_unmount_discard_delayed_reply_without_new_dispatch(self):
        page = self.settings()
        page.show_category(self.key)
        self.check_responsive()
        for _ in range(10):
            page.show_category("general")
            page.show_category(self.key)
        self.assertEqual(len(self.calls), 1)
        self.specs.clear()
        page.sync_extension_integrations(self.manager)
        self.assertEqual(page.current_category, "general")
        self.app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.release.set()
        self.drain()
        self.assertFalse(self.loaded(page))
        self.assertEqual(len(self.calls), 1)

    def drain(self):
        from PyQt6.QtCore import QThreadPool
        self.pump(lambda: QThreadPool.globalInstance().activeThreadCount() == 0)
        self.app.processEvents()

    def test_settings_duplicate_action_and_late_navigation_ignored(self):
        self.manager.render_ui_page = lambda *a, **k: _tree("LOADED")
        page = self.settings()
        page.show_category(self.key)
        self.pump(lambda p=page: self.loaded(p))
        self.manager.invoke_ui_action = lambda *a, **k: {**self.slow(*a, **k), "navigate_page": "late"}
        navigations = []
        page.open_extension_page_requested.connect(navigations.append)
        renderer = page.categories[self.key][1]._ext_renderer
        for _ in range(2):
            renderer.action_triggered.emit("send", {"f": "v"}, False)
        self.check_responsive()
        self.assertFalse(self.args[0][1]["confirmed"])
        page.show_category("general")
        self.release.set()
        self.drain()
        self.assertFalse(navigations)
        self.assertEqual(len(self.calls), 1)

    def test_task_page_is_lazy_and_does_not_wait_for_the_plugin(self):
        with patch("app.ui.pages.tasks_page.user_data_dir", return_value=self.root):
            page = TasksPage()
        self.addCleanup(page.close)
        self.addCleanup(page.shutdown)
        page.show()
        page.sync_extension_integrations(self.manager)
        self.app.processEvents()
        self.assertFalse(self.calls)
        page.collection_tabs.setCurrentIndex(1)
        self.check_responsive()
        self.release.set()
        self.pump(lambda p=page: self.loaded(p))

    def test_dialog_close_drops_late_result_and_preserves_confirmation_flag(self):
        dlg = ExtensionDeclarativeDialog(_tree("Config"), action_invoker=self.slow)
        self.addCleanup(dlg.close)
        dlg.show()
        self.app.processEvents()
        for _ in range(2):
            dlg.renderer.action_triggered.emit("save", {"v": 1}, False)
        self.check_responsive()
        self.assertEqual(self.args[0][0], ("save", {"v": 1}, False))
        dlg.reject()
        self.release.set()
        self.drain()
        self.assertIsNone(dlg.last_result)
        self.assertEqual(len(self.calls), 1)

    def test_explicit_action_supersedes_passive_read_once_unless_hidden(self):
        for leave in (False, True):
            with self.subTest(leave=leave):
                self.calls.clear()
                self.entered.clear()
                self.release.clear()
                self.manager.render_ui_page = lambda *a, **k: _tree("LOADED")
                page = self.settings()
                page.show_category(self.key)
                self.pump(lambda p=page: self.loaded(p))
                renderer = page.categories[self.key][1]._ext_renderer
                self.manager.render_ui_page = self.slow
                actions = []
                self.manager.invoke_ui_action = lambda *a, bucket=actions, **k: bucket.append((a, k)) or {"ok": True}
                renderer.refresh()
                self.check_responsive()
                for _ in range(2):
                    renderer.action_triggered.emit("apply", {"selection": 1}, True)
                self.assertFalse(renderer.isEnabled())
                self.assertFalse(actions)
                if leave:
                    page.show_category("general")
                self.release.set()
                if not leave:
                    self.pump(lambda bucket=actions: bool(bucket))
                self.drain()
                self.assertEqual(len(actions), 0 if leave else 1)
                if not leave:
                    self.assertTrue(actions[0][1]["confirmed"])
                    self.assertTrue(renderer.isEnabled())
                page.hide()

    def test_workspace_context_replaced_while_busy_never_replays_the_old_action(self):
        from app.ui.components.extension_ui_renderer import EmbeddedExtensionPane

        replies = []
        def render(*args, **kwargs):
            wid = kwargs["params"]["workspace_id"]
            self.slow(*args, **kwargs)
            replies.append(wid)
            return _tree(wid)

        self.manager.render_ui_page = render
        pane = EmbeddedExtensionPane(self.manager, self.spec, parent=None)
        self.addCleanup(pane.close)
        self.addCleanup(pane.shutdown)
        pane.set_workspace({"workspace_id": "first"})
        self.assertFalse(self.calls)
        pane.show()
        self.check_responsive()
        for _ in range(10):
            pane.set_workspace({"workspace_id": "second"})
        self.assertEqual(len(self.calls), 1)
        self.release.set()
        self.pump(lambda: any(label.text() == "second" for label in pane.findChildren(QLabel)))
        self.assertEqual(replies, ["first", "second"])
        self.assertNotIn("first", [label.text() for label in pane.findChildren(QLabel)])

    def test_changed_locale_drops_read_and_reloads_before_paint(self):
        from app.ui.i18n import i18n

        old = i18n.language
        self.addCleanup(i18n.set_language, old)
        page = self.settings()
        def render(*args, **kwargs):
            self.slow(*args, **kwargs)
            return _tree("shown-" + kwargs["locale"])

        self.manager.render_ui_page = render
        page.show_category(self.key)
        self.check_responsive()
        next_lang = "en" if old == "ru" else "ru"
        i18n.set_language(next_lang)
        self.release.set()
        owner = page.categories[self.key][1]._ext_renderer
        self.pump(lambda: any(label.text() == "shown-" + next_lang for label in owner.findChildren(QLabel)))
        self.assertNotIn("shown-" + old, [label.text() for label in owner.findChildren(QLabel)])
        self.assertEqual(len(self.calls), 2)

    def test_successful_clear_drafts_resets_even_an_identical_form(self):
        from PyQt6.QtWidgets import QLineEdit, QPushButton

        tree = {"children": [{
            "type": "form", "id": "demo", "action_id": "save", "submit_label": "Apply",
            "fields": [{"type": "field", "id": "value", "field_type": "text", "value": ""}],
        }]}
        calls = []
        self.manager.render_ui_page = lambda *a, **k: calls.append("read") or tree
        self.manager.invoke_ui_action = lambda *a, **k: calls.append("action") or {
            "ok": True, "clear_drafts": True, "refresh": True,
        }
        page = self.settings()
        page.show_category(self.key)
        pane = page.categories[self.key][1]._ext_renderer
        self.pump(lambda: pane.findChild(QLineEdit) is not None)
        pane.findChild(QLineEdit).setText("synthetic draft")
        next(b for b in pane.findChildren(QPushButton) if b.text() == "Apply").click()
        self.pump(lambda: len(calls) == 3 and not pane._requests.busy and any(
            f.isVisible() for f in pane.findChildren(QLineEdit)
        ))
        self.assertEqual(calls, ["read", "action", "read"])
        self.assertEqual([f.text() for f in pane.findChildren(QLineEdit) if f.isVisible()], [""])

    def test_host_unmount_rejects_modal_before_late_navigation_or_copy(self):
        from PyQt6.QtWidgets import QWidget
        from app.ui.pages.extension_host_page import ExtensionHostPage

        window = QWidget()
        self.addCleanup(window.close)
        self.manager.invoke_ui_action = lambda *a, **k: {
            **self.slow(*a, **k), "navigate_page": "late", "copy_text": "placeholder",
        }
        host = ExtensionHostPage(
            ext_id="fixture", ext_name="Fixture", page_spec={"id": "hub"}, manager=self.manager, parent=window,
        )
        host._loaded_once = True
        window.show()
        self.app.processEvents()
        navigations = []
        host.navigate_page_requested.connect(navigations.append)
        closed = []

        def exercise():
            dlg = window.findChild(ExtensionDeclarativeDialog)
            if dlg is None:
                return
            # Safety exit for a broken implementation that leaves the dialog open.
            QTimer.singleShot(1200, dlg.reject)
            dlg.renderer.action_triggered.emit("apply", {}, False)
            self.entered.wait(0.75)
            host.shutdown()
            host.hide()
            closed.append(not dlg.isVisible())
            self.release.set()

        with (
            patch("app.ui.components.extension_ui_renderer.copy_text_to_clipboard") as copy,
            patch.object(host, "refresh_now") as refresh,
        ):
            QTimer.singleShot(0, exercise)
            host._on_action_ok(host._generation, {"dialog": _tree("Options")})
            self.drain()
            self.assertTrue(self.entered.is_set())
            self.assertEqual(closed, [True])
            self.assertFalse(navigations)
            copy.assert_not_called()
            refresh.assert_not_called()

    def test_host_reopen_discards_stale_navigation_and_copy_then_renders_fresh(self):
        from app.ui.pages.extension_host_page import ExtensionHostPage

        self.manager.invoke_ui_action = lambda *a, **k: {
            **self.slow(*a, **k), "navigate_page": "late", "copy_text": "placeholder",
        }
        self.manager.render_ui_page = lambda *a, **k: _tree("LOADED")
        host = ExtensionHostPage(ext_id="fixture", ext_name="Fixture", page_spec={"id": "hub"}, manager=self.manager)
        self.addCleanup(host.close)
        self.addCleanup(host.shutdown)
        host._loaded_once = True
        host.show()
        self.app.processEvents()
        navigations = []
        host.navigate_page_requested.connect(navigations.append)
        with patch("app.ui.pages.extension_host_page.copy_text_to_clipboard") as copy:
            host._on_action_triggered("apply", {}, False)
            self.pump(self.entered.is_set)
            host.hide()
            self.app.processEvents()
            host.show()
            self.app.processEvents()
            self.release.set()
            self.pump(lambda: not host._workers)
            self.assertFalse(navigations)
            copy.assert_not_called()
            self.pump(lambda: self.loaded(host))
            self.assertTrue(host.refresh_btn.isEnabled())
