"""Exercise real Qt extension controls using only a fixture manager and declarative replies."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QComboBox, QLineEdit, QPushButton, QWidget

from app.ui.components.extension_ui_renderer import ExtensionDeclarativeDialog, ExtensionUiRenderer, SilentMessageBox
from app.ui.pages.extension_host_page import ExtensionHostPage


def choices(values):
    return [{"label": v, "value": v} for v in values]


def form_node(locale="en", long=False):
    fields = [
        {
            "type": "field",
            "id": "provider",
            "field_type": "select",
            "label": "Provider",
            "value": "Mock",
            "options": choices(["Mock", "Synthetic"]),
        },
        {
            "type": "field",
            "id": "project",
            "field_type": "select",
            "label": "Project",
            "value": "None",
            "options": choices(["None"]),
            "depends_on": "provider",
            "options_map": {"Mock": choices(["None"]), "Synthetic": choices(["Choose", "Local test", "Another"])},
        },
        {
            "type": "field",
            "id": "title",
            "field_type": "text",
            "label": "Name",
            "value": "",
            "max_length": 100,
            "col_span": 2,
        },
    ]
    if long:
        fields.extend(
            [
                {
                    "type": "field",
                    "id": f"limit_{n}",
                    "label": f"Limit {n}",
                    "field_type": "text",
                    "value": "Fixture " * 20,
                    "max_length": 250,
                }
                for n in range(12)
            ]
        )
    return {
        "type": "form",
        "id": "fixture",
        "action_id": "session_create",
        "flat": True,
        "columns": 2,
        "fields": fields,
        "submit_label": "Create" if locale == "en" else "Создать",
        "footer_hint": (
            "No prompt will be sent. Choose an approved project for a live session."
            if locale == "en"
            else "Задание не отправится. Для live нужен одобренный проект ACP."
        ),
    }


def dialog_spec(locale="en", large=False):
    return {
        "type": "dialog",
        "title": "New session" if locale == "en" else "Новая сессия",
        "width": 760 if large else 600,
        "children": [form_node(locale, large)],
    }


class MinimalManager:
    def __init__(self):
        self.calls = []

    def invoke_ui_action(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return {
            "ok": True,
            "tone": "accent",
            "message": "Start requested. No prompt sent.",
            "close_dialog": True,
            "refresh": True,
        }


class ExtensionControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.manager = MinimalManager()
        self.surface = QWidget()
        self.surface.resize(820, 670)
        self.surface.show()
        self.addCleanup(self.surface.close)

    def pump(self):
        self.app.processEvents()
        QTest.qWait(5)
        self.app.processEvents()

    def dialog(self, spec):
        dlg = ExtensionDeclarativeDialog(spec, action_invoker=self.manager.invoke_ui_action, parent=self.surface)
        dlg.show()
        self.addCleanup(dlg.close)
        self.pump()
        return dlg

    def test_dialog_uses_available_space_without_clipping_actions(self):
        for locale in ("en", "ru"):
            for long in (False, True):
                with self.subTest(locale=locale, long=long):
                    dlg = self.dialog(dialog_spec(locale, long))
                    bounds = dlg.content_bounds()
                    self.assertLessEqual(dlg.width(), bounds.width())
                    self.assertLessEqual(dlg.height(), bounds.height())
                    if long:
                        self.assertGreaterEqual(dlg.height(), min(510, bounds.height() - 8))
                    self.assertGreater(dlg._scroll.viewport().height(), 90)
                    self.assertEqual(dlg._scroll.horizontalScrollBar().maximum(), 0)
                    self.assertLessEqual(dlg._scroll.widget().width(), dlg._scroll.viewport().width())
                    buttons = [b for b in dlg.findChildren(QPushButton) if b.text() in ("Create", "Создать")]
                    self.assertEqual(len(buttons), 1)
                    dlg._scroll.ensureWidgetVisible(buttons[0])
                    self.pump()
                    self.assertTrue(buttons[0].isEnabled())
                    self.assertFalse(buttons[0].visibleRegion().isEmpty())
                    dlg.close()

    def test_options_follow_the_selected_provider_without_reusing_a_stale_target(self):
        dlg = self.dialog(dialog_spec())
        parent, child = dlg.findChildren(QComboBox)
        self.assertFalse(child.isEnabled())
        self.assertEqual(child.currentData(), "None")
        parent.setCurrentIndex(1)
        self.assertTrue(child.isEnabled())
        child.setCurrentIndex(2)
        self.assertEqual(child.currentData(), "Another")
        parent.setCurrentIndex(0)
        self.assertFalse(child.isEnabled())
        self.assertEqual(child.currentData(), "None")
        self.assertTrue(parent.accessibleName())
        self.assertTrue(child.accessibleName())
        self.assertFalse(self.manager.calls)

    def test_rejected_form_keeps_the_draft_and_close_delivers_the_real_receipt(self):
        dlg = self.dialog(dialog_spec())
        title = next(e for e in dlg.findChildren(QLineEdit) if e.isVisible())
        title.setText("Fixture draft")
        feedback = []
        dlg.copy_feedback.connect(lambda *args: feedback.append(args))
        dlg._on_action_reply({"ok": False, "tone": "err", "message": "Rejected by fixture", "refresh": False}, "")
        self.pump()
        self.assertEqual(title.text(), "Fixture draft")
        self.assertTrue(dlg.isVisible())
        dlg._on_action_reply(self.manager.invoke_ui_action(), "")
        self.pump()
        self.assertFalse(dlg.isVisible())
        self.assertTrue(any("Start requested" in str(x) and "accent" in x for x in feedback))

    def test_header_does_not_synthesize_confirmation_or_dispatch_busy_actions(self):
        page = ExtensionHostPage(ext_id="fixture", ext_name="Example", page_spec={"id": "hub"}, manager=self.manager)
        self.addCleanup(page.shutdown)
        page._apply_header_tree_chrome(
            {
                "header_actions": [
                    {
                        "id": "fixture",
                        "label": "Change",
                        "icon_only": True,
                        "confirm": {"title": "Review", "message": "Apply?"},
                    }
                ]
            }
        )
        button = page._dynamic_action_btns[0]
        with patch.object(page, "_start_worker") as start:
            with patch.object(
                SilentMessageBox, "question", return_value=SilentMessageBox.StandardButton.No
            ) as question:
                button.click()
                question.assert_called_once()
                start.assert_not_called()
            with patch.object(SilentMessageBox, "question", return_value=SilentMessageBox.StandardButton.Yes):
                button.click()
                start.assert_called_once()
                start.call_args.args[0]()
                self.assertTrue(self.manager.calls[-1][1]["confirmed"])
            page._busy = True
            page._on_action_triggered("fixture", {}, True)
            self.assertEqual(start.call_count, 1)
            self.assertEqual(button.accessibleName(), "Change")

    def test_declining_a_form_preserves_unsent_drafts(self):
        renderer = ExtensionUiRenderer(parent=self.surface)
        form = form_node()
        form["confirm"] = {"title": "Review", "message": "Apply?"}
        tree = {"type": "page", "children": [form]}
        renderer.render_tree(tree)
        renderer.show()
        self.pump()
        field = renderer.findChild(QLineEdit)
        field.setFocus()
        QTest.keyClicks(field, "draft")
        actions = []
        renderer.action_triggered.connect(lambda *args: actions.append(args))
        with patch.object(SilentMessageBox, "question", return_value=SilentMessageBox.StandardButton.No):
            next(x for x in renderer.findChildren(QPushButton) if x.text() == "Create").click()
        self.assertFalse(actions)
        renderer.render_tree(tree, preserve_drafts=True)
        self.pump()
        self.assertEqual(next(x for x in renderer.findChildren(QLineEdit) if x.isVisible()).text(), "draft")

    def test_workspace_dialog_rejects_replaced_binding_before_dispatch(self):
        from types import SimpleNamespace
        from app.ui.components.extension_ui_renderer import invoke_extension_action

        class LocalRequest:
            def submit(self, func, done, *, action):
                if not action:
                    raise AssertionError("An explicit action is required")
                done(func(), "")

        context = {"workspace_id": "one", "root_path": r"C:\fixture\one"}

        def submit(payload):
            invoke_extension_action(
                LocalRequest(),
                self.manager,
                SimpleNamespace(extension_id="acp_connector", page_id="acp_workspace_tab"),
                "approve_workspace_project",
                payload,
                True,
                context=context,
                timeout=1,
                status=lambda *_: None,
                navigate=lambda *_: None,
                refresh=lambda: None,
            )

        for key, value in (("workspace_id", "two"), ("root_path", r"C:\fixture\two")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                submit({**context, key: value})
        self.assertFalse(self.manager.calls)
        submit(context)
        self.assertEqual(self.manager.calls[0][0][-1], context)
        self.assertIs(self.manager.calls[0][1]["confirmed"], True)

    def test_workspace_confirmation_shows_the_full_path_and_defaults_to_no(self):
        from PyQt6.QtWidgets import QPlainTextEdit, QScrollArea

        renderer = ExtensionUiRenderer(parent=self.surface)
        pending = []
        renderer.action_triggered.connect(lambda *args: pending.append(args))
        folder = "C:\\fixture\\" + "A" * 145 + "\\target"
        record = []

        def decline(box):
            box.show()
            self.pump()
            scroller = box.findChild(QScrollArea)
            path = box.findChild(QPlainTextEdit)
            record.append(
                (
                    path.toPlainText(),
                    scroller.horizontalScrollBar().maximum(),
                    box.button(SilentMessageBox.StandardButton.No).isDefault(),
                    path.horizontalScrollBar().maximum(),
                    path.isReadOnly(),
                    path.isVisible(),
                )
            )
            box.reject()
            return box.result()

        with patch.object(SilentMessageBox, "exec", decline):
            renderer._dispatch_action(
                "approve_workspace_project",
                "Approve for ACP",
                {"workspace_id": "example", "root_path": folder},
                dangerous=True,
                confirm={"title": "ACP", "message": "Allow Plan only?\n" + folder},
            )
        self.assertFalse(pending)
        self.assertEqual(len(record), 1)
        self.assertIn(folder, record[0][0])
        self.assertEqual(record[0][1], 0)
        self.assertTrue(record[0][2])
        self.assertEqual(record[0][3:], (0, True, True))


if __name__ == "__main__":
    unittest.main()
