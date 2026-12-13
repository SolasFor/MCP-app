"""First-frame geometry, queue and timer regressions for both notification surfaces."""
from __future__ import annotations

import os
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QEvent, QObject, QPoint, QPointF, QRect, Qt
from PyQt6.QtGui import QEnterEvent
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QLabel, QLineEdit, QWidget

from app.config import Settings
from app.core.service_manager import Overall
from app.ui import theme
from app.ui.components.toast import SilentNotificationPopup, ToastManager
from app.ui.tray import TrayIcon


def _hover(card: QWidget) -> None:
    point = QPointF(4, 4)
    card.enterEvent(QEnterEvent(point, point, point))


def _leave(card: QWidget) -> None:
    card.leaveEvent(QEvent(QEvent.Type.Leave))


class _GeometryTrace(QObject):
    def __init__(self, popup: QWidget) -> None:
        super().__init__(popup)
        self.frames: list[QRect] = []
        popup.installEventFilter(self)

    def eventFilter(self, obj, event):  # noqa: N802
        if event.type() in (QEvent.Type.Resize, QEvent.Type.Move):
            self.frames.append(obj.geometry())
        return False


class NotificationLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self.host = QWidget()
        self.host.resize(800, 540)
        self.input = QLineEdit(self.host)
        self.host.show()
        self.input.setFocus()
        self.app.processEvents()
        self.manager = ToastManager(self.host)

    def tearDown(self) -> None:
        self.manager.shutdown()
        self.host.close()
        self.host.deleteLater()
        self.app.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def assert_readable(self, card: QWidget) -> None:
        for label in card.findChildren(QLabel):
            if label.objectName() not in {"ToastTitle", "ToastDesc"} or label.isHidden():
                continue
            self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText)
            self.assertGreaterEqual(label.height(), label.sizeHint().height())
            self.assertTrue(card.rect().contains(label.geometry()))
            for line in label.text().splitlines():
                self.assertLessEqual(label.fontMetrics().horizontalAdvance(line), label.width() + 1)

    def assert_stable_stack(self) -> None:
        items = self.manager.active_toasts()
        stack = self.manager._container
        first = [stack.geometry(), *(item.geometry() for item in items)]
        self.app.processEvents()
        self.assertEqual(first, [stack.geometry(), *(item.geometry() for item in items)])
        self.assertTrue(self.host.rect().contains(stack.geometry()))
        for item in items:
            self.assertTrue(stack.rect().contains(item.geometry()))
            self.assertGreaterEqual(item.height(), item.sizeHint().height())
            self.assert_readable(item)
        for a, b in zip(items, items[1:], strict=False):
            self.assertLess(a.geometry().bottom(), b.y())

    def test_first_frame_queue_burst_eviction_resize_and_reopen(self) -> None:
        self.manager.show_toast("Working", "progress", toast_id="live")
        self.app.processEvents()
        self.manager.show_toast("Готово\n" + "Завершена проверка задания. " * 8, toast_id="done")
        self.assert_stable_stack()
        for index in range(6):
            self.manager.show_toast("Task\n" + "W" * 225, toast_id=f"task{index}")
            self.assert_stable_stack()
        self.assertEqual([t.toast_id for t in self.manager.active_toasts()], ["live", "task4", "task5"])
        self.host.resize(320, 420)
        self.manager.reposition()
        self.assert_stable_stack()
        self.manager.dismiss_toast("task4")
        self.manager.show_toast("More", toast_id="task4")
        self.app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assert_stable_stack()
        self.assertTrue(self.input.hasFocus())

    def test_no_stuck_or_reanimated_card_after_hover_at_expiry(self) -> None:
        for motion in (False, True):
            with self.subTest(motion=motion), patch.object(theme, "animations_enabled", return_value=motion):
                self.manager.show_toast("Live", "progress", toast_id="id")
                card = self.manager.active_toasts()[0]
                _hover(card)
                self.manager.update_toast("id", "Still live", "progress")
                self.assertFalse(card._tick_timer.isActive())
                _leave(card)
                self.assertEqual(card._tick_timer.isActive(), motion)
                self.manager.update_toast("id", "Done", "success", timeout_ms=2000)
                card._auto_timer.start(0)
                _hover(card)
                self.assertFalse(card.is_timer_active)
                _leave(card)
                self.assertTrue(card.is_timer_active)
                self.assertEqual(card._tick_timer.isActive(), motion)
                card._close_btn.click()
                _leave(card)
                self.assertFalse(card.is_timer_active or card._tick_timer.isActive())
                self.assertFalse(self.manager.active_toasts())

    def test_long_action_and_unicode_are_bounded_at_narrow_width(self) -> None:
        self.host.resize(320, 420)
        label = "Подробности слишком длинной операции. " * 4
        self.manager.show_toast(
            "Готово\n" + "Проверка ✨💬" * 20, action_label=label, on_action=lambda: None,
        )
        self.assert_stable_stack()
        card = self.manager.active_toasts()[0]
        self.assertNotIn("\ufffd", card._desc_lbl.text())
        self.assertLessEqual(card._action_btn.sizeHint().width(), card._action_btn.width())
        self.assertEqual(card._action_btn.accessibleName(), label)

    def test_desktop_negative_origin_and_first_resize_keep_bottom_anchor(self) -> None:
        popup = SilentNotificationPopup("MCP App", "Done")
        self.addCleanup(popup.dismiss)
        popup.show()
        self.app.processEvents()
        trace = _GeometryTrace(popup)
        anchor = popup.geometry().bottomRight()
        popup.update_notification("Alert", "W" * 200, variant="error", timeout_ms=2000)
        self.assertTrue(trace.frames)
        self.assertTrue(all(frame.bottomRight() == anchor for frame in trace.frames))
        area = QRect(-640, -210, 320, 380)
        popup._fit_area(area)
        self.assertTrue(area.contains(popup.geometry()))
        self.assertEqual(popup.geometry().bottom(), area.bottom() - 18)
        self.assertEqual(popup.geometry().right(), area.right() - 18)
        self.assert_readable(popup)

    def test_action_does_not_close_replacement_with_same_key(self) -> None:
        self.manager.show_toast(
            "Failed", "error", toast_id="job", action_label="Retry",
            on_action=lambda: self.manager.show_toast("Done", "success", toast_id="job"),
        )
        self.manager.active_toasts()[0]._action_btn.click()
        self.assertEqual([item.title_text for item in self.manager.active_toasts()], ["Done"])

    @patch("app.ui.tray.silent_popup_available", return_value=True)
    def test_silent_popup_updates_in_place_pauses_and_clears_owner(self, _available: Mock) -> None:
        tray = TrayIcon(Mock(overall=Overall.STOPPED, public_url="", is_active=False), Settings(), lambda: False)
        self.addCleanup(tray.deleteLater)
        tray.show_silent_notification("App", "Done")
        popup = tray._active_popup
        self.assertIsNotNone(popup)
        assert popup is not None
        self.addCleanup(lambda: tray._active_popup.dismiss() if tray._active_popup is not None else None)
        self.app.processEvents()
        anchor = popup.geometry().bottomRight()
        width = popup.width()
        _hover(popup)
        self.assertFalse(popup._timer.isActive())
        tray.show_silent_notification("Длинный заголовок " * 6, "<b>literal</b> " + "W" * 210)
        self.assertIs(tray._active_popup, popup)
        self.assertFalse(popup._timer.isActive())
        self.app.processEvents()
        self.assertEqual(popup.geometry().bottomRight(), anchor)
        self.assertEqual(popup.width(), width)
        self.assertTrue(popup.testAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating))
        self.assertTrue(popup.windowFlags() & Qt.WindowType.WindowDoesNotAcceptFocus)
        self.assert_readable(popup)
        _leave(popup)
        self.assertTrue(popup._timer.isActive())
        popup._timer.timeout.emit()
        self.assertIsNone(tray._active_popup)
        tray.show_silent_notification("Back", "Ready")
        new_popup = tray._active_popup
        self.app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertIsNotNone(new_popup)
        self.assertIs(tray._active_popup, new_popup)
        assert new_popup is not None
        new_popup.dismiss()
        self.assertIsNone(tray._active_popup)

    def test_changing_motion_does_not_change_the_deadline(self) -> None:
        with patch.object(theme, "animations_enabled", return_value=True) as motion:
            self.manager.show_toast("Working", "progress")
            self.manager.show_toast("Done", timeout_ms=2000)
            popup = SilentNotificationPopup("App", "Info")
            self.addCleanup(popup.dismiss)
            cards = [*self.manager.active_toasts(), popup]
            self.assertTrue(all(card._tick_timer.isActive() for card in cards))
            timers = [card._auto_timer.timerId() for card in cards]
            motion.return_value = False
            self.manager.apply_theme()
            popup.refresh_theme()
            self.assertTrue(all(not card._tick_timer.isActive() for card in cards))
            self.assertEqual([card._auto_timer.timerId() for card in cards], timers)
            _hover(cards[1])
            motion.return_value = True
            self.manager.apply_theme()
            popup.refresh_theme()
            self.assertTrue(cards[0]._tick_timer.isActive())
            self.assertFalse(cards[1]._tick_timer.isActive())
            self.assertTrue(popup._tick_timer.isActive())

    def test_parented_popup_is_bounded_even_on_a_narrow_secondary(self) -> None:
        popup = SilentNotificationPopup("App", "W" * 240, parent=self.host)
        popup.show()
        area = QRect(-320, -120, 320, 380)
        popup._fit_area(area)
        self.app.processEvents()
        self.assertTrue(area.contains(popup.geometry()))
        self.assert_readable(popup)

    def test_press_does_not_act_on_replacement(self) -> None:
        actions: list[str] = []
        for which in ("action", "close"):
            with self.subTest(button=which):
                actions.clear()
                self.manager.show_toast(
                    "First", toast_id="test", action_label="Details", on_action=lambda: actions.append("first"),
                )
                card = self.manager.active_toasts()[0]
                button = card._action_btn if which == "action" else card._close_btn
                QTest.mousePress(button, Qt.MouseButton.LeftButton)
                self.assertTrue(button.isDown())
                self.manager.show_toast(
                    "Next", toast_id="test", action_label="Details", on_action=lambda: actions.append("next"),
                )
                QTest.mouseMove(button, QPoint(5, 5))
                QTest.mouseRelease(button, Qt.MouseButton.LeftButton)
                self.assertEqual(actions, [])
                self.assertEqual(self.manager.active_toasts(), [card])
                QTest.mouseClick(card._close_btn, Qt.MouseButton.LeftButton)
                self.assertFalse(self.manager.active_toasts())
                self.assertTrue(self.input.hasFocus())
