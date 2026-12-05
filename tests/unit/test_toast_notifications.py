"""Unit tests for the centralized ToastManager and SilentNotificationPopup system."""
from __future__ import annotations

import os
import tempfile
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QEvent, QPointF, QTimer
from PyQt6.QtGui import QEnterEvent
from PyQt6.QtWidgets import QApplication, QLineEdit, QWidget

from app.core.redaction import SecretRedactor
from app.ui import theme
from app.ui.components.toast import (
    MAX_VISIBLE_TOASTS,
    SilentNotificationPopup,
    TOAST_ERROR,
    TOAST_INFO,
    TOAST_PROGRESS,
    TOAST_SUCCESS,
    TOAST_WARNING,
    ToastManager,
    normalize_toast_variant,
)
from app.ui.i18n import LANG_EN, LANG_RU, i18n


class ToastNotificationUnitTests(unittest.TestCase):
    _app: QApplication

    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self._orig_appdata = os.environ.get("APPDATA")
        os.environ["APPDATA"] = self._tmp.name
        i18n.set_language(LANG_RU)
        theme.manager().set_typography()
        theme.apply(self._app, theme.THEME_DARK)
        self.host = QWidget()
        self.host.resize(900, 620)
        self.mgr = ToastManager(self.host, timeout_ms=2500)

    def tearDown(self) -> None:
        self.mgr.shutdown()
        self.host.close()
        i18n.set_language(LANG_RU)
        theme.manager().set_typography()
        theme.apply(self._app, theme.THEME_DARK)
        if self._orig_appdata is None:
            os.environ.pop("APPDATA", None)
        else:
            os.environ["APPDATA"] = self._orig_appdata
        self._tmp.cleanup()

    def test_variants_queue_cap_deduplication_and_coalescing(self) -> None:
        self.assertEqual(normalize_toast_variant("ok"), TOAST_SUCCESS)
        self.assertEqual(normalize_toast_variant("warn"), TOAST_WARNING)
        self.assertEqual(normalize_toast_variant("err"), TOAST_ERROR)
        self.assertEqual(normalize_toast_variant("progress"), TOAST_PROGRESS)
        self.assertEqual(normalize_toast_variant("unknown"), TOAST_INFO)

        # Identical unkeyed message is deduplicated instead of stacked.
        id1 = self.mgr.show_toast("Saved configuration", "ok")
        id2 = self.mgr.show_toast("Saved configuration", "success")
        self.assertEqual(id1, id2)
        self.assertEqual(len(self.mgr.active_toasts()), 1)

        # Coalescing by toast_id updates in place (even across variant/progress changes).
        self.mgr.show_toast("Preparing...", "progress", toast_id="job_1", progress=25)
        self.assertEqual(len(self.mgr.active_toasts()), 2)
        self.mgr.update_toast("job_1", "Halfway", "progress", progress=55)
        self.mgr.update_toast("job_1", "Done", "success", timeout_ms=3000)
        self.assertEqual(len(self.mgr.active_toasts()), 2)
        job_item = next(t for t in self.mgr.active_toasts() if t.toast_id == "job_1")
        self.assertEqual(job_item.variant, TOAST_SUCCESS)
        self.assertTrue(job_item.is_timer_active)

        # Max visible queue cap (3), preferring keeping live progress toast over older dismissibles.
        self.mgr.clear_all()
        self.mgr.show_toast("Working", "progress", toast_id="live_job", progress=40)
        self.mgr.show_toast("Note 1", "info")
        self.mgr.show_toast("Note 2", "warning")
        self.mgr.show_toast("Note 3", "error")
        active = self.mgr.active_toasts()
        self.assertEqual(len(active), MAX_VISIBLE_TOASTS)
        self.assertTrue(any(t.toast_id == "live_job" for t in active))

    def test_hover_pauses_timer_and_manual_or_auto_close_cleanly_disposes(self) -> None:
        tid = self.mgr.show_toast("Timed alert", "info", toast_id="hover_test", timeout_ms=4000)
        item = next(t for t in self.mgr.active_toasts() if t.toast_id == tid)
        self.assertTrue(item.is_timer_active)

        ev_enter = QEnterEvent(QPointF(5, 5), QPointF(5, 5), QPointF(5, 5))
        item.enterEvent(ev_enter)
        self.assertTrue(item.is_hovered)
        self.assertFalse(item.is_timer_active)

        item.leaveEvent(QEvent(QEvent.Type.Leave))
        self.assertFalse(item.is_hovered)
        self.assertTrue(item.is_timer_active)

        # Auto-expire callback dismisses toast.
        item._handle_timeout()
        self._app.processEvents()
        self.assertEqual(len(self.mgr.active_toasts()), 0)

        # Manual close button click and action callback work without stealing focus.
        focus_edit = QLineEdit(self.host)
        self.host.show()
        focus_edit.setFocus()
        self._app.processEvents()
        actions: list[str] = []
        self.mgr.show_toast(
            "Actionable error",
            "error",
            toast_id="err_act",
            action_label="Details",
            on_action=lambda: actions.append("opened_logs"),
        )
        err_item = self.mgr.active_toasts()[0]
        self.assertFalse(err_item.hasFocus())
        err_item._action_btn.click()
        self._app.processEvents()
        self.assertEqual(actions, ["opened_logs"])
        self.assertEqual(len(self.mgr.active_toasts()), 0)

    def test_redaction_theme_language_resize_and_zero_timer_leaks(self) -> None:
        red = SecretRedactor()
        red.register("super-secret-token-999")
        mgr = ToastManager(self.host, redactor=red)
        try:
            mgr.show_toast("Failed with super-secret-token-999\ntraceback line 2", "error")
            item = mgr.active_toasts()[0]
            self.assertNotIn("super-secret-token-999", item.title_text)
            self.assertNotIn("super-secret-token-999", item.desc_text)

            for mode in (theme.THEME_LIGHT, theme.THEME_DARK):
                theme.apply(self._app, mode)
                mgr.apply_theme()
            i18n.set_language(LANG_EN)
            mgr.reposition()
            self.host.resize(800, 540)
            mgr.reposition()
            self.assertGreaterEqual(mgr._container.x(), 12)
            self.assertLessEqual(mgr._container.x() + mgr._container.width(), self.host.width())

            # Keep references to verify QTimers are stopped after shutdown.
            timers = item.findChildren(QTimer)
            mgr.shutdown()
            self._app.processEvents()
            self.assertEqual(mgr.active_toasts(), [])
            self.assertFalse(mgr._container.isVisible())
            for tm in timers:
                self.assertFalse(tm.isActive())

            popup = SilentNotificationPopup("Title", "Body", variant="error", timeout_ms=5000)
            self.assertTrue(popup._timer.isActive())
            popup.dismiss()
            self.assertFalse(popup._timer.isActive())
            self._app.processEvents()
        finally:
            mgr.shutdown()


if __name__ == "__main__":
    unittest.main()
