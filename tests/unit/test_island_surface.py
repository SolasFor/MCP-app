"""Reference geometry, live dashboard and non-command side receipts, with synthetic data only."""
from dataclasses import replace
from functools import partial
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QRect, QRectF, QSize, Qt
from PyQt6.QtGui import QImage, QPainter
from PyQt6.QtWidgets import QApplication

from app.config import Settings
from app.ui import dynamic_island as island, theme
from app.ui.i18n import i18n, tr
from app.ui.tokens import DARK_TOKENS, LIGHT_TOKENS
from backend.activity_bus import ActivityEvent


class IslandSurfaceTests(unittest.TestCase):
    app: QApplication

    @classmethod
    def setUpClass(cls):
        app: object = QApplication.instance() or QApplication([])
        assert isinstance(app, QApplication)
        cls.app = app

    def setUp(self):
        self.addCleanup(i18n.set_language, i18n.language)
        i18n.set_language("en")
        self.w = w = island.DynamicIslandWindow()
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        self.addCleanup(w.close)
        self.screen = Mock()
        self.screen.availableGeometry.return_value = QRect(-1440, -200, 1440, 900)
        w.set_layout_preferences(screen=self.screen, position="top_center", margin_top=0, margin_x=12,
                                 expand_trigger="click", animations_enabled=False,
                                 style_mode="capsule", idle_mode="server_clients")
        self.idle()
        w.show()
        self.app.processEvents()

    def idle(self):
        self.w.update_presentation(underlying_state="idle", backend_running=False, current_event=None,
                                   active_count=0, active_index=0, has_real_confirm=False)

    def test_fresh_upgrade_and_save_use_one_surface_without_rewriting_on_read(self):
        face = dict(island_style="capsule", island_idle_mode="server_clients", island_idle_pinned=False,
                    island_neon_level="soft", island_density="compact")
        keep = dict(island_enabled=False, island_display_mode="active_only", island_expand_trigger="hover",
                    island_animations_enabled=False, island_hide_fullscreen=False, island_position="top_right",
                    island_monitor="Second display", island_margin_top=19, island_margin_x=31,
                    island_sound_mode="important", island_categories=["agents", "tasks"], language="en",
                    island_idle_widget_id="ext:example:summary", pinned_island_widgets=["ext:example:summary"],
                    pinned_extension_pages=["ext:example:overview"], favorite_quick_actions=["recent_tasks"])
        with tempfile.TemporaryDirectory() as tmp, patch.object(Settings, "path", return_value=Path(tmp) / "settings.json"):
            path = Settings.path()
            fresh = Settings.load()
            for obj in (Settings(), fresh):
                self.assertEqual({k: getattr(obj, k) for k in face}, face)
            for old in ({}, dict(island_style="notch", island_idle_mode="minimal", island_idle_pinned=True,
                                 island_neon_level="expressive", island_density="comfortable"),
                        dict(island_style="capsule", island_idle_mode="minimal", island_idle_pinned="false"),
                        dict(island_style="notch", island_idle_mode="extension_widget", island_neon_level="off"),
                        dict(island_style=None, island_idle_mode="last_result", island_idle_pinned=1)):
                with self.subTest(old=old):
                    raw = json.dumps({**keep, **old}, separators=(",", ":")).encode()
                    path.write_bytes(raw)
                    profile = Settings.load()
                    expected = {**keep, **face}
                    self.assertEqual({k: getattr(profile, k) for k in expected}, expected)
                    self.assertEqual(path.read_bytes(), raw)
                    # A stale caller can bypass sanitize() before saving.
                    for key, value in old.items():
                        setattr(profile, key, value)
                    profile.save()
                    once = path.read_bytes()
                    encoded = json.loads(once)
                    self.assertEqual({k: encoded[k] for k in expected}, expected)
                    Settings.load().save()
                    self.assertEqual(path.read_bytes(), once)

    def test_legacy_object_cannot_restore_a_handle_on_enable_or_screen_change(self):
        profile = Settings(island_enabled=False, island_hide_fullscreen=False, island_animations_enabled=False,
                           island_expand_trigger="hover", island_style="notch", island_idle_mode="minimal",
                           island_idle_pinned=True, island_density="comfortable", island_neon_level="expressive")
        ctrl = island.DynamicIslandController(settings=profile, admin_client_provider=lambda: None,
                                               backend_running_checker=lambda: False)
        self.addCleanup(ctrl.shutdown)
        w = ctrl.window
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        self.assertTrue(w.isHidden())
        self.assertEqual(ctrl.active_timer_count(), 0)
        profile.island_enabled = True
        with patch.object(ctrl, "resolve_target_screen", return_value=self.screen):
            for apply in (partial(ctrl.apply_settings, profile), ctrl._on_screens_changed):
                profile.island_style, profile.island_idle_mode, profile.island_idle_pinned = "notch", "minimal", True
                profile.island_density, profile.island_neon_level = "comfortable", "off"
                apply()
                ctrl._refresh_ui_now()
                self.app.processEvents()
                self.assertTrue(w.isVisible())
                self.assertEqual((w.style_mode, w.neon_level, w.density), ("capsule", "soft", "compact"))
                self.assertEqual(w._expand_trigger, "hover")
                self.assertFalse(w._animations_enabled)
                self.assertFalse(w._is_docked_notch())
                self.assertTrue(w.compact_divider.isVisible())
                self.assertEqual(w._current_body_size.height(), 36)
        menu = w.build_context_menu()
        actions = [item.text() for item in menu.actions()]
        for key in ("island.ctx.idle_mode_menu", "settings.island.style", "island.ctx.pin_idle"):
            self.assertNotIn(tr(key), actions)
        self.assertIn(w.journal_action, menu.actions())
        self.assertIn(w.open_app_action, menu.actions())
        w.set_expanded(True, animate=False)
        self.assertEqual(w._current_body_size, QSize(380, 184))
        profile.island_enabled = False
        ctrl.apply_settings(profile)
        self.assertTrue(w.isHidden())
        self.assertEqual(ctrl.active_timer_count(), 0)

    def test_real_pill_radius_both_materials_and_forced_colors(self):
        for tokens, color in ((DARK_TOKENS, "#08080A"), (LIGHT_TOKENS, "#F5F6F8")):
            with self.subTest(theme=tokens.name), patch.object(theme.manager(), "_tokens", tokens):
                self.assertEqual(island.island_palette().bg, color)
                image = QImage(430, 230, QImage.Format.Format_ARGB32_Premultiplied)
                image.fill(0)
                p = QPainter(image)
                try:
                    shape = island.paint_island_chrome(
                        p, body_rect=QRectF(20, 20, 380, 184), style="capsule", neon_level="soft",
                        underlying_state="idle", expanded=True, docked_top=False,
                    )
                finally:
                    p.end()
                self.assertFalse(shape.contains(QRectF(29, 29, 1, 1)))
                self.assertTrue(shape.contains(QRectF(34, 34, 1, 1)))
                self.assertEqual(image.pixelColor(20, 20).alpha(), 0)
                self.assertEqual(image.pixelColor(203, 51).lightness() > 128, tokens.name == "light")
            with patch.object(theme.manager(), "_tokens", replace(tokens, forced_colors=True)):
                self.assertEqual(island.island_palette().bg, tokens.bg)

    def test_live_face_without_extensions_does_not_mask_attention(self):
        w = self.w
        self.assertEqual(w._current_body_size.height(), 36)
        self.assertTrue(w.compact_prefix.isVisible())
        self.assertTrue(w.compact_divider.isVisible())
        self.assertLessEqual(abs(w.compact_divider.mapToGlobal(w.compact_divider.rect().center()).x() - w.geometry().center().x()), 1)
        self.assertEqual(w._current_body_size.width() % 2, 0)
        self.assertEqual(w.active_timer_count(), 0)
        w.set_expanded(True, animate=False)
        self.app.processEvents()
        self.assertTrue(w.idle_face.isVisible())
        self.assertEqual(w._current_body_size, QSize(380, 184))
        self.assertEqual(w.idle_heading.text(), tr("island.conn.stopped"))
        w.update_live_hub_panels(server_facets={"uptime": "02:31:10"})
        self.assertNotIn("02:31:10", w.idle_heading.text())
        w.update_presentation(underlying_state="idle", backend_running=True, current_event=None,
                              active_count=0, active_index=0, has_real_confirm=False)
        self.assertEqual(w.idle_heading.text(), "02:31:10")
        w.server_status_btn.click()
        self.assertTrue(w.sec_server_box.isVisible())
        w.server_status_btn.click()
        self.assertTrue(w.idle_log.isVisible())
        w.idle_log.click()
        self.assertTrue(w.timeline.isVisible())
        w.set_hub_section("now")
        w.update_live_hub_panels(approval_requests=None)
        self.assertFalse(w.idle_face.isVisible())
        self.assertTrue(w.approval_queue.status.isVisible())

    @patch("app.ui.dynamic_island.theme.animations_enabled", return_value=True)
    def test_reveal_is_not_an_empty_shell_and_has_no_early_actions(self, _):
        w = self.w
        w._animations_enabled = True
        w.set_expanded(True)
        w._anim.setCurrentTime(78)
        self.assertTrue(w.expanded_host.isHidden())
        self.assertFalse(w.server_status_btn.isEnabled())
        im = w.grab().toImage()
        # At intermediate height, real light glyphs are present inside the dark surface.
        middle = im.rect().adjusted(im.width() // 5, 15, -im.width() // 5, -15)
        self.assertGreater(sum(im.pixelColor(x, y).lightness() > 144 for y in range(middle.top(), middle.bottom(), 2)
                               for x in range(middle.left(), middle.right(), 2)), 12)
        w._anim.setCurrentTime(w._anim.duration())
        self.assertTrue(w.server_status_btn.isEnabled())
        self.assertTrue(w.idle_face.isVisible())

    def test_real_session_pages_drive_the_track_and_reduced_motion(self):
        w = self.w
        rows = [dict(session_key=str(n), session_id=str(n), title=str(n), status="ready") for n in range(4)]
        w.update_live_hub_panels(agent_sessions=rows, agent_provider_available=True, approval_requests=[])
        w.set_expanded(True, animate=False)
        self.assertEqual(w._page_position(), (0, 2))
        w.agent_next_btn.click()
        self.assertEqual(w._page_position(), (1, 2))
        w.update_live_hub_panels(agent_sessions=rows[:1], agent_provider_available=True)
        self.assertEqual(w._page_position(), (0, 1))
        self.assertEqual(w.active_timer_count(), 0)

    @patch("app.ui.dynamic_island.theme.animations_enabled", return_value=True)
    def test_side_expiry_does_not_move_the_primary_or_leave_a_gap(self, _):
        w = self.w
        now = time.time()
        current = ActivityEvent(1, "a", "tasks", "background_task", "task_manager", "Work", updated_at=now-2)
        done = ActivityEvent(2, "b", "tasks", "completed", "task_manager", "Other",
                             detail="Task completed", updated_at=now-1)
        w._attention_index.sync([current], [done], {})
        for position in ("top_left", "top_right", "top_center"):
            w.set_layout_preferences(screen=self.screen, position=position, margin_top=0, margin_x=10,
                                     expand_trigger="hover", animations_enabled=False, style_mode="capsule")
            publish = partial(w.update_presentation, underlying_state=current.state, backend_running=True,
                              current_event=current, active_count=1, active_index=0, has_real_confirm=False,
                              recent_events=[done])
            publish()
            base = w.geometry()
            w._animations_enabled = True
            publish(secondary_event=done)
            main, extra = w._surface_rects()
            self.assertGreater(extra.width(), 0)
            self.assertTrue(self.screen.availableGeometry().contains(w.geometry()))
            self.assertLessEqual(abs(w.x() + main.center().x() - base.center().x()), 1)
            publish()
            self.assertEqual(w.geometry(), base)

    def test_finishing_a_does_not_advance_b_to_c(self):
        settings = Settings(island_enabled=True, island_display_mode="active_only",
                            island_animations_enabled=False, island_hide_fullscreen=False)
        ctrl = island.DynamicIslandController(settings=settings, admin_client_provider=lambda: None,
                                              backend_running_checker=lambda: False)
        self.addCleanup(ctrl.shutdown)
        w = ctrl.window
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        now = time.time()
        events = [ActivityEvent(i, key, "tasks", "background_task", "task_manager", key, updated_at=now-2)
                  for i, key in enumerate("ABC", 1)]
        for event in events:
            ctrl.ingest_event(event)
        ctrl._refresh_ui_now()
        ctrl.select_next_task()
        self.assertEqual(w.exp_title.text(), "B")
        ctrl.ingest_event(replace(events[0], seq=4, state="completed", detail="Task completed", updated_at=now-1))
        ctrl._refresh_ui_now()
        self.assertEqual(w.exp_title.text(), "B")
        self.assertEqual(w.switch_label.text(), "1/2")
        self.assertIn("Task #1", w.side_result.accessibleName())
        ctrl.select_next_task()
        self.assertEqual(w.exp_title.text(), "C")

    def test_side_result_is_trusted_short_and_does_not_replace_the_editor(self):
        settings = Settings(island_enabled=True, island_display_mode="active_only",
                            island_animations_enabled=False, island_hide_fullscreen=False, island_style="capsule")
        ctrl = island.DynamicIslandController(settings=settings, admin_client_provider=lambda: None,
                                               backend_running_checker=lambda: False)
        self.addCleanup(ctrl.shutdown)
        w = ctrl.window
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        w._target_screen = self.screen
        now = time.time()
        current = ActivityEvent(1, "current", "tasks", "background_task", "task_manager",
                                "Build", updated_at=now - 2)
        result = ActivityEvent(2, "other", "tasks", "completed", "task_manager", "PRIVATE",
                               detail="Task completed", result_preview="PRIVATE RESULT", updated_at=now - 1)
        ctrl.ingest_event(current)
        ctrl._refresh_ui_now()
        center = w.geometry().center().x()
        ctrl.ingest_event(result)
        ctrl._refresh_ui_now()
        self.assertIn("Task #", w.side_result.accessibleName())
        self.assertNotIn("PRIVATE", w.side_result.accessibleName())
        main, satellite = w._surface_rects()
        self.assertEqual(satellite.left() - main.right(), 12)
        self.assertLessEqual(abs(w.x() + main.center().x() - center), 1)
        self.assertTrue(self.screen.availableGeometry().contains(w.geometry()))
        w.set_expanded(True, animate=False)
        self.app.processEvents()
        self.assertTrue(w.expanded_host.rect().contains(w.side_result.geometry()))
        w.update_live_hub_panels(agent_sessions=[dict(session_id="editor", session_key="safe",
                                 source_kind="provider", agent_name="Test", title="Test", status="ready",
                                 can_send=True)], agent_provider_available=True)
        w.set_expanded(True, animate=False)
        w._agent_rows[0].title_btn.click()
        w.inline_prompt_input.setPlainText("LOCAL DRAFT")
        self.app.processEvents()
        self.assertTrue(w.side_result.isVisible())
        self.assertFalse(w.side_result.geometry().intersects(w.session_search.geometry()))
        viewport = w.body_scroll.viewport()
        assert viewport is not None
        box = w.inline_prompt_row
        position = box.mapToGlobal(box.rect().topLeft()) - viewport.mapToGlobal(viewport.rect().topLeft())
        self.assertTrue(viewport.rect().contains(box.rect().translated(position)))
        ctrl._clear_transient_event()
        self.assertFalse(w.side_result.isVisible())
        self.assertFalse(w.side_result.accessibleName())
        self.assertEqual(w._detail_key, "safe")
        self.assertEqual(w.inline_prompt_input.toPlainText(), "LOCAL DRAFT")
        for other in (replace(result, detail="Task cancelled"), replace(result, category="agents", source="codex"),
                      replace(result, updated_at=now-600)):
            ctrl.ingest_event(other)
            ctrl._refresh_ui_now()
            self.assertFalse(w.side_result.accessibleName())
        ctrl.ingest_event(replace(result, seq=3, updated_at=now))
        ctrl.ingest_event(replace(current, state="awaiting_confirmation"))
        ctrl._refresh_ui_now()
        self.assertFalse(w.side_result.accessibleName())
        self.assertEqual(w.inline_prompt_input.toPlainText(), "LOCAL DRAFT")
