"""Comprehensive unit, security, and privacy tests for MCP Live Hub (LH-01..LH-09)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from urllib.error import HTTPError

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QPoint, QPointF, QRect, Qt
from PyQt6.QtGui import QGuiApplication, QImage, QMouseEvent, QWheelEvent
from PyQt6.QtWidgets import QApplication

from app.config import ISLAND_DENSITIES, ISLAND_IDLE_MODES, Settings
from app.core.redaction import SecretRedactor
from app.ui.activity_center_dialog import (
    ActivityCenterDialog,
    AgentHookSetupDialog,
    build_agent_hook_snippets,
    read_recent_task_store_items,
)
from app.ui.components.command_palette import CommandPaletteDialog, PaletteAction
from app.ui.dynamic_island import DynamicIslandController, HUB_SECTIONS
from app.ui.global_hotkey import GlobalHotkeyManager, parse_hotkey_spec
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from app.ui.live_hub_model import LiveHubStore
from app.ui.quick_ai_capture import QuickAiPromptDialog, capture_safe_screen_region
from backend.activity_bus import ActivityEvent, ActivityEventBus
from backend.extensions.models import ExtensionManifest, ExtensionSupportedActionSpec
from backend.extensions.ui_schema import UiSchemaError, validate_island_widget_payload
from backend.github_monitor import GitHubActionsMonitor
from backend.provider_telemetry import ProviderTelemetryService
from backend.tool_permissions import _emit_tool_activity_end, _emit_tool_activity_start


# A deliberately invalid, generated credential-shaped input for redaction and mock HTTP tests.
_SYNTHETIC_GITHUB_PAT = "ghp_" + "0" * 36


class _FakeHttpResponse:
    def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.status = status
        self._body = body
        self.headers = headers or {}

    def read(self, max_bytes: int = -1) -> bytes:
        return self._body if max_bytes < 0 else self._body[:max_bytes]

    def __enter__(self) -> "_FakeHttpResponse":
        return self

    def __exit__(self, *_args: object) -> None:
        return None


class LiveHubUnitAndSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def tearDown(self) -> None:
        i18n.set_language(LANG_RU)

    # ------------------------------------------------------------------ LH-01: Informative Idle & Tool Tagging
    def test_lh01_informative_idle_modes_pinning_and_no_meaningless_ready(self) -> None:
        i18n.set_language(LANG_RU)
        self.assertEqual(tr("island.state.idle"), "Нет активности")
        self.assertNotIn("готов", tr("island.state.idle").lower())
        i18n.set_language(LANG_EN)
        self.assertNotEqual(tr("island.state.idle").lower(), "mcp ready")
        i18n.set_language(LANG_RU)

        self.assertEqual(
            ISLAND_IDLE_MODES,
            ("minimal", "server_clients", "active_tasks", "last_result", "extension_widget"),
        )
        self.assertEqual(ISLAND_DENSITIES, ("compact", "comfortable"))

        settings = Settings(
            island_enabled=True,
            island_display_mode="always",
            island_animations_enabled=False,
            island_hide_fullscreen=False,
            island_idle_mode="minimal",
        )
        ctrl = DynamicIslandController(
            settings=settings,
            admin_client_provider=lambda: None,
            backend_running_checker=lambda: False,
        )
        try:
            iw = ctrl.window
            # 1. minimal: a single edge handle, zero idle timers
            self.assertTrue(iw.compact_label.isHidden())
            self.assertLessEqual(iw._current_body_size.width(), 165)
            self.assertEqual(ctrl.active_timer_count(), 0)

            # 2. server_clients when stopped vs running (never calls authorized clients "online")
            settings.island_idle_mode = "server_clients"
            ctrl.apply_settings(settings)
            self.assertFalse(iw.compact_label.isHidden())
            self.assertIn("остановлен", iw.compact_label.text().lower())

            ctrl.set_backend_state(running=True)
            ctrl.update_idle_metrics(authorized_clients=4, active_tasks=0)
            ctrl._refresh_ui_now()
            lbl_clients = iw.compact_label.text()
            self.assertIn("4", lbl_clients)
            self.assertNotIn("online", lbl_clients.lower())

            # 3. active_tasks: honest "Нет активности" when 0, exact count when >0
            settings.island_idle_mode = "active_tasks"
            ctrl.apply_settings(settings)
            self.assertIn("нет активности", iw.compact_label.text().lower())
            ctrl.update_idle_metrics(authorized_clients=4, active_tasks=2)
            ctrl._refresh_ui_now()
            self.assertIn("2", iw.compact_label.text())

            # 4. last_result + pinning indicator without auto-rotation timers
            settings.island_idle_mode = "last_result"
            settings.island_idle_pinned = True
            ctrl.update_idle_metrics(last_result="✓ workspace_list · 12:30")
            ctrl.apply_settings(settings)
            self.assertIn("📌", iw.compact_label.text())
            self.assertIn("workspace_list", iw.compact_label.text())
            self.assertEqual(iw.active_timer_count(), 0)

            # 5. extension_widget: honest unavailable fallback when unconfigured
            settings.island_idle_mode = "extension_widget"
            settings.island_idle_pinned = False
            ctrl.update_idle_metrics(widget_summary="")
            ctrl.apply_settings(settings)
            self.assertIn("виджет", iw.compact_label.text().lower())
            ctrl.update_idle_metrics(widget_summary="GitHub CI: 2/2 OK")
            ctrl._refresh_ui_now()
            self.assertIn("GitHub CI", iw.compact_label.text())
        finally:
            ctrl.shutdown()

    def test_lh01_minimal_idle_is_quiet_factual_and_yields_to_attention(self) -> None:
        settings = Settings(
            island_enabled=True, island_display_mode="always", island_animations_enabled=False,
            island_hide_fullscreen=False, island_idle_mode="minimal",
        )
        ctrl = DynamicIslandController(
            settings=settings, admin_client_provider=lambda: None, backend_running_checker=lambda: False,
        )
        self.addCleanup(ctrl.shutdown)
        win = ctrl.window
        for lang in (LANG_RU, LANG_EN):
            i18n.set_language(lang)
            for style in ("notch", "capsule"):
                settings.island_style = style
                ctrl.apply_settings(settings)
                images: list[QImage] = []
                for running in (False, True):
                    with self.subTest(lang=lang, style=style, running=running):
                        win.update_presentation(
                            underlying_state="idle", backend_running=running, current_event=None,
                            active_count=0, active_index=0, has_real_confirm=False,
                        )
                        status = tr("island.idle.detail_running" if running else "island.idle.detail_stopped")
                        self.assertIn(status, win.compact_host.toolTip())
                        self.assertIn(status, win.compact_host.accessibleDescription())
                        self.assertEqual(win.compact_host.accessibleName(), tr("island.ctx.expand"))
                        self.assertTrue(win.compact_label.isHidden())
                        self.assertTrue(win.compact_icon.isHidden())
                        self.assertTrue(win.compact_dot.isHidden())
                        self.assertEqual(win._current_body_size.width(), 106)
                        self.assertEqual(win._current_body_size.height(), 24)
                        self.assertEqual(win.active_timer_count(), 0)
                        self.assertEqual(win.focusPolicy(), Qt.FocusPolicy.NoFocus)
                        images.append(win.grab().toImage())
                # The visible grip is stable; the status is in the tooltip and accessibility tree.
                self.assertEqual(len(images), 2)
                self.assertEqual(images[0], images[1])
                for area in (QRect(-1036, -776, 800, 540), QRect(-140, 8, 84, 36)):
                    target = win._window_rect_for_body_size(win._compute_desired_body_size(area), area)
                    self.assertTrue(area.contains(target), (area, target))

        win.update_presentation(
            underlying_state="connection_lost", backend_running=True, connection_state="disconnected",
            current_event=None, active_count=0, active_index=0, has_real_confirm=False,
        )
        self.assertEqual(win.compact_label.text(), tr("island.state.connection_lost"))
        self.assertFalse(win.compact_host.toolTip())
        self.assertFalse(win.compact_host.accessibleDescription())
        self.assertFalse(win.compact_dot.isHidden())
        settings.island_display_mode = "active_only"
        ctrl.apply_settings(settings)
        for state in ("ready", "suspended", "running", "disconnected"):
            ctrl.update_live_hub_panels(agent_sessions=[{"session_id": "demo", "status": state}])
            ctrl._refresh_ui_now()
            self.assertEqual(win.isVisible(), state in ("running", "disconnected"))
            if win.isVisible():
                self.assertTrue(win.compact_label.text())
                self.assertFalse(win.compact_host.toolTip())

    def test_lh01_mcp_tool_activity_source_tagging_without_argument_or_secret_leakage(self) -> None:
        secret_arg = _SYNTHETIC_GITHUB_PAT
        sensitive_cmd = "C:\\Users\\owner\\secrets\\id_rsa --password=topsecret"
        redactor = SecretRedactor([secret_arg])
        bus = ActivityEventBus(redactor=redactor)

        cat, src, title = _emit_tool_activity_start(
            bus,
            event_id="tool:1",
            display_tool="ext_call_tool",
            client_id="custom-client",
            client_name="Custom MCP Client",
            is_gateway=False,
            raw_arguments={
                "extension_id": "github_actions",
                "tool_name": "github_ci_status",
                "arguments": {"token": secret_arg, "path": sensitive_cmd},
            },
        )
        self.assertEqual(cat, "mcp_tools")
        self.assertEqual(src, "ext:github_actions")
        self.assertEqual(title, "github_actions.github_ci_status")
        snap = bus.snapshot()
        dumped = json.dumps(snap, ensure_ascii=False)
        self.assertNotIn(secret_arg, dumped)
        self.assertNotIn("id_rsa", dumped)
        self.assertNotIn("topsecret", dumped)

        _emit_tool_activity_end(
            bus,
            event_id="tool:1",
            category=cat,
            source=src,
            title=title,
            duration_ms=85,
            error=False,
        )
        self.assertEqual(len(bus.snapshot()["active"]), 0)

        # Gateway tool tagging
        _cat2, src2, title2 = _emit_tool_activity_start(
            bus,
            event_id="tool:2",
            display_tool="context7__query_docs",
            is_gateway=True,
        )
        self.assertEqual(src2, "mcp_gateway")
        self.assertEqual(title2, "context7__query_docs")

    # ------------------------------------------------------------------ LH-02 & LH-09: Live Hub UI & Lifecycle
    def test_lh02_sections_double_click_guard_wheel_hit_zone_and_disabled_zero_load(self) -> None:
        settings = Settings(
            island_enabled=True,
            island_display_mode="always",
            island_animations_enabled=False,
            island_hide_fullscreen=False,
        )
        ctrl = DynamicIslandController(
            settings=settings,
            admin_client_provider=lambda: None,
            backend_running_checker=lambda: True,
        )
        try:
            iw = ctrl.window
            self.assertEqual(HUB_SECTIONS, ("now", "history"))

            # 1. Single/double click remains inside the island; only the explicitly labelled footer escapes.
            iw._defer_single_click = True
            expanded_events: list[bool] = []
            open_main_calls: list[int] = []
            iw.expand_toggled.connect(expanded_events.append)
            iw.open_main_requested.connect(lambda: open_main_calls.append(1))

            press = QMouseEvent(
                QMouseEvent.Type.MouseButtonPress,
                QPointF(20.0, 10.0),
                QPointF(20.0, 10.0),
                Qt.MouseButton.LeftButton,
                Qt.MouseButton.LeftButton,
                Qt.KeyboardModifier.NoModifier,
            )
            dbl = QMouseEvent(
                QMouseEvent.Type.MouseButtonDblClick,
                QPointF(20.0, 10.0),
                QPointF(20.0, 10.0),
                Qt.MouseButton.LeftButton,
                Qt.MouseButton.LeftButton,
                Qt.KeyboardModifier.NoModifier,
            )
            iw.mousePressEvent(press)
            iw.mouseDoubleClickEvent(dbl)
            self.assertFalse(open_main_calls)
            self.assertEqual(expanded_events, [True])
            self.assertTrue(iw.is_expanded)

            # 2. Expand and switch across the two genuine sections
            iw.set_expanded(True, animate=False)
            for sec in HUB_SECTIONS:
                iw.set_hub_section(sec)
                self.assertEqual(iw.hub_section, sec)
            iw.set_hub_section("now")

            # 3. Wheel switches parallel tasks ONLY over switcher area
            for idx in (1, 2):
                ctrl.ingest_event_dict(
                    {
                        "event_id": f"par:{idx}",
                        "category": "tasks",
                        "state": "background_task",
                        "source": "task_manager",
                        "title": f"Job {idx}",
                        "started_at": time.time(),
                    }
                )
            ctrl._refresh_ui_now()
            self.app.processEvents()
            initial_ev = ctrl._current_display_event()[0]
            self.assertIsNotNone(initial_ev)

            # Wheel far outside switch_box (at top-left 4,4) must NOT switch task
            outside_wheel = QWheelEvent(
                QPointF(4.0, 4.0),
                QPointF(4.0, 4.0),
                QPoint(0, 0),
                QPoint(0, -120),
                Qt.MouseButton.NoButton,
                Qt.KeyboardModifier.NoModifier,
                Qt.ScrollPhase.NoScrollPhase,
                False,
            )
            iw.wheelEvent(outside_wheel)
            self.assertEqual(ctrl._current_display_event()[0].event_id, initial_ev.event_id)

            # Wheel directly over switch_box switches active task
            sw_center = iw.switch_box.mapTo(iw, iw.switch_box.rect().center())
            inside_wheel = QWheelEvent(
                QPointF(float(sw_center.x()), float(sw_center.y())),
                QPointF(float(sw_center.x()), float(sw_center.y())),
                QPoint(0, 0),
                QPoint(0, -120),
                Qt.MouseButton.NoButton,
                Qt.KeyboardModifier.NoModifier,
                Qt.ScrollPhase.NoScrollPhase,
                False,
            )
            iw.wheelEvent(inside_wheel)
            self.assertNotEqual(ctrl._current_display_event()[0].event_id, initial_ev.event_id)

            # 4. Interactive input mode temporarily enables focus and Escape restores passive mode & collapses
            iw.set_hub_section("now")
            iw.set_interactive_input_mode(True)
            self.assertTrue(iw.interactive_input_active)
            iw.set_expanded(False, animate=False)
            self.assertFalse(iw.interactive_input_active)
            self.assertEqual(iw.focusPolicy(), Qt.FocusPolicy.NoFocus)

            # 5. Disabling island stops ALL timers & workers (0 load) while LiveHubStore stays independent
            with tempfile.TemporaryDirectory() as tmp:
                hub_store = LiveHubStore(config_root=Path(tmp))
                settings.island_enabled = False
                ctrl.apply_settings(settings)
                self.assertEqual(ctrl.active_timer_count(), 0)
                self.assertEqual(ctrl.active_stream_worker_count(), 0)
                hub_store.record_notification(event_id="n1", title="Independent notification", severity="warn")
                self.assertEqual(hub_store.unread_count(), 1)
                self.assertEqual(ctrl.active_timer_count(), 0)
        finally:
            ctrl.shutdown()

    # ------------------------------------------------------------------ LH-04: Extension Island Widgets Security
    def test_lh04_island_widget_schema_security_and_forbidden_auto_pin_keys(self) -> None:
        # Manifest attempting auto_pin_widgets must be rejected fail-closed
        with self.assertRaises(ValueError):
            ExtensionManifest.from_dict(
                {
                    "id": "evil_ext",
                    "name": "Evil",
                    "version": "1.0.0",
                    "api_version": "1.6",
                    "entrypoint": "main.py",
                    "auto_pin_widgets": True,
                }
            )

        # SDK < 1.6 cannot declare island_widget contribution (rejected fail-closed at manifest parse)
        with self.assertRaises(ValueError):
            ExtensionManifest.from_dict(
                {
                    "id": "legacy_ext",
                    "name": "Legacy",
                    "version": "1.0.0",
                    "api_version": "1.5",
                    "entrypoint": "main.py",
                    "contributions": [
                        {
                            "id": "w1",
                            "type": "island_widget",
                            "target": "global.dynamic_island",
                            "title": "Legacy Widget",
                        }
                    ],
                }
            )

        declared_actions = {
            "refresh": ExtensionSupportedActionSpec(
                id="refresh",
                title="Refresh",
                kind="ui_action",
                page_id="hub",
                required_permissions=("github_read",),
            )
        }
        # Valid bounded payload passes and redacts secrets
        secret = "sk-live-secret-token-999999"
        redactor = SecretRedactor([secret])
        clean = validate_island_widget_payload(
            "demo_ext",
            "status_card",
            {
                "title": "Demo Status",
                "availability": "ready",
                "compact_value": "2 OK",
                "subtitle": f"Key {secret}",
                "metrics": [{"label": "Runs", "value": "2", "tone": "ok"}],
                "actions": [{"id": "refresh", "label": "Sync"}],
            },
            declared_pages={"hub"},
            declared_actions=declared_actions,
            granted_permissions={"github_read"},
            redactor=redactor,
        )
        self.assertEqual(clean["full_widget_id"], "ext:demo_ext:status_card")
        self.assertNotIn(secret, json.dumps(clean))

        # Reject fake progress_percent, forbidden HTML/JS keys, oversized payload, undeclared action, missing perm
        for bad_payload, granted in (
            ({"title": "Bad", "progress_percent": 75}, {"github_read"}),
            ({"title": "Bad", "html": "<script>alert(1)</script>"}, {"github_read"}),
            ({"title": "Bad", "subtitle": "x" * 7000}, {"github_read"}),
            ({"title": "Bad", "actions": [{"id": "undeclared", "label": "Run"}]}, {"github_read"}),
            ({"title": "Bad", "actions": [{"id": "refresh", "label": "Sync"}]}, set()),
        ):
            with self.assertRaises(UiSchemaError):
                validate_island_widget_payload(
                    "demo_ext",
                    "status_card",
                    bad_payload,
                    declared_pages={"hub"},
                    declared_actions=declared_actions,
                    granted_permissions=granted,
                )

    # ------------------------------------------------------------------ LH-05: Unified Activity & Notification Center
    def test_lh05_live_hub_store_dedup_redaction_truncation_quiet_mode_and_dialog(self) -> None:
        secret = _SYNTHETIC_GITHUB_PAT
        redactor = SecretRedactor([secret])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tasks_db = root / "tasks.sqlite3"
            conn = sqlite3.connect(tasks_db)
            conn.execute(
                "CREATE TABLE tasks (task_id TEXT, tool_name TEXT, client_id TEXT, status TEXT, "
                "created_at REAL, started_at REAL, finished_at REAL, error_message TEXT)"
            )
            conn.execute(
                "INSERT INTO tasks VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("task_abc123", "workspace_run_task", "codex", "completed", 100.0, 101.0, 103.5, ""),
            )
            conn.commit()
            conn.close()

            ext_tasks = read_recent_task_store_items(tasks_db, redactor=redactor)
            self.assertEqual(len(ext_tasks), 1)
            self.assertEqual(ext_tasks[0].nav_page_id, "tasks")

            store = LiveHubStore(config_root=root, redactor=redactor, quiet_mode=True)
            # Quiet mode suppresses non-critical popups, never errors
            self.assertTrue(store.should_suppress_popup(severity="info", category="notifications"))
            self.assertFalse(store.should_suppress_popup(severity="error", category="notifications"))

            # Active -> Completed with same event_id updates in place (1 activity row) + flags truncation & redacts secret
            ev_start = ActivityEvent.from_dict(
                {
                    "event_id": "ag:1",
                    "category": "agents",
                    "state": "agent_working",
                    "source": "codex",
                    "title": "Refactor module",
                    "started_at": time.time() - 2.0,
                },
                redactor=redactor,
            )
            store.ingest_activity_event(ev_start)
            long_preview = f"Token={secret} " + ("output_segment " * 30)
            ev_done = ActivityEvent.from_dict(
                {
                    "event_id": "ag:1",
                    "category": "agents",
                    "state": "error",
                    "source": "codex",
                    "title": "Refactor module",
                    "detail": f"Failed with {secret}",
                    "result_preview": long_preview,
                    "duration_ms": 2100,
                },
                redactor=redactor,
            )
            store.ingest_activity_event(ev_done)

            acts = store.query_activity(external_tasks=ext_tasks)
            self.assertEqual(len([a for a in acts if a.event_id == "ag:1"]), 1)
            ag_item = next(a for a in acts if a.event_id == "ag:1")
            self.assertTrue(ag_item.preview_truncated)
            self.assertNotIn(secret, ag_item.summary)
            self.assertNotIn(secret, ag_item.result_preview)
            self.assertEqual(store.unread_count(), 1)

            # Persistence file contains zero raw secrets
            persisted_raw = (root / "activity_notifications.json").read_text(encoding="utf-8")
            self.assertNotIn(secret, persisted_raw)

            dlg = ActivityCenterDialog(store, tasks_db_path=tasks_db, redactor=redactor)
            try:
                dlg.search_input.setText("Refactor")
                self.app.processEvents()
                store.mark_all_read()
                self.assertEqual(store.unread_count(), 0)
                store.clear_notifications()
                self.assertEqual(len(store.query_notifications()), 0)
            finally:
                dlg.close()

    # ------------------------------------------------------------------ LH-06: Command Palette & Win32 RegisterHotKey
    def test_lh06_command_palette_favorites_availability_destructive_guard_and_hotkey(self) -> None:
        ran: list[str] = []
        actions = [
            PaletteAction("act.nav", "Open Home", "Navigation", lambda: ran.append("nav")),
            PaletteAction(
                "act.unavail",
                "Send AI Prompt",
                "AI",
                lambda: ran.append("unavail"),
                available=False,
                unavailable_reason="No provider",
                is_quick_action=True,
            ),
            PaletteAction(
                "act.stop",
                "Stop Server",
                "Engine",
                lambda: ran.append("stop"),
                is_quick_action=True,
                is_destructive=True,
            ),
        ]
        saved_favs: list[list[str]] = []
        dlg = CommandPaletteDialog(actions, favorite_ids=["act.stop"])
        dlg.favorites_changed.connect(saved_favs.append)
        try:
            # Favorite appears first when query is empty
            self.assertEqual(dlg._filtered[0].action_id, "act.stop")

            # Single-click on destructive action must NOT execute it
            dlg.results_list.setCurrentRow(0)
            dlg._on_item_clicked(dlg.results_list.item(0))
            self.assertEqual(ran, [])

            # Unavailable action refuses execution and shows reason
            unavail_row = next(i for i, a in enumerate(dlg._filtered) if a.action_id == "act.unavail")
            dlg.results_list.setCurrentRow(unavail_row)
            dlg._run_selected(explicit=True)
            self.assertEqual(ran, [])
            self.assertIn("No provider", dlg.status_hint_label.text())

            # Toggle & reorder favorites
            dlg.toggle_selected_favorite()
            self.assertIn("act.unavail", dlg.favorite_ids)
            dlg.move_selected_favorite(-1)
            self.assertEqual(dlg.favorite_ids[0], "act.unavail")
            self.assertTrue(saved_favs)
        finally:
            dlg.close()

        # GlobalHotkeyManager validation, conflict reporting, and clean unregister
        for forbidden in ("", "Space", "Ctrl+C", "Ctrl+K", "Alt+F4"):
            with self.assertRaises(ValueError):
                parse_hotkey_spec(forbidden)
        mods, vk = parse_hotkey_spec("Ctrl+Alt+Space")
        self.assertEqual(vk, 0x20)
        self.assertTrue(mods & 0x4000)

        reg_calls: list[int] = []
        unreg_calls: list[int] = []
        hk_ok = GlobalHotkeyManager(
            register_fn=lambda hid, _m, _v: (reg_calls.append(hid), True)[1],
            unregister_fn=lambda hid: (unreg_calls.append(hid), True)[1],
        )
        self.assertEqual(hk_ok.apply_settings(enabled=True, spec="Ctrl+Alt+Space"), "registered")
        self.assertTrue(hk_ok.is_registered)
        hk_ok.shutdown()
        self.assertEqual(hk_ok.status, "off")
        self.assertEqual(len(reg_calls), 1)
        self.assertEqual(len(unreg_calls), 1)

        hk_conflict = GlobalHotkeyManager(
            register_fn=lambda _hid, _m, _v: False,
            unregister_fn=lambda _hid: True,
        )
        self.assertEqual(hk_conflict.apply_settings(enabled=True, spec="Ctrl+Alt+Space"), "conflict")
        self.assertFalse(hk_conflict.is_registered)

    # ------------------------------------------------------------------ LH-07: GitHub Actions & Provider Telemetry
    def test_lh07_github_actions_etag_backoff_redaction_and_telemetry_honesty(self) -> None:
        pat = _SYNTHETIC_GITHUB_PAT
        redactor = SecretRedactor([pat])
        monitor = GitHubActionsMonitor(redactor=redactor, min_interval_s=60.0)

        # Unconfigured -> honest unavailable
        unavail = monitor.fetch_repo_snapshot("", token=pat)
        self.assertEqual(unavail.availability, "unavailable")

        requests_seen: list[tuple[str, dict[str, str]]] = []
        step = {"n": 0}

        def _fake_opener(req, timeout=8.0):  # noqa: ANN001, ARG001
            hdrs = {k.lower(): v for k, v in req.header_items()}
            requests_seen.append((req.get_method(), hdrs))
            url = req.full_url
            if step["n"] < 2:
                step["n"] += 1
                if "actions/runs" in url:
                    body = json.dumps(
                        {
                            "workflow_runs": [
                                {
                                    "id": 101,
                                    "name": "Windows QA",
                                    "status": "completed",
                                    "conclusion": "success",
                                    "head_branch": "dev",
                                }
                            ]
                        }
                    ).encode("utf-8")
                    return _FakeHttpResponse(200, body, {"ETag": '"etag-runs-1"', "X-RateLimit-Remaining": "4999"})
                return _FakeHttpResponse(200, b"[]", {"ETag": '"etag-prs-1"', "X-RateLimit-Remaining": "4998"})
            # Second forced poll -> 304 Not Modified via If-None-Match
            raise HTTPError(url, 304, "Not Modified", {"X-RateLimit-Remaining": "4998"}, None)

        monitor_live = GitHubActionsMonitor(redactor=redactor, min_interval_s=60.0, opener=_fake_opener)
        s1 = monitor_live.fetch_repo_snapshot("SolasFor/MCP-app", token=pat, force=True)
        self.assertEqual(s1.availability, "ready")
        self.assertTrue(all(m == "GET" for m, _ in requests_seen))
        self.assertEqual(len(s1.runs), 1)

        s2 = monitor_live.fetch_repo_snapshot("SolasFor/MCP-app", token=pat, force=True)
        self.assertEqual(s2.availability, "ready")
        self.assertTrue(s2.cached_etag)
        self.assertTrue(any("if-none-match" in h for _, h in requests_seen[2:]))

        # Rate-limit 403 -> enters backoff and redacts PAT from any error message
        def _rate_limited_opener(req, timeout=8.0):  # noqa: ANN001, ARG001
            raise HTTPError(
                req.full_url,
                403,
                f"Rate limit for {pat}",
                {"X-RateLimit-Remaining": "0", "Retry-After": "120"},
                None,
            )

        monitor_rl = GitHubActionsMonitor(redactor=redactor, min_interval_s=60.0, opener=_rate_limited_opener)
        s3 = monitor_rl.fetch_repo_snapshot("SolasFor/MCP-app", token=pat, force=True)
        self.assertNotIn(pat, s3.reason)
        self.assertGreater(monitor_rl.backoff_remaining_seconds(), 0.0)

        # ProviderTelemetryService: strict usage vs quota separation, no fake CLI subscription numbers
        telem = ProviderTelemetryService(redactor=redactor)
        snap0 = {e["provider_id"]: e for e in telem.collect_snapshot(mcp_requests_total=14, mcp_errors_total=1, lang="en")}
        self.assertEqual(snap0["mcp_core"]["usage_status"], "available")
        self.assertIn("14 MCP calls", snap0["mcp_core"]["usage_summary"])
        self.assertEqual(snap0["claude_code"]["usage_status"], "unavailable")
        self.assertEqual(snap0["claude_code"]["quota_status"], "unavailable")
        self.assertEqual(snap0["antigravity"]["quota_status"], "unavailable")

        telem.record_acp_turn_usage("opencode", input_tokens=120, output_tokens=80)
        snap1 = {e["provider_id"]: e for e in telem.collect_snapshot(mcp_requests_total=15, lang="en")}
        self.assertEqual(snap1["opencode"]["usage_status"], "available")
        self.assertIn("200 tok", snap1["opencode"]["usage_summary"])
        # Even when turn usage is available, subscription quota remains honestly unavailable!
        self.assertEqual(snap1["opencode"]["quota_status"], "unavailable")

        # Official github_actions declarative page & island_widget schema validation (unconfigured + configured)
        import importlib.util
        from backend.extensions.sdk import OwnerUiContext
        from backend.extensions.ui_schema import validate_ui_tree

        gh_path = Path(__file__).resolve().parents[2] / "extensions_official" / "github_actions" / "main.py"
        spec = importlib.util.spec_from_file_location("_test_github_actions_ext", gh_path)
        assert spec is not None and spec.loader is not None
        gh_mod = importlib.util.module_from_spec(spec)
        with tempfile.TemporaryDirectory() as tmp_gh:
            spec.loader.exec_module(gh_mod)
            gh_mod._cfg_path = lambda: Path(tmp_gh) / "owner-config.json"
            gh_mod._MONITOR = monitor_live
            ctx = OwnerUiContext(
                origin="owner_local",
                locale="ru",
                theme="dark",
                page_id="workflows",
                owner_scope="owner_ui",
            )
            unconfigured_ui = validate_ui_tree(gh_mod.render_workflows_page(ctx, {}))
            self.assertEqual(unconfigured_ui["type"], "page")
            step["n"] = 0
            gh_mod.action_save_repos(ctx, {"repositories": "SolasFor/MCP-app"})
            configured_ui = validate_ui_tree(gh_mod.render_workflows_page(ctx, {}))
            self.assertEqual(configured_ui["type"], "page")
            gh_manifest = ExtensionManifest.from_dict(
                json.loads((gh_path.parent / "manifest.json").read_text(encoding="utf-8"))
            )
            w_payload = validate_island_widget_payload(
                "github_actions",
                "ci_summary",
                gh_mod.render_ci_island_widget(ctx),
                declared_pages={p.id for p in gh_manifest.ui_pages},
                declared_actions={a.id: a for a in gh_manifest.supported_actions},
                granted_permissions={"github_read"},
            )
            self.assertEqual(w_payload["availability"], "ready")

    # ------------------------------------------------------------------ LH-08 & LH-03: Safe Screen Capture & Hooks
    def test_lh08_protected_window_masking_consent_gate_image_unavailable_and_ram_wipe(self) -> None:
        # 1. Lifecycle hook snippets never leak admin token and write zero external files
        admin_tok = "owner_admin_master_secret_999"
        hook_tok = "isolated_activity_hook_only_111"
        snippets = build_agent_hook_snippets(server_port=8765, hook_token=hook_tok)
        joined = "\n".join(snippets.values())
        self.assertIn(hook_tok, joined)
        self.assertNotIn(admin_tok, joined)
        hook_dlg = AgentHookSetupDialog(server_port=8765, hook_token=hook_tok)
        hook_dlg.close()

        # 2. Protected window rect inside capture region is blacked out before preview/send; clipboard untouched
        clip = QGuiApplication.clipboard()
        clip.setText("CLIPBOARD_SENTINEL_KEEP")

        fake_desktop = QImage(200, 120, QImage.Format.Format_ARGB32)
        fake_desktop.fill(Qt.GlobalColor.white)
        cap = capture_safe_screen_region(
            QRect(0, 0, 200, 120),
            protected_rects=[QRect(20, 20, 80, 60)],
            source_image_override=fake_desktop,
        )

        self.assertEqual(clip.text(), "CLIPBOARD_SENTINEL_KEEP")
        self.assertEqual(cap.masked_window_count, 1)
        self.assertGreater(cap.size_bytes, 64)

        decoded = QImage()
        decoded.loadFromData(bytes(cap.png_buffer), "PNG")
        # Pixel inside masked protected window (35, 35) must be dark obsidian (#08090F), NOT white!
        masked_px = decoded.pixelColor(35, 35)
        self.assertLess(masked_px.red(), 20)
        self.assertLess(masked_px.green(), 20)
        # Pixel outside protected window (170, 100) remains white
        clear_px = decoded.pixelColor(170, 100)
        self.assertGreater(clear_px.red(), 240)

        # 3. Fail-closed block when provider does NOT support image attachments
        dispatched: list[tuple[str, dict]] = []
        dlg_no_img = QuickAiPromptDialog(
            capabilities={
                "available": True,
                "supports_image_attachments": False,
                "agents": [{"id": "mock", "name": "Mock Agent", "readiness": "connected", "supports_images": False, "requires_workspace": False}],
            },
            sessions=[],
            provider_caller=lambda op, pl: (dispatched.append((op, pl)), {"ok": True})[1],
            initial_capture=cap,
        )
        try:
            dlg_no_img.prompt_edit.setPlainText("Analyze this screenshot")
            self.assertFalse(dlg_no_img.image_unavail_lbl.isHidden())
            dlg_no_img._on_submit()
            self.assertEqual(dispatched, [])
        finally:
            dlg_no_img.close()
        # Closing dialog deterministically zero-wipes PNG buffer in memory
        self.assertEqual(cap.size_bytes, 0)

        # 4. When provider supports images, submission is STILL blocked until consent checkbox is explicitly checked
        cap2 = capture_safe_screen_region(
            QRect(0, 0, 100, 80),
            protected_rects=[],
            source_image_override=fake_desktop,
        )

        dlg_img = QuickAiPromptDialog(
            capabilities={
                "available": True,
                "supports_image_attachments": True,
                "agents": [{"id": "vision", "name": "Vision Agent", "readiness": "connected", "supports_images": True, "requires_workspace": False}],
            },
            sessions=[],
            provider_caller=lambda op, pl: (dispatched.append((op, pl)), {"ok": True, "agent": "vision"})[1],
            initial_capture=cap2,
        )
        try:
            dlg_img.prompt_edit.setPlainText("Check UI alignment")
            self.assertFalse(dlg_img.consent_chk.isChecked())
            dlg_img._on_submit()
            self.assertEqual(dispatched, [])

            dlg_img.consent_chk.setChecked(True)
            dlg_img._on_submit()
            deadline = time.monotonic() + 2.0
            while not dispatched and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.01)
            self.app.processEvents()
            self.assertEqual(len(dispatched), 1)
            self.assertTrue(dispatched[0][1]["image_attachment"]["owner_confirmed"])
        finally:
            dlg_img.close()
        self.assertEqual(cap2.size_bytes, 0)


if __name__ == "__main__":
    unittest.main()
