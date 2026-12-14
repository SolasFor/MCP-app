"""Unit and security tests for ActivityEventBus, AI agent adapters, Admin endpoints, and Dynamic Island."""
from __future__ import annotations

import asyncio
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication
from starlette.testclient import TestClient

from app.config import Settings
from app.core.redaction import SecretRedactor
from app.ui.dynamic_island import DynamicIslandController, format_factual_duration
from backend.activity_bus import ActivityEvent, ActivityEventBus
from backend.admin_api import build_admin_app
from backend.agent_adapters import (
    describe_agent_integrations,
    identify_ai_agent_client,
    parse_agent_hook_payload,
    probe_antigravity_conversation_env,
)

_QAPP: QApplication | None = None


def _ensure_qapp() -> QApplication:
    global _QAPP
    inst = QApplication.instance()
    if isinstance(inst, QApplication):
        _QAPP = inst
        return inst
    _QAPP = QApplication([])
    return _QAPP


class ActivityBusAndAgentAdaptersTests(unittest.TestCase):
    def test_activity_bus_lifecycle_duration_redaction_and_async_subscribe(self) -> None:
        redactor = SecretRedactor(["tok-secret-12345"])
        bus = ActivityEventBus(redactor=redactor)

        ev1 = bus.publish(
            event_id="tool:1",
            category="mcp_tools",
            state="tool_running",
            source="mcp_core",
            title="server_info tok-secret-12345",
            started_at=100.0,
            nav_page_id="home",
        )
        self.assertNotIn("tok-secret-12345", ev1.title)
        snap1 = bus.snapshot()
        self.assertEqual(len(snap1["active"]), 1)

        ev2 = bus.publish(
            event_id="tool:1",
            category="mcp_tools",
            state="completed",
            source="mcp_core",
            result_preview="ok tok-secret-12345",
            duration_ms=42,
        )
        self.assertEqual(ev2.duration_ms, 42)
        self.assertNotIn("tok-secret-12345", ev2.result_preview)
        self.assertEqual(len(bus.snapshot()["active"]), 0)

        # Wire deserialization never trusts confirmation_supported=True from untrusted JSON
        forged = ActivityEvent.from_dict(
            {
                "event_id": "forged:1",
                "category": "clients",
                "state": "awaiting_confirmation",
                "source": "wire",
                "title": "Forged",
                "confirmation_supported": True,
            }
        )
        self.assertFalse(forged.confirmation_supported)

        async def _check_sub() -> dict:
            q, unsub = bus.subscribe()
            try:
                bus.publish(
                    event_id="task:99",
                    category="tasks",
                    state="background_task",
                    source="task_manager",
                    title="Build",
                    cancellable=True,
                    cancel_kind="backend_task",
                    cancel_target={"task_id": "99"},
                )
                item = await asyncio.wait_for(q.get(), timeout=2.0)
                return item
            finally:
                unsub()

        received = asyncio.run(_check_sub())
        self.assertEqual(received["event_id"], "task:99")
        self.assertTrue(received["cancellable"])

    def test_agent_client_identification_and_official_hooks(self) -> None:
        self.assertEqual(identify_ai_agent_client("cid-1", "Claude Code CLI").agent_id, "claude_code")  # type: ignore[union-attr]
        self.assertEqual(identify_ai_agent_client("openai-codex-client", "").agent_id, "codex")  # type: ignore[union-attr]
        self.assertEqual(identify_ai_agent_client("c2", "Google Antigravity").agent_id, "antigravity")  # type: ignore[union-attr]
        self.assertIsNone(identify_ai_agent_client("custom-http-client", "My Custom Inspector"))

        # Claude Code PreToolUse hook strips tool_input/prompt
        cc = parse_agent_hook_payload(
            {
                "session_id": "sess-cc-01",
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "echo TOP_SECRET_SHOULD_NOT_APPEAR"},
            }
        )
        self.assertEqual(cc["source"], "claude_code")
        self.assertEqual(cc["state"], "agent_working")
        self.assertIn("Bash", cc["title"])
        self.assertNotIn("TOP_SECRET_SHOULD_NOT_APPEAR", str(cc))

        # Claude Code PermissionRequest marks remote approval unavailable
        cc_perm = parse_agent_hook_payload(
            {
                "session_id": "sess-cc-01",
                "hook_event_name": "PermissionRequest",
                "tool_name": "Write",
            }
        )
        self.assertEqual(cc_perm["state"], "awaiting_confirmation")
        self.assertEqual(cc_perm["confirmation_note"], "external_cli_unavailable")

        # Codex notify agent-turn-complete
        cx = parse_agent_hook_payload(
            {
                "type": "agent-turn-complete",
                "thread-id": "th-99",
                "turn-id": "1",
                "input-messages": ["sensitive user prompt"],
                "last-assistant-message": "sensitive answer",
            }
        )
        self.assertEqual(cx["source"], "codex")
        self.assertEqual(cx["state"], "completed")
        self.assertNotIn("sensitive", str(cx))

        # Antigravity official camelCase hooks.json payloads (PreToolUse, PostToolUse error, Stop error)
        ag = parse_agent_hook_payload(
            {
                "conversationId": "conv-77",
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "id": "toolu_01",
                    "name": "run_command",
                    "args": {"CommandLine": "echo super_secret_arg"},
                },
                "lastUserInput": "private user prompt",
                "transcriptPath": "C:/Users/test/transcript.jsonl",
            }
        )
        self.assertEqual(ag["source"], "antigravity")
        self.assertEqual(ag["state"], "agent_working")
        self.assertIn("run_command", ag["title"])
        self.assertNotIn("super_secret_arg", str(ag))
        self.assertNotIn("private user prompt", str(ag))
        self.assertNotIn("transcript.jsonl", str(ag))

        ag_err = parse_agent_hook_payload(
            {
                "conversationId": "conv-77",
                "hookEventName": "PostToolUse",
                "toolCall": {"id": "toolu_01", "name": "run_command"},
                "error": "exit status 1",
            }
        )
        self.assertEqual(ag_err["source"], "antigravity")
        self.assertEqual(ag_err["state"], "error")

        # Unverified Codex pre-tool hook & unsupported Antigravity PermissionRequest rejected
        with self.assertRaises(ValueError):
            parse_agent_hook_payload({"agent": "codex", "hook_event_name": "PreToolUse"})
        with self.assertRaises(ValueError):
            parse_agent_hook_payload({"conversationId": "conv-77", "hookEventName": "PermissionRequest"})

        # Spoofing interactive confirmations via hook payload is rejected fail-closed
        for spoof in (
            {"agent": "claude_code", "hook_event_name": "PermissionRequest", "confirmation_supported": True},
            {"agent": "claude_code", "hook_event_name": "PreToolUse", "on_approve": "evil"},
            {"agent": "claude_code", "hook_event_name": "PreToolUse", "bypass_permissions": True},
        ):
            with self.assertRaises(ValueError):
                parse_agent_hook_payload(spoof)

        # Unknown agent/event rejected
        with self.assertRaises(ValueError):
            parse_agent_hook_payload({"foo": "bar"})

        with patch.dict(os.environ, {"ANTIGRAVITY_LS_ADDRESS": "", "ANTIGRAVITY_CSRF_TOKEN": ""}, clear=False):
            self.assertFalse(probe_antigravity_conversation_env())
            desc = describe_agent_integrations()
            for agent_key in ("codex", "claude_code", "antigravity"):
                caps = desc[agent_key]["capabilities"]
                self.assertEqual(caps["mcp_session_activity"], "available")
                self.assertEqual(caps["passive_process_scraping"], "unavailable")
                self.assertEqual(caps["remote_permission_approval"], "unavailable")
                self.assertEqual(caps["model_and_progress_percent"], "unavailable")
                self.assertEqual(desc[agent_key]["hook_auth_scope"], "activity:hook")
            self.assertEqual(desc["codex"]["capabilities"]["pre_post_tool_hooks"], "NOT_VERIFIED")
            self.assertEqual(desc["claude_code"]["capabilities"]["acp_stdio_sessions"], "unavailable")
            self.assertEqual(desc["antigravity"]["capabilities"]["http_hook_transport"], "unavailable")
            self.assertEqual(desc["antigravity"]["capabilities"]["permission_prompt_hook"], "unavailable")
            self.assertEqual(desc["antigravity"]["capabilities"]["conversation_service_env"], "unavailable")

    def test_admin_api_activity_and_task_cancel_loopback_security(self) -> None:
        bus = ActivityEventBus()
        cancelled_ids: list[str] = []
        tokens = {
            "rw-tok": frozenset({"admin:read", "admin:write"}),
            "ro-tok": frozenset({"admin:read"}),
            "hook-tok": frozenset({"activity:hook"}),
            "mixed-bad-tok": frozenset({"admin:write", "activity:hook"}),
        }
        app = build_admin_app(
            admin_tokens=tokens,
            activity_snapshot_fn=bus.snapshot,
            activity_subscribe_fn=bus.subscribe,
            activity_subscribe_with_snapshot_fn=bus.subscribe_with_snapshot,
            activity_resync_fn=bus.resync_subscriber,
            activity_agents_fn=describe_agent_integrations,
            activity_agent_hook_fn=lambda b: {
                "accepted": True,
                "event": bus.publish(**{
                    k: v
                    for k, v in parse_agent_hook_payload(b).items()
                    if k != "updated_at"
                }).to_dict(),
            },
            task_cancel_fn=lambda tid: (cancelled_ids.append(tid) or {"task_id": tid, "status": "cancelling"}),
            hook_rate_capacity=3,
            hook_rate_per_sec=0.0,
        )
        client = TestClient(app, base_url="http://127.0.0.1:19999", client=("127.0.0.1", 50000))
        remote_client = TestClient(app, base_url="http://127.0.0.1:19999", client=("203.0.113.5", 50000))

        # Non-loopback client IP, unauthenticated & tunnel-forwarded requests rejected
        self.assertEqual(
            remote_client.get("/api/v1/activity/snapshot", headers={"Authorization": "Bearer rw-tok"}).status_code,
            403,
        )
        self.assertEqual(client.get("/api/v1/activity/snapshot").status_code, 401)
        self.assertEqual(
            client.get(
                "/api/v1/activity/snapshot",
                headers={"Authorization": "Bearer rw-tok", "X-Forwarded-For": "8.8.8.8"},
            ).status_code,
            403,
        )

        # Read-only token can read snapshot/agents, cannot post hooks or cancel tasks
        r_snap = client.get("/api/v1/activity/snapshot", headers={"Authorization": "Bearer ro-tok"})
        self.assertEqual(r_snap.status_code, 200)
        r_agents = client.get("/api/v1/activity/agents", headers={"Authorization": "Bearer ro-tok"})
        self.assertEqual(r_agents.status_code, 200)
        self.assertIn("codex", r_agents.json()["agents"])

        # Full admin tokens (ro-tok, rw-tok, and even mixed admin+hook) are FORBIDDEN on /api/v1/activity/agent-hook
        for forbidden_tok in ("ro-tok", "rw-tok", "mixed-bad-tok"):
            self.assertEqual(
                client.post(
                    "/api/v1/activity/agent-hook",
                    json={"agent": "claude_code", "hook_event_name": "Stop"},
                    headers={"Authorization": f"Bearer {forbidden_tok}"},
                ).status_code,
                403,
            )

        # Isolated hook-tok CANNOT access any admin:read or admin:write endpoints
        self.assertEqual(
            client.get("/api/v1/activity/snapshot", headers={"Authorization": "Bearer hook-tok"}).status_code,
            403,
        )
        self.assertEqual(
            client.get("/api/v1/activity/agents", headers={"Authorization": "Bearer hook-tok"}).status_code,
            403,
        )
        self.assertEqual(
            client.post("/api/v1/tasks/t-1/cancel", headers={"Authorization": "Bearer hook-tok"}).status_code,
            403,
        )

        # Pre-buffering body limit: Content-Length > 16 KiB rejected with 413 (uses 1 rate-limit token)
        r_big = client.post(
            "/api/v1/activity/agent-hook",
            content=b'{"agent":"claude_code","pad":"' + (b"x" * 17_000) + b'"}',
            headers={"Authorization": "Bearer hook-tok", "Content-Type": "application/json"},
        )
        self.assertEqual(r_big.status_code, 413)

        # Confirmation spoofing via hook rejected with 400 (uses 2nd rate-limit token)
        r_spoof = client.post(
            "/api/v1/activity/agent-hook",
            json={
                "agent": "claude_code",
                "session_id": "s1",
                "hook_event_name": "PermissionRequest",
                "confirmation_supported": True,
            },
            headers={"Authorization": "Bearer hook-tok"},
        )
        self.assertEqual(r_spoof.status_code, 400)

        # Valid isolated hook-tok succeeds (uses 3rd rate-limit token) and never sets confirmation_supported=True
        r_hook = client.post(
            "/api/v1/activity/agent-hook",
            json={
                "agent": "claude_code",
                "session_id": "s1",
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
            },
            headers={"Authorization": "Bearer hook-tok"},
        )
        self.assertEqual(r_hook.status_code, 200)
        self.assertFalse(r_hook.json()["event"]["confirmation_supported"])
        self.assertEqual(len(bus.snapshot()["active"]), 1)

        # 4th hook request hits token-bucket rate limit -> HTTP 429
        r_rate = client.post(
            "/api/v1/activity/agent-hook",
            json={"agent": "claude_code", "session_id": "s1", "hook_event_name": "Stop"},
            headers={"Authorization": "Bearer hook-tok"},
        )
        self.assertEqual(r_rate.status_code, 429)

        # Pre-buffering streaming check without Content-Length stops reading as soon as >16 KiB is reached
        import asyncio
        from starlette.requests import Request
        from backend.admin_api import _PayloadTooLargeError, _read_bounded_json_object

        chunks_yielded = 0

        async def _check_early_abort() -> None:
            nonlocal chunks_yielded
            parts = [b"x" * 9000, b"y" * 9000, b"z" * 9000]

            async def _receive() -> dict[str, object]:
                nonlocal chunks_yielded
                if chunks_yielded >= 2:
                    raise AssertionError("Stream reader continued buffering after exceeding 16 KiB limit!")
                body = parts[chunks_yielded]
                chunks_yielded += 1
                return {"type": "http.request", "body": body, "more_body": True}

            scope = {"type": "http", "method": "POST", "path": "/api/v1/activity/agent-hook", "headers": []}
            req = Request(scope, _receive)
            with self.assertRaises(_PayloadTooLargeError):
                await _read_bounded_json_object(req, max_bytes=16_384)

        asyncio.run(_check_early_abort())
        self.assertEqual(chunks_yielded, 2)

        self.assertEqual(
            client.post("/api/v1/tasks/t-1/cancel", headers={"Authorization": "Bearer ro-tok"}).status_code,
            403,
        )
        r_cancel = client.post("/api/v1/tasks/t-55/cancel", headers={"Authorization": "Bearer rw-tok"})
        self.assertEqual(r_cancel.status_code, 200)
        self.assertEqual(cancelled_ids, ["t-55"])


class DynamicIslandAllStatesTests(unittest.TestCase):
    def setUp(self) -> None:
        _ensure_qapp()
        self.settings = Settings(
            island_enabled=True,
            island_display_mode="always",
            island_animations_enabled=False,
            island_hide_fullscreen=False,
        )
        self.sounds: list[str] = []
        self.navigated: list[tuple[str, dict]] = []
        self.ctrl = DynamicIslandController(
            settings=self.settings,
            admin_client_provider=lambda: None,
            backend_running_checker=lambda: True,
            fullscreen_checker=lambda _scr: False,
            sound_player=self.sounds.append,
        )
        self.ctrl.navigate_requested.connect(lambda pid, params: self.navigated.append((pid, dict(params))))

    def tearDown(self) -> None:
        self.ctrl.shutdown()

    def test_all_11_states_parallel_switching_confirmations_cancellation_and_zero_timer_disable(self) -> None:
        # 1. Idle
        self.assertEqual(self.ctrl.visual_state, "idle")
        self.assertTrue(self.ctrl.window.isVisible())

        # 2. Client connecting
        self.ctrl.ingest_event_dict(
            {
                "seq": 1,
                "event_id": "c1",
                "category": "clients",
                "state": "client_connecting",
                "source": "oauth",
                "title": "Claude Desktop",
                "nav_page_id": "clients",
            }
        )
        self.ctrl._refresh_ui_now()
        self.assertEqual(self.ctrl.visual_state, "client_connecting")
        self.ctrl.ingest_event_dict({"event_id": "c1", "category": "clients", "state": "clear", "source": "oauth"})

        # 3. Tool running
        self.ctrl.ingest_event_dict(
            {
                "seq": 2,
                "event_id": "tool1",
                "category": "mcp_tools",
                "state": "tool_running",
                "source": "mcp_core",
                "title": "workspace_read",
                "started_at": 1000.0,
                "nav_page_id": "home",
            }
        )
        self.ctrl._refresh_ui_now()
        self.assertEqual(self.ctrl.visual_state, "tool_running")
        self.ctrl.ingest_event_dict({"event_id": "tool1", "category": "mcp_tools", "state": "clear", "source": "mcp_core"})

        # 4. Background task (with real cancellation)
        cancelled: list[str] = []
        self.ctrl.register_local_cancellable_task(
            event_id="bg1",
            title="Test Suite",
            on_cancel=lambda: cancelled.append("bg1"),
        )
        self.ctrl._refresh_ui_now()
        self.assertEqual(self.ctrl.visual_state, "background_task")

        # 5. Agent working + 6. Parallel tasks (bg1 + ag1 running concurrently)
        self.ctrl.ingest_event_dict(
            {
                "seq": 4,
                "event_id": "ag1",
                "category": "agents",
                "state": "agent_working",
                "source": "codex",
                "title": "Codex · search",
                "nav_page_id": "clients",
            }
        )
        self.ctrl._refresh_ui_now()
        self.assertEqual(self.ctrl.visual_state, "parallel_tasks")
        self.assertEqual(len(self.ctrl.active_items()), 2)

        # Switch between active tasks
        first_title = self.ctrl.window.exp_title.text()
        self.ctrl.select_next_task()
        second_title = self.ctrl.window.exp_title.text()
        self.assertNotEqual(first_title, second_title)
        self.ctrl.select_previous_task()
        self.assertEqual(self.ctrl.window.exp_title.text(), first_title)

        # Cancel bg1 -> drops down to single active agent_working!
        self.ctrl.window.cancel_requested.emit()
        self.ctrl._refresh_ui_now()
        self.assertEqual(cancelled, ["bg1"])
        self.assertEqual(self.ctrl.visual_state, "agent_working")

        # 7. Awaiting confirmation (wire event WITHOUT real callback -> hides confirm/reject buttons)
        self.ctrl.ingest_event_dict(
            {
                "seq": 5,
                "event_id": "ext_perm",
                "category": "agents",
                "state": "awaiting_confirmation",
                "source": "claude_code",
                "title": "Claude Code",
                "confirmation_note": "external_cli_unavailable",
                "nav_page_id": "clients",
            }
        )
        self.ctrl._refresh_ui_now()
        self.assertEqual(self.ctrl.visual_state, "awaiting_confirmation")
        self.assertTrue(self.ctrl.window.confirm_btn.isHidden())
        self.assertTrue(self.ctrl.window.reject_btn.isHidden())
        self.ctrl.ingest_event_dict({"event_id": "ext_perm", "category": "agents", "state": "clear", "source": "claude_code"})

        # Awaiting confirmation WITH real local authorization callback -> shows confirm/reject & executes
        decisions: list[str] = []
        self.ctrl.request_local_confirmation(
            event_id="owner_conf_1",
            title="Approve SSH Host Key",
            on_approve=lambda: decisions.append("approved"),
            on_reject=lambda: decisions.append("rejected"),
        )
        self.ctrl._refresh_ui_now()
        self.assertEqual(self.ctrl.visual_state, "awaiting_confirmation")
        self.assertFalse(self.ctrl.window.confirm_btn.isHidden())
        self.ctrl.window.confirm_requested.emit()
        self.assertEqual(decisions, ["approved"])

        # Clear ag1 -> 8. Completed state with brief result preview
        self.ctrl.ingest_event_dict(
            {
                "seq": 6,
                "event_id": "ag1",
                "category": "agents",
                "state": "completed",
                "source": "codex",
                "title": "Codex · search",
                "result_preview": "Found 3 matching modules",
                "duration_ms": 1450,
                "nav_page_id": "ext:acp_connector:acp_hub",
                "open_params": {"session_id": "sess-777"},
            }
        )
        self.ctrl._refresh_ui_now()
        self.assertEqual(self.ctrl.visual_state, "completed")
        self.assertNotIn("Found 3 matching modules", self.ctrl.window.exp_preview_label.text())
        self.assertTrue(self.ctrl.window.exp_preview_frame.isHidden())

        # An ordinary click never routes a hook's nav target or raw open_params into the main app.
        self.ctrl.window.set_expanded(True, animate=False)
        self.assertEqual(self.ctrl.visual_state, "expanded")
        self.ctrl.window.set_hub_section("history")
        self.assertFalse(self.navigated)
        self.assertTrue(self.ctrl.window.is_expanded)
        self.ctrl.window.open_app_action.trigger()
        self.assertFalse(self.navigated)
        self.assertFalse(self.ctrl.window.is_expanded)

        # 9. Error state
        self.ctrl.ingest_event_dict(
            {
                "seq": 7,
                "event_id": "err1",
                "category": "devices",
                "state": "error",
                "source": "remote_devices",
                "title": "SSH Host Timeout",
                "nav_page_id": "devices",
            }
        )
        self.ctrl._refresh_ui_now()
        self.assertEqual(self.ctrl.visual_state, "error")

        # 10. Connection lost state
        self.ctrl.set_backend_state(running=False, connection_lost=True, reason="Backend process exited")
        self.assertEqual(self.ctrl.visual_state, "connection_lost")

        # Disable Dynamic Island -> zero active timers, zero threads, window hidden
        self.settings.island_enabled = False
        self.ctrl.apply_settings(self.settings)
        self.assertEqual(self.ctrl.active_timer_count(), 0)
        self.assertFalse(self.ctrl.window.isVisible())

        # Re-enable in active_only mode when idle -> stays hidden until activity arrives
        self.ctrl.set_backend_state(running=True, connection_lost=False)
        self.ctrl._clear_transient_event()
        self.settings.island_enabled = True
        self.settings.island_display_mode = "active_only"
        self.ctrl.apply_settings(self.settings)
        self.assertEqual(self.ctrl.visual_state, "idle")
        self.assertFalse(self.ctrl.window.isVisible())

        self.assertEqual(format_factual_duration(duration_ms=450), "450ms")
        self.assertEqual(format_factual_duration(duration_ms=65_000), "1m 05s")

    def test_controller_gc_destruction_while_stream_worker_running_never_aborts(self) -> None:
        import gc
        from PyQt6.QtWidgets import QWidget

        host = QWidget()
        ephemeral = DynamicIslandController(
            settings=Settings(island_enabled=True, island_animations_enabled=False, island_hide_fullscreen=False),
            admin_client_provider=lambda: None,
            backend_running_checker=lambda: True,
            fullscreen_checker=lambda _scr: False,
            parent_window=host,
        )
        worker = ephemeral._stream_worker
        self.assertIsNotNone(worker)
        assert worker is not None
        self.assertTrue(worker.isRunning())
        # Drop Python references without calling shutdown() or close() — exact GC scenario.
        del ephemeral
        del host
        gc.collect()
        app = _ensure_qapp()
        app.processEvents()
        worker.wait(1500)
        self.assertFalse(worker.isRunning())


if __name__ == "__main__":
    unittest.main()
