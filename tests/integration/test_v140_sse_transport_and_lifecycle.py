"""Real loopback HTTP/SSE transport, chunked framing, thread lifecycle, and event consistency regression tests."""
from __future__ import annotations

import asyncio
import gc
import json
import os
import socket
import threading
import time
from typing import Any
import unittest

from PyQt6.QtCore import QEventLoop, qInstallMessageHandler
from PyQt6.QtWidgets import QApplication
import uvicorn

from app.config import Settings
from app.core.admin_client import LocalAdminClient
from app.ui.dynamic_island import (
    DynamicIslandController,
    SseStreamDecoder,
    global_active_stream_worker_count,
)
from backend.activity_bus import ActivityEventBus
from backend.admin_api import build_admin_app
from backend.agent_adapters import describe_agent_integrations, parse_agent_hook_payload


def _ensure_qapp() -> QApplication:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    inst = QApplication.instance()
    if isinstance(inst, QApplication):
        return inst
    return QApplication([])


def _pump_until(
    app: QApplication,
    predicate: Any,
    *,
    timeout_s: float = 5.0,
    step_ms: int = 15,
) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, step_ms)
        if predicate():
            return True
        time.sleep(step_ms / 1000.0)
    app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, step_ms)
    return bool(predicate())


def _chunk(data: bytes) -> bytes:
    return f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n"


class _ControlledChunkedSseServer:
    """Raw TCP loopback HTTP/1.1 Transfer-Encoding: chunked server with exact chunk-boundary control."""

    def __init__(self, handler_fn: Any, *, snapshot_fn: Any | None = None) -> None:
        self._handler_fn = handler_fn
        self._snapshot_fn = snapshot_fn
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(8)
        self.port = int(self._srv.getsockname()[1])
        self._stop = threading.Event()
        self._clients: list[socket.socket] = []
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        self._srv.settimeout(0.25)
        conn_index = 0
        while not self._stop.is_set():
            try:
                cli, _addr = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with self._lock:
                self._clients.append(cli)
            idx = conn_index
            conn_index += 1
            threading.Thread(target=self._serve_client, args=(cli, idx), daemon=True).start()

    def _serve_client(self, cli: socket.socket, conn_index: int) -> None:
        try:
            cli.settimeout(3.0)
            req = b""
            while b"\r\n\r\n" not in req:
                part = cli.recv(4096)
                if not part:
                    return
                req += part
            first_line = req.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            if "GET /api/v1/activity/snapshot " in first_line and self._snapshot_fn is not None:
                body = json.dumps(self._snapshot_fn(), ensure_ascii=False).encode("utf-8")
                hdr = (
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
                cli.sendall(hdr + body)
                return
            self._handler_fn(cli, conn_index, self._stop)
        except OSError:
            pass
        finally:
            try:
                cli.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        with self._lock:
            clients = list(self._clients)
            self._clients.clear()
        for c in clients:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                c.close()
            except OSError:
                pass
        self._thread.join(timeout=2.0)


class _UvicornLoopbackHarness:
    """Runs real Starlette + Uvicorn loopback HTTP/SSE server on a background thread."""

    def __init__(self, app: Any) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        self._sock = sock
        self.port = int(sock.getsockname()[1])
        cfg = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error", lifespan="off")
        self.server = uvicorn.Server(cfg)
        self.server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 5.0
        while not self.server.started and time.monotonic() < deadline:
            time.sleep(0.02)

    def _run(self) -> None:
        asyncio.run(self.server.serve(sockets=[self._sock]))

    def stop(self) -> None:
        self.server.should_exit = True
        self._thread.join(timeout=4.0)
        try:
            self._sock.close()
        except OSError:
            pass


class V140SseTransportAndLifecycleRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = _ensure_qapp()

    def test_decoder_split_utf8_crlf_multiframe_keepalive_and_oversize_resync(self) -> None:
        dec = SseStreamDecoder(max_snapshot_bytes=65_536, max_event_bytes=2048)

        # Split UTF-8 Cyrillic multibyte char + split CRLF across chunk boundaries
        frame1 = (
            "event: activity\r\n"
            'data: {"seq": 1, "event_id": "t1", "category": "tasks", "state": "background_task", '
            '"source": "tasks", "title": "Проверка И'
        ).encode("utf-8")
        frame2 = 'ндекса"}\r\n\r\n'.encode("utf-8")
        raw = frame1 + frame2
        # Split right inside the 2-byte UTF-8 sequence for 'И' and right between '\r' and '\n'
        split_at = len(frame1) - 1
        cr_pos = raw.rfind(b"\r\n\r\n") + 1
        self.assertEqual(dec.feed(raw[:split_at]), [])
        self.assertEqual(dec.feed(raw[split_at:cr_pos]), [])
        parsed = dec.feed(raw[cr_pos:])
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0][0], "activity")
        self.assertEqual(parsed[0][1]["title"], "Проверка Индекса")

        # Oversized activity (>2048 bytes) dropped cleanly without corrupting subsequent event in same chunk
        oversized = (
            'event: activity\ndata: {"seq": 2, "pad": "' + ("X" * 2500) + '"}\n\n'
            ": keepalive\n\n"
            'event: activity\ndata: {"seq": 3, "event_id": "t3", "ok": true}\n\n'
        ).encode("utf-8")
        after = dec.feed(oversized)
        self.assertEqual(len(after), 1)
        self.assertEqual(after[0][1]["seq"], 3)
        self.assertTrue(after[0][1]["ok"])

    def test_real_chunked_http_split_lines_multievent_large_snapshot_oversize_and_reconnect(self) -> None:
        # Build a large initial snapshot (>45 KiB, 60 active tasks + recent history) exceeding 32 KiB across chunks
        large_active = [
            {
                "seq": i,
                "event_id": f"bulk_task_{i:02d}",
                "category": "tasks",
                "state": "background_task",
                "source": "task_manager",
                "title": f"Параллельная сборка пакета #{i:02d} — длинное описание для проверки большого snapshot",
                "detail": "Выполняется проверка целостности архива, манифеста, лицензий и контрольных сумм SHA-256",
                "result_preview": "manifest.json: OK · signature: Ed25519 verified · files: 128 · warnings: 0",
                "titles": {
                    "ru": f"Параллельная сборка пакета #{i:02d} — длинное описание",
                    "en": f"Parallel package build #{i:02d} — extended description for large snapshot",
                },
                "details": {
                    "ru": "Выполняется проверка целостности архива и контрольных сумм SHA-256",
                    "en": "Verifying archive integrity, licenses, and SHA-256 checksums",
                },
                "started_at": time.time() - 5.0,
                "nav_page_id": "tasks",
            }
            for i in range(1, 61)
        ]
        initial_snap = {"schema_version": 1, "instance_id": "inst-a", "seq": 60, "active": large_active}
        snap_bytes = (f"event: snapshot\ndata: {json.dumps(initial_snap, ensure_ascii=False)}\n\n").encode("utf-8")
        self.assertGreater(len(snap_bytes), 45_000)

        conn1_allow_close = threading.Event()
        second_conn_ready = threading.Event()

        def _chunked_handler(cli: socket.socket, conn_idx: int, stop_ev: threading.Event) -> None:
            cli.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/event-stream\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Cache-Control: no-cache\r\n\r\n"
            )
            if conn_idx == 0:
                # 1) Send >45 KiB initial snapshot chopped into tiny 997-byte HTTP chunks
                for off in range(0, len(snap_bytes), 997):
                    cli.sendall(_chunk(snap_bytes[off : off + 997]))

                # 2) Send keepalive comment
                cli.sendall(_chunk(b": keepalive\n\n"))

                # 3) Send one SSE JSON line deliberately split across 5 tiny HTTP chunks (including mid-UTF8)
                ev61 = (
                    "event: activity\n"
                    "data: "
                    + json.dumps(
                        {
                            "seq": 61,
                            "event_id": "split_ev",
                            "category": "mcp_tools",
                            "state": "tool_running",
                            "source": "mcp_core",
                            "title": "Поиск по рабочей области",
                        },
                        ensure_ascii=False,
                    )
                    + "\n\n"
                ).encode("utf-8")
                for part in (ev61[:11], ev61[11:37], ev61[37:79], ev61[79:-5], ev61[-5:]):
                    cli.sendall(_chunk(part))
                    time.sleep(0.004)

                # 4) Send 2 coalesced events in a single HTTP chunk + 1 oversized (>16 KiB) event + 1 valid event
                ev62 = (
                    "event: activity\ndata: "
                    + json.dumps(
                        {
                            "seq": 62,
                            "event_id": "coal_1",
                            "category": "agents",
                            "state": "agent_working",
                            "source": "codex",
                            "title": "Codex",
                        }
                    )
                    + "\n\n"
                )
                ev63 = (
                    "event: activity\ndata: "
                    + json.dumps(
                        {
                            "seq": 63,
                            "event_id": "coal_2",
                            "category": "agents",
                            "state": "agent_working",
                            "source": "antigravity",
                            "title": "Antigravity",
                        }
                    )
                    + "\n\n"
                )
                oversize_ev = 'event: activity\ndata: {"seq": 63, "pad": "' + ("Z" * 20_000) + '"}\n\n'
                ev64 = (
                    "event: activity\ndata: "
                    + json.dumps(
                        {
                            "seq": 64,
                            "event_id": "after_oversize",
                            "category": "tasks",
                            "state": "background_task",
                            "source": "tasks",
                            "title": "Survived oversize",
                        }
                    )
                    + "\n\n"
                )
                cli.sendall(_chunk((ev62 + ev63 + oversize_ev + ev64).encode("utf-8")))
                conn1_allow_close.wait(4.0)
                # 5) Simulate abrupt server disconnect (EOF chunk) to force client reconnect!
                cli.sendall(b"0\r\n\r\n")
                return

            # Reconnected stream (conn_idx >= 1): server now reports only 1 surviving task in fresh snapshot
            reconn_snap = {
                "schema_version": 1,
                "instance_id": "inst-a",
                "seq": 65,
                "active": [
                    {
                        "seq": 65,
                        "event_id": "reconnected_survivor",
                        "category": "tasks",
                        "state": "background_task",
                        "source": "task_manager",
                        "title": "Recovered after reconnect",
                    }
                ],
            }
            cli.sendall(_chunk((f"event: snapshot\ndata: {json.dumps(reconn_snap)}\n\n").encode("utf-8")))
            second_conn_ready.set()
            while not stop_ev.is_set():
                time.sleep(0.05)

        srv = _ControlledChunkedSseServer(_chunked_handler)
        ctrl: DynamicIslandController | None = None
        try:
            admin_client = LocalAdminClient(port=srv.port, token="test-ro-token")
            ctrl = DynamicIslandController(
                settings=Settings(
                    island_enabled=True,
                    island_display_mode="always",
                    island_animations_enabled=False,
                    island_hide_fullscreen=False,
                ),
                admin_client_provider=lambda: admin_client,
                backend_running_checker=lambda: True,
                fullscreen_checker=lambda _s: False,
            )

            # Verify all 60 large-snapshot items + split_ev + coal_1 + coal_2 + after_oversize arrived intact!
            expected_ids = {"bulk_task_01", "bulk_task_60", "split_ev", "coal_1", "coal_2", "after_oversize"}
            ok_first = _pump_until(
                self.app,
                lambda: expected_ids.issubset({ev.event_id for ev in ctrl.active_items()})
                and len(ctrl.active_items()) == 64,
                timeout_s=5.0,
            )
            self.assertTrue(ok_first, f"Chunked stream items missing: {len(ctrl.active_items())}")
            split_item = next(ev for ev in ctrl.active_items() if ev.event_id == "split_ev")
            self.assertEqual(split_item.title, "Поиск по рабочей области")

            # Trigger server disconnect and verify automatic reconnect reconciles to 1 surviving task
            conn1_allow_close.set()
            ok_reconn = _pump_until(
                self.app,
                lambda: second_conn_ready.is_set()
                and [ev.event_id for ev in ctrl.active_items()] == ["reconnected_survivor"],
                timeout_s=6.0,
            )
            self.assertTrue(ok_reconn, f"Expected ['reconnected_survivor'], got {[e.event_id for e in ctrl.active_items()]}")
        finally:
            if ctrl is not None:
                ctrl.shutdown()
            srv.close()
        self.assertEqual(global_active_stream_worker_count(), 0)

    def test_real_uvicorn_overflow_terminal_loss_resync_extension_clear_and_seq_gap(self) -> None:
        # Small subscriber queue (maxsize=6) to deterministically trigger queue overflow during burst
        bus = ActivityEventBus(subscriber_queue_max=6)
        tokens = {
            "rw-tok": frozenset({"admin:read", "admin:write"}),
            "hook-tok": frozenset({"activity:hook"}),
        }
        admin_app = build_admin_app(
            admin_tokens=tokens,
            activity_snapshot_fn=bus.snapshot,
            activity_subscribe_fn=bus.subscribe,
            activity_subscribe_with_snapshot_fn=bus.subscribe_with_snapshot,
            activity_resync_fn=bus.resync_subscriber,
            activity_agents_fn=describe_agent_integrations,
            activity_agent_hook_fn=lambda b: {
                "accepted": True,
                "event": bus.publish(**{k: v for k, v in parse_agent_hook_payload(b).items() if k != "updated_at"}).to_dict(),
            },
        )
        harness = _UvicornLoopbackHarness(admin_app)
        ctrl: DynamicIslandController | None = None
        try:
            client = LocalAdminClient(port=harness.port, token="rw-tok", hook_token="hook-tok")

            # Seed 2 active tasks + 1 backend extension task BEFORE SSE connects
            bus.publish(event_id="stay_alive", category="tasks", state="background_task", source="tasks", title="Keep")
            bus.publish(event_id="will_finish", category="tasks", state="background_task", source="tasks", title="Finish")
            bus.publish_extension_event(
                {
                    "extension_id": "demo_ext",
                    "event_id": "ext:demo_ext:job1",
                    "state": "background_task",
                    "title": "Ext Job",
                    "page_id": "overview",
                }
            )

            ctrl = DynamicIslandController(
                settings=Settings(
                    island_enabled=True,
                    island_display_mode="always",
                    island_animations_enabled=False,
                    island_hide_fullscreen=False,
                ),
                admin_client_provider=lambda: client,
                backend_running_checker=lambda: True,
                fullscreen_checker=lambda _s: False,
            )

            self.assertTrue(
                _pump_until(self.app, lambda: len(ctrl.active_items()) == 3, timeout_s=5.0),
                f"Initial SSE snapshot did not arrive: {[e.event_id for e in ctrl.active_items()]}",
            )

            # Flood 40 rapid events: complete 'will_finish', disable 'demo_ext' (clear_source), and burst 38 transient tasks
            # overflowing subscriber_queue_max=6 so terminal events get dropped from the bounded queue!
            bus.publish(event_id="will_finish", category="tasks", state="completed", source="tasks", title="Finish")
            bus.clear_source("ext:demo_ext")
            for idx in range(38):
                eid = f"burst_{idx}"
                bus.publish(event_id=eid, category="mcp_tools", state="tool_running", source="mcp", title=eid)
                bus.publish(event_id=eid, category="mcp_tools", state="completed", source="mcp", title=eid)

            # Server overflow resync + client seq tracking must converge cleanly to ONLY 'stay_alive' active!
            converged = _pump_until(
                self.app,
                lambda: [ev.event_id for ev in ctrl.active_items()] == ["stay_alive"],
                timeout_s=6.0,
            )
            self.assertTrue(
                converged,
                f"Stuck active items remained after queue overflow: {[e.event_id for e in ctrl.active_items()]}",
            )

            # Stale event with older seq <= _last_backend_seq must NEVER resurrect 'will_finish'
            cur_gen = ctrl._stream_generation
            ctrl._on_stream_event(
                cur_gen,
                {
                    "seq": 2,
                    "event_id": "will_finish",
                    "category": "tasks",
                    "state": "background_task",
                    "source": "tasks",
                    "title": "Stale resurrection attempt",
                },
            )
            self.assertEqual([ev.event_id for ev in ctrl.active_items()], ["stay_alive"])

            # Simulate client-side sequence gap (jumping ahead by +10 after 'stay_alive' finished on backend)
            bus.publish(event_id="stay_alive", category="tasks", state="completed", source="tasks", title="Keep")
            future_seq = int(bus.snapshot()["seq"]) + 5
            ctrl._on_stream_event(
                cur_gen,
                {
                    "seq": future_seq,
                    "event_id": "gap_marker",
                    "category": "notifications",
                    "state": "completed",
                    "source": "mcp_core",
                    "title": "Gap trigger",
                },
            )
            gap_reconciled = _pump_until(
                self.app,
                lambda: len(ctrl.active_items()) == 0,
                timeout_s=5.0,
            )
            self.assertTrue(gap_reconciled, f"Client sequence-gap resync did not clear finished task: {ctrl.active_items()}")

            # Verify LocalAdminClient.post_agent_hook uses isolated hook_token cleanly over real HTTP
            hook_resp = client.post_agent_hook({"type": "agent-turn-complete", "thread-id": "th-9", "turn-id": "1"})
            self.assertTrue(hook_resp["accepted"])
        finally:
            if ctrl is not None:
                ctrl.shutdown()
            harness.stop()
        self.assertEqual(global_active_stream_worker_count(), 0)

    def test_worker_lifecycle_abort_during_getresponse_no_duplicate_subscribers_and_accurate_counts(self) -> None:
        qt_thread_errors: list[str] = []
        prev_handler = qInstallMessageHandler(
            lambda _mode, _ctx, msg: qt_thread_errors.append(msg) if "QThread" in msg else None
        )
        accepted_ev = threading.Event()

        def _hanging_headers_handler(_cli: socket.socket, _idx: int, stop_ev: threading.Event) -> None:
            # Accept TCP connection and deliberately hang BEFORE sending HTTP status/headers (blocks in getresponse)
            accepted_ev.set()
            stop_ev.wait(15.0)

        srv = _ControlledChunkedSseServer(_hanging_headers_handler)
        try:
            client = LocalAdminClient(port=srv.port, token="tok")
            settings = Settings(
                island_enabled=True,
                island_display_mode="always",
                island_animations_enabled=False,
                island_hide_fullscreen=False,
            )
            ctrl = DynamicIslandController(
                settings=settings,
                admin_client_provider=lambda: client,
                backend_running_checker=lambda: True,
                fullscreen_checker=lambda _s: False,
            )
            self.assertTrue(accepted_ev.wait(3.0), "Worker did not connect to hanging loopback server")
            self.assertEqual(ctrl.active_stream_worker_count(), 1)
            self.assertGreaterEqual(ctrl.active_timer_count(), 1)

            # Stopping during blocked getresponse() must abort socket immediately (<0.5s, not 3s/15s!)
            t0 = time.monotonic()
            settings.island_enabled = False
            ctrl.apply_settings(settings)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.8, f"Abort during getresponse took too long: {elapsed:.3f}s")
            self.assertEqual(ctrl.active_stream_worker_count(), 0)
            self.assertEqual(ctrl.active_timer_count(), 0)

            # Verify truthful worker accounting & zero duplicate subscribers when an old worker delays exit
            release_old_worker = threading.Event()
            old_entered = threading.Event()

            class _DelayedExitClient:
                def open_activity_stream(self, **_kw: Any) -> Any:
                    old_entered.set()
                    release_old_worker.wait(2.0)
                    raise OSError("Simulated delayed exit")

            use_delayed = True
            ctrl2 = DynamicIslandController(
                settings=Settings(
                    island_enabled=True,
                    island_display_mode="always",
                    island_animations_enabled=False,
                    island_hide_fullscreen=False,
                ),
                admin_client_provider=lambda: _DelayedExitClient() if use_delayed else client,
                backend_running_checker=lambda: True,
                fullscreen_checker=lambda _s: False,
            )
            self.assertTrue(old_entered.wait(2.0))
            gen1 = ctrl2._stream_generation

            # Stop with a tiny 10ms wait while old worker is still blocked in release_old_worker:
            # active_stream_worker_count() and active_timer_count() MUST remain 1 (never faked to 0!)
            stopped_now = ctrl2._stop_stream_worker(wait_ms=10)
            self.assertFalse(stopped_now)
            self.assertEqual(ctrl2.active_stream_worker_count(), 1)
            self.assertGreaterEqual(ctrl2.active_timer_count(), 1)

            # Stale signals from gen1 must be ignored completely
            ctrl2._on_stream_event(
                gen1,
                {
                    "seq": 99,
                    "event_id": "stale_gen_ev",
                    "category": "tasks",
                    "state": "background_task",
                    "source": "tasks",
                    "title": "Must be ignored",
                },
            )
            self.assertEqual(ctrl2.active_items(), [])

            # Calling _sync_stream_worker while gen1 is still exiting must NOT spawn a 2nd concurrent worker!
            use_delayed = False
            ctrl2._sync_stream_worker()
            self.assertEqual(ctrl2.active_stream_worker_count(), 1)
            self.assertEqual(global_active_stream_worker_count(), 1)

            # Release delayed worker -> gen1 finishes and clean shutdown leaves 0 workers & 0 QThread errors
            release_old_worker.set()
            self.assertTrue(_pump_until(self.app, lambda c=ctrl2: c.active_stream_worker_count() <= 1, timeout_s=3.0))
            ctrl2.shutdown()
            ctrl.shutdown()
            self.assertEqual(ctrl2.active_stream_worker_count(), 0)
            self.assertEqual(ctrl.active_stream_worker_count(), 0)
            del ctrl2
            del ctrl
            gc.collect()
            self.app.processEvents()
            self.assertEqual(global_active_stream_worker_count(), 0)
            self.assertEqual(qt_thread_errors, [])
        finally:
            qInstallMessageHandler(prev_handler)
            srv.close()


if __name__ == "__main__":
    unittest.main()
