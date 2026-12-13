"""Cancel real asyncio tasks without leaving live activity on the island."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import Mock, patch

from backend import tool_permissions as permissions
from backend.activity_bus import ActivityEventBus

_TOOL = "fixture_tool"
_CLIENT = "synthetic-client"
_PRIVATE = "private-fixture-marker"
_CANCELLED = {"ru": "Вызов отменён", "en": "Call cancelled"}


class ToolActivityCancellationTests(IsolatedAsyncioTestCase):
    def setUp(self):
        self.bus = ActivityEventBus()
        self.events = []
        self.bus.add_listener(self.events.append)
        self.metrics = Mock(spec=["record_call"])
        self.enterContext(
            patch.object(permissions, "get_access_token", return_value=SimpleNamespace(client_id=_CLIENT))
        )

    def _middleware(self, lane):
        names = frozenset() if lane == "gateway" else frozenset({_TOOL})
        registry = SimpleNamespace(registered_names=lambda: names, allowed_tools=lambda *_a, **_kw: names)
        options = dict(registry=registry, metrics_registry=self.metrics, activity_bus=self.bus)
        if lane == "metrics":
            return permissions.make_metrics_middleware(**options)

        async def noop():
            pass

        async def call_authorized_tool(name, arguments, principal, execution):
            self.assertEqual(name, _TOOL)
            self.assertEqual(principal.client_id, _CLIENT)
            return await self._tool(arguments)

        router = SimpleNamespace(
            is_gateway_tool=lambda name: name == _TOOL,
            ensure_initialized=noop,
            sync_dirty=noop,
            call_authorized_tool=call_authorized_tool,
        )
        return permissions.make_tool_middleware(None, gateway_router=router if lane == "gateway" else None, **options)

    async def _tool(self, arguments):
        self.assertEqual(arguments["marker"], _PRIVATE)
        return await self.handlers[arguments["index"]]()

    def _call(self, handler):
        index = len(self.handlers)
        self.handlers.append(handler)
        args = {"index": index, "marker": _PRIVATE}
        ctx = SimpleNamespace(method="tools/call", params={"name": _TOOL, "arguments": args})

        async def forward(request):
            self.assertNotEqual(self.lane, "gateway", "The gateway router must handle this call")
            return await self._tool(request.params["arguments"])

        return self.middleware(ctx, forward)

    def _active(self):
        return {item["event_id"] for item in self.bus.snapshot()["active"]}

    def _check_pair(self, event_id, state, *, cancelled=False):
        pair = [event for event in self.events if event.event_id == event_id]
        self.assertEqual([event.state for event in pair], ["tool_running", state])
        start, end = pair
        self.assertEqual(start.source, "mcp_gateway" if self.lane == "gateway" else "mcp_core")
        self.assertEqual((end.category, end.source, end.title), (start.category, start.source, start.title))
        self.assertEqual(end.started_at, start.started_at)
        self.assertGreaterEqual(end.duration_ms, 0)
        self.assertNotIn(event_id, self._active())
        self.assertNotIn(_PRIVATE, repr([event.to_dict() for event in pair]))
        if cancelled:
            self.assertEqual(end.details, _CANCELLED)
            self.assertEqual(end.detail, _CANCELLED["en"])
        else:
            self.assertNotEqual(end.details, _CANCELLED)

    def _check_metric(self, previous, *, error):
        self.assertEqual(self.metrics.record_call.call_count, previous + 1)
        args, kwargs = self.metrics.record_call.call_args
        self.assertEqual(args[0], _TOOL)
        self.assertGreaterEqual(args[1], 0)
        self.assertIs(kwargs["known_tool"], True)
        self.assertIs(kwargs["error"], error)
        if self.lane != "metrics":
            self.assertEqual(kwargs["client_id"], _CLIENT)
        self.assertNotIn(_PRIVATE, repr((args, kwargs)))

    async def _ordinary_calls(self):
        for outcome in ({"isError": False}, {"isError": True}, RuntimeError(_PRIVATE), TimeoutError(_PRIVATE)):
            with self.subTest(outcome=type(outcome).__name__):

                async def finish(value=outcome):
                    if isinstance(value, Exception):
                        raise value
                    return value

                previous = self.metrics.record_call.call_count
                cursor = len(self.events)
                if isinstance(outcome, Exception):
                    expected = permissions.MCPError if self.lane == "gateway" else type(outcome)
                    with self.assertRaises(expected) as failure:
                        await self._call(finish)
                    error = failure.exception
                    self.assertIs(error.__cause__ if self.lane == "gateway" else error, outcome)
                else:
                    self.assertIs(await self._call(finish), outcome)
                failed = isinstance(outcome, Exception) or outcome["isError"]
                self._check_pair(self.events[cursor].event_id, "error" if failed else "completed")
                self._check_metric(previous, error=failed)

    async def _blocked(self):
        entered = asyncio.Event()
        release = asyncio.Event()
        received = []

        async def wait_for_barrier():
            entered.set()
            try:
                await release.wait()
            except asyncio.CancelledError as exc:
                received.append(exc)
                raise
            return {"isError": False}

        cursor = len(self.events)
        task = asyncio.create_task(self._call(wait_for_barrier))
        try:
            async with asyncio.timeout(3):
                await entered.wait()
        except TimeoutError:
            if task.done():
                await task
            raise
        event_id = self.events[cursor].event_id
        self.assertIn(event_id, self._active())
        return task, event_id, received, release

    async def _cancel_one(self):
        task, event_id, received, _ = await self._blocked()
        previous = self.metrics.record_call.call_count
        self.assertTrue(task.cancel(_PRIVATE))
        with self.assertRaises(asyncio.CancelledError) as caught:
            await task
        self.assertTrue(task.cancelled())
        self.assertEqual(len(received), 1)
        self.assertIs(caught.exception, received[0])
        self.assertEqual(caught.exception.args, (_PRIVATE,))
        self._check_pair(event_id, "error", cancelled=True)
        self._check_metric(previous, error=True)

    def _setup_lane(self, lane):
        self.lane = lane
        self.handlers = []
        self.middleware = self._middleware(lane)

    async def _exercise(self, lane):
        self._setup_lane(lane)
        await self._ordinary_calls()
        survivor, original_id, _, release = await self._blocked()
        try:
            for step in range(2):
                with self.subTest(cancel=step):
                    await self._cancel_one()
                    self.assertEqual(self._active(), {original_id})
                    self.assertFalse(survivor.done())
            await self._ordinary_calls()
            self.assertEqual(self._active(), {original_id})
            self.assertFalse(survivor.done())
        finally:
            previous = self.metrics.record_call.call_count
            release.set()
            async with asyncio.timeout(3):
                self.assertEqual(await survivor, {"isError": False})
        self._check_pair(original_id, "completed")
        self._check_metric(previous, error=False)
        self.assertEqual(self._active(), set())
        self.assertEqual(len(self.events), 22)
        self.assertEqual(len({event.event_id for event in self.events}), 11)

    async def test_metrics_middleware_cancellation(self):
        await self._exercise("metrics")

    async def test_oauth_middleware_cancellation(self):
        await self._exercise("oauth")

    async def test_gateway_middleware_cancellation(self):
        await self._exercise("gateway")

    async def test_metrics_failure_cannot_replace_cancellation_or_block_cleanup(self):
        self.metrics.record_call.side_effect = RuntimeError(_PRIVATE)
        for lane in ("metrics", "oauth", "gateway"):
            with self.subTest(lane=lane):
                self._setup_lane(lane)
                await self._cancel_one()
                self.assertEqual(self._active(), set())

    async def test_metrics_failure_cannot_replace_an_ordinary_result_or_exception(self):
        self.metrics.record_call.side_effect = RuntimeError(_PRIVATE)
        for lane in ("metrics", "oauth", "gateway"):
            with self.subTest(lane=lane):
                self._setup_lane(lane)
                await self._ordinary_calls()
                self.assertEqual(self._active(), set())
