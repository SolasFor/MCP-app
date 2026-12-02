"""Comprehensive isolated regression tests for Stage A2.3 TaskManager & timeouts (Task G)."""
from __future__ import annotations

import asyncio
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import psutil

from app.core.redaction import SecretRedactor
from backend.process_runner import CommandResult, ProcessRunner
from backend.tasks.errors import classify_task_exception
from backend.tasks.manager import TaskManager
from backend.tasks.models import (
    STATUS_CANCELLED,
    STATUS_FAILED,
    STATUS_INTERRUPTED,
    STATUS_RUNNING,
    STATUS_SUCCEEDED,
    TERMINAL_STATUSES,
    TaskSpec,
)
from backend.tasks.store import IdempotencyConflictError, TaskStore


class StageA23TaskManagerRegressionTests(unittest.TestCase):
    def _run(self, coro):
        return asyncio.run(coro)

    def test_short_long_partial_output_and_timeout_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = TaskStore(root / "tasks.sqlite3")
            runner = ProcessRunner(spool_dir=root / "spool", redactor=SecretRedactor())

            async def exec_real(rec, spec):
                return await runner.run_command(
                    [sys.executable, "-u", "-c", spec.command],
                    cwd=root,
                    timeout=spec.timeout,
                    client_id=rec.owner_client_id,
                    run_id=rec.spool_run_id or rec.task_id,
                )

            async def scenario() -> None:
                mgr = TaskManager(
                    store,
                    runner,
                    artifacts_dir=root / "artifacts",
                    command_executor=exec_real,
                    poll_interval_seconds=0.05,
                )
                try:
                    # 1. Short task
                    short_rec, _ = await mgr.submit(
                        owner_client_id="c1",
                        profile="full",
                        spec=TaskSpec(kind="windows", command="print(\"short-ok\")", timeout=10),
                        title="short",
                    )
                    # 2. Longer multi-step task
                    long_rec, _ = await mgr.submit(
                        owner_client_id="c1",
                        profile="full",
                        spec=TaskSpec(
                            kind="windows",
                            command="import time; print(\"long-1\", flush=True); time.sleep(1.2); print(\"long-2\")",
                            timeout=10,
                        ),
                        title="long",
                    )
                    # 3. Forced timeout: partial stdout preserved, post-sleep marker absent
                    to_rec, _ = await mgr.submit(
                        owner_client_id="c2",
                        profile="full",
                        spec=TaskSpec(
                            kind="windows",
                            command=(
                                "import sys, time; "
                                "print(\"partial-out\", flush=True); "
                                "print(\"partial-err\", file=sys.stderr, flush=True); "
                                "time.sleep(8); "
                                "print(\"AFTER_TIMEOUT_MARKER\", flush=True)"
                            ),
                            timeout=1,
                        ),
                        title="timeout-test",
                    )

                    deadline = time.monotonic() + 10.0
                    while time.monotonic() < deadline:
                        s_short = store.get_task(short_rec.task_id)
                        s_long = store.get_task(long_rec.task_id)
                        s_to = store.get_task(to_rec.task_id)
                        if (
                            s_short and s_long and s_to
                            and s_short.status in TERMINAL_STATUSES
                            and s_long.status in TERMINAL_STATUSES
                            and s_to.status in TERMINAL_STATUSES
                        ):
                            break
                        await asyncio.sleep(0.05)

                    s_short = store.get_task(short_rec.task_id)
                    s_long = store.get_task(long_rec.task_id)
                    s_to = store.get_task(to_rec.task_id)
                    assert s_short and s_long and s_to
                    self.assertEqual(s_short.status, STATUS_SUCCEEDED, f"short error={s_short.error}")
                    self.assertEqual(s_long.status, STATUS_SUCCEEDED, f"long error={s_long.error}")
                    self.assertEqual(s_to.status, STATUS_FAILED)
                    res_to = mgr.result_dict(to_rec.task_id, owner_client_id="c2")
                    self.assertEqual(res_to["result"]["error_code"], "TASK_TIMEOUT")
                    self.assertEqual(res_to["result"]["error_category"], "timeout_execution")

                    out_to = mgr.read_output(to_rec.task_id, owner_client_id="c2", stream="stdout")
                    err_to = mgr.read_output(to_rec.task_id, owner_client_id="c2", stream="stderr")
                    self.assertIn("partial-out", out_to["text"])
                    self.assertNotIn("AFTER_TIMEOUT_MARKER", out_to["text"])
                    self.assertIn("partial-err", err_to["text"])

                    # Client can still read status/output/result after simulated disconnect
                    info_after = mgr.status_dict(long_rec.task_id, owner_client_id="c1")
                    self.assertEqual(info_after["status"], STATUS_SUCCEEDED)
                    res_after = mgr.result_dict(long_rec.task_id, owner_client_id="c1")
                    self.assertEqual(res_after["status"], STATUS_SUCCEEDED)
                    out_long = mgr.read_output(long_rec.task_id, owner_client_id="c1", stream="stdout")
                    self.assertIn("long-2", out_long["text"])
                finally:
                    await mgr.close()
                    runner.close()

            self._run(scenario())

    def test_cancel_queued_cancel_running_parallel_and_launch_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = TaskStore(root / "tasks.sqlite3")
            runner = ProcessRunner(spool_dir=root / "spool", redactor=SecretRedactor())
            pid_file = root / "child.pid"

            async def exec_real(rec, spec):
                if spec.command == "__MISSING_BINARY__":
                    return await runner.run_command(
                        [str(root / "nonexistent_binary_12345.exe")],
                        cwd=root,
                        timeout=spec.timeout,
                        client_id=rec.owner_client_id,
                        run_id=rec.spool_run_id or rec.task_id,
                    )
                return await runner.run_command(
                    [sys.executable, "-u", "-c", spec.command],
                    cwd=root,
                    timeout=spec.timeout,
                    client_id=rec.owner_client_id,
                    run_id=rec.spool_run_id or rec.task_id,
                )

            async def scenario() -> None:
                mgr = TaskManager(
                    store,
                    runner,
                    artifacts_dir=root / "artifacts",
                    command_executor=exec_real,
                    max_global_concurrent=2,
                    max_per_client_concurrent=1,
                    poll_interval_seconds=0.05,
                )
                try:
                    # Process launch error
                    err_rec, _ = await mgr.submit(
                        owner_client_id="c-err",
                        profile="full",
                        spec=TaskSpec(kind="windows", command="__MISSING_BINARY__", timeout=10),
                        title="launch-error",
                    )

                    # Running task with grandchild process
                    run_cmd = (
                        "import subprocess, sys, time; from pathlib import Path; "
                        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
                        f"Path({str(pid_file)!r}).write_text(str(p.pid), encoding='utf-8'); "
                        "time.sleep(30)"
                    )
                    running_rec, _ = await mgr.submit(
                        owner_client_id="c-run",
                        profile="full",
                        spec=TaskSpec(kind="windows", command=run_cmd, timeout=30),
                        title="running-cancel",
                    )
                    # Queued behind running_rec for same client (max_per_client=1)
                    queued_rec, _ = await mgr.submit(
                        owner_client_id="c-run",
                        profile="full",
                        spec=TaskSpec(kind="windows", command="print('SHOULD_NOT_RUN')", timeout=10),
                        title="queued-cancel",
                    )

                    # Parallel task on another client
                    par_rec, _ = await mgr.submit(
                        owner_client_id="c-par",
                        profile="full",
                        spec=TaskSpec(kind="windows", command="import time; time.sleep(0.1); print('par-ok')", timeout=10),
                        title="parallel",
                    )

                    # Cancel queued task immediately before it starts
                    cancelled_q = mgr.cancel(queued_rec.task_id, owner_client_id="c-run")
                    self.assertEqual(cancelled_q["status"], STATUS_CANCELLED)

                    # Wait for grandchild pid file from running task
                    deadline = time.monotonic() + 8.0
                    while time.monotonic() < deadline and not pid_file.exists():
                        await asyncio.sleep(0.05)
                    self.assertTrue(pid_file.exists())
                    child_pid = int(pid_file.read_text(encoding="utf-8").strip())

                    # Cancel running task
                    mgr.cancel(running_rec.task_id, owner_client_id="c-run")

                    deadline = time.monotonic() + 8.0
                    while time.monotonic() < deadline:
                        r_err = store.get_task(err_rec.task_id)
                        r_run = store.get_task(running_rec.task_id)
                        r_par = store.get_task(par_rec.task_id)
                        if (
                            r_err and r_run and r_par
                            and r_err.status in TERMINAL_STATUSES
                            and r_run.status in TERMINAL_STATUSES
                            and r_par.status in TERMINAL_STATUSES
                        ):
                            break
                        await asyncio.sleep(0.05)

                    self.assertEqual(store.get_task(err_rec.task_id).status, STATUS_FAILED)  # type: ignore[union-attr]
                    self.assertEqual(store.get_task(running_rec.task_id).status, STATUS_CANCELLED)  # type: ignore[union-attr]
                    self.assertEqual(store.get_task(queued_rec.task_id).status, STATUS_CANCELLED)  # type: ignore[union-attr]
                    self.assertEqual(store.get_task(par_rec.task_id).status, STATUS_SUCCEEDED)  # type: ignore[union-attr]

                    await asyncio.sleep(0.2)
                    still_alive = False
                    if psutil.pid_exists(child_pid):
                        try:
                            still_alive = psutil.Process(child_pid).status() != psutil.STATUS_ZOMBIE
                        except psutil.Error:
                            still_alive = False
                    self.assertFalse(still_alive)
                    self.assertEqual(runner.active_run_ids(), frozenset())
                    self.assertEqual(len(store.list_tasks(status=STATUS_RUNNING)), 0)
                finally:
                    await mgr.close()
                    runner.close()

            self._run(scenario())

    def test_idempotency_conflict_and_deduplication(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = TaskStore(root / "tasks.sqlite3")
            runner = ProcessRunner(spool_dir=root / "spool", redactor=SecretRedactor())

            async def scenario() -> None:
                mgr = TaskManager(store, runner, artifacts_dir=root / "artifacts", auto_start=False)
                try:
                    t1, d1 = await mgr.submit(
                        owner_client_id="c1",
                        profile="allowlist",
                        spec=TaskSpec(kind="windows", command="echo one", timeout=10),
                        idempotency_key="same-key",
                    )
                    t2, d2 = await mgr.submit(
                        owner_client_id="c1",
                        profile="allowlist",
                        spec=TaskSpec(kind="windows", command="echo one", timeout=10),
                        idempotency_key="same-key",
                    )
                    self.assertFalse(d1)
                    self.assertTrue(d2)
                    self.assertEqual(t1.task_id, t2.task_id)

                    with self.assertRaises(IdempotencyConflictError) as ctx:
                        await mgr.submit(
                            owner_client_id="c1",
                            profile="allowlist",
                            spec=TaskSpec(kind="windows", command="echo TWO", timeout=10),
                            idempotency_key="same-key",
                        )
                    tool_err = classify_task_exception(ctx.exception, tool_name="task_start")
                    self.assertEqual(tool_err.code, "TASK_INVALID_ARGUMENT")
                    self.assertEqual(tool_err.category, "idempotency_conflict")
                finally:
                    await mgr.close()
                    runner.close()

            self._run(scenario())

    def test_shutdown_during_claim_leaves_zero_stuck_running_tasks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = TaskStore(root / "tasks.sqlite3")
            runner = ProcessRunner(spool_dir=root / "spool", redactor=SecretRedactor())
            claim_entered = threading.Event()
            release_claim = threading.Event()
            orig_pop = store.pop_next_runnable

            def slow_pop(*args, **kwargs):
                res = orig_pop(*args, **kwargs)
                if res is not None:
                    claim_entered.set()
                    release_claim.wait(timeout=2.0)
                return res

            store.pop_next_runnable = slow_pop  # type: ignore[method-assign]

            async def noop_exec(_rec, _spec):
                return CommandResult(0, "ok", "", False, False, False, 2, 0, "r1", 1)

            async def scenario() -> None:
                mgr = TaskManager(
                    store,
                    runner,
                    artifacts_dir=root / "artifacts",
                    command_executor=noop_exec,
                    poll_interval_seconds=0.05,
                    auto_start=False,
                )
                rec, _ = await mgr.submit(
                    owner_client_id="c1",
                    profile="full",
                    spec=TaskSpec(kind="windows", command="echo hi", timeout=10),
                    title="claim-race",
                )
                mgr.ensure_started()
                await asyncio.to_thread(claim_entered.wait, 2.0)
                # Close TaskManager WHILE pop_next_runnable is returning the newly claimed RUNNING record
                close_task = asyncio.create_task(mgr.close())
                await asyncio.sleep(0.05)
                release_claim.set()
                await close_task
                runner.close()

                after = store.get_task(rec.task_id)
                assert after is not None
                self.assertNotEqual(after.status, STATUS_RUNNING)
                self.assertEqual(after.status, STATUS_INTERRUPTED)
                self.assertEqual(len(store.list_tasks(status=STATUS_RUNNING)), 0)

            self._run(scenario())


if __name__ == "__main__":
    unittest.main()
