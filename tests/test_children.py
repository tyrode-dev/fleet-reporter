"""A child run settles exactly once, whichever way it fails and however late the failure arrives."""

import asyncio
import gc
import sys
import unittest

import support  # noqa: F401  (puts src/ on the path)
from fleet_reporter import children
from fleet_reporter.children import ChildResult, Settler, run_child

PY = sys.executable


class Recording(Settler[ChildResult]):
    """A Settler that remembers every attempt, in order, so the test can see which one won."""

    instances: list["Recording"] = []

    def __init__(self) -> None:
        super().__init__()
        self.attempts: list[ChildResult] = []
        Recording.instances.append(self)

    def settle(self, value: ChildResult) -> bool:
        self.attempts.append(value)
        return super().settle(value)


def child(code: str, **kw: float) -> tuple[list[str], dict[str, float]]:
    return [PY, "-c", code], {"timeout_s": 3, "max_bytes": 1000, **kw}


class Run(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        Recording.instances.clear()
        self.unhandled: list[dict[str, object]] = []
        self._original = children.Settler
        children.Settler = Recording  # type: ignore[misc]

    def tearDown(self) -> None:
        children.Settler = self._original  # type: ignore[misc]

    async def asyncSetUp(self) -> None:
        asyncio.get_running_loop().set_exception_handler(lambda loop, context: self.unhandled.append(context))

    async def settle_check(self, code: str, expect: str, **kw: float) -> ChildResult:
        argv, args = child(code, **kw)
        result = await run_child(argv, **args)  # type: ignore[arg-type]
        self.assertEqual(result.outcome, expect)
        (rec,) = Recording.instances
        # The returned result is the first attempt, whatever came after it.
        self.assertIs(rec.attempts[0], result)
        self.assertTrue(rec._future.done())
        gc.collect()
        await asyncio.sleep(0)
        self.assertEqual(self.unhandled, [])
        return result

    async def test_success_returns_the_output(self) -> None:
        result = await self.settle_check("print('hi')", "ok")
        self.assertEqual(result.stdout, b"hi\n")
        self.assertEqual(len(Recording.instances[0].attempts), 1)

    async def test_non_zero_exit(self) -> None:
        result = await self.settle_check("import sys; print('x'); sys.exit(3)", "exit-failure")
        self.assertEqual(result.returncode, 3)
        self.assertEqual(result.stdout, b"")

    async def test_killed_by_a_signal(self) -> None:
        result = await self.settle_check("import os, signal; os.kill(os.getpid(), signal.SIGKILL)", "exit-failure")
        self.assertEqual(result.returncode, -9)

    async def test_a_binary_that_does_not_exist_fails_to_spawn(self) -> None:
        result = await run_child(["/nonexistent/fleet-reporter-test"], timeout_s=3, max_bytes=10)
        self.assertEqual(result.outcome, "spawn-failure")
        self.assertEqual(len(Recording.instances[0].attempts), 1)
        self.assertEqual(self.unhandled, [])

    async def test_a_hung_child_is_killed_at_the_deadline(self) -> None:
        await self.settle_check("import time; time.sleep(60)", "timeout", timeout_s=0.3)

    async def test_output_over_the_limit_settles_once_and_the_later_exit_is_ignored(self) -> None:
        await self.settle_check(
            "import sys, time; sys.stdout.write('x' * 5000); sys.stdout.flush(); time.sleep(60)",
            "oversize",
            max_bytes=100,
        )
        rec = Recording.instances[0]
        # The kill makes the child exit non-zero: that second report must have been dropped.
        self.assertGreaterEqual(rec.ignored, 1)
        self.assertEqual(rec.attempts[0].outcome, "oversize")

    async def test_stdout_closed_early_then_failure_after_the_deadline(self) -> None:
        code = "import os, time; os.close(1); time.sleep(60)"
        await self.settle_check(code, "timeout", timeout_s=0.4)

    async def test_the_pipe_closes_and_the_child_exits_non_zero_one_report_only(self) -> None:
        code = "import os, sys; os.write(1, b'partial'); os.close(1); sys.exit(7)"
        result = await self.settle_check(code, "exit-failure")
        self.assertEqual(result.returncode, 7)

    async def test_a_grandchild_holding_the_pipe_is_bounded_by_the_deadline(self) -> None:
        code = "import subprocess, sys; subprocess.Popen(['sleep', '30']); sys.exit(0)"
        await self.settle_check(code, "timeout", timeout_s=0.5)

    async def test_a_late_failure_after_a_timeout_is_dropped(self) -> None:
        # The killed child reports a failure after the deadline has already settled the run.
        result = await self.settle_check("import time; time.sleep(60)", "timeout", timeout_s=0.3)
        rec = Recording.instances[0]
        self.assertEqual(result.outcome, "timeout")
        self.assertGreaterEqual(rec.ignored, 1)
        self.assertEqual(rec.attempts[0].outcome, "timeout")


class SettlerRules(unittest.IsolatedAsyncioTestCase):
    async def test_the_first_settlement_wins_and_later_ones_are_counted(self) -> None:
        s: Settler[str] = Settler()
        self.assertTrue(s.settle("first"))
        self.assertFalse(s.settle("second"))
        self.assertFalse(s.settle("third"))
        self.assertEqual(await s.wait(), "first")
        self.assertEqual(s.ignored, 2)


if __name__ == "__main__":
    unittest.main()
