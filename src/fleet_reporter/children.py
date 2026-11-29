"""Running one child process so that its run settles exactly once.

A child can fail in several ways at once: its output can overflow while it is still running, it
can be killed by the deadline just as it exits, its pipe can close before it exits, it can fail
to start. Each of those is an event on its own task. All of them report to one `Settler`; the
first report is the outcome of the run and every later one is counted and dropped. No failure
is ever raised out of a task, so none can become an unhandled exception.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

Outcome = Literal["ok", "exit-failure", "timeout", "oversize", "spawn-failure"]


class Settler[T]:
    """A single-assignment result: the first `settle` wins, later ones are counted and ignored."""

    def __init__(self) -> None:
        self._future: asyncio.Future[T] = asyncio.get_running_loop().create_future()
        self.ignored = 0

    def settle(self, value: T) -> bool:
        if self._future.done():
            self.ignored += 1
            return False
        self._future.set_result(value)
        return True

    async def wait(self) -> T:
        return await self._future


@dataclass(frozen=True)
class ChildResult:
    outcome: Outcome
    stdout: bytes = b""
    returncode: int | None = None


def _kill_group(proc: asyncio.subprocess.Process, *, sweep: bool = False) -> None:
    """The child leads its own session, so its whole group goes with it.

    Once the child has been reaped its process id may in principle belong to someone else, so a
    reaped child is left alone, except in the final sweep right after the run, which exists to
    take down a grandchild still holding the pipe (the group id cannot be reused while a member lives).
    """
    if proc.returncode is not None and not sweep:
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)
    if proc.returncode is None:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()


async def run_child(
    argv: Sequence[str],
    *,
    timeout_s: float,
    max_bytes: int,
    env: Mapping[str, str] | None = None,
) -> ChildResult:
    """Run `argv` with no input, collect at most `max_bytes` of standard output, and settle once."""
    settler: Settler[ChildResult] = Settler()
    self_tasks: list[asyncio.Task[None]] = []
    proc: asyncio.subprocess.Process | None = None
    try:
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                env=None if env is None else dict(env),
                start_new_session=True,
            )
        except (OSError, ValueError):
            settler.settle(ChildResult("spawn-failure"))
        else:
            self_tasks = _watch(proc, settler, timeout_s, max_bytes)
        return await settler.wait()
    finally:
        if proc is not None:
            _kill_group(proc, sweep=True)
        if self_tasks:
            self_tasks[-1].cancel()  # the deadline
            # Let the reader and the waiter finish on their own: whatever they still report is dropped by the settler.
            with contextlib.suppress(Exception):
                await asyncio.wait_for(asyncio.gather(*self_tasks[:-1], return_exceptions=True), 5)
            for task in self_tasks:
                task.cancel()
            await asyncio.gather(*self_tasks, return_exceptions=True)


def _watch(
    proc: asyncio.subprocess.Process, settler: Settler[ChildResult], timeout_s: float, max_bytes: int
) -> list[asyncio.Task[None]]:
    buffer = bytearray()
    drained = asyncio.Event()

    async def read() -> None:
        try:
            stream = proc.stdout
            if stream is None:
                raise OSError("no pipe")
            while chunk := await stream.read(65536):
                buffer.extend(chunk)
                if len(buffer) > max_bytes:
                    settler.settle(ChildResult("oversize"))
                    _kill_group(proc)
                    break
        except Exception:  # a read error on the pipe is an outcome, not an exception
            settler.settle(ChildResult("exit-failure"))
        finally:
            drained.set()

    async def wait() -> None:
        try:
            code = await proc.wait()
            await drained.wait()
            if code == 0:
                settler.settle(ChildResult("ok", bytes(buffer), code))
            else:
                settler.settle(ChildResult("exit-failure", b"", code))
        except Exception:
            settler.settle(ChildResult("exit-failure"))

    async def deadline() -> None:
        await asyncio.sleep(timeout_s)
        settler.settle(ChildResult("timeout"))
        _kill_group(proc)

    return [asyncio.ensure_future(read()), asyncio.ensure_future(wait()), asyncio.ensure_future(deadline())]
