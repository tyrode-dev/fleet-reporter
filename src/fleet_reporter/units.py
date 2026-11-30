"""Unit states from `systemctl show`: the sender reads system units, the carrier collector user units."""

from __future__ import annotations

import re
import time

from .children import run_child
from .format import normalise_label

PROPERTIES = ("Id", "LoadState", "ActiveState", "SubState", "Result", "ActiveEnterTimestampMonotonic")
SHOW_TIMEOUT_S = 10
SHOW_MAX_BYTES = 64 * 1024
UNIT_RE = re.compile(r"[A-Za-z0-9:_.@\\-]{1,200}\.(service|socket|timer|target|mount|path)")


class ShowError(Exception):
    """`systemctl show` did not give the answer. `reason` is one of the `collect` reasons."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def parse_show(text: str) -> dict[str, dict[str, str]]:
    units: dict[str, dict[str, str]] = {}
    for block in text.split("\n\n"):
        props: dict[str, str] = {}
        for line in block.splitlines():
            key, sep, value = line.partition("=")
            if sep:
                props[key] = value
        if "Id" in props:
            units[props["Id"]] = props
    return units


async def show(systemctl: str, names: list[str], *, user: bool) -> dict[str, dict[str, str]]:
    """The properties of each named unit. A unit that is not loaded is still answered (`LoadState=not-found`)."""
    if not names:
        return {}
    if not all(UNIT_RE.fullmatch(name) for name in names):
        raise ShowError("unavailable")
    argv = [systemctl, *(["--user"] if user else []), "show", "--no-pager"]
    for prop in PROPERTIES:
        argv += ["-p", prop]
    argv += ["--", *names]
    result = await run_child(argv, timeout_s=SHOW_TIMEOUT_S, max_bytes=SHOW_MAX_BYTES)
    if result.outcome == "timeout":
        raise ShowError("timeout")
    if result.outcome == "exit-failure" or result.outcome == "oversize":
        raise ShowError("exit-failure")
    if result.outcome != "ok":
        raise ShowError("unavailable")
    parsed = parse_show(result.stdout.decode("utf-8", "replace"))
    if any(name not in parsed for name in names):
        raise ShowError("unavailable")
    return parsed


#: The service manager's own vocabulary for each state word. A word outside it (a user manager belongs to the
#: account that runs it, and could say anything) is written as `unknown`, never passed on.
VOCABULARY: dict[str, frozenset[str]] = {
    "load": frozenset("stub loaded not-found bad-setting error merged masked".split()),
    "active": frozenset("active reloading inactive failed activating deactivating maintenance refreshing".split()),
    "sub": frozenset(
        """dead condition start-chown-permissions start-pre start start-post running exited reload reload-signal
        reload-notify stop stop-watchdog stop-sigterm stop-sigkill stop-post final-watchdog final-sigterm final-sigkill
        failed dead-before-auto-restart failed-before-auto-restart dead-resources-pinned auto-restart
        auto-restart-queued cleaning start-chown stop-pre stop-pre-sigterm stop-pre-sigkill listening waiting elapsed
        active mounting mounting-done mounted remounting remounting-sigterm remounting-sigkill unmounting
        unmounting-sigterm unmounting-sigkill abandoned activating-done deactivating-sigterm deactivating-sigkill
        tentative plugged""".split()
    ),
    "result": frozenset(
        """success resources protocol timeout exit-code signal core-dump watchdog start-limit-hit oom-kill
        skip-condition exec-condition trigger-limit-hit service-failed-permanent service-start-limit-hit
        unit-start-limit-hit exceeded""".split()
    ),
}


def state_word(field: str, value: str | None) -> str:
    """A state word of `field` from the manager's fixed vocabulary (see `VOCABULARY`), else `unknown`."""
    text = (value or "").strip().lower()
    return text if text in VOCABULARY[field] else "unknown"


def unit_id(name: str) -> str:
    return normalise_label(name.removesuffix(".service"))


def unknown_entry(name: str, scope: str) -> dict[str, object]:
    """A declared unit whose state could not be read: listed, with every state `unknown`."""
    return {
        "id": unit_id(name),
        "scope": scope,
        "load": "unknown",
        "active": "unknown",
        "sub": "unknown",
        "result": "unknown",
        "sinceS": None,
    }


def entry(name: str, props: dict[str, str], scope: str, mono_s: float | None = None) -> dict[str, object]:
    """The `services.units` entry of one unit."""
    now_us = (time.clock_gettime(time.CLOCK_MONOTONIC) if mono_s is None else mono_s) * 1_000_000
    active = state_word("active", props.get("ActiveState"))
    since: int | None = None
    entered = props.get("ActiveEnterTimestampMonotonic", "0")
    if active in ("active", "reloading") and entered.isdigit() and int(entered) > 0:
        since = max(0, int((now_us - int(entered)) // 1_000_000))
    return {
        "id": unit_id(name),
        "scope": scope,
        "load": state_word("load", props.get("LoadState")),
        "active": active,
        "sub": state_word("sub", props.get("SubState")),
        "result": state_word("result", props.get("Result")),
        "sinceS": since,
    }
