"""Unit states from `systemctl show`: the sender reads system units, the carrier collector user units."""

from __future__ import annotations

import re
import time

from .children import run_child
from .format import WORD_RE, normalise_label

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


def word(value: str | None) -> str:
    text = (value or "").strip().lower()
    text = re.sub(r"[^a-z-]", "-", text)[:24]
    return text if WORD_RE.fullmatch(text) else "unknown"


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
    active = word(props.get("ActiveState"))
    since: int | None = None
    entered = props.get("ActiveEnterTimestampMonotonic", "0")
    if active in ("active", "reloading") and entered.isdigit() and int(entered) > 0:
        since = max(0, int((now_us - int(entered)) // 1_000_000))
    return {
        "id": unit_id(name),
        "scope": scope,
        "load": word(props.get("LoadState")),
        "active": active,
        "sub": word(props.get("SubState")),
        "result": word(props.get("Result")),
        "sinceS": since,
    }
