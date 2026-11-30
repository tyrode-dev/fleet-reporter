"""`fleet-status-rehearsal-result`: what the LATEST rehearsal run said, in plain words. Reads, changes nothing.

The verdict is for the sender unit's latest run, not for the newest line in the journal: the service manager says when
that run started and how it ended (no privilege needed), and a rehearsal line counts only if it was written by that
run and is recent (a few intervals of the timer). A run that timed out or failed without writing a line, or no run at
all for a long time, is NOT PASSED with a reason of its own; the same holds for the leak check's own unit and line.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TextIO

from . import rehearsal
from .config import ConfigError, ResultConfig

JOURNAL_LINES = 400
READ_TIMEOUT_S = 20
#: The leak check must follow the sender's line and not be older than this (microseconds of journal time).
LEAK_WINDOW_US = 300 * 1_000_000
WORD = re.compile(r"[a-z][a-z-]{0,23}")
RUNNING = ("activating", "active", "reloading", "deactivating", "refreshing")
#: A leak check that exits 1 because it found something has still written its line: those two are readable.
READABLE_RESULTS = ("success", "exit-code")


@dataclass(frozen=True)
class Run:
    """The latest run of a unit, from the service manager: when it was last activated (left `inactive`, whether or not
    its program ever started) and when it last ended."""

    active: str
    result: str
    started_s: int | None  # seconds since the epoch; None: the unit has not run since the machine started
    ended_s: int | None


def _entries(cfg: ResultConfig, unit: str) -> list[tuple[int, str]]:
    done = subprocess.run(  # noqa: S603 - the program is the configured journalctl, the arguments are fixed
        [cfg.journalctl, "--no-pager", "-o", "json", "-n", str(JOURNAL_LINES), "-u", unit],
        capture_output=True,
        timeout=READ_TIMEOUT_S,
        check=False,
    )
    if done.returncode != 0:
        raise OSError("journal")
    out = []
    for raw in done.stdout.splitlines():
        try:
            entry = json.loads(raw)
            message, moment = entry["MESSAGE"], int(entry["__REALTIME_TIMESTAMP"])
        except (ValueError, KeyError, TypeError):
            continue
        if isinstance(message, str):
            out.append((moment, message))
    return out


def _last(entries: list[tuple[int, str]], prefix: str) -> tuple[int, dict[str, str]] | None:
    for moment, message in reversed(entries):
        tokens = rehearsal.parse_line(prefix, message)
        if tokens is not None:
            return moment, tokens
    return None


def _seconds(text: str) -> int | None:
    """`systemctl show --timestamp=unix` writes `@<seconds>`, or nothing when the event never happened."""
    match = re.fullmatch(r"@([0-9]{1,12})", text.strip())
    return int(match.group(1)) if match and int(match.group(1)) > 0 else None


def _run(cfg: ResultConfig, unit: str) -> Run:
    done = subprocess.run(  # noqa: S603 - the program is the configured systemctl, the arguments are fixed
        [
            cfg.systemctl,
            "show",
            "--no-pager",
            "--timestamp=unix",
            "-p",
            "ActiveState",
            "-p",
            "Result",
            "-p",
            "InactiveExitTimestamp",
            "-p",
            "InactiveEnterTimestamp",
            "--",
            unit,
        ],
        capture_output=True,
        timeout=READ_TIMEOUT_S,
        check=False,
    )
    if done.returncode != 0:
        raise OSError("manager")
    props = {}
    for line in done.stdout.decode("utf-8", "replace").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            props[key] = value
    active, result = props.get("ActiveState", ""), props.get("Result", "")
    return Run(
        active if WORD.fullmatch(active) else "unknown",
        result if WORD.fullmatch(result) else "unknown",
        _seconds(props.get("InactiveExitTimestamp", "")),
        _seconds(props.get("InactiveEnterTimestamp", "")),
    )


def _verdict(
    cfg: ResultConfig,
    sender_run: Run,
    leak_run: Run,
    sender: tuple[int, dict[str, str]] | None,
    leak: tuple[int, dict[str, str]] | None,
    now_s: float,
) -> tuple[dict[str, str] | None, dict[str, str] | None, list[str]]:
    """The lines that belong to the latest runs, and the reasons of their own for the ones that do not."""
    reasons: list[str] = []
    if sender_run.active in RUNNING:
        reasons.append("a sender run is in progress: read the result when it has finished")
        sender = None
    elif sender_run.started_s is None:
        reasons.append("the sender has not run since the machine started")
        sender = None
    else:
        if sender_run.result != "success":
            reasons.append(f"the sender's latest run did not succeed (result {sender_run.result})")
        if sender is not None and sender[0] // 1_000_000 < sender_run.started_s:
            reasons.append("no rehearsal line is newer than the sender's latest start: that run wrote none")
            sender = None
        elif sender is not None and now_s - sender[0] / 1_000_000 > cfg.max_age_s:
            reasons.append(f"the newest rehearsal line is older than {cfg.max_age_s} s (a few intervals of the timer)")
            sender = None
    if sender is None:
        return None, None, reasons
    if leak_run.active in RUNNING:
        reasons.append("the leak check is still running")
        leak = None
    elif leak_run.started_s is None or leak_run.started_s < (sender_run.started_s or 0):
        leak = None  # it did not run after the latest sender run: judged as "has not reported"
    elif leak_run.result not in READABLE_RESULTS:
        reasons.append(f"the leak check's latest run did not end normally (result {leak_run.result})")
        leak = None
    elif leak is not None and leak[0] // 1_000_000 < leak_run.started_s:
        leak = None
    if sender is not None and leak is not None and not (0 <= leak[0] - sender[0] <= LEAK_WINDOW_US):
        leak = None  # a leak line that does not belong to this sender line is no evidence
    return sender[1], leak[1] if leak else None, reasons


def run(config_path: str, out: TextIO, now: Callable[[], float] = time.time) -> int:
    try:
        cfg = ResultConfig.load(config_path)
    except ConfigError:
        out.write("rehearsal: the command's configuration is unreadable\n")
        return 2
    try:
        sender_run, leak_run = _run(cfg, cfg.sender_unit), _run(cfg, cfg.leak_unit)
        sender = _last(_entries(cfg, cfg.sender_unit), rehearsal.SENDER_PREFIX)
        leak = _last(_entries(cfg, cfg.leak_unit), rehearsal.LEAK_PREFIX)
    except (OSError, subprocess.TimeoutExpired):
        out.write(
            "rehearsal: the journal or the service manager could not be read (the account needs to read the journal)\n"
        )
        return 2
    sender_tokens, leak_tokens, reasons = _verdict(cfg, sender_run, leak_run, sender, leak, now())
    problems = reasons + rehearsal.judge(sender_tokens, leak_tokens, declared_user_units=cfg.user_units_declared)
    if not problems:
        out.write(
            "rehearsal: PASSED, for the sender's latest run. Every section is ok, the snapshot is valid and its "
            "signature verified, the leak check found nothing, and the user units were read.\n"
        )
        return 0
    out.write("rehearsal: NOT PASSED\n")
    for problem in problems:
        out.write(f"  - {problem}\n")
    return 1
