"""`fleet-status-rehearsal-result`: what the last rehearsal said, in plain words. Reads the journal, changes nothing."""

from __future__ import annotations

import json
import subprocess
from typing import TextIO

from . import rehearsal
from .config import ConfigError, ResultConfig

JOURNAL_LINES = 400
READ_TIMEOUT_S = 20
#: The leak check must follow the sender's line and not be older than this (microseconds of journal time).
LEAK_WINDOW_US = 300 * 1_000_000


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


def run(config_path: str, out: TextIO) -> int:
    try:
        cfg = ResultConfig.load(config_path)
    except ConfigError:
        out.write("rehearsal: the command's configuration is unreadable\n")
        return 2
    try:
        sender = _last(_entries(cfg, cfg.sender_unit), rehearsal.SENDER_PREFIX)
        leak = _last(_entries(cfg, cfg.leak_unit), rehearsal.LEAK_PREFIX)
    except (OSError, subprocess.TimeoutExpired):
        out.write("rehearsal: the journal could not be read (the account needs to read the journal)\n")
        return 2
    if sender is not None and leak is not None and not (0 <= leak[0] - sender[0] <= LEAK_WINDOW_US):
        leak = None  # a leak line that does not belong to this sender line is no evidence
    problems = rehearsal.judge(
        sender[1] if sender else None, leak[1] if leak else None, declared_user_units=cfg.user_units_declared
    )
    if not problems:
        out.write(
            "rehearsal: PASSED. Every section is ok, the snapshot is valid and its signature verified, "
            "the leak check found nothing, and the user units were read.\n"
        )
        return 0
    out.write("rehearsal: NOT PASSED\n")
    for problem in problems:
        out.write(f"  - {problem}\n")
    return 1
