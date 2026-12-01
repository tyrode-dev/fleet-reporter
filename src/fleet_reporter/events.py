"""The terminal event of an unsuccessful run: one journal line, a fixed vocabulary, no free text."""

from __future__ import annotations

import re
from collections.abc import Callable

from .format import STAGES

EVENT = "fleet.collector.terminal"
SECTION_RE = re.compile(r"wireguard|services|user-units|tern\.[a-z0-9-]{1,32}|sender")


class TerminalEvents:
    """Emits at most one event per section (and one for the sender), each from the closed lists."""

    def __init__(self, write: Callable[[str], None]) -> None:
        self._write = write
        self._sections: set[str] = set()
        self.refused = 0

    def emit(self, stage: str, reason: str, section: str) -> bool:
        if stage not in STAGES or reason not in STAGES[stage] or not SECTION_RE.fullmatch(section):
            raise ValueError("an event outside the closed lists")
        if section in self._sections:
            self.refused += 1
            return False
        self._sections.add(section)
        self._write(f"evt={EVENT} stage={stage} reason={reason} section={section}")
        return True

    @property
    def count(self) -> int:
        return len(self._sections)
