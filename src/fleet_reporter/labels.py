"""Values taken from a daemon's answer, reduced to what the snapshot may carry.

A label that looks like an address is never emitted, whatever the daemon called it: names and states only.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .format import normalise_label

ADDRESS_CHARS = re.compile(r"[0-9A-Fa-f:.]+")
WINDOW_RE = re.compile(r"[a-z][a-z0-9-]{0,31}")
VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,23}")


def looks_like_address(text: str) -> bool:
    """Whether any part of `text` reads as an IPv4 or IPv6 address, whatever punctuation surrounds it.

    Every stretch of address characters is tried at every start and length, so `see 2001:db8::5.` and
    `(192.0.2.7)` are found as well as a bare address.
    """
    for run in ADDRESS_CHARS.findall(text):
        for start in range(len(run)):
            for end in range(start + 2, len(run) + 1):
                try:
                    ipaddress.ip_address(run[start:end])
                except ValueError:
                    continue
                return True
    return False


def safe_label(value: Any) -> str:
    """A name: a string, normalised to the schema's set, and never address-shaped. Anything else is `_`."""
    if not isinstance(value, str):
        return "_"
    label = normalise_label(value)
    return "_" if looks_like_address(label) else label


def window_word(value: Any) -> str:
    """Which session set a client sees: empty means the first; otherwise a lower-case word, or `other`."""
    if value is None or value == "":
        return "first"
    return value if isinstance(value, str) and WINDOW_RE.fullmatch(value) else "other"


def version_word(value: Any) -> str:
    if isinstance(value, str) and VERSION_RE.fullmatch(value) and not looks_like_address(value):
        return value
    return "unknown"
