"""Values taken from a daemon's answer, reduced to what the snapshot may carry.

A label that looks like an address, or like an endpoint (a host and a port), is never emitted, whatever the
daemon called it: names and states only.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .format import normalise_label

ADDRESS_CHARS = re.compile(r"[0-9A-Fa-f:.]+")
#: A host and a port: a host made of letters, digits, dots and hyphens that contains a letter (so a time such as
#: `10:30` or a ratio is not one), a colon with nothing between, and a port of two to five digits, 10 to 65535.
#: The host may have any number of labels, so `localhost:443` counts as well as `db.example.test:8080`.
#: The match is zero-width (a lookahead at every start of a host), so a candidate that is rejected, such as an
#: out-of-range port, never hides one that overlaps it (`x:70000.b:80` holds the host `70000.b` and port 80).
ENDPOINT = re.compile(r"(?<![A-Za-z0-9.-])(?=[A-Za-z0-9.-]*[A-Za-z][A-Za-z0-9.-]*:([1-9][0-9]{1,4})(?![0-9A-Za-z]))")
WINDOW_RE = re.compile(r"[a-z][a-z0-9-]{0,31}")
VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,23}")


def looks_like_address(text: str) -> bool:
    """Whether any part of `text` reads as an IPv4 or IPv6 address, whatever punctuation surrounds it.

    Every stretch of address characters is tried at every start and length, so `see 2001:db8::5.` and
    `(192.0.2.7)` are found as well as a bare address.
    """
    for run in ADDRESS_CHARS.findall(text):
        for start in range(len(run)):
            for end in range(start + 2, min(len(run), start + 46) + 1):  # an address is at most 45 characters
                try:
                    ipaddress.ip_address(run[start:end])
                except ValueError:
                    continue
                return True
    return False


def looks_like_endpoint(text: str) -> bool:
    """Whether any part of `text` is a host followed by a port (`localhost:443`, `(db:5432)`, `see db:80.`)."""
    return any(int(m.group(1)) <= 65535 for m in ENDPOINT.finditer(text))


def safe_label(value: Any) -> str:
    """A name: a string, normalised to the schema's set, never address- or endpoint-shaped. Else `_`."""
    if not isinstance(value, str):
        return "_"
    label = normalise_label(value)
    # The whole value is examined as well as the label cut to 48 characters: a port after the cut must still count.
    shaped = looks_like_address(label) or looks_like_endpoint(label)
    head = value[:256]  # bounded: a daemon string can be long, and what follows is quadratic in the run length
    return "_" if shaped or looks_like_address(head) or looks_like_endpoint(head) else label


def window_word(value: Any) -> str:
    """Which session set a client sees: empty means the first; otherwise a lower-case word, or `other`."""
    if value is None or value == "":
        return "first"
    return value if isinstance(value, str) and WINDOW_RE.fullmatch(value) else "other"


def version_word(value: Any) -> str:
    if isinstance(value, str) and VERSION_RE.fullmatch(value) and not looks_like_address(value):
        return value
    return "unknown"
