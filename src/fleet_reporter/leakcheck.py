"""The leak check of a rehearsal: search the snapshot for everything the machine says must never appear.

It writes one line of counts per class (`rehearsal.leak_line`), never the item. Reading the machine's tunnel
state needs a capability, so the unit that runs this is a dynamic user with that one capability, sandboxed, and
without any network. It searches the string VALUES of the snapshot, never its keys.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from collections.abc import Callable
from typing import Any

from . import inventory, rehearsal
from .children import run_child
from .config import ConfigError, LeakCheckConfig
from .format import MAX_BODY_BYTES

WG_TIMEOUT_S = 10
WG_MAX_BYTES = 256 * 1024


async def _wg(cfg: LeakCheckConfig, what: str) -> str:
    result = await run_child([cfg.wg, "show", "all", what], timeout_s=WG_TIMEOUT_S, max_bytes=WG_MAX_BYTES)
    if result.outcome != "ok":
        raise inventory.InventoryError(what)
    return result.stdout.decode("utf-8", "strict")


async def items(cfg: LeakCheckConfig) -> dict[str, dict[str, list[str]]]:
    """class -> item -> the strings to search for (each in the forms a label can give it)."""
    try:
        peers, public, endpoints, allowed = await asyncio.gather(
            _wg(cfg, "peers"), _wg(cfg, "public-key"), _wg(cfg, "endpoints"), _wg(cfg, "allowed-ips")
        )
        keys = {*cfg.keys, *inventory.parse_peers(peers), *inventory.parse_public_keys(public)}
        hosts = {*cfg.endpoint_hosts, *inventory.parse_endpoints(endpoints)}
        addresses = {*cfg.addresses, *inventory.parse_allowed_ips(allowed)}
    except (UnicodeDecodeError, ValueError) as exc:
        raise inventory.InventoryError("encoding") from exc
    return {
        "keys": {k: inventory.key_needles(k) for k in keys},
        "endpoints": {h: [f for t in inventory.spellings(h) for f in inventory.label_forms(t)] for h in hosts},
        "addresses": {a: n for a in addresses if (n := inventory.address_needles(a))},
        "accounts": {a: inventory.label_forms(a) for a in cfg.accounts if a},
        "homes": {h: inventory.label_forms(h) for h in cfg.homes if h},
    }


#: A needle this short is searched as a whole word (an account called `ok` is not "found" inside `token`); a
#: longer one is searched as a substring, because a key inside a longer run of letters is still a leak.
WHOLE_WORD_BELOW = 12


#: The fields of a snapshot that carry text a daemon, a tunnel or a client chose: every `name` (interface, peer,
#: session, claimed device) and the daemon's `version`. The rest is the format's own vocabulary (statuses, kinds,
#: states) or what the module itself declared (the host, unit and host ids): neither can carry a leak.
TEXT_FIELDS = ("name", "version")


def string_values(node: Any) -> list[str]:
    """The text values of a snapshot, lower-cased: only those of `TEXT_FIELDS`, never a key, never a status word."""
    out: list[str] = []
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            for key, value in item.items():
                if key in TEXT_FIELDS and isinstance(value, str):
                    out.append(value.lower())
                else:
                    stack.append(value)
    return out


def found_in(needles: list[str], values: list[str]) -> bool:
    for needle in needles:
        n = needle.lower()
        if not n:
            continue
        if len(n) >= WHOLE_WORD_BELOW:
            if any(n in v for v in values):
                return True
            continue
        pattern = re.compile(r"(?<![a-z0-9])" + re.escape(n) + r"(?![a-z0-9])")
        if any(pattern.search(v) for v in values):
            return True
    return False


def read_snapshot(path: str) -> list[str] | None:
    """The snapshot's text values, or None when it is absent or is not a JSON document."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        data = os.read(fd, MAX_BODY_BYTES * 2)
    finally:
        os.close(fd)
    try:
        return string_values(json.loads(data.decode("utf-8")))
    except ValueError:
        return None


async def check(cfg: LeakCheckConfig) -> str:
    """The line for this run."""
    values = read_snapshot(cfg.snapshot)
    snapshot = "present" if values is not None else "absent"
    empty = {name: 0 for name in rehearsal.LEAK_CLASSES}
    try:
        inv = await items(cfg)
    except inventory.InventoryError:
        return rehearsal.leak_line(result="error", snapshot=snapshot, error="inventory", checked=empty, found=empty)
    checked = {name: len(entries) for name, entries in inv.items()}
    if values is None:
        return rehearsal.leak_line(result="error", snapshot="absent", error="snapshot", checked=checked, found=empty)
    found = {name: sum(1 for needles in entries.values() if found_in(needles, values)) for name, entries in inv.items()}
    result = "pass" if not any(found.values()) else "fail"
    return rehearsal.leak_line(result=result, snapshot=snapshot, error="none", checked=checked, found=found)


def run(config_path: str, write: Callable[[str], None]) -> int:
    """Always one line, whatever happens; the text of an exception is never written (it could carry a value)."""
    try:
        try:
            cfg = LeakCheckConfig.load(config_path)
        except ConfigError:
            write(rehearsal.leak_line(result="error", snapshot="absent", error="config", checked={}, found={}))
            return 1
        line = asyncio.run(check(cfg))
    except Exception:  # noqa: BLE001
        write(rehearsal.leak_line(result="error", snapshot="absent", error="internal", checked={}, found={}))
        return 1
    write(line)
    return 0 if " result=pass " in line else 1
