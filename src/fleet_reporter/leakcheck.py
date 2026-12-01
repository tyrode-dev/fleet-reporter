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


#: The fields of a snapshot that carry free text: every field the published schema types as a `label` (any text of
#: letters, digits and a few signs), as paths (`*` is any element of an array). Not here: the schema's own vocabulary
#: (statuses, kinds, transports, stages, reasons, the time), the words systemd supplies, and the ids the module itself
#: declares (the host, the Tern hosts, the units: a unit called `example-user-unit` must not make an account called
#: `example-user` a leak). `tests/test_leakcheck.py` walks the published schema and fails when a field of the schema
#: is neither listed here nor deliberately exempted, so a new free-text field cannot be left unsearched.
LABEL_PATHS: tuple[tuple[str, ...], ...] = (
    ("wireguard", "interfaces", "*", "name"),
    ("wireguard", "interfaces", "*", "peers", "*", "name"),
    ("tern", "hosts", "*", "version"),
    ("tern", "hosts", "*", "sessions", "*", "name"),
    ("tern", "hosts", "*", "clients", "*", "window"),
    ("tern", "hosts", "*", "clients", "*", "peer", "name"),
)


def _values_at(node: Any, path: tuple[str, ...]) -> list[str]:
    if not path:
        return [node] if isinstance(node, str) else []
    head, rest = path[0], path[1:]
    if head == "*":
        return [v for item in node for v in _values_at(item, rest)] if isinstance(node, list) else []
    if isinstance(node, dict) and head in node:
        return _values_at(node[head], rest)
    return []


def string_values(node: Any) -> list[str]:
    """The free-text values of a snapshot, lower-cased: those at `LABEL_PATHS`, never a key or a status word."""
    return [v.lower() for path in LABEL_PATHS for v in _values_at(node, path)]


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


def remove_snapshot(config_path: str) -> None:
    """The snapshot goes as soon as the check has read it, whatever the verdict. The unit keeps its runtime directory
    (it must agree with the sender's on everything that decides whether systemd keeps it private), so it is this
    program that removes the snapshot."""
    try:
        os.unlink(LeakCheckConfig.load(config_path).snapshot)
    except (OSError, ConfigError):
        pass


def run(config_path: str, write: Callable[[str], None]) -> int:
    """Always one line, whatever happens; the text of an exception is never written (it could carry a value)."""
    try:
        try:
            try:
                cfg = LeakCheckConfig.load(config_path)
            except ConfigError:
                write(rehearsal.leak_line(result="error", snapshot="absent", error="config", checked={}, found={}))
                return 1
            line = asyncio.run(check(cfg))
        finally:
            remove_snapshot(config_path)
    except Exception:  # noqa: BLE001
        write(rehearsal.leak_line(result="error", snapshot="absent", error="internal", checked={}, found={}))
        return 1
    write(line)
    return 0 if " result=pass " in line else 1
