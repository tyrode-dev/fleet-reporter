"""The leak check of a rehearsal: search the snapshot for everything the machine says must never appear.

It writes one line of counts per class (`rehearsal.leak_line`), never the item. Reading the machine's tunnel
state needs a capability, so the unit that runs this is root-only, sandboxed, and without any network.
"""

from __future__ import annotations

import asyncio
import os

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
    """class -> item -> the strings to search for."""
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
        "endpoints": {h: inventory.spellings(h) for h in hosts},
        "addresses": {a: n for a in addresses if (n := inventory.address_needles(a))},
        "accounts": {a: [a] for a in cfg.accounts if a},
        "homes": {h: [h] for h in cfg.homes if h},
    }


def read_snapshot(path: str) -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        data = os.read(fd, MAX_BODY_BYTES * 2)
    finally:
        os.close(fd)
    return data.decode("utf-8", "replace").lower()


async def check(cfg: LeakCheckConfig) -> str:
    """The line for this run."""
    text = read_snapshot(cfg.snapshot)
    snapshot = "present" if text is not None else "absent"
    empty = {name: 0 for name in rehearsal.LEAK_CLASSES}
    try:
        inv = await items(cfg)
    except inventory.InventoryError:
        return rehearsal.leak_line(result="error", snapshot=snapshot, error="inventory", checked=empty, found=empty)
    checked = {name: len(entries) for name, entries in inv.items()}
    if text is None:
        return rehearsal.leak_line(result="error", snapshot="absent", error="snapshot", checked=checked, found=empty)
    found = {
        name: sum(1 for needles in entries.values() if any(n.lower() in text for n in needles))
        for name, entries in inv.items()
    }
    result = "pass" if not any(found.values()) else "fail"
    return rehearsal.leak_line(result=result, snapshot=snapshot, error="none", checked=checked, found=found)


def run(config_path: str, write) -> int:
    try:
        cfg = LeakCheckConfig.load(config_path)
    except ConfigError:
        write(rehearsal.leak_line(result="error", snapshot="absent", error="config", checked={}, found={}))
        return 1
    line = asyncio.run(check(cfg))
    write(line)
    return 0 if " result=pass " in line else 1
