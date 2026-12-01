"""The collectors: each prints one JSON fragment on standard output and writes nothing else.

A collector builds its fragment from an allow-list. A failure it can name is a fragment
`{"error": "<reason>"}` and exit status 0; anything else (a crash, a kill, a timeout of the unit)
is left to systemd's recorded result, which the sender reads.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
import time
from collections.abc import Awaitable, Callable
from typing import Any

from . import units
from .children import ChildResult, run_child
from .config import SystemUnitsConfig, TernConfig, UserUnitsConfig, WireguardConfig
from .format import LIMITS
from .labels import looks_like_address, looks_like_endpoint, over_budget, safe_label, version_word, window_word

CHILD_TIMEOUT_S = 5
MAX_CHILD_BYTES = 1024 * 1024
# The interface line of `wg show <interface> dump`: private key, public key, listen port, firewall mark.
# A key is 44 base64 characters or `(none)`. Only the shape is tested; the values are never kept.
_KEY = r"[A-Za-z0-9+/]{43}=|\(none\)"
HEADER_SHAPE = tuple(re.compile(p) for p in (_KEY, _KEY, r"[0-9]{1,5}", r"off|0x[0-9a-fA-F]{1,8}"))
#: The name is captured whole: the label filter examines all of it, and only then is it cut to the schema's length.
CLAIMED_RE = re.compile(r"tern@(?P<name>[A-Za-z0-9._-]+)")


class Unavailable(Exception):
    """The daemon or interface did not answer. `reason` is `unavailable`, `timeout` or `exit-failure`."""

    def __init__(self, reason: str = "unavailable") -> None:
        super().__init__(reason)
        self.reason = reason


def _answer(result: ChildResult) -> bytes:
    if result.outcome == "timeout":
        raise Unavailable("timeout")
    if result.outcome != "ok":
        raise Unavailable("unavailable")
    return result.stdout


async def wireguard(cfg: WireguardConfig, now: float) -> dict[str, Any]:
    async def one(name: str, peers: dict[str, tuple[str, bool]]) -> dict[str, Any]:
        result = await run_child([cfg.wg, "show", name, "dump"], timeout_s=CHILD_TIMEOUT_S, max_bytes=MAX_CHILD_BYTES)
        text = _answer(result).decode("utf-8", "replace")
        # The first line is the interface itself and carries its private key: it is dropped before anything else is
        # read. Only its shape is checked (private key, public key, port, firewall mark), and no field is kept.
        header, newline, rest = text.partition("\n")
        columns = header.split("\t")
        shaped = (
            bool(newline)
            and len(columns) == 4
            and all(p.fullmatch(c) for p, c in zip(HEADER_SHAPE, columns, strict=True))
        )
        del text, header, columns
        if not shaped:
            raise Unavailable
        out = []
        for line in rest.splitlines():
            fields = line.split("\t")
            if len(fields) < 8:
                raise Unavailable
            try:
                handshake, rx, tx = int(fields[4]), int(fields[5]), int(fields[6])
            except ValueError:
                raise Unavailable from None
            declared = peers.get(fields[0])
            out.append(
                {
                    "name": declared[0] if declared else "unknown",
                    "lastHandshakeAgeS": None if handshake == 0 else max(0, int(now) - handshake),
                    "keepalive": bool(declared and declared[1]),
                    "rxBytes": rx,
                    "txBytes": tx,
                }
            )
        return {"name": safe_label(name), "peers": out[: LIMITS["peers"]]}

    interfaces = list(cfg.interfaces.items())[: LIMITS["interfaces"]]
    # Every interface read is joined before the collector answers: one failure never cancels another mid-settlement.
    outcomes = await asyncio.gather(*(one(n, p) for n, p in interfaces), return_exceptions=True)
    for outcome in outcomes:
        if isinstance(outcome, Unavailable):
            raise outcome
        if isinstance(outcome, BaseException):
            raise Unavailable from None
    return {"interfaces": list(outcomes)}


def _hop(client: dict[str, Any]) -> dict[str, Any]:
    identity = client.get("identity")
    hops = identity.get("hops") if isinstance(identity, dict) else None
    return hops[0] if isinstance(hops, list) and hops and isinstance(hops[0], dict) else {}


def _client(client: Any, cfg: TernConfig) -> dict[str, Any] | None:
    if not isinstance(client, dict) or client.get("kind") not in ("window", "remote"):
        return None
    hop = _hop(client)
    origin = hop.get("from") if isinstance(hop.get("from"), str) else None
    if hop.get("method") == "local":
        via = "local"
    elif origin == "relay":
        via = "relay"
    elif origin is not None and origin in cfg.overlay:
        via = "wg-tern"
    else:
        via = "direct"
    peer: dict[str, str] | None = None
    if origin is not None and origin in cfg.overlay:
        peer = {"name": cfg.overlay[origin], "source": "inventory"}
    elif cfg.session_names == "names":
        principal = hop.get("principal")
        claimed = CLAIMED_RE.search(principal) if isinstance(principal, str) else None
        if claimed:
            # A principal that is itself a host and a port (`user@host:443`), or that carries an address anywhere (the
            # name group stops at the first `:`, so an IPv6 tail would leave its first group), is not a device label:
            # the whole label is reduced, not just the part before the port or the colon.
            reduced = over_budget(principal) or looks_like_endpoint(principal) or looks_like_address(principal)
            name = "_" if reduced else safe_label(claimed["name"])
            peer = {"name": name, "source": "claimed"}
    return {
        "kind": client["kind"],
        "window": window_word(client.get("window")),
        "via": via,
        "peer": peer,
    }


async def tern(cfg: TernConfig) -> dict[str, Any]:
    inspect, version = await asyncio.gather(
        run_child([cfg.binary, "inspect", "--json"], timeout_s=CHILD_TIMEOUT_S, max_bytes=MAX_CHILD_BYTES),
        run_child([cfg.binary, "--version"], timeout_s=CHILD_TIMEOUT_S, max_bytes=4096),
    )
    try:
        data = json.loads(_answer(inspect))
        sessions, panes, clients = data["sessions"], data["panes"], data["clients"]
        if not all(isinstance(x, list) for x in (sessions, panes, clients)):
            raise Unavailable
        listed = [
            {"name": safe_label(s["name"]), "shown": s["shown"] is True, "tabs": _count(s["tabs"])} for s in sessions
        ]
        host: dict[str, Any] = {
            "version": version_word(_version(version)),
            "sessionCount": len(sessions),
            "panes": len(panes),
            "working": sum(1 for p in panes if isinstance(p, dict) and p.get("working") is True),
            "clients": [c for c in (_client(c, cfg) for c in clients) if c is not None][: LIMITS["clients"]],
        }
        if cfg.session_names == "names":
            host["sessions"] = listed[: LIMITS["sessions"]]
    except (ValueError, KeyError, TypeError):
        raise Unavailable from None
    return host


async def system_units(cfg: SystemUnitsConfig) -> dict[str, Any]:
    """The declared system units' states, and the recorded `Result` of each collector unit.

    The sender does not talk to the service manager: this unit does, and hands over what it read. A manager that
    does not answer is the whole section's failure (`timeout`, `exit-failure` or `unavailable`), as the format has it.
    """
    try:
        props = await units.show(cfg.systemctl, [*cfg.collectors, *cfg.system_units], user=False)
    except units.ShowError as exc:
        raise Unavailable(exc.reason) from None
    return {
        "units": [units.entry(n, props[n], "system") for n in cfg.system_units],
        "results": {n: units.state_word("result", props[n].get("Result")) for n in cfg.collectors},
    }


async def user_units(cfg: UserUnitsConfig) -> dict[str, Any]:
    """The declared user units' states. Unreadable: listed with every state unknown, never left out."""
    try:
        props = await units.show(cfg.systemctl, list(cfg.user_units), user=True)
        return {"units": [units.entry(n, props[n], "user") for n in cfg.user_units]}
    except units.ShowError:
        return {"units": [units.unknown_entry(n, "user") for n in cfg.user_units]}


def _version(result: ChildResult) -> str:
    words = result.stdout.decode("utf-8", "replace").split() if result.outcome == "ok" else []
    return words[1] if len(words) > 1 else "unknown"


def _count(value: Any) -> int:
    if not isinstance(value, list):
        raise TypeError("a list was expected")
    return len(value)


def _emit(make: Callable[[], Awaitable[dict[str, Any]]]) -> int:
    try:
        try:
            fragment = asyncio.run(make())
        except Unavailable as exc:
            fragment = {"error": exc.reason}
        sys.stdout.write(json.dumps(fragment, separators=(",", ":")))
        sys.stdout.flush()
        return 0
    except BaseException:  # noqa: BLE001 - nothing of the failure is written; systemd records the result
        return 1


def run_wireguard(config_path: str) -> int:
    return _emit(lambda: wireguard(WireguardConfig.load(config_path), time.time()))


def run_tern(config_path: str) -> int:
    return _emit(lambda: tern(TernConfig.load(config_path)))


def run_user_units(config_path: str) -> int:
    return _emit(lambda: user_units(UserUnitsConfig.load(config_path)))


def run_system_units(config_path: str) -> int:
    return _emit(lambda: system_units(SystemUnitsConfig.load(config_path)))
