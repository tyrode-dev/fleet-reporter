"""The machine's own inventory of what a snapshot must never carry, read from `wg show` and the configuration.

Every row is checked against the grammar before it is believed: a row that does not fit makes the whole inventory
unusable (`InventoryError`), and a leak check that could not read its inventory says so instead of passing.
"""

from __future__ import annotations

import ipaddress
import re

KEY_RE = re.compile(r"[A-Za-z0-9+/]{43}=")
INTERFACE_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,14}")
HOST_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
NONE = "(none)"


class InventoryError(Exception):
    """The inventory is not what the grammar allows. `code` names the output that was malformed."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _rows(text: str, columns: int, code: str) -> list[list[str]]:
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != columns or not INTERFACE_RE.fullmatch(parts[0]):
            raise InventoryError(code)
        rows.append(parts)
    return rows


def parse_peers(text: str) -> list[str]:
    """`wg show all peers`: `<interface>\\t<key>`."""
    keys = []
    for _, key in _rows(text, 2, "peers"):
        if not KEY_RE.fullmatch(key):
            raise InventoryError("peers")
        keys.append(key)
    return keys


def parse_public_keys(text: str) -> list[str]:
    """`wg show all public-key`: `<interface>\\t<key>`, or `(none)` for an interface without a key."""
    keys = []
    for _, key in _rows(text, 2, "public-keys"):
        if key == NONE:
            continue
        if not KEY_RE.fullmatch(key):
            raise InventoryError("public-keys")
        keys.append(key)
    return keys


def _host_port(value: str) -> tuple[str, int]:
    """`host:port`, `ipv4:port` or `[ipv6]:port`; brackets must pair, the port is 1 to 65535."""
    if value.startswith("["):
        host, bracket, rest = value[1:].partition("]")
        if not bracket or not rest.startswith(":"):
            raise InventoryError("endpoints")
        port = rest[1:]
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise InventoryError("endpoints") from None
    else:
        host, colon, port = value.rpartition(":")
        if not colon or "[" in host or "]" in host or ":" in host:
            raise InventoryError("endpoints")
        if not HOST_RE.fullmatch(host):
            raise InventoryError("endpoints")
    if not (port.isascii() and port.isdigit() and port == str(int(port)) and 1 <= int(port) <= 65535):
        raise InventoryError("endpoints")
    return host, int(port)


def parse_endpoints(text: str) -> list[str]:
    """`wg show all endpoints`: `<interface>\\t<key>\\t<endpoint>`. Returns the hosts (an address in its spelling)."""
    hosts = []
    for _, key, endpoint in _rows(text, 3, "endpoints"):
        if not KEY_RE.fullmatch(key):
            raise InventoryError("endpoints")
        if endpoint == NONE:
            continue
        hosts.append(_host_port(endpoint)[0])
    return hosts


def parse_allowed_ips(text: str) -> list[str]:
    """`wg show all allowed-ips`: `<interface>\\t<key>\\t<address>/<prefix> ...`. Returns the network addresses."""
    addresses = []
    for _, key, ranges in _rows(text, 3, "allowed-ips"):
        if not KEY_RE.fullmatch(key):
            raise InventoryError("allowed-ips")
        if ranges == NONE:
            continue
        for item in ranges.split(" "):
            address, slash, prefix = item.partition("/")
            if not slash or not prefix.isascii() or not prefix.isdigit():
                raise InventoryError("allowed-ips")
            try:
                network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
            except ValueError:
                raise InventoryError("allowed-ips") from None
            addresses.append(str(network.network_address))
    return addresses


def spellings(address: str) -> list[str]:
    """The ways an address can be written: as given, compressed and exploded."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return [address]
    return list(dict.fromkeys([address, str(parsed), parsed.exploded]))


def key_needles(key: str) -> list[str]:
    """A key without its padding: a label cannot carry `=`, and the rest of the key is the secret-shaped part."""
    return [key.removesuffix("=")]


def address_needles(address: str) -> list[str]:
    """An unspecified address (of a default route) is not a literal worth searching for."""
    try:
        if ipaddress.ip_address(address).is_unspecified:
            return []
    except ValueError:
        return []
    return spellings(address)
