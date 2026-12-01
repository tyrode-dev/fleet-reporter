"""The machine's own inventory of what a snapshot must never carry, read from `wg show` and the configuration.

Every row is checked against the grammar before it is believed: a row that does not fit makes the whole inventory
unusable (`InventoryError`), and a leak check that could not read its inventory says so instead of passing.
"""

from __future__ import annotations

import ipaddress
import re

KEY_RE = re.compile(r"[A-Za-z0-9+/]{43}=")
#: What the kernel accepts as an interface name: up to 15 characters, no whitespace, `/` or `:`, and not `.` or `..`.
#: `wg show all` lists every interface of the machine, declared or not. The name is never written out by the check.
INTERFACE_RE = re.compile(r"[^\s/:]{1,15}")
HOST_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
SCOPE_RE = re.compile(r"[A-Za-z0-9._-]{1,15}")
#: What a label can carry: the collector replaces every other character with `_`.
LABEL_OTHER = re.compile(r"[^A-Za-z0-9 ._:@+-]")
MAX_LABEL = 48
NONE = "(none)"


class InventoryError(Exception):
    """The inventory is not what the grammar allows. `code` names the output that was malformed."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _rows(text: str, columns: int, code: str) -> list[list[str]]:
    rows = []
    for line in text.splitlines():
        if not line:
            continue  # only a truly empty line; a line of blanks is not a row of the grammar
        parts = line.split("\t")
        if len(parts) != columns or not INTERFACE_RE.fullmatch(parts[0]) or parts[0] in (".", ".."):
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
        # `wg` prints a link-local peer with its interface (the address, `%`, the interface's name): the scope is not
        # part of the address.
        address, percent, scope = host.partition("%")
        if percent and not SCOPE_RE.fullmatch(scope):
            raise InventoryError("endpoints")
        try:
            ipaddress.IPv6Address(address)
        except ValueError:
            raise InventoryError("endpoints") from None
        host = address
    else:
        host, colon, port = value.rpartition(":")
        if not colon or "[" in host or "]" in host or ":" in host:
            raise InventoryError("endpoints")
        if not HOST_RE.fullmatch(host):
            raise InventoryError("endpoints")
        if re.fullmatch(r"[0-9.]+", host):
            try:
                ipaddress.IPv4Address(host)  # a host of digits and dots is an address, and must be a whole one
            except ValueError:
                raise InventoryError("endpoints") from None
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
            if not slash or not prefix.isascii() or not prefix.isdigit() or prefix != str(int(prefix)):
                raise InventoryError("allowed-ips")
            try:
                network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
            except ValueError:
                raise InventoryError("allowed-ips") from None
            addresses.append(str(network.network_address))
    return addresses


def spellings(address: str) -> list[str]:
    """The ways an address can be written: as given, compressed and exploded. Never raises."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return [address]
    return list(dict.fromkeys([address, str(parsed), parsed.exploded]))


def label_forms(needle: str) -> list[str]:
    """What a label made from `needle` can look like: as it is, normalised the way the collector does it (every
    character a label cannot carry becomes `_`, `/` and `=` of a key among them), and cut to the label's length."""
    normalised = LABEL_OTHER.sub("_", needle)
    return list(dict.fromkeys([needle, normalised, normalised[:MAX_LABEL], needle[:MAX_LABEL]]))


def key_needles(key: str) -> list[str]:
    """A key with and without its padding, each in the forms a label can give it."""
    forms: list[str] = []
    for text in (key, key.removesuffix("=")):
        forms += label_forms(text)
    return list(dict.fromkeys(forms))


def address_needles(address: str) -> list[str]:
    """An unspecified address (of a default route) is not a literal worth searching for."""
    try:
        if ipaddress.ip_address(address).is_unspecified:
            return []
    except ValueError:
        return []
    return spellings(address)
