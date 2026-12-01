"""Configuration files written by the module (JSON in the Nix store). Strict: unknown or missing keys are errors."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class ConfigError(Exception):
    pass


def _load(path: str, keys: tuple[str, ...]) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ConfigError("unreadable configuration") from None
    if not isinstance(data, dict) or set(data) != set(keys):
        raise ConfigError("configuration keys differ from the expected ones")
    return data


@dataclass(frozen=True)
class SenderConfig:
    host: str
    key_id: str
    endpoint: str
    session_names: str
    fragment_dir: str
    inventory_names: frozenset[str]
    wireguard_interfaces: tuple[str, ...]
    tern_hosts: tuple[str, ...]
    system_units: tuple[str, ...]
    user_units: tuple[str, ...]
    credential: str
    openssl: str
    curl: str
    #: Rehearsal: nothing is sent, the key is a throwaway one made in `runtime_directory`.
    rehearsal: bool
    runtime_directory: str | None

    @classmethod
    def load(cls, path: str) -> SenderConfig:
        d = _load(
            path,
            (
                "host",
                "keyId",
                "endpoint",
                "sessionNames",
                "fragmentDir",
                "inventoryNames",
                "wireguardInterfaces",
                "ternHosts",
                "systemUnits",
                "userUnits",
                "credential",
                "openssl",
                "curl",
                "rehearsal",
                "runtimeDirectory",
            ),
        )
        if d["sessionNames"] not in ("counts-only", "names"):
            raise ConfigError("sessionNames")
        if not isinstance(d["rehearsal"], bool) or (d["rehearsal"] and not isinstance(d["runtimeDirectory"], str)):
            raise ConfigError("rehearsal")
        return cls(
            host=d["host"],
            key_id=d["keyId"],
            endpoint=d["endpoint"],
            session_names=d["sessionNames"],
            fragment_dir=d["fragmentDir"],
            inventory_names=frozenset(d["inventoryNames"]),
            wireguard_interfaces=tuple(d["wireguardInterfaces"]),
            tern_hosts=tuple(d["ternHosts"]),
            system_units=tuple(d["systemUnits"]),
            user_units=tuple(d["userUnits"]),
            credential=d["credential"],
            openssl=d["openssl"],
            curl=d["curl"],
            rehearsal=d["rehearsal"],
            runtime_directory=d["runtimeDirectory"],
        )


@dataclass(frozen=True)
class LeakCheckConfig:
    wg: str
    snapshot: str
    #: What the module itself knows must never appear: configured tunnel keys, overlay addresses, the site's host,
    #: the collectors' accounts and their home directories. The machine's own tunnel state is read at run time.
    keys: tuple[str, ...]
    addresses: tuple[str, ...]
    endpoint_hosts: tuple[str, ...]
    accounts: tuple[str, ...]
    homes: tuple[str, ...]

    @classmethod
    def load(cls, path: str) -> LeakCheckConfig:
        d = _load(path, ("wg", "snapshot", "keys", "addresses", "endpointHosts", "accounts", "homes"))
        lists = {k: d[k] for k in ("keys", "addresses", "endpointHosts", "accounts", "homes")}
        if not all(isinstance(v, list) and all(isinstance(x, str) for x in v) for v in lists.values()):
            raise ConfigError("lists")
        return cls(
            wg=d["wg"],
            snapshot=d["snapshot"],
            keys=tuple(d["keys"]),
            addresses=tuple(d["addresses"]),
            endpoint_hosts=tuple(d["endpointHosts"]),
            accounts=tuple(d["accounts"]),
            homes=tuple(d["homes"]),
        )


@dataclass(frozen=True)
class ResultConfig:
    journalctl: str
    systemctl: str
    sender_unit: str
    leak_unit: str
    user_units_declared: bool
    #: A rehearsal line older than this (seconds; a few intervals of the timer) is not the latest run's.
    max_age_s: int

    @classmethod
    def load(cls, path: str) -> ResultConfig:
        d = _load(path, ("journalctl", "systemctl", "senderUnit", "leakUnit", "userUnitsDeclared", "maxAgeS"))
        if not isinstance(d["maxAgeS"], int) or isinstance(d["maxAgeS"], bool) or d["maxAgeS"] <= 0:
            raise ConfigError("maxAgeS")
        return cls(
            d["journalctl"], d["systemctl"], d["senderUnit"], d["leakUnit"], bool(d["userUnitsDeclared"]), d["maxAgeS"]
        )


@dataclass(frozen=True)
class WireguardConfig:
    wg: str
    #: interface -> public key -> (peer name, always on). Read by this unit only; never emitted.
    interfaces: dict[str, dict[str, tuple[str, bool]]]

    @classmethod
    def load(cls, path: str) -> WireguardConfig:
        d = _load(path, ("wg", "interfaces"))
        table = {
            interface: {key: (peer["name"], bool(peer["alwaysOn"])) for key, peer in peers.items()}
            for interface, peers in d["interfaces"].items()
        }
        return cls(wg=d["wg"], interfaces=table)


@dataclass(frozen=True)
class TernConfig:
    binary: str
    session_names: str
    #: overlay address -> peer name. Read by this unit only; never emitted.
    overlay: dict[str, str]

    @classmethod
    def load(cls, path: str) -> TernConfig:
        d = _load(path, ("binary", "sessionNames", "overlay"))
        if d["sessionNames"] not in ("counts-only", "names"):
            raise ConfigError("sessionNames")
        return cls(
            binary=d["binary"],
            session_names=d["sessionNames"],
            overlay=dict(d["overlay"]),
        )


@dataclass(frozen=True)
class SystemUnitsConfig:
    """The unit that reads system unit states runs only this repository's code and `systemctl show`."""

    systemctl: str
    system_units: tuple[str, ...]
    #: The collector units whose recorded `Result` the sender classifies a failed collector from.
    collectors: tuple[str, ...]

    @classmethod
    def load(cls, path: str) -> SystemUnitsConfig:
        d = _load(path, ("systemctl", "systemUnits", "collectors"))
        for key in ("systemUnits", "collectors"):
            if not isinstance(d[key], list) or not all(isinstance(u, str) for u in d[key]):
                raise ConfigError(key)
        return cls(d["systemctl"], tuple(d["systemUnits"]), tuple(d["collectors"]))


@dataclass(frozen=True)
class UserUnitsConfig:
    """The unit that reads user units runs only this repository's code and `systemctl --user show`."""

    systemctl: str
    user_units: tuple[str, ...]

    @classmethod
    def load(cls, path: str) -> UserUnitsConfig:
        d = _load(path, ("systemctl", "userUnits"))
        if not isinstance(d["userUnits"], list) or not all(isinstance(u, str) for u in d["userUnits"]):
            raise ConfigError("userUnits")
        return cls(systemctl=d["systemctl"], user_units=tuple(d["userUnits"]))
