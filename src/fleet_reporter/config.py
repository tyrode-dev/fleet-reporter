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
    user_unit_carrier: str | None
    credential: str
    systemctl: str
    openssl: str
    curl: str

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
                "userUnitCarrier",
                "credential",
                "systemctl",
                "openssl",
                "curl",
            ),
        )
        if d["sessionNames"] not in ("counts-only", "names"):
            raise ConfigError("sessionNames")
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
            user_unit_carrier=d["userUnitCarrier"],
            credential=d["credential"],
            systemctl=d["systemctl"],
            openssl=d["openssl"],
            curl=d["curl"],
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
    user_units: tuple[str, ...]
    systemctl: str

    @classmethod
    def load(cls, path: str) -> TernConfig:
        d = _load(path, ("binary", "sessionNames", "overlay", "userUnits", "systemctl"))
        if d["sessionNames"] not in ("counts-only", "names"):
            raise ConfigError("sessionNames")
        return cls(
            binary=d["binary"],
            session_names=d["sessionNames"],
            overlay=dict(d["overlay"]),
            user_units=tuple(d["userUnits"]),
            systemctl=d["systemctl"],
        )
