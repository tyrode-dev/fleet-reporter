"""A machine in a directory: fake systemctl, fragments, a signing key, and the sender run against a stub."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import support
from fleet_reporter import sender
from fleet_reporter.config import SenderConfig

MONO_NOW = 1_000_000.0

FAKE_SYSTEMCTL = """#!{python}
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
mode = json.load(open(os.path.join(here, "systemctl.json")))
if mode.get("fail"):
    sys.exit(mode["fail"])
if mode.get("hang"):
    import time; time.sleep(60)
names = sys.argv[sys.argv.index("--") + 1:]
out = []
for name in names:
    s = mode["units"].get(name, {{}})
    out.append("\\n".join([
        "Id=" + name,
        "LoadState=" + s.get("load", "not-found"),
        "ActiveState=" + s.get("active", "inactive"),
        "SubState=" + s.get("sub", "dead"),
        "Result=" + s.get("result", "success"),
        "ActiveEnterTimestampMonotonic=" + str(s.get("entered", 0)),
    ]))
sys.stdout.write("\\n\\n".join(out) + "\\n")
"""


class Machine:
    def __init__(
        self, root: Path, *, tern_hosts: tuple[str, ...] = ("host-a", "host-b"), session_names: str = "names"
    ) -> None:
        self.root = root
        self.fragments = root / "run"
        self.fragments.mkdir()
        self.fragments.chmod(0o750)
        self.credentials = root / "credentials"
        self.credentials.mkdir()
        self.private, self.public = support.make_key(root)
        (self.credentials / "signing-key").write_bytes(self.private.read_bytes())
        self.systemctl = root / "systemctl"
        self.systemctl.write_text(FAKE_SYSTEMCTL.format(python=sys.executable))
        self.systemctl.chmod(0o755)
        self.set_systemctl({})
        self.tern_hosts = tern_hosts
        self.session_names = session_names
        self.inventory = ["peer-1", "peer-2", "peer-3"]
        self.system_units: list[str] = []
        self.user_units: list[str] = []
        self.carrier: str | None = None
        self.wireguard_interfaces: list[str] = ["wg-a", "wg-b"]
        self.endpoint = "https://localhost:1/api/fleet-status/ingest"
        self.host = "machine-1"
        self.key_id = "collector-1"
        self.now = 1_893_553_445.0  # 2030-01-02T03:04:05Z
        self.rehearsal = False
        self.runtime = root / "runtime"

    # --- inputs ---------------------------------------------------------------------------
    def set_systemctl(self, units: dict[str, dict[str, Any]], **mode: Any) -> None:
        (self.root / "systemctl.json").write_text(json.dumps({"units": units, **mode}))

    def fragment(self, name: str, content: bytes | str | dict[str, Any], age_s: float = 0) -> Path:
        path = self.fragments / name
        data = (
            content
            if isinstance(content, bytes)
            else (content if isinstance(content, str) else json.dumps(content)).encode()
        )
        path.write_bytes(data)
        os.utime(path, (self.now - age_s, self.now - age_s))
        return path

    def config(self) -> SenderConfig:
        if self.rehearsal:
            self.runtime.mkdir(mode=0o700, exist_ok=True)
        path = support.write_json(
            self.root / "sender.json",
            {
                "host": self.host,
                "keyId": self.key_id,
                "endpoint": self.endpoint,
                "sessionNames": self.session_names,
                "fragmentDir": str(self.fragments),
                "inventoryNames": self.inventory,
                "wireguardInterfaces": self.wireguard_interfaces,
                "ternHosts": list(self.tern_hosts),
                "systemUnits": self.system_units,
                "userUnits": self.user_units,
                "userUnitCarrier": self.carrier,
                "credential": "signing-key",
                "systemctl": str(self.systemctl),
                "openssl": support.OPENSSL,
                "curl": support.CURL,
                "rehearsal": self.rehearsal,
                "runtimeDirectory": str(self.runtime) if self.rehearsal else None,
            },
        )
        return SenderConfig.load(str(path))

    # --- run ------------------------------------------------------------------------------
    def run(self, stub: support.Stub | None = None, *, credentials: bool = True) -> tuple[int, list[str]]:
        if stub is not None:
            self.endpoint = stub.url
        lines: list[str] = []
        old = os.environ.get("CREDENTIALS_DIRECTORY")
        if credentials:
            os.environ["CREDENTIALS_DIRECTORY"] = str(self.credentials)
        else:
            os.environ.pop("CREDENTIALS_DIRECTORY", None)
        try:
            code = asyncio.run(sender.run_once(self.config(), lines.append, now=lambda: self.now, mono=MONO_NOW))
        finally:
            if old is None:
                os.environ.pop("CREDENTIALS_DIRECTORY", None)
            else:
                os.environ["CREDENTIALS_DIRECTORY"] = old
        return code, lines


def unit_state(entry: dict[str, Any]) -> dict[str, Any]:
    """The fake `systemctl show` answer that makes `entry` (a services.units entry) come out."""
    entered = 0 if entry["sinceS"] is None else int((MONO_NOW - entry["sinceS"]) * 1_000_000)
    return {
        "load": entry["load"],
        "active": entry["active"],
        "sub": entry["sub"],
        "result": entry["result"],
        "entered": entered,
    }


def is_executable(path: Path) -> bool:
    return bool(path.stat().st_mode & stat.S_IXUSR)


def tick_with(
    wrapper: list[str] | Callable[[str], list[str]],
    directory: Path,
    stub: support.Stub,
    *,
    wg: str,
    tern: str,
    names: str = "names",
) -> list[subprocess.CompletedProcess[bytes]]:
    """One reporting tick as separate processes, every command prefixed by `wrapper`.

    The collectors write their fragment the way systemd does it: their standard output is the fragment file.
    """
    import test_collectors as tc

    (directory / "machine").mkdir()
    machine = Machine(directory / "machine", session_names=names)
    machine.inventory = ["peer-1", "peer-2", "peer-3"]
    machine.now = tc.NOW
    machine.endpoint = stub.url
    machine.config()
    support.write_json(
        directory / "wg.json",
        {"wg": wg, "interfaces": {"wg-a": {tc.PEER_KEYS["peer-1"]: {"name": "peer-1", "alwaysOn": True}}}},
    )
    support.write_json(
        directory / "tern.json",
        {"binary": tern, "sessionNames": names, "overlay": tc.OVERLAY, "userUnits": [], "systemctl": "/nonexistent"},
    )
    main = str(support.ROOT / "src" / "main.py")
    results = []

    def prefix(name: str) -> list[str]:
        return wrapper(name) if callable(wrapper) else wrapper

    for role, conf, section in (
        ("collect-wireguard", "wg.json", "wireguard"),
        ("collect-tern", "tern.json", "tern-host-a"),
        ("collect-tern", "tern.json", "tern-host-b"),
    ):
        with open(machine.fragments / f"{section}.json", "wb") as out:
            results.append(
                subprocess.run(
                    [*prefix(section), sys.executable, main, role, str(directory / conf)],
                    stdout=out,
                    stderr=subprocess.PIPE,
                )
            )
    env = {**os.environ, "CREDENTIALS_DIRECTORY": str(machine.credentials)}
    results.append(
        subprocess.run(
            [*prefix("send"), sys.executable, main, "send", str(machine.root / "sender.json")],
            capture_output=True,
            env=env,
        )
    )
    return results
