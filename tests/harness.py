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
        # What the unit that reads system unit states hands over: the declared units' entries, and the recorded result
        # of each collector unit (all `success` unless a test says otherwise). Written at each run, unless a test wrote
        # the fragment itself.
        self.system_entries: list[dict[str, Any]] = []
        self.results: dict[str, str] = {}
        self.explicit_states = False
        self.tern_hosts = tern_hosts
        self.session_names = session_names
        self.inventory = ["peer-1", "peer-2", "peer-3"]
        self.system_units: list[str] = []
        self.user_units: list[str] = []
        self.wireguard_interfaces: list[str] = ["wg-a", "wg-b"]
        self.endpoint = "https://localhost:1/api/fleet-status/ingest"
        self.host = "machine-1"
        self.key_id = "collector-1"
        self.now = 1_893_553_445.0  # 2030-01-02T03:04:05Z
        self.rehearsal = False
        self.runtime = root / "runtime"

    # --- inputs ---------------------------------------------------------------------------
    def collector_units(self) -> list[str]:
        return [
            "fleet-status-wireguard.service",
            *(f"fleet-status-tern-{h}.service" for h in self.tern_hosts),
            *(["fleet-status-user-units.service"] if self.user_units else []),
        ]

    def write_states(self) -> None:
        results = {unit: self.results.get(unit, "success") for unit in self.collector_units()}
        self._write_fragment("system-units.json", {"units": self.system_entries, "results": results}, 0)

    def fragment(self, name: str, content: bytes | str | dict[str, Any], age_s: float = 0) -> Path:
        if name == "system-units.json":
            self.explicit_states = True
        return self._write_fragment(name, content, age_s)

    def _write_fragment(self, name: str, content: bytes | str | dict[str, Any], age_s: float) -> Path:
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
                "credential": "signing-key",
                "openssl": support.OPENSSL,
                "curl": support.CURL,
                "rehearsal": self.rehearsal,
                "runtimeDirectory": str(self.runtime) if self.rehearsal else None,
            },
        )
        return SenderConfig.load(str(path))

    # --- run ------------------------------------------------------------------------------
    def run(self, stub: support.Stub | None = None, *, credentials: bool = True) -> tuple[int, list[str]]:
        if not self.explicit_states:
            self.write_states()
        if stub is not None:
            self.endpoint = stub.url
        lines: list[str] = []
        old = os.environ.get("CREDENTIALS_DIRECTORY")
        if credentials:
            os.environ["CREDENTIALS_DIRECTORY"] = str(self.credentials)
        else:
            os.environ.pop("CREDENTIALS_DIRECTORY", None)
        try:
            code = asyncio.run(sender.run_once(self.config(), lines.append, now=lambda: self.now))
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


def fake_systemctl(directory: Path, units: dict[str, dict[str, Any]], **mode: Any) -> Path:
    """A `systemctl` that answers `show` from `systemctl.json` in `directory`; returns its path."""
    path = directory / "systemctl"
    path.write_text(FAKE_SYSTEMCTL.format(python=sys.executable))
    path.chmod(0o755)
    (directory / "systemctl.json").write_text(json.dumps({"units": units, **mode}))
    return path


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
        {"binary": tern, "sessionNames": names, "overlay": tc.OVERLAY},
    )
    fake_systemctl(directory, {})
    support.write_json(
        directory / "system-units.json",
        {"systemctl": str(directory / "systemctl"), "systemUnits": [], "collectors": machine.collector_units()},
    )
    main = str(support.ROOT / "src" / "main.py")
    results = []

    def prefix(name: str) -> list[str]:
        return wrapper(name) if callable(wrapper) else wrapper

    for role, conf, section in (
        ("collect-wireguard", "wg.json", "wireguard"),
        ("collect-tern", "tern.json", "tern-host-a"),
        ("collect-tern", "tern.json", "tern-host-b"),
        ("collect-system-units", "system-units.json", "system-units"),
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
