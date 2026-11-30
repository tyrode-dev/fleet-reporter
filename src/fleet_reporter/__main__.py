"""Entry point of the units: `main.py <role> <configuration file>`."""

from __future__ import annotations

import asyncio
import sys

from . import leakcheck, result
from .collectors import run_system_units, run_tern, run_user_units, run_wireguard
from .config import ConfigError, SenderConfig
from .sender import run_once

ROLES = (
    "send",
    "collect-wireguard",
    "collect-tern",
    "collect-user-units",
    "collect-system-units",
    "leak-check",
    "rehearsal-result",
)


def _say(line: str) -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[1] not in ROLES:
        sys.stderr.write(f"usage: fleet_reporter ({'|'.join(ROLES)}) CONFIG\n")
        return 2
    role, config = argv[1], argv[2]
    if role == "leak-check":
        return leakcheck.run(config, _say)
    if role == "rehearsal-result":
        return result.run(config, sys.stdout)
    if role == "collect-wireguard":
        return run_wireguard(config)
    if role == "collect-tern":
        return run_tern(config)
    if role == "collect-system-units":
        return run_system_units(config)
    if role == "collect-user-units":
        return run_user_units(config)
    try:
        cfg = SenderConfig.load(config)
    except ConfigError:
        _say("evt=fleet.collector.terminal stage=handoff reason=invalid section=sender")
        return 1
    return asyncio.run(run_once(cfg, _say))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
