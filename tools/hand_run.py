"""Run the module's units by hand against a local stub, one hardening setting at a time.

This is the part of the owner's procedure that turns the module's generated unit files into transient units. It is
usable alone (`python -B tools/hand_run.py --units-dir DIR --unit NAME [--matrix] [--dry-run] --signing-key FILE`),
but `tools/owner_run.py` is the procedure.

Before anything privileged happens the whole unit set is validated and pinned (`load_pinned`):

* the expected units are derived from the sender's configuration (the WireGuard collector, one collector per Tern
  host, the sender) and the unit files must be exactly that set;
* each unit file and each file it names is resolved through links to a path under the store prefix (an immutable
  input) and read once; what is executed is what was read;
* only an explicit allow-list of `[Service]` directives is translated into transient-unit properties. NixOS
  activation metadata (`X-...`) is skipped, and anything else (a second executable directive, a credential-loading
  directive other than the sender's `LoadCredential=`/`SetCredential=`, an unknown name) refuses the run by name;
* each collector's output is exactly `<fragmentDir>/<its file>` for the fragment directory the sender is configured
  with, and every command line has the shape the module generates.

The production credential is never loaded: the sender is only ever run with `--signing-key`, a throwaway key that
replaces its `LoadCredential=`, for every kind of run (the sender, a probe, a dry run).

A collector is judged by what it wrote, not by its exit status: after every run its fragment is read, before the next
run truncates it, and the run counts only if it is a valid, non-error fragment and, for a collector declared to read
user units, one whose user-unit rows were really read. Judgements are fixed codes; nothing a collector wrote, and
nothing a child printed, is ever shown. Every child runs with a deadline and both of its output streams captured.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

sys.dont_write_bytecode = True  # importing the tools (and the package they use) creates nothing on disk
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from fleet_reporter import format as fmt  # noqa: E402

STORE = "/nix/store"
UNIT_TIMEOUT_S = 180
MATRIX_SETTINGS = ("MemoryDenyWriteExecute", "SystemCallFilter")
#: The [Service] directives that are translated, as `-p NAME=VALUE`, into a transient unit. Anything else refuses.
ALLOWED_DIRECTIVES = frozenset(
    {
        "Type", "NoNewPrivileges", "ProtectSystem", "ProtectHome", "PrivateTmp", "ProtectKernelTunables",
        "ProtectControlGroups", "RestrictSUIDSGID", "RestrictNamespaces", "LockPersonality",
        "MemoryDenyWriteExecute", "SystemCallFilter", "TimeoutStartSec", "CapabilityBoundingSet",
        "AmbientCapabilities", "DynamicUser", "User", "SupplementaryGroups", "IPAddressDeny",
        "RestrictAddressFamilies", "LimitFSIZE", "StandardOutput", "InaccessiblePaths", "Environment",
        "LoadCredential", "SetCredential",
    }
)  # fmt: skip
CREDENTIAL_DIRECTIVES = frozenset({"LoadCredential", "SetCredential"})
NAME_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
TRUNCATE = re.compile(r"truncate:(/\S+\.json)$")
ROLES = {"send": "fleet-status-send", "collect-wireguard": "fleet-status-wireguard"}
#: The only judgements a collector's fragment can get.
JUDGEMENTS = (
    "no-fragment",
    "fragment-empty",
    "fragment-not-json",
    "fragment-error-marker",
    "user-units-missing",
    "user-units-unread",
    "timeout",
)


class UnitRefused(Exception):
    """The unit set cannot be run. `code` is a fixed phrase, possibly with a directive or unit name."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ProductionCredential(Exception):
    """A unit with a credential was about to run without a throwaway key."""


@dataclass(frozen=True)
class PinnedUnit:
    name: str
    props: tuple[tuple[str, str], ...]
    argv: tuple[str, ...]
    config_path: str
    config: dict  # the unit's configuration file, read once
    role: str
    output: str | None  # the fragment the collector's output goes to


@dataclass
class UnitResult:
    label: str
    exit_status: int
    judgement: str  # "" when the run counts as successful, else a fixed code
    output: str = ""  # only for runs whose output is captured; callers use predicates on it, never print it
    left_behind: str = ""  # a fixed code when the run's own handoff files could not be removed

    @property
    def ok(self) -> bool:
        return self.exit_status == 0 and not self.judgement and not self.left_behind


@dataclass
class Bounded:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def run_bounded(
    argv: Sequence[str],
    timeout: float,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    **kw: object,
) -> Bounded:
    """Run a child with a deadline and both output streams captured. Nothing it prints is passed on."""
    try:
        done = runner(list(argv), capture_output=True, text=True, timeout=timeout, **kw)
    except subprocess.TimeoutExpired:
        return Bounded(124, "", "", timed_out=True)
    except OSError:
        return Bounded(127, "", "")
    return Bounded(done.returncode, done.stdout or "", done.stderr or "")


# --- reading and pinning the units -------------------------------------------------------------------------


def parse_unit(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """The [Service] section of a unit file: the translated properties and the ExecStart words. Raises `UnitRefused`."""
    section = ""
    props: list[tuple[str, str]] = []
    exec_lines: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            if section not in ("Unit", "Service", "Install"):
                raise UnitRefused("section")
            continue
        if section != "Service":
            continue
        if line.endswith("\\"):
            raise UnitRefused("continuation-line")
        key, sep, value = line.partition("=")
        if not sep:
            raise UnitRefused("malformed-line")
        if key.startswith("X-"):
            continue  # NixOS activation metadata, not a unit property: the manager would refuse it
        if key == "ExecStart":
            exec_lines.append(value)
        elif key in ALLOWED_DIRECTIVES:
            props.append((key, value))
        else:
            raise UnitRefused(f"directive:{key if NAME_RE.fullmatch(key) else 'invalid'}")
    if len(exec_lines) != 1:
        raise UnitRefused("exec-start-count")
    words = shlex.split(exec_lines[0])
    if not words or not words[0].startswith("/"):
        raise UnitRefused("exec-start-form")
    return props, words


def under_store(path: str, store: str) -> str:
    """The resolved path of `path`, which must lie under the store prefix (an immutable input)."""
    real = os.path.realpath(path)
    if not real.startswith(store.rstrip("/") + "/"):
        raise UnitRefused("not-in-store")
    return real


def read_once(path: str, store: str) -> str:
    real = under_store(path, store)
    try:
        with open(real, encoding="utf-8") as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError):
        raise UnitRefused("unreadable") from None


def expected_units(sender_config: dict) -> list[str]:
    hosts = sender_config.get("ternHosts")
    if not isinstance(hosts, list) or not all(
        isinstance(h, str) and re.fullmatch(r"[a-z0-9-]{1,32}", h) for h in hosts
    ):
        raise UnitRefused("sender-configuration")
    return ["fleet-status-wireguard", *(f"fleet-status-tern-{h}" for h in sorted(hosts)), "fleet-status-send"]


def load_pinned(units_dir: Path, store: str = STORE) -> dict[str, PinnedUnit]:
    """Validate the whole unit set and read it once. Raises `UnitRefused` before anything privileged is done."""
    sender_text = read_once(str(units_dir / "fleet-status-send.service"), store)
    _, sender_words = parse_unit(sender_text)
    sender_config_text = read_once(sender_words[-1], store)
    try:
        sender_config = json.loads(sender_config_text)
    except ValueError:
        raise UnitRefused("sender-configuration") from None
    if not isinstance(sender_config, dict):
        raise UnitRefused("sender-configuration")
    expected = expected_units(sender_config)
    present = sorted(p.stem for p in units_dir.glob("fleet-status*.service"))
    if present != sorted(expected):
        raise UnitRefused("unexpected-unit-set" if set(present) - set(expected) else "missing-unit")
    fragment_dir = sender_config.get("fragmentDir")
    if not isinstance(fragment_dir, str) or not fragment_dir.startswith("/") or fragment_dir.endswith("/"):
        raise UnitRefused("sender-configuration")
    pinned: dict[str, PinnedUnit] = {}
    for name in expected:
        text = sender_text if name == "fleet-status-send" else read_once(str(units_dir / f"{name}.service"), store)
        props, words = parse_unit(text)
        if len(words) != 7 or words[1:4] != ["-B", "-s", "-E"]:
            raise UnitRefused("exec-start-shape")
        role = words[5]
        want = ROLES.get(role) if role != "collect-tern" else name
        if role not in (*ROLES, "collect-tern") or (role != "collect-tern" and want != name):
            raise UnitRefused("exec-start-role")
        if role == "collect-tern" and not name.startswith("fleet-status-tern-"):
            raise UnitRefused("exec-start-role")
        for word in (words[0], words[4], words[6]):
            under_store(word, store)
        config_text = sender_config_text if name == "fleet-status-send" else read_once(words[6], store)
        try:
            config = json.loads(config_text)
        except ValueError:
            raise UnitRefused("unit-configuration") from None
        keys = {k for k, _ in props}
        if name == "fleet-status-send":
            if "StandardOutput" in keys or "LoadCredential" not in keys:
                raise UnitRefused("sender-properties")
            output = None
        else:
            if keys & CREDENTIAL_DIRECTIVES:
                raise UnitRefused("credential-directive")
            section = "wireguard" if role == "collect-wireguard" else f"tern-{name.removeprefix('fleet-status-tern-')}"
            outputs = [v for k, v in props if k == "StandardOutput"]
            if outputs != [f"truncate:{fragment_dir}/{section}.json"]:
                raise UnitRefused("fragment-destination")
            output = f"{fragment_dir}/{section}.json"
        pinned[name] = PinnedUnit(name, tuple(props), tuple(words), words[6], config, role, output)
    return pinned


def fragment_files(pinned: dict[str, PinnedUnit]) -> list[str]:
    return [u.output for u in pinned.values() if u.output]


# --- judging a collector -----------------------------------------------------------------------------------


def judge_fragment(output: str | None, expects_user_units: bool = False) -> str:
    """For a collector: why the fragment it wrote is not a success, as a fixed code ("" when it is)."""
    if output is None:
        return ""
    try:
        raw = Path(output).read_bytes()
    except OSError:
        return "no-fragment"
    if not raw:
        return "fragment-empty"
    try:
        data = fmt.parse_json(raw)
    except fmt.Violations:
        return "fragment-not-json"
    if isinstance(data, dict) and set(data) == {"error"}:
        return "fragment-error-marker"
    kind = "wireguard" if Path(output).name == "wireguard.json" else "tern"
    problems = fmt.check_fragment_data(kind, data)
    if problems:
        return f"fragment-schema:{problems[0].code}"
    if kind == "tern" and expects_user_units:
        rows = data.get("units")
        if not rows:
            return "user-units-missing"
        if any(row["load"] == "unknown" for row in rows):
            return "user-units-unread"
    return ""


def remove_known(directory: Path, names: Sequence[str]) -> bool:
    """Remove the named files one by one, then the directory with `rmdir`: never a recursive removal.

    Returns whether the directory is gone; a file nobody here created keeps it (and is left untouched).
    """
    gone = True
    for name in names:
        try:
            (directory / name).unlink()
        except FileNotFoundError:
            continue
        except OSError:
            gone = False
    try:
        directory.rmdir()
    except FileNotFoundError:
        return gone
    except OSError:
        return False
    return gone


# --- running one unit --------------------------------------------------------------------------------------


def command(
    systemd_run: str,
    name: str,
    props: Sequence[tuple[str, str]],
    argv_unit: Sequence[str],
    setenv: Sequence[str] = (),
    pipe: bool = False,
) -> list[str]:
    argv = [systemd_run, "--wait", "--collect", f"--unit={name}-by-hand"]
    argv += ["--pipe"] if pipe else []
    argv += [f"--setenv={item}" for item in setenv]
    for key, value in props:
        argv += ["-p", f"{key}={value}"]
    return [*argv, "--", *argv_unit]


def run_unit(
    units: dict[str, PinnedUnit],
    unit: str,
    *,
    drop: frozenset[str] = frozenset(),
    setenv: Sequence[str] = (),
    endpoint: str | None = None,
    key_id: str | None = None,
    signing_key: str | None = None,
    ca: Path | None = None,
    exec_argv: Sequence[str] | None = None,
    extra_props: Sequence[tuple[str, str]] = (),
    pipe: bool = False,
    dry_run: bool = False,
    handoff_parent: str | None = None,
    systemd_run: str = "systemd-run",
    timeout: float = UNIT_TIMEOUT_S,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    on_launch: Callable[[str], None] | None = None,
) -> UnitResult:
    pinned = units[unit]
    props = list(pinned.props)
    if any(k == "LoadCredential" for k, _ in props) and not signing_key:
        raise ProductionCredential(unit)
    env = list(setenv)
    work = Path(tempfile.mkdtemp(prefix="fleet-status-hand-run-", dir=None if dry_run else handoff_parent))  # 0700
    created: list[str] = []
    result: UnitResult | None = None
    try:
        argv_unit = list(pinned.argv)
        if endpoint:
            config = {**pinned.config, "endpoint": endpoint, **({"keyId": key_id} if key_id else {})}
            copy = work / "sender.json"
            copy.write_text(json.dumps(config))
            created.append("sender.json")
            argv_unit[-1] = str(copy)
        if ca:
            (work / "ca.pem").write_bytes(Path(ca).read_bytes())
            created.append("ca.pem")
            env.append(f"CURL_CA_BUNDLE={work / 'ca.pem'}")
        os.chmod(work, 0o755)  # noqa: S103 - the unit's dynamic user must traverse it; holds nothing secret
        for name in created:
            os.chmod(work / name, 0o644)
        if signing_key:
            props = [(k, f"signing-key:{signing_key}" if k == "LoadCredential" else v) for k, v in props]
        props = [(k, v) for k, v in props if k not in drop] + list(extra_props)
        if exec_argv is not None:
            argv_unit = [a.replace("{python}", pinned.argv[0]) for a in exec_argv]
        label = ", ".join(sorted(drop)) or "(nothing)"
        argv = command(systemd_run, unit, props, argv_unit, env, pipe=pipe or exec_argv is not None)
        if dry_run:
            print(f"{label:<50} " + " ".join(shlex.quote(a) for a in argv))
            result = UnitResult(label, 0, "")
        else:
            if on_launch:
                on_launch(f"{unit}-by-hand.service")
            done = run_bounded(argv, timeout, runner)
            judgement = "timeout" if done.timed_out else ""
            if not judgement and exec_argv is None:
                judgement = judge_fragment(pinned.output, bool(pinned.config.get("userUnits")))
            result = UnitResult(label, done.returncode, judgement, done.stdout)
    finally:
        gone = remove_known(work, created)
    if not gone:
        result.left_behind = "left-behind:handoff-directory"
    return result


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--units-dir", required=True, type=Path)
    ap.add_argument("--unit", required=True, help="e.g. fleet-status-tern-host-a")
    ap.add_argument("--matrix", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument(
        "--signing-key", help="a throwaway private key file replacing the credential (required for the sender)"
    )
    ap.add_argument("--systemd-run", default="systemd-run", help="absolute path of systemd-run")
    args = ap.parse_args(argv[1:])
    try:
        units = load_pinned(args.units_dir)
    except UnitRefused as exc:
        print(f"refused: {exc.code}", file=sys.stderr)
        return 2
    if args.unit not in units:
        print("refused: unknown-unit", file=sys.stderr)
        return 2
    variants = [frozenset()]
    if args.matrix:
        variants = [
            frozenset(),
            frozenset({MATRIX_SETTINGS[0]}),
            frozenset({MATRIX_SETTINGS[1]}),
            frozenset(MATRIX_SETTINGS),
        ]
    print(f"{'dropped':<50} result")
    status = 0
    for drop in variants:
        try:
            result = run_unit(
                units, args.unit, drop=drop, signing_key=args.signing_key, dry_run=args.dry_run,
                systemd_run=args.systemd_run, handoff_parent="/run",
            )  # fmt: skip
        except ProductionCredential:
            print("refused: this unit has a credential; give --signing-key (a throwaway key)", file=sys.stderr)
            return 2
        if not args.dry_run:
            shown = (
                "ok"
                if result.ok
                else f"FAILED exit={result.exit_status} {result.judgement or result.left_behind}".rstrip()
            )
            print(f"{result.label:<50} {shown}")
            status |= not result.ok
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
