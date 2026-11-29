"""Run the module's units by hand against a local stub, one hardening setting at a time.

    sudo python tools/hand_run.py --units-dir DIR --unit NAME [--matrix | --drop SETTING ...] [--dry-run]
         [--endpoint URL --key-id ID --signing-key FILE --ca FILE] [--exec ARGUMENT ...]

DIR holds the unit files the module generated (`etc/systemd/system` of a built, never activated, system).
The unit's [Service] properties become `-p` arguments of `systemd-run`, so the transient unit has exactly
the sandboxing of the real one. `--drop` removes a property; `--matrix` runs the unit four times (all
settings, without MemoryDenyWriteExecute, without SystemCallFilter, without both).

The production credential is never loaded: a unit that has a `LoadCredential=` is only ever run with
`--signing-key`, a throwaway key that replaces it, for every kind of run (the sender, a probe, a dry run).

A collector is judged by what it wrote, not by its exit status: it exits 0 when the daemon did not answer and
leaves an error marker in its fragment. After every run the fragment (the unit's `StandardOutput=truncate:`
file) is read, before the next run truncates it, and the run counts only if it is a valid, non-error fragment
and, for a collector that is declared to read user units, one whose user-unit rows were really read (rows with
every state `unknown` are the collector's fallback, not evidence). Judgements are fixed codes: nothing a
collector wrote is ever printed.

For the sender, `--endpoint` posts to a stub instead (the configuration is copied with the stub's endpoint
and key id) and `--ca` is the stub's certificate. The copies live in a world-readable directory under /run
(the sender's private /tmp hides any other), removed file by file afterwards. `--exec` runs another command with
the unit's sandbox instead of its ExecStart; `{python}` stands for the interpreter of the unit's ExecStart.
`--dry-run` prints the commands and runs nothing.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from fleet_reporter import format as fmt  # noqa: E402

#: Properties of the unit file that systemd-run supplies.
SKIP = {"ExecStart"}
MATRIX_SETTINGS = ("MemoryDenyWriteExecute", "SystemCallFilter")
TRUNCATE = re.compile(r"truncate:(/\S+\.json)$")
#: The only judgements a collector's fragment can get.
JUDGEMENTS = (
    "no-fragment",
    "fragment-empty",
    "fragment-not-json",
    "fragment-error-marker",
    "user-units-missing",
    "user-units-unread",
)


class ProductionCredential(Exception):
    """A unit with a credential was about to run without a throwaway key."""


@dataclass
class UnitResult:
    label: str
    exit_status: int
    judgement: str  # "" when the run counts as successful, else a fixed code
    output: str = ""  # only for runs whose output is captured; callers use predicates on it, never print it

    @property
    def ok(self) -> bool:
        return self.exit_status == 0 and not self.judgement


def service_properties(text: str) -> tuple[list[tuple[str, str]], str]:
    """The [Service] section of a unit file: the properties in order, and the ExecStart command line."""
    section = ""
    props: list[tuple[str, str]] = []
    exec_start = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
        elif section == "Service" and "=" in line and not line.startswith(("#", ";")):
            key, _, value = line.partition("=")
            if key == "ExecStart":
                exec_start = value
            elif key not in SKIP:
                props.append((key, value))
    return props, exec_start


def command(
    name: str,
    props: list[tuple[str, str]],
    argv_unit: Sequence[str],
    drop: set[str],
    setenv: list[str] | None = None,
    pipe: bool = False,
) -> list[str]:
    argv = ["systemd-run", "--wait", "--collect", f"--unit={name}-by-hand"]
    argv += ["--pipe"] if pipe else []
    argv += [f"--setenv={item}" for item in setenv or []]
    for key, value in props:
        if key not in drop:
            argv += ["-p", f"{key}={value}"]
    return [*argv, "--", *argv_unit]


def retarget_sender(exec_start: str, endpoint: str, key_id: str | None, work: Path) -> str:
    """Point the sender's configuration at the stub: a copy of the JSON with another endpoint (and key id)."""
    match = re.search(r"(/\S+\.json)$", exec_start)
    if not match:
        raise SystemExit("the unit's ExecStart does not end in a configuration file")
    data = json.loads(Path(match.group(1)).read_text())
    data["endpoint"] = endpoint
    if key_id:
        data["keyId"] = key_id
    copy = work / "sender.json"
    copy.write_text(json.dumps(data))
    copy.chmod(0o644)
    return exec_start[: match.start(1)] + str(copy)


def declares_user_units(exec_start: str) -> bool:
    """Whether the unit's configuration file lists user units to read (it is then the carrier)."""
    match = re.search(r"(/\S+\.json)$", exec_start)
    if not match:
        return False
    try:
        return bool(json.loads(Path(match.group(1)).read_text()).get("userUnits"))
    except (OSError, ValueError):
        return False


def fragment_path(props: list[tuple[str, str]]) -> str | None:
    return next((m.group(1) for k, v in props if k == "StandardOutput" and (m := TRUNCATE.match(v))), None)


def judge_fragment(props: list[tuple[str, str]], expects_user_units: bool = False) -> str:
    """For a collector: why the fragment it wrote is not a success, as a fixed code ("" when it is).

    The code is one of `JUDGEMENTS` or `fragment-schema:<rule code>`; nothing of the fragment's content is in it.
    Not a collector: "".
    """
    path = fragment_path(props)
    if path is None:
        return ""
    try:
        raw = Path(path).read_bytes()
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
    kind = "wireguard" if Path(path).name == "wireguard.json" else "tern"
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
    for name in names:
        try:
            (directory / name).unlink()
        except FileNotFoundError:
            continue
        except OSError:
            return False
    try:
        directory.rmdir()
    except OSError:
        return False
    return True


def run_unit(
    units_dir: Path,
    unit: str,
    *,
    drop: frozenset[str] = frozenset(),
    setenv: list[str] | None = None,
    endpoint: str | None = None,
    key_id: str | None = None,
    signing_key: str | None = None,
    ca: Path | None = None,
    exec_argv: Sequence[str] | None = None,
    extra_props: Sequence[tuple[str, str]] = (),
    pipe: bool = False,
    dry_run: bool = False,
    work_parent: str | None = "/run",
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> UnitResult:
    props, exec_start = service_properties((units_dir / f"{unit}.service").read_text())
    if any(k == "LoadCredential" for k, _ in props) and not signing_key:
        raise ProductionCredential(unit)
    env = list(setenv or [])
    work = Path(tempfile.mkdtemp(prefix="fleet-status-hand-run-", dir=None if dry_run else work_parent))
    work.chmod(0o755)
    created = ["sender.json", "ca.pem"]
    try:
        if endpoint:
            exec_start = retarget_sender(exec_start, endpoint, key_id, work)
        if ca:
            shutil.copyfile(ca, work / "ca.pem")
            (work / "ca.pem").chmod(0o644)
            env.append(f"CURL_CA_BUNDLE={work / 'ca.pem'}")
        if signing_key:
            props = [(k, f"signing-key:{signing_key}" if k == "LoadCredential" else v) for k, v in props]
        props = [(k, v) for k, v in props if k not in drop] + list(extra_props)  # a dropped key can be re-added
        argv_unit = (
            [a.replace("{python}", shlex.split(exec_start)[0]) for a in exec_argv]
            if exec_argv is not None
            else shlex.split(exec_start)
        )
        label = ", ".join(sorted(drop)) or "(nothing)"
        argv = command(unit, props, argv_unit, set(), env, pipe=pipe or exec_argv is not None)
        if dry_run:
            print(f"{label:<50} " + " ".join(shlex.quote(a) for a in argv))
            return UnitResult(label, 0, "")
        done = runner(argv, capture_output=pipe or exec_argv is not None, text=True)
        judgement = judge_fragment(props, declares_user_units(exec_start)) if exec_argv is None else ""
        return UnitResult(label, done.returncode, judgement, done.stdout or "")
    finally:
        remove_known(work, created)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--units-dir", required=True, type=Path)
    ap.add_argument("--unit", required=True, help="e.g. fleet-status-tern-host-a")
    ap.add_argument("--drop", action="append", default=[], help="a property to leave out (repeatable)")
    ap.add_argument("--setenv", action="append", default=[], help="NAME=VALUE for the transient unit (repeatable)")
    ap.add_argument("--matrix", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--endpoint", help="sender only: the stub's URL")
    ap.add_argument("--key-id", help="sender only: the key id the stub expects")
    ap.add_argument(
        "--signing-key", help="a throwaway private key file replacing the credential (required for a sender)"
    )
    ap.add_argument("--ca", type=Path, help="sender only: the stub's certificate")
    ap.add_argument("--exec", dest="exec_argv", nargs="+", help="run this instead of ExecStart, in the unit's sandbox")
    args = ap.parse_args(argv[1:])

    variants = [frozenset(args.drop)]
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
                args.units_dir,
                args.unit,
                drop=drop,
                setenv=args.setenv,
                endpoint=args.endpoint,
                key_id=args.key_id,
                signing_key=args.signing_key,
                ca=args.ca,
                exec_argv=args.exec_argv,
                dry_run=args.dry_run,
            )
        except ProductionCredential:
            print("refused: this unit has a credential; give --signing-key (a throwaway key)", file=sys.stderr)
            return 2
        if not args.dry_run:
            verdict = "ok" if result.ok else f"FAILED exit={result.exit_status} {result.judgement}".rstrip()
            print(f"{result.label:<50} {verdict}")
            status |= not result.ok
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
