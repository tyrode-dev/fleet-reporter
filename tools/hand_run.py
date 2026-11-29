"""Run the module's units by hand against a local stub, one hardening setting at a time.

    sudo python tools/hand_run.py --units-dir DIR --unit NAME [--matrix | --drop SETTING ...] [--dry-run]
         [--endpoint URL --key-id ID --signing-key FILE --ca FILE] [--exec COMMAND]

DIR holds the unit files the module generated (`etc/systemd/system` of a built, never activated, system).
The unit's [Service] properties become `-p` arguments of `systemd-run`, so the transient unit has exactly
the sandboxing of the real one. `--drop` removes a property; `--matrix` runs the unit four times (all
settings, without MemoryDenyWriteExecute, without SystemCallFilter, without both).

A collector is judged by what it wrote, not by its exit status: it exits 0 when the daemon did not answer and
leaves an error marker in its fragment. After every run the fragment (the unit's `StandardOutput=truncate:`
file) is read, before the next run truncates it, and the run counts only if it is a valid, non-error fragment.

For the sender, `--endpoint` posts to a stub instead (the configuration is copied with the stub's endpoint
and key id), `--signing-key` replaces the credential with a throwaway key, and `--ca` is the stub's
certificate. The copies live in a world-readable directory under /run (the sender's private /tmp hides any
other), removed afterwards. `--exec` runs another command with the unit's sandbox instead of its ExecStart;
`{python}` stands for the interpreter of the unit's ExecStart. `--dry-run` prints the commands and runs nothing.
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
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from fleet_reporter import format as fmt  # noqa: E402

#: Properties of the unit file that systemd-run supplies.
SKIP = {"ExecStart"}
MATRIX_SETTINGS = ("MemoryDenyWriteExecute", "SystemCallFilter")
TRUNCATE = re.compile(r"truncate:(/\S+\.json)$")


@dataclass
class UnitResult:
    label: str
    exit_status: int
    judgement: str  # "" when the run counts as successful, else why not
    output: str = ""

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
    exec_start: str,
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
    return [*argv, "--", *shlex.split(exec_start)]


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


def judge_fragment(props: list[tuple[str, str]]) -> str:
    """For a collector: why the fragment it wrote is not a success ("" when it is). Not a collector: ""."""
    path = next((m.group(1) for k, v in props if k == "StandardOutput" and (m := TRUNCATE.match(v))), None)
    if path is None:
        return ""
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return "no fragment was written"
    if not raw:
        return "the fragment is empty"
    try:
        data = fmt.parse_json(raw)
    except fmt.Violations:
        return "the fragment is not JSON"
    if isinstance(data, dict) and set(data) == {"error"}:
        return f"the collector reported an error marker ({data['error']}): nothing was collected"
    kind = "wireguard" if Path(path).name == "wireguard.json" else "tern"
    problems = fmt.check_fragment_data(kind, data)
    return f"the fragment does not match the schema ({problems[0]})" if problems else ""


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
    exec_command: str | None = None,
    pipe: bool = False,
    dry_run: bool = False,
    work_parent: str | None = "/run",
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> UnitResult:
    props, exec_start = service_properties((units_dir / f"{unit}.service").read_text())
    env = list(setenv or [])
    work = Path(tempfile.mkdtemp(prefix="fleet-status-hand-run-", dir=None if dry_run else work_parent))
    work.chmod(0o755)
    try:
        if endpoint:
            exec_start = retarget_sender(exec_start, endpoint, key_id, work)
        if ca:
            shutil.copyfile(ca, work / "ca.pem")
            (work / "ca.pem").chmod(0o644)
            env.append(f"CURL_CA_BUNDLE={work / 'ca.pem'}")
        if signing_key:
            props = [(k, f"signing-key:{signing_key}" if k == "LoadCredential" else v) for k, v in props]
        if exec_command:
            exec_start = exec_command.replace("{python}", shlex.split(exec_start)[0])
        label = ", ".join(sorted(drop)) or "(nothing)"
        argv = command(unit, props, exec_start, set(drop), env, pipe=pipe or bool(exec_command))
        if dry_run:
            print(f"{label:<50} " + " ".join(shlex.quote(a) for a in argv))
            return UnitResult(label, 0, "")
        done = runner(argv, capture_output=pipe or bool(exec_command), text=True)
        judgement = judge_fragment(props) if not exec_command else ""
        return UnitResult(label, done.returncode, judgement, (done.stdout or "") if done.stdout else "")
    finally:
        shutil.rmtree(work, ignore_errors=True)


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
    ap.add_argument("--signing-key", help="sender only: a throwaway private key file replacing the real credential")
    ap.add_argument("--ca", type=Path, help="sender only: the stub's certificate")
    ap.add_argument("--exec", dest="exec_command", help="run this instead of ExecStart, in the unit's sandbox")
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
        result = run_unit(
            args.units_dir,
            args.unit,
            drop=drop,
            setenv=args.setenv,
            endpoint=args.endpoint,
            key_id=args.key_id,
            signing_key=args.signing_key,
            ca=args.ca,
            exec_command=args.exec_command,
            dry_run=args.dry_run,
        )
        if not args.dry_run:
            verdict = "ok" if result.ok else f"FAILED (exit status {result.exit_status}) {result.judgement}".rstrip()
            print(f"{result.label:<50} {verdict}")
            status |= not result.ok
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
