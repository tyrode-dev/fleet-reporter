"""The owner's by-hand run, start to finish, leaving nothing behind.

    sudo python tools/owner_run.py --units-dir DIR --endpoint-host HOST [--key-id ID]

DIR is `etc/systemd/system` of the built, never activated, system that declares the module. HOST is the host of
the real endpoint (it is only resolved, never contacted).

Who may run it: only a person at a terminal on the machine. It refuses to start unless it runs as root, standard
input and output are terminals, no automation marker (CI, GITHUB_ACTIONS, NONINTERACTIVE, TERM=dumb) is set, and
the person types this machine's host name (read from the system at run time, never stored) when asked. That
keeps an unattended or scripted run from starting by accident; it is not authentication, and it never asks for or
prints a secret.

The run
  1. refuses to start when the fragment directory named by the units exists (it would truncate a running
     reporter's fragments) and creates the group and the directory only when they are missing, exclusively, with
     interrupts held off until the fact that it created them is recorded;
  2. collects an inventory of what must never appear in a snapshot (the machine's peer keys, endpoints, allowed
     addresses, account name, home path) and stops when any part of it cannot be collected;
  3. runs each Tern collector four times (the hardening matrix) and judges every run by the fragment it wrote;
     a collector declared to read user units must have really read them;
  4. runs the WireGuard collector and the Tern collectors, then the sender against a local stub with a throwaway
     key: the stub answers 204 only for a complete, schema-valid, leak-free snapshot;
  5. with the throwaway key only (the production credential is never loaded): a missing key is reported by
     exactly one `sign/key-missing` event and a non-zero exit; the sender's masked directories are exactly the
     expected set and unreadable inside its sandbox, with a control that shows masking works; the endpoint host
     resolves under the sender's address-family filter;
  6. removes what it created, whatever happened: known files one by one, then `rmdir` (never a recursive
     removal); a directory that still holds a file nobody here created, or a group that cannot be removed,
     fails the run.

Output: one line per step with a fixed status code and, for counts, numbers. Nothing a collector wrote, no key
and no machine value is printed. Exit status 0 only when every step passed.
"""

from __future__ import annotations

import argparse
import base64
import grp
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import hand_run  # noqa: E402

GROUP = "fleet-status"
SECRETS_ROOT = "/run/secrets"
AUTOMATION_MARKERS = ("CI", "GITHUB_ACTIONS", "NONINTERACTIVE")
MISSING_KEY_EVENT = "evt=fleet.collector.terminal stage=sign reason=key-missing section=sender"
EVENT_PREFIX = "evt=fleet.collector.terminal"

# Programs run inside the sender's sandbox. Exit status 0 is a pass.
MASK_PROBE = """import os, sys
control, *paths = sys.argv[1:]
if not os.access(control, os.R_OK):
    sys.exit(10)
if any(os.access(p, os.R_OK | os.X_OK) for p in paths):
    sys.exit(11)
"""
READABLE_PROBE = """import os, sys
sys.exit(0 if os.access(sys.argv[1], os.R_OK | os.X_OK) else 1)
"""
RESOLVE_PROBE = """import socket, sys
socket.getaddrinfo(sys.argv[1], 443)
"""
MASK_PROBE_CODES = {10: "probe-control-unreadable", 11: "masked-path-readable"}


class Refused(Exception):
    """The run must not start. The message is a fixed reason."""


class InventoryError(Exception):
    """Part of the leak inventory could not be collected. `operation` is a fixed name."""

    def __init__(self, operation: str) -> None:
        super().__init__(operation)
        self.operation = operation


def ensure_person(
    stdin: object, stdout: object, environ: dict[str, str], euid: int, hostname: str, ask: Callable[[str], str]
) -> None:
    """Refuse unless a person at a terminal on this machine started the run. Raises `Refused`."""
    if euid != 0:
        raise Refused("not-root")
    if not (getattr(stdin, "isatty", lambda: False)() and getattr(stdout, "isatty", lambda: False)()):
        raise Refused("not-a-terminal")
    if any(environ.get(name) for name in AUTOMATION_MARKERS) or environ.get("TERM") == "dumb":
        raise Refused("automation-environment")
    try:
        typed = ask("Type this machine's host name to start: ")
    except EOFError:
        raise Refused("no-confirmation") from None
    if typed.strip() != hostname:
        raise Refused("confirmation-mismatch")


class System:
    """What the run does to the machine. Tests replace it; nothing else touches the system."""

    def run(self, argv: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
        return subprocess.run(argv, **kw)  # type: ignore[call-overload]

    def exists(self, path: str) -> bool:
        return os.path.lexists(path)

    def group_exists(self, name: str) -> bool:
        return self.run(["getent", "group", name], capture_output=True).returncode == 0

    def add_group(self, name: str) -> None:
        self.run(["groupadd", "--system", name], check=True)

    def del_group(self, name: str) -> bool:
        return self.run(["groupdel", name], capture_output=True).returncode == 0

    def make_dir(self, path: str, group: str) -> None:
        """Create the directory exclusively (an existing one is an error), root:group 0750."""
        os.mkdir(path, 0o750)
        try:
            os.chown(path, 0, grp.getgrnam(group).gr_gid)
            os.chmod(path, 0o750)  # noqa: S103 - root:group, not world-accessible
        except BaseException:
            os.rmdir(path)
            raise

    def unlink(self, path: str) -> bool:
        try:
            os.unlink(path)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return True

    def rmdir(self, path: str) -> bool:
        try:
            os.rmdir(path)
        except OSError:
            return False
        return True


@dataclass
class Created:
    group: bool = False
    directory: bool = False


def acquire(system: System, group: str, directory: str, created: Created) -> None:
    """Create the group (when missing) and the directory, recording each as created before an interrupt can land."""
    held = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
    try:
        if not system.group_exists(group):
            system.add_group(group)
            created.group = True
        system.make_dir(directory, group)
        created.directory = True
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, held)


def forbidden_literals(sh: Callable[..., subprocess.CompletedProcess[str]], home: str, user: str) -> list[str]:
    """What must never appear in a snapshot. Raises `InventoryError` naming the part that failed (never its output)."""
    found: set[str] = set()
    for operation, what, first in (
        ("wg-peers", "peers", 1),
        ("wg-endpoints", "endpoints", 2),
        ("wg-allowed-ips", "allowed-ips", 2),
    ):
        try:
            done = sh(["wg", "show", "all", what], capture_output=True, text=True)
        except OSError:
            raise InventoryError(operation) from None
        if done.returncode != 0:
            raise InventoryError(operation)
        for line in done.stdout.splitlines():
            for field in line.split()[first:]:
                if field == "(none)":
                    continue
                value = field.rsplit(":", 1)[0] if what == "endpoints" else field.split("/")[0]
                found.add(value)
                found.add(value.strip("[]"))
    if not found - {""}:
        raise InventoryError("inventory-empty")
    if not user:
        raise InventoryError("account-name")
    if not home:
        raise InventoryError("home-path")
    return sorted((found | {user, home}) - {""})


def expected_masks(key_source: str) -> list[str]:
    """The paths the sender must mask: the key's directory, the top two components of its path, the secrets root."""
    directory = os.path.dirname(key_source)
    top = "/" + "/".join(key_source.strip("/").split("/")[:2])
    return list(dict.fromkeys(f"-{p}" for p in (directory, top, SECRETS_ROOT)))


def credential_source(props: list[tuple[str, str]]) -> str | None:
    for key, value in props:
        if key == "LoadCredential":
            _, _, source = value.partition(":")
            return source or None
    return None


def missing_key_reported(output: str, exit_status: int) -> bool:
    """Exactly one terminal event, and it is the complete missing-key one, with a non-zero exit."""
    events = [line.strip() for line in output.splitlines() if line.strip().startswith(EVENT_PREFIX)]
    return exit_status != 0 and events == [MISSING_KEY_EVENT]


def resolve_argv(host: str) -> list[str]:
    """The command that resolves the endpoint host inside the sender's sandbox (`{python}` is its interpreter)."""
    return ["{python}", "-c", RESOLVE_PROBE, host]


def fragment_files(units_dir: Path, units: list[str]) -> list[Path]:
    paths = []
    for name in units:
        props, _ = hand_run.service_properties((units_dir / f"{name}.service").read_text())
        path = hand_run.fragment_path(props)
        if path is None:
            raise Refused("unit-without-fragment")
        paths.append(Path(path))
    return paths


def execute(
    args: argparse.Namespace,
    *,
    system: System | None = None,
    popen: Callable[..., subprocess.Popen[str]] = subprocess.Popen,
    unit_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    say: Callable[[str], None] = print,
    home: str | None = None,
    user: str | None = None,
) -> int:
    system = system or System()
    work_parent = getattr(args, "work_parent", "/run")
    tern = sorted(p.stem for p in args.units_dir.glob("fleet-status-tern-*.service"))
    collectors = ["fleet-status-wireguard", *tern]
    sender = "fleet-status-send"
    try:
        files = fragment_files(args.units_dir, collectors) if tern else []
        sender_props, _ = hand_run.service_properties((args.units_dir / f"{sender}.service").read_text())
    except (OSError, Refused):
        say("refused: units-incomplete")
        return 2
    directories = {p.parent for p in files}
    key_source = credential_source(sender_props)
    if len(directories) != 1 or key_source is None:
        say("refused: units-incomplete")
        return 2
    (fragment_dir,) = directories
    if system.exists(str(fragment_dir)):
        say("refused: fragment-directory-exists")
        return 2

    work = Path(tempfile.mkdtemp(prefix="owner-run-"))
    created = Created()
    stub: subprocess.Popen[str] | None = None
    control: Path | None = None
    failures: list[str] = []
    stub_out = work / "stub"

    def unit(name: str, **kw: object) -> hand_run.UnitResult:
        kw.setdefault("runner", unit_runner)
        kw.setdefault("work_parent", work_parent)
        return hand_run.run_unit(args.units_dir, name, **kw)  # type: ignore[arg-type]

    def record(step: str, result: hand_run.UnitResult, codes: dict[int, str] | None = None) -> None:
        reason = result.judgement or (codes or {}).get(result.exit_status, "")
        shown = "ok" if result.ok else f"FAILED exit={result.exit_status} {reason}".rstrip()
        say(f"{step:<58} {result.label:<40} {shown}")
        if not result.ok:
            failures.append(step)

    def check(step: str, passed: bool, detail: str = "") -> None:
        say(f"{step:<58} {'ok' if passed else 'FAILED ' + detail}".rstrip())
        if not passed:
            failures.append(step)

    try:
        acquire(system, GROUP, str(fragment_dir), created)

        try:
            literals = forbidden_literals(
                system.run,
                home or os.path.expanduser("~"),
                user if user is not None else os.environ.get("SUDO_USER", ""),
            )
        except InventoryError as exc:
            say(f"inventory: FAILED {exc.operation}")
            failures.append("inventory")
            return 1
        forbid = work / "forbid.txt"
        forbid.write_text("\n".join(literals) + "\n")
        forbid.chmod(0o600)
        say(f"inventory: ok ({len(literals)} literals)")

        key = work / "throwaway.pem"
        system.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(key)], check=True, capture_output=True)
        key.chmod(0o600)
        der = system.run(
            ["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"], check=True, capture_output=True
        ).stdout
        public = base64.b64encode(der[-32:]).decode()
        with socket.socket() as s:
            s.bind(("localhost", 0))
            port = s.getsockname()[1]
        endpoint = f"https://localhost:{port}/api/fleet-status/ingest"
        stub = popen(
            [
                sys.executable, str(Path(__file__).with_name("stub_receiver.py")),
                "--public-key-base64", public, "--key-id", args.key_id, "--audience", endpoint,
                "--port", str(port), "--out", str(stub_out), "--forbid", str(forbid),
            ],
            stdout=subprocess.PIPE,
            text=True,
        )  # fmt: skip
        first = stub.stdout.readline() if stub.stdout is not None else ""
        if not first.strip():
            check("stub: started", False, "no-answer")
            return 1
        ca = stub_out / "ca.pem"

        for name in tern:
            for variant in ("all", "mdwe", "syscall", "both"):
                drop = {"all": set(), "mdwe": {"MemoryDenyWriteExecute"}, "syscall": {"SystemCallFilter"}}.get(
                    variant, set(hand_run.MATRIX_SETTINGS)
                )
                record(f"hardening matrix: {name}", unit(name, drop=frozenset(drop)))
        record("collector: fleet-status-wireguard", unit("fleet-status-wireguard"))
        for name in tern:
            record(f"collector: {name}", unit(name))

        record(
            "sender: post to the stub", unit(sender, endpoint=endpoint, key_id=args.key_id, signing_key=str(key), ca=ca)
        )
        verdict_file = stub_out / "verdict-1.json"
        try:
            verdict = json.loads(verdict_file.read_text())
        except (OSError, ValueError):
            verdict = {}
        good = (
            verdict.get("complete") is True
            and verdict.get("leaks") == []
            and verdict.get("schema") == []
            and verdict.get("userUnitsUnread") == 0
        )
        counts = (
            f"schema={len(verdict.get('schema', []))} leaks={len(verdict.get('leaks', []))} "
            f"errors={verdict.get('errorEntries', 0)} userUnitsUnread={verdict.get('userUnitsUnread', 0)}"
        )
        check("stub verdict: complete, schema-valid, no leaks", good, counts)

        missing = unit(
            sender, endpoint=endpoint, key_id=args.key_id, signing_key=str(work / "absent.pem"), ca=ca, pipe=True
        )
        check(
            "sender: a missing key is reported once as key-missing",
            missing_key_reported(missing.output, missing.exit_status),
        )

        actual = [v for k, v in sender_props if k == "InaccessiblePaths"]
        expected = expected_masks(key_source)
        check(
            "sender: the masked paths are the expected set",
            bool(expected) and sorted(actual) == sorted(expected),
            "mask-set-differs",
        )
        present = [p.lstrip("-") for p in expected if system.exists(p.lstrip("-"))]
        check(
            "sender: the key's directory exists to be probed",
            expected[0].lstrip("-") in present,
            "key-directory-absent",
        )
        record(
            "sender: the masked paths are unreadable (and a control is)",
            unit(sender, signing_key=str(key), exec_argv=["{python}", "-c", MASK_PROBE, "{python}", *present]),
            MASK_PROBE_CODES,
        )
        control = Path(tempfile.mkdtemp(prefix="fleet-status-owner-control-", dir=work_parent))
        control.chmod(0o755)
        unmasked = unit(sender, signing_key=str(key), drop=frozenset({"InaccessiblePaths"}),
                        exec_argv=["{python}", "-c", READABLE_PROBE, str(control)])  # fmt: skip
        record("control: an ordinary directory is readable without a mask", unmasked)
        masked = unit(sender, signing_key=str(key), drop=frozenset({"InaccessiblePaths"}),
                      extra_props=[("InaccessiblePaths", str(control))],
                      exec_argv=["{python}", "-c", READABLE_PROBE, str(control)])  # fmt: skip
        check(
            "control: the same directory is unreadable once masked",
            masked.exit_status == 1,
            "mask-mechanism-ineffective",
        )
        record(
            "sender: the endpoint host resolves under the filter",
            unit(sender, signing_key=str(key), exec_argv=resolve_argv(args.endpoint_host)),
        )
    finally:
        failures += _cleanup(system, stub, work, stub_out, control, files, fragment_dir, created)
    say("PASSED" if not failures else f"FAILED: {len(set(failures))} step(s)")
    return 1 if failures else 0


def _cleanup(
    system: System,
    stub: subprocess.Popen[str] | None,
    work: Path,
    stub_out: Path,
    control: Path | None,
    files: list[Path],
    fragment_dir: Path,
    created: Created,
) -> list[str]:
    """Undo exactly what the run did; return fixed codes for anything that could not be undone."""
    left: list[str] = []
    if stub is not None:
        stub.terminate()
        try:
            stub.wait(timeout=10)
        except subprocess.TimeoutExpired:
            stub.kill()
            stub.wait()
        if stub.stdout:
            stub.stdout.close()
    if stub_out.exists():
        names = [n for n in os.listdir(stub_out) if re.fullmatch(r"(received|verdict)-[0-9]+\.json", n)]
        known = ["ca.pem", "tls-key.pem", "public-key.der", *names]
        if not hand_run.remove_known(stub_out, known):
            left.append("left-behind:stub-directory")
    if not hand_run.remove_known(work, ["forbid.txt", "throwaway.pem"]):
        left.append("left-behind:working-directory")
    if control is not None and not system.rmdir(str(control)):
        left.append("left-behind:control-directory")
    if created.directory:
        for path in files:
            if not system.unlink(str(path)):
                left.append("left-behind:fragment")
        if not system.rmdir(str(fragment_dir)):
            left.append("left-behind:fragment-directory")
    if created.group and not system.del_group(GROUP):
        left.append("left-behind:group")
    return left


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--units-dir", required=True, type=Path)
    ap.add_argument("--key-id", default="owner-run")
    ap.add_argument("--endpoint-host", required=True, help="the host of the real endpoint, to check it resolves")
    args = ap.parse_args(argv[1:])
    if not re.fullmatch(r"[a-z0-9-]{1,32}", args.key_id):
        print("refused: key-id", file=sys.stderr)
        return 2
    try:
        ensure_person(sys.stdin, sys.stdout, dict(os.environ), os.geteuid(), socket.gethostname(), input)
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    try:
        return execute(args)
    except KeyboardInterrupt:
        print("interrupted: what the run created was removed", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main(sys.argv))
