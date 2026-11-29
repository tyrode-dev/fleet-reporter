"""The owner's by-hand run, start to finish, leaving nothing behind (or telling you exactly what it left).

    sudo python3 -B tools/owner_run.py --units-dir DIR [--key-id ID]
    sudo python3 -B tools/owner_run.py --recover

DIR is `etc/systemd/system` of the built, never activated, system that declares the module. The endpoint host is
read from the sender's configuration; it is only resolved, never contacted.

Who may run it: only a person at a terminal on the machine. It refuses to start unless it runs as root, standard
input and output are terminals, no automation marker (CI, GITHUB_ACTIONS, NONINTERACTIVE, TERM=dumb) is set, and
the person types this machine's host name (read from the system at run time, never stored) after a summary of
exactly which programs will run. That stops an unattended or scripted run from starting by accident; it is not
authentication, and it never asks for or prints a secret.

Nothing is created until every refusal is behind it: not a root user, not a terminal, a missing tool, an unusable
unit set, an existing fragment directory, an existing run state. The first thing created is the run's state
directory (exclusively, so two runs cannot overlap); a private record in it names everything the run creates, with
the identity of each (device and inode of a directory, group id, process id and start time), written before an
interrupt can land. Every catchable termination signal unwinds and cleans up; for a kill that cannot be caught,
`--recover` reads the record and removes exactly that run's resources, never by name alone.

Output: one line per step with a fixed status code and numbers. Nothing a collector wrote, no key and no machine
value is printed. The last two lines always say how it ended (`RESULT`) and what is left (`LEFT BEHIND`).
Exit status: 0 passed, 1 failed acceptance, 2 refused (nothing created), 3 passed or failed but something is left
behind, 130 interrupted.
"""

from __future__ import annotations

import argparse
import base64
import grp
import ipaddress
import json
import os
import pwd
import re
import select
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

sys.dont_write_bytecode = True  # importing the tools (and the package they use) creates nothing on disk
sys.path.insert(0, str(Path(__file__).resolve().parent))

import hand_run  # noqa: E402

GROUP = "fleet-status"
STATE_DIR = "/run/fleet-status-owner-run"
SECRETS_ROOT = "/run/secrets"
AUTOMATION_MARKERS = ("CI", "GITHUB_ACTIONS", "NONINTERACTIVE")
TRUSTED_DIRS = ("/run/current-system/sw/bin", "/run/wrappers/bin", "/usr/bin", "/bin")
TOOLS = ("wg", "getent", "groupadd", "groupdel", "openssl", "systemd-run", "systemctl")
MISSING_KEY_EVENT = "evt=fleet.collector.terminal stage=sign reason=key-missing section=sender"
EVENT_PREFIX = "evt=fleet.collector.terminal"
TOOL_TIMEOUT_S = 30
READY_TIMEOUT_S = 20
READY_MAX_BYTES = 4096
KEY_RE = re.compile(r"[A-Za-z0-9+/]{43}=")
IFACE_RE = re.compile(r"[A-Za-z0-9._-]{1,15}")
CATCHABLE = (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM)

# Programs run inside the sender's sandbox. Exit status 0 is a pass.
MASK_PROBE = """import os, sys
control, *paths = sys.argv[1:]
if not os.access(control, os.R_OK):
    sys.exit(10)
if any(os.access(p, os.R_OK) or os.access(p, os.X_OK) for p in paths):
    sys.exit(11)
"""
READABLE_PROBE = """import os, sys
sys.exit(0 if os.access(sys.argv[1], os.R_OK) and os.access(sys.argv[1], os.X_OK) else 1)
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


class Interrupted(KeyboardInterrupt):
    """A catchable termination signal arrived."""


def _raise_interrupted(signum: int, frame: object) -> None:
    raise Interrupted(signum)


# --- who may run it, and which programs -------------------------------------------------------------------


def resolve_tools(dirs: tuple[str, ...] = TRUSTED_DIRS, names: tuple[str, ...] = TOOLS) -> dict[str, str]:
    """Each external program, by absolute path, looked up once in trusted locations (never through PATH)."""
    found: dict[str, str] = {}
    for name in names:
        for directory in dirs:
            candidate = os.path.join(directory, name)
            real = os.path.realpath(candidate)
            if os.path.isfile(real) and os.access(real, os.X_OK):
                found[name] = candidate
                break
        else:
            raise Refused(f"tool-missing:{name}")
    return found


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


def invoking_account(environ: dict[str, str], euid: int = 0) -> tuple[str, str]:
    """The account that started the run and its home, from one account record."""
    sudo_user = environ.get("SUDO_USER")
    try:
        record = pwd.getpwnam(sudo_user) if sudo_user else pwd.getpwuid(euid)
    except KeyError:
        raise Refused("invoking-account-unknown") from None
    return record.pw_name, record.pw_dir


# --- the machine ------------------------------------------------------------------------------------------


class System:
    """What the run does to the machine. Tests replace it; nothing else touches the system."""

    def __init__(self, tools: dict[str, str] | None = None) -> None:
        self.tools = tools or {}

    def tool(self, name: str) -> str:
        return self.tools.get(name, name)

    def run(self, argv: list[str], timeout: float = TOOL_TIMEOUT_S) -> hand_run.Bounded:
        return hand_run.run_bounded(argv, timeout)

    def exists(self, path: str) -> bool:
        return os.path.lexists(path)

    def public_der(self, key: Path) -> bytes | None:
        """The public half of the throwaway key as DER, captured as bytes with a deadline."""
        try:
            done = subprocess.run(
                [self.tool("openssl"), "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
                capture_output=True,
                timeout=TOOL_TIMEOUT_S,
            )
        except (subprocess.TimeoutExpired, OSError):
            return None
        return done.stdout if done.returncode == 0 and len(done.stdout) >= 32 else None

    def group_gid(self, name: str) -> int | None:
        try:
            return grp.getgrnam(name).gr_gid
        except KeyError:
            return None

    def add_group(self, name: str) -> bool:
        return self.run([self.tool("groupadd"), "--system", name]).returncode == 0

    def del_group(self, name: str) -> bool:
        return self.run([self.tool("groupdel"), name]).returncode == 0

    def make_dir(self, path: str, group: str) -> tuple[int, int]:
        """Create the directory exclusively, private from creation, then root:group 0750. Returns (device, inode)."""
        os.mkdir(path, 0o700)
        try:
            os.chown(path, 0, grp.getgrnam(group).gr_gid)
            os.chmod(path, 0o750)  # noqa: S103 - root:group, not world-accessible
            info = os.stat(path)
        except BaseException:
            os.rmdir(path)
            raise
        return info.st_dev, info.st_ino

    def identity(self, path: str) -> tuple[int, int] | None:
        try:
            info = os.lstat(path)
        except OSError:
            return None
        return info.st_dev, info.st_ino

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
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return True

    def stop_unit(self, name: str) -> bool:
        return self.run([self.tool("systemctl"), "stop", name]).returncode == 0

    def process_start(self, pid: int) -> str | None:
        """An identity for a process: its start time from /proc, so a reused pid is not mistaken for it."""
        try:
            stat = Path(f"/proc/{pid}/stat").read_text()
        except OSError:
            return None
        return stat.rsplit(")", 1)[-1].split()[19]

    def signal_process(self, pid: int, signum: int) -> None:
        try:
            os.kill(pid, signum)
        except OSError:
            pass


# --- the inventory ----------------------------------------------------------------------------------------


def _rows(text: str, fields: int) -> list[list[str]]:
    rows = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) != fields or not IFACE_RE.fullmatch(parts[0]) or not KEY_RE.fullmatch(parts[1]):
            raise ValueError("row")
        rows.append(parts)
    return rows


def parse_peers(text: str) -> set[str]:
    """`wg show all peers`: `<interface>\\t<public key>` per row. Keys are kept whole."""
    return {row[1] for row in _rows(text, 2)}


def parse_endpoints(text: str) -> set[str]:
    """`wg show all endpoints`: `<interface>\\t<key>\\t<host:port or [v6]:port or (none)>`. The port is dropped."""
    found: set[str] = set()
    for row in _rows(text, 3):
        endpoint = row[2]
        if endpoint == "(none)":
            continue
        host, sep, port = endpoint.rpartition(":")
        if not sep or not port.isdigit() or not host:
            raise ValueError("endpoint")
        found.add(host)
        found.add(host.strip("[]"))
    return found


def parse_allowed_ips(text: str) -> set[str]:
    """`wg show all allowed-ips`: `<interface>\\t<key>\\t<space-separated address/prefix or (none)>`. Prefix dropped."""
    found: set[str] = set()
    for row in _rows(text, 3):
        if row[2] == "(none)":
            continue
        for item in row[2].split(" "):
            address, _, prefix = item.partition("/")
            ipaddress.ip_address(address)  # raises ValueError for anything that is not an address
            if prefix and not prefix.isdigit():
                raise ValueError("prefix")
            found.add(address)
    return found


GRAMMARS = (
    ("wg-peers", "peers", parse_peers),
    ("wg-endpoints", "endpoints", parse_endpoints),
    ("wg-allowed-ips", "allowed-ips", parse_allowed_ips),
)


def forbidden_literals(system: System, home: str, user: str) -> list[str]:
    """What must never appear in a snapshot. Raises `InventoryError` naming the part that failed (never its output)."""
    found: set[str] = set()
    for operation, what, parse in GRAMMARS:
        done = system.run([system.tool("wg"), "show", "all", what])
        if done.returncode != 0 or done.timed_out:
            raise InventoryError(operation)
        try:
            found |= parse(done.stdout)
        except ValueError:
            raise InventoryError(operation) from None
    if not found:
        raise InventoryError("inventory-empty")
    if not user:
        raise InventoryError("account-name")
    if not home:
        raise InventoryError("home-path")
    return sorted(found | {user, home})


# --- expectations -----------------------------------------------------------------------------------------


def expected_masks(key_source: str) -> list[str]:
    """The paths the sender must mask: the key's directory, the top two components of its path, the secrets root."""
    directory = os.path.dirname(key_source)
    top = "/" + "/".join(key_source.strip("/").split("/")[:2])
    return list(dict.fromkeys(f"-{p}" for p in (directory, top, SECRETS_ROOT)))


def credential_source(props: tuple[tuple[str, str], ...] | list[tuple[str, str]]) -> str | None:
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
    return ["{python}", "-B", "-c", RESOLVE_PROBE, host]


def endpoint_host(sender_config: dict) -> str:
    try:
        host = urlsplit(sender_config["endpoint"]).hostname
    except (KeyError, TypeError, ValueError):
        host = None
    if not host:
        raise Refused("endpoint-host-missing")
    return host


# --- the run's state and record ---------------------------------------------------------------------------


@dataclass
class Record:
    """What the run created, with identities. Written atomically to `<state>/private/record.json`."""

    pid: int
    start: str | None
    group: dict = field(default_factory=dict)  # {"intent": bool, "created": bool, "gid": int}
    fragments: dict = field(default_factory=dict)  # {"path", "dev", "ino", "files": [...]} , "intent" before creation
    control: dict = field(default_factory=dict)  # {"path", "dev", "ino"}
    stub: dict = field(default_factory=dict)  # {"pid", "start"}
    units: list[str] = field(default_factory=list)

    def dump(self) -> str:
        return json.dumps(self.__dict__, indent=1)


class State:
    """The run's directory: it serialises runs, holds the private record, the work files and the shared handoff."""

    def __init__(self, base: str, system: System) -> None:
        self.base = Path(base)
        self.system = system
        self.private = self.base / "private"
        self.handoff = self.base / "handoff"
        self.record = Record(os.getpid(), system.process_start(os.getpid()))
        self.created = False

    def create(self) -> None:
        """Exclusive; private from creation. Raises FileExistsError when a run (or its remains) is there."""
        os.mkdir(self.base, 0o700)
        self.created = True
        os.mkdir(self.private, 0o700)
        os.mkdir(self.handoff, 0o700)
        self.save()
        # A unit's dynamic user must reach the handoff files: the state directory can be searched (not listed) and the
        # handoff directory read; the private directory (record, inventory, key) stays 0700 and root's.
        os.chmod(self.handoff, 0o755)  # noqa: S103 - holds nothing secret
        os.chmod(self.base, 0o711)  # noqa: S103 - search only

    def save(self) -> None:
        target = self.private / "record.json"
        temp = self.private / "record.json.tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(self.record.dump())
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, target)

    def known_files(self) -> list[tuple[Path, list[str]]]:
        """Directory -> the names this run creates in it (anything else in them is not ours)."""
        stub = self.private / "stub"
        names = os.listdir(stub) if stub.is_dir() else []
        stub_known = [
            "ca.pem",
            "tls-key.pem",
            "public-key.der",
            *[n for n in names if re.fullmatch(r"(received|verdict)-[0-9]+\.json", n)],
        ]
        return [
            (stub, stub_known),
            (self.private, ["forbid.txt", "throwaway.pem", "record.json", "record.json.tmp"]),
        ]  # fmt: skip

    def remove(self) -> list[str]:
        """Remove the state directory's known contents, then the directories with rmdir. Returns left-behind codes."""
        left: list[str] = []
        for directory, names in self.known_files():
            if directory.exists() and not hand_run.remove_known(directory, names):
                left.append("left-behind:state-directory")
        for leftover in sorted(self.handoff.glob("fleet-status-hand-run-*")) if self.handoff.exists() else []:
            if not hand_run.remove_known(leftover, ["sender.json", "ca.pem"]):
                left.append("left-behind:handoff-directory")
        for directory in (self.handoff, self.base):
            if directory.exists() and not self.system.rmdir(str(directory)):
                left.append("left-behind:state-directory")
        return sorted(set(left))


def acquire(system: System, state: State, fragment_dir: str, files: list[str]) -> None:
    """Create the group (when missing) and the fragment directory, each recorded before an interrupt can land.

    The intent is written first, the resource is created, and its identity is written, all with catchable signals
    held off. A kill that cannot be caught between the steps leaves a record that `--recover` reads.
    """
    held = signal.pthread_sigmask(signal.SIG_BLOCK, set(CATCHABLE))
    try:
        rec = state.record
        if system.group_gid(GROUP) is None:
            rec.group = {"intent": True, "created": False}
            state.save()
            if not system.add_group(GROUP):
                raise OSError("group")
            rec.group = {"intent": True, "created": True, "gid": system.group_gid(GROUP)}
            state.save()
        rec.fragments = {"intent": True, "path": fragment_dir, "files": [Path(f).name for f in files]}
        state.save()
        dev, ino = system.make_dir(fragment_dir, GROUP)
        rec.fragments.update({"dev": dev, "ino": ino})
        state.save()
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, held)


def release(system: System, state: State) -> list[str]:
    """Undo exactly what the record says this run created, each action independent of the others.

    Every directory is removed only when its identity is the recorded one, and only with `rmdir` after its known
    files; a group only when it is the recorded one. Returns fixed codes for what could not be undone.
    """
    left: list[str] = []
    rec = state.record

    def attempt(code: str, action: Callable[[], bool]) -> None:
        try:
            ok = action()
        except Exception:
            ok = False
        if not ok:
            left.append(code)

    if rec.stub:

        def stop_stub() -> bool:
            pid = rec.stub["pid"]
            if system.process_start(pid) == rec.stub.get("start"):
                system.signal_process(pid, signal.SIGTERM)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and system.process_start(pid) == rec.stub.get("start"):
                    time.sleep(0.05)
                if system.process_start(pid) == rec.stub.get("start"):
                    system.signal_process(pid, signal.SIGKILL)
            return system.process_start(pid) != rec.stub.get("start")

        attempt("left-behind:stub-process", stop_stub)
    for unit in rec.units:
        attempt("left-behind:transient-unit", lambda unit=unit: system.stop_unit(unit) or True)
    if rec.control:

        def drop_control() -> bool:
            ident = system.identity(rec.control["path"])
            if ident is None:
                return True
            if ident != (rec.control["dev"], rec.control["ino"]):
                return False  # not the directory this run made: left alone
            return system.rmdir(rec.control["path"])

        attempt("left-behind:control-directory", drop_control)
    if rec.fragments:

        def drop_fragments() -> bool:
            frag = rec.fragments
            ident = system.identity(frag["path"])
            if ident is None:
                return True
            if "dev" not in frag or ident != (frag["dev"], frag["ino"]):
                return False  # unconfirmed or not ours: never removed by name
            ok = all(system.unlink(os.path.join(frag["path"], name)) for name in frag["files"])
            return system.rmdir(frag["path"]) and ok

        attempt("left-behind:fragment-directory", drop_fragments)
    if rec.group.get("intent"):

        def drop_group() -> bool:
            gid = system.group_gid(GROUP)
            if gid is None:
                return True
            if not rec.group.get("created") or gid != rec.group.get("gid"):
                return False  # unconfirmed or not ours: never removed by name
            return system.del_group(GROUP)

        attempt("left-behind:group", drop_group)
    if state.created:
        left += state.remove()
    return sorted(set(left))


# --- the run ----------------------------------------------------------------------------------------------


def read_ready(stub: subprocess.Popen, expected_listening: str, expected_ca: str) -> bool:
    """A bounded, parsed readiness message with a deadline: one line, at most 4 KiB, naming what was asked for."""
    if stub.stdout is None:
        return False
    fd = stub.stdout.fileno()
    deadline = time.monotonic() + READY_TIMEOUT_S
    data = b""
    while b"\n" not in data and len(data) < READY_MAX_BYTES:
        wait = deadline - time.monotonic()
        if wait <= 0:
            return False
        ready, _, _ = select.select([fd], [], [], wait)
        if not ready:
            return False
        chunk = os.read(fd, READY_MAX_BYTES - len(data))
        if not chunk:
            return False
        data += chunk
    line = data.split(b"\n", 1)[0]
    try:
        message = json.loads(line.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    return (
        isinstance(message, dict)
        and set(message) == {"listening", "ca"}
        and message["listening"] == expected_listening
        and message["ca"] == expected_ca
    )


def execute(
    args: argparse.Namespace,
    *,
    system: System | None = None,
    tools: dict[str, str] | None = None,
    popen: Callable[..., subprocess.Popen] = subprocess.Popen,
    unit_runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    say: Callable[[str], None] = print,
    account: tuple[str, str] | None = None,
    store: str = hand_run.STORE,
    ready: Callable[[subprocess.Popen, str, str], bool] = read_ready,
) -> tuple[int, list[str]]:
    """Run everything. Returns (exit status, codes of what is left behind). Prints its own result lines."""
    system = system or System(tools)
    state_dir = getattr(args, "state_dir", STATE_DIR)
    # --- refusals: nothing has been created ---
    try:
        units = hand_run.load_pinned(args.units_dir, store)
    except hand_run.UnitRefused as exc:
        say(f"refused: {exc.code}")
        return 2, []
    sender = units["fleet-status-send"]
    try:
        host = endpoint_host(sender.config)
        user, home = account or invoking_account(dict(os.environ))
    except Refused as exc:
        say(f"refused: {exc}")
        return 2, []
    key_source = credential_source(sender.props)
    files = hand_run.fragment_files(units)
    if key_source is None or not files:
        say("refused: units-incomplete")
        return 2, []
    fragment_dir = str(Path(files[0]).parent)
    if system.exists(fragment_dir):
        say("refused: fragment-directory-exists")
        return 2, []
    if system.exists(state_dir):
        say("refused: state-exists (a run is active, or its remains: see --recover)")
        return 2, []

    state = State(state_dir, system)
    stub: subprocess.Popen | None = None
    failures: list[str] = []
    interrupted = False
    previous = {sig: signal.signal(sig, _raise_interrupted) for sig in CATCHABLE}

    def unit(name: str, **kw: object) -> hand_run.UnitResult:
        kw.setdefault("runner", unit_runner)
        kw.setdefault("handoff_parent", str(state.handoff))
        kw.setdefault("systemd_run", system.tool("systemd-run"))
        kw.setdefault("on_launch", _launched(state))
        result = hand_run.run_unit(units, name, **kw)  # type: ignore[arg-type]
        state.record.units.clear()  # the unit finished (it is collected): nothing to stop
        state.save()
        return result

    def record(step: str, result: hand_run.UnitResult, codes: dict[int, str] | None = None) -> None:
        reason = result.judgement or result.left_behind or (codes or {}).get(result.exit_status, "")
        shown = "ok" if result.ok else f"FAILED exit={result.exit_status} {reason}".rstrip()
        say(f"{step:<58} {result.label:<40} {shown}")
        if not result.ok:
            failures.append(step)

    def check(step: str, passed: bool, detail: str = "") -> None:
        say(f"{step:<58} {'ok' if passed else 'FAILED ' + detail}".rstrip())
        if not passed:
            failures.append(step)

    def steps() -> int:
        nonlocal stub
        held = signal.pthread_sigmask(signal.SIG_BLOCK, set(CATCHABLE))
        try:
            state.create()  # exclusive: the first thing created, and it serialises runs
        except FileExistsError:
            signal.pthread_sigmask(signal.SIG_SETMASK, held)
            say("refused: state-exists (a run is active, or its remains: see --recover)")
            return 2
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, held)
        acquire(system, state, fragment_dir, files)

        try:
            literals = forbidden_literals(system, home, user)
        except InventoryError as exc:
            say(f"inventory: FAILED {exc.operation}")
            failures.append("inventory")
            return 1
        forbid = state.private / "forbid.txt"
        forbid.write_text("\n".join(literals) + "\n")
        forbid.chmod(0o600)
        say(f"inventory: ok ({len(literals)} literals)")

        key = state.private / "throwaway.pem"
        if system.run([system.tool("openssl"), "genpkey", "-algorithm", "ed25519", "-out", str(key)]).returncode != 0:
            check("throwaway key: generated", False, "openssl")
            return 1
        key.chmod(0o600)
        der = system.public_der(key)
        if der is None:
            check("throwaway key: public half", False, "openssl")
            return 1
        public = base64.b64encode(der[-32:]).decode()
        with socket.socket() as s:
            s.bind((socket.inet_ntoa(b"\x7f\x00\x00\x01"), 0))
            port = s.getsockname()[1]
        endpoint = f"https://localhost:{port}/api/fleet-status/ingest"
        stub_out = state.private / "stub"
        held = signal.pthread_sigmask(signal.SIG_BLOCK, set(CATCHABLE))
        try:
            stub = popen(
                [
                sys.executable, "-B", str(Path(__file__).with_name("stub_receiver.py")),
                "--public-key-base64", public, f"--key-id={args.key_id}", "--audience", endpoint,
                "--expect-host", str(sender.config.get("host", "")), "--port", str(port), "--out", str(stub_out),
                "--forbid", str(forbid),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            )  # fmt: skip
            state.record.stub = {"pid": stub.pid, "start": system.process_start(stub.pid)}
            state.save()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, held)
        ca = stub_out / "ca.pem"
        if not ready(stub, endpoint, str(ca)):
            check("stub: started", False, "stub-not-ready")
            return 1

        tern = sorted(n for n in units if n.startswith("fleet-status-tern-"))
        for name in tern:
            for variant in ("all", "mdwe", "syscall", "both"):
                drop = {"all": set(), "mdwe": {"MemoryDenyWriteExecute"}, "syscall": {"SystemCallFilter"}}.get(
                    variant, set(hand_run.MATRIX_SETTINGS)
                )
                record(f"hardening matrix: {name}", unit(name, drop=frozenset(drop)))
        if not tern:
            say("hardening matrix: no Tern host is configured: skipped")
        record("collector: fleet-status-wireguard", unit("fleet-status-wireguard"))
        for name in tern:
            record(f"collector: {name}", unit(name))

        record(
            "sender: post to the stub",
            unit("fleet-status-send", endpoint=endpoint, key_id=args.key_id, signing_key=str(key), ca=ca),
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
            and verdict.get("hostBound") is True
        )
        counts = (
            f"schema={len(verdict.get('schema', []))} leaks={len(verdict.get('leaks', []))} "
            f"errors={verdict.get('errorEntries', 0)} userUnitsUnread={verdict.get('userUnitsUnread', 0)}"
        )
        check("stub verdict: complete, schema-valid, no leaks", good, counts)

        missing = unit("fleet-status-send", endpoint=endpoint, key_id=args.key_id,
                       signing_key=str(state.private / "absent.pem"), ca=ca, pipe=True)  # fmt: skip
        check(
            "sender: a missing key is reported once as key-missing",
            missing_key_reported(missing.output, missing.exit_status),
        )

        actual = [v for k, v in sender.props if k == "InaccessiblePaths"]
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
            unit(
                "fleet-status-send",
                signing_key=str(key),
                exec_argv=["{python}", "-B", "-c", MASK_PROBE, "{python}", *present],
            ),
            MASK_PROBE_CODES,
        )
        control = state.base / "control"
        held = signal.pthread_sigmask(signal.SIG_BLOCK, set(CATCHABLE))
        try:
            os.mkdir(control, 0o700)
            info = os.stat(control)
            state.record.control = {"path": str(control), "dev": info.st_dev, "ino": info.st_ino}
            state.save()
            os.chmod(control, 0o755)  # noqa: S103 - the unit's dynamic user must traverse it; holds nothing secret
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, held)
        probe = ["{python}", "-B", "-c", READABLE_PROBE, str(control)]
        record(
            "control: an ordinary directory is readable without a mask",
            unit("fleet-status-send", signing_key=str(key), drop=frozenset({"InaccessiblePaths"}), exec_argv=probe),
        )
        masked = unit("fleet-status-send", signing_key=str(key), drop=frozenset({"InaccessiblePaths"}),
                      extra_props=[("InaccessiblePaths", str(control))], exec_argv=probe)  # fmt: skip
        check(
            "control: the same directory is unreadable once masked",
            masked.exit_status == 1,
            "mask-mechanism-ineffective",
        )
        record("sender: the endpoint host resolves under the filter",
               unit("fleet-status-send", signing_key=str(key), exec_argv=resolve_argv(host)))  # fmt: skip
        return 1 if failures else 0

    code = 0
    try:
        code = steps()
    except Interrupted:
        interrupted = True
    except Exception:
        say("FAILED internal-error")
        code = 1
    finally:
        # Cleanup is not interrupted: the catchable signals stay held until it is done.
        signal.pthread_sigmask(signal.SIG_BLOCK, set(CATCHABLE))
        if stub is not None:
            _stop_popen(stub)
        left = release(system, state) if state.created else []
        try:
            signal.pthread_sigmask(signal.SIG_UNBLOCK, set(CATCHABLE))  # a signal held during cleanup lands here
        except Interrupted:
            interrupted = True
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    if interrupted:
        return 130, left
    if left:
        return 3, left
    return code, left


def _launched(state: State) -> Callable[[str], None]:
    def note(unit_name: str) -> None:
        if unit_name not in state.record.units:
            state.record.units.append(unit_name)
            state.save()

    return note


def _stop_popen(stub: subprocess.Popen) -> None:
    stub.terminate()
    try:
        stub.wait(timeout=10)
    except subprocess.TimeoutExpired:
        stub.kill()
        try:
            stub.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
    if stub.stdout:
        stub.stdout.close()


def summarise(code: int, left: list[str], say: Callable[[str], None] = print) -> int:
    """The last two lines of every run, whatever way it ended."""
    result = {0: "PASSED", 1: "FAILED", 2: "REFUSED", 3: "FAILED (cleanup incomplete)", 130: "INTERRUPTED"}[code]
    say(f"RESULT: {result}")
    say("LEFT BEHIND: " + (", ".join(left) if left else "none"))
    return code


def recover(args: argparse.Namespace, system: System, say: Callable[[str], None] = print) -> int:
    """Remove exactly what a run that could not clean up created, from its private record. Returns an exit status."""
    state_dir = getattr(args, "state_dir", STATE_DIR)
    record_file = Path(state_dir) / "private" / "record.json"
    if not os.path.lexists(state_dir):
        say("recover: nothing to recover")
        return 0
    try:
        data = json.loads(record_file.read_text())
        state = State(state_dir, system)
        state.created = True
        state.record = Record(**data)
    except (OSError, ValueError, TypeError):
        say("recover: FAILED no-readable-record")
        return 1
    if system.process_start(state.record.pid) == state.record.start:
        say("recover: refused: the run is still active")
        return 2
    left = release(system, state)
    # Whatever the record could not confirm is reported, never guessed at.
    if (
        state.record.group.get("intent")
        and not state.record.group.get("created")
        and system.group_gid(GROUP) is not None
    ):
        left = sorted({*left, "left-behind:group"})
    if state.record.fragments and "dev" not in state.record.fragments and system.exists(state.record.fragments["path"]):
        left = sorted({*left, "left-behind:fragment-directory"})
    say("recover: " + ("done" if not left else "incomplete"))
    return summarise(0 if not left else 3, left, say)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--units-dir", type=Path)
    ap.add_argument("--key-id", default="owner-run")
    ap.add_argument("--recover", action="store_true", help="remove what an interrupted run left, from its record")
    args = ap.parse_args(argv[1:])
    if not args.recover and args.units_dir is None:
        print("refused: --units-dir is required", file=sys.stderr)
        return summarise(2, [])
    if not re.fullmatch(r"[a-z0-9-]{1,32}", args.key_id):
        print("refused: key-id")
        return summarise(2, [])
    try:
        tools = resolve_tools()
        system = System(tools)
        print("What will run (absolute paths, resolved once from trusted locations):")
        print(f"  python: {sys.executable} -B")
        for name, path in tools.items():
            print(f"  {name}: {path}")
        ensure_person(sys.stdin, sys.stdout, dict(os.environ), os.geteuid(), socket.gethostname(), input)
    except Refused as exc:
        print(f"refused: {exc}")
        return summarise(2, [])
    if args.recover:
        return recover(args, system)
    try:
        code, left = execute(args, system=system)
    except Interrupted:
        code, left = 130, []
    return summarise(code, left)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
