"""The owner's by-hand run, start to finish, leaving nothing behind.

    sudo python tools/owner_run.py --units-dir DIR --endpoint-host HOST [--key-id ID]

DIR is `etc/systemd/system` of the built, never activated, system that declares the module. The run

  1. refuses to start when /run/fleet-status exists (it would truncate real fragments), and creates the group and
     the directory only when they are missing;
  2. runs each Tern collector four times (the hardening matrix) and judges every run by its fragment;
  3. runs the WireGuard collector and the Tern collectors once more, then the sender against a local stub with a
     throwaway key: the stub must answer 204 for a snapshot that is schema-valid, leak-free and complete;
  4. runs the sender with a missing key (it must report `sign/key-missing`), checks inside the sender's sandbox
     that the key's directory is not readable, and resolves the real endpoint host there (no connection);
  5. removes the stub, the private working directory, and exactly what step 1 created, whatever happened.

Exit status 0 only when every step passed.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import hand_run  # noqa: E402

FRAGMENT_DIR = "/run/fleet-status"
GROUP = "fleet-status"


class Refused(Exception):
    pass


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("localhost", 0))
        return s.getsockname()[1]


def forbidden_literals(sh: Callable[..., subprocess.CompletedProcess[str]], home: str, user: str) -> list[str]:
    """What must never appear in a snapshot: the machine's peer keys, endpoints, addresses, account and home."""
    lines: set[str] = {user, home}
    columns = (("peers", 1), ("endpoints", 2), ("allowed-ips", 2))
    for what, first in columns:
        out = sh(["wg", "show", "all", what], capture_output=True, text=True).stdout
        for line in out.splitlines():
            fields = line.split()
            for field in fields[first:]:
                lines.add(field.rsplit(":", 1)[0] if what == "endpoints" else field.split("/")[0])
    return sorted(x for x in lines if x and x != "(none)")


def execute(
    args: argparse.Namespace,
    *,
    sh: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    exists: Callable[[str], bool] = os.path.exists,
    popen: Callable[..., subprocess.Popen[str]] = subprocess.Popen,
    unit_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    home: str | None = None,
    user: str | None = None,
) -> int:
    units = sorted(p.stem for p in args.units_dir.glob("fleet-status-tern-*.service"))
    if not units:
        print("no fleet-status-tern-*.service in the units directory", file=sys.stderr)
        return 2
    fragment_dir = getattr(args, "fragment_dir", FRAGMENT_DIR)
    if exists(fragment_dir):
        print(f"refusing to start: {fragment_dir} exists (a running reporter, or a previous run)", file=sys.stderr)
        return 2
    work = Path(tempfile.mkdtemp(prefix="owner-run-"))
    work.chmod(0o700)
    created_group = created_dir = False
    stub: subprocess.Popen[str] | None = None
    failures: list[str] = []

    def unit(name: str, **kw: object) -> hand_run.UnitResult:
        kw.setdefault("runner", unit_runner)
        kw.setdefault("work_parent", getattr(args, "work_parent", "/run"))
        return hand_run.run_unit(args.units_dir, name, **kw)  # type: ignore[arg-type]

    def record(step: str, result: hand_run.UnitResult) -> None:
        shown = "ok" if result.ok else f"FAILED (exit {result.exit_status}) {result.judgement}".rstrip()
        print(f"{step:<64} {result.label:<40} {shown}")
        if not result.ok:
            failures.append(step)

    try:
        if sh(["getent", "group", GROUP], capture_output=True).returncode != 0:
            sh(["groupadd", "--system", GROUP], check=True)
            created_group = True
        sh(["install", "-d", "-m", "0750", "-o", "root", "-g", GROUP, fragment_dir], check=True)
        created_dir = True

        forbid = work / "forbid.txt"
        forbid.write_text(
            "\n".join(forbidden_literals(sh, home or os.path.expanduser("~"), user or os.environ.get("SUDO_USER", "")))
            + "\n"
        )
        forbid.chmod(0o600)
        key = work / "throwaway.pem"
        sh(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(key)], check=True, capture_output=True)
        der = sh(
            ["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"], check=True, capture_output=True
        ).stdout
        public = base64.b64encode(der[-32:]).decode()
        port = free_port()
        endpoint = f"https://localhost:{port}/api/fleet-status/ingest"
        stub_out = work / "stub"
        stub = popen(
            [
                sys.executable, str(Path(__file__).with_name("stub_receiver.py")),
                "--public-key-base64", public, "--key-id", args.key_id, "--audience", endpoint,
                "--port", str(port), "--out", str(stub_out), "--forbid", str(forbid),
            ],
            stdout=subprocess.PIPE,
            text=True,
        )  # fmt: skip
        if stub.stdout is None:
            raise RuntimeError("the stub has no output")
        json.loads(stub.stdout.readline())  # {"listening": ..., "ca": ...}

        for name in units:
            for result in _matrix(unit, name):
                record(f"hardening matrix: {name}", result)
        record("collector: fleet-status-wireguard", unit("fleet-status-wireguard"))
        for name in units:
            record(f"collector: {name}", unit(name))

        sender = "fleet-status-send"
        record(
            "sender: post to the stub",
            unit(sender, endpoint=endpoint, key_id=args.key_id, signing_key=str(key), ca=stub_out / "ca.pem"),
        )
        verdict_file = stub_out / "verdict-1.json"
        verdict = json.loads(verdict_file.read_text()) if verdict_file.exists() else {}
        if not (verdict.get("complete") is True and not verdict.get("leaks") and not verdict.get("schema")):
            failures.append("stub verdict")
            print(f"stub verdict: {json.dumps(verdict)}")
        else:
            print("stub verdict: complete, schema-valid, no leaks")

        missing = unit(sender, endpoint=endpoint, key_id=args.key_id, signing_key=str(work / "absent.pem"), pipe=True)
        if "stage=sign reason=key-missing section=sender" not in missing.output or missing.exit_status == 0:
            failures.append("missing key")
        reported = "ok" if "key-missing" in missing.output else "FAILED"
        print(f"{'sender: a missing key is reported as sign/key-missing':<64} {reported}")

        props, _ = hand_run.service_properties((args.units_dir / f"{sender}.service").read_text())
        masked = [v for k, v in props if k == "InaccessiblePaths"]
        probe = "{python} -c 'import os, sys; sys.exit(1 if os.access(sys.argv[1], os.R_OK | os.X_OK) else 0)'"
        for path in masked:
            record("sender: the key's directory is not readable", unit(sender, exec_command=f"{probe} {path}"))
        resolve = "{python} -c 'import socket, sys; socket.getaddrinfo(sys.argv[1], 443)'"
        record(
            "sender: the endpoint host resolves under the filter",
            unit(sender, exec_command=f"{resolve} {args.endpoint_host}"),
        )
    finally:
        if stub is not None:
            stub.terminate()
            try:
                stub.wait(timeout=10)
            except subprocess.TimeoutExpired:
                stub.kill()
                stub.wait()
            if stub.stdout:
                stub.stdout.close()
        shutil.rmtree(work, ignore_errors=True)
        if created_dir:
            sh(["rm", "-rf", "--", fragment_dir])
        if created_group:
            sh(["groupdel", GROUP])
    print("PASSED" if not failures else "FAILED: " + "; ".join(dict.fromkeys(failures)))
    return 1 if failures else 0


def _matrix(unit: Callable[..., hand_run.UnitResult], name: str) -> list[hand_run.UnitResult]:
    variants = [
        frozenset(),
        frozenset({"MemoryDenyWriteExecute"}),
        frozenset({"SystemCallFilter"}),
        frozenset(hand_run.MATRIX_SETTINGS),
    ]
    return [unit(name, drop=v) for v in variants]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--units-dir", required=True, type=Path)
    ap.add_argument("--key-id", default="owner-run")
    ap.add_argument("--endpoint-host", required=True, help="the host of the real endpoint, to check it resolves")
    return execute(ap.parse_args(argv[1:]))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
