"""What can be shown about the hardening settings without the real machine.

Two settings are exercised here with the programs this repository ships (the sender, both collectors,
openssl, curl) and stand-ins for `wg` and `tern`:

* MemoryDenyWriteExecute: the kernel's write-xor-execute rule (the same rule systemd switches on) is
  enabled for a run of each program, which must still succeed.
* SystemCallFilter=@system-service: every system call the same runs make is looked up in the set systemd
  defines for @system-service.

Both limits are stated in README.md: the real Tern binary is not run here.
"""

import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

import harness
import support
import test_collectors as tc

LAUNCH = str(Path(__file__).with_name("mdwe_launch.py"))
MAIN = str(support.ROOT / "src" / "main.py")
STRACE = shutil.which("strace")
ANALYZE = shutil.which("systemd-analyze")


def under_mdwe(*argv: str, **kw) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, LAUNCH, *argv], capture_output=True, **kw)


def mdwe_available() -> bool:
    return under_mdwe(sys.executable, "-c", "pass").returncode != 77


@unittest.skipUnless(mdwe_available(), "the kernel does not offer PR_SET_MDWE")
class MemoryDenyWriteExecute(unittest.TestCase):
    def test_the_rule_is_in_force(self):
        code = "import mmap; mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)"
        self.assertNotEqual(under_mdwe(sys.executable, "-c", code).returncode, 0)
        self.assertEqual(subprocess.run([sys.executable, "-c", code]).returncode, 0)

    def test_the_program_and_its_tools_run_under_it(self):
        with support.tmpdir() as d, support.Stub() as stub:
            d = Path(d)
            results = harness.tick_with([sys.executable, LAUNCH], d, stub, wg=tc.wg_binary(d), tern=tc.tern_binary(d))
            for result in results:
                self.assertEqual(result.returncode, 0, result.stderr[-400:])
            self.assertEqual(len(stub.requests), 1)
            self.assertEqual(json.loads(stub.requests[0]["body"])["schema"], "socle.fleet-status/v1")

    def test_the_tools_alone(self):
        with support.tmpdir() as d:
            private, public = support.make_key(Path(d))
            message = Path(d) / "m"
            message.write_bytes(b"x")
            signed = under_mdwe(
                support.OPENSSL, "pkeyutl", "-sign", "-rawin", "-inkey", str(private), "-in", str(message)
            )
            self.assertEqual((signed.returncode, len(signed.stdout)), (0, 64))
            self.assertEqual(under_mdwe(support.CURL, "--version").returncode, 0)
            for tool in ("wg", "systemctl"):
                path = shutil.which(tool)
                if path:
                    self.assertEqual(under_mdwe(path, "--version").returncode, 0, tool)


@unittest.skipUnless(STRACE and ANALYZE, "strace and systemd-analyze are not available")
class SystemCallFilter(unittest.TestCase):
    @staticmethod
    def allowed() -> set[str]:
        """The system calls of @system-service, groups expanded with `systemd-analyze syscall-filter`."""
        seen: dict[str, set[str]] = {}

        def expand(group: str) -> set[str]:
            if group not in seen:
                seen[group] = set()
                out = subprocess.run(
                    [ANALYZE, "syscall-filter", group], capture_output=True, text=True, check=True
                ).stdout
                for line in out.splitlines()[1:]:
                    item = line.strip()
                    if not item or item.startswith("#"):
                        continue
                    seen[group] |= expand(item) if item.startswith("@") else {item}
            return seen[group]

        return expand("@system-service")

    def traced(self, log: Path) -> set[str]:
        names = set()
        for line in log.read_text().splitlines():
            m = re.match(r"(?:\d+\s+)?([a-z0-9_]+)\(", line)
            if m:
                names.add(m.group(1))
        return names

    def test_the_set_is_read_from_systemd_and_has_the_basics(self):
        allowed = self.allowed()
        self.assertTrue({"read", "write", "openat", "execve", "socket", "connect", "mmap", "epoll_wait"} <= allowed)
        self.assertNotIn("mount", allowed)  # the filter is not a no-op

    def test_a_tick_makes_only_calls_the_filter_allows(self):
        with support.tmpdir() as d, support.Stub() as stub:
            d = Path(d)
            # One trace per invocation (the three collectors and the sender), then their union.
            results = harness.tick_with(
                lambda name: [STRACE, "-f", "-qq", "-o", str(d / f"strace-{name}.log")],
                d,
                stub,
                wg=tc.wg_binary(d),
                tern=tc.tern_binary(d),
            )
            for result in results:
                self.assertEqual(result.returncode, 0, result.stderr[-400:])
            logs = sorted(d.glob("strace-*.log"))
            self.assertEqual(
                [p.name for p in logs],
                sorted(f"strace-{n}.log" for n in ("wireguard", "tern-host-a", "tern-host-b", "system-units", "send")),
            )
            for log in logs:
                self.assertGreater(len(self.traced(log)), 20, log.name)
            # The real `wg` and `systemctl` fail at once here (no interface, no manager): this covers their start-up only.
            for tool, args in (
                ("wg", ["show", "fleet-test-none", "dump"]),
                ("systemctl", ["show", "--no-pager", "--", "x.service"]),
            ):
                if shutil.which(tool):
                    log = d / f"strace-real-{tool}.log"
                    subprocess.run(
                        [STRACE, "-f", "-qq", "-o", str(log), shutil.which(tool), *args], capture_output=True
                    )
                    logs.append(log)
            calls = set().union(*(self.traced(log) for log in logs if log.exists()))
            self.assertGreater(len(calls), 40)
            outside = sorted(calls - self.allowed())
            self.assertEqual(outside, [], "calls outside @system-service")


if __name__ == "__main__":
    unittest.main()
