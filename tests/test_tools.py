"""The tools for by-hand runs: the stub receiver (against the real sender) and the systemd-run wrapper."""

import argparse
import base64
import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import harness
import support
import test_sender as ts

STUB = str(support.ROOT / "tools" / "stub_receiver.py")
sys.path.insert(0, str(support.ROOT / "tools"))
import hand_run  # noqa: E402
import owner_run  # noqa: E402


def now(machine: harness.Machine) -> None:
    """Move the machine's clock to the real time, with fresh fragments (the receiver checks the time window)."""
    machine.now = time.time()
    for path in machine.fragments.iterdir():
        os.utime(path, (machine.now, machine.now))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("localhost", 0))
        return s.getsockname()[1]


def raw_public_key(private: Path) -> str:
    der = subprocess.run(
        [support.OPENSSL, "pkey", "-in", str(private), "-pubout", "-outform", "DER"], capture_output=True, check=True
    ).stdout
    return base64.b64encode(der[-32:]).decode()


class StubReceiver(unittest.TestCase):
    def start(self, d: Path, machine: harness.Machine, *extra: str):
        port = free_port()
        machine.endpoint = f"https://localhost:{port}/api/fleet-status/ingest"
        proc = subprocess.Popen(
            [sys.executable, STUB, "--public-key-base64", raw_public_key(machine.private), "--key-id", machine.key_id,
             "--audience", machine.endpoint, "--out", str(d / "out"), "--port", str(port), *extra],
            stdout=subprocess.PIPE, text=True,
        )  # fmt: skip
        info = json.loads(proc.stdout.readline())
        os.environ["CURL_CA_BUNDLE"] = info["ca"]
        self.addCleanup(lambda: (proc.kill(), proc.wait(), proc.stdout.close(), os.environ.pop("CURL_CA_BUNDLE", None)))
        return proc

    def tick(self, machine):
        return machine.run(None)

    def test_a_good_snapshot_is_accepted_and_every_check_is_reported(self):
        with support.tmpdir() as d:
            d = Path(d)
            (d / "m").mkdir()
            m = harness.Machine(d / "m")
            ts.load_machine(m, ts.fixture("full-names"))
            now(m)
            proc = self.start(d, m)
            self.assertEqual(m.run(None), (0, []))
            verdict = json.loads(proc.stdout.readline())
            self.assertEqual(verdict["status"], 204)
            self.assertTrue(all(verdict[k] for k in ("path", "keyId", "headers", "window", "signature")))
            self.assertEqual((verdict["schema"], verdict["leaks"]), ([], []))
            self.assertEqual(json.loads((d / "out" / "received-1.json").read_bytes())["host"], "machine-1")

    def test_a_replayed_timestamp_is_refused(self):
        with support.tmpdir() as d:
            d = Path(d)
            (d / "m").mkdir()
            m = harness.Machine(d / "m")
            ts.load_machine(m, ts.fixture("full-names"))
            now(m)
            proc = self.start(d, m)
            self.assertEqual(m.run(None)[0], 0)
            proc.stdout.readline()
            code, lines = m.run(None)  # the same second again
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(proc.stdout.readline())["status"], 409)
            self.assertEqual(len(lines), 1)

    def test_a_forbidden_literal_in_the_snapshot_is_reported_as_a_leak_without_repeating_it(self):
        with support.tmpdir() as d:
            d = Path(d)
            (d / "m").mkdir()
            m = harness.Machine(d / "m")
            ts.load_machine(m, ts.fixture("full-names"))
            now(m)
            (d / "forbid.txt").write_text("session-2 a_b\n")
            proc = self.start(d, m, "--forbid", str(d / "forbid.txt"))
            code, _ = m.run(None)
            line = proc.stdout.readline()
            self.assertEqual((code, json.loads(line)["status"]), (1, 422))
            self.assertEqual(json.loads(line)["leaks"], ["forbidden-literal-1"])
            self.assertNotIn("session-2", line)

    def test_a_partial_snapshot_is_refused_unless_allowed(self):
        for extra, status, complete in (((), 422, False), (("--allow-partial",), 204, False)):
            with self.subTest(extra), support.tmpdir() as d:
                d = Path(d)
                (d / "m").mkdir()
                m = harness.Machine(d / "m")
                ts.load_machine(m, ts.fixture("full-names"))
                m.fragment("tern-host-a.json", {"error": "unavailable"})
                now(m)
                m.fragment("tern-host-a.json", {"error": "unavailable"})
                proc = self.start(d, m, *extra)
                m.run(None)
                verdict = json.loads(proc.stdout.readline())
                self.assertEqual((verdict["status"], verdict["complete"]), (status, complete))
                self.assertEqual(verdict["errors"], ["tern.host-a: collect/unavailable"])

    def test_the_output_directory_must_be_new_and_is_private(self):
        with support.tmpdir() as d:
            d = Path(d)
            (d / "used").mkdir()
            (d / "used" / "x").write_text("x")
            args = [sys.executable, STUB, "--public-key-base64", base64.b64encode(bytes(32)).decode(), "--key-id", "k",
                    "--audience", "https://localhost:1/x", "--out"]  # fmt: skip
            self.assertEqual(subprocess.run([*args, str(d / "used")], capture_output=True).returncode, 2)
            proc = subprocess.Popen([*args, str(d / "fresh"), "--once"], stdout=subprocess.PIPE, text=True)
            proc.stdout.readline()
            self.assertEqual(oct((d / "fresh").stat().st_mode & 0o777), "0o700")
            self.assertEqual(list(d.glob("stub-key-*")), [])
            proc.kill()
            proc.wait()
            proc.stdout.close()

    def test_a_foreign_signature_is_refused(self):
        with support.tmpdir() as d:
            d = Path(d)
            (d / "m").mkdir()
            m = harness.Machine(d / "m")
            ts.load_machine(m, ts.fixture("full-names"))
            now(m)
            other, _ = support.make_key(d)
            (m.credentials / "signing-key").write_bytes(other.read_bytes())
            proc = self.start(d, m)
            self.assertEqual(m.run(None)[0], 1)
            verdict = json.loads(proc.stdout.readline())
            self.assertEqual((verdict["status"], verdict["signature"]), (401, False))


SAMPLE = """[Unit]
Description=x
After=a.service

[Service]
Type=oneshot
ExecStart=/store/python /store/main.py collect-tern /store/c.json
MemoryDenyWriteExecute=true
SystemCallFilter=@system-service
IPAddressDeny=any
Environment="A=b"
"""


class HandRun(unittest.TestCase):
    def test_properties_become_arguments_and_a_dropped_one_is_left_out(self):
        props, exec_start = hand_run.service_properties(SAMPLE)
        self.assertEqual(exec_start, "/store/python /store/main.py collect-tern /store/c.json")
        self.assertNotIn("ExecStart", dict(props))
        full = hand_run.command("u", props, exec_start, set())
        self.assertIn("MemoryDenyWriteExecute=true", full)
        self.assertIn('Environment="A=b"', full)
        self.assertEqual(full[-4:], ["/store/python", "/store/main.py", "collect-tern", "/store/c.json"])
        dropped = hand_run.command("u", props, exec_start, {"MemoryDenyWriteExecute"})
        self.assertNotIn("MemoryDenyWriteExecute=true", dropped)
        self.assertIn("SystemCallFilter=@system-service", dropped)

    def test_the_matrix_prints_four_variants_and_runs_nothing_in_a_dry_run(self):
        with support.tmpdir() as d:
            Path(d, "u.service").write_text(SAMPLE)
            out = subprocess.run(
                [
                    sys.executable,
                    str(support.ROOT / "tools" / "hand_run.py"),
                    "--units-dir",
                    d,
                    "--unit",
                    "u",
                    "--matrix",
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
        rows = out.splitlines()[1:]
        self.assertEqual(len(rows), 4)
        self.assertIn("(nothing)", rows[0])
        self.assertIn("MemoryDenyWriteExecute, SystemCallFilter", rows[3])
        self.assertEqual(sum("MemoryDenyWriteExecute=true" in r for r in rows), 2)

    def test_the_sender_is_pointed_at_the_stub_with_a_copy_of_its_configuration(self):
        with support.tmpdir() as d:
            d = Path(d)
            cfg = d / "c.json"
            cfg.write_text(json.dumps({"endpoint": "https://admin.example.test/x", "host": "machine-1"}))
            Path(d, "s.service").write_text(
                f"[Service]\nExecStart=/p /m send {cfg}\nLoadCredential=signing-key:/run/keys/real\n"
            )
            out = subprocess.run(
                [
                    sys.executable,
                    str(support.ROOT / "tools" / "hand_run.py"),
                    "--units-dir",
                    str(d),
                    "--unit",
                    "s",
                    "--dry-run",
                    "--endpoint",
                    "https://localhost:9/x",
                    "--signing-key",
                    "/tmp/throwaway",
                ],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
        self.assertIn("LoadCredential=signing-key:/tmp/throwaway", out)
        self.assertNotIn("/run/keys/real", out)
        self.assertNotIn(str(cfg), out)


if __name__ == "__main__":
    unittest.main()


UNIT_WITH_OUTPUT = """[Service]
Type=oneshot
ExecStart=/store/python /store/main.py collect-wireguard /store/c.json
StandardOutput=truncate:{path}
MemoryDenyWriteExecute=true
"""


class Judging(unittest.TestCase):
    """A collector counts only when it wrote a real fragment; its exit status says nothing."""

    def run_with(self, fragment, code=0):
        with support.tmpdir() as d:
            d = Path(d)
            out = d / "wireguard.json"
            (d / "fleet-status-wireguard.service").write_text(UNIT_WITH_OUTPUT.format(path=out))

            def runner(argv, **kw):
                if fragment is not None:
                    out.write_text(fragment)
                return subprocess.CompletedProcess(argv, code, "", "")

            return hand_run.run_unit(d, "fleet-status-wireguard", runner=runner, work_parent=str(d))

    def test_a_valid_fragment_counts(self):
        self.assertTrue(self.run_with('{"interfaces": []}').ok)

    def test_an_error_marker_with_exit_status_zero_does_not_count(self):
        result = self.run_with('{"error": "unavailable"}')
        self.assertEqual(result.exit_status, 0)
        self.assertFalse(result.ok)
        self.assertIn("error marker", result.judgement)

    def test_empty_missing_and_invalid_fragments_do_not_count(self):
        for fragment in ("", None, "{ nope", '{"interfaces": 3}', '{"interfaces": [], "extra": 1}'):
            with self.subTest(fragment=fragment):
                self.assertFalse(self.run_with(fragment).ok)

    def test_a_failing_exit_status_does_not_count_even_with_a_good_fragment(self):
        self.assertFalse(self.run_with('{"interfaces": []}', code=1).ok)

    def test_the_stubs_files_are_in_a_readable_directory_that_is_removed_and_the_key_is_not_copied(self):
        with support.tmpdir() as d:
            d = Path(d)
            cfg = d / "c.json"
            cfg.write_text(
                json.dumps({"endpoint": "https://admin.example.test/x", "keyId": "real", "host": "machine-1"})
            )
            (d / "s.service").write_text(
                f"[Service]\nExecStart=/p /m send {cfg}\nLoadCredential=signing-key:/run/keys/real\n"
            )
            (d / "ca.pem").write_text("ca")
            (d / "key.pem").write_text("private")
            seen = {}

            def runner(argv, **kw):
                config = next(a for a in argv if a.startswith("/") and a.endswith("sender.json"))
                work = Path(config).parent
                seen["mode"] = oct(work.stat().st_mode & 0o777)
                seen["files"] = sorted(p.name for p in work.iterdir())
                seen["config"] = json.loads(Path(config).read_text())
                seen["argv"] = argv
                return subprocess.CompletedProcess(argv, 0, "", "")

            hand_run.run_unit(d, "s", endpoint="https://localhost:9/x", key_id="stub-id", signing_key=str(d / "key.pem"),
                              ca=d / "ca.pem", runner=runner, work_parent=str(d))  # fmt: skip
            self.assertEqual(seen["mode"], "0o755")
            self.assertEqual(seen["files"], ["ca.pem", "sender.json"])
            self.assertEqual(
                (seen["config"]["endpoint"], seen["config"]["keyId"]), ("https://localhost:9/x", "stub-id")
            )
            self.assertTrue(any(a.startswith("--setenv=CURL_CA_BUNDLE=") for a in seen["argv"]))
            self.assertEqual([p.name for p in d.glob("fleet-status-hand-run-*")], [])
            self.assertEqual(json.loads(cfg.read_text())["keyId"], "real")

    def test_exec_replaces_the_command_and_python_is_the_units_interpreter(self):
        with support.tmpdir() as d:
            d = Path(d)
            (d / "s.service").write_text("[Service]\nExecStart=/store/py /m send /c.json\nProtectSystem=strict\n")
            seen = []
            hand_run.run_unit(d, "s", exec_command="{python} -c pass", dry_run=False, work_parent=str(d),
                              runner=lambda argv, **kw: seen.append(argv) or subprocess.CompletedProcess(argv, 0, "", ""))  # fmt: skip
            self.assertEqual(seen[0][-3:], ["/store/py", "-c", "pass"])
            self.assertIn("--pipe", seen[0])


class FakeSystem:
    """The machine as owner_run sees it: commands recorded, nothing executed."""

    def __init__(self, group_exists=False, fragment_dir_exists=False, collector_ok=True, key_missing_reported=True):
        self.calls = []
        self.group_exists = group_exists
        self.fragment_dir_exists = fragment_dir_exists
        self.collector_ok = collector_ok
        self.key_missing_reported = key_missing_reported
        self.stub_out = None
        self.stub_stopped = False

    def sh(self, argv, **kw):
        self.calls.append(list(argv))
        if argv[0] == "getent":
            return subprocess.CompletedProcess(argv, 0 if self.group_exists else 2, b"", b"")
        if argv[0] == "openssl" and "pkey" in argv:
            return subprocess.CompletedProcess(argv, 0, bytes(12) + bytes(range(32)), b"")
        return subprocess.CompletedProcess(argv, 0, "" if kw.get("text") else b"", "" if kw.get("text") else b"")

    def exists(self, path):
        return self.fragment_dir_exists

    def popen(self, argv, **kw):
        self.stub_out = Path(argv[argv.index("--out") + 1])
        self.stub_out.mkdir(parents=True)
        (self.stub_out / "ca.pem").write_text("ca")
        system = self

        class Stdout:
            def readline(self):
                return json.dumps({"listening": "x", "ca": "y"}) + "\n"

            def close(self):
                pass

        class Proc:
            stdout = Stdout()

            def terminate(self):
                system.stub_stopped = True

            def wait(self, timeout=None):
                return 0

        return Proc()

    def unit_runner(self, argv, **kw):
        out = next((a.split("truncate:")[1] for a in argv if "StandardOutput=truncate:" in a), None)
        if out:
            fragment = (
                '{"interfaces": []}'
                if "wireguard" in out
                else json.dumps({"version": "4.5.6", "sessionCount": 0, "panes": 0, "working": 0, "clients": []})
            )
            Path(out).write_text(fragment if self.collector_ok else '{"error": "unavailable"}')
            return subprocess.CompletedProcess(argv, 0, "", "")
        if "--pipe" in argv and any("absent.pem" in a for a in argv):
            text = (
                "evt=fleet.collector.terminal stage=sign reason=key-missing section=sender\n"
                if self.key_missing_reported
                else ""
            )
            return subprocess.CompletedProcess(argv, 1, text, "")
        if "--pipe" not in argv and any(a.startswith("--setenv=CURL_CA_BUNDLE") for a in argv):
            (self.stub_out).mkdir(parents=True, exist_ok=True)
            (self.stub_out / "verdict-1.json").write_text(json.dumps({"complete": True, "leaks": [], "schema": []}))
        return subprocess.CompletedProcess(argv, 0, "", "")


class OwnerRun(unittest.TestCase):
    def run_owner(self, system, tmp):
        units = tmp / "units"
        units.mkdir()
        sender_cfg = tmp / "sender.json"
        sender_cfg.write_text(json.dumps({"endpoint": "https://admin.example.test/x", "keyId": "k"}))
        for name in ("fleet-status-wireguard", "fleet-status-tern-host-a", "fleet-status-tern-host-b"):
            frag = tmp / f"{name.removeprefix('fleet-status-')}.json"
            (units / f"{name}.service").write_text(
                f"[Service]\nExecStart=/p /m collect /c.json\nStandardOutput=truncate:{frag}\nMemoryDenyWriteExecute=true\n"
            )
        (units / "fleet-status-send.service").write_text(
            f"[Service]\nExecStart=/p /m send {sender_cfg}\nLoadCredential=signing-key:/run/keys/real\nInaccessiblePaths=/run/keys\n"
        )
        args = argparse.Namespace(
            units_dir=units,
            key_id="owner-run",
            endpoint_host="admin.example.test",
            fragment_dir="/run/fake-fleet-status",
            work_parent=str(tmp),
        )
        before = set(Path(tempfile.gettempdir()).glob("owner-run-*"))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = owner_run.execute(args, sh=system.sh, exists=system.exists, popen=system.popen,
                                     unit_runner=system.unit_runner, home="/nonexistent/home", user="nobody")  # fmt: skip
        self.assertEqual(
            set(Path(tempfile.gettempdir()).glob("owner-run-*")), before, "the working directory was left behind"
        )
        return code, out.getvalue()

    def test_a_clean_run_passes_and_removes_what_it_created(self):
        system = FakeSystem()
        with support.tmpdir() as d:
            code, out = self.run_owner(system, Path(d))
        self.assertEqual((code, out.strip().splitlines()[-1]), (0, "PASSED"))
        commands = [c[0] for c in system.calls]
        self.assertIn("groupadd", commands)
        self.assertIn(["groupdel", "fleet-status"], system.calls)
        self.assertIn(["rm", "-rf", "--", "/run/fake-fleet-status"], system.calls)
        self.assertTrue(system.stub_stopped)

    def test_an_existing_group_is_neither_created_nor_deleted(self):
        system = FakeSystem(group_exists=True)
        with support.tmpdir() as d:
            code, _ = self.run_owner(system, Path(d))
        self.assertEqual(code, 0)
        self.assertNotIn("groupadd", [c[0] for c in system.calls])
        self.assertNotIn("groupdel", [c[0] for c in system.calls])

    def test_an_existing_fragment_directory_stops_the_run_before_it_touches_anything(self):
        system = FakeSystem(fragment_dir_exists=True)
        with support.tmpdir() as d:
            code, _ = self.run_owner(system, Path(d))
        self.assertEqual(code, 2)
        self.assertEqual(system.calls, [])

    def test_a_collector_that_only_wrote_an_error_marker_fails_the_run_and_cleanup_still_happens(self):
        system = FakeSystem(collector_ok=False)
        with support.tmpdir() as d:
            code, out = self.run_owner(system, Path(d))
        self.assertEqual(code, 1)
        self.assertIn("FAILED", out.strip().splitlines()[-1])
        self.assertIn("error marker", out)
        self.assertIn(["groupdel", "fleet-status"], system.calls)
        self.assertTrue(system.stub_stopped)

    def test_a_missing_key_that_is_not_reported_fails_the_run(self):
        system = FakeSystem(key_missing_reported=False)
        with support.tmpdir() as d:
            code, out = self.run_owner(system, Path(d))
        self.assertEqual(code, 1)
        self.assertIn("missing key", out.strip().splitlines()[-1])

    def test_the_forbidden_literals_come_from_the_right_columns(self):
        outputs = {
            "peers": "wg-a\tKEY1\n",
            "endpoints": "wg-a\tKEY1\t203.0.113.9:51820\n",
            "allowed-ips": "wg-a\tKEY1\t192.0.2.2/32 198.51.100.0/24\n",
        }

        def sh(argv, **kw):
            return subprocess.CompletedProcess(argv, 0, outputs[argv[3]], "")

        found = owner_run.forbidden_literals(sh, "/nonexistent/home", "nobody")
        self.assertEqual(
            found, sorted(["KEY1", "203.0.113.9", "192.0.2.2", "198.51.100.0", "nobody", "/nonexistent/home"])
        )
